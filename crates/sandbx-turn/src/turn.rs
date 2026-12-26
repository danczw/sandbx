//! One turn: the round loop, the public types it is driven by, and the compaction
//! threading those types carry.
//!
//! One module on purpose: a new way for a turn to stop is one edit to
//! `TurnStop`, to the loop that chooses it and to the outcome that carries it.

use std::future::{self, Future};
use std::pin::{Pin, pin};
use std::time::Duration;

use futures_util::future::{Either, select};

use sandbx_approval::CallGate;
use sandbx_compact::{Compaction, PromptUsage, over_budget, plan_cut, window};
use sandbx_event::{AgentEvent, StopReason};
use sandbx_prompt::{
    ContentBlock, Prompt, RequestMessage, Role, Thinking, ToolChoice, ToolDefinition,
};
use sandbx_provider::{EventStream, ProviderError};
use sandbx_tools::{BuiltinTool, Cancel, ExecutionContext};

use crate::accumulate::accumulate;
use crate::tools::{Answers, answer_calls, cut_short, definition};
use crate::{TurnError, TurnFailure};

/// What to ask the model for. Borrows the history, which [`run_turn`] never appends to.
///
/// No `Default`, for [`Prompt`]'s reason.
#[derive(Clone)]
pub struct Turn<'a> {
    /// The model to ask. A freeform string, as [`Prompt`] takes it.
    pub model: String,
    /// The cap on the model's reply. This crate has no default opinion.
    pub max_output_tokens: u32,
    /// The system prompt, omitted from the request entirely when `None`.
    pub system: Option<String>,
    /// The built-ins to offer. An empty slice offers none, not all of them.
    ///
    /// Not the way to stop a model calling one: a [`history`](Self::history) replaying
    /// `tool_use` needs them defined. Keep them and set [`tool_choice`](Self::tool_choice).
    pub tools: &'a [BuiltinTool],

    /// Whether the model may call one of [`tools`](Self::tools). `None` leaves the choice to
    /// it. Dropped from the request when `tools` is empty, the API refusing a choice over
    /// tools nothing defined.
    ///
    /// Bounds nothing on its own: [`ApprovalDecision`](sandbx_approval::ApprovalDecision)
    /// is still all that stands between a requested call and `sandbx-tools` running it.
    pub tool_choice: Option<ToolChoice>,

    /// Whether to ask for the model's reasoning text, which only a renderer sees.
    ///
    /// Changes nothing about replay: the blocks this loop carries between rounds are the
    /// same ones.
    pub thinking: Option<Thinking>,

    /// The conversation so far, oldest first.
    ///
    /// Carries no reasoning blocks: [`TurnOutcome::messages`] strips them, so a
    /// history built the documented way cannot hold one. See
    /// `context/adr-0020-replay-reasoning-within-turn.md`.
    pub history: &'a [RequestMessage],
    /// The bounds this turn runs within.
    pub limits: TurnLimits,

    /// What the previous turn's request cost: [`TurnOutcome::usage`] threaded back as
    /// `observed = outcome.usage.or(observed)`.
    ///
    /// `None` bounds only the first round, which has to build its request before any
    /// figure for it exists; a turn handed one compacts on its own round zero.
    pub observed: Option<PromptUsage>,

    /// How many of `history`'s oldest messages the previous turn left out of its
    /// request. [`TurnOutcome::withheld`], threaded back unchanged.
    ///
    /// A floor, not an instruction: this turn may withhold more, never less — unless the
    /// count no longer names a legal cut point, the one case [`TurnOutcome::withheld`] can
    /// come back smaller. Without it compaction bounds nothing, because
    /// [`observed`](Self::observed) measures the *already compacted* request; see
    /// [`sandbx_compact`]. Exact only because appending to history does not move its prefix's
    /// indices.
    pub withheld: usize,
}

/// What one turn came to, and what the next one has to be told about it.
#[derive(Debug)]
pub struct TurnOutcome {
    /// The turns this call produced, oldest first, to be appended to the caller's history.
    ///
    /// Complete but for reasoning: compaction narrows the *request*, never this, since a
    /// loss in stored history would compound every turn. Reasoning is valid only against
    /// the prefix it was produced against, so it cannot outlive the turn that made it.
    pub messages: Vec<RequestMessage>,

    /// What this turn's last round reported, or `None` if no round reported anything.
    ///
    /// Not pre-merged with what was passed in, so "reported nothing" stays distinct from
    /// "reported what you already knew" — and not enough alone, since
    /// [`withheld`](Self::withheld) must thread back too.
    pub usage: Option<PromptUsage>,

    /// How many of the oldest history messages the last request left out; the first one kept
    /// loses its results too, see [`sandbx_compact::window`].
    ///
    /// `0` covers three cases a caller cannot tell apart: compaction off, on and under budget
    /// with nothing carried in, or over budget with nothing it could legally withhold.
    pub withheld: usize,

    /// What ended the turn, which [`messages`](Self::messages) cannot show.
    pub stop: TurnStop,

    /// Why the turn's last round ended, or `None` if no round completed.
    ///
    /// The provider's word. Re-entry keys off the presence of tool calls and not off this,
    /// which decides only whether the round's last call was cut. Orthogonal to
    /// [`stop`](Self::stop) — a turn that ran out of rounds has a last round too.
    pub round_stop: Option<StopReason>,

    /// What the stop did to each call it found started and not settled, in the order the model
    /// asked. Empty unless [`stop`](Self::stop) is [`TurnStop::Interrupted`], and then too
    /// when there was no such call. One that had settled, or was behind the stop, has no entry.
    pub stopped_calls: Vec<StoppedCall>,
}

/// A call that had started and not settled when the turn was stopped.
///
/// Not always one still running: calls settle in the order asked, so a `read` that returned
/// at once behind a slow `grep` is listed as [`CallFate::Finished`], its output withheld too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoppedCall {
    /// The built-in, and not the name or the arguments the model wrote: a caller may print
    /// this on a terminal as it is.
    pub tool: BuiltinTool,
    /// What became of it.
    pub fate: CallFate,
}

/// What a stop did to a [`StoppedCall`].
///
/// The one account of it: the call's stored `tool_result` is worded from this too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallFate {
    /// It ended on the stop, unfinished: a `bash` was killed, a `grep` stopped between
    /// files. What it had already done stays.
    Cut,

    /// It only reads, so it was left running on its blocking thread, its result unread.
    Abandoned,

    /// It returned and succeeded, so its effect stands; its output was withheld. Every
    /// `write` or `edit` is waited for, neither being cancellable (#26).
    Finished,

    /// It returned and did not succeed. Claims no effect either way: a failed `write`
    /// changed nothing, a timed-out `bash` may have.
    Failed,
}

/// How a turn came to an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnStop {
    /// The model stopped asking for tools, so the transcript ends on its reply.
    Answered,

    /// The turn ran out of rounds with a tool result the model never answered.
    ///
    /// The transcript is legal to send again but it is not an answer, and not somewhere a
    /// caller may append a user turn of its own.
    RoundLimit {
        /// The cap that was reached.
        rounds: usize,
    },

    /// The output limit cut a tool call in this many rounds in a row.
    ///
    /// Each cut call was answered as not run and the model kept running into the limit. As
    /// legal to send again as [`RoundLimit`](Self::RoundLimit)'s transcript, and no more an
    /// answer.
    OutputLimit {
        /// How many rounds in a row were cut.
        rounds: usize,
    },

    /// The gate ended the turn, having lost whatever it decides with.
    ///
    /// The round it stopped is answered in full, so the transcript is as legal to send again
    /// as [`RoundLimit`](Self::RoundLimit)'s. No payload: the gate's reason is in the last
    /// `tool_result`.
    GateAborted,

    /// [`run_turn_until`]'s `stop` resolved.
    ///
    /// A stop that lands while the model is streaming drops that round: the transcript is
    /// every round before it, or empty. One that lands in a round's tool calls keeps the
    /// round, every call answered, so it ends on a user turn of results, as legal to send
    /// again as [`RoundLimit`](Self::RoundLimit)'s. A call that had settled when the stop
    /// was raised says what it found; one started and not settled says only its [`CallFate`],
    /// which [`TurnOutcome::stopped_calls`] lists; one behind it was never put to the gate or
    /// run, and says so.
    Interrupted,
}

/// The bounds one turn runs within.
///
/// None of them bounds a turn's total wall-clock time, and no product of them does: the
/// in-process tools are bounded by work, not time, so a single `read` on a stalled filesystem
/// is bounded by nothing here, though a stop no longer waits for it.
#[derive(Debug, Clone, Copy)]
pub struct TurnLimits {
    /// How many times the model may be asked within one turn.
    ///
    /// A turn re-enters once per batch of tool calls, bounding how far a looping or
    /// injected-into model can drive tool execution; reaching it ends the turn as
    /// [`TurnStop::RoundLimit`] rather than quietly.
    pub max_rounds: usize,

    /// How long one round's model request may take, from opening it to its last event,
    /// before the turn is abandoned. The round's tool calls are outside it.
    ///
    /// `sandbx-anthropic` leaves this to a caller: its own read timeout resets on every
    /// chunk, so a connection kept warm while producing nothing, during the open or after it,
    /// is not bounded by it. Not a bound on the turn itself: an outer deadline would not help an
    /// in-process tool call either, which cannot be cancelled (#26).
    pub stream_timeout: Duration,

    /// Whether to withhold the oldest history from a request that has outgrown a budget,
    /// and how much to keep.
    ///
    /// Off by default, and the only bound here that is lossy: the others refuse to go on
    /// when hit, where this one quietly sends the model less. The operator turns it on
    /// (`--compact-at`); `None` means a long enough conversation eventually dies on the
    /// provider's context-length error.
    ///
    /// The cut deepens at most once per measured round and never reverses. Each move
    /// withholds context for good and rewrites the request's cached prefix, a cost taken
    /// because a turn that cannot shed dies on that error, and a cache write costs less.
    pub compaction: Option<Compaction>,
}

impl Default for TurnLimits {
    fn default() -> Self {
        Self {
            max_rounds: 8,
            // The pressure point is a long extended-thinking generation. `sandbx` asks for up
            // to 64000 tokens a round, which this leaves at 36 a second.
            stream_timeout: Duration::from_secs(1800),
            compaction: None,
        }
    }
}

/// How many rounds in a row the output limit may cut a tool call in before the turn ends.
const MAX_CUT_ROUNDS: usize = 3;

/// Run one turn, accumulating its event stream into replayable messages.
///
/// `open`, `observe` and `gate` are generics rather than `dyn`, which is not `Send` and would
/// make this future unspawnable; `AsyncFnMut` leaves the future unnamed, so a *generic*
/// wrapper cannot add its own `Send` bound to it.
///
/// Every event reaches `observe` in arrival order before being accumulated, serving both a
/// renderer's increments and the replayable form. Re-entry keys off the *presence* of tool
/// calls, never `StopReason::ToolUse`, which is nullable on the wire.
///
/// A round that stops at [`StopReason::MaxTokens`] on a tool call was cut inside it. That call
/// is answered as not run and never reaches `gate`, even where its input parses, nothing
/// saying the model was done with it. Three such rounds in a row end the turn as
/// [`TurnStop::OutputLimit`].
///
/// Reasoning blocks live for the length of one turn: a round replays the ones before it, which
/// the provider requires inside a tool-use turn, and a deepening cut drops what was already
/// sent. See `context/adr-0020-replay-reasoning-within-turn.md`.
///
/// `gate` is the only thing between the model asking for a tool and `sandbx-tools` executing
/// it: [`CallGate::approve`] decides before each call runs, and an
/// [`ApprovalDecision::Deny`](sandbx_approval::ApprovalDecision::Deny) is recoverable within
/// [`TurnLimits::max_rounds`], unlike an
/// [`ApprovalDecision::Abort`](sandbx_approval::ApprovalDecision::Abort), which ends the turn as
/// [`TurnStop::GateAborted`]: `context/adr-0010-approval-gate-before-spawn.md` and
/// `context/adr-0021-lost-operator-ends-turn.md`.
///
/// Tools run on `spawn_blocking`, uncancellable: dropping this future still lets the
/// blocking task finish, so a turn abandoned mid-tool applies the `write` anyway, or lets a
/// `bash` run out its timeout, recorded only in the audit trail (#26). [`run_turn_until`]
/// stops a turn instead: it keeps the rounds before the stop, the one it landed in among
/// them, and kills a running `bash`.
///
/// Needs a tokio runtime with the time driver enabled: the per-round bound is
/// `tokio::time::timeout`, which panics with "there is no timer running" otherwise.
/// `#[tokio::main]` and `enable_all()` cover it, `enable_io()` alone does not; the flavour
/// is free, since `spawn_blocking` needs only `rt`.
pub async fn run_turn<F, O, G>(
    open: F,
    turn: Turn<'_>,
    ctx: &ExecutionContext,
    observe: O,
    gate: G,
) -> Result<TurnOutcome, TurnFailure>
where
    F: AsyncFnMut(Prompt) -> Result<EventStream, ProviderError>,
    O: FnMut(&AgentEvent),
    G: CallGate,
{
    run_turn_until(open, turn, ctx, observe, gate, future::pending()).await
}

/// [`run_turn`], ended as [`TurnStop::Interrupted`] once `stop` resolves.
///
/// The turn owns the stop: it installs a token of its own on `ctx` for the length of the
/// turn, replacing one the caller set with [`ExecutionContext::with_cancel`], so `stop` is
/// the only way to cancel a call from here.
///
/// Raced against each round's request and its tool calls, `stop` first, so a stop that
/// has already resolved opens no further request. A round it lands in while streaming is
/// dropped whole; one it lands in during its calls is kept, [`TurnStop::Interrupted`] says
/// how. A call already running is reported to [`CallGate::settled`] as it ends: a `bash` is
/// killed, and a read-only call (`read`, `ls`, `grep`, `find`) is abandoned on its blocking
/// thread with its result unread, a `grep` also stopping at its next file. A `write` or
/// `edit` cannot be cancelled (#26), so it is waited for and its effect stays. No call
/// behind it is put to the gate or run.
///
/// An abandoned call keeps its blocking thread, and dropping a runtime waits for every one:
/// a caller that must exit promptly after a stop ends its runtime with
/// `shutdown_background`, as `sandbx` does.
///
/// [`TurnOutcome::usage`] keeps the dropped round's figure when it reported one, its request
/// being exactly the messages kept. [`TurnOutcome::withheld`] is the cut of the last request
/// that finished streaming, the carried floor before one did: a cut planned for a round
/// dropped mid-stream may never have been sent, and stored beside an older figure the pair
/// would describe no request.
///
/// # Errors
///
/// A [`TurnFailure`] from a round that finished before `stop` resolved, carrying every round
/// whose calls were answered: what a caller stores, since those calls may have run (#548).
pub async fn run_turn_until<F, O, G>(
    mut open: F,
    turn: Turn<'_>,
    ctx: &ExecutionContext,
    mut observe: O,
    mut gate: G,
    stop: impl Future<Output = ()>,
) -> Result<TurnOutcome, TurnFailure>
where
    F: AsyncFnMut(Prompt) -> Result<EventStream, ProviderError>,
    O: FnMut(&AgentEvent),
    G: CallGate,
{
    let mut stop = pin!(stop);
    // One per turn: raised for good, so a carried-over token would stop the next turn's
    // first call before it started. Cloned, so the caller's context is untouched.
    let cancel = Cancel::new();
    let ctx = &ctx.clone().with_cancel(cancel.clone());
    // Built once: the offered set does not change between rounds.
    let definitions: Vec<ToolDefinition> = turn.tools.iter().copied().map(definition).collect();
    let mut produced: Vec<RequestMessage> = Vec::new();

    // The freshest measurement, the caller's until this turn makes one of its own.
    let mut observed = turn.observed;
    // Not seeded from `observed`.
    let mut usage: Option<PromptUsage> = None;
    // Stays `None` under `max_rounds: 0`, the one cap that opens no stream.
    let mut last_stop: Option<StopReason> = None;
    let mut cut = 0usize;
    // The carried floor until this turn plans its own, so a floor no boundary meets isn't
    // re-asked every round.
    let mut floor = turn.withheld;
    // Not yet acted on by any plan, the caller's absent one included — holds the floor on
    // round one.
    let mut measured = true;
    // What the last request withheld, `None` before there was one.
    let mut sent_cut: Option<usize> = None;
    // The cut of the last request that finished streaming, which an interrupt hands back.
    let mut streamed_cut = turn.withheld;
    // Rounds in a row the output limit cut a call in.
    let mut cut_rounds = 0usize;

    for _ in 0..turn.limits.max_rounds {
        if measured && let Some(policy) = turn.limits.compaction {
            // Within budget asks only to hold the floor; `None` would undo the cut already
            // paid for.
            let keep_recent =
                over_budget(observed, policy.budget_tokens).then_some(policy.keep_recent);
            // A plan always contains the previous cut, so `unwrap_or` stops a declined plan
            // from restoring history.
            cut = plan_cut(turn.history, produced.len(), keep_recent, floor).unwrap_or(cut);
            floor = cut;
            measured = false;
        }

        // A reasoning block is valid only against the messages before it, so a deepened cut
        // invalidates every one sent; dropping them is the one edit the provider's check permits.
        if sent_cut.is_some_and(|previous| previous != cut) {
            drop_thinking(&mut produced);
        }
        sent_cut = Some(cut);

        let mut messages = window(turn.history, cut);
        messages.extend_from_slice(&produced);

        let prompt = Prompt {
            model: turn.model.clone(),
            max_output_tokens: turn.max_output_tokens,
            system: turn.system.clone(),
            messages,
            tools: definitions.clone(),
            tool_choice: turn.tool_choice,
            thinking: turn.thinking,
        };

        // The open is inside the bound: a provider's read timeout resets on every chunk, so
        // an error body dripped a byte at a time would otherwise hold the round (#550).
        let streamed = async {
            tokio::time::timeout(turn.limits.stream_timeout, async {
                let mut stream = open(prompt).await.map_err(TurnError::Provider)?;
                accumulate(&mut stream, &mut observe).await
            })
            .await
            .map_err(|_| TurnError::TimedOut {
                after: turn.limits.stream_timeout,
            })?
        };
        let Some(round) = unless(stop.as_mut(), streamed).await else {
            return Ok(interrupted(produced, usage, streamed_cut, last_stop));
        };
        let mut round = match round {
            Ok(round) => round,
            Err(error) => return Err(failed(error, produced, usage, streamed_cut)),
        };
        streamed_cut = cut;

        // Before any exit below, since counts matter even on the round that ends the turn.
        if let Some(reported) = round.usage {
            usage = Some(reported);
            observed = Some(reported);
            measured = true;
        }
        last_stop = Some(round.reason);

        // Reasoning doesn't count: stripped on the way out, so a round producing only that
        // leaves an empty content array the API rejects.
        if !round.blocks.iter().any(|block| !block.is_thinking()) {
            // Unless a `tool_result` is waiting to be answered; see `EndedMidToolUse`.
            if matches!(produced.last(), Some(last) if matches!(last.role, Role::User)) {
                return Err(failed(
                    TurnError::EndedMidToolUse,
                    produced,
                    usage,
                    streamed_cut,
                ));
            }

            return Ok(outcome(produced, usage, cut, TurnStop::Answered, last_stop));
        }

        // Out of the round while its calls are answered, so nothing below can run it.
        let cut_call = match last_stop {
            Some(StopReason::MaxTokens) => take_last_call(&mut round.blocks),
            _ => None,
        };

        // Before pushing: answering borrows `round.blocks`, pushing moves them.
        let answered = answer_calls(
            &round.blocks,
            ctx,
            turn.tools,
            &mut gate,
            BuiltinTool::execute,
        );
        let (answers, stopped) = unless_cancelling(stop.as_mut(), &cancel, answered).await;
        let Answers {
            mut results,
            aborted,
            panicked,
            stopped_calls,
        } = answers;

        if let Some((id, name)) = cut_call {
            cut_rounds += 1;
            // Last in both, the order asked; and before any exit below, a `tool_use` with no
            // `tool_result` being a transcript no provider takes back.
            results.push(cut_short(&id));
            // `{}` whatever arrived: a replayed call has to be an object, and half of one would
            // read as what the model asked for.
            round.blocks.push(ContentBlock::ToolUse {
                id,
                name,
                input: serde_json::json!({}),
            });
        } else {
            cut_rounds = 0;
        }

        // No result means no call in the round, so nothing a stop could have left unsaid: it
        // is dropped as it was before calls were kept, not stored as a bare assistant turn.
        if stopped && results.is_empty() {
            return Ok(interrupted(produced, usage, streamed_cut, last_stop));
        }

        produced.push(RequestMessage {
            role: Role::Assistant,
            content: round.blocks,
        });

        if results.is_empty() {
            // Reads the latch rather than answering outright: an abort always leaves a result,
            // but this is the one place a change to that could launder one into an answer.
            let stop = if aborted {
                TurnStop::GateAborted
            } else {
                TurnStop::Answered
            };
            return Ok(outcome(produced, usage, cut, stop, last_stop));
        }

        produced.push(RequestMessage {
            role: Role::User,
            content: results,
        });

        // After the push, so the transcript ends on this round's results, as `RoundLimit`
        // already hands back. Before `panicked` and `aborted`: a stop that lands in the round
        // a tool panicked in or the gate ended is the stop, its withheld output and who
        // stopped it being what a resume must say.
        if stopped {
            return Ok(TurnOutcome {
                stopped_calls,
                ..interrupted(produced, usage, streamed_cut, last_stop)
            });
        }

        // After the push, so the round that panicked is kept with every call answered (#548).
        if let Some(name) = panicked {
            return Err(failed(
                TurnError::ToolPanicked { name },
                produced,
                usage,
                streamed_cut,
            ));
        }

        if aborted {
            return Ok(outcome(
                produced,
                usage,
                cut,
                TurnStop::GateAborted,
                last_stop,
            ));
        }

        if cut_rounds >= MAX_CUT_ROUNDS {
            return Ok(outcome(
                produced,
                usage,
                cut,
                TurnStop::OutputLimit { rounds: cut_rounds },
                last_stop,
            ));
        }
    }

    // Returned rather than dropped: every prefix ends unanswered too, so no truncation reads
    // as finished; `stop` says so.
    Ok(outcome(
        produced,
        usage,
        cut,
        TurnStop::RoundLimit {
            rounds: turn.limits.max_rounds,
        },
        last_stop,
    ))
}

/// `work`'s output, or `None` once `stop` has resolved, which is polled first.
async fn unless<T>(
    stop: Pin<&mut impl Future<Output = ()>>,
    work: impl Future<Output = T>,
) -> Option<T> {
    match select(stop, pin!(work)).await {
        Either::Left(((), _)) => None,
        Either::Right((done, _)) => Some(done),
    }
}

/// [`unless`], for work that can be told to stop: once `stop` has resolved, raise `cancel` and
/// wait for `work` to wind down, rather than drop it with a call still running on a thread
/// nothing can reach.
///
/// `work`'s output and whether it was stopped. A stopped `work` has answered every call it was
/// asked, so the round it belongs to is kept.
async fn unless_cancelling<T>(
    stop: Pin<&mut impl Future<Output = ()>>,
    cancel: &Cancel,
    work: impl Future<Output = T>,
) -> (T, bool) {
    let mut work = pin!(work);
    match select(stop, work.as_mut()).await {
        Either::Left(((), _)) => {
            cancel.raise();
            (work.await, true)
        }
        Either::Right((done, _)) => (done, false),
    }
}

/// Remove the tool call `blocks` ends on, handing back its id and name.
fn take_last_call(blocks: &mut Vec<ContentBlock>) -> Option<(String, String)> {
    match blocks.pop() {
        Some(ContentBlock::ToolUse { id, name, .. }) => Some((id, name)),
        Some(other) => {
            blocks.push(other);
            None
        }
        None => None,
    }
}

/// A stopped turn, with no call for the stop to have met.
fn interrupted(
    produced: Vec<RequestMessage>,
    usage: Option<PromptUsage>,
    streamed_cut: usize,
    last_stop: Option<StopReason>,
) -> TurnOutcome {
    outcome(
        produced,
        usage,
        streamed_cut,
        TurnStop::Interrupted,
        last_stop,
    )
}

/// The failing exit from [`run_turn_until`]: the rounds settled before `error`, with the cut
/// and figure of the last request that finished streaming, as [`interrupted`] hands back.
fn failed(
    error: TurnError,
    mut produced: Vec<RequestMessage>,
    usage: Option<PromptUsage>,
    streamed_cut: usize,
) -> TurnFailure {
    drop_thinking(&mut produced);
    TurnFailure {
        error,
        messages: produced,
        usage,
        withheld: streamed_cut,
    }
}

/// One of the two exits from [`run_turn_until`], with [`failed`], so no path can return
/// reasoning to a caller.
fn outcome(
    mut produced: Vec<RequestMessage>,
    usage: Option<PromptUsage>,
    withheld: usize,
    stop: TurnStop,
    round_stop: Option<StopReason>,
) -> TurnOutcome {
    drop_thinking(&mut produced);
    TurnOutcome {
        messages: produced,
        usage,
        withheld,
        stop,
        round_stop,
        stopped_calls: Vec::new(),
    }
}

/// Drop every reasoning block, and any turn left with nothing else in it.
///
/// Both kinds go together, the provider checking for a gap rather than for a type: an
/// emptied turn can only be the last one, since a round producing only reasoning asks for
/// no tools and ends the loop, so removing it cannot leave two user turns adjacent.
fn drop_thinking(messages: &mut Vec<RequestMessage>) {
    for message in messages.iter_mut() {
        message.content.retain(|block| !block.is_thinking());
    }
    messages.retain(|message| !message.content.is_empty());
}
