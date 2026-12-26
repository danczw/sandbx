//! The tool side of a round: what is offered, and what comes back.
//!
//! The crate's only `spawn_blocking` site. Tools are synchronous, so the sync/async
//! boundary lives here rather than spread through seven tool bodies.

use futures_util::future::{Either, select};
use sandbx_approval::{ApprovalDecision, CallGate, Outcome, Settled, ToolCall};
use sandbx_prompt::{ContentBlock, ToolDefinition};
use sandbx_tools::{BuiltinTool, ExecutionContext, RiskLevel, ToolError, ToolOutput};
use std::pin::pin;
use std::time::Duration;
use tokio::task::{JoinError, JoinHandle};

use crate::{CallFate, StoppedCall};

/// Ask `gate`, then run and answer every tool call in `blocks`, in the order the model asked.
///
/// Consecutive read-only calls run together; a `write`, `edit` or `bash` runs alone, after
/// the batch before it has settled. No writer is ever in flight beside another call, so two
/// calls touching one path have no ordering to specify (#242). Every call in a batch is put
/// to the gate before any of them is spawned, so nothing is running while the gate decides.
/// Results and settlings follow the order asked, never the order finished.
///
/// `BuiltinTool::execute` may sit in a `write`, a directory walk or a 90-second command,
/// which on a current-thread runtime would freeze every other task — hence
/// `spawn_blocking`, whose uncancellability `run_turn` documents. A stop abandons a
/// read-only call there and still waits for a `write` or `edit`.
/// Every call that was put to the gate, or refused above it, reports to
/// [`CallGate::settled`], a panicking one as errored. A call behind a stop, or not yet
/// started at a panic, is answered as not run and reports nothing: it never reached the
/// gate, so there is no verdict for the account to close.
///
/// A cancelled `ctx` ends the loop early, and so does a panic once its batch has settled,
/// the read-only calls already running beside it included. Every call still gets a
/// result, so the round stays legal to store: a call behind the stop says it did not run,
/// and one that settled once the token was raised says its output was withheld, whatever it
/// returned. Only `run_turn_until` holds the token.
///
/// `execute` runs an allowed call: [`BuiltinTool::execute`], except in this module's tests,
/// which stand in a call that stays in flight until released: no real tool can be held
/// running on demand, and the stop and batching rules above are only visible while a call
/// is running.
pub(crate) async fn answer_calls<G, E>(
    blocks: &[ContentBlock],
    ctx: &ExecutionContext,
    offered: &[BuiltinTool],
    gate: &mut G,
    execute: E,
) -> Answers
where
    G: CallGate,
    E: Execute,
{
    let mut results = Vec::new();
    let mut stopped_calls = Vec::new();
    // Set by the first `Abort`: the gate can no longer decide, so a later call isn't a
    // later decision to ask for, nor one an earlier blanket approval still covers.
    let mut aborted: Option<String> = None;
    let mut panicked: Option<String> = None;
    let mut batch: Vec<Decided<'_>> = Vec::new();

    for block in blocks {
        // Nothing behind a stopped call is asked about or run.
        if ctx.cancelled() {
            break;
        }

        let ContentBlock::ToolUse { id, name, input } = block else {
            continue;
        };

        let Some(tool) = BuiltinTool::from_name(name) else {
            // Lookup is exact by design: a miss is a prompt or schema bug, not a near-miss
            // to normalise. Nothing runs; the model is told which name.
            batch.push(Decided {
                id,
                name,
                input,
                verdict: Verdict::Unknown,
            });
            continue;
        };

        if !offered.contains(&tool) {
            // `from_name` resolves against every built-in, so resolving alone would hand the
            // gate a call the caller never offered — which an allow-all gate then runs.
            batch.push(Decided {
                id,
                name,
                input,
                verdict: Verdict::NotOffered(tool),
            });
            continue;
        }

        let alone = tool.risk() != RiskLevel::ReadOnly;
        if alone {
            panicked = run(
                &mut batch,
                ctx,
                gate,
                &mut results,
                &mut stopped_calls,
                &execute,
            )
            .await;
            // The loop's own check ran before those reads; a stop during them is caught here.
            if panicked.is_some() || ctx.cancelled() {
                break;
            }
        }

        // Before `spawn_blocking`, never racing it: a `write` or `edit` cannot be cancelled,
        // so a late decision would not stop the call it refused (#26).
        let verdict = match &aborted {
            Some(reason) => ApprovalDecision::Deny {
                reason: reason.clone(),
            },
            None => gate.approve(ToolCall { tool, id, input }),
        };

        // Exhaustive rather than `if let`, so a fourth verdict is a compile error, not approval.
        let verdict = match verdict {
            ApprovalDecision::Allow => Verdict::Run(tool),
            ApprovalDecision::Deny { reason } => Verdict::Denied(tool, reason),
            // Answered, not skipped: a `tool_use` with no `tool_result` is a transcript no
            // provider takes back, and this one is stored and resumed.
            ApprovalDecision::Abort { reason } => {
                aborted = Some(reason.clone());
                Verdict::Denied(tool, reason)
            }
        };
        batch.push(Decided {
            id,
            name,
            input,
            verdict,
        });

        if alone {
            panicked = run(
                &mut batch,
                ctx,
                gate,
                &mut results,
                &mut stopped_calls,
                &execute,
            )
            .await;
            if panicked.is_some() {
                break;
            }
        }
    }
    if panicked.is_none() {
        panicked = run(
            &mut batch,
            ctx,
            gate,
            &mut results,
            &mut stopped_calls,
            &execute,
        )
        .await;
    }

    // A stop or a panic ends the loop above early. Answered here, in the order asked,
    // because a `tool_use` with no `tool_result` is a transcript no provider takes back,
    // and the round is stored and resumed.
    // By position and not by id: each call leaves exactly one result, in order, so the
    // unanswered are the suffix.
    let behind: Vec<&String> = blocks
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ToolUse { id, .. } => Some(id),
            _ => None,
        })
        .skip(results.len())
        .collect();
    let not_run = if panicked.is_some() {
        NOT_RUN_AFTER_PANIC
    } else {
        NOT_RUN
    };
    results.extend(
        behind
            .into_iter()
            .map(|id| refused(id, not_run.to_string())),
    );

    Answers {
        results,
        aborted: aborted.is_some(),
        panicked,
        stopped_calls,
    }
}

/// What [`answer_calls`] runs an allowed call with. `Clone` because each call moves its own
/// copy onto a blocking thread.
pub(crate) trait Execute:
    Fn(&BuiltinTool, serde_json::Value, &ExecutionContext) -> Result<ToolOutput, ToolError>
    + Clone
    + Send
    + 'static
{
}

impl<E> Execute for E where
    E: Fn(&BuiltinTool, serde_json::Value, &ExecutionContext) -> Result<ToolOutput, ToolError>
        + Clone
        + Send
        + 'static
{
}

/// A `tool_use` block and what was decided about it, waiting for its batch to run.
struct Decided<'a> {
    id: &'a str,
    name: &'a str,
    input: &'a serde_json::Value,
    verdict: Verdict,
}

enum Verdict {
    Unknown,
    NotOffered(BuiltinTool),
    /// The gate's reason, or the abort's for a call behind it.
    Denied(BuiltinTool, String),
    Run(BuiltinTool),
}

/// Run `batch`, then answer and settle each of its calls in the order asked, emptying it.
/// The name of the first call that panicked before any stop, which ends the turn.
async fn run<G: CallGate, E: Execute>(
    batch: &mut Vec<Decided<'_>>,
    ctx: &ExecutionContext,
    gate: &mut G,
    results: &mut Vec<ContentBlock>,
    stopped_calls: &mut Vec<StoppedCall>,
    execute: &E,
) -> Option<String> {
    // Every call spawned before the first is awaited, which is all that makes them overlap.
    // Not spawned once the token is raised: the call is answered as cancelled, unstarted.
    let running: Vec<_> = batch
        .iter()
        .map(|decided| match decided.verdict {
            Verdict::Run(tool) if !ctx.cancelled() => {
                // Cloned because `spawn_blocking` needs `'static`, once per call since the
                // closure consumes it; an `Arc` would only pay off past a few path lists.
                let (arguments, context) = (decided.input.clone(), ctx.clone());
                let execute = execute.clone();
                Some(tokio::task::spawn_blocking(move || {
                    execute(&tool, arguments, &context)
                }))
            }
            _ => None,
        })
        .collect();

    // Returned once the rest of the batch is settled: each was put to the gate and owes it a
    // settling, the panicking call too.
    let mut panicked = None;

    for (decided, running) in batch.drain(..).zip(running) {
        let Decided {
            id,
            name,
            input,
            verdict,
        } = decided;
        let settle = |tool, outcome| Settled {
            name,
            id,
            tool,
            input,
            outcome,
        };

        let tool = match verdict {
            Verdict::Unknown => {
                gate.settled(settle(None, Outcome::Unknown));
                results.push(refused(id, format!("unknown tool: {name}")));
                continue;
            }
            Verdict::NotOffered(tool) => {
                gate.settled(settle(Some(tool), Outcome::NotOffered));
                results.push(refused(id, format!("tool not offered this turn: {name}")));
                continue;
            }
            Verdict::Denied(tool, reason) => {
                gate.settled(settle(Some(tool), Outcome::Denied { reason: &reason }));
                results.push(refused(id, reason));
                continue;
            }
            Verdict::Run(tool) => tool,
        };

        let spawned = running.is_some();
        // Exhaustive on risk, so a fourth level must pick a side.
        let joined = match (running, tool.risk()) {
            (None, _) => None,
            (Some(mut running), RiskLevel::ReadOnly) => unless_stopped(&mut running, ctx).await,
            (Some(running), RiskLevel::Writes | RiskLevel::Executes) => Some(running.await),
        };
        let abandoned = joined.is_none();
        let (outcome, panic) = finished(name, joined);
        // A panic after the stop ends nothing the stop has not already ended.
        if panic && !ctx.cancelled() {
            panicked.get_or_insert_with(|| name.to_string());
        }

        // Read after the join, never before the spawn: a call that finished a moment before
        // the stop is withheld too, which errs toward saying less of what the operator stopped.
        let fate = ctx.cancelled().then_some(match &outcome {
            _ if abandoned => CallFate::Abandoned,
            Ok(_) => CallFate::Finished,
            Err(ToolError::Cancelled { .. }) => CallFate::Cut,
            Err(_) => CallFate::Failed,
        });
        // A call never spawned has nothing for the stop to have done to it.
        if let Some(fate) = fate
            && spawned
        {
            stopped_calls.push(StoppedCall { tool, fate });
        }

        gate.settled(settle(
            Some(tool),
            match &outcome {
                Ok(_) => Outcome::Ran,
                Err(error) => Outcome::Errored(error),
            },
        ));
        results.push(match (fate, outcome) {
            (Some(fate), _) => refused(id, told(fate).to_string()),
            (None, Ok(output)) => ContentBlock::ToolResult {
                tool_use_id: id.to_string(),
                content: output.into_content(),
                is_error: None,
            },
            (None, Err(error)) => refused(id, error.to_string()),
        });
    }

    panicked
}

/// A joined call's result, and whether it panicked. `None` is a read-only call a stop
/// abandoned on its blocking thread, its result never read.
///
/// A panic is answered and not propagated: the calls before it in this round have landed,
/// and a round dropped for one panic would leave a resume knowing nothing of them (#548).
fn finished(
    name: &str,
    joined: Option<Result<Result<ToolOutput, ToolError>, JoinError>>,
) -> (Result<ToolOutput, ToolError>, bool) {
    match joined {
        Some(Ok(outcome)) => (outcome, false),
        Some(Err(_)) => (
            Err(ToolError::Failed {
                subject: name.to_string(),
                detail: "the tool panicked".to_string(),
            }),
            true,
        ),
        // Safe to abandon only because it is read-only: abandoning a `write` is what the
        // gate's position ahead of the spawn exists to rule out.
        None => (
            Err(ToolError::Cancelled {
                subject: name.to_string(),
            }),
            false,
        ),
    }
}

/// How often a running read-only call is checked for a stop.
///
/// A poll and not a wake-up because [`Cancel`](sandbx_tools::Cancel) is a polled flag by
/// design. Bounds how long a stop waits on a call that cannot finish.
const STOP_POLL: Duration = Duration::from_millis(50);

/// `call`'s result, or `None` once `ctx` is cancelled while it is still running.
///
/// `call` is borrowed and so left running, not aborted: nothing can interrupt a blocking
/// thread, only stop waiting for it.
async fn unless_stopped<T>(
    call: &mut JoinHandle<T>,
    ctx: &ExecutionContext,
) -> Option<Result<T, JoinError>> {
    loop {
        // Checked before the first sleep: a batch's later calls are reached after the stop,
        // and a poll each would add up.
        if ctx.cancelled() && !call.is_finished() {
            return None;
        }
        if let Either::Left((joined, _)) =
            select(&mut *call, pin!(tokio::time::sleep(STOP_POLL))).await
        {
            return Some(joined);
        }
    }
}

/// One round's answers, and whether the gate ended the turn giving them.
pub(crate) struct Answers {
    /// One `tool_result` per `tool_use` block, in the order the model asked.
    pub(crate) results: Vec<ContentBlock>,

    /// Whether an [`ApprovalDecision::Abort`] stopped the round, so no later round runs.
    pub(crate) aborted: bool,

    /// The tool that panicked before any stop, which ends the turn as
    /// [`TurnError::ToolPanicked`](crate::TurnError::ToolPanicked).
    pub(crate) panicked: Option<String>,

    /// See [`TurnOutcome::stopped_calls`](crate::TurnOutcome::stopped_calls).
    pub(crate) stopped_calls: Vec<StoppedCall>,
}

/// A call the reply's output limit cut, never put to the gate or run.
const CUT_AT_OUTPUT_LIMIT: &str = "not run: the reply reached its output limit before this \
                                   call was complete; do the work in smaller steps. For a long \
                                   file, `write` the first part and extend it with `edit`: a \
                                   second `write` replaces the whole file";

// What a stopped round stores in place of a call's own result. Fixed text and never a
// path, a command or a tool's output: a resume sends these to the provider, and the
// operator stopped before reading any of it.

/// A call behind the one the stop landed on, never put to the gate or run.
const NOT_RUN: &str = "not run: the turn was stopped";

/// A call behind one that panicked, never put to the gate or run.
const NOT_RUN_AFTER_PANIC: &str = "not run: a call before it in this round panicked";

/// A call the stop killed or abandoned before it finished. Says it may have changed
/// something, because a `bash` killed halfway recorded as plainly cancelled would be rerun
/// on top of what it had done.
const CANCELLED: &str = "cancelled: the turn was stopped before it finished; anything it \
                         had already done may remain";

/// A call that finished once the stop was raised. Says its effect stands, because a `write`
/// that landed and was recorded as not run would be done again.
const FINISHED_AFTER_STOP: &str = "was running when the turn was stopped; it finished, its \
                                   effect stands, its output was withheld";

/// A call that failed once the stop was raised. Claims no effect either way: a failed
/// `write` changed nothing, a timed-out `bash` may have.
const ERRORED_AFTER_STOP: &str = "was running when the turn was stopped; it did not succeed, \
                                  and its error was withheld";

/// What a resume is told of a call the stop found unsettled.
fn told(fate: CallFate) -> &'static str {
    match fate {
        CallFate::Cut | CallFate::Abandoned => CANCELLED,
        CallFate::Finished => FINISHED_AFTER_STOP,
        CallFate::Failed => ERRORED_AFTER_STOP,
    }
}

/// The answer to a call the output limit cut, which never reaches [`answer_calls`].
pub(crate) fn cut_short(id: &str) -> ContentBlock {
    refused(id, CUT_AT_OUTPUT_LIMIT.to_string())
}

fn refused(id: &str, content: String) -> ContentBlock {
    ContentBlock::ToolResult {
        tool_use_id: id.to_string(),
        content,
        is_error: Some(true),
    }
}

/// Bridge a built-in into the shape a provider request wants.
///
/// No table of its own: all three fields come from one `SPEC` per tool in `sandbx-tools`,
/// beside the behaviour they describe.
pub(crate) fn definition(tool: BuiltinTool) -> ToolDefinition {
    ToolDefinition {
        name: tool.name().to_string(),
        description: tool.description().to_string(),
        schema: tool.input_schema(),
    }
}

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
