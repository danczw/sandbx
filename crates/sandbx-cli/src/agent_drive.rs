//! One turn's lifecycle, from opening the session to saving it, for both front ends.
//!
//! `agent-run` and `tui` differ in where a turn is shown and whether it can be stopped,
//! not in what runs or in what order; [`Front`] is the whole of the difference. One copy
//! is what keeps the vet-then-pin window in [`run`] closed: two copies kept it closed only
//! while they agreed.

use std::env;

use sandbx_anthropic::AnthropicClient;
use sandbx_approval::{CallGate, Settled};
use sandbx_event::AgentEvent;
use sandbx_prompt::{Prompt, Thinking};
use sandbx_provider::{EventStream, ProviderError};
use sandbx_session_bridge::Conversation;
use sandbx_session_message::TurnStop as StoredStop;
use sandbx_tools::{BuiltinTool, ExecutionContext};
use sandbx_tui_input::Stopped;
use sandbx_turn::{Turn, TurnError, TurnOutcome, TurnStop, run_turn_until};

use super::ending::{self, Ending, INCOMPLETE, NO_CONSENT, Unfinished};
use super::prompt::Notes;
use super::{AgentRun, orientation, wrapup};
use crate::AgentError;

/// Where a turn is shown, and how it can be stopped: everything that differs between
/// `agent-run`'s lines and `tui`'s screen.
pub(super) trait Front: Notes {
    /// The turn's three seams, borrowed together for one request loop: where each event
    /// goes, the gate every call is put to, and the stop it is raced against.
    ///
    /// Called once per turn: `agent-run`'s gate takes the terminal it asks on, and a second
    /// one would allow every argv-approved call unasked. `allowed` is the driver's to pass,
    /// so one `--allow-tool` cannot be read twice.
    fn split<'a>(
        &'a mut self,
        allowed: Option<&'a [BuiltinTool]>,
    ) -> (
        impl FnMut(&AgentEvent),
        impl CallGate,
        impl Future<Output = Stopped>,
    );

    /// The wrap-up round's seams, the turn having run out after `rounds`: where each event
    /// goes, where a refused call is reported, and the stop. A sink and not a gate, that
    /// round's gate being `wrapup`'s and allowing nothing.
    fn wrap_up(
        &mut self,
        rounds: usize,
    ) -> (
        impl FnMut(&AgentEvent),
        impl FnMut(Settled<'_>),
        impl Future<Output = Stopped>,
    );

    /// The turn ended, and `said` accounts for how.
    fn close(&mut self, said: &[String]);

    /// The turn failed with `error`, which the caller returns.
    fn failed(&mut self, error: &TurnError);

    /// Hand back whatever is still held, and the code the run exits with.
    ///
    /// # Errors
    ///
    /// `code`'s own, or one the front met showing the turn.
    fn give_back(self, code: Result<i32, AgentError>) -> Result<i32, AgentError>;
}

/// Open `args`' session, vet and pin its policy, connect, start the front, and drive the
/// turn.
///
/// # Errors
///
/// [`AgentError::Policy`] and [`AgentError::Provider`] before any request, as
/// [`AgentRun::execute`] lists them, `start`'s own, and [`drive`]'s.
pub(super) async fn run<F: Front>(
    args: &AgentRun,
    prompt: String,
    start: impl FnOnce() -> Result<F, AgentError>,
) -> Result<i32, AgentError> {
    // Ahead of the policy, and that placement is the whole point. The context needs a
    // session — it is what `rooted_access` names — and nothing may sit between
    // `args.policy()?`, which *vets* each granted root, and the context, which *pins* it:
    // that window is time an attacker has to swap a root and force the run onto by-path
    // resolution for good. This call's `eprintln!` can block outright on a stderr nobody
    // drains, so it is the one that could not stay in the middle.
    //
    // The cost, taken deliberately: a refused policy below leaves a header-only transcript
    // nothing deletes. A stray directory against a window in the sandbox's TOCTOU guarantee
    // (`guide-sandboxing.md`, *Known gaps*).
    let conversation = Conversation::open(args.session(), prompt, &|name| env::var_os(name))?;

    let policy = args.policy()?;
    // Read off once: a second `args.policy()?` re-reads `getcwd`, and a cwd that moved
    // meanwhile would name the model a root the sandbox did not grant.
    let system = orientation::system_prompt(&policy, args.allow_tool.as_deref(), args.system());
    // Vetted above, pinned here, adjacent on purpose. `system_prompt` between them re-vets
    // each granted path, but that is a bounded number of lookups on operator-named paths,
    // nothing that blocks and no model-chosen input. What may not come between is anything
    // an attacker can stall, hence the session above.
    let ctx = match conversation.id() {
        Some(id) => ExecutionContext::for_session(policy, id.to_string()),
        None => ExecutionContext::new(policy),
    };

    // After the policy, so a refused policy never reads the credential.
    let client = AnthropicClient::new(sandbx_auth::api_key()?)?;

    // Last: `tui`'s screen covers stderr, which nothing above may write to unseen.
    let front = start()?;

    drive(
        args,
        |request| client.stream_chat(request),
        &ctx,
        system,
        front,
        conversation,
    )
    .await
}

/// Run one turn of `conversation` against `open`, shown on `front`, and record it.
///
/// The opener is an argument so a test can drive a canned turn and read back the request:
/// the only way to check either without a key.
pub(super) async fn drive<F: Front>(
    args: &AgentRun,
    mut open: impl AsyncFnMut(Prompt) -> Result<EventStream, ProviderError>,
    ctx: &ExecutionContext,
    system: Option<String>,
    mut front: F,
    conversation: Conversation,
) -> Result<i32, AgentError> {
    let allowed = args.allow_tool.as_deref();
    let turn = Turn {
        model: args.model().to_owned(),
        max_output_tokens: args.max_tokens(),
        system,
        tools: &BuiltinTool::ALL,
        tool_choice: None, // The model's to make.
        thinking: args.show_thinking.then_some(Thinking::Visible),
        history: conversation.history(),
        limits: args.limits(),
        // Last measured by the resumed conversation; `None`/`0` without one.
        observed: conversation.observed(),
        withheld: conversation.withheld(),
    };

    // Inside the loop rather than raced against it, so the rounds before the stop come
    // back to be stored, and the call it stood on settles before the turn returns (#26).
    let mut seen = None;
    let first = {
        let (observe, gate, stop) = front.split(allowed);
        run_turn_until(&mut open, turn.clone(), ctx, observe, gate, async {
            seen = Some(stop.await);
        })
        .await
    };

    let ended = match first {
        Err(error) => Err(error),
        Ok(first) => Ok(match first.stop {
            TurnStop::Interrupted => {
                let stopped = seen.expect("only the stop resolves the turn it interrupts");
                (first, stop(stopped, false))
            }
            TurnStop::RoundLimit { rounds } if !args.no_wrap_up => {
                // A stop of its own and not the first round's: the turn before it has
                // finished, so a stop here costs the wrap-up's prose and nothing else.
                let wrapped = {
                    let (observe, settle, stop) = front.wrap_up(rounds);
                    tokio::select! {
                        wrapped = wrapup::run(&mut open, ctx, turn, &first, observe, settle) => {
                            Ok(wrapped)
                        }
                        stopped = stop => Err(stopped),
                    }
                };
                match wrapped {
                    Ok(wrapped) => {
                        let (outcome, unfinished) = wrapped.finish(first, rounds, &mut front);
                        let ending = ending::of(&outcome, Some(unfinished));
                        (outcome, ending)
                    }
                    Err(stopped) => {
                        let ending = stopped_wrapping(stopped, &first, rounds);
                        (first, ending)
                    }
                }
            }
            TurnStop::RoundLimit { rounds } => {
                let ending = ending::of(&first, Some(Unfinished::CutShort(rounds)));
                (first, ending)
            }
            // A lost gate skips the wrap-up with no flag to ask: that round is exactly the
            // request there is no longer anyone to have asked for (#218).
            TurnStop::Answered | TurnStop::GateAborted => {
                let ending = ending::of(&first, None);
                (first, ending)
            }
        }),
    };

    let code = match ended {
        Err(failure) => {
            front.failed(&failure.error);
            // Saved once a round's calls were answered, so a resume knows what they did
            // (#548); its rounds end on those answers, as a capped turn's do. Not before: a
            // prompt persisted alone makes the next resume send two user turns in a row.
            if !failure.messages.is_empty()
                && let Err(unsaved) = args.save(
                    conversation,
                    &failure.messages,
                    failure.usage,
                    failure.withheld,
                    StoredStop::Failed,
                    &mut front,
                )
            {
                // The turn's own error is the one returned, the failure being what ended it.
                front.note(&format!("sandbx: {}", crate::error_line(&unsaved)));
            }
            Err(failure.error.into())
        }
        Ok((outcome, Ending { code, said, stored })) => {
            front.close(&said);
            args.save(
                conversation,
                &outcome.messages,
                outcome.usage,
                outcome.withheld,
                stored,
                &mut front,
            )
            .map(|()| code)
        }
    };

    // Whatever the save did: a store that refused the turn must still leave `tui`'s
    // transcript and trail, the answer being on the screen and nowhere else.
    front.give_back(code)
}

/// How a stop is stored, a hangup apart from a keypress for [`stop`]'s reason.
fn stored(stopped: Stopped) -> StoredStop {
    match stopped {
        Stopped::Pressed => StoredStop::Interrupted,
        Stopped::Gone => StoredStop::HungUp,
    }
}

/// The code a stop exits with, and its line. `wrapping` is whether it found the turn in
/// its wrap-up round, which keeps every round before it, where any other stop loses the
/// round it lands in if the model was still writing it.
///
/// A hangup has its own line and not the interrupt's: the operator did not stop this turn,
/// and telling them they did is the one reading of a hangup that is certainly wrong (#264).
/// It exits 3 and not 2, the code a lost gate already takes: a turn nobody could see is one
/// nobody watched, and that is not the recoverable stop an interrupt is.
fn stop(stopped: Stopped, wrapping: bool) -> Ending {
    let (code, how) = match stopped {
        Stopped::Pressed => (INCOMPLETE, "sandbx: interrupted"),
        Stopped::Gone => (
            NO_CONSENT,
            "sandbx: the terminal went away, so the turn stopped where it stood",
        ),
    };
    // Not "stored": nothing is without `--session`, and `save` has not run yet. No tool
    // call to name in the wrap-up round, its gate letting none run.
    let what = if wrapping {
        format!(
            "{how} in the wrap-up round. What it wrote is lost; under `--session`, the turn \
             before it is kept as the cap left it"
        )
    } else {
        format!(
            "{how}. Under `--session` the rounds it finished are kept, and the one it stopped \
             in is kept if it was running tools and is lost if the model was still writing. A \
             `bash` command already running is killed, and a call that only reads is left \
             running and not waited for; a `write` or `edit` already running finishes first, \
             and what it did stays (#26)"
        )
    };

    Ending {
        code,
        said: vec![what],
        stored: stored(stopped),
    }
}

/// A turn that ran out after `rounds` and was stopped in its wrap-up round, as the cap left
/// it: the stop's line, then the cap's own, as the same turn stored under `--no-wrap-up` has
/// them. The stop's code stands: the cap's is 2, and a hangup's 3 must not be lowered by it.
fn stopped_wrapping(stopped: Stopped, first: &TurnOutcome, rounds: usize) -> Ending {
    let Ending { code, mut said, .. } = stop(stopped, true);
    let capped = ending::of(first, Some(Unfinished::CutShort(rounds)));
    said.extend(capped.said);

    Ending {
        code,
        said,
        stored: capped.stored,
    }
}

#[cfg(test)]
#[path = "agent_drive_tests.rs"]
pub(super) mod tests;
