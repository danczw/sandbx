//! What a finished turn exits with, the lines that say why, and how it is stored.
//!
//! One function for both front ends, so `agent-run` and `tui` cannot give one turn two
//! codes, a stop by key or hangup included.

use sandbx_event::StopReason;
use sandbx_session_message::TurnStop as StoredStop;
use sandbx_tui_input::Stopped;
use sandbx_turn::{CallFate, StoppedCall, TurnOutcome, TurnStop};

use super::prompt::APPROVE_CALL;

/// The exit code for an answer a bound cut short.
///
/// Neither success nor failure: stdout holds the text that arrived before the bound, and
/// nothing at all when the model opened with a tool call. Stderr names the bound.
pub(super) const INCOMPLETE: i32 = 2;

/// The exit code for a run whose operator could no longer be asked.
///
/// Not [`INCOMPLETE`], which means a bound the operator chose cut the turn short, and not
/// a failure: the turn ended on purpose and its work is stored. A caller branching on the
/// status has to be able to tell the three apart (#218).
pub(super) const NO_CONSENT: i32 = 3;

/// How a turn out of rounds ended, which no event reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unfinished {
    /// Nothing reached stdout after the cap, so it holds only what arrived before it.
    CutShort(usize),

    /// A tool-less round answered from what the turn had already found.
    Summarised(usize),

    /// A tool-less round wrote to stdout and then did not answer, so what *it* wrote is
    /// neither an answer nor stored, unlike the turn before it. Streamed, so it cannot be
    /// taken back.
    Discarded(usize),
}

/// What [`of`] makes of a finished turn.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Ending {
    pub(super) code: i32,
    /// Every line accounting for `code`, in the order they are written. Not `account`:
    /// CodeQL's `rust/cleartext-logging` reads that name as a credential and flags every
    /// assert that prints this list (#461). Rename back once it stops matching.
    pub(super) said: Vec<String>,
    /// How the transcript records the turn's end.
    pub(super) stored: StoredStop,
}

/// The code a finished turn exits with, every line accounting for it, and how it is
/// stored.
///
/// `stopped` is who stopped the turn, or its wrap-up round where `outcome` is out of rounds;
/// `unfinished` is what became of a turn out of rounds, `None` for any other. A list and
/// not a line, because two bounds can cut one turn: `--max-rounds` ends the turn and
/// `--max-tokens` ends a round inside it. Every cap exits [`INCOMPLETE`], the tool work
/// having been cut off whatever prose followed it.
///
/// Exhaustive on the stop with no `_` arm, so a new way to end fails to compile here rather
/// than exiting 0.
pub(super) fn of(
    outcome: &TurnOutcome,
    stopped: Option<Stopped>,
    unfinished: Option<Unfinished>,
) -> Ending {
    let mut said = Vec::new();

    // Ahead of the cap's own line, which follows as the same turn has it under
    // `--no-wrap-up`: the turn is stored as the cap left it.
    let wrapping = match (outcome.stop, stopped) {
        (TurnStop::RoundLimit { .. }, Some(by)) => {
            let (code, how) = who(by);
            // Not "stored": nothing is without `--session`, and `save` has not run yet. No
            // call to name, that round's gate letting none run.
            said.push(format!(
                "{how} in the wrap-up round. What it wrote is lost; under `--session`, the \
                 turn before it is kept as the cap left it"
            ));
            Some(code)
        }
        (TurnStop::RoundLimit { .. }, None)
        | (
            TurnStop::Answered
            | TurnStop::OutputLimit { .. }
            | TurnStop::GateAborted
            | TurnStop::Interrupted,
            _,
        ) => None,
    };

    let code = match (outcome.stop, unfinished) {
        // Ahead of the bounds: one turn can hit `--max-rounds` and lose its operator, and
        // only the second is unrecoverable. A `GateAborted` outcome holds its messages and
        // usage like an answered one, so nothing but the code tells a caller (#218).
        (TurnStop::GateAborted, _) => {
            said.push(format!(
                "sandbx: `{APPROVE_CALL}` could no longer ask on this terminal, so the turn \
                 stopped where it was asked; that call and every call behind it were \
                 refused, nothing after them ran, and no further request was sent"
            ));
            NO_CONSENT
        }
        (TurnStop::Interrupted, _) => {
            let (code, how) = who(stopped.unwrap_or(UNNAMED));
            let mut line = format!(
                "{how}. Under `--session` the rounds it finished are kept, and the one it \
                 stopped in is kept if it was running tools and is lost if the model was \
                 still writing"
            );
            for became in fates(&outcome.stopped_calls) {
                line.push_str(". ");
                line.push_str(&became);
            }
            said.push(line);
            code
        }
        (TurnStop::OutputLimit { rounds }, _) => {
            said.push(format!(
                "sandbx: `--max-tokens` cut a tool call short in {} in a row, so the turn ends \
                 without an answer and none of those calls ran; raising it would let a longer \
                 call through",
                counted(rounds)
            ));
            INCOMPLETE
        }
        (TurnStop::Answered | TurnStop::RoundLimit { .. }, Some(Unfinished::Summarised(n))) => {
            said.push(format!(
                "sandbx: the answer above summarises what {} of tool calls found; raising \
                 `--max-rounds` would let the turn go further",
                counted(n)
            ));
            INCOMPLETE
        }
        (TurnStop::Answered | TurnStop::RoundLimit { .. }, Some(Unfinished::Discarded(n))) => {
            // Left where it is rather than disowned quietly: it was paid for, and the
            // operator is the only one who can judge it.
            said.push(format!(
                "sandbx: out of rounds after {}; nothing above is an answer, and what the \
                 wrap-up round wrote is not stored. Raising `--max-rounds` would let the \
                 turn go further",
                counted(n)
            ));
            INCOMPLETE
        }
        (TurnStop::Answered | TurnStop::RoundLimit { .. }, Some(Unfinished::CutShort(n)))
        | (TurnStop::RoundLimit { rounds: n }, None) => {
            said.push(format!(
                "sandbx: out of rounds after {}, so the answer ends on tool work; raising \
                 `--max-rounds` would let the turn go further",
                counted(n)
            ));
            INCOMPLETE
        }
        (TurnStop::Answered, None) => 0,
    };
    // The stop's code stands: the cap's 2 must not lower a hangup's 3.
    let code = wrapping.unwrap_or(code);

    // Off the outcome's round, not the stream's: on `Discarded` that is the first turn's,
    // the wrap-up round's text not being an answer. Whatever the stop was: the round
    // carrying the reply can be cut on its own, which must not exit 0. But not of a turn
    // stopped mid-way: there it can be an earlier round's, and no answer was cut. Nor of one
    // the limit itself ended, whose line has named it.
    let code = if outcome.round_stop == Some(StopReason::MaxTokens)
        && !matches!(
            outcome.stop,
            TurnStop::Interrupted | TurnStop::OutputLimit { .. }
        ) {
        said.push(
            "sandbx: the answer stops at `--max-tokens`, mid-sentence and not at the \
             model's own end of turn"
                .to_string(),
        );
        // Never over a code already chosen, the cut being the recoverable one.
        if code == 0 { INCOMPLETE } else { code }
    } else {
        code
    };

    Ending {
        code,
        said,
        stored: stored(outcome.stop, stopped, unfinished),
    }
}

/// Who stopped an interrupted turn nobody is named for. Never reached by `drive`, whose stop
/// is the only thing that interrupts one.
const UNNAMED: Stopped = Stopped::Pressed;

/// The code a stop exits with, and how its line opens.
///
/// A hangup has its own line and not the interrupt's: the operator did not stop this turn,
/// and telling them they did is the one reading of a hangup that is certainly wrong (#264).
/// It exits 3 and not 2, the code a lost gate already takes: a turn nobody could see is one
/// nobody watched, and that is not the recoverable stop an interrupt is.
fn who(stopped: Stopped) -> (i32, &'static str) {
    match stopped {
        Stopped::Pressed => (INCOMPLETE, "sandbx: interrupted"),
        Stopped::Gone => (
            NO_CONSENT,
            "sandbx: the terminal went away, so the turn stopped where it stood",
        ),
    }
}

/// A sentence per fate `calls` met, naming the tools that met it. None states which tool meets
/// which fate, `sandbx-turn` alone deciding that.
fn fates(calls: &[StoppedCall]) -> Vec<String> {
    let mut met: Vec<(CallFate, Vec<(&str, usize)>)> = Vec::new();
    for call in calls {
        let at = met
            .iter()
            .position(|(fate, _)| *fate == call.fate)
            .unwrap_or_else(|| {
                met.push((call.fate, Vec::new()));
                met.len() - 1
            });
        let tools = &mut met[at].1;
        match tools.iter_mut().find(|(name, _)| *name == call.tool.name()) {
            Some((_, times)) => *times += 1,
            None => tools.push((call.tool.name(), 1)),
        }
    }

    met.into_iter()
        .map(|(fate, tools)| {
            let became = match fate {
                CallFate::Cut => "Cut off before finishing, and what it had done stays (#26)",
                CallFate::Abandoned => "Left running and not waited for",
                CallFate::Finished => {
                    "Finished, and what it did stays, with its output withheld (#26)"
                }
                CallFate::Failed => "Did not succeed, with its error withheld",
            };
            let tools: Vec<String> = tools
                .into_iter()
                .map(|(name, times)| match times {
                    1 => format!("`{name}`"),
                    n => format!("`{name}` ({n} calls)"),
                })
                .collect();
            format!("{became}: {}", tools.join(", "))
        })
        .collect()
}

/// How the transcript records a turn's end: `stop`, unless `unfinished` says the answer is
/// the wrap-up round's or `stopped` says the terminal went away, which `stop` cannot.
///
/// Exhaustive on all three, so a new kind of answer after the cap has to be given a stop
/// here rather than falling through to a whole turn. A turn the output limit ended is stored
/// as failed, that record already meaning rounds kept with every call answered. A stopped
/// wrap-up round is stored as the cap, the turn kept being the one before it.
fn stored(stop: TurnStop, stopped: Option<Stopped>, unfinished: Option<Unfinished>) -> StoredStop {
    match (stop, unfinished) {
        (TurnStop::Answered, Some(Unfinished::Summarised(_))) => StoredStop::Summarised,
        (TurnStop::Answered, None | Some(Unfinished::CutShort(_) | Unfinished::Discarded(_))) => {
            StoredStop::Answered
        }
        (TurnStop::RoundLimit { .. }, _) => StoredStop::RoundLimit,
        (TurnStop::OutputLimit { .. }, _) => StoredStop::Failed,
        (TurnStop::GateAborted, _) => StoredStop::GateAborted,
        (TurnStop::Interrupted, _) => match stopped.unwrap_or(UNNAMED) {
            Stopped::Pressed => StoredStop::Interrupted,
            Stopped::Gone => StoredStop::HungUp,
        },
    }
}

/// `rounds` with its noun, so a cap of one does not read as "1 rounds".
pub(super) fn counted(rounds: usize) -> String {
    match rounds {
        1 => "1 round".to_string(),
        n => format!("{n} rounds"),
    }
}

#[cfg(test)]
#[path = "agent_ending_tests.rs"]
pub(super) mod tests;
