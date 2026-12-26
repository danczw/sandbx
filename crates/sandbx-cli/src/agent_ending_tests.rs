use super::{Ending, Unfinished, counted, of};
use sandbx_event::StopReason;
use sandbx_session_message::TurnStop as StoredStop;
use sandbx_tools::BuiltinTool;
use sandbx_tui_input::Stopped;
use sandbx_turn::{CallFate, StoppedCall, TurnOutcome, TurnStop};

/// A turn that stopped `stop`, whose last round stopped `round_stop`.
pub(crate) fn outcome(stop: TurnStop, round_stop: Option<StopReason>) -> TurnOutcome {
    TurnOutcome {
        messages: Vec::new(),
        usage: None,
        withheld: 0,
        stop,
        round_stop,
        stopped_calls: Vec::new(),
    }
}

/// Every way a finished turn reaches either front end, with the code as a literal: read
/// off the consts, this would only prove the module agrees with itself.
///
/// The `Answered`, `EndTurn` row is the vacuity check: it exits 0 with nothing said, so
/// each non-zero code below is its stop, its cap or its cut, and not the function.
#[test]
fn every_finished_turn_has_one_code_and_its_lines() {
    let capped = TurnStop::RoundLimit { rounds: 4 };
    let whole = || Some(StopReason::EndTurn);
    let cut = || Some(StopReason::MaxTokens);
    let cases = [
        // Neither bound.
        (
            TurnStop::Answered,
            None,
            None,
            whole(),
            0,
            0,
            StoredStop::Answered,
        ),
        // `--max-tokens` cut the round with the reply: `Answered` alone would exit 0.
        (
            TurnStop::Answered,
            None,
            None,
            cut(),
            2,
            1,
            StoredStop::Answered,
        ),
        // `--max-rounds`, wrap-up skipped or not attempted.
        (capped, None, None, None, 2, 1, StoredStop::RoundLimit),
        (
            capped,
            None,
            Some(Unfinished::CutShort(4)),
            None,
            2,
            1,
            StoredStop::RoundLimit,
        ),
        // Both bounds, both named.
        (capped, None, None, cut(), 2, 2, StoredStop::RoundLimit),
        // The wrap-up round answered: prose about cut-off work, not a finished turn (#232).
        (
            TurnStop::Answered,
            None,
            Some(Unfinished::Summarised(4)),
            whole(),
            2,
            1,
            StoredStop::Summarised,
        ),
        // A summary cut at `--max-tokens` reads as a whole one unless both are named.
        (
            TurnStop::Answered,
            None,
            Some(Unfinished::Summarised(4)),
            cut(),
            2,
            2,
            StoredStop::Summarised,
        ),
        (
            capped,
            None,
            Some(Unfinished::Discarded(4)),
            None,
            2,
            1,
            StoredStop::RoundLimit,
        ),
        // `--max-tokens` ended the turn itself: named once, not again as a cut answer.
        (
            TurnStop::OutputLimit { rounds: 3 },
            None,
            None,
            cut(),
            2,
            1,
            StoredStop::Failed,
        ),
        // A lost operator is not a bound, and only it is unrecoverable (#218).
        (
            TurnStop::GateAborted,
            None,
            None,
            None,
            3,
            1,
            StoredStop::GateAborted,
        ),
        // The cut adds its line and does not lower the code.
        (
            TurnStop::GateAborted,
            None,
            None,
            cut(),
            3,
            2,
            StoredStop::GateAborted,
        ),
        // A stop mid-turn, stored under who gave it. The cut may be an earlier round's, so
        // it is not named.
        (
            TurnStop::Interrupted,
            Some(Stopped::Pressed),
            None,
            None,
            2,
            1,
            StoredStop::Interrupted,
        ),
        (
            TurnStop::Interrupted,
            Some(Stopped::Gone),
            None,
            None,
            3,
            1,
            StoredStop::HungUp,
        ),
        (
            TurnStop::Interrupted,
            Some(Stopped::Pressed),
            None,
            cut(),
            2,
            1,
            StoredStop::Interrupted,
        ),
        // Nobody named: stopped is not answered.
        (
            TurnStop::Interrupted,
            None,
            None,
            None,
            2,
            1,
            StoredStop::Interrupted,
        ),
        // A stop in the wrap-up round: the stop's code, and the turn as the cap left it.
        (
            capped,
            Some(Stopped::Pressed),
            Some(Unfinished::CutShort(4)),
            None,
            2,
            2,
            StoredStop::RoundLimit,
        ),
        (
            capped,
            Some(Stopped::Gone),
            Some(Unfinished::CutShort(4)),
            None,
            3,
            2,
            StoredStop::RoundLimit,
        ),
        (
            capped,
            Some(Stopped::Gone),
            Some(Unfinished::CutShort(4)),
            cut(),
            3,
            3,
            StoredStop::RoundLimit,
        ),
    ];

    for (stop, stopped, unfinished, round_stop, code, lines, stored) in cases {
        let case = format!("{stop:?}, {stopped:?}, {unfinished:?}, {round_stop:?}");
        let Ending {
            code: got,
            said,
            stored: kept,
        } = of(&outcome(stop, round_stop), stopped, unfinished);

        assert_eq!(got, code, "{case}: {said:?}");
        assert_eq!(said.len(), lines, "{case}: {said:?}");
        assert_eq!(kept, stored, "{case}");
        assert!(
            said.iter().all(|line| line.starts_with("sandbx: ")),
            "{case}: {said:?}"
        );
    }
}

/// Three lines and not one: a summary must not read as a turn that ended on tool work,
/// nor a discarded wrap-up as either. Each names the flag that would have let it go on.
#[test]
fn each_way_out_of_rounds_has_its_own_line() {
    let capped = TurnStop::RoundLimit { rounds: 4 };
    let line = |stop, unfinished| {
        of(&outcome(stop, None), None, Some(unfinished))
            .said
            .remove(0)
    };

    let cut = line(capped, Unfinished::CutShort(4));
    let summarised = line(TurnStop::Answered, Unfinished::Summarised(4));
    let discarded = line(capped, Unfinished::Discarded(4));

    assert!(cut != summarised && summarised != discarded && cut != discarded);
    // The text before the cap ended on tool work, so it is no answer either: disowning only
    // the wrap-up's leaves it reading as one.
    assert!(
        discarded.contains("nothing above is an answer"),
        "{discarded}"
    );
    for said in [&cut, &summarised, &discarded] {
        assert!(said.contains("`--max-rounds`"), "{said}");
    }
    // `--no-wrap-up` reaches `tui` without a `CutShort`, and must read the same.
    assert_eq!(of(&outcome(capped, None), None, None).said, [cut]);
}

/// The turn's end before the round's cut, and the lost operator first of all: it is the
/// one a caller cannot find out any other way.
#[test]
fn the_turns_end_is_said_before_the_cut() {
    let cut = || Some(StopReason::MaxTokens);

    let Ending { said, .. } = of(&outcome(TurnStop::GateAborted, cut()), None, None);
    assert!(said[0].contains("could no longer ask"), "{said:?}");
    assert!(said[1].contains("`--max-tokens`"), "{said:?}");

    let capped = outcome(TurnStop::RoundLimit { rounds: 4 }, cut());
    let Ending { said, .. } = of(&capped, None, Some(Unfinished::CutShort(4)));
    assert!(said[0].contains("`--max-rounds`"), "{said:?}");
    assert!(said[1].contains("`--max-tokens`"), "{said:?}");
}

/// The stop's line says of each call what the turn reported, whatever tool it was: a `write`
/// reported as left running is said to be, the rule for which being the turn's alone.
#[test]
fn a_stopped_call_is_said_to_be_what_the_turn_reported() {
    let line = |calls: &[(BuiltinTool, CallFate)]| {
        let stopped = TurnOutcome {
            stopped_calls: calls
                .iter()
                .map(|&(tool, fate)| StoppedCall { tool, fate })
                .collect(),
            ..outcome(TurnStop::Interrupted, None)
        };
        of(&stopped, Some(Stopped::Pressed), None).said.remove(0)
    };
    let none = line(&[]);

    for (fate, said) in [
        (CallFate::Cut, "Cut off before finishing"),
        (CallFate::Abandoned, "Left running"),
        (CallFate::Finished, "Finished, and what it did stays"),
        (CallFate::Failed, "Did not succeed"),
    ] {
        assert!(!none.contains(said), "{fate:?}, with no call: {none}");
        for tool in [BuiltinTool::Bash, BuiltinTool::Write, BuiltinTool::Read] {
            let line = line(&[(tool, fate)]);
            assert!(
                line.contains(said) && line.ends_with(&format!(": `{}`", tool.name())),
                "{fate:?}: {line}"
            );
        }
    }

    let batch = line(&[
        (BuiltinTool::Read, CallFate::Abandoned),
        (BuiltinTool::Grep, CallFate::Cut),
        (BuiltinTool::Read, CallFate::Abandoned),
        (BuiltinTool::Ls, CallFate::Abandoned),
    ]);
    assert!(
        batch.contains("not waited for: `read` (2 calls), `ls`. Cut off"),
        "{batch}"
    );
    assert!(batch.ends_with(": `grep`"), "{batch}");
}

#[test]
fn one_round_is_not_one_rounds() {
    assert_eq!(counted(1), "1 round");
    assert_eq!(counted(4), "4 rounds");
}
