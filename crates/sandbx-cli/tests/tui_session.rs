//! What a spawned run leaves in the session store, per subcommand.
//!
//! Spawned rather than called, because the store comes off the process's own environment. No
//! run here has a key, so each ends after its session was opened and before any request.
// `Command::new` here spawns sandbx itself, never a command that bypasses it; the
// workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::path::Path;
use std::process::Command;

use sandbx_pty_fixture::{Pty, pty};

/// How a run ends once its session and its policy were both accepted.
const NO_KEY: &str = "no API key";

/// `subcommand` with `flags`, on a terminal, which `tui` refuses to start without: its
/// stderr. `home` is where its state goes, and nowhere where there is none.
fn run(subcommand: &str, flags: &[&str], home: Option<&Path>) -> String {
    let project = tempfile::tempdir().expect("a project");
    // Apart from the project, whose default grant must not reach it.
    let config = tempfile::tempdir().expect("a config home");
    let Pty {
        master: _master,
        slave,
    } = pty();
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandbx"));
    command
        .arg(subcommand)
        .args(flags)
        .args(["--", "hello"])
        .current_dir(project.path())
        .env_remove("HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("ANTHROPIC_API_KEY")
        .env("XDG_CONFIG_HOME", config.path())
        .stdout(slave);
    if let Some(home) = home {
        command.env("HOME", home);
    }
    let output = command.output().expect("sandbx should start");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// How many transcripts are under `home`, `None` where no store was made.
fn transcripts(home: &Path) -> Option<usize> {
    let store = home.join(".local/state/sandbx/sessions");
    Some(fs::read_dir(store).ok()?.count())
}

#[test]
fn a_tui_run_that_stored_no_turn_leaves_no_transcript() {
    let home = tempfile::tempdir().expect("a home");

    let stderr = run("tui", &[], Some(home.path()));

    assert!(stderr.contains(NO_KEY), "{stderr}");
    assert!(
        stderr.contains("started") && stderr.contains("stored no turn, so it is removed"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("--session"),
        "a removed session was offered to resume: {stderr}"
    );
    assert_eq!(transcripts(home.path()), Some(0));
}

/// Its session is asked for by name, so an empty one stays, as it always has.
#[test]
fn an_agent_run_stores_only_under_the_flag() {
    let home = tempfile::tempdir().expect("a home");

    let stderr = run("agent-run", &[], Some(home.path()));
    assert!(stderr.contains(NO_KEY), "{stderr}");
    assert_eq!(transcripts(home.path()), None, "a store was made");

    let stderr = run("agent-run", &["--session"], Some(home.path()));
    assert!(stderr.contains("resume it with --session"), "{stderr}");
    assert_eq!(transcripts(home.path()), Some(1));
}

/// The one refusal the default adds, so it names the flag that lifts it.
#[test]
fn a_tui_run_with_nowhere_to_save_names_the_flag() {
    let stderr = run("tui", &[], None);
    assert!(
        stderr.contains("nowhere to keep sessions") && stderr.contains("--no-session"),
        "{stderr}"
    );

    let stderr = run("tui", &["--no-session"], None);
    assert!(!stderr.contains("nowhere to keep sessions"), "{stderr}");
}
