//! Where `tui` keeps its audit trail, and that a run with nowhere to keep it is refused.
//!
//! Spawned rather than called, because which stderr is a terminal is the process's own. No
//! run here has a key, so one that opened its file ends at [`NO_KEY`], before any request.
// `Command::new` here spawns sandbx itself, never a command that bypasses it; the
// workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sandbx_pty_fixture::{Pty, pty};

/// How a run ends once everything ahead of the credential was accepted.
const NO_KEY: &str = "no API key";

/// What a run exited with, and what it wrote to a stderr of either kind.
struct Ran {
    code: Option<i32>,
    stderr: String,
}

/// `tui` with its home at `home` and stdout on a terminal, stderr beside it where
/// `on_terminal` and on a pipe where not.
fn tui(home: &Path, on_terminal: bool) -> Ran {
    let project = tempfile::tempdir().expect("a project");
    let Pty { mut master, slave } = pty();
    let stderr = if on_terminal {
        Stdio::from(slave.try_clone().expect("a second handle"))
    } else {
        Stdio::piped()
    };
    // The command is a temporary, so no end of the terminal outlives the run but `master`.
    let output = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .args(["tui", "--", "hello"])
        .current_dir(project.path())
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("ANTHROPIC_API_KEY")
        .stdin(Stdio::null())
        .stdout(slave)
        .stderr(stderr)
        .output()
        .expect("sandbx should start");

    let mut said = output.stderr;
    // Ends in `EIO`, which is how a pty says its other side closed.
    let _ = master.read_to_end(&mut said);
    Ran {
        code: output.status.code(),
        stderr: String::from_utf8_lossy(&said).into_owned(),
    }
}

/// The audit files below `home`, none where there is no directory.
fn files(home: &Path) -> Vec<PathBuf> {
    fs::read_dir(home.join(".local/state/sandbx/audit"))
        .into_iter()
        .flatten()
        .map(|entry| entry.expect("a readable entry").path())
        .collect()
}

#[test]
fn only_a_terminal_stderr_gets_a_file() {
    let home = tempfile::tempdir().expect("a home");

    let Ran { stderr, .. } = tui(home.path(), false);
    assert!(stderr.contains(NO_KEY), "{stderr}");
    assert_eq!(
        files(home.path()),
        <[PathBuf; 0]>::default(),
        "a file was made beside a stderr that keeps the trail"
    );

    for runs in 1..=2 {
        let Ran { stderr, .. } = tui(home.path(), true);
        assert!(stderr.contains(NO_KEY), "{stderr}");
        assert_eq!(files(home.path()).len(), runs, "each run has its own file");
    }
}

/// A link is the shape that can be pointed inside a grant.
#[test]
fn a_file_that_cannot_be_opened_refuses_the_run() {
    let home = tempfile::tempdir().expect("a home");
    let elsewhere = tempfile::tempdir().expect("somewhere else");
    let state = home.path().join(".local/state/sandbx");
    fs::create_dir_all(&state).expect("a state directory");
    symlink(elsewhere.path(), state.join("audit")).expect("a link");

    let Ran { code, stderr } = tui(home.path(), true);

    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("opening the audit trail")
            && stderr.contains("symbolic link")
            && !stderr.contains(NO_KEY),
        "the run was not refused for its audit file, ahead of the credential: {stderr}"
    );
    assert_eq!(
        files(home.path()),
        <[PathBuf; 0]>::default(),
        "it was followed"
    );
    assert!(
        !state.join("sessions").exists(),
        "the refusal left behind a session no turn was stored in"
    );
}
