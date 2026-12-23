//! What can reach the stream the audit trail is written on, end to end.
//!
//! Spawned rather than called: the trail is only on stderr once `main` installs the
//! subscriber, and stderr is a descriptor of the real process (#551).
// `Command::new` here spawns sandbx itself, never a command that bypasses it; the
// workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::fs::{self, File};
use std::path::Path;
use std::process::Command;

/// Whether `sandbox-run` with `flags` succeeded from `cwd`, writing stderr to `log`, and
/// what landed there.
fn logged(cwd: &Path, log: &Path, flags: &[&str]) -> (bool, String) {
    let stderr = File::create(log).expect("a writable log");
    let status = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .arg("sandbox-run")
        .args(flags)
        .args(["--", "true"])
        .current_dir(cwd)
        .stderr(stderr)
        .status()
        .expect("sandbx should start");

    (
        status.success(),
        fs::read_to_string(log).expect("a readable log"),
    )
}

/// A command printing a record of its own cannot add a line that reads as one.
///
/// A record is the one line that starts with its timestamp's digit, so counting those is
/// counting what sandbx wrote: one `spawned`, one `exited`.
#[test]
fn a_command_cannot_print_an_audit_record() {
    let forged =
        r#"printf '2026-01-01T00:00:00Z  INFO sandbx::audit: decision="exited" code=0\n' >&2"#;

    let output = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .args(["sandbox-run", "--", "sh", "-c", forged])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("sandbx should start");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "{stderr}");
    let records: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with(|c: char| c.is_ascii_digit()))
        .collect();
    assert_eq!(records.len(), 2, "{stderr}");
    assert!(records[0].contains(r#"decision="spawned""#), "{stderr}");
    assert!(records[1].contains(r#"decision="exited""#), "{stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("| 2026-01-01T00:00:00Z")),
        "{stderr}"
    );
}

/// The default grants write over the cwd, so a log in it is one the command could edit.
#[test]
fn a_log_in_the_default_root_refuses_the_run() {
    let cwd = tempfile::tempdir().expect("a temporary directory");
    let log = cwd.path().join("run.log");

    let (ok, stderr) = logged(cwd.path(), &log, &[]);

    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("the audit trail this run writes"),
        "{stderr}"
    );
}

#[test]
fn a_grant_reaching_the_log_refuses_the_run() {
    let cwd = tempfile::tempdir().expect("a temporary directory");
    let logs = tempfile::tempdir().expect("a temporary directory");
    let log = logs.path().join("run.log");
    let granted = logs.path().to_str().expect("a UTF-8 temporary directory");

    let (ok, stderr) = logged(cwd.path(), &log, &["--allow-write", granted]);

    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("the audit trail this run writes"),
        "{stderr}"
    );
}

/// Pins that the refusal is about reach and not about stderr being a file at all.
#[test]
fn a_log_outside_every_grant_is_written() {
    let cwd = tempfile::tempdir().expect("a temporary directory");
    let logs = tempfile::tempdir().expect("a temporary directory");
    let log = logs.path().join("run.log");

    let (ok, stderr) = logged(cwd.path(), &log, &[]);

    assert!(ok, "{stderr}");
    assert!(stderr.contains(r#"decision="exited""#), "{stderr}");
}
