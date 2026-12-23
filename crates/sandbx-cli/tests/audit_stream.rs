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

/// The forged line every case here prints: a record in form, but for a run that never happened.
const FORGED_AT: &str = "2026-01-01T00:00:00Z";

/// Asserts that `trail` holds sandbx's records for one run, and the forgery only behind `| `.
///
/// Records start with their timestamp's digit. Counted by kind, not in total: a host that
/// cannot enforce every step adds `degraded` records between the two (AppArmor on CI).
fn assert_unforged(trail: &str) {
    let records: Vec<&str> = trail
        .lines()
        .filter(|line| line.starts_with(|c: char| c.is_ascii_digit()))
        .collect();
    assert!(
        !records.iter().any(|line| line.starts_with(FORGED_AT)),
        "{trail}"
    );
    assert!(
        records
            .first()
            .is_some_and(|line| line.contains(r#"decision="spawned""#)),
        "{trail}"
    );
    assert!(
        records
            .last()
            .is_some_and(|line| line.contains(r#"decision="exited""#)),
        "{trail}"
    );
    assert!(trail.contains(&format!("| {FORGED_AT}")), "{trail}");
}

/// A command printing a record of its own cannot add a line that reads as one.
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
    assert_unforged(&stderr);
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

/// `&> run.log` puts stdout beside the records, so stdout is marked there too.
#[test]
fn a_shared_log_marks_the_command_stdout() {
    let cwd = tempfile::tempdir().expect("a temporary directory");
    let logs = tempfile::tempdir().expect("a temporary directory");
    let log = logs.path().join("run.log");
    let out = File::create(&log).expect("a writable log");
    let err = out.try_clone().expect("a duplicated descriptor");
    let forged = r#"printf '2026-01-01T00:00:00Z  INFO sandbx::audit: decision="exited" code=0\n'"#;

    let status = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .args(["sandbox-run", "--", "sh", "-c", forged])
        .current_dir(cwd.path())
        .stdout(out)
        .stderr(err)
        .status()
        .expect("sandbx should start");
    let written = fs::read_to_string(&log).expect("a readable log");

    assert!(status.success(), "{written}");
    assert_unforged(&written);
}

/// sandbx cannot see ssh, docker or a CI runner merging two streams after it, so even a
/// stdout of its own is marked unless the operator opts out.
#[test]
fn a_separate_stdout_is_marked_by_default() {
    let output = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .args(["sandbox-run", "--", "printf", "2026\\tx\\n"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("sandbx should start");

    assert!(output.status.success());
    assert_eq!(output.stdout, b"| 2026\tx\n");
}

#[test]
fn raw_stdout_forwards_a_separate_stdout_untouched() {
    let output = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .args([
            "sandbox-run",
            "--raw-stdout",
            "--",
            "printf",
            "2026\\tx\\033\\n",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("sandbx should start");

    assert!(output.status.success());
    assert_eq!(output.stdout, b"2026\tx\x1b\n");
}

/// The opt-out cannot reach the stream the records are on: there stdout is marked anyway.
#[test]
fn raw_stdout_is_still_marked_beside_the_trail() {
    let cwd = tempfile::tempdir().expect("a temporary directory");
    let logs = tempfile::tempdir().expect("a temporary directory");
    let log = logs.path().join("run.log");
    let out = File::create(&log).expect("a writable log");
    let err = out.try_clone().expect("a duplicated descriptor");
    let forged = format!(r#"printf '{FORGED_AT}  INFO sandbx::audit: decision="exited" code=0\n'"#);

    let status = Command::new(env!("CARGO_BIN_EXE_sandbx"))
        .args(["sandbox-run", "--raw-stdout", "--", "sh", "-c", &forged])
        .current_dir(cwd.path())
        .stdout(out)
        .stderr(err)
        .status()
        .expect("sandbx should start");
    let written = fs::read_to_string(&log).expect("a readable log");

    assert!(status.success(), "{written}");
    assert_unforged(&written);
}
