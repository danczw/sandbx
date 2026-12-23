//! What can reach the stream the audit trail is written on, end to end.
//!
//! Spawned rather than called: the trail is only on stderr once `main` installs the
//! subscriber, and stderr is a descriptor of the real process (#551).
// `Command::new` here spawns sandbx itself, never a command that bypasses it; the
// workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::process::Command;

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
