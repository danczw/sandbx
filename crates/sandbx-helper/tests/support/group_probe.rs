//! Stands in for sandbx: runs a command that signals its own process group, then reports
//! whether this process lived to see it finish. Test-only.
//!
//! A process of its own because the signal lands on whatever group the command inherited,
//! which in-process would be the test runner's.

use sandbx_core::{SandboxPolicy, SandboxedCommand};
use std::env;
use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

/// Traps the signal so the command outlives its own group's share of it; `caught` shows the
/// signal was sent at all.
const SIGNAL_OWN_GROUP: &str = "trap 'echo caught' TERM; kill -TERM 0; echo after";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let [_, helper, path] = args.as_slice() else {
        eprintln!("usage: group-probe <helper> <timed|untimed>");
        return ExitCode::FAILURE;
    };

    let command = SandboxedCommand::new(
        "/bin/sh",
        SandboxPolicy::default().allow_system_executables(),
    )
    .arg("-c")
    .arg(SIGNAL_OWN_GROUP)
    .helper(helper);

    let command = match path.as_str() {
        "timed" => command.timeout(Duration::from_secs(30)),
        "untimed" => command,
        other => {
            eprintln!("unknown path {other:?}");
            return ExitCode::FAILURE;
        }
    };

    match command.output() {
        Ok(output) => {
            let _ = std::io::stdout().write_all(&output.stdout);
            // Timed, the signal kills stage 1 and not this process, so only the status shows it.
            eprintln!("status: {:?}", output.status);
            match output.status.success() {
                true => ExitCode::SUCCESS,
                false => ExitCode::FAILURE,
            }
        }
        Err(error) => {
            eprintln!("GROUP PROBE FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}
