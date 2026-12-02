//! Stands in for the harness: runs one sandboxed command through `SandboxedCommand` and waits
//! on it, so a test can SIGKILL this process mid-call. Test-only.
//!
//! The command writes the report once it runs, then the canary if still alive four seconds
//! later.

use sandbx_core::{SandboxPolicy, SandboxedCommand, VettedPath};
use std::env;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let [_, helper, dir, report, canary] = args.as_slice() else {
        eprintln!("usage: harness-probe <helper> <granted-dir> <report-path> <canary-path>");
        return ExitCode::FAILURE;
    };

    let Ok(dir) = VettedPath::vet(dir) else {
        eprintln!("HARNESS PROBE FAILED: could not vet {dir}");
        return ExitCode::FAILURE;
    };

    let policy = SandboxPolicy::default()
        .allow_system_executables()
        .allow_write(dir);

    // Timed, as `bash` is: the supervised path is the one an interactive harness takes.
    let result = SandboxedCommand::new("/bin/sh", policy)
        .arg("-c")
        .arg(format!(
            "echo started > {report}; sleep 4; echo alive > {canary}"
        ))
        .helper(helper)
        .timeout(Duration::from_secs(60))
        .output();

    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("HARNESS PROBE FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}
