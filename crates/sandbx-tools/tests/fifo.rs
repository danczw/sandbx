//! `read`, `write` and `edit` against a FIFO inside a granted root (#544).
//!
//! A FIFO with no peer blocks a blocking `open(2)`, and a stop waits on a `write` or
//! `edit`, so each tool must refuse one at once. Each test runs the tool off-thread with a
//! deadline, so a regression fails here instead of hanging the suite.
// `mkfifo` is spawned to build a fixture: std cannot create a named pipe. Not code
// escaping the sandbox, which is what the ban on `Command::new` exists to stop.
#![allow(clippy::disallowed_methods)]

use sandbx_core::{SandboxPolicy, VettedPath};
use sandbx_tools::{BuiltinTool, ExecutionContext, ToolError, ToolOutput};
use serde_json::{Value, json};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;
use std::{fs, thread};

/// A named pipe at `root/pipe`, asserted to be one so a refusal is not a missing file's.
fn fifo_in(root: &Path) -> PathBuf {
    let fifo = root.join("pipe");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo should run");
    assert!(status.success(), "mkfifo exited {status}");
    assert!(
        fs::metadata(&fifo)
            .expect("the FIFO just made")
            .file_type()
            .is_fifo(),
        "the fixture is not a FIFO, so a refusal proves nothing about one"
    );
    fifo
}

/// Run `tool` with read and write on `root`, giving it five seconds to answer.
fn run_promptly(tool: BuiltinTool, root: &Path, input: Value) -> Result<ToolOutput, ToolError> {
    let ctx = ExecutionContext::new(
        SandboxPolicy::default()
            .allow_read(VettedPath::vet(root).expect("a temp dir to pin"))
            .allow_write(VettedPath::vet(root).expect("a temp dir to pin")),
    );
    let (sent, answer) = mpsc::channel();
    thread::spawn(move || {
        let _ = sent.send(tool.execute(input, &ctx));
    });
    answer
        .recv_timeout(Duration::from_secs(5))
        .expect("the tool blocked: a FIFO with no peer must refuse at once")
}

/// `Failed` and not `Denied`: the grant covers the path, and the model's move is to name a
/// file, not to ask for a grant. The detail names the type, so it knows which.
fn assert_refused_as_not_a_file(label: &str, outcome: Result<ToolOutput, ToolError>) {
    match outcome {
        Err(ToolError::Failed { detail, .. }) => assert!(
            detail.contains("not a regular file"),
            "{label} failed for another reason: {detail}"
        ),
        other => panic!("{label} of a FIFO must fail by type, got {other:?}"),
    }
}

#[test]
fn read_refuses_a_fifo_at_once() {
    let root = tempfile::tempdir().unwrap();
    let fifo = fifo_in(root.path());

    let outcome = run_promptly(BuiltinTool::Read, root.path(), json!({ "path": fifo }));

    assert_refused_as_not_a_file("read", outcome);
}

#[test]
fn write_refuses_a_fifo_at_once() {
    let root = tempfile::tempdir().unwrap();
    let fifo = fifo_in(root.path());

    let outcome = run_promptly(
        BuiltinTool::Write,
        root.path(),
        json!({ "path": fifo, "content": "x" }),
    );

    assert_refused_as_not_a_file("write", outcome);
}

#[test]
fn edit_refuses_a_fifo_at_once() {
    let root = tempfile::tempdir().unwrap();
    let fifo = fifo_in(root.path());

    let outcome = run_promptly(
        BuiltinTool::Edit,
        root.path(),
        json!({ "path": fifo, "old": "a", "new": "b" }),
    );

    assert_refused_as_not_a_file("edit", outcome);
}
