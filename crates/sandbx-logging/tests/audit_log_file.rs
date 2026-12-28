//! The audit file end to end: the shipped subscriber, a real emit, and real stderr.
//!
//! `audit_log.rs` drives `subscriber(…)` over a closure writer, never `Audit`, and the unit
//! tests drive the file with no subscriber installed. This is the path `tui` runs.
//!
//! Its own binary, because `init` installs a process-global subscriber, and a re-exec of
//! it, because stderr has to be read from outside: libtest captures only the print macros.
// `Command::new` here spawns this test binary, never a command that bypasses the sandbox.
#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::{env, fs};

use sandbx_core::AuditEvent;

/// The directory the re-exec writes its file in, and what makes it the re-exec.
const DIRECTORY: &str = "SANDBX_TEST_AUDIT_FILE_DIRECTORY";

/// Each record goes to one place: stderr before `write_to`, the file after.
#[test]
fn a_record_goes_to_the_file_and_not_to_stderr() {
    if let Some(directory) = env::var_os(DIRECTORY) {
        return recorded(Path::new(&directory));
    }

    let state = tempfile::tempdir().expect("a temp dir");
    let directory = state.path().join("sandbx/audit");
    let output = Command::new(env::current_exe().expect("the test binary knows its path"))
        .args([
            "--nocapture",
            "--exact",
            "a_record_goes_to_the_file_and_not_to_stderr",
        ])
        .env(DIRECTORY, &directory)
        .output()
        .expect("the re-exec should start");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "the child failed: {stderr}");

    let files: Vec<_> = fs::read_dir(&directory)
        .expect("the directory was made")
        .map(|entry| entry.expect("a readable entry").path())
        .collect();
    let [file] = files.as_slice() else {
        panic!("one run left {files:?}, not one file");
    };
    let trail = fs::read_to_string(file).expect("the file reads back");

    assert!(
        stderr.contains("before-the-file") && !stderr.contains("after-the-file"),
        "stderr took the wrong records: {stderr}"
    );
    assert!(
        trail.contains("after-the-file") && !trail.contains("before-the-file"),
        "the file took the wrong records: {trail}"
    );
    assert_eq!(trail.lines().count(), 1, "one emit is one line: {trail}");

    for (path, mode) in [(directory.as_path(), 0o700), (file, 0o600)] {
        let found = fs::metadata(path)
            .expect("it is there")
            .permissions()
            .mode();
        assert_eq!(
            found & 0o7777,
            mode,
            "{} is open to somebody else",
            path.display()
        );
    }
}

/// The other half, run in the re-exec.
fn recorded(directory: &Path) {
    sandbx_logging::init().expect("the first install in a process should succeed");
    emit("before-the-file");
    sandbx_logging::write_to(directory).expect("the file opens");
    emit("after-the-file");
    assert_eq!(sandbx_logging::failure(), None, "a written trail failed");
}

/// From a blocking task, not from here: a tool emits on whichever thread `spawn_blocking`
/// gave it, and a subscriber scoped to the asking thread would see nothing at all, which is
/// why `init` is global and this test spends a process on it (`guide-testing.md`).
fn emit(subject: &'static str) {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime for one blocking task")
        .block_on(async {
            tokio::task::spawn_blocking(move || AuditEvent::allowed("ls", None, subject).emit())
                .await
                .expect("the blocking task should finish");
        });
}
