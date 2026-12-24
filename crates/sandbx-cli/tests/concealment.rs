//! That the `sandbx` binary conceals its own process, which `sandbx_core` only offers to do.
//!
//! `sandbx-helper`'s `concealment.rs` pins what the call does, through a probe that makes it.
//! Here the real binary runs, so what is pinned is that `main` makes it at all (#589).
// `Command::new` spawns sandbx itself and a `cat` that is handed nothing of the operator's;
// the workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

/// Stands in for the exported key, under the name sandbx reads it from.
const KEY_NAME: &str = "ANTHROPIC_API_KEY";

/// What [`KEY_NAME`] is set to.
const KEY_VALUE: &str = "a-stand-in-for-the-provider-key";

/// How long sandbx may take to conceal itself. Only a failing run spends it, so it is long
/// enough for a loaded machine.
const DEADLINE: Duration = Duration::from_secs(10);

/// A child waiting on its stdin, killed and reaped on drop so that a failed assertion
/// leaves no process behind.
struct Waiting(Child);

impl Waiting {
    /// Start `command` with the key in its environment and a stdin that stays open.
    fn start(command: &mut Command) -> Self {
        let child = command
            .env(KEY_NAME, KEY_VALUE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the child should start");
        Self(child)
    }

    /// Its environment, as another process of the same user reads it.
    fn environ(&self) -> io::Result<Vec<u8>> {
        fs::read(format!("/proc/{}/environ", self.0.id()))
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// #192: a `--allow-read /proc` grant must not reach the key the harness was handed in its
/// environment.
#[test]
fn the_binary_hides_its_environment_from_its_parent() {
    // Asked of a `cat`, not of sandbx's own first read: sandbx may have concealed itself by
    // then, which looks the same as a host that hides every child.
    let mut cat = Waiting::start(&mut Command::new("cat"));
    // A line there and back first: `spawn` returns before the kernel has recorded where the
    // new program's environment lies, and a read that early is empty.
    let mut stdin = cat.0.stdin.as_ref().expect("stdin was piped");
    writeln!(stdin, "running").expect("cat should take a line");
    let mut echoed = String::new();
    BufReader::new(cat.0.stdout.take().expect("stdout was piped"))
        .read_line(&mut echoed)
        .expect("cat should give the line back");
    assert_eq!(echoed, "running\n", "cat never got as far as running");

    match cat.environ() {
        Ok(read) => assert!(
            String::from_utf8_lossy(&read).contains(&format!("{KEY_NAME}={KEY_VALUE}")),
            "a child's environment did not carry the key, so a refused read proves nothing"
        ),
        Err(error) => {
            assert_eq!(
                error.kind(),
                ErrorKind::PermissionDenied,
                "a child's environment was unreadable for a reason other than a refusal"
            );
            eprintln!("skipped: this host hides a child's procfs entry from its parent already");
            return;
        }
    }

    let config = tempfile::tempdir().unwrap();
    let mut sandbx = Waiting::start(
        Command::new(env!("CARGO_BIN_EXE_sandbx"))
            .args(["auth", "login"])
            .env("XDG_CONFIG_HOME", config.path()),
    );

    let started = Instant::now();
    let refusal = loop {
        match sandbx.environ() {
            Err(error) => break error,
            Ok(_) => assert!(
                started.elapsed() < DEADLINE,
                "sandbx's environment was still readable after {DEADLINE:?}"
            ),
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        refusal.kind(),
        ErrorKind::PermissionDenied,
        "the read failed for a reason other than the kernel refusing it"
    );

    // The kernel refuses the entry of a process that has exited too. A login that now takes
    // its key and succeeds was alive, waiting for it, when the read was refused.
    let mut stdin = sandbx.0.stdin.take().expect("stdin was piped");
    let sent = stdin.write_all(b"sk-ant-test\n");
    drop(stdin);
    let mut said = String::new();
    let mut stderr = sandbx.0.stderr.take().expect("stderr was piped");
    stderr
        .read_to_string(&mut said)
        .expect("stderr should be text");
    let status = sandbx.0.wait().expect("sandbx should finish");
    assert!(
        sent.is_ok() && status.success(),
        "sandbx was not waiting for a key when the read was refused: {status}, {said}"
    );
}
