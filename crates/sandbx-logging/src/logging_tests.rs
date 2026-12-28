use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use nix::errno::Errno;

use super::{Audit, AuditFile, FILE, UNPOISONED, failure, writing};

/// Kept, and nothing written after it: the file ends where the trail broke, with no gap.
#[test]
fn the_first_failed_write_is_the_last() {
    let mut full = AuditFile::new(
        File::options()
            .write(true)
            .open("/dev/full")
            .expect("every Linux has /dev/full"),
    );
    full.record(b"spawned\n");
    assert_eq!(
        full.failed.get().and_then(io::Error::raw_os_error),
        Some(Errno::ENOSPC as i32),
        "a full disk went unnoticed, so the run would act on unrecorded"
    );

    // Room again: the same failed file, over one that takes writes.
    let directory = tempfile::tempdir().expect("a temp dir");
    let path = directory.path().join("trail");
    full.file = Mutex::new(File::create(&path).expect("a writable file"));
    full.record(b"exited\n");
    assert_eq!(
        fs::read_to_string(&path).expect("it reads back"),
        "",
        "a record followed one that was lost"
    );

    // The control: the same file takes the record where nothing failed before it.
    full.failed = OnceLock::new();
    full.record(b"exited\n");
    assert_eq!(
        fs::read_to_string(&path).expect("it reads back"),
        "exited\n",
        "nothing is ever written, so the empty file above proves nothing"
    );
}

/// `tui` asks on the thread that watches for ctrl-c, so an answer that waited for a stalled
/// filesystem would leave the run with no way to stop it.
#[test]
fn a_stalled_write_does_not_hold_up_the_question() {
    let (mut reader, writer) = io::pipe().expect("a pipe");
    let stalled = AuditFile::new(File::from(OwnedFd::from(writer)));
    *FILE.lock().expect(UNPOISONED) = Some(Arc::new(stalled));

    // More than a pipe takes with nobody reading: 1 MiB is the most an unprivileged one holds.
    let record = vec![b'x'; 2 << 20];
    let write = thread::spawn(move || Audit.write_all(&record));
    // A byte has arrived, so the write is under way, and it cannot finish.
    reader.read_exact(&mut [0]).expect("the write began");

    let (answer, answered) = mpsc::channel();
    thread::spawn(move || answer.send(failure()));
    assert_eq!(
        answered.recv_timeout(Duration::from_secs(5)),
        Ok(None),
        "the question waited for the write"
    );
    assert!(
        !write.is_finished(),
        "nothing stalled, so nothing was shown"
    );
    assert!(
        writing(),
        "a run ending here would not say what it leaves behind"
    );

    drop(reader);
    write
        .join()
        .expect("the writer does not panic")
        .expect("a failed write reports success");
    assert!(failure().is_some(), "the broken pipe went unnoticed");
    assert!(!writing(), "a write that ended still counts as under way");
}
