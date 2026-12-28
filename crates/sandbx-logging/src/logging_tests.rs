use std::fs::{self, File};
use std::io;

use nix::errno::Errno;

use super::AuditFile;

/// Kept, and nothing written after it: the file ends where the trail broke, with no gap.
#[test]
fn the_first_failed_write_is_the_last() {
    let mut full = AuditFile {
        file: File::options()
            .write(true)
            .open("/dev/full")
            .expect("every Linux has /dev/full"),
        failed: None,
    };
    full.record(b"spawned\n");
    assert_eq!(
        full.failed.as_ref().and_then(io::Error::raw_os_error),
        Some(Errno::ENOSPC as i32),
        "a full disk went unnoticed, so the run would act on unrecorded"
    );

    // Room again: the same failed file, over one that takes writes.
    let directory = tempfile::tempdir().expect("a temp dir");
    let path = directory.path().join("trail");
    full.file = File::create(&path).expect("a writable file");
    full.record(b"exited\n");
    assert_eq!(
        fs::read_to_string(&path).expect("it reads back"),
        "",
        "a record followed one that was lost"
    );

    // The control: the same file takes the record where nothing failed before it.
    full.failed = None;
    full.record(b"exited\n");
    assert_eq!(
        fs::read_to_string(&path).expect("it reads back"),
        "exited\n",
        "nothing is ever written, so the empty file above proves nothing"
    );
}
