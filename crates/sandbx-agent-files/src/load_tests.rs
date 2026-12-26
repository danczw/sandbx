use std::os::unix::fs as unix_fs;
use std::path::PathBuf;

use sandbx_owned_files::OwnedFileError;

use super::open;
use crate::AgentFileError;

/// Here and not beside the other refusals: a directory of somebody else's is one the suite
/// cannot make, only name, and the public interface chooses its last component.
#[test]
fn a_directory_another_user_owns_is_refused() {
    let work = tempfile::tempdir().unwrap();
    let theirs = if nix::unistd::geteuid().is_root() {
        unix_fs::chown(work.path(), Some(65534), None).unwrap();
        work.path().to_owned()
    } else {
        PathBuf::from("/etc")
    };

    let error = open(&theirs).expect_err("somebody else's directory was opened");

    assert!(
        matches!(&error, AgentFileError::Owned(OwnedFileError::ForeignOwner { path, .. }) if *path == theirs),
        "got {error:?}"
    );
}
