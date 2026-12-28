//! What an owned directory refuses, and that what it hands back is what it checked.

use std::fs;
use std::fs::{File, Permissions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs as unix_fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use sandbx_owned_files::{OwnedDir, OwnedFileError, mode_of};
use tempfile::TempDir;

/// Who [`foreign`] gives files to, which it does only as root: `nobody`, on most systems.
const SOMEBODY_ELSE: u32 = 65534;

fn mode_at(path: &Path) -> u32 {
    fs::metadata(path)
        .expect("the path exists")
        .permissions()
        .mode()
        & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("the test owns the path");
}

/// A directory and a file in it that another user owns, and that user's uid.
///
/// Root's own where the suite runs as anybody else, since giving a file away takes root.
fn foreign(work: &TempDir) -> (PathBuf, PathBuf, u32) {
    if !nix::unistd::geteuid().is_root() {
        return (PathBuf::from("/etc"), PathBuf::from("/etc/passwd"), 0);
    }

    let directory = work.path().join("theirs");
    let file = directory.join("file");
    fs::create_dir(&directory).expect("a directory to give away");
    fs::write(&file, "theirs").expect("a file to give away");
    for path in [&file, &directory] {
        unix_fs::chown(path, Some(SOMEBODY_ELSE), None).expect("root may give a file away");
    }
    (directory, file, SOMEBODY_ELSE)
}

#[test]
fn a_missing_directory_is_created_owner_only() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("above").join("owned");

    let directory = OwnedDir::create(&path).unwrap();

    // Not `== 0o700`: the umask can clear an owner bit too, and only ever clears. The one
    // above as well, which nothing narrows afterwards.
    for made in [path.parent().unwrap(), &path] {
        assert_eq!(
            mode_at(made) & 0o077,
            0,
            "somebody else has a bit on {}",
            made.display()
        );
    }
    assert_eq!(
        directory.mode().unwrap(),
        mode_at(&path),
        "the mode reported is not the one on disk"
    );
}

#[test]
fn a_directory_that_already_existed_wide_is_narrowed() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    fs::create_dir(&path).unwrap();
    chmod(&path, 0o777);

    OwnedDir::create(&path).unwrap();

    assert_eq!(mode_at(&path), 0o700, "a directory made wide stayed wide");
}

/// Opening only reads the mode, so that a caller can refuse on it.
#[test]
fn opening_a_wide_directory_leaves_and_reports_it() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    fs::create_dir(&path).unwrap();
    chmod(&path, 0o757);

    let directory = OwnedDir::open(&path).unwrap();

    assert_eq!(
        directory.mode().unwrap(),
        0o757,
        "the wrong mode is reported"
    );
    assert_eq!(mode_at(&path), 0o757, "open changed the directory");
}

#[test]
fn a_missing_directory_is_not_found_when_opened() {
    let work = tempfile::tempdir().unwrap();

    let err = OwnedDir::open(&work.path().join("owned")).unwrap_err();

    assert!(
        matches!(&err, OwnedFileError::Io { source, .. } if source.kind() == ErrorKind::NotFound),
        "a caller tells an absent directory by its kind, got {err:?}"
    );
}

/// Following one, `create` would narrow whatever it points at.
#[test]
fn a_symlinked_directory_is_refused_not_narrowed() {
    let work = tempfile::tempdir().unwrap();
    let shared = work.path().join("shared");
    fs::create_dir(&shared).unwrap();
    chmod(&shared, 0o755);
    let link = work.path().join("owned");
    unix_fs::symlink(&shared, &link).unwrap();

    for (operation, result) in [
        ("open", OwnedDir::open(&link)),
        ("create", OwnedDir::create(&link)),
    ] {
        assert!(
            matches!(&result, Err(OwnedFileError::Symlink { path }) if *path == link),
            "{operation} followed the link: {result:?}"
        );
    }
    assert_eq!(mode_at(&shared), 0o755, "the link's target was narrowed");
}

#[test]
fn a_directory_another_user_owns_is_refused() {
    let work = tempfile::tempdir().unwrap();
    let (theirs, _, owner) = foreign(&work);
    let before = mode_at(&theirs);

    for (operation, result) in [
        ("open", OwnedDir::open(&theirs)),
        ("create", OwnedDir::create(&theirs)),
    ] {
        assert!(
            matches!(&result, Err(OwnedFileError::ForeignOwner { uid, .. }) if *uid == owner),
            "{operation} took uid {owner}'s directory: {result:?}"
        );
    }
    assert_eq!(
        mode_at(&theirs),
        before,
        "it was narrowed before the refusal"
    );
}

#[test]
fn a_file_another_user_owns_is_refused() {
    let work = tempfile::tempdir().unwrap();
    let (_, theirs, owner) = foreign(&work);
    let file = File::open(&theirs).unwrap();

    let result = mode_of(&file, &theirs);

    assert!(
        matches!(&result, Err(OwnedFileError::ForeignOwner { uid, .. }) if *uid == owner),
        "uid {owner}'s file passed as ours: {result:?}"
    );
}

#[test]
fn the_mode_of_a_file_is_its_permission_bits_alone() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("ours");
    fs::write(&path, "").unwrap();
    chmod(&path, 0o644);

    let mode = mode_of(&File::open(&path).unwrap(), &path).unwrap();

    assert_eq!(mode, 0o644, "the file type is not part of the mode printed");
}

/// The window #317 closed: the check passes, and somebody who can write the directory
/// above puts another in its place before the file is opened.
#[test]
fn a_directory_swapped_after_it_was_opened_is_not_read() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("file"), "checked").unwrap();
    let directory = OwnedDir::open(&path).unwrap();

    fs::rename(&path, work.path().join("aside")).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("file"), "planted").unwrap();

    let mut read = String::new();
    directory
        .file("file", OFlag::O_RDONLY)
        .unwrap()
        .read_to_string(&mut read)
        .unwrap();
    assert_eq!(
        read, "checked",
        "the file came from the directory swapped in"
    );
}

/// The same window for the listing, which twice over must also start from the top.
#[test]
fn a_directory_swapped_after_it_was_opened_is_not_listed() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("checked"), "").unwrap();
    let directory = OwnedDir::open(&path).unwrap();

    fs::rename(&path, work.path().join("aside")).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("planted"), "").unwrap();

    for pass in ["first", "second"] {
        assert_eq!(
            directory.names().unwrap(),
            ["checked"],
            "the {pass} listing is not of the directory that was checked"
        );
    }
}

#[test]
fn a_symlinked_file_is_refused() {
    let work = tempfile::tempdir().unwrap();
    let target = work.path().join("target");
    fs::write(&target, "").unwrap();
    let path = work.path().join("owned");
    let directory = OwnedDir::create(&path).unwrap();
    unix_fs::symlink(&target, path.join("link")).unwrap();

    let result = directory.file("link", OFlag::O_RDONLY);

    assert!(
        matches!(&result, Err(OwnedFileError::Symlink { path: named }) if *named == path.join("link")),
        "the link was followed: {result:?}"
    );
}

#[test]
fn a_created_file_is_owner_only() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    let directory = OwnedDir::create(&path).unwrap();

    directory
        .file("new", OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL)
        .unwrap();

    assert_eq!(
        mode_at(&path.join("new")) & 0o077,
        0,
        "somebody else has a bit on it"
    );
}

/// Without it the agent's commands inherit the file, open, whatever its mode says.
#[test]
fn an_opened_file_is_not_inherited_by_commands() {
    let work = tempfile::tempdir().unwrap();
    let directory = OwnedDir::create(&work.path().join("owned")).unwrap();

    let file = directory
        .file("new", OFlag::O_WRONLY | OFlag::O_CREAT)
        .unwrap();

    let flags = FdFlag::from_bits_retain(fcntl(&file, FcntlArg::F_GETFD).unwrap());
    assert!(
        flags.contains(FdFlag::FD_CLOEXEC),
        "openat does not set it by itself, got {flags:?}"
    );
}

/// `openat` ignores the descriptor for an absolute path and follows a `..` out of it, so
/// either would open a file in a directory nothing checked.
#[test]
fn a_name_that_leaves_the_directory_is_refused() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    let directory = OwnedDir::create(&path).unwrap();
    fs::create_dir(path.join("within")).unwrap();
    for planted in [
        path.join("within/file"),
        path.join("file"),
        work.path().join("file"),
    ] {
        fs::write(planted, "").unwrap();
    }
    let absolute = work.path().join("file");
    let absolute = absolute.to_str().unwrap();

    for name in [
        "",
        ".",
        "..",
        "../file",
        "within/file",
        "./file",
        "within/",
        absolute,
    ] {
        let result = directory.file(name, OFlag::O_RDONLY);
        assert!(
            matches!(&result, Err(OwnedFileError::Io { source, .. }) if source.kind() == ErrorKind::InvalidInput),
            "{name:?} is not a file name in the directory: {result:?}"
        );
    }
    // The positive, without which a `file` that refused every name would pass.
    directory.file("file", OFlag::O_RDONLY).unwrap();

    for name in ["", ".", "..", "../file", "within/file", "./file", absolute] {
        let result = directory.remove(name);
        assert!(
            matches!(&result, Err(OwnedFileError::Io { source, .. }) if source.kind() == ErrorKind::InvalidInput),
            "{name:?} was not refused a removal: {result:?}"
        );
    }
    for planted in [
        path.join("within/file"),
        path.join("file"),
        work.path().join("file"),
    ] {
        assert!(planted.exists(), "{} was removed", planted.display());
    }
}

#[test]
fn a_directory_swapped_after_it_was_opened_loses_no_file() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("owned");
    let aside = work.path().join("aside");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("file"), "checked").unwrap();
    let directory = OwnedDir::open(&path).unwrap();

    fs::rename(&path, &aside).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("file"), "planted").unwrap();

    directory.remove("file").unwrap();
    assert!(
        path.join("file").exists(),
        "the file removed was in the directory swapped in"
    );
    assert!(
        !aside.join("file").exists(),
        "the file in the directory that was checked is still there"
    );
}
