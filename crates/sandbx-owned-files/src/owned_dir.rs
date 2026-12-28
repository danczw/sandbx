//! Opening what sandbx owns, and the one way a mode is read, which refuses a foreign
//! owner on the way.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use nix::unistd::UnlinkatFlags;

use crate::owned_file_error::OwnedFileError;

/// The mode a file is created with.
const FILE_OWNER_ONLY: u32 = 0o600;

/// The mode a directory is created with, and narrowed to.
const DIR_OWNER_ONLY: u32 = 0o700;

/// Every bit outside the owner's, which [`OwnedDir::create`] narrows a directory to shed.
///
/// Execute as well as read and write: a name in it can be guessed, a transcript's from
/// the clock, and execute alone lets somebody else traverse to it.
const DIR_SHARED_BITS: u32 = 0o077;

/// `O_NOFOLLOW`, so the leaf of a path opened here is never a symbolic link. The last
/// component only: a symlinked `~/.local/state` is the operator's business.
const NO_FOLLOW: OFlag = OFlag::O_NOFOLLOW;

/// A directory sandbx owns, held open once checked.
#[derive(Debug)]
pub struct OwnedDir {
    directory: File,
    path: PathBuf,
}

impl OwnedDir {
    /// Create it `0700` where it is missing, and narrow one that is wider.
    ///
    /// Narrowed as well as created, `DirBuilderExt::mode` being ignored for a directory
    /// that already exists.
    pub fn create(path: &Path) -> Result<Self, OwnedFileError> {
        let io = |source| OwnedFileError::Io {
            path: path.to_owned(),
            source,
        };
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_OWNER_ONLY)
            .create(path)
            .map_err(io)?;

        let owned = Self::open(path)?;
        if owned.mode()? & DIR_SHARED_BITS != 0 {
            // `fchmod` on the descriptor just checked, not `chmod` by path, so the
            // directory narrowed is the one checked.
            owned
                .directory
                .set_permissions(Permissions::from_mode(DIR_OWNER_ONLY))
                .map_err(io)?;
        }
        Ok(owned)
    }

    /// Open one that exists, leaving its mode for the caller to judge.
    ///
    /// No `O_DIRECTORY`: with `O_NOFOLLOW` the kernel reports a symlinked directory as
    /// `ENOTDIR`, as it does a plain file, and the two are worth telling apart.
    pub fn open(path: &Path) -> Result<Self, OwnedFileError> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(NO_FOLLOW.bits())
            .open(path)
            .map_err(|source| opening(path, source))?;
        mode_of(&directory, path)?;

        Ok(Self {
            directory,
            path: path.to_owned(),
        })
    }

    /// Open `name` in it, `0600` where `flags` create it.
    ///
    /// Neither the file's owner nor its mode is checked, so pass what this returns to
    /// [`mode_of`] before trusting a file that was already there.
    ///
    /// By descriptor, so a rename of the directory or an ancestor after the check cannot
    /// swap the one read (#317); `O_NOFOLLOW`, since a link's mode and owner are its
    /// target's. `O_CLOEXEC` by hand: `OpenOptions` sets it, `openat` does not, and
    /// without it the agent's commands inherit the file.
    pub fn file(&self, name: &str, flags: OFlag) -> Result<File, OwnedFileError> {
        let path = self.plain(name)?;
        let flags = flags | NO_FOLLOW | OFlag::O_CLOEXEC;
        let mode = Mode::from_bits_truncate(FILE_OWNER_ONLY);
        nix::fcntl::openat(&self.directory, name, flags, mode)
            .map(File::from)
            .map_err(|errno| opening(&path, errno.into()))
    }

    /// Remove the file `name` from it.
    ///
    /// By descriptor, as [`OwnedDir::file`] opens, so the file removed is in the directory
    /// that was checked. A link is removed and not followed.
    pub fn remove(&self, name: &str) -> Result<(), OwnedFileError> {
        let path = self.plain(name)?;
        nix::unistd::unlinkat(&self.directory, name, UnlinkatFlags::NoRemoveDir).map_err(|errno| {
            OwnedFileError::Io {
                path,
                source: errno.into(),
            }
        })
    }

    /// The path of `name` in it, refusing a `name` that is not a plain file name.
    ///
    /// The `*at` calls ignore the descriptor for an absolute path and follow a `..` out of
    /// it. A whole name is its own first component, which a path of several is not.
    fn plain(&self, name: &str) -> Result<PathBuf, OwnedFileError> {
        let path = self.path.join(name);
        if Path::new(name).components().next() != Some(Component::Normal(OsStr::new(name))) {
            let source = io::Error::new(ErrorKind::InvalidInput, "not a plain file name");
            return Err(OwnedFileError::Io { path, source });
        }
        Ok(path)
    }

    /// The name of everything in it but `.` and `..`, in no order.
    ///
    /// By descriptor, as [`OwnedDir::file`] opens, so what is listed is what was checked. `.`
    /// reopened and not the descriptor duplicated, a duplicate sharing one read position.
    pub fn names(&self) -> Result<Vec<OsString>, OwnedFileError> {
        let io = |errno: Errno| OwnedFileError::Io {
            path: self.path.clone(),
            source: errno.into(),
        };
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;

        Dir::openat(&self.directory, ".", flags, Mode::empty())
            .map_err(io)?
            .into_iter()
            .map(|entry| entry.map(|entry| OsStr::from_bytes(entry.file_name().to_bytes()).into()))
            .filter(|name| !matches!(name, Ok(name) if name == "." || name == ".."))
            .collect::<Result<_, _>>()
            .map_err(io)
    }

    /// Its permission bits, read from the descriptor held.
    pub fn mode(&self) -> Result<u32, OwnedFileError> {
        mode_of(&self.directory, &self.path)
    }
}

/// The permission bits of an open file, refusing one another user owns. `path` is for
/// errors.
///
/// Both uids must own it: files are created as the effective one, and under a setuid
/// launch, where they differ, either alone admits files the other owns (#318).
pub fn mode_of(file: &File, path: &Path) -> Result<u32, OwnedFileError> {
    let metadata = file.metadata().map_err(|source| OwnedFileError::Io {
        path: path.to_owned(),
        source,
    })?;
    let uid = metadata.uid();
    if uid != nix::unistd::geteuid().as_raw() || uid != nix::unistd::getuid().as_raw() {
        let path = path.to_owned();
        return Err(OwnedFileError::ForeignOwner { path, uid });
    }

    // Masked to the permission bits: the raw mode carries the file type too, which no
    // message should print as part of an octal mode.
    Ok(metadata.permissions().mode() & 0o7777)
}

/// Translate an open failure, naming a link that [`NO_FOLLOW`] refused.
///
/// By errno, not `ErrorKind::FilesystemLoop`, which is unstable. `ELOOP` from these
/// opens can only be the leaf, every component above it having been followed.
fn opening(path: &Path, source: io::Error) -> OwnedFileError {
    let path = path.to_owned();
    if source.raw_os_error() == Some(Errno::ELOOP as i32) {
        return OwnedFileError::Symlink { path };
    }

    OwnedFileError::Io { path, source }
}
