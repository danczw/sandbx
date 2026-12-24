//! Why a file or directory sandbx owns could not be opened.
//!
//! No `From` impls, for the reason `sandbx-session-error` gives: a failure is paired with
//! the path it came from, which a blanket conversion would discard.

use std::path::PathBuf;
use std::{fmt, io};

/// Why a file or directory was refused, or could not be opened.
#[derive(Debug)]
pub enum OwnedFileError {
    /// A symbolic link: following one opens a file other than the one named.
    Symlink {
        /// The link that was refused.
        path: PathBuf,
    },

    /// It belongs to another user.
    ForeignOwner {
        /// What was refused.
        path: PathBuf,
        /// The uid that owns it.
        uid: u32,
    },

    /// An operation on it failed.
    Io {
        /// What was being opened, read or narrowed.
        path: PathBuf,
        /// The underlying failure.
        source: io::Error,
    },
}

impl fmt::Display for OwnedFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symlink { path } => write!(
                f,
                "refusing to use {}: it is a symbolic link, so what sandbx would check \
                 is not what it would read or write",
                path.display()
            ),
            Self::ForeignOwner { path, uid } => write!(
                f,
                "refusing to use {}: it belongs to uid {uid}, not to you",
                path.display()
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for OwnedFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Symlink { .. } | Self::ForeignOwner { .. } => None,
        }
    }
}
