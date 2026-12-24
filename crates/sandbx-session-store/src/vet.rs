//! Which modes refuse a resume, and what a refusal by `sandbx-owned-files` becomes.
//!
//! That crate opens and checks the files; which mode bit refuses and which only reports
//! stays here, with the store that applies it.

use sandbx_owned_files::OwnedFileError;
use sandbx_session_error::SessionError;

/// The bits that let somebody else write, which refuse a resume.
///
/// Split from [`READABLE_BITS`], not shared with `sandbx-auth`'s `SHARED_BITS`: a leaked
/// credential rotates and a conversation does not; see
/// `context/adr-0012-on-disk-state-modes.md`.
pub(crate) const WRITABLE_BITS: u32 = 0o022;

/// The bits that let somebody else read, which resume and report. No resume reads the
/// execute bits (`0o011`).
pub(crate) const READABLE_BITS: u32 = 0o044;

/// The same failure as a [`SessionError`]. A function and not a `From`, which
/// `sandbx-session-error` rules out.
pub(crate) fn session_error(error: OwnedFileError) -> SessionError {
    match error {
        OwnedFileError::Symlink { path } => SessionError::Symlink { path },
        OwnedFileError::ForeignOwner { path, uid } => SessionError::ForeignOwner { path, uid },
        OwnedFileError::Io { path, source } => SessionError::Io { path, source },
    }
}
