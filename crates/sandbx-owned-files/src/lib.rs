//! Files and directories only their own user may touch, checked on the descriptor that is
//! then used: no symbolic link as the last component, owned by whoever runs sandbx, and
//! not inherited by the commands it starts.
//!
//! Which permission bits refuse is the caller's to say, since a credential and a
//! transcript differ; see `context/adr-0012-on-disk-state-modes.md`. `sandbx-auth` stays
//! out on purpose, following a link to the credential file that this crate would refuse.
//!
//! `owned_dir` opens and checks, `owned_file_error` says what was refused. Spans and not
//! links: a crate `//!` may not link a private item.

mod owned_dir;
mod owned_file_error;

pub use owned_dir::{OwnedDir, mode_of};
pub use owned_file_error::OwnedFileError;
