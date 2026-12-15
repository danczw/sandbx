//! What can stop `auth`, or a key resolution on `agent-run`'s way to the provider.
//!
//! No `From` impls: most variants need a path a conversion cannot know, and the two
//! newtype variants that would not are constructed explicitly anyway.

use std::path::PathBuf;
use std::{fmt, io};

/// Appended to every [`AuthError`] about a missing credential, so refusals do not diverge.
const AUTH_ADVICE: &str = "run `sandbx auth login` or export ANTHROPIC_API_KEY";

/// Why no credential was resolved, stored or removed.
#[derive(Debug)]
pub enum AuthError {
    /// Neither source held a key.
    NoCredential {
        /// The file that was looked in, for the operator to act on.
        path: PathBuf,
    },

    /// Neither `XDG_CONFIG_HOME` nor `HOME` named an absolute directory.
    NoConfigHome,

    /// The credential file carries a group or other permission bit.
    Permissions {
        /// The file that was refused.
        path: PathBuf,
        /// The mode it carries.
        mode: u32,
    },

    /// The directory holding the credential file carries a group or other permission bit.
    DirPermissions {
        /// The directory that was refused.
        path: PathBuf,
        /// The mode it carries.
        mode: u32,
    },

    /// The credential file is not valid TOML.
    Malformed {
        /// The file that could not be parsed.
        path: PathBuf,
        /// One-based line the parse failed on, or 0 when the parser reported no position.
        line: usize,
    },

    /// The credential file's `anthropic` key is something other than a table.
    NotATable {
        /// The file holding it.
        path: PathBuf,
    },

    /// `login` or `logout` was pointed at a credential file that is a symlink.
    Symlink {
        /// The link.
        path: PathBuf,
    },

    /// `login` or `logout` was pointed at a credential file with more than one name.
    HardLinked {
        /// The name it was reached by.
        path: PathBuf,
        /// How many names it has.
        links: u64,
    },

    /// The credential file could not be read, written or removed.
    Io {
        /// What was being operated on.
        path: PathBuf,
        /// The underlying OS failure.
        source: io::Error,
    },

    /// The rendered file could not be built.
    Encode(toml::ser::Error),

    /// The key could not be read from stdin.
    Stdin(io::Error),

    /// `auth login` was asked to read a key from a terminal.
    TtyInput,

    /// Stdin held nothing but whitespace.
    BlankKey,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCredential { path } => write!(
                f,
                "no API key: {} does not hold one and ANTHROPIC_API_KEY is unset — {AUTH_ADVICE}",
                path.display()
            ),
            Self::NoConfigHome => write!(
                f,
                "no API key: neither XDG_CONFIG_HOME nor HOME names an absolute directory, \
                 so there is nowhere to keep one — {AUTH_ADVICE}"
            ),
            // The mode and not just the fact: seeing 644 is what tells an operator a umask
            // or a copy widened it rather than sandbx.
            Self::Permissions { path, mode } => write!(
                f,
                "refusing to read {} at mode {mode:o}: a credential readable by anyone but \
                 you is already disclosed — run `chmod 600 {}`",
                path.display(),
                path.display()
            ),
            Self::DirPermissions { path, mode } => write!(
                f,
                "refusing to read a credential from {} at mode {mode:o}: another user could \
                 replace the file in it — run `chmod 700 {}`",
                path.display(),
                path.display()
            ),
            Self::Malformed { path, line } => write!(
                f,
                "{} is not valid TOML at line {line} — the parser's own message is withheld \
                 because it quotes that line, which may hold the key; fix it by hand, or run \
                 `sandbx auth logout` to remove it",
                path.display()
            ),
            Self::NotATable { path } => write!(
                f,
                "{} has an `anthropic` entry that is not a table, so sandbx will not \
                 replace it — edit or remove it by hand",
                path.display()
            ),
            Self::Symlink { path } => write!(
                f,
                "refusing to rewrite or remove {}: it is a symlink, and sandbx changes only \
                 the file it names; edit the key where it points by hand, or replace the \
                 link with the file itself",
                path.display()
            ),
            Self::HardLinked { path, links } => write!(
                f,
                "refusing to rewrite or remove {}: it has {links} hard links, and the key \
                 would stay under the others; remove them by hand first",
                path.display()
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Encode(source) => write!(f, "building the credential file: {source}"),
            Self::Stdin(source) => write!(f, "reading the key from stdin: {source}"),
            Self::TtyInput => write!(
                f,
                "refusing to read a key from the terminal, which would echo it into your \
                 scrollback — pipe it instead: read -rs KEY && printf %s \"$KEY\" | \
                 sandbx auth login"
            ),
            Self::BlankKey => write!(f, "stdin held no key"),
        }
    }
}

impl std::error::Error for AuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoCredential { .. }
            | Self::NoConfigHome
            | Self::Permissions { .. }
            | Self::DirPermissions { .. }
            | Self::NotATable { .. }
            | Self::Symlink { .. }
            | Self::HardLinked { .. }
            | Self::TtyInput
            | Self::BlankKey
            // No source: the `toml` error it came from quotes the offending line.
            | Self::Malformed { .. } => None,
            Self::Io { source, .. } | Self::Stdin(source) => Some(source),
            Self::Encode(source) => Some(source),
        }
    }
}
