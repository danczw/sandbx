//! Where transcripts and agent files live.
//!
//! Agent files are named here and not in `sandbx-agent-files`, which reads them: `sandbx-grants`
//! needs the path alone, to refuse a grant reaching it.
//!
//! The lookup is injected because `set_var` is `unsafe fn` under edition 2024 and the
//! workspace forbids `unsafe_code`, so a test cannot drive a real environment;
//! `sandbx-auth`'s `config_file` resolves the credential root the same way.

use std::ffi::OsString;
use std::path::PathBuf;

use sandbx_session_error::SessionError;

/// The session directory, below whichever state home is in play.
const DIRECTORY: &str = "sandbx/sessions";

/// The agent files' directory, below whichever config home is in play.
const AGENTS: &str = "sandbx/agents";

/// Where transcripts are kept, from `$XDG_STATE_HOME` or `$HOME`.
///
/// Both are required to be absolute, and nothing falls back to the working directory: a
/// transcript there would sit inside the tree a run can grant a tool write over, and the
/// history resumed from it is what the model is told it said.
pub fn sessions_directory(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, SessionError> {
    if let Some(dir) = absolute(lookup, "XDG_STATE_HOME") {
        return Ok(dir.join(DIRECTORY));
    }

    let home = absolute(lookup, "HOME").ok_or(SessionError::NoStateHome)?;

    Ok(home.join(".local").join("state").join(DIRECTORY))
}

/// Where agent files are read from, from `$XDG_CONFIG_HOME` or `$HOME`, or `None` where
/// neither is absolute.
///
/// Never the working directory: a clone supplies its files and a tool can write them, and
/// an agent file is the next run's instructions.
pub fn agents_directory(lookup: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute(lookup, "XDG_CONFIG_HOME")
        .or_else(|| absolute(lookup, "HOME").map(|home| home.join(".config")))
        .map(|config| config.join(AGENTS))
}

/// The directory `name` holds, where it is absolute.
fn absolute(lookup: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    lookup(name).map(PathBuf::from).filter(|d| d.is_absolute())
}

#[cfg(test)]
#[path = "session_paths_tests.rs"]
mod tests;
