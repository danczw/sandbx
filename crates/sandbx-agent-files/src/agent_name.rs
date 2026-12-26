//! What an agent may be called.

use std::error::Error;
use std::fmt;
use std::str::FromStr;

/// The name of the agent that answers when none is named.
const DEFAULT: &str = "default";

/// An agent's name: lowercase letters, digits and hyphens.
///
/// Those alone, so a name is one path component whatever it holds, and `--agent
/// ../../etc/passwd` is refused before any I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentName(String);

impl AgentName {
    /// Whether this is the default agent, which has no file.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.0 == DEFAULT
    }
}

impl Default for AgentName {
    fn default() -> Self {
        Self(DEFAULT.to_owned())
    }
}

impl FromStr for AgentName {
    type Err = InvalidAgentName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if name.is_empty() || !name.chars().all(allowed) {
            return Err(InvalidAgentName);
        }

        Ok(Self(name.to_owned()))
    }
}

impl fmt::Display for AgentName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A name no agent can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAgentName;

impl fmt::Display for InvalidAgentName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an agent's name is lowercase letters, digits and hyphens")
    }
}

impl Error for InvalidAgentName {}
