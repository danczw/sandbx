//! Why an agent file was refused. Every variant about a file names it.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use sandbx_owned_files::OwnedFileError;
use sandbx_tools::BuiltinTool;

use crate::{AgentName, InvalidAgentName};

/// Why no agent came back.
#[derive(Debug)]
pub enum AgentFileError {
    /// Neither `XDG_CONFIG_HOME` nor `HOME` named an absolute directory.
    NoConfigHome,

    /// There is no file for the agent that was named.
    NotFound {
        /// The agent asked for.
        name: AgentName,
        /// Where its file would be.
        path: PathBuf,
    },

    /// A link, somebody else's file or directory, or a failure to read one.
    Owned(OwnedFileError),

    /// Another user can write the file or its directory, and so choose the instructions.
    Writable {
        /// The file or directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },

    /// The file does not say something an agent can be made of.
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        problem: Problem,
    },
}

/// What is wrong with one agent file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Its name is not one an agent can have.
    Name(InvalidAgentName),
    /// It is called `default.md`, which would read as changing the default agent.
    ReservedName,
    /// It is a directory, a pipe or a device.
    NotAFile,
    /// It has another hard link, which a grant can reach and nothing here can see.
    HardLinked {
        /// How many names it has.
        links: u64,
    },
    /// It is not UTF-8.
    NotText,
    /// Its header is between `---` lines, which other tools use for YAML.
    YamlHeader,
    /// Its first line is close to `+++` and is not it.
    Delimiter,
    /// It has a `+++` line and does not start with one.
    Unopened,
    /// Its header is never closed.
    Unclosed,
    /// Its header is not TOML.
    Syntax {
        /// The line of the file, from one.
        line: usize,
        /// The parser's own account.
        detail: String,
    },
    /// Its header has a key no agent has.
    UnknownKey {
        /// The key.
        key: String,
    },
    /// A key holds something else than it takes.
    WrongType {
        /// The key.
        key: &'static str,
        /// What it takes.
        expected: &'static str,
    },
    /// `tools` names a tool there is not.
    UnknownTool {
        /// The name.
        tool: String,
    },
}

impl fmt::Display for AgentFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoConfigHome => write!(
                f,
                "no agent files: neither XDG_CONFIG_HOME nor HOME names an absolute directory"
            ),
            Self::NotFound { name, path } => {
                write!(
                    f,
                    "no agent called `{name}`: there is no {}",
                    path.display()
                )
            }
            Self::Owned(error) => write!(f, "{error}"),
            Self::Writable { path, mode } => write!(
                f,
                "refusing to use {}: mode {mode:04o} lets another user write it, and an agent \
                 file is a run's instructions; `chmod go-w` it once you have read it",
                path.display()
            ),
            Self::Invalid { path, problem } => {
                write!(f, "refusing agent file {}: {problem}", path.display())
            }
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(error) => write!(f, "{error}"),
            Self::ReservedName => {
                write!(f, "`default` is the agent that answers when none is named")
            }
            Self::NotAFile => write!(f, "it is not a regular file"),
            Self::HardLinked { links } => write!(
                f,
                "it has {links} hard links, and a tool that can write another of them would \
                 write this one; keep a copy here instead"
            ),
            Self::NotText => write!(f, "it is not UTF-8"),
            Self::YamlHeader => write!(
                f,
                "it starts with `---`; write the header as TOML between `+++` lines"
            ),
            Self::Delimiter => write!(
                f,
                "its first line is neither prompt nor `+++` alone, which opens a header"
            ),
            Self::Unopened => write!(
                f,
                "it has a `+++` line and does not start with one, so what is above it would \
                 be read as prompt and not as a header"
            ),
            Self::Unclosed => write!(f, "its header is never closed by a second `+++` line"),
            Self::Syntax { line, detail } => write!(f, "line {line}: {detail}"),
            Self::UnknownKey { key } => write!(
                f,
                "unknown key `{key}`; the keys are description, model and tools"
            ),
            Self::WrongType { key, expected } => write!(f, "`{key}` takes {expected}"),
            Self::UnknownTool { tool } => {
                let names = BuiltinTool::ALL.map(|tool| tool.name());
                write!(
                    f,
                    "no tool is called `{tool}`; the tools are {}",
                    names.join(", ")
                )
            }
        }
    }
}

impl Error for AgentFileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Owned(error) => Some(error),
            Self::NoConfigHome
            | Self::NotFound { .. }
            | Self::Writable { .. }
            | Self::Invalid { .. } => None,
        }
    }
}
