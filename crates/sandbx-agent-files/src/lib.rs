//! Agent files: a name in, and a checked [`Agent`] or an error out.
//!
//! An agent is a Markdown file under the config home, its settings in a TOML header between
//! `+++` lines and its prompt below them. No key names a path, the network or the
//! environment, and `tools` is a list to intersect with what the run offers, so an agent can
//! only narrow a run: `context/adr-0025-agents-only-narrow.md`.
//!
//! `agent` is what a file says, `agent_name` what one may be called, `header` the format,
//! `load` which files are read and what refuses one, `agent_file_error` why one was. Where
//! the directory is belongs to `sandbx-session-paths`, so that `sandbx-grants` can refuse a
//! grant over it without an edge to this crate.

mod agent;
mod agent_file_error;
mod agent_name;
mod header;
mod load;

pub use agent::Agent;
pub use agent_file_error::{AgentFileError, Problem};
pub use agent_name::{AgentName, InvalidAgentName};
pub use load::{load, load_all};
