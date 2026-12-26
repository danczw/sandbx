//! What an agent file says, once every line of it has been checked.

use sandbx_tools::BuiltinTool;

use crate::AgentName;

/// A named prompt, model and tool list.
///
/// The default is the default agent: no prompt, and nothing narrowed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Agent {
    /// The file's name without `.md`.
    pub name: AgentName,
    /// What the agent is for, for a list of agents to show.
    pub description: Option<String>,
    /// The model it asks, or `None` for the run's own.
    pub model: Option<String>,
    /// The tools it may use where the run offers them too. `None` is every one of those and
    /// an empty list is no tool, the opposite of what an empty `--allow-tool` means.
    pub tools: Option<Vec<BuiltinTool>>,
    /// Its instructions, or `None` where the file has nothing below its header.
    pub prompt: Option<String>,
}
