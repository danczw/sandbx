use std::path::PathBuf;

use serde::Deserialize;

use crate::{ExecutionContext, RiskLevel, ToolError, ToolOutput, ToolSpec};

pub(crate) const SPEC: ToolSpec = ToolSpec {
    name: "write",
    description: "Write a file, creating it or replacing its contents entirely. \
                  Takes an absolute path.",
    risk: RiskLevel::Writes,
    schema: || schemars::schema_for!(WriteInput).to_value(),
    run: |input, ctx| execute(crate::parse(input)?, ctx),
};

/// Arguments for the `write` tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct WriteInput {
    /// Absolute path of the file to write. Created if it does not exist.
    pub path: PathBuf,
    /// Full contents to write, replacing anything already there.
    pub content: String,
}

/// Write a file, creating or replacing it.
///
/// In-process, so `FsGuard` is the only confinement. The agent can plant symlinks in
/// any writable root, so a symlink leaf is resolved before the check: the write goes
/// through to a target inside a writable root, and is refused for one outside or a
/// link that dangles.
pub(crate) fn execute(input: WriteInput, ctx: &ExecutionContext) -> Result<ToolOutput, ToolError> {
    use std::io::Write;

    let mut file = ctx
        .guard()
        .open_write(&input.path)
        .map_err(|error| crate::guard_error(&input.path, error))?;

    file.write_all(input.content.as_bytes())
        .map_err(|error| crate::failed("write", &input.path, error))?;

    Ok(ToolOutput::new(format!(
        "wrote {} bytes to {}",
        input.content.len(),
        input.path.display()
    )))
}
