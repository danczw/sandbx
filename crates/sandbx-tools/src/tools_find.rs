use std::path::PathBuf;

use serde::Deserialize;

use crate::{ExecutionContext, RiskLevel, ToolError, ToolOutput, ToolSpec};

pub(crate) const SPEC: ToolSpec = ToolSpec {
    name: "find",
    description: "Find files beneath a directory whose name contains a substring.",
    risk: RiskLevel::ReadOnly,
    schema: || schemars::schema_for!(FindInput).to_value(),
    run: |input, ctx| execute(crate::parse(input)?, ctx),
};

/// Arguments for the `find` tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct FindInput {
    /// Absolute path of the directory to search.
    pub path: PathBuf,
    /// Substring to match against file names. Must not be empty.
    pub name: String,
}

/// Find files beneath a directory whose name contains a substring.
pub(crate) fn execute(input: FindInput, ctx: &ExecutionContext) -> Result<ToolOutput, ToolError> {
    if input.name.is_empty() {
        return Err(ToolError::BadInput {
            detail: "name is empty: it would match every file".to_string(),
        });
    }

    let walk = ctx
        .guard()
        .walk_readable(&input.path, ctx.limits().max_files_scanned)
        .map_err(|error| crate::guard_error(&input.path, error))?;
    let scan = crate::Scan::of(&walk);

    // Matched against the name being reported, not the one it was reached by: the
    // model would otherwise get hits whose filename lacks what it searched for.
    let mut found = crate::Hits::new(ctx.limits());
    for path in walk.files {
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().contains(&input.name))
        {
            found.push(|| path.display().to_string());
        }
    }

    Ok(found.render(scan))
}
