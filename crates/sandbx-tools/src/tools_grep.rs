use std::path::PathBuf;

use serde::Deserialize;

use crate::{ExecutionContext, RiskLevel, ToolError, ToolOutput, ToolSpec};

pub(crate) const SPEC: ToolSpec = ToolSpec {
    name: "grep",
    description: "Search file contents beneath a directory for a literal string. \
                  Not a regular expression.",
    risk: RiskLevel::ReadOnly,
    schema: || schemars::schema_for!(GrepInput).to_value(),
    run: |input, ctx| execute(crate::parse(input)?, ctx),
};

/// Arguments for the `grep` tool.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub(crate) struct GrepInput {
    /// Absolute path of the directory to search.
    pub path: PathBuf,
    /// Literal text to look for. Not a regular expression. Must not be empty.
    pub pattern: String,
}

/// Search file contents beneath a directory for a literal string.
///
/// A literal search, not a regex: a regex adds a dependency and a class of
/// pathological-pattern behaviour, for a tool mostly asked where a symbol appears.
pub(crate) fn execute(input: GrepInput, ctx: &ExecutionContext) -> Result<ToolOutput, ToolError> {
    if input.pattern.is_empty() {
        return Err(ToolError::BadInput {
            detail: "pattern is empty: it would match every line".to_string(),
        });
    }

    let walk = ctx
        .guard()
        .walk_readable(&input.path, ctx.limits().max_files_scanned)
        .map_err(|error| crate::guard_error(&input.path, error))?;

    let mut hits = Vec::new();
    let mut scanned = 0usize;
    let mut scan = crate::Scan::of(&walk);

    // Nothing is sorted afterwards: `walk_readable` returns files sorted and lines
    // are visited ascending. Sorting the rendered lines would put `:10` before `:2`.
    for file in walk.files {
        // An error and not `StoppedEarly`: a listing, even a marked one, reads as an answer.
        // Between files because a read in flight cannot be interrupted, and a search holds
        // no state a stop could leave half-done.
        if ctx.cancelled() {
            return Err(ToolError::Cancelled {
                subject: format!("grep {}", input.path.display()),
            });
        }

        // Before the read, so the budget bounds what is read rather than noticing
        // once it is spent. A file skipped below is not charged for.
        if scanned >= ctx.limits().max_bytes_scanned {
            scan = crate::Scan::StoppedEarly;
            break;
        }

        // Over the cap, not text, or refused: one rule, the caller's move being the same.
        // An unmarked skip reads as a file with no match in it (#274).
        let Some(content) = crate::read_capped(&file, ctx, crate::MAX_FILE_BYTES) else {
            scan = crate::Scan::StoppedEarly;
            continue;
        };
        scanned += content.len();

        hits.extend(
            content
                .lines()
                .enumerate()
                .filter(|(_, line)| line.contains(&input.pattern))
                .map(|(number, line)| {
                    format!("{}:{}: {}", file.display(), number + 1, line.trim())
                }),
        );
    }

    Ok(crate::listing(hits, ctx, scan))
}
