use std::borrow::Cow;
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

    let mut hits = crate::Hits::new(ctx.limits());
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

        for (number, line) in content.lines().enumerate() {
            if let Some(at) = line.find(&input.pattern) {
                hits.push(|| {
                    let shown = excerpt(line, at, input.pattern.len());
                    format!("{}:{}: {shown}", file.display(), number + 1)
                });
            }
        }
    }

    Ok(hits.render(scan))
}

/// The most of one line a hit shows, before escaping. 200 hits this long, each path under
/// ~250 bytes, fit under the default 256 KiB `max_bytes`; escaped characters, up to 8 bytes
/// each (`\u{2028}`), can fit fewer, `max_bytes` still bounding the whole.
const MAX_LINE_BYTES: usize = 1024;

/// `line`, or [`MAX_LINE_BYTES`] of it around the match of `len` bytes at `at`, `...`
/// marking each end that was cut, trimmed up to the match and no further. Up to 3 bytes
/// over, to finish a character.
///
/// Around the match, not the head: a minified file's match can sit a megabyte in, and a
/// hit that does not show it reads as a false positive. The trim stops at the match so a
/// blank pattern is not trimmed out of its own hit.
fn excerpt(line: &str, at: usize, len: usize) -> Cow<'_, str> {
    let (start, end) = window(line, at, len);
    let matched = at..(at + len).min(end);

    // Trimmed inside the markers, each side only up to the match.
    let before = line[start..matched.start].trim_start();
    let after = line[matched.end..end].trim_end();
    let (from, to) = (matched.start - before.len(), matched.end + after.len());

    if start == 0 && end == line.len() {
        return Cow::Borrowed(&line[from..to]);
    }
    let head = if start > 0 { "..." } else { "" };
    let tail = if end < line.len() { "..." } else { "" };
    Cow::Owned(format!("{head}{}{tail}", &line[from..to]))
}

/// Where [`excerpt`]'s window starts and ends: the whole line if it fits.
fn window(line: &str, at: usize, len: usize) -> (usize, usize) {
    if line.len() <= MAX_LINE_BYTES {
        return (0, line.len());
    }

    let slack = MAX_LINE_BYTES.saturating_sub(len) / 2;
    // Pulled back from the end so a match there still gets a full window.
    let from = at.saturating_sub(slack).min(line.len() - MAX_LINE_BYTES);
    // Both rounded up, never down: `at` is a boundary, so `start` cannot pass it, and a
    // `start` rounded down would drag `end` back into the match.
    let start = ceil_boundary(line, from);
    let end = ceil_boundary(line, (start + MAX_LINE_BYTES).min(line.len()));
    (start, end)
}

/// The nearest character boundary at or after `index`, which is at most `line.len()`.
/// `str::ceil_char_boundary` does this, but is newer than the workspace's `rust-version`.
fn ceil_boundary(line: &str, mut index: usize) -> usize {
    while !line.is_char_boundary(index) {
        index += 1;
    }
    index
}

#[cfg(test)]
#[path = "tools_grep_tests.rs"]
mod tests;
