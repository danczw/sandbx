//! The format of an agent file: TOML between `+++` lines, then the prompt.
//!
//! Read as a table with each key matched by hand, so an unknown key is refused by the same
//! match that reads the known ones.

use sandbx_tools::BuiltinTool;
use toml::{Table, Value};

use crate::{Agent, AgentName, Problem};

/// The line that opens a header, and the one that closes it.
const DELIMITER: &str = "+++";

/// Read `text` as the file of the agent called `name`.
pub(crate) fn parse(name: AgentName, text: &str) -> Result<Agent, Problem> {
    let (header, prompt) = split(text)?;
    let mut agent = Agent {
        name,
        prompt: Some(prompt.trim().to_owned()).filter(|prompt| !prompt.is_empty()),
        ..Agent::default()
    };

    for (key, value) in header {
        match key.as_str() {
            "description" => agent.description = Some(string("description", value)?),
            "model" => agent.model = Some(string("model", value)?),
            "tools" => agent.tools = Some(tools(value)?),
            _ => return Err(Problem::UnknownKey { key }),
        }
    }
    Ok(agent)
}

/// The header, empty where there is none, and what follows it.
///
/// A file with a delimiter that does not start with one is refused and never read as prompt,
/// and so is a first line that only resembles one: the header would become prose, and an
/// agent that lost its `tools` can use every tool. A byte order mark and blank lines ahead of
/// a delimiter are passed over for that reason.
fn split(text: &str) -> Result<(Table, &str), Problem> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let blank = text.len() - text.trim_start().len();
    let opening = text[blank..].lines().next().unwrap_or_default().trim_end();
    if opening.starts_with("---") {
        return Err(Problem::YamlHeader);
    }
    if opening != DELIMITER {
        let resembles = opening.starts_with(DELIMITER)
            || (!opening.is_empty() && opening.chars().all(|c| c == '+'));
        if resembles {
            return Err(Problem::Delimiter);
        }
        if text.lines().any(|line| line.trim() == DELIMITER) {
            return Err(Problem::Unopened);
        }
        return Ok((Table::new(), text));
    }

    let start = blank + DELIMITER.len();
    let mut end = start;
    // The rest of the opening line first, blank and so never the closing one.
    for line in text[start..].split_inclusive('\n') {
        if line.trim() == DELIMITER {
            let header = text[start..end]
                .parse()
                .map_err(|error| syntax(&text[..end], start, &error))?;
            return Ok((header, &text[end + line.len()..]));
        }
        end += line.len();
    }
    Err(Problem::Unclosed)
}

/// `error` on the line of the file it points at, `start` being where the header begins.
fn syntax(text: &str, start: usize, error: &toml::de::Error) -> Problem {
    let at = start + error.span().map_or(0, |span| span.start);
    let before = text.bytes().take(at);
    Problem::Syntax {
        line: 1 + before.filter(|&byte| byte == b'\n').count(),
        // `message` and not `Display`, which draws the line over several of its own.
        detail: error.message().to_owned(),
    }
}

fn string(key: &'static str, value: Value) -> Result<String, Problem> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(Problem::WrongType {
            key,
            expected: "a string",
        }),
    }
}

fn tools(value: Value) -> Result<Vec<BuiltinTool>, Problem> {
    let wrong = Problem::WrongType {
        key: "tools",
        expected: "a list of tool names",
    };
    let Value::Array(names) = value else {
        return Err(wrong);
    };

    names
        .into_iter()
        .map(|name| match name {
            Value::String(tool) => {
                BuiltinTool::from_name(&tool).ok_or(Problem::UnknownTool { tool })
            }
            _ => Err(wrong.clone()),
        })
        .collect()
}

#[cfg(test)]
#[path = "header_tests.rs"]
mod tests;
