use sandbx_tools::BuiltinTool;

use super::parse;
use crate::{Agent, AgentName, Problem};

fn name() -> AgentName {
    "review".parse().expect("a valid name")
}

fn agent(text: &str) -> Agent {
    parse(name(), text).unwrap_or_else(|problem| panic!("{text:?} was refused: {problem}"))
}

fn problem(text: &str) -> Problem {
    match parse(name(), text) {
        Err(problem) => problem,
        Ok(agent) => panic!("{text:?} was read as {agent:?}"),
    }
}

#[test]
fn every_key_and_the_prompt_are_read() {
    let read = agent(
        "+++\ndescription = \"Checks changes\"\nmodel = \"claude-opus-5-5\"\n\
         tools = [\"read\", \"bash\"]\n+++\nYou review.\n\nTwice.\n",
    );

    assert_eq!(
        read,
        Agent {
            name: name(),
            description: Some("Checks changes".to_owned()),
            model: Some("claude-opus-5-5".to_owned()),
            tools: Some(vec![BuiltinTool::Read, BuiltinTool::Bash]),
            prompt: Some("You review.\n\nTwice.".to_owned()),
        }
    );
}

#[test]
fn a_file_without_a_header_is_all_prompt() {
    let read = agent("You review.\n\n---\n\nUse +++ to mark an addition.\n");

    assert_eq!(
        read.prompt.as_deref(),
        Some("You review.\n\n---\n\nUse +++ to mark an addition.")
    );
    assert_eq!(read.tools, None, "nothing was listed, so nothing narrows");
}

/// The two differ by every tool the run offers.
#[test]
fn an_empty_tool_list_is_not_an_absent_one() {
    assert_eq!(agent("+++\ntools = []\n+++\n").tools, Some(Vec::new()));
    assert_eq!(agent("+++\n+++\n").tools, None);
}

#[test]
fn a_file_with_no_prompt_has_none() {
    for text in ["", "\n \n", "+++\n+++", "+++\n+++\n\n"] {
        assert_eq!(agent(text).prompt, None, "{text:?} gave a blank prompt");
    }
}

/// Each would otherwise be prompt, and the agent would have every tool the run offers.
#[test]
fn an_editors_additions_do_not_hide_a_header() {
    for text in [
        "\u{feff}+++\ntools = []\n+++\nGo.",
        "+++\r\ntools = []\r\n+++\r\nGo.\r\n",
        "\n\n+++\ntools = []\n+++\nGo.",
        "\u{feff}\n+++\ntools = []\n+++\nGo.",
        "  +++  \ntools = []\n +++ \nGo.",
    ] {
        let read = agent(text);
        assert_eq!(read.tools, Some(Vec::new()), "{text:?} lost its tools");
        assert_eq!(read.prompt.as_deref(), Some("Go."), "from {text:?}");
    }
}

#[test]
fn a_near_miss_of_the_delimiter_is_refused() {
    for opening in ["+++toml", "++++", "++", "+++ toml"] {
        assert_eq!(
            problem(&format!("{opening}\ntools = []\n+++\nGo.")),
            Problem::Delimiter,
            "{opening:?} did not open a header, and was not refused"
        );
    }
    // The positive: a Markdown list may start with one.
    assert!(agent("+ item\n").prompt.is_some());
}

/// The first forgot the opening line and the second put a title above it.
#[test]
fn a_header_that_does_not_come_first_is_refused() {
    for text in [
        "tools = [\"read\"]\n+++\nYou review.",
        "# Review\n+++\ntools = [\"read\"]\n+++\nYou review.",
    ] {
        assert_eq!(problem(text), Problem::Unopened, "{text:?}");
    }
}

#[test]
fn a_yaml_header_is_refused_with_what_to_write() {
    for text in ["---\ntools: []\n---\n", "\n---\n", "\u{feff}---\n"] {
        let refused = problem(text);
        assert_eq!(refused, Problem::YamlHeader, "{text:?}");
        let said = refused.to_string();
        assert!(said.contains("+++") && said.contains("TOML"), "got {said}");
    }
}

#[test]
fn a_header_that_is_never_closed_is_refused() {
    for text in ["+++", "+++\ntools = []\nYou review.\n", "+++\n++\n"] {
        assert_eq!(problem(text), Problem::Unclosed, "{text:?}");
    }
}

/// `tool` for `tools` would otherwise be an agent with every tool.
#[test]
fn an_unknown_key_is_refused() {
    for key in ["tool", "Tools", "allow-write", "network"] {
        assert_eq!(
            problem(&format!("+++\n{key} = []\n+++\n")),
            Problem::UnknownKey {
                key: key.to_owned()
            }
        );
    }
}

#[test]
fn an_unknown_tool_is_refused() {
    for tool in ["shell", "Read", ""] {
        assert_eq!(
            problem(&format!("+++\ntools = [\"read\", \"{tool}\"]\n+++\n")),
            Problem::UnknownTool {
                tool: tool.to_owned()
            }
        );
    }
}

#[test]
fn a_value_of_the_wrong_type_is_refused() {
    for (line, named) in [
        ("tools = \"read\"", "tools"),
        ("tools = [1]", "tools"),
        ("model = 5", "model"),
        ("description = []", "description"),
    ] {
        assert!(
            matches!(problem(&format!("+++\n{line}\n+++\n")), Problem::WrongType { key, .. } if key == named),
            "{line} was not refused for its type"
        );
    }
}

#[test]
fn a_syntax_error_names_its_line_in_the_file() {
    let refused = problem("\n+++\nmodel = \"m\"\ntools = [\"read\"\nmodel\n+++\n");

    let Problem::Syntax { line, detail } = refused else {
        panic!("{refused:?} is not a syntax error");
    };
    assert!((4..=5).contains(&line), "line {line} of the file: {detail}");
    assert!(!detail.contains('\n'), "more than one line: {detail:?}");
}
