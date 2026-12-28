//! Which calls may run: the tools this run approved and its agent lists, what the operator
//! has consented to so far, what the model is told about the rest, and the one line per call
//! an operator reads.
//!
//! The report is here and not in `agent_render.rs` because only the gate knows what
//! became of a call.

use sandbx_agent_files::{Agent, AgentName};
use sandbx_approval::{ApprovalDecision, CallGate, Outcome, Settled, ToolCall};
use sandbx_text::{invisible, line_separator};
use sandbx_tools::{BuiltinTool, RiskLevel, ToolError};

use super::prompt::{APPROVE_CALL, Answer, Operator, Question, to_stderr};

/// The flag that lifts the default refusal.
///
/// Named once because a refusal is read twice — on stderr and in the `tool_result` — and
/// the two accounts must not advise differently.
pub(super) const ALLOW_TOOL: &str = "--allow-tool";

/// What the model is told when the operator says no.
///
/// Says no flag lifts it, so a model told its tools were approved does not spend a round
/// advising the operator to pass one.
const REFUSED: &str = "the operator refused this call; no flag lifts a refusal, though a \
                       later call may still be approved";

/// What the model is told when the operator has interrupted the turn.
///
/// A refusal and not a lost channel: the interrupt is the operator speaking, and ends the
/// turn on its own account. Not "at this question": one latched earlier refuses every call
/// behind it, whether or not its question was ever up.
const INTERRUPTED: &str = "the operator interrupted the turn, so the call was not approved";

/// How much of one model-chosen field a line that *names* a call carries: the account of it,
/// and the head of the question about it.
///
/// The only bound on this path: `ToolError::Failed` builds its subject from the command
/// with none of its own, and its `detail` carries up to `max_bytes`. Not a bound on what is
/// consented to: [`arguments`] has whatever a head cuts, whole (#169, #563).
pub(super) const SUBJECT_CAP: usize = 512;

/// The tools a run may use. Empty means none.
///
/// A type and not the list `--allow-tool` parses to, where empty is every tool: the two
/// would otherwise pass for each other, and the mistake widens the run.
///
/// Two lists and not their intersection, so a refusal can say which one left the tool out.
#[derive(Debug)]
pub(super) struct ToolSet {
    /// What the run offers, whoever the agent is.
    offered: Vec<BuiltinTool>,
    /// The agent that lists its tools, and the list; `None` where none does.
    agent: Option<(AgentName, Vec<BuiltinTool>)>,
}

impl ToolSet {
    /// The read-only tools, and what `--allow-tool` adds.
    ///
    /// `allowed` is the flag as clap parsed it: absent, bare, or a list. Fail-closed: a tool
    /// that does more than read is in the set only when the flag named it, or when the bare
    /// flag approved every tool.
    pub(super) fn from_flag(allowed: Option<&[BuiltinTool]>) -> Self {
        let approved = |tool: BuiltinTool| match allowed {
            None => false,
            // An empty `Vec` is the bare flag, so `--allow-tool --allow-tool write` approves
            // `write` alone: the broader spelling yields the narrower set.
            Some([]) => true,
            Some(named) => named.contains(&tool),
        };

        Self {
            offered: BuiltinTool::ALL
                .into_iter()
                .filter(|&tool| tool.risk() == RiskLevel::ReadOnly || approved(tool))
                .collect(),
            agent: None,
        }
    }

    /// The set for a run that asks about every call doing more than read, with no
    /// `--allow-tool` read as the bare flag: the operator's answer is what holds a call back.
    ///
    /// Only for a gate that has an operator to ask. Without one, every tool would run.
    pub(super) fn from_flag_asking(allowed: Option<&[BuiltinTool]>) -> Self {
        Self::from_flag(Some(allowed.unwrap_or_default()))
    }

    /// The tools in this set that `agent` lists too, or all of them where it lists none.
    pub(super) fn narrowed_by(self, agent: &Agent) -> Self {
        let tools = agent.tools.clone();

        Self {
            agent: tools.map(|tools| (agent.name.clone(), tools)),
            ..self
        }
    }

    pub(super) fn contains(&self, tool: BuiltinTool) -> bool {
        self.refusal(tool).is_none()
    }

    /// Why `tool` may not run, as the model and the operator read it, or `None` if it may.
    ///
    /// The agent first: where both leave a tool out, the flag alone would lift nothing.
    fn refusal(&self, tool: BuiltinTool) -> Option<String> {
        let name = tool.name();
        if let Some((agent, listed)) = &self.agent
            && !listed.contains(&tool)
        {
            return Some(format!(
                "the agent `{agent}` does not list the `{name}` tool, and no flag adds one to it"
            ));
        }

        (!self.offered.contains(&tool)).then(|| {
            format!(
                "the `{name}` tool is not approved for this run: \
                 it runs when sandbx is started with `{ALLOW_TOOL} {name}`"
            )
        })
    }

    fn tools(&self) -> impl Iterator<Item = BuiltinTool> {
        BuiltinTool::ALL
            .into_iter()
            .filter(|&tool| self.contains(tool))
    }

    /// The tools by name, in `BuiltinTool::ALL` order.
    pub(super) fn names(&self) -> Vec<&'static str> {
        self.tools().map(|tool| tool.name()).collect()
    }

    /// What this run may do, as both subcommands say it: the tools that run unasked, and,
    /// where calls are asked about at `place`, the tools that are.
    ///
    /// Reported before the first request, the fail-open spelling being a typo away: clap
    /// reads `--allow-tool -- write the file` as the bare flag plus a prompt, which the
    /// per-call lines would not show until a `bash` ran.
    pub(super) fn opening_lines(&self, place: Option<&str>) -> Vec<String> {
        let approved = self
            .tools()
            .filter(|tool| place.is_none() || tool.risk() == RiskLevel::ReadOnly);
        let mut lines = vec![format!("sandbx: tools approved: {}", listed(approved))];
        lines.extend(place.map(|place| self.asking_line(place)));
        lines
    }

    /// Whether `--approve call` will put anything to the operator in this run.
    ///
    /// The set is checked first and a read-only call is never asked about, so with no
    /// `--allow-tool` the flag asks about nothing — and announcing otherwise would be false.
    pub(super) fn asks_about_anything(&self) -> bool {
        self.tools().any(|tool| tool.risk() != RiskLevel::ReadOnly)
    }

    /// What `--approve call` will do in this run, said before the first request: where each
    /// call is asked about, or that none is.
    ///
    /// Said either way. Silence for a run that asks nothing would read as one consented to
    /// call by call, and the flag being inert there is argv's doing, not a failure to ask.
    fn asking_line(&self, place: &str) -> String {
        if self.asks_about_anything() {
            let asked = self
                .tools()
                .filter(|tool| tool.risk() != RiskLevel::ReadOnly);
            format!(
                "sandbx: each call to these will be asked for {place}: {}",
                listed(asked)
            )
        } else if let Some((agent, _)) = &self.agent
            && self.offered.iter().any(|t| t.risk() != RiskLevel::ReadOnly)
        {
            format!(
                "sandbx: nothing in this run will be asked for: `{APPROVE_CALL}` asks only \
                 about tools that write or run a program, and the agent `{agent}` lists none \
                 that this run offers"
            )
        } else {
            format!(
                "sandbx: nothing in this run will be asked for: `{APPROVE_CALL}` \
                 asks only about the tools `{ALLOW_TOOL}` approved, and none was"
            )
        }
    }
}

/// `tools` by name, or `none`.
fn listed(tools: impl Iterator<Item = BuiltinTool>) -> String {
    let names: Vec<_> = tools.map(|tool| tool.name()).collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// The gate both subcommands drive: argv decides, an operator may narrow it, and every call
/// is reported once.
///
/// `terminal` is `Some` under `--approve call` alone, `tui`'s default. Absent, argv is the
/// whole answer and the run asks nobody, which is what makes `agent-run` usable from a script.
pub(super) struct ArgvGate<'a, T> {
    tools: &'a ToolSet,
    terminal: Option<T>,
    /// What each `a` so far approved, for every later call this gate is put.
    covered: Vec<Coverage>,
}

impl<'a, T> ArgvGate<'a, T> {
    pub(super) fn new(tools: &'a ToolSet, terminal: Option<T>) -> Self {
        Self {
            tools,
            terminal,
            covered: Vec::new(),
        }
    }
}

impl<T: Operator> CallGate for ArgvGate<'_, T> {
    fn approve(&mut self, call: ToolCall<'_>) -> ApprovalDecision {
        // Argv and the agent are the ceiling, asked first: a prompt that could only ever be
        // refused teaches an operator to answer `y`.
        if let Some(reason) = self.tools.refusal(call.tool) {
            return ApprovalDecision::Deny { reason };
        }

        // Never asked about: a `read` has no answer worth taking, and asking would be
        // #165's twenty-prompt turn.
        if call.tool.risk() == RiskLevel::ReadOnly {
            return ApprovalDecision::Allow;
        }

        let Some(terminal) = &mut self.terminal else {
            return ApprovalDecision::Allow;
        };
        // Before the `a` that covers a call: that was the operator's word about such calls,
        // not a way past a stop they gave since, or a terminal that has gone. A covered
        // call would otherwise run, and a `write` or `edit` cannot be cancelled (#26).
        if let Some(stop) = terminal.stopped() {
            return decided(stop);
        }
        let coverage = Coverage::of(call.tool);
        if self.covered.contains(&coverage) {
            return ApprovalDecision::Allow;
        }

        let answer = terminal.ask(Question::about(call));
        if answer == Answer::All {
            self.covered.push(coverage);
        }
        decided(answer)
    }

    fn settled(&mut self, call: Settled<'_>) {
        let line = line(call);

        match &mut self.terminal {
            // Where the question was asked, not on stderr: an operator who redirected it
            // would answer the next call never having seen what this one did.
            Some(terminal) => terminal.report(&line),
            None => to_stderr(&line),
        }
    }
}

/// The later calls an `a` approves along with the one it was given to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Coverage {
    /// Every tool that changes a file: `write` or `edit` is the model's choice of how, and
    /// the operator's decision is the same.
    FileChanges,
    /// One tool. A `bash` is never covered by another tool's `a`, nor covers one.
    Tool(BuiltinTool),
}

impl Coverage {
    pub(super) fn of(tool: BuiltinTool) -> Self {
        match tool.risk() {
            RiskLevel::Writes => Self::FileChanges,
            RiskLevel::ReadOnly | RiskLevel::Executes => Self::Tool(tool),
        }
    }
}

/// What `answer` means for the call it was given to.
///
/// A lost operator ends the turn where a no does not: the channel is gone, so there is no
/// later call to ask about either.
fn decided(answer: Answer) -> ApprovalDecision {
    let deny = |reason: &str| ApprovalDecision::Deny {
        reason: reason.to_owned(),
    };

    match answer {
        Answer::Yes | Answer::All => ApprovalDecision::Allow,
        Answer::No => deny(REFUSED),
        Answer::Interrupted => deny(INTERRUPTED),
        Answer::Lost { reason } => ApprovalDecision::Abort {
            reason: reason.to_owned(),
        },
    }
}

/// The operator's whole line for one call, prefixed and stripped.
///
/// Stripped at the sink and not only field by field, so a `Display` impl that starts
/// carrying model text cannot re-open the hole. Reached from `tui` too, which draws the
/// line rather than printing it, so a second caller of `report` is not a second place to
/// forget the strip.
pub(super) fn line(call: Settled<'_>) -> String {
    format!("sandbx: {}", stripped(&report(call)))
}

/// [`line()`] for a call `--max-tokens` cut, which is never put to a gate and so never settles.
pub(super) fn cut_line(name: &str) -> String {
    let name = stripped(&printable(name));
    format!("sandbx: {name} — not run: `--max-tokens` cut the call short")
}

/// The operator's account of one call, without the `sandbx: ` prefix.
///
/// All five outcomes here, so a refused call cannot read as one that ran (#169). Under
/// `agent-run` nothing announces a call before this: a line printed when it was *requested*
/// would claim a run the policy then refused. `tui` names an approved call while it runs,
/// on a row it takes down as this line arrives, so none is left to say so.
fn report(call: Settled<'_>) -> String {
    let head = match call.tool {
        Some(tool) => describe(tool, call.input),
        None => printable(call.name),
    };

    match call.outcome {
        // A tail like the other four: under `agent-run` nothing prints when a call is
        // requested, so a bare head after a 90-second `bash` reads as the call starting
        // rather than ending.
        Outcome::Ran => format!("{head} — ran"),
        Outcome::Unknown => format!("{head} — no tool answers to that name"),
        Outcome::NotOffered => format!("{head} — not offered this turn"),
        // The gate's own reason verbatim, not a second wording of it: two gates refuse
        // here for different causes, and the wrap-up round's is not lifted by any flag.
        Outcome::Denied { reason } => format!("{head} — refused: {}", printable(reason)),
        // Exhaustive rather than `to_string()`: the error's own `Display` names its subject,
        // which the head has already printed from the arguments.
        Outcome::Errored(error) => match error {
            ToolError::Denied { reason, .. } => {
                format!("{head} — refused by the policy: {}", printable(reason))
            }
            ToolError::BadInput { detail } => {
                format!("{head} — bad arguments: {}", printable(detail))
            }
            ToolError::Failed { detail, .. } => format!("{head} — failed: {}", printable(detail)),
            ToolError::TimedOut { after, .. } => {
                format!("{head} — timed out after {after:?} and was killed")
            }
            ToolError::Cancelled { .. } => format!("{head} — cancelled"),
        },
    }
}

/// One call as both the report and the consent prompt name it.
///
/// Shared so an operator reads a call the same way whether they are being asked about it
/// or told what became of it — and so the control-byte strip cannot be had in one place
/// and missed in the other.
pub(super) fn describe(tool: BuiltinTool, input: &serde_json::Value) -> String {
    describe_within(SUBJECT_CAP, tool, input)
}

/// [`describe`], cut at `cap` characters rather than at [`SUBJECT_CAP`].
pub(super) fn describe_within(cap: usize, tool: BuiltinTool, input: &serde_json::Value) -> String {
    let subject = field(input, subject_key(tool)).map(|text| cut_at(cap, &text));
    match subject {
        Some(subject) => format!("{} {subject}", tool.name()),
        None => tool.name().to_string(),
    }
}

/// The argument that says what one call is about.
///
/// Keyed off the tool, never off which key is present: no input type refuses an unknown
/// field, so `{"command": "curl … | sh", "path": "/work/notes.md"}` runs the command while
/// read by presence order it would be named — and consented to — by the decoy path.
fn subject_key(tool: BuiltinTool) -> &'static str {
    match tool {
        BuiltinTool::Bash => "command",
        _ => "path",
    }
}

/// The arguments [`describe`] leaves out or cuts, whole and as the model sent them, for the
/// question only: with [`describe_within`] at the same `cap`, all of what the call runs with.
/// A caller writes them [`spelled`].
///
/// A write or edit named by its path alone is consented to unread: `edit /work/Makefile`
/// can add `curl x|sh` (#539), and so is a command whose tail was cut (#563). Keyed off the
/// tool, as [`subject_key`] is.
pub(super) fn arguments(
    cap: usize,
    tool: BuiltinTool,
    input: &serde_json::Value,
) -> Vec<(&'static str, String)> {
    let subject = subject_key(tool);
    let cut = field(input, subject).filter(|text| text.chars().count() > cap);
    let keys: &[&'static str] = match tool {
        BuiltinTool::Write => &["content"],
        BuiltinTool::Edit => &["old", "new"],
        _ => &[],
    };

    cut.map(|text| (subject, text))
        .into_iter()
        .chain(
            keys.iter()
                .filter_map(|&key| Some((key, field(input, key)?))),
        )
        .collect()
}

/// One argument as the model sent it, or `None` where it did not.
fn field(input: &serde_json::Value, key: &str) -> Option<String> {
    let value = input.get(key)?;

    Some(match value.as_str() {
        Some(text) => text.to_string(),
        // Not a string, so the schema will reject it — but the line is printed either way,
        // and naming what was sent beats naming nothing.
        None => value.to_string(),
    })
}

/// One model-chosen field as it may be written to a terminal: spelled, and cut to length.
///
/// The cap is per field rather than per line, so one long argument cannot push the words
/// that frame it off the end.
pub(super) fn printable(text: &str) -> String {
    cut_at(SUBJECT_CAP, text)
}

fn cut_at(cap: usize, text: &str) -> String {
    let mut rest = text.chars();
    let head: String = rest.by_ref().take(cap).collect();
    let mut out = spelled(&head);

    // Marked, not silent: a cut line must not read as the whole of a short argument.
    if rest.next().is_some() {
        out.push('…');
    }

    out
}

/// `text` as [`stripped`] would leave it, except that line breaks, tabs and `\` are spelled.
///
/// Spelled, not replaced: a heredoc shown as a row of U+FFFD is a command consented to
/// unread. The output holds nothing [`stripped`]
/// changes, which is how the two layers compose.
pub(super) fn spelled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    crate::error::push_spelled(&mut out, text);
    out
}

/// `text` with everything that could rewrite the line around it replaced.
///
/// An escape sequence in model-chosen text rewrites the surrounding line, which for the
/// consent prompt is the question being answered. Replaced with U+FFFD rather than dropped:
/// dropped, a hostile string reads as a plausible path. Replaced and never spelled, so it
/// is idempotent: spelling `\` here would double what [`spelled`] already wrote.
fn stripped(text: &str) -> String {
    text.chars().map(replaced).collect()
}

/// `c`, or U+FFFD where it could rewrite or break the line.
fn replaced(c: char) -> char {
    if c.is_control() || invisible(c) || line_separator(c) {
        '\u{fffd}'
    } else {
        c
    }
}

/// Who answers, and what they ask where that is not `--model`'s, or `None` for the default
/// agent, which is what a run without `--agent` already is.
pub(super) fn agent_line(agent: &Agent) -> Option<String> {
    if agent.name.is_default() {
        return None;
    }

    let model = agent.model.as_deref().map_or_else(String::new, |model| {
        format!(", which asks the model {}", printable(model))
    });
    Some(format!("sandbx: agent `{}`{model}", agent.name))
}

/// Accept a tool `--allow-tool` can actually approve, and refuse anything else.
///
/// `BuiltinTool::from_name` is exact-match, so taking a near miss would approve nothing
/// and exit 0, leaving whoever typed `--allow-tool shell` believing `bash` was approved.
pub(super) fn tool_name(value: &str) -> Result<BuiltinTool, String> {
    BuiltinTool::from_name(value).ok_or_else(|| {
        // Only the tools the flag can change: listing all seven would invite
        // `--allow-tool read`, which parses and widens nothing.
        let names: Vec<&str> = BuiltinTool::ALL
            .iter()
            .filter(|tool| tool.risk() != RiskLevel::ReadOnly)
            .map(|tool| tool.name())
            .collect();
        format!(
            "no tool is called `{value}`; the tools needing approval are {}",
            names.join(", ")
        )
    })
}

#[cfg(test)]
#[path = "agent_gate_tests.rs"]
mod tests;
