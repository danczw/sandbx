//! What `sandbx-turn`'s `run_turn` asks before it runs a tool call, and what it reports
//! once the call is done with.
//!
//! Two methods, both required: the loop knows what became of every call and a caller is the
//! only thing that can tell an operator. `context/adr-0010-approval-gate-before-spawn.md` has
//! why the gate sits where it does, and `context/adr-0021-lost-operator-ends-turn.md` why it
//! has a third verdict.
//!
//! A crate of its own under #328's small-crate rule (#355). `sandbx-turn` asks and
//! `sandbx-cli` implements, and `sandbx-cli` cannot be the home: nothing may depend on it,
//! which is why `deny.toml` omits it deliberately.

use sandbx_tools::{BuiltinTool, ToolError};

/// A tool call the model asked for, resolved and offered but not yet run.
#[derive(Debug, Clone, Copy)]
pub struct ToolCall<'a> {
    /// The tool, resolved and known to be one the turn offered; `BuiltinTool::risk` classifies it.
    pub tool: BuiltinTool,
    /// The id the answer must carry back, unique within the round.
    pub id: &'a str,
    /// The arguments as the model sent them, unparsed: each tool parses its own.
    pub input: &'a serde_json::Value,
}

/// Whether a tool call may run, and whether the turn can go on asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Run it.
    Allow,
    /// Do not run it, and tell the model why.
    Deny {
        /// The text of a `tool_result` marked `is_error`: the model's only account, so
        /// name what would lift the refusal.
        reason: String,
    },
    /// Do not run it, tell the model why, and end the turn there.
    ///
    /// For a gate that can no longer be *asked* — a consent channel that went away — not one
    /// that decided no: the rest of the round is refused unasked, and
    /// `sandbx-turn`'s `TurnStop::GateAborted` ends the turn.
    Abort {
        /// The text of a `tool_result` marked `is_error`, as in [`Deny`](Self::Deny).
        reason: String,
    },
}

/// One tool call the round has finished with, however it finished.
#[derive(Debug, Clone, Copy)]
pub struct Settled<'a> {
    /// The name the model called back with, which is all there is when nothing resolves it.
    pub name: &'a str,
    /// The id the answer carries, matching the [`ToolCall`] where there was one.
    pub id: &'a str,
    /// The tool, or `None` for a name no tool answers to.
    pub tool: Option<BuiltinTool>,
    /// The arguments as the model sent them, so a report can name what the call was about.
    pub input: &'a serde_json::Value,
    /// What became of it.
    pub outcome: Outcome<'a>,
}

/// What became of one tool call.
///
/// Three of these never reach [`CallGate::approve`], so a gate that reports only its own
/// verdicts accounts for neither the refusals above it nor what the tool went on to do (#169).
#[derive(Debug, Clone, Copy)]
pub enum Outcome<'a> {
    /// No tool answers to the name.
    Unknown,
    /// A tool, but not one `Turn::tools` offered.
    NotOffered,
    /// The gate's own verdict, handed back so one line per call comes from one place. An
    /// abort's too, its reason saying what a variant of its own would.
    Denied {
        /// The `reason` the gate gave.
        reason: &'a str,
    },
    /// It ran and returned output.
    Ran,
    /// It ran and the policy or the tool refused it. Borrowed, not flattened to its `Display`,
    /// which would have to be re-parsed to tell a policy refusal from a timeout.
    Errored(&'a ToolError),
}

/// What sits between the model and a tool.
///
/// Mandatory, and [`settled`](Self::settled) required rather than defaulted: a reporter a
/// caller acquires by omitting an argument is one nobody chose. Both methods run on the async
/// task with no `spawn_blocking` of their own, so neither may wait on anything *the runtime
/// drives* — a tokio primitive, a channel or lock a task holds, which deadlocks a
/// current-thread runtime. `Handle::block_on` and `blocking_recv` are no way out, both
/// panicking there. A descriptor no task feeds is outside that, as `sandbx-cli` asks per call.
///
/// A trait and not a closure because a verdict is half of what a gate has to know, the other
/// being what became of the call (#169): two methods on one type, not a second parameter a
/// caller could take the verdict from and leave the report behind. Not a new `AgentEvent`
/// either (#169), a settling being no stream event and `observe` holding no verdict to match
/// it to. Not async: a caller that needs to await a decision owns the runtime, and an async
/// bound would bring the unnamed-future problem to the gate as well as to `open`.
pub trait CallGate {
    /// Whether this call may run, asked before the tool is spawned and never racing it.
    ///
    /// Never asked while a call is in flight: consecutive read-only calls are each asked
    /// before any of them runs, then run together; any other call runs alone (#242).
    ///
    /// Not asked for calls after an [`ApprovalDecision::Abort`]: refused for its reason,
    /// still reported to [`settled`](Self::settled).
    fn approve(&mut self, call: ToolCall<'_>) -> ApprovalDecision;

    /// What became of one call, reported exactly once per `tool_use` block that was
    /// decided on, one refused behind an abort included. One behind a cancelled turn or a panic
    /// is answered as not run and not reported.
    ///
    /// Called for a call that ends the turn too: a panicking tool settles as errored, its
    /// round kept, before the turn ends as `TurnError::ToolPanicked` (#548).
    fn settled(&mut self, call: Settled<'_>);
}

/// So a caller that keeps its gate can lend it, `run_turn` taking one by value.
impl<G: CallGate + ?Sized> CallGate for &mut G {
    fn approve(&mut self, call: ToolCall<'_>) -> ApprovalDecision {
        (**self).approve(call)
    }

    fn settled(&mut self, call: Settled<'_>) {
        (**self).settled(call);
    }
}
