//! `agent-run`'s argv surface, and the lines it shows a turn on.
//!
//! Single-shot: the approval gate is decided from argv before the first request goes out,
//! and `--approve call` narrows that answer per call on the controlling terminal rather
//! than widening it. `--session` carries a conversation between runs as a transcript on
//! disk, not a live session.
//!
//! One module on purpose: the pieces are already in `drive`, `gate`, `prompt`, `render`,
//! `tui` and `wrapup`. `AgentRun`'s doc comments are rendered `--help` text, not
//! commentary.

use std::io::{self, Write};
use std::{env, future};

use sandbx_agent_files::{Agent, AgentFileError, AgentName};
use sandbx_approval::{CallGate, Settled};
use sandbx_core::SandboxPolicy;
use sandbx_event::AgentEvent;
use sandbx_prompt::RequestMessage;
use sandbx_screen::Reasoning;
use sandbx_session_bridge::{Conversation, SessionChoice};
use sandbx_session_error::SessionError;
use sandbx_session_id::SessionId;
use sandbx_session_message::TurnStop as StoredStop;
use sandbx_tools::BuiltinTool;
use sandbx_tui_input::Stopped;
use sandbx_turn::{Compaction, PromptUsage, TurnError, TurnLimits};

use crate::{AgentError, Grants, PolicyError};

use super::Device;
use super::drive::{self, Answering, Front};
use super::gate::{self, ToolSet, tool_name};
use super::prompt::{Approve, Notes, Stderr, Terminal, to_stderr};
use super::render::Render;

/// The model asked when `--model` is not given.
///
/// Here because `Turn::model` is a freeform string with no context-window table behind
/// it, so no layer below has an opinion to inherit.
const DEFAULT_MODEL: &str = "claude-sonnet-5";

/// The output ceiling for one round when `--max-tokens` is not given.
///
/// High enough for a long file in one call, and still a bound on a runaway reply (#598).
const DEFAULT_MAX_TOKENS: u32 = 64_000;

/// How many of the newest messages a `--compact-at` cut aims to keep.
///
/// Counted over the whole request, the turn's own messages included, so a turn long in tool
/// rounds can leave out every earlier one. No flag: #302 found no use for one.
const COMPACT_KEEP_RECENT: usize = 10;

/// `sandbx agent-run [--allow-…] -- <prompt>`
#[derive(Debug, clap::Args)]
pub struct AgentRun {
    #[command(flatten)]
    grants: Grants,

    /// Let a named agent answer.
    ///
    /// An agent is a file, `$XDG_CONFIG_HOME/sandbx/agents/NAME.md` or
    /// `~/.config/sandbx/agents/NAME.md`: a prompt, under an optional header between
    /// `+++` lines that takes `description`, `model` and `tools` as TOML.
    ///
    /// It can only narrow the run. A tool runs if the agent lists it and the run
    /// offers it, as `--allow-tool` and `--approve` say. An agent without `tools`
    /// has every tool the run offers, and one with an empty list has none. Its
    /// prompt is sent after `--system`, and its model wins over `--model`.
    ///
    /// `default` is the agent without a file, which adds nothing.
    #[arg(long, value_name = "NAME", default_value_t)]
    agent: AgentName,

    /// The model to ask, unless `--agent` names one that sets its own.
    #[arg(long, value_name = "NAME", default_value = DEFAULT_MODEL)]
    model: String,

    /// Cap the tokens the model may produce in one round.
    ///
    /// Bounds the answer, reasoning included, not the prompt. A round cut at the cap stops
    /// mid-sentence, and stderr says so when it is the turn's last round. A tool call it cuts
    /// does not run, and the model is asked for smaller steps; three such rounds in a row end
    /// the turn.
    #[arg(long = "max-tokens", value_name = "N", default_value_t = DEFAULT_MAX_TOKENS)]
    max_tokens: u32,

    /// Cap how many rounds of tool calls one turn may spend.
    ///
    /// A turn re-enters once per batch of tool calls, so this bounds how far a looping
    /// model can drive tool execution. A turn that hits the cap says so on stderr and is
    /// then asked once more, a round that may call no tool — `--no-wrap-up` refuses that
    /// one, so the cap is also the number of requests.
    #[arg(
        long = "max-rounds",
        value_name = "N",
        default_value_t = TurnLimits::default().max_rounds,
        value_parser = round_cap,
    )]
    max_rounds: usize,

    /// Do not spend one more request answering a turn that ran out of rounds.
    ///
    /// A turn that reaches `--max-rounds` is otherwise asked once more, a round that may
    /// call no tool, so the reply is prose and stdout gets an answer. This refuses that
    /// request, leaving stdout with whatever arrived before the cap. A saved session
    /// holds the tool work and resumes either way. The exit code is 2 either way.
    #[arg(long = "no-wrap-up")]
    pub(super) no_wrap_up: bool,

    /// Stop sending the oldest history once a request grows past this many tokens.
    ///
    /// Off unless given, and lossy: the oldest turns of a resumed conversation are left
    /// out of the request, nothing summarises them, and the model cannot see them. A cut
    /// aims to keep the newest ten messages, this turn's own included, and a turn that left
    /// any out says how many. Its own messages never are, so without `--session ID` there is
    /// nothing to leave. Resuming without the flag sends the whole history again.
    ///
    /// The figure is what the provider counted for the last request, which a turn's
    /// growth can carry past before the next cut. Set it below the model's context window
    /// with room to spare.
    #[arg(
        long = "compact-at",
        value_name = "TOKENS",
        value_parser = clap::value_parser!(u32).range(1..),
    )]
    compact_at: Option<u32>,

    /// Show the model's reasoning on stderr as it arrives.
    ///
    /// Asks for a summary of it, not the reasoning itself, which the API does not return.
    /// Stderr because stdout is the answer. Nothing of it is stored: a session transcript
    /// holds the same turns either way.
    ///
    /// Models before Claude 4.6 refuse the request outright rather than ignoring it.
    #[arg(long = "show-thinking")]
    pub(super) show_thinking: bool,

    /// Give the model a system prompt.
    ///
    /// Sent after whatever the run says about the tools it approved and the roots they
    /// can reach, neither of which it replaces.
    #[arg(long, value_name = "TEXT")]
    system: Option<String>,

    /// Let the model call a tool that does more than read. Repeatable.
    ///
    /// Without it only the read-only tools run — `read`, `ls`, `grep` and
    /// `find`. A `write`, an `edit` or a `bash` goes back to the model refused,
    /// which it is told about and may work around. Name a tool to approve it,
    /// or pass the flag bare to approve all seven.
    ///
    /// Approval is for the run, not for the call: `--allow-tool bash` lets the
    /// model run every command it chooses to, and nothing asks you in between
    /// unless `--approve call` does. The policy flags are still what bounds
    /// where an approved call can reach.
    // `Option<Vec<_>>` is what gives three states, as on `--allow-network`.
    #[arg(
        long = "allow-tool",
        value_name = "TOOL",
        num_args = 0..=1,
        value_parser = tool_name,
    )]
    pub(super) allow_tool: Option<Vec<BuiltinTool>>,

    /// Ask before each call instead of once from argv.
    ///
    /// `run`, the default, takes the whole answer from `--allow-tool`. `call` asks
    /// you on your terminal before each call that does more than read, within
    /// what `--allow-tool` already approved — it can only narrow that set, never
    /// widen it. Answer `y` for the one call, `n` to refuse it, or `a` to approve
    /// it and every later one like it this turn: after a `write` or an `edit`, both
    /// of those tools, and after a `bash`, `bash` alone. A call too long to show at
    /// once is shown in parts, and `y` and `a` count only once you have reached its
    /// end.
    ///
    /// `call` needs a terminal to ask on, and refuses the run without one rather
    /// than falling back to the argv answer. A terminal that goes away mid-run
    /// ends the turn there: the call being asked about and every call behind it
    /// are refused, nothing after them runs, and the run exits 3.
    #[arg(long, value_name = "WHEN", default_value = "run")]
    pub(super) approve: Approve,

    /// Save the conversation, and resume one by id.
    ///
    /// Bare, it starts a session and prints the id to resume it with. With an id,
    /// it sends that conversation's history ahead of the new prompt and appends the
    /// answer. Absent, `agent-run` reads and writes nothing, and `tui` starts a
    /// session as if it were given bare, unless `--no-session` is.
    ///
    /// A transcript is plaintext under `$XDG_STATE_HOME/sandbx/sessions`, created
    /// `0600`, and holds whatever a tool read into the conversation. Nothing expires
    /// it. Resuming one that somebody else can write is refused; one they can only read
    /// resumes and says so.
    // `Option<Option<_>>` and not `--allow-tool`'s `Option<Vec<_>>`: this flag names one
    // session, and a `Vec` would take `--session a --session b` and quietly use one.
    #[arg(long, value_name = "ID", num_args = 0..=1, value_parser = session_id)]
    session: Option<Option<SessionId>>,

    /// The prompt to send.
    // `last` keeps the separator meaningful: a prompt beginning with `-` needs no
    // quoting trick. Not a `///`, which would reach `--help`.
    #[arg(last = true, required = true, value_name = "PROMPT")]
    prompt: Vec<String>,
}

impl AgentRun {
    /// `--show-thinking`, as the two renderers take it.
    pub(super) fn reasoning(&self) -> Reasoning {
        if self.show_thinking {
            Reasoning::Shown
        } else {
            Reasoning::Hidden
        }
    }

    /// The policy these flags describe.
    ///
    /// The credential refusal is first: decidable from argv alone, and a
    /// working-directory refusal landing ahead of it would mask it. It may refuse where
    /// `sandbox-run` grants, never derive a narrower policy.
    pub fn policy(&self) -> Result<SandboxPolicy, PolicyError> {
        if self.grants.names_env(sandbx_auth::ENV_VAR) {
            return Err(PolicyError::HarnessCredential {
                name: sandbx_auth::ENV_VAR,
            });
        }

        self.grants.policy()
    }

    /// What `--model` said, which an agent's own model wins over.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The cap on what the model may produce in one round.
    pub fn max_tokens(&self) -> u32 {
        self.max_tokens
    }

    /// How many times the model may be asked within one turn.
    pub fn max_rounds(&self) -> usize {
        self.max_rounds
    }

    /// The bounds `--max-rounds` and `--compact-at` describe, as both subcommands take them.
    pub(super) fn limits(&self) -> TurnLimits {
        TurnLimits {
            max_rounds: self.max_rounds,
            compaction: self.compact_at.map(|budget_tokens| Compaction {
                budget_tokens,
                keep_recent: COMPACT_KEEP_RECENT,
            }),
            ..TurnLimits::default()
        }
    }

    /// The system prompt `--system` gave, before the approved tools and the roots are
    /// prepended to it.
    pub fn system(&self) -> Option<&str> {
        self.system.as_deref()
    }

    /// What `--session` asked for, its absence read as `agent-run` reads it.
    pub fn session(&self) -> SessionChoice<'_> {
        match &self.session {
            None => SessionChoice::Off,
            Some(None) => SessionChoice::New,
            Some(Some(id)) => SessionChoice::Resume(id),
        }
    }

    /// Whether `--session` was given, bare or with an id.
    pub(super) fn names_session(&self) -> bool {
        self.session.is_some()
    }

    /// The prompt, as one string.
    pub fn to_prompt(&self) -> String {
        self.prompt.join(" ")
    }

    /// Run one turn, stream the answer, and report the code to exit with.
    ///
    /// `0` for an answer the model finished, `2` for one a bound cut short —
    /// `--max-tokens` or `--max-rounds` — and `3` for a turn whose operator could no
    /// longer be asked.
    ///
    /// # Errors
    ///
    /// [`AgentError::EmptyPrompt`], [`AgentError::AgentFile`], [`AgentError::Policy`] and
    /// [`AgentError::Provider`] all land before any request goes out. A tool the policy
    /// refuses is not an error ([`AgentError`] says why).
    pub async fn execute(&self) -> Result<i32, AgentError> {
        let prompt = self.to_prompt();
        // The API rejects an empty text block with a 400, so letting it through buys a
        // round trip to be told what was knowable before it.
        if prompt.trim().is_empty() {
            return Err(AgentError::EmptyPrompt);
        }

        // Both before the credential and the session: a run with an agent to refuse or no
        // channel to ask on opens neither for a turn that will not happen.
        let agent = sandbx_agent_files::load(&self.agent, &|name| env::var_os(name))?;
        let tools = self.tool_set(&agent);
        let terminal = self.terminal(&tools)?;

        Stderr.note(&tools.approved_line());
        if let Some(line) = gate::agent_line(&agent) {
            Stderr.note(&line);
        }

        let mut conversation = drive::open(self.session())?;
        if let (SessionChoice::New, Some(id)) = (self.session(), conversation.id()) {
            // The id twice, because the second half is the line somebody copies.
            Stderr.note(&format!(
                "sandbx: session {id} started; resume it with --session {id}"
            ));
        }

        let answering = Answering { agent, tools };
        drive::run(self, &answering, prompt, &mut conversation, || {
            let render = Render::with(io::stdout(), io::stderr())
                .showing_thinking(self.reasoning())
                .rendering(Device::of(&io::stdout()), Device::of(&io::stderr()));
            Ok(Lines::new(render, terminal))
        })
        .await
    }

    /// The tools `agent` may use under `agent-run`, `tui` reading the flag its own way. It
    /// takes the agent so that no caller can have the run's own set by leaving the agent out.
    pub(super) fn tool_set(&self, agent: &Agent) -> ToolSet {
        ToolSet::from_flag(self.allow_tool.as_deref()).narrowed_by(agent)
    }

    /// The agent `--agent` names, once every agent file has been read and checked.
    ///
    /// # Errors
    ///
    /// [`AgentFileError`] for any of them, not only the one named.
    pub(super) fn agent_among_all(&self) -> Result<Agent, AgentFileError> {
        let lookup = |name: &str| env::var_os(name);
        let named = sandbx_agent_files::load_all(&lookup)?
            .into_iter()
            .find(|agent| agent.name == self.agent);

        // The default agent, which has no file, or the refusal of a name with none.
        named.map_or_else(|| sandbx_agent_files::load(&self.agent, &lookup), Ok)
    }

    /// The terminal this run will ask on, or `None` where it asks nobody.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoTerminal`] when `--approve call` was passed and there is no
    /// controlling terminal. Refused rather than served the argv answer, which would be
    /// fail-open against the request (`context/adr-0027-ask-by-default-under-tui.md`).
    fn terminal(&self, tools: &ToolSet) -> Result<Option<Terminal>, AgentError> {
        match self.approve {
            Approve::Run => Ok(None),
            Approve::Call => {
                let terminal =
                    Terminal::open().map_err(|source| AgentError::NoTerminal { source })?;
                // After the open: claiming the run will ask would be false for one that couldn't.
                Stderr.note(&tools.asking_line("on this terminal"));
                Ok(Some(terminal))
            }
        }
    }

    /// Record the turn's `messages` in `conversation`'s session, if it has one, with the
    /// figure and cut of the last request it streamed.
    ///
    /// `notes` takes the lines owed to a turn with nothing to store or history left out,
    /// which under `tui` must not reach the stderr the screen covers.
    pub(super) fn save(
        &self,
        conversation: &mut Conversation,
        messages: &[RequestMessage],
        usage: Option<PromptUsage>,
        withheld: usize,
        stop: StoredStop,
        notes: &mut impl Notes,
    ) -> Result<(), AgentError> {
        let recorded = conversation.record(messages, usage, withheld, stop);
        // Nothing was to be stored, so nothing is owed about it.
        let Some(id) = conversation.id() else {
            return Ok(());
        };

        let withheld = recorded.withheld;
        // Not off the figure alone: with compaction off, a turn interrupted before its first
        // request streamed hands back the stored floor, while what it sent withheld nothing.
        if self.compact_at.is_some() && withheld > 0 {
            let noun = if withheld == 1 { "message" } else { "messages" };
            notes.note(&format!(
                "sandbx: the model was not sent this session's oldest {withheld} {noun}, \
                 `--compact-at` having left them out"
            ));
        }

        match recorded.appended {
            Ok(()) => Ok(()),
            // Not an error: the turn's own exit code already says what happened, and a
            // turn that produced nothing at all has nothing to add.
            Err(SessionError::IncompleteTurn) => {
                notes.note(&format!(
                    "sandbx: the turn produced nothing to store in session {id}"
                ));
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// `agent-run`'s front: the answer on stdout, everything about it on stderr, asked on the
/// controlling terminal under `--approve call`. Nothing stops it but the turn itself.
pub(super) struct Lines<W, E> {
    render: Render<W, E>,

    /// The controlling terminal, `Some` only under `--approve call` until the turn's gate
    /// takes it. No suite here opens the real device ([`Terminal::open`]), nor the stderr
    /// an account falls back to.
    terminal: Option<Terminal>,

    /// What closing stdout came to, kept for the code.
    closed: Result<(), AgentError>,
}

impl<W: Write, E: Write> Lines<W, E> {
    pub(super) fn new(render: Render<W, E>, terminal: Option<Terminal>) -> Self {
        Self {
            render,
            terminal,
            closed: Ok(()),
        }
    }
}

impl<W: Write, E: Write> Front for Lines<W, E> {
    fn split<'a>(
        &'a mut self,
        tools: &'a ToolSet,
    ) -> (
        impl FnMut(&AgentEvent),
        impl CallGate,
        impl Future<Output = Stopped>,
    ) {
        let Self {
            render, terminal, ..
        } = self;
        (
            move |event: &AgentEvent| render.event(event),
            gate::ArgvGate::new(tools, terminal.take()),
            future::pending(),
        )
    }

    /// Refusals to stderr: that round asks nobody, so it has no terminal to write to either.
    fn wrap_up(
        &mut self,
        _: usize,
    ) -> (
        impl FnMut(&AgentEvent),
        impl FnMut(Settled<'_>),
        impl Future<Output = Stopped>,
    ) {
        let render = &mut self.render;
        render.separate();
        (
            move |event: &AgentEvent| render.event(event),
            |call: Settled<'_>| to_stderr(&gate::line(call)),
            future::pending(),
        )
    }

    fn close(&mut self, said: &[String]) {
        self.closed = self.render.finish(said);
    }

    /// Closed before the turn's own error is propagated: a turn that died mid-stream has
    /// already written part of an answer, and left the line it was on open.
    fn failed(&mut self, _: &TurnError) {
        let _ = self.render.finish(&[]);
    }

    /// A closed stdout last: the append has still happened, the transcript being the
    /// conversation and not what reached the terminal.
    fn give_back(self, code: Result<i32, AgentError>) -> Result<i32, AgentError> {
        code.and_then(|code| self.closed.map(|()| code))
    }
}

impl<W: Write, E: Write> Notes for Lines<W, E> {
    fn note(&mut self, line: &str) {
        Notes::note(&mut self.render, line);
    }
}

/// Accept a cap that still allows one request, and refuse anything else.
///
/// A zero never opens a stream, so the turn would report reaching a bound it never tested.
fn round_cap(value: &str) -> Result<usize, String> {
    match value.parse::<usize>().map_err(|error| error.to_string())? {
        0 => Err("a turn needs at least one round".to_owned()),
        rounds => Ok(rounds),
    }
}

/// Accept an id the store could look up, and refuse anything else.
///
/// At parse time rather than on open, so `--session ../../etc/passwd` is refused before
/// any I/O happens at all.
fn session_id(value: &str) -> Result<SessionId, String> {
    value
        .parse()
        .map_err(|error: SessionError| error.to_string())
}

#[cfg(test)]
#[path = "agent_run_tests.rs"]
mod tests;
