//! `sandbx tui`: one prompt, one turn, drawn on a screen a keypress can stop.
//!
//! Every flag and the policy are `agent-run`'s; what differs is where the turn is reported,
//! that an operator can end one mid-flight, that the session is saved unless `--no-session`
//! says otherwise, and that `--approve` defaults to `call`
//! (`context/adr-0027-ask-by-default-under-tui.md`). It asks on the screen, in `modal`, and no
//! line of the account reaches the stderr the screen covers: the transcript is printed once
//! the screen is given back, the alternate screen keeping nothing it showed (#224).
//!
//! The drawing crates — `sandbx-tui-transcript`, `sandbx-screen` and `sandbx-tui-input` —
//! take events and give back keys, and hold no policy, provider, session or gate: a renderer
//! that could decide anything would be a second place to look for what approved a call.
//! `deny.toml` refuses them a provider edge (#365).
//!
//! Light by intent, each a limit an operator meets: single-shot, the prompt from argv;
//! auto-follow with no scroll keys, so a line that scrolled off is back only in the
//! reprint; repainted only when an event arrives, a line is noted or a call starts, so the
//! screen does not move while a call runs.

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sandbx_agent_files::Agent;
use sandbx_approval::{ApprovalDecision, CallGate, Settled, ToolCall};
use sandbx_event::AgentEvent;
use sandbx_screen::{Page, Reasoning, Screen, Shown, Transcript};
use sandbx_session_bridge::{Conversation, SessionChoice};
use sandbx_tui_input::{Answers, Keys, Stopped};
use sandbx_turn::TurnError;

use super::drive::{self, Answering, Front};
use super::ending::counted;
use super::gate::{self, ToolSet};
use super::modal::{Modal, Shows};
use super::prompt::{Notes, Stderr, account};
use super::{AgentRun, Approve, Device};
use crate::AgentError;

/// The short and the long `--help` of `tui`'s own `--allow-tool` and `--approve`.
const ALLOW_TOOL_HELP: [&str; 2] = [
    "Limit which tools that do more than read may be asked about. Repeatable",
    "Limit which tools that do more than read may be asked about. Repeatable.

Without it you are asked before each `write`, `edit` and `bash`. Name a tool and only the \
ones named are asked about: a call to another goes back to the model refused, without a \
question. Bare, it names all seven. `read`, `ls`, `grep` and `find` run without a question \
either way.

Under `--approve run` nothing asks you, and this flag is what lets a tool run at all: \
without it only those four do, and `--allow-tool bash` lets the model run every command it \
chooses to. The policy flags are still what bounds where a call can reach.",
];
const APPROVE_HELP: [&str; 2] = [
    "Ask before each call, or decide once from argv",
    "Ask before each call, or decide once from argv.

`call`, the default, asks on the screen before each call that does more than read. Press \
`y` for the one call, `n` to refuse it, or `a` to approve it and every later one like it \
this turn: after a `write` or an `edit`, both of those tools, and after a `bash`, `bash` \
alone. Page down and page up scroll a call too long to show at once, and `y` and `a` count \
only once you have reached its end.

`run` asks nothing and takes the whole answer from `--allow-tool`: a tool it names runs \
without a question, and a `write`, an `edit` or a `bash` it leaves out is refused.

A terminal that goes away mid-run ends the turn there: the call being asked about and every \
call behind it are refused, nothing after them runs, and the run exits 3.",
];

/// `sandbx tui [--allow-…] -- <prompt>`
// The two flags that differ from `agent-run`'s. `mut_arg` panics on an id the flattened
// struct no longer has, so a rename there cannot leave `tui` on the other default unnoticed.
#[derive(Debug, clap::Args)]
#[command(
    mut_arg("allow_tool", |arg| {
        arg.help(ALLOW_TOOL_HELP[0]).long_help(ALLOW_TOOL_HELP[1])
    }),
    mut_arg("approve", |arg| {
        arg.default_value("call")
            .help(APPROVE_HELP[0])
            .long_help(APPROVE_HELP[1])
    })
)]
pub struct Tui {
    // Flattened rather than re-declared: a flag that means something else on one subcommand
    // is how a policy gets narrower there and nobody notices. The two above differ in what
    // leaving them out means, and say so in their own help.
    #[command(flatten)]
    run: AgentRun,

    /// Do not save the conversation.
    ///
    /// `tui` saves it by default, as a plaintext transcript that holds whatever a tool
    /// read and that nothing expires. With this flag no transcript is written, and the
    /// conversation is gone when the run ends. `agent-run` saves only under `--session`.
    #[arg(long = "no-session", conflicts_with = "session")]
    no_session: bool,
}

impl Tui {
    /// Draw one turn, and report the code to exit with.
    ///
    /// # Errors
    ///
    /// [`AgentError::NotATerminal`] lands after only [`AgentError::EmptyPrompt`], before the
    /// agent files, the policy and the credential. The rest are [`AgentRun::execute`]'s, plus
    /// [`AgentError::Screen`] and, where stderr is a terminal, [`AgentError::NoAuditHome`] and
    /// [`AgentError::AuditFile`], both before any request.
    pub async fn execute(&self) -> Result<i32, AgentError> {
        let prompt = self.run.to_prompt();
        if prompt.trim().is_empty() {
            return Err(AgentError::EmptyPrompt);
        }

        // Before the policy: the refusal needs none, and a run that cannot be drawn must not
        // read a credential on the way to finding that out.
        self.drawable(Device::of(&io::stdout()))?;

        // Every file and not the named one alone, so a broken one is met at startup.
        let agent = self.run.agent_among_all()?;
        let tools = self.tool_set(&agent);

        let mut approved = vec![tools.approved_line()];
        approved.extend(gate::agent_line(&agent));
        if matches!(self.run.approve, Approve::Call) {
            // Said as `agent-run` says it, where the question will be: an inert flag
            // announced as active would be false, and silence would read as consent.
            approved.push(tools.asking_line("on this screen"));
        }
        // Before the screen as well as on it, so a redirected log has them ahead of every call
        // they approved. Not on a terminal stderr, where the reprint already carries them.
        let shown = Device::of(&io::stderr());
        if shown == Device::Redirected {
            for line in &approved {
                Stderr.note(line);
            }
        }

        // Before the policy, because building the context can emit a record, and before the
        // session, which a refusal here would leave behind empty. The cost is an empty audit
        // file where anything after this refuses the run.
        let audit = trail(shown, &|name| env::var_os(name))?;

        // Ahead of the policy for `drive::run`'s reason; the pane being the only place a
        // command's text was drawn is why this path in particular needs the id on the trail.
        let mut conversation = drive::open(self.session()).inspect_err(|_| {
            if !self.run.names_session() {
                Stderr.note("sandbx: `tui` saves the conversation unless `--no-session` is given");
            }
        })?;
        if let (SessionChoice::New, Some(id)) = (self.session(), conversation.id()) {
            // No command to resume it: a session that stores no turn is removed below.
            Stderr.note(&format!("sandbx: session {id} started"));
        }

        let answering = Answering { agent, tools };
        let code = drive::run(
            &self.run,
            &answering,
            prompt.clone(),
            &mut conversation,
            || {
                Drawn::enter(
                    &prompt,
                    &approved,
                    shown,
                    audit,
                    self.run.reasoning(),
                    self.run.approve,
                )
            },
        )
        .await;

        // Whatever the run came to, a refused policy included, and once the screen is gone.
        if let Some(line) = left(conversation) {
            Stderr.note(&line);
        }

        code
    }

    /// The tools `agent` may use in this run.
    ///
    /// Decided by the same `--approve` that decides whether [`Drawn`] asks: a set made for
    /// asking, over a gate that asks nobody, would run every tool.
    fn tool_set(&self, agent: &Agent) -> ToolSet {
        let allowed = self.run.allow_tool.as_deref();
        match self.run.approve {
            Approve::Run => ToolSet::from_flag(allowed),
            Approve::Call => ToolSet::from_flag_asking(allowed),
        }
        .narrowed_by(agent)
    }

    /// The session this run keeps, a new one unless a flag says otherwise.
    fn session(&self) -> SessionChoice<'_> {
        match self.run.session() {
            _ if self.no_session => SessionChoice::Off,
            SessionChoice::Off => SessionChoice::New,
            given => given,
        }
    }

    /// Whether this run can be drawn at all.
    ///
    /// `stdout` is passed in rather than read here: under `cargo test` file descriptor 1 is
    /// still the developer's own terminal, so a check that read it would answer differently
    /// depending on where the tests were run.
    ///
    /// # Errors
    ///
    /// [`AgentError::NotATerminal`] where stdout is not one.
    fn drawable(&self, stdout: Device) -> Result<(), AgentError> {
        if stdout == Device::Redirected {
            return Err(AgentError::NotATerminal);
        }

        Ok(())
    }
}

/// Finish with `conversation`, and say how to come back to its session or that it is gone;
/// `None` where there was none.
///
/// A removal that failed is a line and not the code, which answers what the turn did.
fn left(conversation: Conversation) -> Option<String> {
    let id = conversation.id()?.clone();
    Some(match conversation.close() {
        // Not "saved": a turn that failed to store leaves what was there before it.
        Ok(Some(id)) => {
            format!("sandbx: resume session {id} with `sandbx tui --session {id} -- PROMPT`")
        }
        Ok(None) => format!("sandbx: session {id} stored no turn, so it is removed"),
        Err(error) => format!(
            "sandbx: session {id} stored no turn and could not be removed: {}",
            crate::error_line(&error)
        ),
    })
}

/// The file this run's audit trail goes to from here on, or `None` where stderr is not a
/// terminal and keeps it (#485).
///
/// The alternate screen neither redirects a terminal stderr nor gives back what was
/// written to it, so a record would land in the pane and die with it. Any terminal
/// counts, not only the one drawn on.
///
/// # Errors
///
/// [`AgentError::NoAuditHome`] and [`AgentError::AuditFile`].
fn trail(
    stderr: Device,
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, AgentError> {
    if stderr == Device::Redirected {
        return Ok(None);
    }

    let directory = sandbx_session_paths::audit_directory(lookup).ok_or(AgentError::NoAuditHome)?;
    sandbx_logging::write_to(&directory)
        .map(Some)
        .map_err(AgentError::AuditFile)
}

/// `tui`'s front: the turn drawn on a screen, asked on it under `--approve call`, and
/// stopped by a key.
struct Drawn {
    /// One lock because the turn hands out two writers, `observe` and the gate's `settled`,
    /// that meet at the same transcript; a `Mutex`, not a `RefCell`, so the turn's future
    /// stays `Send`.
    pane: Mutex<Pane>,
    keys: Keys,
    /// Whether `--approve call` asks on the screen; argv is the whole answer otherwise.
    asks: bool,
    /// Where stderr goes, read before the screen covered it.
    shown: Device,
    /// The file the audit trail goes to, where stderr does not take it.
    audit: Option<PathBuf>,
}

impl Drawn {
    /// Take the screen, under `prompt` and the `approved` lines.
    ///
    /// # Errors
    ///
    /// [`AgentError::Screen`] where the screen cannot be entered.
    fn enter(
        prompt: &str,
        approved: &[String],
        shown: Device,
        audit: Option<PathBuf>,
        reasoning: Reasoning,
        approve: Approve,
    ) -> Result<Self, AgentError> {
        let mut transcript = Transcript::new(prompt, reasoning);
        for line in approved {
            transcript.note(line);
        }

        // The screen before the keys: without raw mode ctrl-c is a signal, and the reader
        // would never see the key that is supposed to stop the turn. The approved lines are
        // in `said` only where `execute` did not already write them, so a reprint that fails
        // still leaves them on a terminal stderr.
        let pane = Mutex::new(Pane {
            screen: Screen::enter(transcript).map_err(AgentError::Screen)?,
            said: match shown {
                Device::Terminal => approved.to_vec(),
                Device::Redirected => Vec::new(),
            },
            trail_lost: false,
        });
        let keys = Keys::listen();
        paint(&pane, |_| {});

        Ok(Self {
            pane,
            keys,
            asks: matches!(approve, Approve::Call),
            shown,
            audit,
        })
    }

    /// The pane, once the turn's futures and the borrows they held have ended. Every paint
    /// ran on this task, so one that panicked would have unwound past here already.
    fn pane(&mut self) -> &mut Pane {
        self.pane
            .get_mut()
            .expect("a paint that panicked unwinds past this frame")
    }
}

impl Front for Drawn {
    fn split<'a>(
        &'a mut self,
        tools: &'a ToolSet,
    ) -> (
        impl FnMut(&AgentEvent),
        impl CallGate,
        impl Future<Output = Stopped>,
    ) {
        let Self {
            pane, keys, asks, ..
        } = self;
        let pane = &*pane;
        let modal = asks.then(|| Modal::new(pane, keys.answers()));
        (
            move |event: &AgentEvent| show(pane, event),
            Gate {
                argv: gate::ArgvGate::new(tools, modal),
                pane,
            },
            keys.stop(),
        )
    }

    /// A refused call has no row to replace, so its line lands as a note.
    fn wrap_up(
        &mut self,
        rounds: usize,
    ) -> (
        impl FnMut(&AgentEvent),
        impl FnMut(Settled<'_>),
        impl Future<Output = Stopped>,
    ) {
        // Ahead of the request: the status bar counts this round too, and would otherwise
        // read one past `--max-rounds` with nothing saying why.
        self.note(&format!(
            "sandbx: out of rounds after {}; asking once more, with no tool",
            counted(rounds)
        ));

        let Self { pane, keys, .. } = self;
        let pane = &*pane;
        let mut notes = pane;
        (
            move |event: &AgentEvent| show(pane, event),
            move |call: Settled<'_>| notes.note(&gate::line(call)),
            keys.stop(),
        )
    }

    /// Noted from here on and never drawn: the screen is about to go, and a paint here is a
    /// write that can stall on a paused terminal.
    fn close(&mut self, said: &[String]) {
        let pane = self.pane();
        pane.screen.close();
        for line in said {
            pane.note(line);
        }
    }

    /// In the reprint only where stderr went elsewhere: `main` prints the error once it is
    /// returned, which a terminal would otherwise read twice.
    fn failed(&mut self, error: &TurnError) {
        let shown = self.shown;
        let pane = self.pane();
        pane.screen.close();
        if shown == Device::Redirected {
            let line = format!("sandbx: {}", crate::error_line(error));
            pane.screen.paint(|transcript| transcript.note(&line));
        }
    }

    fn give_back(mut self, code: Result<i32, AgentError>) -> Result<i32, AgentError> {
        let audit = self.audit.take();
        let pane = self.pane();
        // Not drawn on a screen about to go, whichever way the turn ended.
        pane.screen.close();
        // Asked before whether a write failed, and not reordered: one that fails between the
        // two questions is then said as still being written, and not at all the other way round.
        let writing = sandbx_logging::writing();
        // A call a stop abandoned can lose its record after the last one settled.
        pane.note_lost_trail();
        if let Some(path) = audit {
            pane.note(&trail_line(&path, writing));
        }

        let Self {
            pane,
            keys: _keys,
            shown,
            ..
        } = self;
        let Pane { screen, said, .. } = pane
            .into_inner()
            .expect("a paint that panicked unwinds past this frame");
        let (printed, failed) = screen.give_back();

        given_back(
            code,
            failed,
            &printed,
            &said,
            shown,
            &mut io::stdout(),
            &mut io::stderr(),
        )
    }
}

impl Notes for Drawn {
    fn note(&mut self, line: &str) {
        self.pane().note(line);
    }
}

/// Where the audit trail of this run is, as its last line says it, and that it may lack its
/// end where a record is still `writing`: a stop abandons a read whose record is stalled.
fn trail_line(path: &Path, writing: bool) -> String {
    // Spelled, the path being the environment's and the line a terminal's.
    let path = gate::spelled(&path.to_string_lossy());
    let lacking = if writing {
        ", which may lack its last records: they were still being written"
    } else {
        ""
    };
    format!("sandbx: the audit trail of this run is in {path}{lacking}")
}

/// Write what the run has to say on a terminal the screen has given back, and report the
/// code.
///
/// `printed`, the transcript, first and always: the alternate screen took every row with
/// it, the answer and every line in `said` among them. `said` again where `shown` is
/// redirected or the reprint could not be written, a failed turn owing it as much as a
/// finished one. A latched draw failure is one more line and not the code: the code answers
/// what the turn did, which a failed draw is not (#257). `agent-run` does the opposite with
/// a stdout it could not write, that being the channel the answer came back on. The writers
/// are arguments so the order is a unit test.
///
/// `write!` and not `eprintln!`: when the screen was the terminal that hung up, both are
/// the same dead descriptor, and a panicking macro here would lose the code the turn earned
/// (#264).
fn given_back(
    code: Result<i32, AgentError>,
    failed: Option<io::Error>,
    printed: &str,
    said: &[String],
    shown: Device,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<i32, AgentError> {
    let reprinted = out
        .write_all(printed.as_bytes())
        .and_then(|()| out.flush())
        .is_ok();

    if shown == Device::Redirected || !reprinted {
        for line in said {
            // Through `account`, for the reset a terminal stderr is owed.
            let _ = err.write_all(account(shown, line).as_bytes());
        }
    }

    // After the account: a failed turn's own error is the last line, and `main`'s.
    let code = code?;

    // Through the variant and `error_line`, so the line is the one `main` would have
    // printed had this stayed the return value.
    if let Some(error) = failed {
        let _ = writeln!(
            err,
            "sandbx: {}",
            crate::error_line(&AgentError::Screen(error))
        );
    }

    Ok(code)
}

/// The screen, and the account noted on it.
struct Pane {
    screen: Screen,
    /// Every line of the account, in order, for a stderr the reprint does not reach.
    said: Vec<String>,
    /// Whether the account already says that the audit trail stopped.
    trail_lost: bool,
}

impl Pane {
    /// Note, once a run, that the audit file stopped taking records.
    fn note_lost_trail(&mut self) {
        if self.trail_lost {
            return;
        }
        if let Some(why) = sandbx_logging::failure() {
            self.trail_lost = true;
            self.note(&format!(
                "sandbx: the audit trail can no longer be written ({why}), so every further \
                 call in this run is refused"
            ));
        }
    }

    /// A call ended: its line replaces the row naming it, in one frame, so no frame shows
    /// the call both running and settled. Kept as [`Notes::note`] keeps a line.
    fn settle(&mut self, id: &str, line: &str) {
        self.screen.paint(|transcript| transcript.settle(id, line));
        self.said.push(line.to_string());
    }
}

impl Notes for Pane {
    /// Into the transcript, and kept: the screen takes the line with it when it goes.
    fn note(&mut self, line: &str) {
        self.screen.paint(|transcript| transcript.note(line));
        self.said.push(line.to_string());
    }
}

/// The pane as the seams share it: a line is noted as [`paint`] draws, not at all under a
/// poisoned lock.
impl Notes for &Mutex<Pane> {
    fn note(&mut self, line: &str) {
        if let Ok(mut pane) = self.lock() {
            pane.note(line);
        }
    }
}

/// Draw `event`, or note a cut call: it never settles, so nothing else says it did not run
/// or parts the rounds either side of it.
fn show(mut pane: &Mutex<Pane>, event: &AgentEvent) {
    match event {
        AgentEvent::ToolCallCut { name, .. } => pane.note(&gate::cut_line(name)),
        _ => paint(pane, |transcript| transcript.event(event)),
    }
}

/// Change the transcript and redraw, or do nothing at all.
///
/// A poisoned lock is a panic already unwinding, whose terminal `Screen::drop` is about to
/// restore; panicking again here would replace that account with this one.
fn paint(pane: &Mutex<Pane>, change: impl FnOnce(&mut Transcript)) {
    if let Ok(mut pane) = pane.lock() {
        pane.screen.paint(change);
    }
}

/// The question goes on the screen, which alone says whether it was drawn; a poisoned lock
/// reports it undrawn as well.
impl Shows for &Mutex<Pane> {
    fn show(&mut self, lines: &[&str]) -> Shown {
        self.lock()
            .map_or(Shown::Undrawn, |mut pane| pane.screen.ask(lines))
    }

    fn hint(&mut self, line: &str) -> Shown {
        self.lock()
            .map_or(Shown::Undrawn, |mut pane| pane.screen.hint(line))
    }

    fn scroll(&mut self, page: Page) -> Shown {
        self.lock()
            .map_or(Shown::Undrawn, |mut pane| pane.screen.scroll(page))
    }

    fn clear(&mut self) {
        paint(self, Transcript::answered);
    }
}

/// The gate `tui` drives: argv decides, an operator may narrow it on the screen, and every
/// call is drawn.
struct Gate<'a> {
    /// `agent-run`'s gate, asking on the screen under `--approve call` and nobody
    /// otherwise. Delegated to whole, which is what keeps argv's answer one answer.
    argv: gate::ArgvGate<'a, Modal<&'a Mutex<Pane>, Answers>>,
    pane: &'a Mutex<Pane>,
}

/// What the model is told of a call refused because the audit trail stopped.
///
/// Says no flag lifts it, as `gate`'s own refusal does: a retry spends a round on nothing.
const UNRECORDED: &str = "the audit trail of this run can no longer be written, so no further \
                          call will run; no flag lifts this, and only a new run can";

impl CallGate for Gate<'_> {
    /// Refused where the audit file has failed, a read included: a run must not go on acting
    /// unrecorded. Asked first, so no operator is asked about a call that cannot run, and of
    /// `sandbx_logging` each time, so a gate built for a later turn refuses too.
    ///
    /// Otherwise delegated, never re-derived: a second reading of the tool set here is the
    /// divergence nobody notices until a `bash` runs.
    ///
    /// An allowed call is named on the screen until it settles, and only an allowed one: a
    /// refusal never ran, and says so as it settles (#169).
    fn approve(&mut self, call: ToolCall<'_>) -> ApprovalDecision {
        if sandbx_logging::failure().is_some() {
            if let Ok(mut pane) = self.pane.lock() {
                pane.note_lost_trail();
            }
            return ApprovalDecision::Deny {
                reason: UNRECORDED.to_owned(),
            };
        }

        let decision = self.argv.approve(call);
        if decision == ApprovalDecision::Allow {
            paint(self.pane, |transcript| {
                transcript.run(call.id, &gate::describe(call.tool, call.input));
            });
        }
        decision
    }

    /// The same line `agent-run` writes, through the pane: `ArgvGate::settled` puts it on
    /// stderr, which the alternate screen neither redirects nor gives back. It replaces the
    /// row naming the call, which a call refused before it ran never had. A read a stop
    /// abandoned settles while its thread may still run: the row follows the settling.
    fn settled(&mut self, call: Settled<'_>) {
        let line = gate::line(call);
        if let Ok(mut pane) = self.pane.lock() {
            pane.settle(call.id, &line);
            pane.note_lost_trail();
        }
    }
}

#[cfg(test)]
#[path = "tui_tests.rs"]
mod tests;
