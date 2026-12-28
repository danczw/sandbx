use super::super::gate::{self, ToolSet};
use super::super::prompt::{Notes, Terminal};
use super::super::render::tests::{stop, text};
use super::super::{AgentRun, orientation};
use super::{Answering, Front, drive};
use crate::AgentError;
use clap::Parser;
use sandbx_agent_files::Agent;
use sandbx_approval::{ApprovalDecision, CallGate, Settled, ToolCall};
use sandbx_core::{SandboxPolicy, VettedPath};
use sandbx_event::{AgentEvent, StopReason};
use sandbx_prompt::Prompt;
use sandbx_provider::{EventStream, ProviderError};
use sandbx_session_bridge::{Conversation, SessionChoice};
use sandbx_session_id::SessionId;
use sandbx_session_message::TurnStop as StoredStop;
use sandbx_session_store::SessionStore;
use sandbx_tools::{BuiltinTool, ExecutionContext};
use sandbx_tui_input::Stopped;
use sandbx_turn::TurnError;
use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::{fs, future};

/// One request of a scripted turn.
pub(crate) enum Round {
    Streams(Vec<AgentEvent>),
    /// A stop that lands while the model is still writing.
    StoppedBy(Stopped),
    /// A request the provider refuses outright.
    Fails,
}

/// The stop a scripted turn is raced against, fired by the request it lands in.
#[derive(Clone, Default)]
pub(crate) struct Stop(Rc<StopState>);

#[derive(Default)]
pub(crate) struct StopState {
    fired: Cell<Option<Stopped>>,
    /// The task waiting on the stop, woken when it fires: nothing else polls it again.
    waker: Cell<Option<Waker>>,
}

impl Stop {
    fn fire(&self, stopped: Stopped) {
        self.0.fired.set(Some(stopped));
        if let Some(waker) = self.0.waker.take() {
            waker.wake();
        }
    }

    fn stopped(&self) -> impl Future<Output = Stopped> + '_ {
        future::poll_fn(|cx| match self.0.fired.get() {
            Some(stopped) => Poll::Ready(stopped),
            None => {
                self.0.waker.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
    }
}

/// What a scripted turn sent, and the code it exits with.
pub(crate) struct Driven {
    pub(crate) sent: Vec<Prompt>,
    pub(crate) code: Result<i32, AgentError>,
}

/// Drive `rounds` through [`drive`] on the front `front` builds, under `policy`, composing
/// the system prompt the way [`super::run`] does.
///
/// A script of rounds, not one: a turn out of rounds is asked again with no tool call
/// allowed, so a capped turn opens two streams.
pub(crate) fn driven<F: Front>(
    args: &AgentRun,
    policy: SandboxPolicy,
    rounds: Vec<Round>,
    conversation: &mut Conversation,
    front: impl FnOnce(Stop) -> F,
) -> Driven {
    let answering = answering(args, Agent::default());
    driven_as(&answering, args, policy, rounds, conversation, front)
}

/// `agent` answering with the tools `agent-run` gives it.
fn answering(args: &AgentRun, agent: Agent) -> Answering {
    let tools = args.tool_set(&agent);
    Answering { agent, tools }
}

/// [`driven`], with `answering` answering.
fn driven_as<F: Front>(
    answering: &Answering,
    args: &AgentRun,
    policy: SandboxPolicy,
    rounds: Vec<Round>,
    conversation: &mut Conversation,
    front: impl FnOnce(Stop) -> F,
) -> Driven {
    let Answering { agent, tools } = answering;
    let system = orientation::system_prompt(&policy, tools, args.system(), agent);
    let ctx = ExecutionContext::new(policy);
    let stop = Stop::default();
    let front = front(stop.clone());
    let mut sent = Vec::new();
    let mut rounds = rounds.into_iter();

    let code = runtime().block_on(drive(
        args,
        answering,
        |request| {
            sent.push(request);
            future::ready(match rounds.next().expect("one more round was asked for") {
                Round::Streams(events) => Ok(canned(events)),
                Round::StoppedBy(stopped) => {
                    stop.fire(stopped);
                    Ok(silent())
                }
                Round::Fails => Err(ProviderError::ApiError {
                    status: Some(500),
                    kind: "api_error".to_owned(),
                    message: "overloaded".to_owned(),
                }),
            })
        },
        &ctx,
        system,
        front,
        conversation,
    ));

    Driven { sent, code }
}

/// An `EventStream` that replays `events` and then ends. `fuse()` because `EventStream`
/// promises a `FusedStream`: a caller may poll past its end without panicking.
pub(crate) fn canned(events: Vec<AgentEvent>) -> EventStream {
    use futures_util::StreamExt;
    Box::pin(futures_util::stream::iter(events.into_iter().map(Ok)).fuse())
}

/// An `EventStream` that never yields, as a model still thinking does.
pub(crate) fn silent() -> EventStream {
    Box::pin(futures_util::stream::pending())
}

/// A current-thread runtime rather than `#[tokio::test]`: `rt` is already on for the
/// binary, and `macros` is not. Timers are not optional — `run_turn` arms a per-round
/// timeout and panics without one.
pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a current-thread runtime")
}

/// A conversation with no session behind it.
pub(crate) fn off(prompt: &str) -> Conversation {
    let (mut conversation, _) =
        Conversation::open(SessionChoice::Off, &|_| None).expect("nothing to open");
    conversation.ask(prompt.to_owned());
    conversation
}

/// A temporary directory standing in for `$XDG_STATE_HOME`, and the store under it.
pub(crate) fn sessions() -> Sessions {
    let root = tempfile::tempdir().expect("a temp dir");
    // Where `Conversation::open` keeps them, spelled out rather than asked for.
    let store = SessionStore::new(root.path().join("sandbx/sessions"));
    Sessions { root, store }
}

/// What [`sessions`] made, under the directory that has to outlive it.
pub(crate) struct Sessions {
    root: tempfile::TempDir,
    pub(crate) store: SessionStore,
}

impl Sessions {
    pub(crate) fn open(&self, choice: SessionChoice<'_>, prompt: &str) -> Conversation {
        let home = self.root.path().as_os_str().to_owned();
        let lookup = |name: &str| (name == "XDG_STATE_HOME").then(|| home.clone());
        let (mut conversation, _) = Conversation::open(choice, &lookup).expect("it opens");
        conversation.ask(prompt.to_owned());
        conversation
    }

    /// `prompt` in a session of its own.
    pub(crate) fn started(&self, prompt: &str) -> Conversation {
        self.open(SessionChoice::New, prompt)
    }

    /// `prompt` resuming the one stored session.
    pub(crate) fn resumed(&self, prompt: &str) -> Conversation {
        self.open(SessionChoice::Resume(&only_session(&self.store)), prompt)
    }

    /// The one stored transcript, by name rather than by resuming it: a conversation the
    /// test still holds keeps it locked.
    pub(crate) fn transcript(&self) -> PathBuf {
        let id = only_session(&self.store);
        self.store.root().join(format!("{id}.jsonl"))
    }
}

/// The id of the one session in `store`.
pub(crate) fn only_session(store: &SessionStore) -> SessionId {
    let mut ids: Vec<String> = fs::read_dir(store.root())
        .expect("the store exists")
        .map(|entry| {
            entry
                .expect("a readable entry")
                .file_name()
                .to_string_lossy()
                .trim_end_matches(".jsonl")
                .to_owned()
        })
        .collect();
    ids.sort();
    assert_eq!(ids.len(), 1, "expected one transcript, got {ids:?}");
    ids[0].parse().expect("a stored name is a valid id")
}

/// A round asking for `ls`. A default policy grants nothing, so the call comes back
/// `is_error`: still a `tool_result`, which is what makes the turn re-enter and meet the cap.
pub(crate) fn asking_for_ls(reason: StopReason) -> Vec<AgentEvent> {
    vec![
        text("looking"),
        AgentEvent::ToolCallRequested {
            id: "call_1".to_owned(),
            name: "ls".to_owned(),
            input: serde_json::json!({ "path": "/nowhere" }),
        },
        stop(reason),
    ]
}

/// What a [`Recording`] front was shown.
#[derive(Default)]
struct Record {
    written: String,
    /// Every line of the account, in order: settled calls, notes, then the ending.
    said: Vec<String>,
}

/// A front that keeps what it is shown and stops when the script says so.
struct Recording<'r> {
    record: &'r mut Record,
    stop: Stop,
}

/// Argv's gate, reporting each call into the record rather than to stderr.
struct Reporting<'r, G> {
    argv: G,
    said: &'r mut Vec<String>,
}

impl<G: CallGate> CallGate for Reporting<'_, G> {
    fn approve(&mut self, call: ToolCall<'_>) -> ApprovalDecision {
        self.argv.approve(call)
    }

    fn settled(&mut self, call: Settled<'_>) {
        self.said.push(gate::line(call));
    }
}

impl Front for Recording<'_> {
    fn split<'a>(
        &'a mut self,
        tools: &'a ToolSet,
    ) -> (
        impl FnMut(&AgentEvent),
        impl CallGate,
        impl Future<Output = Stopped>,
    ) {
        let Record { written, said } = &mut *self.record;
        (
            move |event: &AgentEvent| {
                if let AgentEvent::Text { delta } = event {
                    written.push_str(delta);
                }
            },
            Reporting {
                argv: gate::ArgvGate::new(tools, None::<Terminal>),
                said,
            },
            self.stop.stopped(),
        )
    }

    fn wrap_up(
        &mut self,
        _: usize,
    ) -> (
        impl FnMut(&AgentEvent),
        impl FnMut(Settled<'_>),
        impl Future<Output = Stopped>,
    ) {
        let Record { written, said } = &mut *self.record;
        (
            move |event: &AgentEvent| {
                if let AgentEvent::Text { delta } = event {
                    written.push_str(delta);
                }
            },
            move |call: Settled<'_>| said.push(gate::line(call)),
            self.stop.stopped(),
        )
    }

    fn close(&mut self, said: &[String]) {
        self.record.said.extend_from_slice(said);
    }

    fn failed(&mut self, _: &TurnError) {}

    fn give_back(self, code: Result<i32, AgentError>) -> Result<i32, AgentError> {
        code
    }
}

impl Notes for Recording<'_> {
    fn note(&mut self, line: &str) {
        self.record.said.push(line.to_owned());
    }
}

fn agent_run(argv: &[&str]) -> AgentRun {
    match crate::Cli::parse_from(argv).command {
        crate::Command::AgentRun(args) => args,
        other => panic!("{other:?} is not agent-run"),
    }
}

/// `rounds` driven on a recording front in a session of their own: what was shown, the
/// code, and what the session stored.
fn recorded(args: &AgentRun, rounds: Vec<Round>) -> (Record, Driven, Sessions) {
    let sessions = sessions();
    let mut record = Record::default();
    let driven = driven(
        args,
        SandboxPolicy::default(),
        rounds,
        &mut sessions.started(&args.to_prompt()),
        |stop| Recording {
            record: &mut record,
            stop,
        },
    );

    (record, driven, sessions)
}

/// Every stop keeps the rounds it finished and loses the one the model was still writing
/// (#271), stored under a stop naming who stopped it. A hangup is accounted for as itself,
/// not as an interrupt the operator never made, and exits 3, the code a lost gate already
/// takes (#264).
///
/// Codes as literals, so a const renumbered under a claim `README.md` and `SECURITY.md` both
/// make fails here.
#[test]
fn a_stop_keeps_the_rounds_it_finished_and_names_who_stopped() {
    let args = agent_run(&["sandbx", "agent-run", "--", "go"]);

    for (stopped, code, stored) in [
        (Stopped::Pressed, 2, StoredStop::Interrupted),
        (Stopped::Gone, 3, StoredStop::HungUp),
    ] {
        let (record, driven, sessions) = recorded(
            &args,
            vec![
                Round::Streams(asking_for_ls(StopReason::ToolUse)),
                Round::StoppedBy(stopped),
            ],
        );

        assert_eq!(driven.code.expect("not a failure"), code, "{stopped:?}");
        assert_eq!(
            driven.sent.len(),
            2,
            "{stopped:?}: the stop opened no request"
        );

        let kept = sessions
            .store
            .resume(&only_session(&sessions.store))
            .expect("a resumable turn");
        // The prompt, the round that asked for `ls`, and its result: not the round stopped.
        assert_eq!(
            kept.messages().len(),
            3,
            "{stopped:?}: the finished round was lost"
        );
        assert_eq!(kept.last_stop(), Some(stored), "{stopped:?}");

        let line = record
            .said
            .iter()
            .find(|line| line.contains("In a saved session"))
            .unwrap_or_else(|| panic!("{stopped:?}: no stop line in {:?}", record.said));
        assert_eq!(
            line.contains("interrupted"),
            stopped == Stopped::Pressed,
            "a hangup read as an interrupt, or a keypress did not: {line}"
        );
        // The model was writing, so there is no call to say anything of.
        assert!(
            line.ends_with("is lost if the model was still writing"),
            "{stopped:?}: a call was accounted for: {line}"
        );
    }
}

/// A turn that fails after a round's calls were answered stores that round under a `failed`
/// stop and still exits as the failure, so a resume knows what they did (#548).
#[test]
fn a_failed_turn_stores_its_answered_rounds() {
    let args = agent_run(&["sandbx", "agent-run", "--", "go"]);
    let (_, driven, sessions) = recorded(
        &args,
        vec![
            Round::Streams(asking_for_ls(StopReason::ToolUse)),
            Round::Fails,
        ],
    );

    let error = driven.code.expect_err("the second request failed");
    assert!(
        matches!(error, AgentError::Turn(TurnError::Provider(_))),
        "got {error:?}"
    );

    let kept = sessions
        .store
        .resume(&only_session(&sessions.store))
        .expect("a resumable turn");
    assert_eq!(
        kept.messages().len(),
        3,
        "the prompt, the round that asked for `ls`, and its result"
    );
    assert!(
        kept.pending_call(),
        "it ends on a result the model never answered, as a capped turn does"
    );
    assert_eq!(
        kept.last_stop(),
        Some(StoredStop::Failed),
        "a resume is told the turn failed, not that it was capped or stopped"
    );
}

/// A turn the output limit kept cutting exits 2 as any bound does, naming the flag, and is
/// asked for no summary: a fourth request would find the script empty.
#[test]
fn a_turn_cut_three_times_exits_as_a_bound() {
    let args = agent_run(&["sandbx", "agent-run", "--", "go"]);
    let cut = || {
        Round::Streams(vec![
            AgentEvent::ToolCallCut {
                id: "call_1".to_owned(),
                name: "write".to_owned(),
            },
            stop(StopReason::MaxTokens),
        ])
    };

    let (record, driven, sessions) = recorded(&args, vec![cut(), cut(), cut()]);

    assert_eq!(driven.code.expect("not a failure"), 2, "{:?}", record.said);
    assert_eq!(driven.sent.len(), 3, "no wrap-up round is asked for");
    let [line] = &record.said[..] else {
        panic!("not one line: {:?}", record.said)
    };
    assert!(line.contains("`--max-tokens`"), "{line}");

    let kept = sessions
        .store
        .resume(&only_session(&sessions.store))
        .expect("a resumable turn");
    assert_eq!(
        kept.messages().len(),
        7,
        "the prompt, then three rounds and their answers"
    );
    assert_eq!(kept.last_stop(), Some(StoredStop::Failed));
}

/// A stop in the wrap-up round keeps the turn as the cap left it (#232), says so ahead of
/// the cap's own line, and keeps the stop's code: the cap's 2 must not lower a hangup's 3.
#[test]
fn a_stop_in_the_wrap_up_round_keeps_the_turn_the_cap_left() {
    let args = agent_run(&["sandbx", "agent-run", "--max-rounds", "1", "--", "go"]);

    for (stopped, code) in [(Stopped::Pressed, 2), (Stopped::Gone, 3)] {
        let (record, driven, sessions) = recorded(
            &args,
            vec![
                Round::Streams(asking_for_ls(StopReason::ToolUse)),
                Round::StoppedBy(stopped),
            ],
        );

        assert_eq!(driven.code.expect("not a failure"), code, "{stopped:?}");
        assert_eq!(
            driven.sent.len(),
            2,
            "{stopped:?}: no wrap-up round was asked"
        );

        let kept = sessions
            .store
            .resume(&only_session(&sessions.store))
            .expect("a resumable turn");
        assert_eq!(
            kept.messages().len(),
            3,
            "{stopped:?}: the capped turn was not kept"
        );
        assert_eq!(
            kept.last_stop(),
            Some(StoredStop::RoundLimit),
            "{stopped:?}: stored as the stop and not as the cap"
        );

        let ending: Vec<_> = record
            .said
            .iter()
            .skip_while(|line| !line.contains("wrap-up round"))
            .collect();
        let [stopping, capped, ..] = &ending[..] else {
            panic!("{stopped:?}: no stop then cap in {:?}", record.said)
        };
        assert!(
            !stopping.contains("stored"),
            "{stopped:?}: save has not run yet: {stopping}"
        );
        assert!(
            capped.contains("out of rounds after 1 round"),
            "{stopped:?}: the cap's own line is missing: {capped}"
        );
    }
}

/// A round cut at `--max-tokens` and then capped says so even when the wrap-up is stopped,
/// the turn kept being the same one `--no-wrap-up` would have kept.
#[test]
fn a_stopped_wrap_up_still_names_a_cut_round() {
    let args = agent_run(&["sandbx", "agent-run", "--max-rounds", "1", "--", "go"]);

    let (record, driven, _sessions) = recorded(
        &args,
        vec![
            Round::Streams(asking_for_ls(StopReason::MaxTokens)),
            Round::StoppedBy(Stopped::Pressed),
        ],
    );

    assert_eq!(driven.code.expect("not a failure"), 2, "a stop exits 2");
    let last = record.said.last().expect("an ending");
    assert!(
        last.contains("--max-tokens"),
        "the cut is not named: {:?}",
        record.said
    );
}

/// Non-vacuous for the two above: unstopped, the same script is answered by the wrap-up
/// round, so what they assert is the stop and not a wrap-up that never ran.
#[test]
fn an_unstopped_wrap_up_round_answers() {
    let args = agent_run(&["sandbx", "agent-run", "--max-rounds", "1", "--", "go"]);

    let (record, driven, sessions) = recorded(
        &args,
        vec![
            Round::Streams(asking_for_ls(StopReason::ToolUse)),
            Round::Streams(vec![text("found nothing"), stop(StopReason::EndTurn)]),
        ],
    );

    assert_eq!(
        driven.code.expect("not a failure"),
        2,
        "a capped turn exits 2"
    );
    assert_eq!(
        record.written, "lookingfound nothing",
        "the wrap-up was not shown"
    );
    let kept = sessions
        .store
        .resume(&only_session(&sessions.store))
        .expect("a resumable turn");
    assert_eq!(
        kept.last_stop(),
        Some(StoredStop::Summarised),
        "the wrap-up's answer was not kept"
    );
}

/// One round calling each of `calls` in turn, then one that answers.
fn calling(calls: &[(&str, serde_json::Value)]) -> Vec<Round> {
    let mut events: Vec<AgentEvent> = calls
        .iter()
        .map(|(name, input)| AgentEvent::ToolCallRequested {
            id: format!("call_{name}"),
            name: (*name).to_owned(),
            input: input.clone(),
        })
        .collect();
    events.push(stop(StopReason::ToolUse));
    vec![
        Round::Streams(events),
        Round::Streams(vec![text("done"), stop(StopReason::EndTurn)]),
    ]
}

/// The gate a turn is really driven through holds both lists, and what the request offers is
/// neither: a replayed call needs its definition.
#[test]
fn an_agent_narrows_the_turn_and_not_the_request() {
    let work = tempfile::tempdir().expect("a temp dir");
    let note = work.path().join("note");
    fs::write(&note, "hello").expect("a file to read");
    let args = agent_run(&["sandbx", "agent-run", "--model", "asked-for", "--", "go"]);
    let review = Agent {
        name: "review".parse().expect("a valid name"),
        model: Some("its-own".to_owned()),
        tools: Some(vec![BuiltinTool::Read, BuiltinTool::Bash]),
        prompt: Some("you review".to_owned()),
        ..Agent::default()
    };
    let mut record = Record::default();

    let Driven { sent, code } = driven_as(
        &answering(&args, review),
        &args,
        SandboxPolicy::default().allow_read(VettedPath::vet(work.path()).expect("it exists")),
        calling(&[
            ("read", serde_json::json!({ "path": note })),
            ("bash", serde_json::json!({ "command": "true" })),
            ("ls", serde_json::json!({ "path": work.path() })),
        ]),
        &mut off("go"),
        |stop| Recording {
            record: &mut record,
            stop,
        },
    );

    assert_eq!(code.expect("a clean turn"), 0);
    let [read, bash, ls, ..] = &record.said[..] else {
        panic!("three calls settled as {:?}", record.said);
    };
    assert!(read.ends_with("— ran"), "listed and offered: {read}");
    assert!(
        bash.contains("refused: ") && bash.contains("--allow-tool bash"),
        "listed and never approved: {bash}"
    );
    assert!(
        ls.contains("refused: ") && ls.contains("agent `review`"),
        "offered and not listed: {ls}"
    );
    for request in &sent {
        assert_eq!(request.tools.len(), 7, "a definition was left out");
        assert_eq!(request.model, "its-own", "--model won over the agent");
        let system = request.system.as_deref().expect("a system prompt");
        assert!(system.ends_with("you review"), "got {system:?}");
    }
}

/// An agent that sets no model leaves the choice where it was.
#[test]
fn an_agent_without_a_model_asks_the_runs() {
    let args = agent_run(&["sandbx", "agent-run", "--model", "asked-for", "--", "go"]);
    let mut record = Record::default();

    let Driven { sent, .. } = driven_as(
        &answering(
            &args,
            Agent {
                name: "review".parse().expect("a valid name"),
                ..Agent::default()
            },
        ),
        &args,
        SandboxPolicy::default(),
        vec![Round::Streams(vec![text("ok"), stop(StopReason::EndTurn)])],
        &mut off("go"),
        |stop| Recording {
            record: &mut record,
            stop,
        },
    );

    assert_eq!(sent[0].model, "asked-for");
}
