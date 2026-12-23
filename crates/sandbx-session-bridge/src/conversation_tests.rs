use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sandbx_compact::PromptUsage;
use sandbx_prompt::{ContentBlock, RequestMessage, Role};
use sandbx_session_error::SessionError;
use sandbx_session_id::SessionId;
use sandbx_session_message::TurnStop;
use sandbx_session_store::SessionStore;

use super::{Conversation, Recorded};
use crate::SessionChoice;

/// An environment whose only state home is `root`.
fn under(root: &Path) -> impl Fn(&str) -> Option<OsString> {
    let root = root.as_os_str().to_owned();
    move |name| (name == "XDG_STATE_HOME").then(|| root.clone())
}

fn said(role: Role, text: &str) -> RequestMessage {
    RequestMessage {
        role,
        content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
    }
}

/// A round that stopped on a call it ran and never answered: a transcript ending on
/// results.
fn stopped_on_a_call() -> Vec<RequestMessage> {
    vec![
        RequestMessage {
            role: Role::Assistant,
            content: vec![ContentBlock::ToolUse {
                id: "toolu_01".to_owned(),
                name: "ls".to_owned(),
                input: serde_json::json!({ "path": "/srv" }),
            }],
        },
        RequestMessage {
            role: Role::User,
            content: vec![ContentBlock::ToolResult {
                tool_use_id: "toolu_01".to_owned(),
                content: "notes.txt".to_owned(),
                is_error: None,
            }],
        },
    ]
}

/// Open `choice` under `root`, its notices dropped.
fn opened(choice: SessionChoice<'_>, root: &Path) -> Conversation {
    let (conversation, _) = Conversation::open(choice, &under(root)).expect("it opens");
    conversation
}

/// A new session under `root`, and a conversation held in memory only: what each test that
/// takes both claims of one, it claims of the other.
fn both(root: &Path) -> [(&'static str, Conversation); 2] {
    [
        ("stored", opened(SessionChoice::New, root)),
        ("in memory", opened(SessionChoice::Off, root)),
    ]
}

fn session_id(conversation: &Conversation) -> SessionId {
    conversation.id().expect("a session was asked for").clone()
}

fn measured(input: u32) -> PromptUsage {
    PromptUsage {
        input_tokens: Some(input),
        cache_read_tokens: None,
        cache_write_tokens: None,
    }
}

/// Everything the next turn takes from a conversation.
fn next_turn(conversation: &Conversation) -> (Vec<RequestMessage>, usize, Option<PromptUsage>) {
    (
        conversation.history().to_vec(),
        conversation.withheld(),
        conversation.observed(),
    )
}

/// "go", answered by a call the turn ran out of rounds on.
fn first_turn(conversation: &mut Conversation) {
    conversation.ask("go".to_owned());
    conversation
        .record(
            &stopped_on_a_call(),
            Some(measured(100)),
            0,
            TurnStop::RoundLimit,
        )
        .appended
        .expect("the first turn is kept");
}

/// "next", answered in a turn that left out all before it.
fn second_turn(conversation: &mut Conversation) -> Recorded {
    conversation.ask("next".to_owned());
    // "go", the call, and its results travelling with "next".
    assert_eq!(
        conversation.history().len(),
        3,
        "the cut below names the third message, so there has to be one"
    );
    conversation.record(
        &[said(Role::Assistant, "done")],
        Some(measured(200)),
        2,
        TurnStop::Answered,
    )
}

/// The floor a turn reports names the merged request; what is stored names the
/// transcript, where the results the prompt joined are a message of their own (#188).
#[test]
fn a_resumed_cut_is_stored_in_transcript_numbering() {
    let root = tempfile::tempdir().expect("a temp dir");

    let mut first = opened(SessionChoice::New, root.path());
    let id = session_id(&first);
    first_turn(&mut first);
    drop(first);

    let mut resumed = opened(SessionChoice::Resume(&id), root.path());
    let recorded = second_turn(&mut resumed);
    drop(resumed);
    recorded.appended.expect("it stores");

    assert_eq!(
        recorded.withheld, 3,
        "onto \"next\", the results before it shed with their call"
    );
    let stored = SessionStore::new(root.path().join("sandbx/sessions"))
        .resume(&id)
        .expect("it resumes");
    assert_eq!(stored.withheld(), 3, "the file has the figure reported");
    assert_eq!(
        stored.messages().len(),
        5,
        "the transcript keeps the results and \"next\" apart"
    );
}

/// The first turn ends on tool results, so the second prompt has to be merged into a turn
/// this conversation kept as it would be into one read back.
#[test]
fn a_second_turn_matches_a_resumed_one() {
    let root = tempfile::tempdir().expect("a temp dir");

    let mut reference = opened(SessionChoice::New, root.path());
    let id = session_id(&reference);
    first_turn(&mut reference);
    // Dropped before each resume: a conversation still held keeps its transcript locked.
    drop(reference);
    let mut reference = opened(SessionChoice::Resume(&id), root.path());
    second_turn(&mut reference)
        .appended
        .expect("the resumed turn is kept");
    drop(reference);
    let mut reference = opened(SessionChoice::Resume(&id), root.path());
    reference.ask("last".to_owned());
    let expected = next_turn(&reference);
    assert_eq!(
        expected.0.len(),
        5,
        "two turns and a prompt, the results merged into \"next\""
    );

    for (kind, mut conversation) in both(root.path()) {
        first_turn(&mut conversation);
        second_turn(&mut conversation)
            .appended
            .expect("the second turn is kept");
        conversation.ask("last".to_owned());

        assert_eq!(
            next_turn(&conversation),
            expected,
            "{kind}: running on and resuming send the model different requests"
        );
    }
}

#[test]
fn the_next_turn_starts_from_the_last_cut() {
    let root = tempfile::tempdir().expect("a temp dir");

    for (kind, mut conversation) in both(root.path()) {
        first_turn(&mut conversation);
        let recorded = second_turn(&mut conversation);
        assert_eq!(recorded.withheld, 3, "{kind}: the transcript's numbering");
        conversation.ask("last".to_owned());

        assert_eq!(
            conversation.withheld(),
            2,
            "{kind}: the request's numbering, one less for the merged results"
        );
        assert_eq!(
            conversation.observed(),
            Some(measured(200)),
            "{kind}: compaction fires on the last turn's figure"
        );
    }
}

/// The prompt with no reply ends on a user turn, which no later turn could follow.
#[test]
fn a_turn_with_no_reply_hands_the_prompt_back() {
    let root = tempfile::tempdir().expect("a temp dir");

    for (kind, mut conversation) in both(root.path()) {
        first_turn(&mut conversation);
        let before = next_turn(&conversation);

        conversation.ask("lost".to_owned());
        let recorded = conversation.record(&[], Some(measured(900)), 2, TurnStop::Interrupted);

        assert!(
            matches!(recorded.appended, Err(SessionError::IncompleteTurn)),
            "{kind}: the caller tells this from a failure by its variant"
        );
        assert_eq!(
            recorded.prompt.as_deref(),
            Some("lost"),
            "{kind}: the prompt is nowhere else once the turn is refused"
        );
        assert_eq!(
            next_turn(&conversation),
            before,
            "{kind}: the refused turn left something behind"
        );
        second_turn(&mut conversation)
            .appended
            .expect("the conversation takes another turn");
    }
}

/// A turn opening on the user's side cannot follow the prompt it answers.
#[test]
fn a_disordered_turn_is_refused_in_memory_too() {
    let root = tempfile::tempdir().expect("a temp dir");

    for (kind, mut conversation) in both(root.path()) {
        conversation.ask("go".to_owned());
        let recorded = conversation.record(
            &[said(Role::User, "and"), said(Role::Assistant, "done")],
            None,
            0,
            TurnStop::Answered,
        );

        assert!(
            matches!(recorded.appended, Err(SessionError::DisorderedTurn)),
            "{kind}: got {:?}",
            recorded.appended
        );
        assert!(
            conversation.history().is_empty(),
            "{kind}: the refused turn was kept"
        );
    }
}

/// After a turn ending on results, which a turn with no prompt would otherwise join.
#[test]
fn a_turn_is_recorded_once_per_prompt() {
    let root = tempfile::tempdir().expect("a temp dir");

    for (kind, mut conversation) in both(root.path()) {
        first_turn(&mut conversation);
        let before = next_turn(&conversation);

        let again = conversation.record(
            &[said(Role::Assistant, "done")],
            None,
            0,
            TurnStop::Answered,
        );

        assert!(
            matches!(again.appended, Err(SessionError::IncompleteTurn)),
            "{kind}: got {:?}",
            again.appended
        );
        assert_eq!(
            next_turn(&conversation),
            before,
            "{kind}: a turn nobody asked for was kept"
        );
    }
}

#[test]
fn an_unanswered_prompt_is_replaced() {
    let root = tempfile::tempdir().expect("a temp dir");
    let mut conversation = opened(SessionChoice::Off, root.path());

    conversation.ask("first".to_owned());
    conversation.ask("second".to_owned());

    assert_eq!(
        conversation.history(),
        [said(Role::User, "second")],
        "both prompts would go out as one message"
    );
}

/// Whole lines, the operator's stderr being what they are written to as they stand.
#[test]
fn opening_says_what_it_opened() {
    let root = tempfile::tempdir().expect("a temp dir");
    let lookup = under(root.path());

    let (off, notices) = Conversation::open(SessionChoice::Off, &lookup).expect("it opens");
    assert!(off.id().is_none(), "no session, so no id to resume");
    assert_eq!(notices, [""; 0], "nothing was opened to say anything about");
    assert!(
        !root.path().join("sandbx").exists(),
        "a conversation in memory made a store"
    );

    let (mut started, notices) = Conversation::open(SessionChoice::New, &lookup).expect("it opens");
    let id = session_id(&started);
    assert_eq!(
        notices,
        [format!(
            "sandbx: session {id} started; resume it with --session {id}"
        )],
        "the line an operator copies the id from"
    );
    first_turn(&mut started);
    drop(started);

    let path = root.path().join(format!("sandbx/sessions/{id}.jsonl"));
    fs::set_permissions(&path, Permissions::from_mode(0o644)).expect("it widens");
    let (mut resumed, notices) =
        Conversation::open(SessionChoice::Resume(&id), &lookup).expect("it resumes");
    assert_eq!(
        notices,
        [
            format!("sandbx: session {id} resumed, 3 messages"),
            "sandbx: its last turn ran out of rounds; this prompt goes to the model beside a \
             tool call it never answered"
                .to_owned(),
            format!(
                "sandbx: session {id} is readable by others; `chmod 600 {}` to narrow it",
                path.display()
            ),
        ],
        "everything a resume has to say, in order"
    );
    second_turn(&mut resumed).appended.expect("it stores");
    drop(resumed);

    fs::set_permissions(&path, Permissions::from_mode(0o600)).expect("it narrows");
    let (_, notices) = Conversation::open(SessionChoice::Resume(&id), &lookup).expect("it resumes");
    assert_eq!(
        notices,
        [format!("sandbx: session {id} resumed, 5 messages")],
        "an answered, private session has nothing to warn about"
    );
}
