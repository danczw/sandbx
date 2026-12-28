use std::fs::File;
use std::io::{ErrorKind, Write};

use sandbx_session_error::SessionError;
use sandbx_session_message::{CompletedTurn, Content, Message, Role, TurnStop, Usage};

use crate::SessionStore;
use crate::session::{mend, unlinked};

/// A writer the lock does not bind, such as a build from before it, appended since the
/// read: cutting to the read's `end` would take that append with it.
#[test]
fn a_mend_leaves_a_file_changed_since_it_was_read() {
    let root = tempfile::tempdir().expect("a temp dir");
    let path = root.path().join("transcript.jsonl");
    std::fs::write(&path, "{}\n{\"type\":\"turn\"}\n").expect("the appended file");
    let mut file = File::options()
        .append(true)
        .open(&path)
        .expect("the transcript");

    // Read as `{}` and a torn line, 5 bytes, before the other writer's append landed.
    mend(&mut file, &path, "{}\n{\"", 3, 5).expect("nothing to mend");

    assert_eq!(
        std::fs::read_to_string(&path).expect("the transcript"),
        "{}\n{\"type\":\"turn\"}\n",
        "the cut took the other writer's append"
    );
}

/// What a resume meets when it opened the transcript just before a run that stored nothing
/// removed it, and locked it just after.
#[test]
fn a_transcript_removed_while_open_is_seen_to_be() {
    let root = tempfile::tempdir().expect("a temp dir");
    let path = root.path().join("transcript.jsonl");
    let file = File::create(&path).expect("the transcript");

    assert!(!unlinked(&file, &path).expect("it is there"));
    std::fs::remove_file(&path).expect("it goes");
    assert!(unlinked(&file, &path).expect("the descriptor outlives it"));
}

fn exchange(ask: &str, reply: &str) -> Vec<Message> {
    [(Role::User, ask), (Role::Assistant, reply)]
        .into_iter()
        .map(|(role, text)| Message {
            role,
            content: vec![Content::Text {
                text: text.to_owned(),
            }],
        })
        .collect()
}

fn usage(input: u32) -> Usage {
    Usage {
        input_tokens: Some(input),
        cache_read_input_tokens: None,
        cache_creation_input_tokens: None,
    }
}

/// A turn the file refused leaves the session's accounting where the file has it, so a
/// session that carries on and one resumed from disk agree. `/dev/full` refuses every
/// write with `ENOSPC` before a byte lands; a full disk that takes part of a batch first
/// is a torn line, which this does not reach.
#[test]
fn a_turn_the_file_refused_is_not_counted() {
    let root = tempfile::tempdir().expect("a temp dir");
    let store = SessionStore::new(root.path().join("sessions"));
    let mut session = store.create().expect("a session");

    session
        .append(CompletedTurn {
            messages: &exchange("a", "1"),
            observed: Some(usage(100)),
            withheld: 1,
            stop: TurnStop::Answered,
        })
        .expect("the first turn is stored");

    *session.file = File::options()
        .append(true)
        .open("/dev/full")
        .expect("/dev/full");
    let refused = session.append(CompletedTurn {
        messages: &exchange("b", "2"),
        observed: Some(usage(900)),
        withheld: 5,
        stop: TurnStop::Answered,
    });

    // The write's refusal and no other: a turn refused before the write would leave the
    // accounting alone too, and prove nothing about the order.
    assert!(
        matches!(
            &refused,
            Err(SessionError::Io { source, .. }) if source.kind() == ErrorKind::StorageFull
        ),
        "not the write's ENOSPC: {refused:?}"
    );
    assert_eq!(
        session.observed(),
        Some(usage(100)),
        "the refused turn's count was taken"
    );
    assert_eq!(session.withheld(), 1, "the refused turn's cut was taken");
    assert_eq!(
        session.messages().len(),
        2,
        "the refused turn's messages were kept"
    );

    let resumed = store.resume(session.id()).expect("the stored turn resumes");
    assert_eq!(
        (resumed.observed(), resumed.withheld(), resumed.messages()),
        (session.observed(), session.withheld(), session.messages()),
        "the live session and the file disagree"
    );
}

/// Part of a line can land before a write fails. The file is swapped for `/dev/full` to
/// fail one, then back with such a part at its end, as a disk that filled mid-write and
/// was since cleared leaves it.
#[test]
fn a_session_with_a_failed_write_takes_no_more() {
    let root = tempfile::tempdir().expect("a temp dir");
    let store = SessionStore::new(root.path().join("sessions"));
    let mut session = store.create().expect("a session");
    let (first, second) = (exchange("a", "1"), exchange("b", "2"));
    let turn = |messages| CompletedTurn {
        messages,
        observed: None,
        withheld: 0,
        stop: TurnStop::Answered,
    };
    session
        .append(turn(&first))
        .expect("the first turn is stored");

    *session.file = File::options()
        .append(true)
        .open("/dev/full")
        .expect("/dev/full");
    session
        .append(turn(&second))
        .expect_err("a full device took a write");
    let mut file = File::options()
        .append(true)
        .open(session.path())
        .expect("the transcript");
    file.write_all(b"{\"type\":\"message\",\"ro")
        .expect("part of a line");
    *session.file = file;

    let refused = session.append(turn(&second));

    assert!(
        matches!(&refused, Err(SessionError::Io { .. })),
        "a turn went behind a torn line: {refused:?}"
    );
    let resumed = store.resume(session.id()).expect("the tear is cut");
    assert_eq!(
        resumed.messages(),
        first,
        "the turn stored before the failure is what comes back"
    );
}
