use std::fs::File;
use std::io::ErrorKind;

use sandbx_session_error::SessionError;
use sandbx_session_message::{CompletedTurn, Content, Message, Role, TurnStop, Usage};

use crate::SessionStore;
use crate::session::mend;

/// Another resume of the session got there first: a second newline would be an empty
/// interior line, which `fold` refuses on every resume after.
#[test]
fn a_mend_leaves_a_file_changed_since_it_was_read() {
    let root = tempfile::tempdir().expect("a temp dir");
    let path = root.path().join("transcript.jsonl");
    std::fs::write(&path, "{}\n").expect("the mended file");
    let mut file = File::options()
        .append(true)
        .open(&path)
        .expect("the transcript");

    // Read as `{}`, unterminated, before the other resume added its newline.
    mend(&mut file, &path, "{}", 2, 2).expect("nothing to mend");

    assert_eq!(
        std::fs::read_to_string(&path).expect("the transcript"),
        "{}\n",
        "the newline the other resume wrote was written again"
    );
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

    session.file = File::options()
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
