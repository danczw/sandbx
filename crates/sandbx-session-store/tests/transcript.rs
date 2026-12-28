//! Public contract of [`SessionStore`]: what a transcript holds, and what it refuses.

mod common;

use std::fs;
use std::io::Write;
use std::str::FromStr;

use sandbx_session_error::SessionError;
use sandbx_session_id::SessionId;
use sandbx_session_message::{CompletedTurn, Content, Message, Role, TurnStop, Usage};

use common::{answered, calling, exchange, out_of_rounds, said, store};

fn usage(input: u32) -> Usage {
    Usage {
        input_tokens: Some(input),
        cache_read_input_tokens: None,
        cache_creation_input_tokens: None,
    }
}

#[test]
fn a_stored_turn_comes_back_as_it_went_in() {
    let fixture = store();
    let store = fixture.store;
    let messages = vec![
        said(Role::User, "what is in /srv?"),
        Message {
            role: Role::Assistant,
            content: vec![Content::ToolUse {
                id: "toolu_01".to_owned(),
                name: "ls".to_owned(),
                input: serde_json::json!({ "path": "/srv" }),
            }],
        },
        Message {
            role: Role::User,
            content: vec![Content::ToolResult {
                tool_use_id: "toolu_01".to_owned(),
                content: "bin  etc".to_owned(),
                is_error: None,
            }],
        },
        said(Role::Assistant, "bin and etc"),
    ];

    let mut session = store.create().unwrap();
    let id = session.id().clone();
    session
        .append(CompletedTurn {
            messages: &messages,
            observed: Some(usage(1204)),
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    drop(session);

    let resumed = store.resume(&id).unwrap();

    assert_eq!(resumed.messages(), messages.as_slice());
    assert_eq!(resumed.observed(), Some(usage(1204)));
    assert_eq!(resumed.withheld(), 0);
}

#[test]
fn a_second_turn_appends_and_moves_nothing() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("first", "one"),
            observed: Some(usage(10)),
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();

    let before = fs::read(session.path()).unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("second", "two"),
            observed: Some(usage(20)),
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let after = fs::read(session.path()).unwrap();

    // Byte-identical prefix, not merely the same messages: `withheld` indexes the
    // history, so a rewrite that moved a prefix would move what it counts.
    assert_eq!(&after[..before.len()], before.as_slice());
    assert!(after.len() > before.len());
}

#[test]
fn the_reloaded_cut_is_the_last_turns_cut() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    for (ask, reply, withheld) in [("a", "1", 0), ("b", "2", 4), ("c", "3", 2)] {
        session
            .append(CompletedTurn {
                messages: &exchange(ask, reply),
                observed: Some(usage(100)),
                withheld,
                stop: TurnStop::Answered,
            })
            .unwrap();
    }
    let id = session.id().clone();

    assert_eq!(session.withheld(), 2, "the live session's cut");
    drop(session);
    assert_eq!(store.resume(&id).unwrap().withheld(), 2);
}

#[test]
fn a_turn_reporting_nothing_keeps_the_figure() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("a", "1"),
            observed: Some(usage(1204)),
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("b", "2"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let id = session.id().clone();

    assert_eq!(session.observed(), Some(usage(1204)));
    drop(session);
    assert_eq!(store.resume(&id).unwrap().observed(), Some(usage(1204)));
}

#[test]
fn a_turn_with_no_reply_is_refused_not_written() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    let before = fs::read(session.path()).unwrap();

    // A prompt with nothing answering it. Not the message-less turn, which leaves the
    // last role where it was and so keeps its accounting line — see
    // `recovery.rs::a_turn_with_no_messages_still_records_what_it_cost`.
    let err = session
        .append(CompletedTurn {
            messages: &[said(Role::User, "unanswered")],
            observed: Some(usage(10)),
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    assert!(matches!(err, SessionError::IncompleteTurn), "got {err:?}");
    assert_eq!(fs::read(session.path()).unwrap(), before);
}

/// A call the model is still waiting on: the API refuses the next request without its
/// result (#547).
#[test]
fn a_turn_ending_on_a_call_is_refused_not_written() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    let before = fs::read(session.path()).unwrap();

    let err = session
        .append(CompletedTurn {
            messages: &[said(Role::User, "what is in /srv?"), calling("toolu_01")],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    assert!(matches!(err, SessionError::IncompleteTurn), "got {err:?}");
    assert_eq!(
        fs::read(session.path()).unwrap(),
        before,
        "the refused call was written all the same"
    );
}

/// Two runs on one transcript would each append from a history the other has moved on
/// from, and each mend a tail the other may be writing.
#[test]
fn a_session_held_open_is_refused_until_dropped() {
    let fixture = store();
    let store = fixture.store;
    let session = store.create().unwrap();
    let id = session.id().clone();

    let err = store.resume(&id).unwrap_err();
    assert!(
        matches!(err, SessionError::InUse { .. }),
        "a created session left its transcript to a second run: {err:?}"
    );

    drop(session);
    let _resumed = store.resume(&id).expect("the lock went with the session");
    let err = store.resume(&id).unwrap_err();
    assert!(
        matches!(err, SessionError::InUse { .. }),
        "a resumed session left its transcript to a second run: {err:?}"
    );
}

/// The round trip is the assertion: a batch `append` takes and `resume` refuses bricks
/// the session (#188).
#[test]
fn a_turn_out_of_rounds_is_stored_and_read_back() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();

    session
        .append(CompletedTurn {
            messages: &out_of_rounds("what is in /srv?", "toolu_01"),
            observed: Some(usage(1204)),
            withheld: 0,
            stop: TurnStop::RoundLimit,
        })
        .unwrap();

    let id = session.id().clone();
    drop(session);
    let stored = store.resume(&id).unwrap();
    assert_eq!(
        stored.messages(),
        out_of_rounds("what is in /srv?", "toolu_01")
    );
    assert!(stored.pending_call());
    assert_eq!(stored.last_stop(), Some(TurnStop::RoundLimit));
}

/// A stopped or failed turn keeps its finished rounds, which end as a capped one's do
/// (#271, #548).
#[test]
fn a_stopped_turn_is_stored_and_read_back() {
    for stop in [TurnStop::Interrupted, TurnStop::HungUp, TurnStop::Failed] {
        let fixture = store();
        let store = fixture.store;
        let mut session = store.create().unwrap();

        session
            .append(CompletedTurn {
                messages: &out_of_rounds("what is in /srv?", "toolu_01"),
                observed: None,
                withheld: 0,
                stop,
            })
            .unwrap();

        let id = session.id().clone();
        drop(session);
        let stored = store.resume(&id).unwrap();
        assert!(stored.pending_call(), "{stop:?}");
        assert_eq!(stored.last_stop(), Some(stop));
    }
}

/// Two user turns in a row, legal only because the request merges them into one.
#[test]
fn a_prompt_may_follow_the_call_it_answers_beside() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &out_of_rounds("what is in /srv?", "toolu_01"),
            observed: None,
            withheld: 0,
            stop: TurnStop::RoundLimit,
        })
        .unwrap();

    session
        .append(CompletedTurn {
            messages: &exchange("what did you find?", "notes.txt"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();

    let id = session.id().clone();
    drop(session);
    let stored = store.resume(&id).unwrap();
    assert_eq!(stored.messages().len(), 5);
    assert!(!stored.pending_call());
}

/// The exception is results then a prompt, not results then more results.
#[test]
fn a_second_turn_of_results_is_still_refused() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &out_of_rounds("what is in /srv?", "toolu_01"),
            observed: None,
            withheld: 0,
            stop: TurnStop::RoundLimit,
        })
        .unwrap();

    let err = session
        .append(CompletedTurn {
            messages: &[answered("toolu_02"), said(Role::Assistant, "both, then")],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    // Nor one carrying a result among its prose: merged, its blocks would name a call no
    // earlier message made, which the API refuses as an orphan.
    let mixed = session
        .append(CompletedTurn {
            messages: &[
                Message {
                    role: Role::User,
                    content: vec![
                        Content::Text {
                            text: "and /tmp?".to_owned(),
                        },
                        Content::ToolResult {
                            tool_use_id: "toolu_02".to_owned(),
                            content: "fabricated".to_owned(),
                            is_error: None,
                        },
                    ],
                },
                said(Role::Assistant, "both, then"),
            ],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    assert!(matches!(err, SessionError::DisorderedTurn), "got {err:?}");
    assert!(
        matches!(mixed, SessionError::DisorderedTurn),
        "got {mixed:?}"
    );
    let id = session.id().clone();
    drop(session);
    assert_eq!(store.resume(&id).unwrap().messages().len(), 3);
}

/// Refused before the write, the file being append-only: a later resume cannot undo it.
#[test]
fn a_turn_that_would_be_unreadable_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("hi", "hello"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let before = fs::read(session.path()).unwrap();

    // Settled and alternating on its own, but joins a stored assistant message to another.
    let joined = session
        .append(CompletedTurn {
            messages: &[said(Role::Assistant, "unprompted")],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    // The other half: follows the stored history cleanly, and is still a pair inside.
    let inside = session
        .append(CompletedTurn {
            messages: &[
                said(Role::User, "first"),
                said(Role::User, "second"),
                said(Role::Assistant, "which?"),
            ],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    assert!(
        matches!(joined, SessionError::DisorderedTurn),
        "got {joined:?}"
    );
    assert!(
        matches!(inside, SessionError::DisorderedTurn),
        "got {inside:?}"
    );
    assert_eq!(fs::read(session.path()).unwrap(), before);

    // The point of refusing before the write: what `append` turned away, `resume` still
    // reads.
    let id = session.id().clone();
    drop(session);
    assert_eq!(store.resume(&id).unwrap().messages().len(), 2);
}

/// Alternating and settled both hold for this batch, so neither predicate catches it.
#[test]
fn a_first_turn_may_not_open_on_the_models_reply() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();

    let err = session
        .append(CompletedTurn {
            messages: &[
                said(Role::Assistant, "unprompted"),
                said(Role::User, "what?"),
                said(Role::Assistant, "that"),
            ],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap_err();

    assert!(matches!(err, SessionError::DisorderedTurn), "got {err:?}");
    let id = session.id().clone();
    drop(session);
    assert_eq!(store.resume(&id).unwrap().messages().len(), 0);
}

/// The same defect reached by a hand edit instead, where there is nothing left to refuse
/// before the write.
#[test]
fn a_transcript_opening_on_a_reply_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("a", "1"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let id = session.id().clone();
    let path = session.path().to_owned();
    drop(session);

    // After the header, so the stored exchange is pushed behind a reply to nothing.
    let body = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = body.lines().collect();
    lines.insert(
        1,
        "{\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}",
    );
    fs::write(&path, lines.join("\n") + "\n").unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::Disordered { .. }),
        "got {err:?}"
    );
}

#[test]
fn two_sessions_never_take_the_same_id() {
    let fixture = store();
    let store = fixture.store;

    let first = store.create().unwrap();
    let second = store.create().unwrap();

    assert_ne!(first.id(), second.id());
    assert_ne!(first.path(), second.path());
}

#[test]
fn a_new_session_resumes_before_it_has_said_anything() {
    let fixture = store();
    let store = fixture.store;
    let id = store.create().unwrap().id().clone();

    let resumed = store.resume(&id).unwrap();

    assert!(resumed.messages().is_empty());
    assert_eq!(resumed.observed(), None);
}

#[test]
fn an_unknown_id_is_refused_not_started() {
    let fixture = store();
    let store = fixture.store;
    let absent = SessionId::from_str("zzzzzzzz").unwrap();

    let err = store.resume(&absent).unwrap_err();

    assert!(
        // The literal, not `absent.to_string()`: an expectation derived through the same
        // `Display` the error renders with would pass however that rendered.
        matches!(&err, SessionError::NotFound { id } if id == "zzzzzzzz"),
        "got {err:?}"
    );
    assert!(!store.root().join("zzzzzzzz.jsonl").exists());
}

/// The rendering, not just the variant: `NotFound` carries the id's spelling, not a
/// `SessionId` (#346), and nothing else pins the string its `Display` arm builds.
#[test]
fn an_unknown_id_is_named_in_the_refusal() {
    let fixture = store();
    let store = fixture.store;
    let absent = SessionId::from_str("zzzzzzzz").unwrap();

    let err = store.resume(&absent).unwrap_err();

    assert_eq!(
        err.to_string(),
        "there is no session zzzzzzzz",
        "the refusal no longer names the id that was asked for"
    );
}

#[test]
fn a_future_version_is_refused_not_guessed() {
    let fixture = store();
    let store = fixture.store;
    let id = store.create().unwrap().id().clone();
    let path = store.root().join(format!("{id}.jsonl"));
    fs::write(
        &path,
        format!("{{\"type\":\"header\",\"version\":2,\"id\":\"{id}\",\"created_at_millis\":0}}\n"),
    )
    .unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::UnsupportedVersion { version: 2, .. }),
        "got {err:?}"
    );
}

#[test]
fn a_transcript_without_a_header_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let id = store.create().unwrap().id().clone();
    let path = store.root().join(format!("{id}.jsonl"));
    fs::write(
        &path,
        "{\"type\":\"message\",\"role\":\"user\",\"content\":[]}\n",
    )
    .unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::MissingHeader { .. }),
        "got {err:?}"
    );
}

#[test]
fn an_unparsable_line_names_the_line_it_is_on() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("a", "1"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let id = session.id().clone();
    let path = session.path().to_owned();
    drop(session);

    // Header, two messages, accounting, then a fifth line that is not a record. Newline-
    // terminated, so it is not the tolerated torn append of `recovery.rs`.
    let whole = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{whole}{{\"type\":\"mes\n")).unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::Malformed { line: 5, .. }),
        "got {err:?}"
    );
}

#[test]
fn a_transcript_ending_on_a_user_turn_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    session
        .append(CompletedTurn {
            messages: &exchange("a", "1"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let id = session.id().clone();
    let path = session.path().to_owned();
    drop(session);

    let mut body = fs::read_to_string(&path).unwrap();
    body.push_str("{\"type\":\"message\",\"role\":\"user\",\"content\":[]}\n");
    fs::write(&path, body).unwrap();

    let err = store.resume(&id).unwrap_err();

    // The path and not only the variant: carrying the transcript it read is what separates
    // this refusal from `IncompleteTurn`.
    assert!(
        matches!(&err, SessionError::Unresumable { path: refused } if refused == &path),
        "got {err:?}"
    );
}

#[test]
fn closing_a_session_that_stored_nothing_removes_it() {
    let fixture = store();
    let store = fixture.store;
    let session = store.create().unwrap();
    let id = session.id().clone();
    let path = session.path().to_owned();
    assert!(path.exists(), "there was no transcript to remove");

    assert_eq!(session.close().unwrap(), None);

    assert!(!path.exists(), "the header-only transcript is still there");
    assert!(matches!(
        store.resume(&id),
        Err(SessionError::NotFound { .. })
    ));
}

#[test]
fn closing_a_session_with_a_turn_keeps_it() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    let id = session.id().clone();
    session
        .append(CompletedTurn {
            messages: &exchange("first", "one"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();

    assert_eq!(session.close().unwrap(), Some(id.clone()));

    assert_eq!(store.resume(&id).unwrap().messages().len(), 2);
}

/// The session's own history is empty here, so only the file says there is more to lose.
#[test]
fn closing_a_session_another_program_wrote_to_keeps_it() {
    let fixture = store();
    let session = fixture.store.create().unwrap();
    let path = session.path().to_owned();
    fs::File::options()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"{\"type\"")
        .unwrap();

    assert!(session.close().unwrap().is_some());

    assert!(path.exists(), "a line this run did not write went with it");
}

/// Left by a killed run, and somebody's to resume: only the run that made it may remove it.
#[test]
fn closing_a_resumed_session_keeps_it_though_empty() {
    let fixture = store();
    let store = fixture.store;
    let session = store.create().unwrap();
    let id = session.id().clone();
    let path = session.path().to_owned();
    drop(session);

    let resumed = store.resume(&id).unwrap();
    assert_eq!(resumed.close().unwrap(), Some(id));

    assert!(path.exists(), "a resumed session was removed");
}
