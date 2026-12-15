//! What a transcript recovers from, and what it still refuses.
//!
//! Apart from `transcript.rs`, which pins the format's own rules: here the file is
//! already damaged or the turn already odd.

mod common;

use std::fs;
use std::path::PathBuf;

use sandbx_session_error::SessionError;
use sandbx_session_message::{CompletedTurn, Role, TurnStop, Usage};
use sandbx_session_store::{Session, SessionStore};

use common::{calling, exchange, out_of_rounds, said, store};

/// One session with one turn in it, and the path it was written to.
fn spoken_to(store: &SessionStore) -> Spoken {
    let mut session = store.create().expect("a session is created");
    session
        .append(CompletedTurn {
            messages: &exchange("a", "1"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .expect("the turn is appended");

    Spoken {
        id: session.id().clone(),
        path: session.path().to_owned(),
    }
}

/// The session [`spoken_to`] made.
struct Spoken {
    id: sandbx_session_id::SessionId,
    path: PathBuf,
}

/// ENOSPC part-way through an append, which refusing would let cost the conversation.
#[test]
fn a_torn_final_line_is_dropped() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);

    let whole = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{whole}{{\"type\":\"mes")).unwrap();

    let resumed = store.resume(&id).unwrap();

    assert_eq!(resumed.messages(), exchange("a", "1"));
}

/// The next append lands after the last whole line, not glued to the torn one (#547).
#[test]
fn a_torn_append_resumes_after_the_next() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);
    let whole = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{whole}{{\"type\":\"mes")).unwrap();

    spoken_again(&mut store.resume(&id).unwrap());

    let resumed = store.resume(&id).unwrap();
    assert_eq!(
        resumed.messages(),
        [exchange("a", "1"), exchange("b", "2")].concat(),
        "the torn bytes were left for the second turn to glue onto"
    );
}

/// A tear inside a character leaves bytes that are not text, which a read as text would
/// refuse before the torn line could be dropped.
#[test]
fn a_tear_inside_a_character_resumes_after_the_next() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);
    let mut body = fs::read(&path).unwrap();
    // The first byte of the two that spell `ü`.
    body.extend_from_slice(b"{\"type\":\"message\",\"role\":\"user\",\"content\":\"\xC3");
    fs::write(&path, body).unwrap();

    spoken_again(&mut store.resume(&id).unwrap());

    let resumed = store.resume(&id).unwrap();
    assert_eq!(
        resumed.messages(),
        [exchange("a", "1"), exchange("b", "2")].concat(),
        "the half character was read as text, or left for the second turn"
    );
}

/// A tear at the newline leaves a whole record, which is kept and terminated before the
/// next append lands.
#[test]
fn an_unterminated_record_survives_the_next_append() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);
    let whole = fs::read_to_string(&path).unwrap();
    fs::write(&path, whole.trim_end_matches('\n')).unwrap();

    spoken_again(&mut store.resume(&id).unwrap());

    let resumed = store.resume(&id).unwrap();
    assert_eq!(
        resumed.messages(),
        [exchange("a", "1"), exchange("b", "2")].concat(),
        "the unterminated record was cut, or the second turn glued onto it"
    );
}

/// The second turn of a [`spoken_to`] session.
fn spoken_again(session: &mut Session) {
    session
        .append(CompletedTurn {
            messages: &exchange("b", "2"),
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .expect("the second turn is appended");
}

/// Nothing is left to replay, so the header is as absent as it is for an empty file.
#[test]
fn a_transcript_of_nothing_but_a_torn_line_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);

    fs::write(&path, "{\"type\":\"hea").unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::MissingHeader { .. }),
        "got {err:?}"
    );
}

/// `settled` sees only the last role, so an interior pair would reach the provider as a
/// 400.
#[test]
fn an_interior_pair_of_user_turns_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);

    // Appended so the history still ends on the model: only a check over the whole
    // history sees the break.
    let mut body = fs::read_to_string(&path).unwrap();
    for role in ["user", "user", "assistant"] {
        body.push_str(&format!(
            "{{\"type\":\"message\",\"role\":\"{role}\",\"content\":[]}}\n"
        ));
    }
    fs::write(&path, body).unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::Disordered { .. }),
        "got {err:?}"
    );
}

/// An append torn in its results, leaving the model's call: its role passes for a reply,
/// but the API refuses every request after an unanswered call (#547).
#[test]
fn a_tear_after_a_tool_call_is_refused() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);

    let mut body = fs::read_to_string(&path).unwrap();
    for message in [said(Role::User, "what is in /srv?"), calling("toolu_01")] {
        let mut line = serde_json::to_value(message).unwrap();
        line["type"] = "message".into();
        body.push_str(&format!("{line}\n"));
    }
    body.push_str("{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"tool_res");
    fs::write(&path, &body).unwrap();

    let err = store.resume(&id).unwrap_err();

    assert!(
        matches!(err, SessionError::Unresumable { .. }),
        "got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        body,
        "a refused resume cut the torn line all the same"
    );
}

/// The accounting line is the only place a figure from a round that produced no blocks
/// can live.
#[test]
fn a_turn_with_no_messages_still_records_what_it_cost() {
    let fixture = store();
    let store = fixture.store;
    let mut session = store.create().unwrap();
    let observed = Usage {
        input_tokens: Some(1204),
        cache_read_input_tokens: None,
        cache_creation_input_tokens: None,
    };

    session
        .append(CompletedTurn {
            messages: &[],
            observed: Some(observed),
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();
    let id = session.id().clone();
    drop(session);

    let resumed = store.resume(&id).unwrap();

    assert_eq!(resumed.observed(), Some(observed));
    assert!(resumed.messages().is_empty());
}

/// An append torn after its results, before its `turn` line: the shape of a turn out of
/// rounds with nothing to say it was one, which resume has to hedge (#226).
#[test]
fn results_torn_from_their_turn_line_record_no_stop() {
    let fixture = store();
    let store = fixture.store;
    let Spoken { id, path } = spoken_to(&store);
    let mut session = store.resume(&id).unwrap();
    session
        .append(CompletedTurn {
            messages: &out_of_rounds("what is in /srv?", "toolu_01"),
            observed: None,
            withheld: 0,
            stop: TurnStop::RoundLimit,
        })
        .unwrap();
    drop(session);
    // Not vacuous: whole, the transcript says why it stops where it does.
    assert_eq!(
        store.resume(&id).unwrap().last_stop(),
        Some(TurnStop::RoundLimit)
    );

    let whole = fs::read_to_string(&path).unwrap();
    let (kept, dropped) = whole.trim_end().rsplit_once('\n').unwrap();
    assert!(dropped.contains("\"type\":\"turn\""), "got {dropped}");
    fs::write(&path, format!("{kept}\n")).unwrap();

    let resumed = store.resume(&id).unwrap();
    assert!(resumed.pending_call());
    // Not the first turn's `Answered`, which is the last `turn` line left on disk.
    assert_eq!(resumed.last_stop(), None);
}

/// An empty turn describes no messages, so the stop of the turn the conversation still
/// ends on survives it — in the live session and in the file alike.
#[test]
fn an_empty_turn_keeps_the_stop_before_it() {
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
            messages: &[],
            observed: None,
            withheld: 0,
            stop: TurnStop::Answered,
        })
        .unwrap();

    assert_eq!(session.last_stop(), Some(TurnStop::RoundLimit));
    let id = session.id().clone();
    drop(session);
    assert_eq!(
        store.resume(&id).unwrap().last_stop(),
        Some(TurnStop::RoundLimit)
    );
}
