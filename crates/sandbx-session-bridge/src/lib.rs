//! Which conversation a run opens, and the translation at the edge of the one it kept.
//!
//! `sandbx-session-store` keeps shapes of its own, so this crate is the seam. The two block
//! translations — `request_block` and `stored_block`, both private — destructure by field
//! name with no `_` arm, so a sixth [`ContentBlock`] variant is a compile error here
//! rather than a block silently missing from a saved conversation, and a fourth
//! [`Content`] variant is the same in the other direction. Free functions and not `From`
//! impls, both types being foreign to this crate.
//!
//! A crate though `sandbx-cli` is its only dependent: [`Conversation::observed`] and
//! [`Conversation::record`] are the only first-party code outside `sandbx-turn` that names
//! `PromptUsage`, so folding them into `sandbx-cli` would give it a `sandbx-compact` edge
//! for a type nothing else in it mentions (#351).

use std::ffi::OsString;

use sandbx_compact::PromptUsage;
use sandbx_prompt::{ContentBlock, RequestMessage, Role};
use sandbx_session_error::SessionError;
use sandbx_session_id::SessionId;
use sandbx_session_message::{Content, Message, Role as StoredRole, TurnStop, Usage};
use sandbx_session_paths::sessions_directory;
use sandbx_session_store::{History, Session, SessionStore};

mod conversation;

pub use conversation::{Conversation, Recorded};

/// What `--session` asked for.
#[derive(Debug, Clone, Copy)]
pub enum SessionChoice<'a> {
    /// The flag was absent: nothing is read or written, the turns held in memory only.
    Off,

    /// The flag was bare: start one, a notice saying what to pass to come back.
    New,

    /// The flag named a session to continue.
    Resume(&'a SessionId),
}

/// Where a conversation's turns are kept.
enum Kept {
    /// In a transcript, and in memory as it was read or written.
    Stored(Session),

    /// In memory only, under [`SessionChoice::Off`].
    Memory(History),
}

/// Open what `choice` describes under `lookup`'s state home, with the lines to show for it.
fn open(
    choice: SessionChoice<'_>,
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<(Kept, Vec<String>), SessionError> {
    let store = || sessions_directory(lookup).map(SessionStore::new);
    let mut notices = Vec::new();
    let session = match choice {
        SessionChoice::Off => return Ok((Kept::Memory(History::default()), notices)),
        SessionChoice::New => {
            let session = store()?.create()?;
            // The id twice, because the second half is the line somebody copies.
            notices.push(format!(
                "sandbx: session {id} started; resume it with --session {id}",
                id = session.id()
            ));
            session
        }
        SessionChoice::Resume(id) => {
            let session = store()?.resume(id)?;
            notices.push(format!(
                "sandbx: session {} resumed, {} messages",
                session.id(),
                session.messages().len()
            ));
            if let Some(note) = resume_note(session.pending_call(), session.last_stop()) {
                notices.push(format!("sandbx: {note}"));
            }
            session
        }
    };

    if session.shared_read() {
        notices.push(format!(
            "sandbx: session {} is readable by others; `chmod 600 {}` to narrow it",
            session.id(),
            session.path().display()
        ));
    }

    Ok((Kept::Stored(session), notices))
}

/// What resuming tells the operator about a conversation that breaks off on unanswered
/// calls, or `None` when it does not.
///
/// Beside, not after: the model sees its own unanswered work (#188).
fn resume_note(pending: bool, stop: Option<TurnStop>) -> Option<&'static str> {
    if !pending {
        return None;
    }
    Some(match stop {
        Some(TurnStop::RoundLimit) => {
            "its last turn ran out of rounds; this prompt goes to the model beside a tool \
             call it never answered"
        }
        Some(TurnStop::GateAborted) => {
            "its last turn ended with no one left to approve a call; this prompt goes to \
             the model beside a tool call it never answered"
        }
        // The round is kept with every call answered (#26): a call running at the stop shows
        // its output withheld, so the operator is told what that record leaves out.
        Some(TurnStop::Interrupted) => {
            "its last turn was interrupted; the round it stopped in is stored, a call running \
             at the stop with its output withheld and none behind it run; this prompt goes to \
             the model beside those results"
        }
        Some(TurnStop::HungUp) => {
            "its last turn stopped when its terminal went away; the round it stopped in is \
             stored, a call running at the stop with its output withheld and none behind it \
             run; this prompt goes to the model beside those results"
        }
        Some(TurnStop::Failed) => {
            "its last turn failed; the rounds whose tool calls were answered are stored, \
             and this prompt goes to the model beside those results"
        }
        // An answer beside an unanswered call is a hand edit, so it says no more than no
        // record does.
        Some(TurnStop::Answered | TurnStop::Summarised) | None => {
            "its last turn ends on a tool call the model never answered, and the transcript \
             does not say why; this prompt goes to the model beside it"
        }
    })
}

/// A stored conversation, in the shape a request carries it.
#[must_use]
fn request_history(stored: &[Message]) -> Vec<RequestMessage> {
    stored
        .iter()
        .map(|message| RequestMessage {
            role: match message.role {
                StoredRole::User => Role::User,
                StoredRole::Assistant => Role::Assistant,
            },
            content: message.content.iter().map(request_block).collect(),
        })
        .collect()
}

/// A request history with its user runs merged, and the way back to the transcript's
/// indices.
///
/// Two index spaces meet here: the transcript stores every message separately, the request
/// carries each run of user messages as one. `withheld` is an *index*, so a figure
/// crossing between them is translated in whichever direction it is going.
struct Merged {
    /// What the request carries, each run of user messages collapsed into one.
    history: Vec<RequestMessage>,

    /// The compaction floor in [`Merged::history`]'s index space, which is what a `Turn`
    /// takes.
    withheld: usize,

    /// Where a cut onto each merged message lands in the unmerged history: its first part
    /// that is not all results, `sandbx_compact::window` shedding those with their calls.
    opens: Vec<usize>,

    /// The unmerged length, so an index past the history maps by its distance past it.
    length: usize,
}

impl Merged {
    /// A turn's reported `withheld` in the transcript's index space, which is what a
    /// caller stores. A cut onto a run names its prose, the transcript storing the results
    /// it shed as messages of their own. A figure at or past [`Merged::history`]'s length
    /// names one of the turn's own messages, which the merge never saw and append does not
    /// move.
    #[must_use]
    fn unmerged(&self, withheld: usize) -> usize {
        match self.opens.get(withheld) {
            // No call withheld, so no result shed.
            Some(_) if withheld == 0 => 0,
            Some(open) => *open,
            None => self.length + (withheld - self.opens.len()),
        }
    }
}

/// Collapse each run of consecutive user messages into one.
///
/// Consecutive user *messages* are what the API rejects, not the unanswered call a turn
/// out of rounds ends on (#188). Results stay ahead of the prose, which is both the order
/// they are stored in and the order the API wants them. `withheld` arrives in the
/// transcript's index space and comes back in the request's; one inside a run names the
/// message the run became.
#[must_use]
fn merge_user_runs(history: Vec<RequestMessage>, withheld: usize) -> Merged {
    let length = history.len();
    let mut merged: Vec<RequestMessage> = Vec::with_capacity(length);
    let mut opens: Vec<usize> = Vec::with_capacity(length);
    let mut floor = withheld;

    for (index, message) in history.into_iter().enumerate() {
        let onto = matches!(message.role, Role::User)
            && merged
                .last()
                .is_some_and(|previous| matches!(previous.role, Role::User));

        if index == withheld {
            floor = merged.len() - usize::from(onto);
        }

        match (merged.last_mut(), opens.last_mut()) {
            (Some(previous), Some(open)) if onto => {
                if previous
                    .content
                    .iter()
                    .all(|block| matches!(block, ContentBlock::ToolResult { .. }))
                {
                    *open = index;
                }
                previous.content.extend(message.content);
            }
            _ => {
                merged.push(message);
                opens.push(index);
            }
        }
    }

    Merged {
        history: merged,
        withheld: floor,
        opens,
        length,
    }
}

/// One stored block, in the shape a request carries it.
fn request_block(stored: &Content) -> ContentBlock {
    match stored {
        Content::Text { text } => ContentBlock::Text { text: text.clone() },
        Content::ToolUse { id, name, input } => ContentBlock::ToolUse {
            id: id.clone(),
            name: name.clone(),
            input: input.clone(),
        },
        Content::ToolResult {
            tool_use_id,
            content,
            is_error,
        } => ContentBlock::ToolResult {
            tool_use_id: tool_use_id.clone(),
            content: content.clone(),
            is_error: *is_error,
        },
    }
}

/// A turn the loop produced, in the shape the transcript stores it.
#[must_use]
fn stored_messages(sent: &[RequestMessage]) -> Vec<Message> {
    sent.iter()
        .map(|message| Message {
            role: match message.role {
                Role::User => StoredRole::User,
                Role::Assistant => StoredRole::Assistant,
            },
            content: message.content.iter().filter_map(stored_block).collect(),
        })
        // An emptied message would store as an empty content array, which no provider
        // accepts, failing the next resumed turn rather than this one.
        .filter(|message| !message.content.is_empty())
        .collect()
}

/// One sent block, in the shape the transcript stores it, or `None` for one not stored.
///
/// Reasoning hits the `None` case but is unreachable today: `run_turn` already strips it.
/// Kept because a signature has no replay value to a resumed conversation. See
/// `context/adr-0020-replay-reasoning-within-turn.md`.
fn stored_block(sent: &ContentBlock) -> Option<Content> {
    Some(match sent {
        ContentBlock::Text { text } => Content::Text { text: text.clone() },
        ContentBlock::ToolUse { id, name, input } => Content::ToolUse {
            id: id.clone(),
            name: name.clone(),
            input: input.clone(),
        },
        ContentBlock::ToolResult {
            tool_use_id,
            content,
            is_error,
        } => Content::ToolResult {
            tool_use_id: tool_use_id.clone(),
            content: content.clone(),
            is_error: *is_error,
        },
        ContentBlock::Thinking { .. } | ContentBlock::RedactedThinking { .. } => return None,
    })
}

/// What a resumed session last measured, in the shape the turn loop takes it.
#[must_use]
fn request_usage(stored: Usage) -> PromptUsage {
    PromptUsage {
        input_tokens: stored.input_tokens,
        cache_read_tokens: stored.cache_read_input_tokens,
        cache_write_tokens: stored.cache_creation_input_tokens,
    }
}

/// What a turn measured, in the shape the transcript stores it.
#[must_use]
fn stored_usage(observed: PromptUsage) -> Usage {
    Usage {
        input_tokens: observed.input_tokens,
        cache_read_input_tokens: observed.cache_read_tokens,
        cache_creation_input_tokens: observed.cache_write_tokens,
    }
}

#[cfg(test)]
#[path = "session_bridge_tests.rs"]
mod tests;
