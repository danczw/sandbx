//! A conversation from the history a run sends to the turns it keeps.

use std::ffi::OsString;

use sandbx_compact::PromptUsage;
use sandbx_prompt::{ContentBlock, RequestMessage, Role};
use sandbx_session_error::SessionError;
use sandbx_session_id::SessionId;
use sandbx_session_message::{CompletedTurn, Message, TurnStop, Usage};

use crate::{
    Kept, Merged, SessionChoice, merge_user_runs, open, request_history, request_usage,
    stored_messages, stored_usage,
};

/// One run's conversation: the turns kept so far, and the prompt waiting to join them.
///
/// Each turn is an [`ask`](Conversation::ask), then a [`record`](Conversation::record). Its
/// turns go to the session, or stay in memory under [`SessionChoice::Off`], through the
/// same checks either way.
///
/// `withheld` is an index, and the request and the transcript number messages differently,
/// so it goes in through [`Conversation::withheld`] in the request's numbering and comes
/// back out of [`Conversation::record`] in the transcript's.
pub struct Conversation {
    kept: Kept,

    /// The prompt, kept to be stored ahead of the turn's own messages. `None` between a
    /// `record` and the next `ask`.
    asked: Option<String>,

    /// The history the request carries, `asked` included. Rebuilt whenever `kept` or
    /// `asked` changes.
    merged: Merged,
}

/// What [`Conversation::record`] did with a finished turn.
#[must_use = "a turn that was refused is only in `Recorded::appended`"]
pub struct Recorded {
    /// The turn's compaction floor, in the transcript's numbering.
    pub withheld: usize,

    /// The append's result. [`SessionError::IncompleteTurn`] is a turn that produced nothing
    /// to store, which a caller reports rather than fails on.
    pub appended: Result<(), SessionError>,

    /// The prompt, handed back where `appended` is an error: the conversation no longer
    /// holds it.
    pub prompt: Option<String>,
}

impl Conversation {
    /// Open what `choice` describes, and give the lines to show the operator about it.
    ///
    /// Before the first request, so a refused mode or an id with nothing behind it costs
    /// nothing. `lookup` locates the store; outside tests it must be the real environment,
    /// which `sandbx-grants` reads to refuse a grant over the same directory.
    ///
    /// The notices are the caller's to write because writing can block, and only the caller
    /// knows where that is safe and whether a screen covers stderr.
    ///
    /// # Errors
    ///
    /// Every [`SessionError`] the store can raise.
    pub fn open(
        choice: SessionChoice<'_>,
        lookup: &impl Fn(&str) -> Option<OsString>,
    ) -> Result<(Self, Vec<String>), SessionError> {
        let (kept, notices) = open(choice, lookup)?;
        let merged = merge(&kept, None);

        Ok((
            Self {
                kept,
                asked: None,
                merged,
            },
            notices,
        ))
    }

    /// Join `prompt` to the history, for the next turn to answer.
    ///
    /// Replaces a prompt no turn was recorded for.
    pub fn ask(&mut self, prompt: String) {
        self.merged = merge(&self.kept, Some(&prompt));
        self.asked = Some(prompt);
    }

    /// The session's id, `None` when there is none.
    #[must_use]
    pub fn id(&self) -> Option<&SessionId> {
        match &self.kept {
            Kept::Stored(session) => Some(session.id()),
            Kept::Memory(_) => None,
        }
    }

    /// Finish with the conversation, and give the id to resume its session with.
    ///
    /// `None` where there is nothing to resume: no session, or one started here that stored
    /// no turn, whose transcript this removes. Dropping the conversation removes nothing.
    ///
    /// # Errors
    ///
    /// [`SessionError::Io`] where such a transcript could not be removed.
    pub fn close(self) -> Result<Option<SessionId>, SessionError> {
        match self.kept {
            Kept::Stored(session) => session.close(),
            Kept::Memory(_) => Ok(None),
        }
    }

    /// What the request carries, each run of user messages collapsed into one.
    #[must_use]
    pub fn history(&self) -> &[RequestMessage] {
        &self.merged.history
    }

    /// The last turn's compaction floor in [`Conversation::history`]'s numbering, which is
    /// what a `Turn` takes.
    #[must_use]
    pub fn withheld(&self) -> usize {
        self.merged.withheld
    }

    /// What the conversation last measured, `None` where no turn has.
    #[must_use]
    pub fn observed(&self) -> Option<PromptUsage> {
        self.kept.observed().map(request_usage)
    }

    /// Append the prompt and a finished turn's `messages`.
    ///
    /// The prompt is stored from here, not from `messages`: a turn's messages are what it
    /// produced, so a transcript built from them alone would hold the model's replies with
    /// nothing they replied to. `withheld` is the turn's figure, in the request's numbering,
    /// and `stop` is the caller's, a turn's own stop being unable to say a cap was
    /// summarised or who interrupted it.
    ///
    /// A turn that is refused leaves the conversation as it was before
    /// [`Conversation::ask`]. One recorded with no prompt asked is refused as
    /// [`SessionError::IncompleteTurn`], so no turn is stored twice. Once a write to the
    /// session has failed, every turn is refused until it is resumed.
    pub fn record(
        &mut self,
        messages: &[RequestMessage],
        usage: Option<PromptUsage>,
        withheld: usize,
        stop: TurnStop,
    ) -> Recorded {
        let withheld = self.merged.unmerged(withheld);
        let Some(prompt) = self.asked.take() else {
            return Recorded {
                withheld,
                appended: Err(SessionError::IncompleteTurn),
                prompt: None,
            };
        };

        let mut stored = stored_messages(&[user(&prompt)]);
        stored.extend(stored_messages(messages));
        let appended = self.kept.append(CompletedTurn {
            messages: &stored,
            observed: usage.map(stored_usage),
            withheld,
            stop,
        });
        self.merged = merge(&self.kept, None);

        Recorded {
            withheld,
            prompt: appended.is_err().then_some(prompt),
            appended,
        }
    }
}

impl Kept {
    fn messages(&self) -> &[Message] {
        match self {
            Self::Stored(session) => session.messages(),
            Self::Memory(history) => history.messages(),
        }
    }

    fn observed(&self) -> Option<Usage> {
        match self {
            Self::Stored(session) => session.observed(),
            Self::Memory(history) => history.observed(),
        }
    }

    fn withheld(&self) -> usize {
        match self {
            Self::Stored(session) => session.withheld(),
            Self::Memory(history) => history.withheld(),
        }
    }

    fn append(&mut self, turn: CompletedTurn<'_>) -> Result<(), SessionError> {
        match self {
            Self::Stored(session) => session.append(turn),
            Self::Memory(history) => history.append(turn),
        }
    }
}

/// The request history for what is `kept`, with `prompt` as its latest message.
///
/// Merged, not appended: a stored turn out of rounds ends on tool results, which the prompt
/// joins rather than follows (#188).
fn merge(kept: &Kept, prompt: Option<&str>) -> Merged {
    let mut history = request_history(kept.messages());
    history.extend(prompt.map(user));
    merge_user_runs(history, kept.withheld())
}

fn user(prompt: &str) -> RequestMessage {
    RequestMessage {
        role: Role::User,
        content: vec![ContentBlock::Text {
            text: prompt.to_owned(),
        }],
    }
}

#[cfg(test)]
#[path = "conversation_tests.rs"]
mod tests;
