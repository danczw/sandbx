//! A conversation's messages and their accounting, apart from where they are kept.
//!
//! [`crate::Session`] writes one to a transcript; a caller with nothing to write to holds
//! one bare. Both take a turn through the same checks, so a conversation in memory cannot
//! reach a state a stored one would refuse.

use sandbx_session_error::SessionError;
use sandbx_session_message::{CompletedTurn, Message, Usage};

use crate::record::Accounting;
use crate::shape::{alternating, follows, resumable};

/// The messages of a conversation so far, and what its last turns measured and left out.
#[derive(Debug, Default)]
pub struct History {
    pub(crate) messages: Vec<Message>,
    pub(crate) accounting: Accounting,
}

impl History {
    /// The conversation so far, oldest first.
    #[must_use]
    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    /// What the provider last counted the prompt at, if any turn said.
    #[must_use]
    pub fn observed(&self) -> Option<Usage> {
        self.accounting.observed
    }

    /// How many leading messages the last turn left out to make the request fit.
    #[must_use]
    pub fn withheld(&self) -> usize {
        self.accounting.withheld
    }

    /// Add a finished turn, held in memory only.
    ///
    /// # Errors
    ///
    /// [`SessionError::IncompleteTurn`] and [`SessionError::DisorderedTurn`], as
    /// [`Session::append`](crate::Session::append) refuses them. A refused turn changes
    /// nothing.
    pub fn append(&mut self, turn: CompletedTurn<'_>) -> Result<(), SessionError> {
        let accounting = self.admit(&turn)?;
        self.absorb(turn.messages, accounting);
        Ok(())
    }

    /// Check that `turn` may follow what is here, and give the accounting it adds.
    ///
    /// Apart from [`History::absorb`] so that a session can write between the two: a turn
    /// the file refused must not be counted here.
    pub(crate) fn admit(&self, turn: &CompletedTurn<'_>) -> Result<Accounting, SessionError> {
        if !turn.messages.is_empty() {
            if !resumable(turn.messages) {
                return Err(SessionError::IncompleteTurn);
            }
            if !alternating(turn.messages) || !follows(&self.messages, turn.messages) {
                return Err(SessionError::DisorderedTurn);
            }
        }

        Ok(Accounting {
            observed: turn.observed,
            withheld: turn.withheld,
            // Not an empty turn's: it would replace the stop of the turn whose messages
            // the conversation still ends on.
            stop: (!turn.messages.is_empty()).then_some(turn.stop),
        })
    }

    /// Take in a turn [`History::admit`] passed.
    pub(crate) fn absorb(&mut self, messages: &[Message], accounting: Accounting) {
        self.messages.extend(messages.iter().cloned());
        self.accounting.absorb(accounting);
    }
}
