//! `--approve call` under `tui`: the question asked on the screen that took the terminal.
//!
//! What is asked is `agent_prompt.rs`'s, and what an answer means `agent_gate.rs`'s; this is
//! only where the question is drawn and the answer comes from. A gate cannot await, so it waits on the key
//! thread `sandbx-tui-input` owns, which no task of the runtime feeds — the class
//! `context/adr-0010-approval-gate-before-spawn.md` allows a gate to block on.

use sandbx_screen::{Page, Shown};
use sandbx_tui_input::{Answers, Reply};

use super::prompt::{Answer, CLOSED, Notes, Operator, Question, UNCLEARED, UNDRAWN, parsed};

/// The keys that answer. Lowercase and bare, `Y` and ctrl-y being neither: a modified key
/// is a shortcut and a capital is a held shift, and neither is a deliberate yes.
const ANSWERS: &[char] = &['y', 'n', 'a'];

/// The keys that answer while part of the question has yet to be shown: a no needs none of
/// it, and a yes would be to text nobody read (#563).
const UNREAD: &[char] = &['n'];

/// Put under the question once an answer key is dropped for coming before it could be read
/// (#556): without it the operator is pressing at a question that seems not to hear them.
const TOO_SOON: &str = "sandbx: that key came too soon to count; pause, then press it again";

/// Where the question is put on the screen, and so where the account of each call goes:
/// asked and told on one channel, or an operator answers call N+1 blind to call N.
pub(super) trait Shows: Notes {
    /// Draw `lines` as the question from its first row, replacing any showing, and say how
    /// much of it is on screen: [`Shown::Undrawn`] for a screen that has failed, or cannot
    /// be reached, or has no room.
    fn show(&mut self, lines: &[&str]) -> Shown;

    /// Draw `line` under the question where there is room, and say as [`Shows::show`] does.
    fn hint(&mut self, line: &str) -> Shown;

    /// Scroll the question by a page, and say as [`Shows::show`] does.
    fn scroll(&mut self, page: Page) -> Shown;

    fn clear(&mut self);
}

/// Where the answer comes from, as a trait so a test can script it.
pub(super) trait Replies {
    /// Open the question to answers; see [`Answers::arm`].
    fn arm(&self, accepts: &'static [char]) -> nix::Result<()>;

    /// Block until the operator answers or can no longer be asked.
    fn wait(&self) -> Reply;

    /// What the operator has already done to end the turn, if anything.
    fn stopped(&self) -> Option<Reply>;
}

impl Replies for Answers {
    fn arm(&self, accepts: &'static [char]) -> nix::Result<()> {
        Answers::arm(self, accepts)
    }

    fn wait(&self) -> Reply {
        Answers::wait(self)
    }

    fn stopped(&self) -> Option<Reply> {
        Answers::stopped(self)
    }
}

/// The operator, as `tui` reaches them: asked on the screen, answered on the keys.
pub(super) struct Modal<S, R> {
    screen: S,
    replies: R,
}

impl<S, R> Modal<S, R> {
    pub(super) fn new(screen: S, replies: R) -> Self {
        Self { screen, replies }
    }
}

impl<S: Shows, R: Replies> Operator for Modal<S, R> {
    fn stopped(&self) -> Option<Answer> {
        match self.replies.stopped()? {
            Reply::Interrupted => Some(Answer::Interrupted),
            Reply::Closed => Some(Answer::Lost { reason: CLOSED }),
            Reply::Key(_) | Reply::Resized | Reply::Early | Reply::PageDown | Reply::PageUp => None,
        }
    }

    fn ask(&mut self, question: Question<'_>) -> Answer {
        let owned = question.lines();
        let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
        let mut shown = self.screen.show(&lines);
        let mut hinted = false;
        // Whether the end of the question has been on screen. Kept through a scroll back up:
        // it was read, and going back over it is no reason to take the answer away.
        let mut read = false;
        let mut armed = None;
        let reply = loop {
            match shown {
                // Not asked over a question nobody saw: a key pressed meanwhile would
                // answer it.
                Shown::Undrawn => {
                    self.screen.clear();
                    return Answer::Lost { reason: UNDRAWN };
                }
                Shown::More => {}
                Shown::End => read = true,
            }

            // After the draw and never before: a key pressed while nothing was on screen to
            // answer must not be taken for an answer to it, and `arm` is what forgets those.
            // Again once the end is up, for the same reason; not for each page, which would
            // drop the scroll keys behind the one it answers.
            let accepts = if read { ANSWERS } else { UNREAD };
            if armed != Some(accepts) {
                if self.replies.arm(accepts).is_err() {
                    self.screen.clear();
                    // Refused rather than asked anyway: the queue may already hold its answer.
                    return Answer::Lost { reason: UNCLEARED };
                }
                armed = Some(accepts);
            }

            shown = match self.replies.wait() {
                // From the top, and unread: the rows wrap elsewhere at the new size, so how
                // far the operator got is no longer a row of it. Drawn from here because the
                // thread that would repaint is the one parked in `wait`.
                Reply::Resized => {
                    (read, armed) = (false, None);
                    let shown = self.screen.show(&lines);
                    if hinted {
                        self.screen.hint(TOO_SOON)
                    } else {
                        shown
                    }
                }
                // Not armed again: the hint changes nothing a key means, and what the
                // operator presses next is still the answer.
                Reply::Early => {
                    hinted = true;
                    self.screen.hint(TOO_SOON)
                }
                Reply::PageDown => self.screen.scroll(Page::Down),
                Reply::PageUp => self.screen.scroll(Page::Up),
                reply => break reply,
            };
        };
        self.screen.clear();

        match reply {
            Reply::Key(key) => {
                let mut typed = [0; 4];
                // `None` is unreachable, `arm` keeping only the three; a key that was not
                // one of them is not consent.
                parsed(key.encode_utf8(&mut typed)).unwrap_or(Answer::No)
            }
            Reply::Interrupted => Answer::Interrupted,
            // Unreachable, the loop above drawing again for each; and not consent if reached.
            Reply::Resized | Reply::Early | Reply::PageDown | Reply::PageUp => Answer::No,
            Reply::Closed => Answer::Lost { reason: CLOSED },
        }
    }

    fn report(&mut self, line: &str) {
        self.screen.note(line);
    }
}

#[cfg(test)]
#[path = "tui_modal_tests.rs"]
mod tests;
