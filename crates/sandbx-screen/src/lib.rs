//! The terminal the turn is drawn on, and putting it back.
//!
//! Measured by `Measured`, never by crossterm's `terminal::size`, which can fork `tput` (#269).
//!
//! Model-chosen text is stripped in [`sandbx_tui_transcript`], not at the caller, because
//! the screen is what an escape sequence inside it would rewrite.

use std::io::{self, Stdout, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::panic;

use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{EnterAlternateScreen, enable_raw_mode};
use ratatui::layout::{Position, Size};
use sandbx_tui_transcript::{draw, plain, question_fits};

/// Re-exported, not left to the caller: every entry point here takes or returns a
/// [`Transcript`], and building one takes a [`Reasoning`] (#352).
pub use sandbx_tui_transcript::{Reasoning, Transcript};

/// The alternate screen one turn is drawn on, and its transcript; restored when this drops.
pub struct Screen {
    view: View<Measured<Stdout>>,
}

impl Screen {
    /// Take the terminal: raw mode on, alternate screen entered. Raw mode makes ctrl-c reach
    /// `sandbx_tui_input::Keys` as a key, not a `SIGINT` killing the process with the screen up.
    pub fn enter(transcript: Transcript) -> io::Result<Self> {
        // First, before anything fallible, so a panic in `take_terminal` is covered too.
        // `try_restore` and not `restore`: inside a hook its `eprintln!` to the descriptor
        // that just died would be a panic while panicking, which aborts (#264).
        let reported = panic::take_hook();
        panic::set_hook(Box::new(move |panicked| {
            let _ = ratatui::try_restore();
            reported(panicked);
        }));

        let terminal = take_terminal().inspect_err(|_| {
            // `try_restore`, for the reason `Screen::drop` gives: a terminal that cannot be
            // entered may be one that cannot be reported to either.
            let _ = ratatui::try_restore();
        })?;

        Ok(Self {
            view: View::new(terminal, transcript),
        })
    }

    /// Apply `change` to the transcript, then repaint until [`Screen::close`] or the first
    /// failed draw. The change is applied either way, so the transcript stays whole.
    pub fn paint(&mut self, change: impl FnOnce(&mut Transcript)) {
        self.view.paint(change);
    }

    /// Put `lines` up as the question, and say whether the operator can answer it: true only
    /// where it was drawn and the window fits it, and never once the screen is closed.
    ///
    /// For a caller about to wait on keys: a key pressed over a question nobody saw would
    /// answer it blind.
    #[must_use]
    pub fn ask(&mut self, lines: &[&str]) -> bool {
        self.view.ask(lines)
    }

    /// End the drawing: every later [`Screen::paint`] is kept for the reprint and not drawn,
    /// so no write can stall on a paused terminal once the turn is over.
    pub fn close(&mut self) {
        self.view.close();
    }

    /// Restore the terminal, and give back the transcript, unstyled, to print, and the draw
    /// failure that stopped the screen updating, if one did. The caller must report it:
    /// everything after it happened off-screen, and a turn whose tool calls nobody saw was
    /// not watched.
    pub fn give_back(mut self) -> (String, Option<io::Error>) {
        // Read before `self` drops at the end, which is the restore; `Drop` forbids moving
        // the view out.
        self.view.given()
    }
}

/// What a [`Screen`] decides, over any backend, so a test can make the draw fail.
struct View<B: Backend<Error = io::Error>> {
    terminal: Terminal<B>,

    /// The first draw failure, `observe` having nowhere to return one. The first and not the
    /// last: a closed stdout fails once per event, and the last says only that it was gone.
    failed: Option<io::Error>,

    /// Set once the turn is over: a change is kept for the reprint and never drawn, so no
    /// write can stall on a paused terminal while the trail is held (#224).
    closed: bool,

    transcript: Transcript,
}

impl<B: Backend<Error = io::Error>> View<B> {
    fn new(terminal: Terminal<B>, transcript: Transcript) -> Self {
        Self {
            terminal,
            failed: None,
            closed: false,
            transcript,
        }
    }

    fn paint(&mut self, change: impl FnOnce(&mut Transcript)) {
        change(&mut self.transcript);
        if self.closed || self.failed.is_some() {
            return;
        }

        let drawn = self.terminal.draw(|frame| draw(frame, &self.transcript));
        if let Err(error) = drawn {
            self.failed = Some(error);
        }
    }

    /// Put `lines` up as the question, and say whether the operator can read it: drawn, on a
    /// screen still open, in a window that fits it. No lines is no question, so never true:
    /// `question_fits` says an absent question fits.
    #[must_use]
    fn ask(&mut self, lines: &[&str]) -> bool {
        self.paint(|transcript| transcript.ask(lines));
        // After the paint, so a failure of the question's own draw counts.
        !lines.is_empty() && !self.closed && self.failed.is_none() && self.fits()
    }

    /// False where the window is too small for the question, or cannot be read.
    fn fits(&self) -> bool {
        self.terminal
            .size()
            .is_ok_and(|size| question_fits(&self.transcript, size.width, size.height))
    }

    fn close(&mut self) {
        self.closed = true;
    }

    /// The transcript unstyled, and the failure taken so it is reported once.
    fn given(&mut self) -> (String, Option<io::Error>) {
        (plain(&self.transcript), self.failed.take())
    }
}

/// `ratatui::try_init`'s three fallible statements, without the hook it installs first, and
/// with [`Measured`] for its backend.
///
/// Reproduced, not called: that hook restores with `restore` and goes in first, so
/// replacing it after still leaves a window where the aborting one is in force (#270).
/// Copied from `init.rs:397-403` of ratatui `=0.30.2` — exactly pinned, so a bump re-reads
/// that function rather than assuming it still says this.
fn take_terminal() -> io::Result<Terminal<Measured<Stdout>>> {
    // Raw mode before the alt screen, so a failed second step leaves the first in force.
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    Terminal::new(Measured::new(io::stdout())?)
}

/// crossterm's backend, with the window read off the descriptor it draws to.
///
/// A window that cannot be read fails the size, which every draw, clear and redraw asks
/// for before it writes: on a hung-up terminal nothing is drawn, and nothing forks (#269).
///
/// Rejected: a `poll` for `POLLHUP` ahead of each draw, a proxy that leaves the window
/// between the check and crossterm's own call; clearing `PATH` and `TERM`, which makes the
/// fork fail rather than not happen and changes what a subshell sees; and fixing crossterm,
/// whose fallback is deliberate.
///
/// Left open: crossterm's event source calls the same `size` on a `SIGWINCH`, inside the key
/// reader, so a hangup landing between `sandbx-tui-input`'s `poll` and crossterm reading the
/// signal still forks. `clippy.toml` sees only sandbx's own calls.
pub(crate) struct Measured<W: Write> {
    backend: CrosstermBackend<W>,
    /// A dup of the drawn descriptor: ratatui hides the writer, and a hangup reaches every dup.
    out: OwnedFd,
    /// Set as the screen goes, so a cursor that cannot be shown reads as shown. Not always: a
    /// frame that set a cursor would reach `show_cursor` from a draw, and that failure belongs
    /// in `failed`.
    quiet: bool,
}

impl<W: Write> Measured<W> {
    pub(crate) fn new(writer: W) -> io::Result<Self>
    where
        W: AsFd,
    {
        let out = writer.as_fd().try_clone_to_owned()?;

        // The one `CrosstermBackend::new`, whose own size would be crossterm's. See
        // `clippy.toml`.
        #[allow(clippy::disallowed_methods)]
        let backend = CrosstermBackend::new(writer);

        Ok(Self {
            backend,
            out,
            quiet: false,
        })
    }

    /// `TIOCGWINSZ` on the descriptor drawn to, and its error as it came: no `tput` behind
    /// it, and not `/dev/tty`, which crossterm reads first and need not be this screen.
    fn window(&self) -> io::Result<rustix::termios::Winsize> {
        Ok(rustix::termios::tcgetwinsize(&self.out)?)
    }
}

impl<W: Write> Backend for Measured<W> {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        self.backend.draw(content)
    }

    fn append_lines(&mut self, n: u16) -> io::Result<()> {
        self.backend.append_lines(n)
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        self.backend.hide_cursor()
    }

    /// `Terminal::show_cursor` clears the flag `Terminal::drop` reads only on `Ok`, and that
    /// `Drop` `eprintln!`s on `Err`. Once quiet nothing reads the cursor again.
    fn show_cursor(&mut self) -> io::Result<()> {
        match self.backend.show_cursor() {
            Err(_) if self.quiet => Ok(()),
            shown => shown,
        }
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.backend.get_cursor_position()
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        self.backend.set_cursor_position(position)
    }

    fn clear(&mut self) -> io::Result<()> {
        self.backend.clear()
    }

    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        self.backend.clear_region(clear_type)
    }

    fn size(&self) -> io::Result<Size> {
        let window = self.window()?;
        Ok(Size::new(window.ws_col, window.ws_row))
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        let window = self.window()?;
        Ok(WindowSize {
            columns_rows: Size::new(window.ws_col, window.ws_row),
            pixels: Size::new(window.ws_xpixel, window.ws_ypixel),
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Backend::flush(&mut self.backend)
    }
}

impl Drop for Screen {
    /// Leave raw mode and the alternate screen, whatever the turn did.
    ///
    /// `Drop`, not a method: an unwinding panic must still restore the terminal, which
    /// [`Screen::enter`]'s hook covers only earlier. Neither covers `SIGKILL`.
    ///
    /// `try_restore` and not `restore`: `restore` reports a failed `tcsetattr` with
    /// `eprintln!` to the descriptor that just died, and that panic inside an unwinding
    /// `Drop` aborts (#264). `Terminal::drop`, which runs next, has the same `eprintln!` for
    /// a cursor it cannot show; quieting `Measured` first is what keeps it from reaching it.
    /// Not `mem::forget` on the terminal to skip that `Drop`: `try_restore` never shows the
    /// cursor, so `Terminal::drop` is what does, and forgetting it would leave the cursor
    /// hidden on every normal exit (#335).
    fn drop(&mut self) {
        // Ignored: there is nothing left to report a terminal that stopped answering to.
        let _ = ratatui::try_restore();
        self.view.terminal.backend_mut().quiet = true;
    }
}

#[cfg(test)]
#[path = "screen_tests.rs"]
mod tests;
