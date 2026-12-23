//! The terminal the turn is drawn on, and putting it back.
//!
//! Measured by `Measured`, never by crossterm's `terminal::size`, which can fork `tput` (#269).
//!
//! Model-chosen text is stripped in [`sandbx_tui_transcript`], not at the caller, because
//! the screen is what an escape sequence inside it would rewrite.

use std::io::{self, Stdout, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::panic;
use std::sync::atomic::{AtomicBool, Ordering};

use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::crossterm::event::{
    KeyboardEnhancementFlags, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{EnterAlternateScreen, enable_raw_mode};
use ratatui::layout::{Position, Size};
use sandbx_tui_transcript::{draw, plain, shown};

/// Re-exported, not left to the caller: every entry point here takes or returns a
/// [`Transcript`], a [`Page`] or a [`Shown`], and building a transcript takes a
/// [`Reasoning`] (#352).
pub use sandbx_tui_transcript::{Page, Reasoning, Shown, Transcript};

/// The alternate screen one turn is drawn on, and its transcript; restored when this drops.
pub struct Screen {
    view: View<Measured<Stdout>>,
}

impl Screen {
    /// Take the terminal: raw mode on, alternate screen entered, repeats marked. Raw mode
    /// makes ctrl-c reach `sandbx_tui_input::Keys` as a key, not a `SIGINT` killing the
    /// process with the screen up.
    pub fn enter(transcript: Transcript) -> io::Result<Self> {
        // First, before anything fallible, so a panic in `take_terminal` is covered too.
        // `put_back`, whose `try_restore` is not `restore`: inside a hook its `eprintln!` to
        // the descriptor that just died would be a panic while panicking, which aborts (#264).
        let reported = panic::take_hook();
        panic::set_hook(Box::new(move |panicked| {
            put_back();
            reported(panicked);
        }));

        let terminal = take_terminal().inspect_err(|_| {
            // `put_back`, for the reason `Screen::drop` gives: a terminal that cannot be
            // entered may be one that cannot be reported to either.
            put_back();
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

    /// Put `lines` up as the question, from its first row, and say how much of it the
    /// operator sees: [`Shown::Undrawn`] where the draw failed or the window has no room for
    /// it, and always once the screen is closed.
    ///
    /// For a caller about to wait on keys: a key pressed over a question nobody saw, or saw
    /// a part of, would answer it blind.
    #[must_use]
    pub fn ask(&mut self, lines: &[&str]) -> Shown {
        self.view.ask(|transcript, _| transcript.ask(lines))
    }

    /// Put `line` under the question where there is room, and say as [`Screen::ask`] does.
    #[must_use]
    pub fn hint(&mut self, line: &str) -> Shown {
        self.view.ask(|transcript, _| transcript.hint(line))
    }

    /// Scroll the question by a page of the window it was last drawn in, and say as
    /// [`Screen::ask`] does. In a window resized since, it starts over from its first row.
    #[must_use]
    pub fn scroll(&mut self, page: Page) -> Shown {
        self.view
            .ask(|transcript, drawn| transcript.scroll(page, drawn.width, drawn.height))
    }

    /// Stop drawing: every later [`Screen::paint`] is kept for the reprint and not drawn.
    pub fn close(&mut self) {
        self.view.close();
    }

    /// Give back the transcript, unstyled, to print, and the draw failure that stopped the
    /// screen updating, if one did; then restore the terminal. The caller must report the
    /// failure: everything after it happened off-screen, and a turn whose tool calls nobody
    /// saw was not watched.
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

    closed: bool,

    /// The window the last frame was drawn in, which is the one the operator is reading.
    drawn: Size,

    transcript: Transcript,
}

impl<B: Backend<Error = io::Error>> View<B> {
    fn new(terminal: Terminal<B>, transcript: Transcript) -> Self {
        Self {
            terminal,
            failed: None,
            closed: false,
            drawn: Size::default(),
            transcript,
        }
    }

    fn paint(&mut self, change: impl FnOnce(&mut Transcript)) {
        change(&mut self.transcript);
        if self.closed || self.failed.is_some() {
            return;
        }

        let frame = self
            .terminal
            .draw(|frame| draw(frame, &self.transcript))
            .map(|frame| frame.area.as_size());
        match frame {
            Ok(size) => self.drawn = size,
            Err(error) => self.failed = Some(error),
        }
    }

    /// Make `change` to the question, given the window it was last drawn in, and say how much
    /// of it is on screen after. Read off the frame just drawn and not the window asked
    /// again, which could have been resized in between.
    #[must_use]
    fn ask(&mut self, change: impl FnOnce(&mut Transcript, Size)) -> Shown {
        let drawn = self.drawn;
        self.paint(|transcript| change(transcript, drawn));
        // After the paint, so a failure of the question's own draw counts.
        if self.closed || self.failed.is_some() {
            return Shown::Undrawn;
        }

        shown(&self.transcript, self.drawn.width, self.drawn.height)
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
///
/// Not ratatui's: the keyboard pushed after the alternate screen, whose stack it lands on.
fn take_terminal() -> io::Result<Terminal<Measured<Stdout>>> {
    // Raw mode before the alt screen, so a failed second step leaves the first in force.
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    enhance(&mut io::stdout())?;
    Terminal::new(Measured::new(io::stdout())?)
}

/// What the kitty keyboard protocol is asked for, so a held key's repeats arrive marked as
/// repeats, which never answer a question (#556). Both flags: with event types alone a text
/// key's repeat is still sent as its plain bytes, the same as a press. A terminal without
/// the protocol ignores the request, and its repeats read as presses.
const KEYBOARD: KeyboardEnhancementFlags = KeyboardEnhancementFlags::REPORT_EVENT_TYPES
    .union(KeyboardEnhancementFlags::REPORT_ALL_KEYS_AS_ESCAPE_CODES);

/// Whether [`KEYBOARD`] is pushed and not yet popped.
static PUSHED: AtomicBool = AtomicBool::new(false);

/// Push [`KEYBOARD`]; call only on the alternate screen.
fn enhance(out: &mut impl Write) -> io::Result<()> {
    // Before the write, which can fail with the push already on the terminal: a pop that
    // finds nothing on the alternate screen's own stack only resets its flags.
    PUSHED.store(true, Ordering::SeqCst);
    execute!(out, PushKeyboardEnhancementFlags(KEYBOARD))
}

/// Pop [`KEYBOARD`] if it was pushed, and only then: with the alternate screen never
/// entered, a pop would take the enclosing program's own entry off the main screen's stack.
fn unenhance(out: &mut impl Write) {
    if PUSHED.swap(false, Ordering::SeqCst) {
        // Ignored, as `try_restore`'s are: nothing is left to report it to.
        let _ = execute!(out, PopKeyboardEnhancementFlags);
    }
}

/// [`unenhance`], then `try_restore`, in that order: the kitty protocol keeps one stack per
/// screen, and the pop must reach the alternate screen's.
fn put_back() {
    unenhance(&mut io::stdout());
    let _ = ratatui::try_restore();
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
        put_back();
        self.view.terminal.backend_mut().quiet = true;
    }
}

#[cfg(test)]
#[path = "screen_tests.rs"]
mod tests;
