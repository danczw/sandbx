use std::cell::Cell as Shared;
use std::fs::File;
use std::io;
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::rc::Rc;

use nix::errno::Errno;
use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType, TestBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Position, Size};
use sandbx_pty_fixture::{Pty, WINDOW, Window, pty};
use sandbx_tui_transcript::{Page, Reasoning, Shown, Transcript, draw};

use super::{Measured, View, enhance, unenhance};

/// A pty slave, counting the writes that reach it: a draw that was attempted wrote.
struct Counted {
    pty: File,
    writes: Rc<Shared<usize>>,
}

impl Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes.set(self.writes.get() + 1);
        self.pty.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pty.flush()
    }
}

impl AsFd for Counted {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.pty.as_fd()
    }
}

/// A terminal over a live pty, taken as `Screen::enter` takes stdout.
fn screen() -> Fixture {
    let Pty { master, slave } = pty();
    let writes = Rc::default();
    let counted = Counted {
        pty: slave,
        writes: Rc::clone(&writes),
    };

    let measured = Measured::new(counted).expect("a duplicate of the pty");
    let terminal = Terminal::new(measured).expect("a live pty is measured");

    Fixture {
        master,
        terminal,
        writes,
    }
}

/// What [`screen`] set up.
struct Fixture {
    /// The pty's master, whose drop hangs the terminal up.
    master: File,
    terminal: Terminal<Measured<Counted>>,
    /// How many writes reached the pty.
    writes: Rc<Shared<usize>>,
}

/// The pty's own `EIO` and not a size from anywhere else, `tput`'s included.
fn assert_unmeasured(failed: io::Result<()>) {
    let error = failed.expect_err("a hung-up pty was drawn on");
    assert_eq!(error.raw_os_error(), Some(Errno::EIO as i32), "{error}");
}

/// The whole of #269: a draw on a hung-up terminal fails at the size, before it writes.
#[test]
fn a_hung_up_terminal_is_not_drawn_on() {
    let Fixture {
        master,
        mut terminal,
        writes,
    } = screen();
    let transcript = Transcript::new("a prompt", Reasoning::Hidden);
    drop(master);

    let drawn = terminal.draw(|frame| draw(frame, &transcript));

    assert_unmeasured(drawn.map(drop));
    assert_eq!(writes.get(), 0, "the draw was attempted");
}

/// The pair: a live pty is measured off its own descriptor, then drawn on, so the test
/// above is the hangup and not a backend that refuses everything.
#[test]
fn a_live_terminal_is_drawn_at_its_own_size() {
    let Fixture {
        master: _master,
        mut terminal,
        writes,
    } = screen();
    let transcript = Transcript::new("a prompt", Reasoning::Hidden);

    let size = terminal.size().expect("a live pty is measured");
    let window = Window {
        columns: size.width,
        rows: size.height,
    };
    assert_eq!(window, WINDOW);

    terminal
        .draw(|frame| draw(frame, &transcript))
        .expect("a live pty is drawn on");
    assert!(writes.get() > 0, "nothing reached a live pty");
}

/// A terminal whose cursor a draw hid, then hung up: what `Terminal::drop` finds.
fn hidden_then_hung_up() -> Terminal<Measured<Counted>> {
    let Fixture {
        master,
        mut terminal,
        writes: _writes,
    } = screen();
    let transcript = Transcript::new("a prompt", Reasoning::Hidden);
    terminal
        .draw(|frame| draw(frame, &transcript))
        .expect("a live pty is drawn on");
    drop(master);
    terminal
}

/// A quiet backend shows the cursor a hangup refuses, which is what clears the flag
/// `Terminal::drop` reads before it `eprintln!`s.
#[test]
fn a_quiet_terminal_shows_a_cursor_it_cannot() {
    let mut terminal = hidden_then_hung_up();
    terminal.backend_mut().quiet = true;

    terminal
        .show_cursor()
        .expect("a quiet backend reported the failed write");
}

/// The pair: the hung-up pty does refuse the write, so the one above is the flag.
#[test]
fn a_hung_up_terminal_cannot_show_its_cursor() {
    let mut terminal = hidden_then_hung_up();

    let error = terminal
        .show_cursor()
        .expect_err("a hung-up pty accepted the cursor");
    assert_eq!(error.raw_os_error(), Some(Errno::EIO as i32), "{error}");

    // Quieted before the drop, or this test's own `Terminal::drop` prints the failure.
    terminal.backend_mut().quiet = true;
}

/// `TestBackend`, failing every write while `fail` is set, and counting the writes tried.
struct Failing {
    backend: TestBackend,
    fail: Rc<Shared<bool>>,
    draws: Rc<Shared<usize>>,
}

impl Failing {
    fn wrote(&self) -> io::Result<()> {
        if self.fail.get() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        Ok(())
    }
}

/// `TestBackend` cannot fail, so its `Infallible` never reaches the `match`.
impl Backend for Failing {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        self.draws.set(self.draws.get() + 1);
        self.wrote()?;
        self.backend.draw(content).map_err(|never| match never {})
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        self.backend.hide_cursor().map_err(|never| match never {})
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        self.backend.show_cursor().map_err(|never| match never {})
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.backend
            .get_cursor_position()
            .map_err(|never| match never {})
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        self.backend
            .set_cursor_position(position)
            .map_err(|never| match never {})
    }

    fn clear(&mut self) -> io::Result<()> {
        self.backend.clear().map_err(|never| match never {})
    }

    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        self.backend
            .clear_region(clear_type)
            .map_err(|never| match never {})
    }

    fn size(&self) -> io::Result<Size> {
        self.backend.size().map_err(|never| match never {})
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        self.backend.window_size().map_err(|never| match never {})
    }

    fn flush(&mut self) -> io::Result<()> {
        self.wrote()?;
        Backend::flush(&mut self.backend).map_err(|never| match never {})
    }
}

/// A view `rows` high over a [`Failing`] backend, and its two handles.
fn view(rows: u16) -> (View<Failing>, Rc<Shared<bool>>, Rc<Shared<usize>>) {
    let fail = Rc::default();
    let draws = Rc::default();
    let backend = Failing {
        backend: TestBackend::new(40, rows),
        fail: Rc::clone(&fail),
        draws: Rc::clone(&draws),
    };
    let terminal = Terminal::new(backend).expect("a test backend");
    let view = View::new(terminal, Transcript::new("a prompt", Reasoning::Hidden));
    (view, fail, draws)
}

/// Three rows: whole at 40 by 5, and no room for a page of it at 40 by 3.
const QUESTION: &[&str] = &[
    "sandbx: write /work/a.rs",
    "second row",
    "allow it? [y]es / [n]o",
];

/// Put [`QUESTION`] up on `view`.
fn put(view: &mut View<Failing>) -> Shown {
    view.ask(|transcript, _| transcript.ask(QUESTION))
}

/// Drawn but too small: the operator would answer a question they cannot read.
#[test]
fn a_question_with_no_room_is_not_shown() {
    let (mut view, _fail, draws) = view(3);

    assert_eq!(put(&mut view), Shown::Undrawn);
    assert_eq!(draws.get(), 1, "drawn {} times, not once", draws.get());
}

/// The pair: the same question, two rows taller, so the one above is the window.
#[test]
fn a_question_that_fits_is_shown() {
    let (mut view, _fail, _draws) = view(5);

    assert_eq!(put(&mut view), Shown::End);
}

/// Scrolled by the window it was drawn in, to its last row.
#[test]
fn a_question_too_tall_is_scrolled_to_its_end() {
    let (mut view, _fail, _draws) = view(5);
    let lines = [QUESTION, QUESTION].concat();

    assert_eq!(
        view.ask(|transcript, _| transcript.ask(&lines)),
        Shown::More
    );
    let mut pages = 0;
    while view.ask(|transcript, drawn| transcript.scroll(Page::Down, drawn.width, drawn.height))
        == Shown::More
    {
        pages += 1;
        assert!(pages < 10, "the end was never reached");
    }
}

/// No lines is no question, and nothing on screen for a key to answer.
#[test]
fn an_empty_question_is_not_shown() {
    let (mut view, _fail, _draws) = view(10);

    assert_eq!(
        view.ask(|transcript, _| transcript.ask(&[])),
        Shown::Undrawn
    );
}

/// The question's own draw failing, not only an earlier one, leaves it unshown.
#[test]
fn a_question_whose_draw_fails_is_not_shown() {
    let (mut view, fail, _draws) = view(10);
    fail.set(true);

    assert_eq!(put(&mut view), Shown::Undrawn);
}

/// The first failure stops every later draw, even once the terminal would take one, and is
/// the one given back.
#[test]
fn a_failed_draw_latches() {
    let (mut view, fail, draws) = view(10);
    fail.set(true);
    view.paint(|transcript| transcript.note("lost"));
    fail.set(false);
    let tried = draws.get();

    view.paint(|transcript| transcript.note("after"));
    let shown = put(&mut view);

    assert_eq!(shown, Shown::Undrawn, "shown on a screen that failed");
    assert_eq!(draws.get(), tried, "a draw was tried after the failure");
    let (printed, failed) = view.given();
    assert!(printed.contains("after"), "{printed}");
    let failed = failed.expect("the failure was given back");
    assert_eq!(
        failed.kind(),
        io::ErrorKind::BrokenPipe,
        "not the first failure: {failed}"
    );
}

/// Once closed a change is kept for the reprint and never drawn, and nothing is asked.
#[test]
fn nothing_is_drawn_after_close() {
    let (mut view, _fail, draws) = view(10);
    view.paint(|transcript| transcript.note("before"));
    let drawn = draws.get();
    assert!(drawn > 0, "nothing was drawn before the close");

    view.close();
    view.paint(|transcript| transcript.note("after"));
    let shown = put(&mut view);

    assert_eq!(shown, Shown::Undrawn, "shown on a closed screen");
    assert_eq!(draws.get(), drawn, "a draw was tried after the close");
    let (printed, failed) = view.given();
    assert!(printed.contains("after"), "{printed}");
    assert!(failed.is_none(), "a close was given back as {failed:?}");
}

/// Pushed on the alternate screen and popped before leaving it, once: a pop with nothing of
/// sandbx's pushed would take the enclosing program's own entry off the stack.
#[test]
fn the_keyboard_is_popped_only_once_pushed() {
    let mut out = Vec::new();
    unenhance(&mut out);
    assert!(out.is_empty(), "popped a level sandbx never pushed");

    enhance(&mut out).expect("pushed");
    unenhance(&mut out);
    unenhance(&mut out);

    // 10 is event types (2) and every key as an escape code (8), the kitty protocol's bits.
    assert_eq!(
        String::from_utf8_lossy(&out),
        "\x1b[>10u\x1b[<1u",
        "not one push of both flags and one pop"
    );
}
