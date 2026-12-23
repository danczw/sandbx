use std::io::Write;
use std::os::fd::AsFd;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use std::{io, thread};

use nix::poll::{PollFlags, PollTimeout};
use ratatui::crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers, ModifierKeyCode,
};
use sandbx_pty_fixture::{Pty, pty, wait_readable};

use super::{
    Answers, Reply, SETTLE, Seen, Source, Stopped, Tty, Wire, hangup, hung_up, interrupts, pressed,
    read, stopped,
};

fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

#[test]
fn ctrl_c_and_escape_stop_the_turn() {
    assert!(interrupts(key(KeyCode::Char('c'), KeyModifiers::CONTROL)));
    assert!(interrupts(key(KeyCode::Esc, KeyModifiers::NONE)));
}

/// A bare `c` must not stop the turn, or the screen is unusable once it takes typed input.
#[test]
fn an_unmodified_c_does_not() {
    assert!(!interrupts(key(KeyCode::Char('c'), KeyModifiers::NONE)));
    assert!(!interrupts(key(KeyCode::Char('C'), KeyModifiers::SHIFT)));
    assert!(!interrupts(key(KeyCode::Enter, KeyModifiers::NONE)));
}

/// The channel keeps one value, so a later keypress must not overwrite the interrupt.
#[test]
fn an_interrupt_survives_a_later_keypress() {
    let mut seen = Seen::default();

    for key in [
        key(KeyCode::Char('c'), KeyModifiers::CONTROL),
        key(KeyCode::Char('x'), KeyModifiers::NONE),
    ] {
        pressed(&mut seen, key);
    }

    assert!(seen.stop);
}

/// A hangup ends the turn, where a closed channel does not — and a key the operator
/// really pressed is still accounted to them rather than to the terminal.
#[test]
fn a_hangup_stops_the_turn_and_a_keypress_outranks_it() {
    let seen = |stop, gone| Seen { stop, gone };

    // The first case is what keeps the rest honest: a reader that has seen nothing
    // leaves the turn running.
    assert_eq!(stopped(seen(false, false)), None);
    assert_eq!(stopped(seen(false, true)), Some(Stopped::Gone));
    assert_eq!(stopped(seen(true, false)), Some(Stopped::Pressed));
    assert_eq!(stopped(seen(true, true)), Some(Stopped::Pressed));
}

/// The whole of #264: a hangup is read off a `poll`, there being no `read` crossterm
/// returns from once the terminal is gone.
#[test]
fn a_hung_up_terminal_is_seen_and_a_live_one_is_not() {
    let asked = PollFlags::POLLIN;

    let Pty {
        master,
        slave: dead,
    } = pty();
    drop(master);
    assert!(hung_up(dead.as_fd(), dead.as_fd(), asked, PollTimeout::ZERO).expect("poll"));

    // Non-vacuous: a live pty answers no, so the answer above is the hangup and not the
    // call. Bounded rather than blocking, a quiet pty never satisfying `POLLIN`.
    let Pty {
        master: _master,
        slave: live,
    } = pty();
    let wait = PollTimeout::from(50u16);
    assert!(!hung_up(live.as_fd(), live.as_fd(), asked, wait).expect("poll"));
}

/// Input is not a hangup: both arrive in one `revents` on a dead pty (`POLLIN|POLLHUP`),
/// so only the flags tell a terminal with something to say from one with nothing left.
#[test]
fn pending_input_is_not_a_hangup() {
    let Pty { mut master, slave } = pty();
    writeln!(master, "x").expect("the typed line");
    // Queued before the poll runs, or this asserts nothing about pending input.
    wait_readable(&slave);

    let asked = PollFlags::POLLIN;
    assert!(!hung_up(slave.as_fd(), slave.as_fd(), asked, PollTimeout::ZERO).expect("poll"));
}

/// And the watch is not woken by it at all: with `POLLIN` the operator's first keypress
/// would end the one thread covering a hangup that lands inside crossterm.
///
/// The timeout is the whole assertion — a mask that took the input would have answered
/// at once, and a slow machine only waits longer.
#[test]
fn pending_input_does_not_wake_the_watch() {
    let Pty { mut master, slave } = pty();
    writeln!(master, "x").expect("the typed line");
    wait_readable(&slave);

    let wait = Duration::from_millis(50);
    let polled = Instant::now();
    let gone = hung_up(
        slave.as_fd(),
        slave.as_fd(),
        PollFlags::empty(),
        PollTimeout::try_from(wait).expect("a timeout in range"),
    )
    .expect("poll");
    let waited = polled.elapsed();

    assert!(!gone, "a live pty was reported as hung up");
    assert!(waited >= wait, "the watch woke on input after {waited:?}");
}

/// Either descriptor, because `tui` validates standard output while crossterm reads
/// standard input: under a redirected stdin those are two different ptys, and a screen
/// that died is as unwatched as a keyboard that did.
#[test]
fn a_hangup_on_the_screens_descriptor_alone_is_seen() {
    let Pty {
        master: _master,
        slave: live,
    } = pty();
    let Pty {
        master,
        slave: dead,
    } = pty();
    drop(master);

    let wire = Wire::new();
    assert!(!wire.seen.borrow().gone, "the fixture starts out gone");

    hangup(&wire, live.as_fd(), dead.as_fd());

    assert!(wire.seen.borrow().gone);
}

/// The gate ahead of crossterm is what removes the spin: `event::read` on a hung-up
/// terminal loops on a zero-byte read forever, so a loop that reached it never returns.
#[test]
fn a_reader_on_a_hung_up_terminal_enters_no_source() {
    struct Unreachable;

    impl Source for Unreachable {
        fn next(&mut self) -> io::Result<Option<Event>> {
            panic!("a hung-up terminal was let through to crossterm");
        }
    }

    let Pty {
        master,
        slave: dead,
    } = pty();
    drop(master);
    let wire = Wire::new();

    read(&wire, dead.as_fd(), dead.as_fd(), &mut Unreachable);

    assert!(
        wire.seen.borrow().gone,
        "the reader returned without saying why"
    );
}

/// The pair the one above needs: on a live terminal the same loop does read its source,
/// so the gate is a hangup check and not a reader that reads nothing.
#[test]
fn a_reader_on_a_live_terminal_reads_its_source() {
    /// One ctrl-c, then a failure — which ends the loop without a second terminal event
    /// and without reporting a hangup.
    #[derive(Default)]
    struct Typed {
        asked: u32,
    }

    impl Source for Typed {
        fn next(&mut self) -> io::Result<Option<Event>> {
            self.asked += 1;
            if self.asked == 1 {
                let pressed = key(KeyCode::Char('c'), KeyModifiers::CONTROL);
                return Ok(Some(Event::Key(pressed)));
            }

            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    let Pty {
        master: _master,
        slave: live,
    } = pty();
    let wire = Wire::new();
    // Held as `Keys` holds one: with none, the reader reads a closed channel as a turn
    // that is over and returns after the first key.
    let _keys = wire.seen.subscribe();
    let mut source = Typed::default();

    read(&wire, live.as_fd(), live.as_fd(), &mut source);

    assert_eq!(source.asked, 2, "the gate held up a live terminal");
    let seen = wire.seen.borrow();
    assert!(seen.stop, "the interrupt was not read");
    assert!(!seen.gone, "a live terminal was reported as hung up");
}

/// An `Answers` over a wire nothing reads into, so each test plays the reader's part.
fn answers(tty: std::fs::File) -> Answers {
    Answers::new(Arc::new(Wire::new()), Some(Arc::new(Tty::Device(tty))))
}

/// The reader going quiet, as it does between bursts, on the terminal `answers` holds.
fn quiet(answers: &Answers) {
    let tty = answers.tty.as_ref().expect("a terminal");
    answers.wire.quiet(tty.as_fd()).expect("went quiet");
}

fn typed(c: char) -> KeyEvent {
    key(KeyCode::Char(c), KeyModifiers::NONE)
}

/// When the question `answers` holds opened, which is where the keys start settling.
fn opened(answers: &Answers) -> Instant {
    answers.wire.slate().still.expect("an open question")
}

/// A key pressed once the question has been open, and the keys still, long enough.
fn answered(answers: &Answers, c: char) {
    answers.wire.pressed(typed(c), opened(answers) + SETTLE);
}

/// Waits on its own thread, bounded: a wait that never wakes would otherwise hang the
/// suite instead of failing it.
fn waited(answers: &Answers) -> Reply {
    let (sent, received) = mpsc::channel();
    let waiting = answers.clone();
    thread::spawn(move || sent.send(waiting.wait()).expect("the test is listening"));

    received
        .recv_timeout(Duration::from_secs(5))
        .expect("the wait never returned")
}

/// The whole of the modal's guard: a `y` typed at a counterfeit question, or just before
/// the real one, is not an answer to it.
#[test]
fn a_key_read_while_the_reader_was_busy_is_not_an_answer() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);

    // Busy, so the arm lands inside a read already under way.
    answers.arm(&['y', 'n']).expect("armed");
    answers.wire.pressed(typed('y'), Instant::now());

    assert!(
        answers.wire.slate().keys.is_empty(),
        "a key read before the reader went quiet was kept as the answer"
    );
}

/// The pair the one above needs: once the reader has gone quiet the same key is the
/// answer, so the guard is the reader's state and not a queue that keeps nothing.
#[test]
fn a_key_read_once_the_reader_is_quiet_is_the_answer() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    answers.arm(&['y', 'n']).expect("armed");
    quiet(&answers);

    answered(&answers, 'y');

    assert_eq!(waited(&answers), Reply::Key('y'));
}

#[test]
fn only_the_keys_asked_for_are_kept() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    answers.arm(&['y', 'n']).expect("armed");

    for ignored in [
        typed('x'),
        typed('Y'),
        key(KeyCode::Char('y'), KeyModifiers::CONTROL),
        key(KeyCode::Char('y'), KeyModifiers::ALT),
        key(KeyCode::Enter, KeyModifiers::NONE),
        // What the kitty protocol sends for a `Y` typed under caps lock.
        KeyEvent::new_with_kind_and_state(
            KeyCode::Char('y'),
            KeyModifiers::NONE,
            KeyEventKind::Press,
            KeyEventState::CAPS_LOCK,
        ),
    ] {
        answers.wire.pressed(ignored, opened(&answers) + SETTLE);
    }
    assert!(
        answers.wire.slate().keys.is_empty(),
        "a key nobody asked for was kept"
    );

    answered(&answers, 'n');
    assert_eq!(waited(&answers), Reply::Key('n'));
}

/// Armed while the reader is inside a burst of buffered events, the question opens to
/// answers only once the reader has drained them and gone quiet.
#[test]
fn arming_mid_burst_waits_for_the_reader_to_go_quiet() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);

    answers.arm(&['y']).expect("armed");
    assert!(
        answers.wire.slate().still.is_none(),
        "keys of the burst in flight were let in"
    );

    quiet(&answers);
    assert!(
        answers.wire.slate().still.is_some(),
        "the question never opened once the reader went quiet"
    );
}

/// Over a real terminal because what an idle arm clears is the kernel's input queue.
#[test]
fn arming_clears_what_was_typed_before() {
    let Pty { mut master, slave } = pty();
    writeln!(master, "y").expect("the typed line");
    wait_readable(&slave);

    let queued = |slave: &std::fs::File| {
        let mut watched = [nix::poll::PollFd::new(slave.as_fd(), PollFlags::POLLIN)];
        nix::poll::poll(&mut watched, PollTimeout::ZERO).expect("poll")
    };
    assert_eq!(
        queued(&slave),
        1,
        "nothing was queued, so nothing is cleared"
    );

    let answers = answers(slave.try_clone().expect("a second handle"));
    quiet(&answers);
    answers.arm(&['y']).expect("armed");

    assert_eq!(queued(&slave), 0, "the typeahead survived the arm");
}

/// Not a terminal, not cleared: the question is not asked over a queue that could not be
/// emptied.
#[test]
fn an_arm_that_could_not_clear_the_queue_is_refused() {
    let file = std::fs::File::open("/dev/null").expect("a descriptor that is no terminal");
    let answers = answers(file);
    quiet(&answers);

    assert!(
        answers.arm(&['y']).is_err(),
        "armed over an uncleared queue"
    );
    assert!(
        answers.wire.slate().still.is_none(),
        "left armed after refusing"
    );
}

#[test]
fn an_interrupt_outranks_a_queued_answer() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    answers.arm(&['y']).expect("armed");

    answered(&answers, 'y');
    answers.wire.pressed(
        key(KeyCode::Char('c'), KeyModifiers::CONTROL),
        Instant::now(),
    );

    assert_eq!(waited(&answers), Reply::Interrupted);
}

/// A stop already latched answers at once, so the calls behind it in a stopped round are
/// not each waited on.
#[test]
fn a_latched_stop_is_not_waited_for() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    answers.wire.seen.send_modify(|seen| seen.stop = true);

    assert_eq!(waited(&answers), Reply::Interrupted);
}

#[test]
fn a_hangup_wakes_a_wait_in_progress() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    answers.arm(&['y']).expect("armed");

    let (sent, received) = mpsc::channel();
    let waiting = answers.clone();
    thread::spawn(move || sent.send(waiting.wait()).expect("the test is listening"));
    // Parked first, or this tests only a wait that starts after the hangup.
    assert!(
        received.recv_timeout(Duration::from_millis(100)).is_err(),
        "the wait returned with nothing to return on"
    );

    answers.wire.gone();

    assert_eq!(
        received
            .recv_timeout(Duration::from_secs(5))
            .expect("the hangup never woke the wait"),
        Reply::Closed
    );
}

/// A reader that stopped for any reason other than a hangup leaves nobody to answer, and
/// a wait with no timeout would be the operator staring at a frozen screen.
#[test]
fn a_reader_that_has_exited_ends_the_wait() {
    struct Fails;

    impl Source for Fails {
        fn next(&mut self) -> io::Result<Option<Event>> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    let Pty { master: _m, slave } = pty();
    let answers = answers(slave.try_clone().expect("a second handle"));

    read(&answers.wire, slave.as_fd(), slave.as_fd(), &mut Fails);

    assert!(
        !answers.wire.seen.borrow().gone,
        "the fixture hung up, so this is not the case under test"
    );
    assert_eq!(waited(&answers), Reply::Closed);
}

/// Through the reader itself, because its going quiet is what opens the question: a
/// question armed while it is busy is answered by the first key after it stops being.
#[test]
fn the_reader_opens_the_question_when_it_goes_quiet() {
    /// Nothing waiting, then one `y`, then a failure to end the loop. Each after its
    /// pause: the quiet `y` is read once the question has been open long enough to be.
    struct Quiet(Vec<(Duration, io::Result<Option<Event>>)>);

    impl Source for Quiet {
        fn next(&mut self) -> io::Result<Option<Event>> {
            let (pause, event) = self.0.remove(0);
            thread::sleep(pause);
            event
        }
    }

    let Pty { mut master, slave } = pty();

    let answers = answers(slave.try_clone().expect("a second handle"));
    let _keys = answers.wire.seen.subscribe();
    answers.arm(&['y']).expect("armed");
    let mut source = Quiet(vec![
        (Duration::ZERO, Ok(Some(Event::Key(typed('y'))))),
        (Duration::ZERO, Ok(None)),
        (SETTLE, Ok(Some(Event::Key(typed('y'))))),
        (
            Duration::ZERO,
            Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        ),
    ]);

    thread::scope(|scope| {
        // Once the question has opened, which flushes the terminal: a byte written before
        // would be flushed with it and the reader's blocking poll would never return.
        // Borrowing `master`, not moving it: dropped here it would hang the terminal up, and
        // the reader abandons what is queued behind a hangup.
        scope.spawn(|| {
            let waited = Instant::now();
            while answers.wire.slate().still.is_none() && waited.elapsed() < Duration::from_secs(5)
            {
                thread::yield_now();
            }
            writeln!(master, "x").expect("the typed line");
        });

        read(&answers.wire, slave.as_fd(), slave.as_fd(), &mut source);
    });

    assert_eq!(
        answers.wire.slate().keys.len(),
        1,
        "the burst's key was kept, or the quiet one was not"
    );
}

/// The window the idle arm does not have: a byte typed before the question can land after
/// the burst's last empty poll and before the reader next blocks, with the arm already
/// pending, so the flush has to happen where the question opens.
#[test]
fn a_question_opened_after_a_burst_clears_what_was_typed_before() {
    let Pty { mut master, slave } = pty();
    let answers = answers(slave.try_clone().expect("a second handle"));
    answers.arm(&['y']).expect("armed");
    assert!(
        answers.wire.slate().still.is_none(),
        "the arm was not pending"
    );

    writeln!(master, "y").expect("the typed line");
    wait_readable(&slave);
    quiet(&answers);

    let mut watched = [nix::poll::PollFd::new(slave.as_fd(), PollFlags::POLLIN)];
    let queued = nix::poll::poll(&mut watched, PollTimeout::ZERO).expect("poll");
    assert!(
        answers.wire.slate().still.is_some(),
        "the question never opened"
    );
    assert_eq!(queued, 0, "the typeahead survived the question opening");
}

/// A queue that cannot be cleared leaves no question to answer, and the reader's exit is
/// what ends a wait parked on it.
#[test]
fn a_question_that_cannot_be_opened_ends_the_reader() {
    struct Quiet;

    impl Source for Quiet {
        fn next(&mut self) -> io::Result<Option<Event>> {
            Ok(None)
        }
    }

    // Not a terminal, so the flush the question opens with is refused.
    let file = std::fs::File::open("/dev/null").expect("a descriptor that is no terminal");
    let answers = answers(file.try_clone().expect("a second handle"));
    answers.arm(&['y']).expect("pending, nothing flushed yet");
    let _keys = answers.wire.seen.subscribe();

    read(&answers.wire, file.as_fd(), file.as_fd(), &mut Quiet);

    assert_eq!(waited(&answers), Reply::Closed);
}

#[test]
fn a_stop_already_latched_is_visible_without_waiting() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    assert_eq!(
        answers.stopped(),
        None,
        "a turn nobody stopped reads as stopped"
    );

    answers
        .wire
        .pressed(key(KeyCode::Esc, KeyModifiers::NONE), Instant::now());
    assert_eq!(answers.stopped(), Some(Reply::Interrupted));

    // An interrupt outranks a hangup, as in `wait`.
    answers.wire.gone();
    assert_eq!(answers.stopped(), Some(Reply::Interrupted));
}

#[test]
fn a_hangup_already_seen_is_visible_without_waiting() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);

    answers.wire.gone();

    assert_eq!(answers.stopped(), Some(Reply::Closed));
}

/// What was typed against the old frame is not an answer to the redrawn one, so a resize
/// ends the wait with the key forgotten, and the next arm starts clean.
#[test]
fn a_resize_wakes_a_wait_and_forgets_what_was_typed() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    answers.arm(&['y']).expect("armed");
    quiet(&answers);
    answered(&answers, 'y');

    answers.wire.resized();

    assert_eq!(waited(&answers), Reply::Resized);
    assert!(
        answers.wire.slate().keys.is_empty(),
        "a key typed against the old frame survived the resize"
    );
    answers.arm(&['y']).expect("armed again");
    quiet(&answers);
    answered(&answers, 'y');
    assert_eq!(waited(&answers), Reply::Key('y'));
}

#[test]
fn an_interrupt_outranks_a_resize() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    answers.arm(&['y']).expect("armed");
    quiet(&answers);
    answers.wire.resized();

    answers.wire.pressed(
        key(KeyCode::Char('c'), KeyModifiers::CONTROL),
        Instant::now(),
    );

    assert_eq!(waited(&answers), Reply::Interrupted);
}

/// The window between the draw and the arm: a resize there finds nothing armed, and must
/// still be waiting for the wait, or the frame it left stale is the one that is answered.
#[test]
fn a_resize_before_the_arm_still_wakes_the_wait() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    answers.wire.resized();
    answers.arm(&['y']).expect("armed");
    quiet(&answers);

    assert_eq!(waited(&answers), Reply::Resized);
}

/// Through the reader, which is what turns the terminal's resize into the wake.
#[test]
fn the_reader_reports_a_resize() {
    struct Resizes(Vec<io::Result<Option<Event>>>);

    impl Source for Resizes {
        fn next(&mut self) -> io::Result<Option<Event>> {
            self.0.remove(0)
        }
    }

    let Pty { master: _m, slave } = pty();
    let answers = answers(slave.try_clone().expect("a second handle"));
    let _keys = answers.wire.seen.subscribe();
    let mut source = Resizes(vec![
        Ok(Some(Event::Resize(80, 24))),
        Err(io::Error::from(io::ErrorKind::BrokenPipe)),
    ]);

    read(&answers.wire, slave.as_fd(), slave.as_fd(), &mut source);

    assert!(answers.wire.slate().resized, "the resize was dropped");
}

/// crossterm turns a `SIGWINCH` into an `Event::Resize` only inside `event::poll`, which the
/// reader calls only after its own poll returns: with no key typed, a reader that blocks on
/// the terminal for good never hears of the resize.
#[test]
fn a_reader_with_nothing_typed_still_looks_for_a_resize() {
    struct Looks(mpsc::Sender<()>);

    impl Source for Looks {
        fn next(&mut self) -> io::Result<Option<Event>> {
            self.0.send(()).expect("the test is listening");
            Ok(None)
        }
    }

    let Pty { master: _m, slave } = pty();
    let answers = answers(slave.try_clone().expect("a second handle"));
    let _keys = answers.wire.seen.subscribe();
    let (looked, looks) = mpsc::channel();
    let wire = Arc::clone(&answers.wire);
    thread::spawn(move || read(&wire, slave.as_fd(), slave.as_fd(), &mut Looks(looked)));

    // Twice: the first look is the reader's own, before it first blocks.
    for _ in 0..2 {
        looks
            .recv_timeout(Duration::from_secs(5))
            .expect("the reader never looked without a key");
    }
}

/// The wake itself: a wait already parked is ended by the resize, not only one that starts
/// after it.
#[test]
fn a_resize_wakes_a_wait_already_parked() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    answers.arm(&['y']).expect("armed");
    quiet(&answers);
    let (sent, received) = mpsc::channel();
    let waiting = answers.clone();
    thread::spawn(move || sent.send(waiting.wait()).expect("the test is listening"));
    thread::sleep(Duration::from_millis(100));

    answers.wire.resized();

    assert_eq!(
        received
            .recv_timeout(Duration::from_secs(5))
            .expect("the wait never returned"),
        Reply::Resized
    );
}

/// Open the question `answers` holds as if at `at`: a timeline of stamps runs ahead of the
/// clock, and a question opened at the real now would sit before the keys it follows.
fn opens_at(answers: &Answers, at: Instant) {
    answers.arm(&['y']).expect("armed");
    let mut slate = answers.wire.slate();
    assert!(slate.still.is_some(), "not open: quiet the reader first");
    slate.still = Some(at);
}

fn repeat(c: char) -> KeyEvent {
    let mut repeat = typed(c);
    repeat.kind = KeyEventKind::Repeat;
    repeat
}

/// The whole of #556: the call after an answer is asked within milliseconds, and the second
/// tap of a double tap lands on it ~100 ms after the first.
#[test]
fn a_second_tap_does_not_answer_the_next_question() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let first = Instant::now();
    opens_at(&answers, first);
    let tap = first + SETTLE;
    answers.wire.pressed(typed('y'), tap);
    assert_eq!(
        waited(&answers),
        Reply::Key('y'),
        "the first tap did not answer the first question, so the second proves nothing"
    );

    opens_at(&answers, tap + Duration::from_millis(5));
    answers
        .wire
        .pressed(typed('y'), tap + Duration::from_millis(100));

    assert!(
        answers.wire.slate().keys.is_empty(),
        "the second tap of a double tap answered the next question"
    );
}

/// Without the kitty protocol a held key's first repeat comes after the terminal's repeat
/// delay, 660 ms under Xorg's default, and arrives as a press.
#[test]
fn a_first_repeat_after_the_delay_is_dropped() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let first = Instant::now();
    opens_at(&answers, first);
    let pressed = first + SETTLE;
    answers.wire.pressed(typed('y'), pressed);
    assert_eq!(
        waited(&answers),
        Reply::Key('y'),
        "the press did not answer the first question"
    );

    opens_at(&answers, pressed + Duration::from_millis(5));
    answers
        .wire
        .pressed(typed('y'), pressed + Duration::from_millis(660));

    assert!(
        answers.wire.slate().keys.is_empty(),
        "the first repeat of the key that answered the last question answered this one"
    );
}

/// Every 30 ms for 1.2 s, about as a terminal repeats a held key, reported as presses: each
/// restarts the window, where a fixed one from the opening would keep those past it.
#[test]
fn a_held_key_does_not_answer_the_question() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);
    let repeats: Vec<Instant> = (1..=40)
        .map(|n| opened + Duration::from_millis(30 * n))
        .collect();
    let last = *repeats.last().expect("a repeat");
    assert!(
        last - opened > SETTLE,
        "the repeats end inside the first window, so they test nothing a fixed one would miss"
    );

    for at in repeats {
        answers.wire.pressed(typed('y'), at);
    }

    assert!(
        answers.wire.slate().keys.is_empty(),
        "a held key's repeats answered the question"
    );
}

/// Under the kitty protocol a repeat says so, and is never an answer however long the keys
/// were still before it.
#[test]
fn a_repeat_is_never_the_answer() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);

    answers.wire.pressed(repeat('y'), opened + SETTLE * 10);

    assert!(
        answers.wire.slate().keys.is_empty(),
        "a reported repeat answered the question"
    );
}

/// A repeat still restarts the window, and the window ends: a press 100 ms after the last
/// repeat is dropped, and one a window after that answers.
#[test]
fn a_press_once_repeats_settle_is_the_answer() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);
    let released = opened + SETTLE * 2;
    answers.wire.pressed(repeat('y'), released);

    let early = released + Duration::from_millis(100);
    answers.wire.pressed(typed('y'), early);
    assert!(
        answers.wire.slate().keys.is_empty(),
        "a press 100 ms after a repeat was kept, so the repeat did not restart the window"
    );

    answers.wire.pressed(typed('y'), early + SETTLE);
    assert_eq!(waited(&answers), Reply::Key('y'));
}

/// The window runs from the opening too: keys still for minutes do not make a question
/// answerable the moment it is drawn.
#[test]
fn a_press_as_the_question_opens_is_dropped() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);
    let early = opened + Duration::from_millis(100);

    answers.wire.pressed(typed('y'), early);
    assert!(
        answers.wire.slate().keys.is_empty(),
        "a press 100 ms after the question opened was kept"
    );

    answers.wire.pressed(typed('y'), early + SETTLE);
    assert_eq!(waited(&answers), Reply::Key('y'));
}

/// A modifier or a lock alone is reported as a key under the kitty protocol, and is not the
/// operator's fingers on an answer.
#[test]
fn a_modifier_or_lock_does_not_restart_the_window() {
    for alone in [
        key(
            KeyCode::Modifier(ModifierKeyCode::LeftShift),
            KeyModifiers::SHIFT,
        ),
        key(KeyCode::CapsLock, KeyModifiers::NONE),
        key(KeyCode::NumLock, KeyModifiers::NONE),
    ] {
        let Pty { master: _m, slave } = pty();
        let answers = answers(slave);
        quiet(&answers);
        let opened = Instant::now();
        opens_at(&answers, opened);

        answers
            .wire
            .pressed(alone, opened + SETTLE - Duration::from_millis(100));
        answers.wire.pressed(typed('y'), opened + SETTLE);

        assert_eq!(
            waited(&answers),
            Reply::Key('y'),
            "{:?} alone restarted the window",
            alone.code
        );
    }
}

/// Through the reader: a repeat reaches the window and a release does not, a release
/// following every deliberate press under the kitty protocol.
#[test]
fn the_reader_counts_a_repeat_but_not_a_release() {
    struct Typed(Vec<io::Result<Option<Event>>>);

    impl Source for Typed {
        fn next(&mut self) -> io::Result<Option<Event>> {
            self.0.remove(0)
        }
    }

    for (kind, counted) in [(KeyEventKind::Repeat, true), (KeyEventKind::Release, false)] {
        let Pty { master: _m, slave } = pty();
        let answers = answers(slave.try_clone().expect("a second handle"));
        let _keys = answers.wire.seen.subscribe();
        let mut event = typed('y');
        event.kind = kind;
        let mut source = Typed(vec![
            Ok(Some(Event::Key(event))),
            Err(io::Error::from(io::ErrorKind::BrokenPipe)),
        ]);
        quiet(&answers);
        let opened = Instant::now() - Duration::from_millis(1);
        opens_at(&answers, opened);

        read(&answers.wire, slave.as_fd(), slave.as_fd(), &mut source);

        assert_eq!(
            answers.wire.slate().still != Some(opened),
            counted,
            "a {kind:?} was read as the keys moving, or not, the wrong way round"
        );
    }
}

/// An answer key dropped as too soon is said once, so the operator learns why nothing
/// happened; and the question stays open, so a later press still answers it.
#[test]
fn an_early_answer_is_reported_once() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);

    answers
        .wire
        .pressed(typed('y'), opened + Duration::from_millis(100));
    assert_eq!(
        waited(&answers),
        Reply::Early,
        "an answer key dropped as too soon went unreported"
    );

    let again = opened + Duration::from_millis(200);
    answers.wire.pressed(typed('y'), again);
    answers.wire.pressed(typed('y'), again + SETTLE);
    assert_eq!(
        waited(&answers),
        Reply::Key('y'),
        "reported twice, or the report closed the question"
    );
}

/// Only an answer key pressed on purpose is worth saying: a key nobody asked for, or a
/// repeat, was never meant as an answer.
#[test]
fn an_early_key_that_is_no_answer_is_not_reported() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);
    let early = opened + Duration::from_millis(100);

    answers.wire.pressed(typed('x'), early);
    answers.wire.pressed(repeat('y'), early);
    answers.wire.pressed(typed('y'), early + SETTLE);

    assert_eq!(waited(&answers), Reply::Key('y'));
}

/// A question armed again, as after a resize, reports its own first early answer.
#[test]
fn arming_again_reports_an_early_answer_again() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let opened = Instant::now();
    opens_at(&answers, opened);
    answers
        .wire
        .pressed(typed('y'), opened + Duration::from_millis(100));
    assert_eq!(waited(&answers), Reply::Early, "the first was not reported");

    let reopened = opened + SETTLE * 2;
    opens_at(&answers, reopened);
    answers
        .wire
        .pressed(typed('y'), reopened + Duration::from_millis(100));

    assert_eq!(waited(&answers), Reply::Early);
}

/// A page key scrolls the question and leaves it open, a held one's repeats included: what
/// is pressed next is still the answer.
#[test]
fn a_page_key_scrolls_and_leaves_the_question_open() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    answers.arm(&['y']).expect("armed");
    let at = opened(&answers);
    let mut held = key(KeyCode::PageDown, KeyModifiers::NONE);
    held.kind = KeyEventKind::Repeat;

    answers
        .wire
        .pressed(key(KeyCode::PageDown, KeyModifiers::NONE), at);
    answers.wire.pressed(held, at);
    answers
        .wire
        .pressed(key(KeyCode::PageUp, KeyModifiers::NONE), at);
    answered(&answers, 'y');

    let replies: Vec<Reply> = (0..4).map(|_| waited(&answers)).collect();
    assert_eq!(
        replies,
        [
            Reply::PageDown,
            Reply::PageDown,
            Reply::PageUp,
            Reply::Key('y')
        ]
    );
}

/// A `y` right behind a scroll was pressed at the rows before it, not the ones it brought up.
#[test]
fn a_page_key_restarts_the_settling_window() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    answers.arm(&['y']).expect("armed");
    let scrolled = opened(&answers) + SETTLE;

    answers
        .wire
        .pressed(key(KeyCode::PageDown, KeyModifiers::NONE), scrolled);
    answers
        .wire
        .pressed(typed('y'), scrolled + Duration::from_millis(100));

    assert_eq!(waited(&answers), Reply::PageDown);
    assert_eq!(waited(&answers), Reply::Early, "the `y` was kept");
}

/// With no question open there is nothing to scroll, and a page key kept from before one
/// would move it unread; with shift it is the terminal's own scrollback.
#[test]
fn a_page_key_nobody_asked_for_is_dropped() {
    let Pty { master: _m, slave } = pty();
    let answers = answers(slave);
    quiet(&answers);
    let page = key(KeyCode::PageDown, KeyModifiers::NONE);

    answers.wire.pressed(page, Instant::now());
    assert!(answers.wire.slate().keys.is_empty(), "kept with none open");

    answers.arm(&['y']).expect("armed");
    let at = opened(&answers);
    answers
        .wire
        .pressed(key(KeyCode::PageDown, KeyModifiers::SHIFT), at);
    assert!(answers.wire.slate().keys.is_empty(), "shift scrolled it");

    // Non-vacuous: the same key bare is kept.
    answers.wire.pressed(page, at);
    assert_eq!(answers.wire.slate().keys.len(), 1);
}
