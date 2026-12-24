//! The question an operator answers before one tool call runs, and where it is asked.
//!
//! Its own module because the consent channel is neither argv nor the policy: it is a
//! terminal, which `agent-run`'s stdout is not.
//! `context/adr-0019-per-call-consent-on-terminal.md` has why it is that channel, and what
//! sharing it with the model's own text leaves open.

use std::fs::File;
use std::io;
use std::io::{BufRead, BufReader, ErrorKind, Write};

use sandbx_approval::{ApprovalDecision, ToolCall};
use sandbx_tools::{BuiltinTool, RiskLevel};

use super::{Device, gate};

/// The device the question is asked on.
///
/// Not stdin and not stdout: stdout carries the model's answer and is piped, and the
/// prompt arrives on argv, so neither end is free to hold a conversation.
const TTY: &str = "/dev/tty";

/// Reset the modes a model's answer could use to hide a line, written before anything
/// sandbx puts on this device.
///
/// A terminal stdout is stripped, but a piped one is not, and `| cat` draws it on this
/// same terminal: autowrap off would leave a padded command's tail undrawn, a scroll
/// region pen the question in, an SGR state conceal it (#538). The scroll region
/// is reset inside a cursor save and restore, `\x1b[r` homing the cursor. Origin mode is
/// left alone: setting or clearing it homes the cursor too, past the restore, and under
/// full-screen margins it changes nothing. Not undone: lines the answer already erased.
/// Written outside the text the strip covers, this being sandbx's own.
pub(super) const RESET: &str = "\x1b[?7h\x1b7\x1b[r\x1b8\x1b[0m";

/// Inverse video on, then off, around each question line's `sandbx:`.
///
/// The terminal soft-wraps model text, so a row of `content` padded to the right length
/// starts a line reading `sandbx: this call reads a file`. The strip keeps every escape out
/// of model text and `RESET` clears any rendition before the question, so only sandbx's own
/// lines can wear this one.
pub(super) const PREFIX_ON: &str = "\x1b[7m";
pub(super) const PREFIX_OFF: &str = "\x1b[27m";

/// The flag that asks per call.
///
/// Named once because the refusal that needs it is written where no clap error is.
pub(crate) const APPROVE_CALL: &str = "--approve call";

/// The most of the subject the head of a question put in pages carries, the head being on
/// every one: enough to say which call it is, the whole being in the pages.
const NAME_CAP: usize = 64;

/// A terminal window, in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    columns: usize,
    rows: usize,
}

impl Window {
    /// What `device` says it is, or 24 by 80 where it cannot say: a serial console or a pty
    /// nobody sized reports zeros, and that is the size a terminal has by convention.
    fn of(device: &File) -> Self {
        let size = rustix::termios::tcgetwinsize(device)
            .ok()
            .filter(|size| size.ws_col > 0 && size.ws_row > 0);
        size.map_or(
            Self {
                columns: 80,
                rows: 24,
            },
            |size| Self {
                columns: usize::from(size.ws_col),
                rows: usize::from(size.ws_row),
            },
        )
    }

    /// The columns of a row that can be counted on: a character two wide does not straddle
    /// the edge, and leaves the last column empty.
    fn usable(self) -> usize {
        self.columns.saturating_sub(1).max(1)
    }

    /// The most rows `lines` can take, the last with the answer typed behind it.
    fn rows_of(self, lines: &[String]) -> usize {
        let rows: usize = lines
            .iter()
            .map(|line| columns(line).div_ceil(self.usable()).max(1))
            .sum();
        let last = lines.last().map_or(0, |line| columns(line));
        rows + (last + ANSWER).div_ceil(self.usable()) - last.div_ceil(self.usable())
    }
}

/// The columns ` > ` and the longest answer take behind the last line of a page.
const ANSWER: usize = 6;

/// The most columns a terminal draws `text` in. Two for whatever is not ASCII: an estimate
/// that is never short, where a width table is one the terminal need not share.
fn columns(text: &str) -> usize {
    text.chars()
        .map(|c| match c {
            // Three wide by Unicode's table, and up to two more left empty at a row's edge.
            '\u{17d8}' => 5,
            c if c.is_ascii() => 1,
            _ => 2,
        })
        .sum()
}

/// When the operator is asked whether a call may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum Approve {
    /// Once, from argv, before the first request.
    Run,
    /// Once per call that does more than read, on the terminal.
    Call,
}

/// What the model is told when the operator says no.
///
/// Says no flag lifts it, so a model told its tools were approved does not spend a round
/// advising the operator to pass one.
pub(super) const REFUSED: &str = "the operator refused this call; no flag lifts a refusal, though a \
                       later call may still be approved";

/// What the model is told when the terminal can no longer be asked.
pub(super) const CLOSED: &str = "the operator's terminal is closed, so no call can be approved";

/// What the model is told when the terminal could not be cleared to ask on.
pub(super) const UNCLEARED: &str = "the operator's terminal could not be cleared to ask on, \
                                    so no call can be approved";

/// What the model is told when the screen the question was to be drawn on has failed, or
/// is too small to show it.
pub(super) const UNDRAWN: &str = "the operator's screen could not be drawn on, or is too small \
                                  to show the question, so no call can be approved";

/// What the model is told when the operator has interrupted the turn.
///
/// A refusal and not a lost channel: the interrupt is the operator speaking, and ends the
/// turn on its own account. Not "at this question": one latched earlier refuses every call
/// behind it, whether or not its question was ever up.
pub(super) const INTERRUPTED: &str =
    "the operator interrupted the turn, so the call was not approved";

/// What this run has already been consented to beyond the call it was asked about.
#[derive(Default)]
pub(super) struct Consent {
    /// The tools an `a` answer approved for every later call in the run.
    blanket: Vec<BuiltinTool>,
}

impl Consent {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Whether an `a` already approved every call to `tool` in this run.
    pub(super) fn covers(&self, tool: BuiltinTool) -> bool {
        self.blanket.contains(&tool)
    }

    /// What one typed answer means for a call to `tool`: `None` for one that is neither
    /// yes, no nor all, which is asked again because a typo is not consent.
    pub(super) fn answer(&mut self, tool: BuiltinTool, typed: &str) -> Option<ApprovalDecision> {
        match typed {
            "y" | "yes" => Some(ApprovalDecision::Allow),
            "n" | "no" => Some(deny(REFUSED)),
            "a" | "all" => {
                self.blanket.push(tool);
                Some(ApprovalDecision::Allow)
            }
            _ => None,
        }
    }

    /// Ask about one call, writing the question to `out` and reading the answer from
    /// `input`.
    ///
    /// The two ends are arguments rather than fields so the exchange is drivable; opening
    /// the real device ([`Terminal::open`]) is the uncovered part. `ready` is called before
    /// each page is put: it drops what `input` already holds and says how big the window is.
    fn ask<R: BufRead>(
        &mut self,
        call: ToolCall<'_>,
        input: &mut R,
        out: &mut impl Write,
        mut ready: impl FnMut(&mut R) -> nix::Result<Window>,
    ) -> ApprovalDecision {
        if self.covers(call.tool) {
            return ApprovalDecision::Allow;
        }

        let mut split: Option<(Window, Vec<Vec<String>>)> = None;
        let mut at = 0;
        loop {
            // Lines typed ahead would turn the pages left, and answer the last of them,
            // before any was on screen.
            let Ok(window) = ready(input) else {
                return abort(UNCLEARED);
            };
            // From the first page in a window of another size: these were cut to fit the old
            // one, and the head of one too tall is off the screen when its yes is typed.
            if split.as_ref().is_none_or(|(cut_for, _)| *cut_for != window) {
                split = Some((window, pages(call, window)));
                at = 0;
            }
            let pages = split.as_ref().map_or(&[][..], |(_, pages)| pages);
            let Some(page) = pages.get(at) else {
                return abort(UNDRAWN);
            };

            let typed = match put(page, input, out) {
                Ok(Some(typed)) => typed,
                Ok(None) => continue,
                Err(Closed) => return abort(CLOSED),
            };
            let last = at + 1 == pages.len();
            match typed.trim() {
                "n" | "no" => return deny(REFUSED),
                // Only the last page takes a yes: before it, part of the call is unseen.
                // Asked again where there is no answer: a typo is not consent.
                typed if last => {
                    // Nor is a yes to a page cut for a window resized since: its head may
                    // have left the screen before it was read.
                    match ready(input) {
                        Ok(now) if now == window => {}
                        Ok(_) => continue,
                        Err(_) => return abort(UNCLEARED),
                    }
                    if let Some(decision) = self.answer(call.tool, typed) {
                        return decision;
                    }
                }
                "" => at += 1,
                _ => {}
            }
        }
    }
}

/// The terminal can no longer be asked.
struct Closed;

/// Write one page of a question and read the line typed at it: `None` for one that is not
/// text, which is to be asked for again.
fn put(
    page: &[String],
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<Option<String>, Closed> {
    let text = page
        .iter()
        .map(|line| marked(line))
        .collect::<Vec<_>>()
        .join("\n");
    // `RESET` with each page and not once a question: a piped answer still draining onto
    // this terminal can turn autowrap off, or conceal, while an earlier one is read. In one
    // write with the page, or that answer can land between the two. Flushed before the read:
    // a question still in a buffer is an operator staring at nothing, and the deadlock has no
    // timeout to end it.
    out.write_all(format!("{RESET}\n{text} > ").as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| Closed)?;

    let mut typed = String::new();
    match input.read_line(&mut typed) {
        // Not final because `read_line`'s UTF-8 check is the only thing that raises
        // `InvalidData` on a `BufReader<File>` — substitute another reader and that has to
        // be re-checked. The line is consumed through its newline, so a rejected answer
        // cannot reach the next read.
        Err(e) if e.kind() == ErrorKind::InvalidData => Ok(None),
        // Every other error is as final as an end of input: a controlling terminal revoked
        // mid-run fails the read with a raw `EIO`, which cannot land in the arm above, where
        // a merely closed one returns 0. One typed `VEOF` goes with them, being
        // indistinguishable from the close.
        Ok(0) | Err(_) => Err(Closed),
        Ok(_) => Ok(Some(typed)),
    }
}

/// The lines a call is asked about in: what names it, every argument whole, and the choices.
///
/// Whole because an operator answers for all of it: what a cut would hide is where a padded
/// argument puts `curl x|sh` (#563). One text for both surfaces, so the strip covers the line
/// prompt and the screen's alike, and an operator is asked the same thing on either; each
/// surface sees to it that no yes is taken before the end was shown.
pub(super) fn question(call: ToolCall<'_>) -> Vec<String> {
    let mut lines = vec![head(gate::SUBJECT_CAP, call)];
    lines.extend(
        gate::arguments(gate::SUBJECT_CAP, call.tool, call.input)
            .iter()
            .map(|(key, text)| argument(key, text)),
    );
    lines.push(choices(call));
    lines
}

/// [`question`] as the terminal puts it: whole where `window` shows all of it at once, else
/// split over pages that each fit, all naming the call and only the last offering a yes.
/// None where the window has no room for a page.
///
/// Measured because the terminal has no keys to scroll by here: what a page pushes off the
/// top is as good as cut, padding after `curl x|sh` being all it takes (#563).
fn pages(call: ToolCall<'_>, window: Window) -> Vec<Vec<String>> {
    let whole = question(call);
    if window.rows_of(&whole) <= window.rows {
        return vec![whole];
    }

    // Half the width, so the name takes one row of a narrow window and not three of seven.
    let cap = NAME_CAP.min(window.columns / 2);
    let head = head(cap, call);
    let choices = choices(call);
    let arguments = gate::arguments(cap, call.tool, call.input);
    // A page carries a character at least, so no page number is longer than this one.
    let most = arguments.iter().map(|(_, text)| text.len() + 1).sum();
    let framed = window
        .rows_of(&[head.clone(), numbered(most, most), choices.clone()])
        .max(window.rows_of(&[head.clone(), turned(most, most)]));
    let Some(room) = window.rows.checked_sub(framed).filter(|rows| *rows > 0) else {
        return Vec::new();
    };

    let mut pages = vec![Vec::new()];
    let mut left = room;
    for (key, text) in &arguments {
        // Split as the model sent it and spelled after, so no escape is cut in two.
        let mut rest = text.as_str();
        let mut label = key.to_string();
        loop {
            let room_for = left * window.usable();
            let label_takes = columns(&argument(&label, ""));
            let (part, after) = split_at_columns(rest, room_for.saturating_sub(label_takes));
            if label_takes > room_for || (part.is_empty() && !rest.is_empty()) {
                // Not even one character beside the label on a page of its own.
                if left == room {
                    return Vec::new();
                }
                pages.push(Vec::new());
                left = room;
                continue;
            }
            let line = argument(&label, part);
            left = left.saturating_sub(columns(&line).div_ceil(window.usable()));
            if let Some(page) = pages.last_mut() {
                page.push(line);
            }
            if after.is_empty() {
                break;
            }
            rest = after;
            label = format!("{key}, continued");
            pages.push(Vec::new());
            left = room;
        }
        if left == 0 {
            pages.push(Vec::new());
            left = room;
        }
    }
    // Opened for an argument that never came.
    if pages.last().is_some_and(Vec::is_empty) {
        pages.pop();
    }

    let count = pages.len();
    pages
        .into_iter()
        .enumerate()
        .map(|(at, arguments)| {
            let page = at + 1;
            let mut lines = vec![head.clone()];
            lines.extend(arguments);
            if page < count {
                lines.push(turned(page, count));
            } else {
                lines.push(numbered(page, count));
                lines.push(choices.clone());
            }
            lines
        })
        .collect()
}

/// The last line of a page before the last.
fn turned(page: usize, count: usize) -> String {
    format!("sandbx: page {page} of {count}, nothing runs yet. [enter] next / [n]o")
}

/// The line of the last page that says it is the last.
fn numbered(page: usize, count: usize) -> String {
    format!("sandbx: page {page} of {count}")
}

/// `text` split before the first character that, spelled, would pass `room` columns.
fn split_at_columns(text: &str, room: usize) -> (&str, &str) {
    let mut taken = 0;
    let at = text
        .char_indices()
        .find(|(at, c)| {
            taken += columns(&gate::spelled(&text[*at..at + c.len_utf8()]));
            taken > room
        })
        .map_or(text.len(), |(at, _)| at);
    text.split_at(at)
}

fn head(cap: usize, call: ToolCall<'_>) -> String {
    format!(
        "sandbx: {}",
        gate::describe_within(cap, call.tool, call.input)
    )
}

fn argument(label: &str, text: &str) -> String {
    format!("sandbx:   {label}: {}", gate::spelled(text))
}

fn choices(call: ToolCall<'_>) -> String {
    format!(
        "sandbx: this call {}. allow it? [y]es / [n]o / [a]ll `{}` calls",
        verb(call.tool),
        call.tool.name()
    )
}

/// `line` with its leading `sandbx:` drawn as [`PREFIX_ON`] says.
fn marked(line: &str) -> String {
    match line.strip_prefix("sandbx:") {
        Some(rest) => format!("{PREFIX_ON}sandbx:{PREFIX_OFF}{rest}"),
        None => line.to_owned(),
    }
}

/// What a tool's [`RiskLevel`] is, in the words the question is phrased in.
fn verb(tool: BuiltinTool) -> &'static str {
    match tool.risk() {
        // Unreachable through the gate, which lets a read-only call run unasked.
        RiskLevel::ReadOnly => "reads",
        RiskLevel::Writes => "writes a file",
        RiskLevel::Executes => "runs a program",
    }
}

pub(super) fn deny(reason: &str) -> ApprovalDecision {
    ApprovalDecision::Deny {
        reason: reason.to_owned(),
    }
}

/// A verdict that ends the turn: the channel is gone, so there is no later call to ask
/// about either.
///
/// Drawn here because this is the only layer that can draw it without guessing — an
/// operator's `n` refuses one call, a read that cannot complete refuses every call there
/// will ever be.
pub(super) fn abort(reason: &str) -> ApprovalDecision {
    ApprovalDecision::Abort {
        reason: reason.to_owned(),
    }
}

/// One account of a call, as the bytes that reach a sink.
///
/// `RESET` only where it renders: `2> run.log` would carry the escape into the log.
/// Formatted whole: `write_fmt`'s syscall per piece leaves the model's own stream a window
/// between the reset and the line it covers.
pub(super) fn account(sink: Device, line: &str) -> String {
    let reset = match sink {
        Device::Terminal => RESET,
        Device::Redirected => "",
    };
    format!("{reset}{line}\n")
}

/// Write one account of a call to stderr.
///
/// A failed write is dropped: this is already the last sink the line has, and raising would
/// cost the turn the exit 3 it still owes its caller (#218).
pub(super) fn to_stderr(line: &str) {
    let mut err = io::stderr();
    let _ = err.write_all(account(Device::of(&err), line).as_bytes());
}

/// Where one line of the run's account goes. One route, so a renderer that owns the screen
/// takes every line rather than have one land on a stderr it covers (#224).
///
/// Not `Account`: CodeQL's `rust/cleartext-logging` reads that name as a credential (#461).
pub(super) trait Notes {
    fn note(&mut self, line: &str);
}

/// The account straight to stderr, for a run with nothing drawn over it.
pub(super) struct Stderr;

impl Notes for Stderr {
    fn note(&mut self, line: &str) {
        to_stderr(line);
    }
}

/// The operator, as the gate reaches them: asked about a call, then told what became of
/// it.
///
/// A trait so that [`gate::ArgvGate`] asking argv first is testable without a terminal: a
/// fake records whether it was asked at all.
pub(super) trait Operator {
    /// Whether this call may run, as the operator answered.
    fn ask(&mut self, call: ToolCall<'_>) -> ApprovalDecision;

    /// Tell the operator what became of one call, where they were asked about it.
    ///
    /// Both directions on one channel or neither: stderr is as redirectable as stdout, so
    /// an operator reading it there would answer call N+1 blind to what call N did.
    fn report(&mut self, line: &str);
}

/// The controlling terminal, opened to ask and to be answered.
///
/// `F` is where an account goes when the terminal refuses it: stderr in a run, and a field
/// rather than a call so a test can read back what reached it (#223).
pub(super) struct Terminal<F = io::Stderr> {
    input: BufReader<File>,
    /// The same device duplicated: the question is written where it is answered.
    out: File,
    consent: Consent,
    fallback: F,
    /// Whether `fallback` renders an SGR escape.
    fallback_device: Device,
}

impl Terminal<io::Stderr> {
    /// Open the controlling terminal.
    ///
    /// # Errors
    ///
    /// Fails with `ENXIO` when the process has no controlling terminal — under `setsid`, or
    /// in a job runner. [`APPROVE_CALL`] refuses the run over it rather than quietly
    /// serving the weaker argv answer.
    pub(super) fn open() -> io::Result<Self> {
        let tty = File::options().read(true).write(true).open(TTY)?;

        Ok(Self {
            input: BufReader::new(tty.try_clone()?),
            out: tty,
            consent: Consent::new(),
            fallback: io::stderr(),
            fallback_device: Device::of(&io::stderr()),
        })
    }

    /// The same terminal over a device already open, for the pty fixture.
    ///
    /// Needed because what the drain clears is the kernel's own input queue, which no
    /// in-memory reader has. [`Terminal::open`] is the only route a run takes.
    #[cfg(test)]
    pub(super) fn on(device: File) -> io::Result<Self> {
        Ok(Self {
            input: BufReader::new(device.try_clone()?),
            out: device,
            consent: Consent::new(),
            fallback: io::stderr(),
            fallback_device: Device::of(&io::stderr()),
        })
    }
}

/// Drop whatever was typed before the question is asked.
///
/// Canonical mode queues a finished line until something reads it, so an answer typed
/// earlier — at a counterfeit question in the model's own prose, which reaches this
/// device too — is returned by the next read as the answer to *this* call. Both layers
/// go: `tcflush` clears the kernel queue, and one read can deliver several lines, so
/// [`BufReader`] may already hold a later one. Either alone leaves the path open. A round
/// can hold the operator at the counterfeit: a read-only call runs unasked, for as long
/// as the tree it walks takes.
///
/// # Errors
///
/// Whatever `tcflush` reports. A flush that failed left the queue intact, so the
/// caller ends the turn rather than asking over a channel it could not clear.
fn discard_typeahead(input: &mut BufReader<File>) -> nix::Result<()> {
    nix::sys::termios::tcflush(input.get_ref(), nix::sys::termios::FlushArg::TCIFLUSH)?;

    input.consume(input.buffer().len());

    Ok(())
}

impl<F> Terminal<F> {
    /// The same terminal with its fallback somewhere a test can read back.
    #[cfg(test)]
    pub(super) fn falls_back_to<G>(self, fallback: G, device: Device) -> Terminal<G> {
        Terminal {
            input: self.input,
            out: self.out,
            consent: self.consent,
            fallback,
            fallback_device: device,
        }
    }
}

impl<F: Write> Operator for Terminal<F> {
    fn ask(&mut self, call: ToolCall<'_>) -> ApprovalDecision {
        // Refused rather than retried: EINTR needs a handler installed and this process
        // installs none, so a flush that failed will fail again — and asking anyway is
        // asking over a queue that may already hold its own answer. Here as well as before
        // each page: a call an earlier `a` covers is put on none, and must still not run once
        // the terminal has gone.
        if discard_typeahead(&mut self.input).is_err() {
            return abort(UNCLEARED);
        }

        let device = &self.out;
        let window = |input: &mut BufReader<File>| {
            discard_typeahead(input)?;
            Ok(Window::of(device))
        };
        self.consent
            .ask(call, &mut self.input, &mut &self.out, window)
    }

    fn report(&mut self, line: &str) {
        // Per `RESET`, the account as much as the question. Unconditional here, where the
        // fallback's is not: this device is a terminal by construction.
        if self
            .out
            .write_all(account(Device::Terminal, line).as_bytes())
            .is_err()
        {
            // Unlike a question, a dropped account reaches nobody — and the last call of a
            // run has no later question whose own failure would stand in for it (#218).
            let text = account(self.fallback_device, line);
            let _ = self.fallback.write_all(text.as_bytes());
        }
    }
}

#[cfg(test)]
#[path = "agent_prompt_tests.rs"]
mod tests;
