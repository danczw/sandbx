//! The one `tracing` subscriber the `sandbx` binary installs.
//!
//! `sandbx-core` emits an audit trail on `AUDIT_TARGET`, but `tracing` drops every event
//! when no subscriber is installed, and a library cannot install one for its embedder.
//! Not configurable: the audit trail is not opt-in diagnostics.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nix::fcntl::OFlag;
use sandbx_owned_files::OwnedDir;
/// Re-exported because [`write_to`] returns it, so a caller needs no edge of its own to the
/// crate that opens what sandbx owns.
pub use sandbx_owned_files::OwnedFileError;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// The subscriber the binary installs, writing to `writer`.
///
/// Filters to `AUDIT_TARGET` at `INFO`: the target excludes `sandbx-core`'s own `debug!`,
/// the level excludes anything below `INFO` that borrowed the target. Returns `impl
/// SubscriberInitExt` to keep `tracing` a dev-dependency.
pub fn subscriber<W>(writer: W) -> impl SubscriberInitExt
where
    W: for<'writer> tracing_subscriber::fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                // Forced off: the default keys off the `ansi` feature, which
                // `cargo test --workspace` unifies on through a dev-dependency. This
                // stream gets grepped.
                .with_ansi(false),
        )
        // A global filter rather than a per-layer `with_filter`: same effect with one
        // layer, but this form contributes a real `max_level_hint`, which lets
        // `tracing` skip every `debug!` callsite in the workspace statically.
        .with(Targets::new().with_target(sandbx_core::AUDIT_TARGET, LevelFilter::INFO))
}

/// Install the audit subscriber for the rest of the process, on stderr until [`write_to`].
///
/// Stderr, not the stdout `tracing_subscriber::fmt` defaults to: `SandboxRun::execute`
/// forwards the command's own stdout, so a record there would corrupt whatever is piping
/// it. `try_init`: losing the trail is worth reporting but still leaves a usable sandbox.
pub fn init() -> Result<(), tracing_subscriber::util::TryInitError> {
    subscriber(Audit).try_init()
}

/// The file [`write_to`] opened, or `None` while records go to stderr.
///
/// Process-global: `tracing` takes one subscriber for the whole process, installed before
/// the subcommand is known, so its writer cannot take an argument. Held to read or replace
/// the handle and never across a write: [`failure`] is asked on the thread that watches for
/// ctrl-c, which a write stalled on its filesystem must not stop.
static FILE: Mutex<Option<Arc<AuditFile>>> = Mutex::new(None);

const UNPOISONED: &str = "no critical section on an audit lock can panic";

/// How [`write_to`] opens the file: always a new one, and never written but at its end.
const NEW: OFlag = OFlag::O_WRONLY
    .union(OFlag::O_CREAT)
    .union(OFlag::O_EXCL)
    .union(OFlag::O_APPEND);

/// Send every later record to a new file in `directory`, and to stderr no more; the path
/// of that file.
///
/// For a run whose screen covers stderr, where a record would land in the pane and be lost
/// with it. Written as each record is emitted, so a signal, `SIGKILL` included, takes none
/// back. A second call moves the trail to a second file and forgets why the first stopped,
/// so there is one caller; see `context/adr-0026-audit-file-under-tui.md`.
///
/// # Errors
///
/// [`OwnedFileError`] where the directory or the file cannot be made or trusted. The trail
/// then still goes to stderr.
pub fn write_to(directory: &Path) -> Result<PathBuf, OwnedFileError> {
    // Zero on a clock before the epoch, the name then resting on the pid alone; a name
    // already taken is refused by `O_EXCL` and never written over.
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis());
    let name = format!("{millis}-{}.log", process::id());

    let file = OwnedDir::create(directory)?.file(&name, NEW)?;
    *FILE.lock().expect(UNPOISONED) = Some(Arc::new(AuditFile::new(file)));

    Ok(directory.join(name))
}

/// Why the file [`write_to`] opened stopped taking records, or `None` where it has not or
/// there is none. Once it has, it stays so. A write still under way is not a failure yet;
/// [`writing`] is what tells of it.
pub fn failure() -> Option<String> {
    opened()?.failed.get().map(io::Error::to_string)
}

/// Whether a record is on its way to the file [`write_to`] opened and not there yet. For a
/// run about to end, which would leave a record stalled on its filesystem behind.
pub fn writing() -> bool {
    opened().is_some_and(|file| file.pending.load(Ordering::SeqCst) > 0)
}

/// The file in force, with [`FILE`] released.
fn opened() -> Option<Arc<AuditFile>> {
    FILE.lock().expect(UNPOISONED).clone()
}

/// Where a record goes: the file [`write_to`] opened, else stderr.
#[derive(Clone, Copy)]
pub struct Audit;

impl Write for Audit {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match opened() {
            Some(file) => {
                file.pending.fetch_add(1, Ordering::SeqCst);
                file.record(buf);
                file.pending.fetch_sub(1, Ordering::SeqCst);
                // Success whatever became of it: with `log_internal_errors` on, which only a
                // default keeps off, `tracing-subscriber` prints an error it is handed to
                // stderr, over the screen. [`failure`] is where it is told.
                Ok(buf.len())
            }
            None => io::stderr().write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for Audit {
    type Writer = Self;

    fn make_writer(&self) -> Self::Writer {
        *self
    }
}

/// An open audit file, and the first failure to write it.
struct AuditFile {
    /// Locked for each write, so a record behind one that fails sees that it did.
    file: Mutex<File>,
    /// Outside the lock, for the reason [`FILE`] is not held across a write.
    failed: OnceLock<io::Error>,
    /// How many records are being written or wait for the one that is.
    pending: AtomicUsize,
}

impl AuditFile {
    fn new(file: File) -> Self {
        Self {
            file: Mutex::new(file),
            failed: OnceLock::new(),
            pending: AtomicUsize::new(0),
        }
    }

    /// Append `record`, or do nothing once a write has failed: a disk with room again would
    /// otherwise leave a gap that nothing in the file marks.
    fn record(&self, record: &[u8]) {
        let mut file = self.file.lock().expect(UNPOISONED);
        if self.failed.get().is_some() {
            return;
        }
        if let Err(error) = file.write_all(record) {
            // Never set already: this is the one place, under the lock.
            let _ = self.failed.set(error);
        }
    }
}

#[cfg(test)]
#[path = "logging_tests.rs"]
mod tests;
