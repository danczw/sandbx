//! The store and a session: which files exist, who may read them, and where a write
//! goes.
//!
//! Append-only because `withheld` indexes the history, exact only while nothing moves a
//! prefix, so every operation reads the whole file or writes to its end, `resume` cutting
//! no more than a torn last line from it.

use std::fs::{DirBuilder, File, Permissions};
use std::io;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
use sandbx_session_error::SessionError;
use sandbx_session_id::{SessionId, clock_millis};
use sandbx_session_message::{CompletedTurn, Message, TurnStop, Usage};

use crate::record::{Accounting, Header, Record, Replayed, VERSION, fold};
use crate::shape::{alternating, answers_only, follows, opens, resumable};
use crate::vet::{
    DIR_OWNER_ONLY, DIR_SHARED_BITS, READABLE_BITS, WRITABLE_BITS, open_at, open_nofollow,
    ownership,
};

/// How many ids to try before concluding the clock is stuck, two sessions starting in
/// the same millisecond being ordinary.
const ATTEMPTS: u64 = 1000;

/// The directory transcripts live in.
#[derive(Debug, Clone)]
pub struct SessionStore {
    root: PathBuf,
}

impl SessionStore {
    /// A store over `root`, which is created on the first [`create`](Self::create).
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Where this store keeps its transcripts.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Start a session, creating the root `0700` and the transcript `0600`.
    ///
    /// `O_EXCL` is what makes the id unique: the filesystem, not a prior check,
    /// decides whether the name was free.
    pub fn create(&self) -> Result<Session, SessionError> {
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_OWNER_ONLY)
            .create(&self.root)
            .map_err(|source| SessionError::Io {
                path: self.root.clone(),
                source,
            })?;
        let directory = self.narrow_root()?;
        let create = OFlag::O_WRONLY | OFlag::O_APPEND | OFlag::O_CREAT | OFlag::O_EXCL;

        for attempt in 0..ATTEMPTS {
            let id = SessionId::from_clock(attempt)?;
            let TranscriptPath { name, path } = self.transcript(&id);

            match open_at(&directory, &name, &path, create) {
                Ok(file) => {
                    let file = hold(file, &path)?;
                    let mut session = Session {
                        id,
                        path,
                        file,
                        messages: Vec::new(),
                        accounting: Accounting::default(),
                        shared_read: false,
                    };
                    let header = Record::Header(Header {
                        version: VERSION,
                        id: session.id.to_string(),
                        created_at_millis: clock_millis()?,
                    });
                    session.write(&[header])?;
                    return Ok(session);
                }
                Err(SessionError::Io { source, .. })
                    if source.kind() == ErrorKind::AlreadyExists =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }

        Err(SessionError::Collision { attempts: ATTEMPTS })
    }

    /// Reopen a session and read back everything it holds.
    ///
    /// Refuses a transcript or directory somebody else can write or owns, directory first
    /// since writing it lets a rename replace the transcript regardless of its mode. Mode
    /// and uid come from the open descriptor, and the transcript is opened through the
    /// root's, so the file and directory vetted are the ones read. Refuses one another run
    /// holds, as [`create`](Self::create) and this hold it until the session drops.
    pub fn resume(&self, id: &SessionId) -> Result<Session, SessionError> {
        let TranscriptPath { name, path } = self.transcript(id);

        // A missing root or transcript is no session by that id, which is what was asked.
        let absent = |error| match error {
            SessionError::Io { source, .. } if source.kind() == ErrorKind::NotFound => {
                SessionError::NotFound { id: id.to_string() }
            }
            other => other,
        };
        let directory = open_nofollow(&self.root).map_err(absent)?;
        let mode = ownership(&directory, &self.root)?;
        if mode & WRITABLE_BITS != 0 {
            return Err(SessionError::DirWritable {
                path: self.root.clone(),
                mode,
            });
        }

        let mut file = open_at(&directory, &name, &path, OFlag::O_RDONLY).map_err(absent)?;
        let mode = ownership(&file, &path)?;
        if mode & WRITABLE_BITS != 0 {
            return Err(SessionError::Writable { path, mode });
        }
        let shared_read = mode & READABLE_BITS != 0;

        // Held before the read, so the history replayed and the tail mended are ones no
        // other run is appending to.
        let writer = open_at(&directory, &name, &path, OFlag::O_WRONLY | OFlag::O_APPEND)?;
        let mut writer = hold(writer, &path)?;

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| SessionError::Io {
                path: path.clone(),
                source,
            })?;
        let read = bytes.len();
        let body = decode(bytes, &path)?;

        let Replayed {
            messages,
            accounting,
            end,
        } = fold(&path, &body)?;
        // The whole history, not just its end: a hand-edited file can hold an illegal pair
        // of user turns anywhere, or open on the model's reply.
        if !messages.is_empty() {
            if !resumable(&messages) {
                return Err(SessionError::Unresumable { path: path.clone() });
            }
            if !alternating(&messages) || !opens(&messages) {
                return Err(SessionError::Disordered { path: path.clone() });
            }
        }

        // After every refusal above, so a file this resume refuses is left as it was found.
        mend(&mut writer, &path, &body, end, read)?;

        Ok(Session {
            id: id.clone(),
            path,
            file: writer,
            messages,
            accounting,
            shared_read,
        })
    }

    /// Bring the root down to `0700`, refusing one somebody else owns.
    ///
    /// `DirBuilderExt::mode` is ignored for a directory that already exists, so a widened
    /// `sessions/` would stay wide. Narrowed, not refused: nothing is in it yet. Returns the
    /// vetted descriptor, for the transcript to be created through.
    fn narrow_root(&self) -> Result<File, SessionError> {
        let directory = open_nofollow(&self.root)?;
        let mode = ownership(&directory, &self.root)?;
        if mode & DIR_SHARED_BITS == 0 {
            return Ok(directory);
        }

        // `fchmod` on the descriptor just stat'd, not `chmod` by path, so the directory
        // narrowed is the one vetted.
        directory
            .set_permissions(Permissions::from_mode(DIR_OWNER_ONLY))
            .map_err(|source| SessionError::Io {
                path: self.root.clone(),
                source,
            })?;
        Ok(directory)
    }

    /// The transcript an id names, in the root and as a path. No check of its own: a
    /// [`SessionId`]'s field is private in `sandbx-session-id`, so nothing here can spell
    /// one its allowlist would refuse.
    fn transcript(&self, id: &SessionId) -> TranscriptPath {
        let name = format!("{id}.jsonl");
        let path = self.root.join(&name);
        TranscriptPath { name, path }
    }
}

/// The transcript's `bytes` as text, short of an unterminated last line that is not UTF-8:
/// a write torn inside a character, which [`fold`] would drop as torn had it been read.
fn decode(bytes: Vec<u8>, path: &Path) -> Result<String, SessionError> {
    let invalid = |source| SessionError::Io {
        path: path.to_owned(),
        source: io::Error::new(ErrorKind::InvalidData, source),
    };
    let error = match String::from_utf8(bytes) {
        Ok(body) => return Ok(body),
        Err(error) => error,
    };

    let cause = error.utf8_error();
    let mut bytes = error.into_bytes();
    let lines = bytes
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |newline| newline + 1);
    // Inside a whole line is not a tear, and refuses as reading it as text always has.
    if cause.valid_up_to() < lines {
        return Err(invalid(cause));
    }
    bytes.truncate(lines);
    String::from_utf8(bytes).map_err(|error| invalid(error.utf8_error()))
}

/// Leave the transcript ending where [`fold`] stopped replaying `body`, `end` bytes in,
/// and on a newline, so the next append starts a line of its own (#547). `read` is how
/// many bytes the body was decoded from.
///
/// A torn line is cut, not terminated: a newline would make it an interior line, which
/// `fold` refuses, and every resume with it. A record missing only its newline was
/// replayed, so it is the one terminated.
pub(crate) fn mend(
    file: &mut File,
    path: &Path,
    body: &str,
    end: usize,
    read: usize,
) -> Result<(), SessionError> {
    let io = |source| SessionError::Io {
        path: path.to_owned(),
        source,
    };
    // Only the file as read, under the lock as well: the lock is advisory, and a writer it
    // does not bind, a build from before it or a script, may have appended since.
    if file.metadata().map_err(io)?.len() != read as u64 {
        return Ok(());
    }

    let mended = if end < read {
        file.set_len(end as u64)
    } else if !body.ends_with('\n') {
        file.write_all(b"\n")
    } else {
        return Ok(());
    };

    mended.map_err(io)
}

/// Take the transcript for this run alone, refusing one another run holds (#547).
///
/// `flock`, released when the descriptor closes, so a run that dies frees it. Advisory:
/// it binds only runs that take it, which is why [`mend`] checks the size as well.
/// Non-blocking, so a second run says why rather than waiting silently on a forgotten one.
fn hold(file: File, path: &Path) -> Result<Flock<File>, SessionError> {
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, errno)| match errno {
        Errno::EWOULDBLOCK => SessionError::InUse {
            path: path.to_owned(),
        },
        errno => SessionError::Io {
            path: path.to_owned(),
            source: errno.into(),
        },
    })
}

/// A transcript's file name within the root, and its full path.
struct TranscriptPath {
    name: String,
    path: PathBuf,
}

/// One session, open for appending.
#[derive(Debug)]
pub struct Session {
    id: SessionId,
    path: PathBuf,
    file: Flock<File>,
    messages: Vec<Message>,
    accounting: Accounting,
    shared_read: bool,
}

impl Session {
    /// What to pass `--session` to come back to this conversation.
    #[must_use]
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// The transcript on disk, for a message that tells someone where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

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

    /// True when the conversation breaks off on tool calls the model never answered (#188).
    ///
    /// Shape alone, so it does not say why: [`Session::last_stop`] does, when recorded.
    #[must_use]
    pub fn pending_call(&self) -> bool {
        self.messages.last().is_some_and(answers_only)
    }

    /// How the last turn ended, or `None` when no `turn` line after the last message says:
    /// none follows it, torn off its append, or the one that does was written before the
    /// field existed or names a stop this build does not.
    #[must_use]
    pub fn last_stop(&self) -> Option<TurnStop> {
        self.accounting.stop
    }

    /// True when somebody else can read the transcript, which resumed anyway: by the
    /// time it is known the conversation has been readable, and it cannot be rotated.
    #[must_use]
    pub fn shared_read(&self) -> bool {
        self.shared_read
    }

    /// Add a finished turn to the end of the transcript.
    ///
    /// Refuses a turn ending on an unanswered user message; an empty turn still writes
    /// its accounting line, leaving the last role unchanged.
    ///
    /// Checks both of [`SessionStore::resume`]'s conditions — within the batch and against
    /// what is already stored — since the file is append-only: a disordered write can't be
    /// undone, and every later resume would refuse it.
    pub fn append(&mut self, turn: CompletedTurn<'_>) -> Result<(), SessionError> {
        if !turn.messages.is_empty() {
            if !resumable(turn.messages) {
                return Err(SessionError::IncompleteTurn);
            }
            if !alternating(turn.messages) || !follows(&self.messages, turn.messages) {
                return Err(SessionError::DisorderedTurn);
            }
        }

        let mut records: Vec<Record> = turn
            .messages
            .iter()
            .map(|message| Record::Message(message.clone()))
            .collect();
        // Its own record, never folded onto a message line: a round that produced no
        // content still reports what the prompt cost and has no message to hang it on.
        let accounting = Accounting {
            observed: turn.observed,
            withheld: turn.withheld,
            // Not an empty turn's: it would replace the stop of the turn whose messages
            // the conversation still ends on.
            stop: (!turn.messages.is_empty()).then_some(turn.stop),
        };
        records.push(Record::Turn(accounting));

        self.write(&records)?;

        self.messages.extend(turn.messages.iter().cloned());
        self.accounting.absorb(accounting);

        Ok(())
    }

    /// Append records as lines, in one write, so a torn write lands at the end of the
    /// file, where [`fold`] can drop the partial line rather than refuse the transcript,
    /// and [`mend`] cut it before the next append.
    fn write(&mut self, records: &[Record]) -> Result<(), SessionError> {
        let mut lines = Vec::new();
        for record in records {
            // Mapped to `Io`, not its own variant: nothing a record holds can fail to serialize.
            serde_json::to_writer(&mut lines, record).map_err(|error| SessionError::Io {
                path: self.path.clone(),
                source: io::Error::other(error),
            })?;
            lines.push(b'\n');
        }

        self.file
            .write_all(&lines)
            .map_err(|source| SessionError::Io {
                path: self.path.clone(),
                source,
            })
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
