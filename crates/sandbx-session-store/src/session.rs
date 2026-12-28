//! The store and a session: which files exist, who may read them, and where a write
//! goes.
//!
//! Append-only because `withheld` indexes the history, exact only while nothing moves a
//! prefix, so every operation reads the whole file or writes to its end, `resume` cutting
//! no more than a torn last line from it.

use std::fs::File;
use std::io;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
use sandbx_owned_files::{OwnedDir, mode_of};
use sandbx_session_error::SessionError;
use sandbx_session_id::{SessionId, clock_millis};
use sandbx_session_message::{CompletedTurn, Message, TurnStop, Usage};

use crate::history::History;
use crate::record::{Header, Record, Replayed, VERSION, fold};
use crate::shape::{alternating, answers_only, opens, resumable};
use crate::vet::{READABLE_BITS, WRITABLE_BITS, session_error};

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
        // Narrowed where it is wide, not refused: nothing is in it yet.
        let directory = OwnedDir::create(&self.root).map_err(session_error)?;
        let create = OFlag::O_WRONLY | OFlag::O_APPEND | OFlag::O_CREAT | OFlag::O_EXCL;

        for attempt in 0..ATTEMPTS {
            let id = SessionId::from_clock(attempt)?;
            let TranscriptPath { name, path } = self.transcript(&id);

            match directory.file(&name, create).map_err(session_error) {
                Ok(file) => {
                    let file = hold(file, &path)?;
                    let mut session = Session {
                        id,
                        path,
                        file,
                        history: History::default(),
                        shared_read: false,
                        torn: false,
                        created: None,
                    };
                    let header = Record::Header(Header {
                        version: VERSION,
                        id: session.id.to_string(),
                        created_at_millis: clock_millis()?,
                    });
                    session.write(&[header])?;
                    session.created = Some(Created {
                        directory,
                        header: session.length()?,
                    });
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
        let directory = OwnedDir::open(&self.root)
            .map_err(session_error)
            .map_err(absent)?;
        let mode = directory.mode().map_err(session_error)?;
        if mode & WRITABLE_BITS != 0 {
            return Err(SessionError::DirWritable {
                path: self.root.clone(),
                mode,
            });
        }

        let mut file = directory
            .file(&name, OFlag::O_RDONLY)
            .map_err(session_error)
            .map_err(absent)?;
        let mode = mode_of(&file, &path).map_err(session_error)?;
        if mode & WRITABLE_BITS != 0 {
            return Err(SessionError::Writable { path, mode });
        }
        let shared_read = mode & READABLE_BITS != 0;

        // Held before the read, so the history replayed and the tail mended are ones no
        // other run is appending to.
        let writer = directory
            .file(&name, OFlag::O_WRONLY | OFlag::O_APPEND)
            .map_err(session_error)?;
        let mut writer = hold(writer, &path)?;
        // Opened before a run that stored nothing removed it, and locked after: what this
        // run appended would go with the descriptor.
        if unlinked(&writer, &path)? {
            return Err(SessionError::NotFound { id: id.to_string() });
        }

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
            history: History {
                messages,
                accounting,
            },
            shared_read,
            torn: false,
            created: None,
        })
    }

    /// The transcript an id names, in the root and as a path. No check of its own: a
    /// [`SessionId`]'s field is private in `sandbx-session-id`, so nothing here can spell
    /// one its allowlist would refuse.
    fn transcript(&self, id: &SessionId) -> TranscriptPath {
        let name = file_name(id);
        let path = self.root.join(&name);
        TranscriptPath { name, path }
    }
}

/// What the transcript of `id` is called within the root.
fn file_name(id: &SessionId) -> String {
    format!("{id}.jsonl")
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

/// True when no name reaches the open `file` any more.
pub(crate) fn unlinked(file: &File, path: &Path) -> Result<bool, SessionError> {
    let metadata = file.metadata().map_err(|source| SessionError::Io {
        path: path.to_owned(),
        source,
    })?;
    Ok(metadata.nlink() == 0)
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
    history: History,
    shared_read: bool,
    /// A write failed, and may have left part of a line behind it.
    torn: bool,
    /// `None` for a resumed session, which [`Session::close`] therefore never removes.
    created: Option<Created>,
}

/// What a session needs to remove the transcript it created.
#[derive(Debug)]
struct Created {
    /// The root as vetted, so the removal is from the directory the transcript is in.
    directory: OwnedDir,
    /// How many bytes the header line took.
    header: u64,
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
        self.history.messages()
    }

    /// What the provider last counted the prompt at, if any turn said.
    #[must_use]
    pub fn observed(&self) -> Option<Usage> {
        self.history.observed()
    }

    /// How many leading messages the last turn left out to make the request fit.
    #[must_use]
    pub fn withheld(&self) -> usize {
        self.history.withheld()
    }

    /// True when the conversation breaks off on tool calls the model never answered (#188).
    ///
    /// Shape alone, so it does not say why: [`Session::last_stop`] does, when recorded.
    #[must_use]
    pub fn pending_call(&self) -> bool {
        self.history.messages.last().is_some_and(answers_only)
    }

    /// How the last turn ended, or `None` when no `turn` line after the last message says:
    /// none follows it, torn off its append, or the one that does was written before the
    /// field existed or names a stop this build does not.
    #[must_use]
    pub fn last_stop(&self) -> Option<TurnStop> {
        self.history.accounting.stop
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
    ///
    /// Once a write has failed, every later turn is refused as well: a line written behind a
    /// torn one makes it interior, which no resume can read past. Resuming cuts the tear.
    pub fn append(&mut self, turn: CompletedTurn<'_>) -> Result<(), SessionError> {
        if self.torn {
            return Err(SessionError::Io {
                path: self.path.clone(),
                source: io::Error::other(
                    "an earlier write to it failed; resume the session to go on",
                ),
            });
        }
        let accounting = self.history.admit(&turn)?;

        let mut records: Vec<Record> = turn
            .messages
            .iter()
            .map(|message| Record::Message(message.clone()))
            .collect();
        // Its own record, never folded onto a message line: a round that produced no
        // content still reports what the prompt cost and has no message to hang it on.
        records.push(Record::Turn(accounting));

        self.write(&records)?;
        self.history.absorb(turn.messages, accounting);

        Ok(())
    }

    /// Finish with the session, and give the id to resume it with.
    ///
    /// `None` where the transcript is removed: one this session created that holds its header
    /// and nothing else. By the file's length and not the history, so part of a turn whose
    /// write failed is kept, as is a line written by a program the lock does not bind.
    ///
    /// Dropping a session instead leaves the transcript as it is.
    ///
    /// # Errors
    ///
    /// [`SessionError::Io`] where the transcript cannot be measured or removed.
    pub fn close(self) -> Result<Option<SessionId>, SessionError> {
        if let Some(Created { directory, header }) = &self.created
            && self.length()? == *header
        {
            // `self` holds the lock until this returns, so no resume that takes it reads
            // the file in between.
            directory
                .remove(&file_name(&self.id))
                .map_err(session_error)?;
            return Ok(None);
        }

        Ok(Some(self.id))
    }

    /// How many bytes the transcript holds.
    fn length(&self) -> Result<u64, SessionError> {
        let metadata = self.file.metadata().map_err(|source| SessionError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(metadata.len())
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

        self.file.write_all(&lines).map_err(|source| {
            self.torn = true;
            SessionError::Io {
                path: self.path.clone(),
                source,
            }
        })
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
