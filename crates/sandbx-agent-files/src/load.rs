//! Which files are read, and what about a file or its directory refuses it.

use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use sandbx_owned_files::{OwnedDir, OwnedFileError, mode_of};
use sandbx_session_paths::agents_directory;

use crate::header::parse;
use crate::{Agent, AgentFileError, AgentName, Problem};

/// What an agent file's name ends in.
const EXTENSION: &str = ".md";

/// The bits that let another user write. Reading is theirs to have: a prompt is no key.
const WRITABLE_BITS: u32 = 0o022;

/// Read the agent called `name`, opening its file and no other.
///
/// # Errors
///
/// [`AgentFileError`], for a file that is missing, unsafe to trust or malformed. The default
/// agent has no file, so it is never an error.
pub fn load(
    name: &AgentName,
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<Agent, AgentFileError> {
    if name.is_default() {
        return Ok(Agent::default());
    }

    let path = agents_directory(lookup).ok_or(AgentFileError::NoConfigHome)?;
    let directory = open(&path)?.ok_or_else(|| AgentFileError::NotFound {
        name: name.clone(),
        path: file_of(name, &path),
    })?;
    read(&directory, &path, name)
}

/// Read every agent file there is, by name. No directory is no agents.
///
/// A dotfile is passed over with whatever does not end in `.md`: editors keep a lock or a
/// swap file beside the one being edited, and either would refuse the run.
///
/// # Errors
///
/// [`AgentFileError`], for the first file [`load`] would refuse, or one whose name no agent
/// can have.
pub fn load_all(lookup: &impl Fn(&str) -> Option<OsString>) -> Result<Vec<Agent>, AgentFileError> {
    let Some(path) = agents_directory(lookup) else {
        return Ok(Vec::new());
    };
    let Some(directory) = open(&path)? else {
        return Ok(Vec::new());
    };

    let mut files = directory.names().map_err(AgentFileError::Owned)?;
    files.retain(|file| {
        let file = file.as_bytes();
        file.ends_with(EXTENSION.as_bytes()) && !file.starts_with(b".")
    });
    files.sort();

    files
        .iter()
        .map(|file| {
            let invalid = |problem| AgentFileError::Invalid {
                path: path.join(file),
                problem,
            };
            // Lossy: a byte that is not UTF-8 becomes a character no name may hold.
            let file = file.to_string_lossy();
            let name: AgentName = file
                .strip_suffix(EXTENSION)
                .unwrap_or(&file)
                .parse()
                .map_err(|error| invalid(Problem::Name(error)))?;
            if name.is_default() {
                return Err(invalid(Problem::ReservedName));
            }
            read(&directory, &path, &name)
        })
        .collect()
}

/// The directory at `path`, or `None` where there is none.
fn open(path: &Path) -> Result<Option<OwnedDir>, AgentFileError> {
    let directory = match OwnedDir::open(path) {
        Err(error) if missing(&error) => return Ok(None),
        opened => opened.map_err(AgentFileError::Owned)?,
    };

    // Whoever can write it renames a file of their own over any in it.
    refuse_writable(path, directory.mode().map_err(AgentFileError::Owned)?)?;
    Ok(Some(directory))
}

fn read(directory: &OwnedDir, at: &Path, name: &AgentName) -> Result<Agent, AgentFileError> {
    let path = file_of(name, at);
    let invalid = |problem| AgentFileError::Invalid {
        path: path.clone(),
        problem,
    };
    let io = |source| {
        AgentFileError::Owned(OwnedFileError::Io {
            path: path.clone(),
            source,
        })
    };

    // `O_NONBLOCK`, or opening a pipe waits for a writer that may never come; `O_NOCTTY`,
    // or opening a terminal can make it this process's own.
    let flags = OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOCTTY;
    let mut file = directory
        .file(&format!("{name}{EXTENSION}"), flags)
        .map_err(|error| {
            if missing(&error) {
                AgentFileError::NotFound {
                    name: name.clone(),
                    path: path.clone(),
                }
            } else {
                AgentFileError::Owned(error)
            }
        })?;
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() {
        return Err(invalid(Problem::NotAFile));
    }
    // A link elsewhere can lie inside a grant, which only sees the names it is given.
    if metadata.nlink() > 1 {
        let links = metadata.nlink();
        return Err(invalid(Problem::HardLinked { links }));
    }
    refuse_writable(&path, mode_of(&file, &path).map_err(AgentFileError::Owned)?)?;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io)?;
    let text = String::from_utf8(bytes).map_err(|_| invalid(Problem::NotText))?;
    parse(name.clone(), &text).map_err(invalid)
}

fn file_of(name: &AgentName, directory: &Path) -> PathBuf {
    directory.join(format!("{name}{EXTENSION}"))
}

fn refuse_writable(path: &Path, mode: u32) -> Result<(), AgentFileError> {
    if mode & WRITABLE_BITS == 0 {
        return Ok(());
    }

    Err(AgentFileError::Writable {
        path: path.to_owned(),
        mode,
    })
}

fn missing(error: &OwnedFileError) -> bool {
    matches!(error, OwnedFileError::Io { source, .. } if source.kind() == ErrorKind::NotFound)
}

#[cfg(test)]
#[path = "load_tests.rs"]
mod tests;
