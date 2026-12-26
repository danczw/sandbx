//! Which agent files are read, and that a refusal names the one it is about.

use std::ffi::OsString;
use std::fs;
use std::fs::Permissions;
use std::os::unix::fs as unix_fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nix::sys::stat::Mode;
use nix::unistd::mkfifo;
use sandbx_agent_files::{Agent, AgentFileError, AgentName, Problem, load, load_all};
use sandbx_owned_files::OwnedFileError;
use tempfile::TempDir;

/// Who a file is given to where the suite runs as root: `nobody`, on most systems.
const SOMEBODY_ELSE: u32 = 65534;

/// A config home, and the agents directory in it.
struct Config {
    home: TempDir,
    agents: PathBuf,
}

/// Modes set and not left to the umask, which can be `002` and would refuse every case.
fn config() -> Config {
    let home = tempfile::tempdir().expect("a config home");
    let agents = home.path().join("sandbx/agents");
    fs::create_dir_all(&agents).expect("an agents directory");
    chmod(&agents, 0o755);
    Config { home, agents }
}

impl Config {
    fn write(&self, file: &str, text: &str) -> PathBuf {
        let path = self.agents.join(file);
        fs::write(&path, text).expect("an agent file");
        chmod(&path, 0o644);
        path
    }

    fn load(&self, name: &str) -> Result<Agent, AgentFileError> {
        load(&named(name), &below(self.home.path()))
    }

    fn load_all(&self) -> Result<Vec<Agent>, AgentFileError> {
        load_all(&below(self.home.path()))
    }

    /// The refusal of `review`, which both ways of reading it give, and which names `path`.
    fn refusal(&self, path: &Path) -> AgentFileError {
        let one = self.load("review").expect_err("load read the file");
        let all = self.load_all().expect_err("load_all read the file");
        for error in [&one, &all] {
            assert!(
                error.to_string().contains(path.to_str().expect("utf-8")),
                "{error} does not name {}",
                path.display()
            );
        }
        assert_eq!(
            one.to_string(),
            all.to_string(),
            "the two ways of reading a file refuse it differently"
        );
        one
    }
}

/// An environment naming `config` as the config home, and nothing else.
fn below(config: &Path) -> impl Fn(&str) -> Option<OsString> + use<> {
    let config = config.as_os_str().to_owned();
    move |name| (name == "XDG_CONFIG_HOME").then(|| config.clone())
}

fn named(name: &str) -> AgentName {
    name.parse().expect("a valid name")
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("the test owns the path");
}

#[test]
fn an_agent_is_read_by_name() {
    let config = config();
    config.write("review.md", "You review.");

    let agent = config.load("review").unwrap();

    assert_eq!(agent.name, named("review"));
    assert_eq!(agent.prompt.as_deref(), Some("You review."));
}

/// One broken file must not cost a run that names another.
#[test]
fn only_the_named_file_is_opened() {
    let config = config();
    config.write("review.md", "You review.");
    config.write("broken.md", "---\n");

    config.load("review").unwrap();
    assert!(config.load_all().is_err(), "the other file is not broken");
}

/// `default.md` is planted broken, so reading it would show.
#[test]
fn the_default_agent_reads_no_file() {
    let config = config();
    config.write("default.md", "---\n");

    assert_eq!(config.load("default").unwrap(), Agent::default());
    assert_eq!(
        load(&AgentName::default(), &|_| None).unwrap(),
        Agent::default(),
        "it needs a config home"
    );
}

#[test]
fn every_agent_file_is_read_in_order() {
    let config = config();
    for file in ["review.md", "build.md", "plan-2.md"] {
        config.write(file, "Go.");
    }
    // Broken, so reading any of them would refuse the lot.
    for file in [
        "README",
        "notes.txt",
        ".review.md.swp",
        ".hidden.md",
        "review.md~",
    ] {
        config.write(file, "---\n");
    }
    unix_fs::symlink("nobody@host.1", config.agents.join(".#review.md")).unwrap();

    let names: Vec<String> = config
        .load_all()
        .unwrap()
        .iter()
        .map(|agent| agent.name.to_string())
        .collect();

    assert_eq!(names, ["build", "plan-2", "review"]);
}

#[test]
fn no_directory_is_no_agents() {
    let home = tempfile::tempdir().unwrap();

    assert_eq!(load_all(&below(home.path())).unwrap(), []);
    assert_eq!(load_all(&|_| None).unwrap(), [], "without a config home");
}

#[test]
fn an_agent_with_no_file_is_not_found() {
    let config = config();
    let empty = tempfile::tempdir().unwrap();

    for home in [config.home.path(), empty.path()] {
        let error = load(&named("review"), &below(home)).unwrap_err();
        let path = home.join("sandbx/agents/review.md");
        assert!(
            matches!(&error, AgentFileError::NotFound { path: missing, .. } if *missing == path),
            "got {error:?}"
        );
        assert!(
            error.to_string().contains(path.to_str().unwrap()),
            "{error}"
        );
    }
    assert!(matches!(
        load(&named("review"), &|_| None),
        Err(AgentFileError::NoConfigHome)
    ));
}

#[test]
fn a_malformed_file_is_refused_by_name() {
    for (text, expected) in [
        ("---\ntools: []\n---\n", Problem::YamlHeader),
        ("+++\ntools = []\n", Problem::Unclosed),
        (
            "+++\ntool = []\n+++\n",
            Problem::UnknownKey {
                key: "tool".to_owned(),
            },
        ),
        (
            "+++\ntools = [\"shell\"]\n+++\n",
            Problem::UnknownTool {
                tool: "shell".to_owned(),
            },
        ),
    ] {
        let config = config();
        let path = config.write("review.md", text);

        let error = config.refusal(&path);
        assert!(
            matches!(&error, AgentFileError::Invalid { problem, .. } if *problem == expected),
            "{text:?} gave {error:?}"
        );
    }
}

#[test]
fn a_file_that_is_not_text_is_refused() {
    let config = config();
    let path = config.write("review.md", "");
    fs::write(&path, b"You \xff review").unwrap();

    assert!(matches!(
        config.refusal(&path),
        AgentFileError::Invalid {
            problem: Problem::NotText,
            ..
        }
    ));
}

#[test]
fn a_file_no_agent_can_be_named_by_is_refused() {
    for file in [
        "Review.md",
        "my agent.md",
        "a.b.md",
        "a.md.md",
        "default.md",
    ] {
        let config = config();
        let path = config.write(file, "Go.");

        let error = config.load_all().unwrap_err();
        assert!(
            matches!(
                &error,
                AgentFileError::Invalid { path: named, problem: Problem::Name(_) | Problem::ReservedName }
                    if *named == path
            ),
            "{file} gave {error:?}"
        );
        assert!(error.to_string().contains(file), "{error} names no file");
    }
}

#[test]
fn a_name_that_leaves_the_directory_does_not_parse() {
    for name in [
        "",
        ".",
        "..",
        "../review",
        "a/b",
        "/etc/passwd",
        "Review",
        "é",
    ] {
        assert!(name.parse::<AgentName>().is_err(), "{name:?} parsed");
    }
    for name in ["review", "plan-2", "default"] {
        assert_eq!(named(name).to_string(), name);
    }
}

#[test]
fn a_file_another_user_can_write_is_refused() {
    for mode in [0o664, 0o646] {
        let config = config();
        let path = config.write("review.md", "Go.");
        chmod(&path, mode);

        let error = config.refusal(&path);
        assert!(
            matches!(&error, AgentFileError::Writable { mode: found, .. } if *found == mode),
            "{mode:o} gave {error:?}"
        );
    }
}

#[test]
fn a_directory_another_user_can_write_is_refused() {
    for mode in [0o775, 0o757] {
        let config = config();
        config.write("review.md", "Go.");
        chmod(&config.agents, mode);

        let error = config.refusal(&config.agents);
        assert!(
            matches!(&error, AgentFileError::Writable { path, .. } if *path == config.agents),
            "{mode:o} gave {error:?}"
        );
    }
}

/// The target can lie inside a grant, where a tool could rewrite it.
#[test]
fn a_symlinked_file_is_refused() {
    let config = config();
    let target = config.home.path().join("target.md");
    fs::write(&target, "Go.").unwrap();
    let path = config.agents.join("review.md");
    unix_fs::symlink(&target, &path).unwrap();

    assert!(matches!(
        config.refusal(&path),
        AgentFileError::Owned(OwnedFileError::Symlink { .. })
    ));
}

/// What a refused symbolic link sends an operator to next, and as writable through a grant.
#[test]
fn a_hard_linked_file_is_refused() {
    let config = config();
    let path = config.write("review.md", "Go.");
    fs::hard_link(&path, config.home.path().join("in-a-project.md")).unwrap();

    assert!(matches!(
        config.refusal(&path),
        AgentFileError::Invalid {
            problem: Problem::HardLinked { links: 2 },
            ..
        }
    ));
}

#[test]
fn a_symlinked_directory_is_refused() {
    let config = config();
    config.write("review.md", "Go.");
    let aside = config.home.path().join("aside");
    fs::rename(&config.agents, &aside).unwrap();
    unix_fs::symlink(&aside, &config.agents).unwrap();

    assert!(matches!(
        config.refusal(&config.agents),
        AgentFileError::Owned(OwnedFileError::Symlink { .. })
    ));
}

/// Dotfile managers link `~/.config` or `~/.config/sandbx`, and neither is the last part.
#[test]
fn a_link_above_the_directory_is_followed() {
    let config = config();
    config.write("review.md", "Go.");
    let elsewhere = tempfile::tempdir().unwrap();
    let link = elsewhere.path().join("config");
    unix_fs::symlink(config.home.path(), &link).unwrap();

    load(&named("review"), &below(&link)).unwrap();
}

/// Only root can give a file away, so elsewhere this asserts nothing: `load_tests.rs` has the
/// directory's owner, and `sandbx-owned-files` the check both go through.
#[test]
fn a_file_another_user_owns_is_refused() {
    let config = config();
    let path = config.write("review.md", "Go.");
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    unix_fs::chown(&path, Some(SOMEBODY_ELSE), None).unwrap();

    assert!(matches!(
        config.refusal(&path),
        AgentFileError::Owned(OwnedFileError::ForeignOwner { .. })
    ));
}

/// Opening one to read waits for a writer, which would hang the run.
#[test]
fn a_pipe_is_refused_without_waiting() {
    let config = config();
    let path = config.agents.join("review.md");
    mkfifo(&path, Mode::from_bits_truncate(0o600)).unwrap();

    assert!(matches!(
        config.refusal(&path),
        AgentFileError::Invalid {
            problem: Problem::NotAFile,
            ..
        }
    ));
}
