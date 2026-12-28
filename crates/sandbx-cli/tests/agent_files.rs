//! Which agent file a run reads, and that a refusal stops it before the credential.
//!
//! Spawned rather than called, because the directory comes off the process's own `HOME` and
//! the claim is about its working directory. No run here has a key, so one that got past its
//! agent ends at [`NO_KEY`], before any request.
// `Command::new` here spawns sandbx itself, never a command that bypasses it; the
// workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sandbx_pty_fixture::{Pty, pty};
use tempfile::TempDir;

/// How a run ends once its agent, its session and its policy were all accepted.
const NO_KEY: &str = "no API key";

/// A home to read agent files from, and a project to run in.
struct Host {
    home: TempDir,
    project: TempDir,
}

fn host() -> Host {
    Host {
        home: tempfile::tempdir().expect("a home"),
        project: tempfile::tempdir().expect("a project"),
    }
}

/// `text` as the agent file `file` under `config`, at modes no umask can loosen.
fn plant(config: &Path, file: &str, text: &str) -> PathBuf {
    let agents = config.join("sandbx/agents");
    fs::create_dir_all(&agents).expect("an agents directory");
    let path = agents.join(file);
    fs::write(&path, text).expect("an agent file");
    for (path, mode) in [(&agents, 0o700), (&path, 0o600)] {
        fs::set_permissions(path, Permissions::from_mode(mode)).expect("the test owns it");
    }
    path
}

/// What a run exited with, and its stderr.
struct Ran {
    code: Option<i32>,
    stderr: String,
}

impl Host {
    fn agent(&self, file: &str, text: &str) -> PathBuf {
        plant(&self.home.path().join(".config"), file, text)
    }

    /// `subcommand` with `flags`, on a terminal, which `tui` refuses to start without.
    fn run(&self, subcommand: &str, flags: &[&str]) -> Ran {
        let Pty {
            master: _master,
            slave,
        } = pty();
        let output = Command::new(env!("CARGO_BIN_EXE_sandbx"))
            .arg(subcommand)
            .args(flags)
            .args(["--", "hello"])
            .current_dir(self.project.path())
            .env("HOME", self.home.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("ANTHROPIC_API_KEY")
            .stdout(slave)
            .output()
            .expect("sandbx should start");
        Ran {
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

#[test]
fn an_agent_is_announced_with_the_tools_it_leaves() {
    let host = host();
    host.agent(
        "review.md",
        "+++\nmodel = \"its-own\"\ntools = [\"read\", \"bash\"]\n+++\nGo.",
    );

    // The `bash` it lists is `agent-run`'s to refuse and `tui`'s to ask about.
    for (subcommand, asked) in [("agent-run", false), ("tui", true)] {
        let Ran { stderr, .. } = host.run(subcommand, &["--agent", "review"]);

        assert!(
            stderr.contains("sandbx: tools approved: read\n")
                && stderr.contains("asked for on this screen: bash\n") == asked
                && stderr.contains("sandbx: agent `review`, which asks the model its-own"),
            "{subcommand} says {stderr}"
        );
        assert!(stderr.contains(NO_KEY), "{subcommand} says {stderr}");
    }
}

/// A clone supplies these, and a no-flag run lets a tool write them.
#[test]
fn an_agent_in_the_working_directory_is_never_read() {
    let host = host();
    let project = host.project.path();
    for config in ["", ".config", "agents"] {
        plant(&project.join(config), "review.md", "Go.");
    }
    fs::write(project.join("review.md"), "Go.").expect("one beside the code");

    for subcommand in ["agent-run", "tui"] {
        let Ran { code, stderr } = host.run(subcommand, &["--agent", "review"]);

        assert_eq!(code, Some(1), "{subcommand} says {stderr}");
        assert!(
            stderr.contains("no agent called `review`") && !stderr.contains(NO_KEY),
            "{subcommand} read one from the project: {stderr}"
        );
    }

    // The control: the same file is read from the home.
    host.agent("review.md", "Go.");
    let Ran { stderr, .. } = host.run("agent-run", &["--agent", "review"]);
    assert!(stderr.contains(NO_KEY), "{stderr}");
}

/// `agent-run` opens the file it is told to and no other; `tui` reads them all.
#[test]
fn a_broken_file_stops_only_what_reads_it() {
    let host = host();
    let path = host.agent("broken.md", "---\n");
    let path = path.to_str().expect("utf-8");
    host.agent("review.md", "Go.");

    for flags in [&[][..], &["--agent", "review"], &["--agent", "default"]] {
        let Ran { stderr, .. } = host.run("agent-run", flags);
        assert!(stderr.contains(NO_KEY), "agent-run {flags:?} says {stderr}");
    }
    for (subcommand, flags) in [
        ("agent-run", &["--agent", "broken"][..]),
        ("tui", &["--agent", "review"]),
        ("tui", &[]),
    ] {
        let Ran { code, stderr } = host.run(subcommand, flags);
        assert_eq!(code, Some(1), "{subcommand} {flags:?} says {stderr}");
        assert!(
            stderr.contains(path) && !stderr.contains(NO_KEY),
            "{subcommand} {flags:?} says {stderr}"
        );
    }
}

/// Refused as a command line, before any file is looked for.
#[test]
fn a_name_that_is_a_path_exits_as_usage() {
    for name in ["../review", "/etc/passwd", "Review", ""] {
        let Ran { code, stderr } = host().run("agent-run", &["--agent", name]);

        assert_eq!(code, Some(64), "{name:?}: {stderr}");
        assert!(stderr.contains("--agent"), "{name:?}: {stderr}");
    }
}
