//! The working-directory default, end to end: the refusals an operator actually sees.
//!
//! Spawned rather than called, because the guard reads `getcwd` and `HOME` off the real
//! process and `set_current_dir` is process-global — under parallel tests one case would
//! decide another's verdict. The credential refusal joins them because `set_var` is
//! `unsafe fn`: a case keyed on an exported variable can only be a child's environment.
//!
//! The mutation check for the owned-path refusal. The unit tests ask `reaches_owned` and its
//! siblings directly, so they stay green when the call that acts on the answer goes. `cargo
//! test` stops at the first failing binary, so run this one with `--test cwd_policy`. Not every
//! failure is listed, spawned cases added since going through the same calls:
//!
//! ```text
//! the check in Grants::policy's per-flag loop deleted
//!    ──► a_grant_reaching_an_owned_path_is_refused_on_both   fails
//!        naming_the_credential_file_itself_is_refused        fails
//!        a_grant_reaching_the_agent_files_is_refused         fails
//!        a_grant_reaching_the_audit_files_is_refused         fails
//!        a_grant_above_an_owned_root_is_refused              passes  ◄── asks the predicate
//!        a_grant_inside_an_owned_root_is_refused             passes  ◄── asks the predicate
//!        a_root_inside_an_owned_path_is_refused              passes  ◄── the other arm
//!        the_policy_matches_what_sandbox_run_derives         passes  ◄── both sides mutate
//!
//! the arm in vetted_root deleted
//!    ──► a_root_inside_an_owned_path_is_refused              fails
//!
//! the floor_reaches_owned call deleted
//!    ──► a_home_under_the_system_floor_refuses_every_run     fails
//!        a_home_under_the_system_floor_is_refused            passes  ◄── asks the predicate
//!
//! spellings dropped from reaches_owned
//!    ──► a_bind_mounted_home_is_refused_in_both_directions   fails
//!        a_bind_source_is_a_spelling_of_what_it_holds        passes  ◄── asks spellings
//!
//! the object comparison dropped from reaches_owned
//!    ──► a_hard_link_to_the_credential_file_is_refused       fails
//!        a_bound_parent_of_a_mounted_home_is_refused         fails
//! ```
//!
//! Both bind cases skip where a host withholds the mount, CI's runners among them. There the
//! `spellings` unit tests over a written table guard the spellings, and the hard-link test
//! alone guards the object comparison.
// `Command::new` here spawns sandbx itself, never a command that bypasses it; the
// workspace ban exists to stop code executing around the sandbox.
#![allow(clippy::disallowed_methods)]

use std::process::Command;

use sandbx_pty_fixture::{Pty, pty};

/// The package root: cargo's own cwd for a test, and what the home cases pretend is `$HOME`.
const PACKAGE: &str = env!("CARGO_MANIFEST_DIR");

const SANDBOX_RUN: Subcommand = Subcommand {
    name: "sandbox-run",
    tail: "true",
};
const AGENT_RUN: Subcommand = Subcommand {
    name: "agent-run",
    tail: "hello",
};
const TUI: Subcommand = Subcommand {
    name: "tui",
    tail: "hello",
};

/// A subcommand, and what it takes after `--`: a command to run, or a prompt to ask.
#[derive(Clone, Copy)]
struct Subcommand {
    name: &'static str,
    tail: &'static str,
}

/// Whether a run succeeded, and its stderr.
struct Ran {
    ok: bool,
    stderr: String,
}

/// Whether `sandbox-run` succeeded from `cwd` with `HOME` set to `home`, and its stderr.
fn run(cwd: &str, home: &str, flags: &[&str]) -> Ran {
    spawn(SANDBOX_RUN, cwd, flags, |command| command.env("HOME", home))
}

/// [`run`], but with `HOME` removed from the child's environment entirely.
fn run_without_home(cwd: &str, flags: &[&str]) -> Ran {
    spawn(SANDBOX_RUN, cwd, flags, |command| {
        command.env_remove("HOME")
    })
}

fn spawn(
    subcommand: Subcommand,
    cwd: &str,
    flags: &[&str],
    environment: impl FnOnce(&mut Command) -> &mut Command,
) -> Ran {
    ran(environment(&mut command(subcommand, cwd, flags)))
}

fn command(Subcommand { name, tail }: Subcommand, cwd: &str, flags: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandbx"));
    command
        .arg(name)
        .args(flags)
        .args(["--", tail])
        .current_dir(cwd);
    command
}

fn ran(command: &mut Command) -> Ran {
    let output = command.output().expect("sandbx should start");

    Ran {
        ok: output.status.success(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[test]
fn refuses_to_run_from_the_filesystem_root() {
    let Ran { ok, stderr } = run("/", PACKAGE, &[]);

    assert!(!ok, "a no-flag run from / was allowed: {stderr}");
    assert!(
        stderr.contains("refusing to derive") && stderr.contains("--allow-write"),
        "{stderr} does not say what was refused, or what to type instead"
    );
}

/// The accident the guard exists for: it would hand the command `~/.ssh` and every
/// dotfile, and for `agent-run` that is a prompt injection's blast radius.
#[test]
fn refuses_to_run_from_the_home_directory() {
    let Ran { ok, stderr } = run(PACKAGE, PACKAGE, &[]);

    assert!(!ok, "a no-flag run from $HOME was allowed: {stderr}");
    assert!(
        stderr.contains("refusing to derive") && stderr.contains("--allow-write"),
        "{stderr} does not say what was refused, or what to type instead"
    );
}

/// Each leaves the exact home rule nothing under `/home` to match; the last is the
/// ordinary case of a service account.
#[test]
fn refuses_to_run_from_home_whatever_home_names() {
    let cases = [
        run_without_home("/home", &[]),
        run("/home", "", &[]),
        run("/home", "relative/path", &[]),
        run("/home", "/var/lib/svc", &[]),
    ];

    for Ran { ok, stderr } in cases {
        assert!(!ok, "a no-flag run from /home was allowed: {stderr}");
        assert!(
            stderr.contains("where home directories live"),
            "{stderr} does not say what was refused about /home"
        );
    }
}

/// `/usr` is granted execute unconditionally, so write overlapping it is the pair
/// `Axis::grants` keeps apart — rewrite `/usr/bin/git`, exec it, same run. `/bin` is here
/// because a merged-`/usr` host resolves it to `/usr/bin`.
#[test]
fn refuses_to_run_from_the_system_binaries() {
    for cwd in ["/usr", "/bin", "/usr/lib"] {
        let Ran { ok, stderr } = run(cwd, PACKAGE, &[]);

        assert!(!ok, "a no-flag run from {cwd} was allowed: {stderr}");
        assert!(
            stderr.contains("refusing to derive") && stderr.contains("already execute"),
            "{stderr} does not say why {cwd} could not be a writable root"
        );
    }
}

/// The container case, through the real binary: an unset `HOME` must not refuse an
/// ordinary directory.
#[test]
fn an_unset_home_still_runs_from_a_project() {
    let Ran { stderr, .. } = run_without_home(PACKAGE, &[]);

    assert!(
        !stderr.contains("refusing to derive"),
        "an unset HOME refused an ordinary project directory: {stderr}"
    );
}

/// An unusable `HOME` derives like an unset one, which a stricter-looking edit would reverse.
#[test]
fn an_unresolvable_home_still_runs_from_a_project() {
    // Outside `PACKAGE`, or the cwd would hold this home and be refused for that instead.
    let missing = format!("{}/no-such-home", env!("CARGO_TARGET_TMPDIR"));
    let Ran { stderr, .. } = run(PACKAGE, &missing, &[]);

    assert!(
        !stderr.contains("refusing to derive"),
        "a HOME that resolves to nothing refused an ordinary project directory: {stderr}"
    );
}

/// Asserts only the refusal's absence: whether the run then succeeds is kernel-dependent,
/// which is the sandbox suite's question.
#[test]
fn a_path_flag_runs_from_the_home_directory() {
    let Ran { stderr, .. } = run(PACKAGE, PACKAGE, &["--allow-read", "/usr"]);

    assert!(
        !stderr.contains("refusing to derive"),
        "an explicit policy was refused over a directory it never asked for: {stderr}"
    );
}

/// A fake key, so a failure to refuse cannot leak a real one into a test log.
const FAKE_KEY: &str = "sk-ant-not-a-real-key";

/// A home nothing has been stored under, so the refusal is seen to ignore existence.
fn unstored_home() -> String {
    format!("{}/owned-paths-home", env!("CARGO_TARGET_TMPDIR"))
}

/// `$HOME` and nothing else deriving the owned roots, with a key exported to be withheld.
fn under(home: &str) -> impl FnOnce(&mut Command) -> &mut Command + use<'_> {
    move |command| {
        command
            .env("HOME", home)
            .env("ANTHROPIC_API_KEY", FAKE_KEY)
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CONFIG_HOME")
    }
}

/// #173 and #184, on both subcommands: a flag reaching the session directory lets one turn
/// choose what the next is told it said, and the two may differ by a refusal, never a policy.
#[test]
fn a_grant_reaching_an_owned_path_is_refused_on_both() {
    let home = unstored_home();

    for subcommand in [SANDBOX_RUN, AGENT_RUN] {
        let name = subcommand.name;
        let Ran { ok, stderr } = spawn(subcommand, PACKAGE, &["--allow-read", &home], under(&home));

        assert!(
            !ok,
            "{name} granted a tool the tree sandbx keeps state in: {stderr}"
        );
        assert!(
            stderr.contains(&home)
                && stderr.contains("sandbx/sessions")
                && stderr.contains("grant the tree the command needs"),
            "{stderr} does not name the grant, what it reaches, and what to grant instead"
        );
        assert!(
            !stderr.contains(FAKE_KEY),
            "the refusal printed the value it exists to withhold: {stderr}"
        );
    }
}

/// No exact-path hatch: naming the credential file is the request the refusal is for.
#[test]
fn naming_the_credential_file_itself_is_refused() {
    let home = unstored_home();
    let file = format!("{home}/.config/sandbx/credentials.toml");

    let Ran { ok, stderr } = spawn(
        SANDBOX_RUN,
        PACKAGE,
        &["--allow-write", &file],
        under(&home),
    );

    assert!(
        !ok,
        "a grant over the credential file was honoured: {stderr}"
    );
    assert!(
        stderr.contains("credentials.toml") && stderr.contains("grant the tree the command needs"),
        "{stderr} does not name the file, or what to grant instead"
    );
}

/// #605: whoever can write an agent file writes the next run's instructions. `tui` too, its
/// stdout a terminal so that it gets as far as the policy.
#[test]
fn a_grant_reaching_the_agent_files_is_refused() {
    refused_under(
        ".config/sandbx/agents",
        "review.md",
        "the agent files a run takes its instructions from",
    );
}

/// #595: write there lets a command edit the record of its own run, under `tui` as it runs.
#[test]
fn a_grant_reaching_the_audit_files_is_refused() {
    refused_under(
        ".local/state/sandbx/audit",
        "1-2.log",
        "the audit trail of each `tui` run",
    );
}

/// Every subcommand refuses a grant of `directory` under the home, and of `file` in it,
/// saying it `holds` what it does.
fn refused_under(directory: &str, file: &str, holds: &str) {
    let home = unstored_home();
    let directory = format!("{home}/{directory}");
    let Pty {
        master: _master,
        slave,
    } = pty();

    for subcommand in [SANDBOX_RUN, AGENT_RUN, TUI] {
        let name = subcommand.name;
        for (flag, granted) in [
            ("--allow-write", directory.clone()),
            ("--allow-read", format!("{directory}/{file}")),
        ] {
            // `tui` would otherwise start a session under a home nothing is stored in.
            let session = (name == TUI.name).then_some("--no-session");
            let flags: Vec<&str> = [flag, &granted].into_iter().chain(session).collect();
            let mut command = command(subcommand, PACKAGE, &flags);
            under(&home)(&mut command);
            if name == TUI.name {
                command.stdout(slave.try_clone().expect("a second handle on the terminal"));
            }
            let Ran { ok, stderr } = ran(&mut command);

            assert!(!ok, "{name} {flag} {granted} was honoured: {stderr}");
            assert!(
                stderr.contains(&format!("refusing to grant {granted}")) && stderr.contains(holds),
                "{name}: {stderr} does not name the grant and what it reaches"
            );
        }
    }
}

/// An exported key changes nothing, and the message naming the variable must not quote it.
#[test]
fn an_exported_credential_is_refused_too() {
    let Ran { ok, stderr } = spawn(
        AGENT_RUN,
        PACKAGE,
        &["--allow-env", "ANTHROPIC_API_KEY"],
        |command| {
            command
                .env("HOME", PACKAGE)
                .env("ANTHROPIC_API_KEY", FAKE_KEY)
        },
    );

    assert!(!ok, "agent-run passed the harness credential: {stderr}");
    assert!(
        stderr.contains("ANTHROPIC_API_KEY") && stderr.contains("--allow-env"),
        "{stderr} does not name the variable and the flag it was given to"
    );
    assert!(
        !stderr.contains(FAKE_KEY),
        "the refusal printed the value it exists to withhold: {stderr}"
    );
}

/// Both apply, and a cwd message would send the operator to fix the directory and hand
/// over the key anyway.
#[test]
fn the_credential_refusal_outranks_the_home_directory_refusal() {
    let Ran { ok, stderr } = spawn(
        AGENT_RUN,
        PACKAGE,
        &["--allow-env", "ANTHROPIC_API_KEY"],
        |command| command.env("HOME", PACKAGE),
    );

    assert!(!ok, "neither refusal landed: {stderr}");
    assert!(
        stderr.contains("ANTHROPIC_API_KEY"),
        "the home-directory refusal masked the credential one: {stderr}"
    );
    assert!(
        !stderr.contains("refusing to derive"),
        "{stderr} reports the directory, which the operator can fix without the key being safe"
    );
}

/// Every run grants read on `/usr`, so a `$HOME` under it hands over both roots with no flag
/// naming either; a path flag does not suppress that grant, so it does not escape it.
#[test]
fn a_home_under_the_system_floor_refuses_every_run() {
    for flags in [&[][..], &["--allow-read", PACKAGE][..]] {
        let Ran { ok, stderr } = spawn(SANDBOX_RUN, PACKAGE, flags, under("/usr/games"));

        assert!(!ok, "a run with HOME under /usr was allowed: {stderr}");
        assert!(
            stderr.contains("/usr/games/.local/state/sandbx/sessions")
                && stderr.contains("run with HOME,"),
            "{stderr} does not name what the floor reaches, or what to move"
        );
    }
}

/// #546: moving the live store does not free the default one, which the next run without
/// the override resumes from.
#[test]
fn an_xdg_override_still_refuses_the_default_store() {
    let home = unstored_home();
    let default_store = format!("{home}/.local/state");
    let elsewhere = format!("{}/owned-paths-xdg", env!("CARGO_TARGET_TMPDIR"));

    let Ran { ok, stderr } = spawn(
        SANDBOX_RUN,
        PACKAGE,
        &["--allow-write", &default_store],
        |command| under(&home)(command).env("XDG_STATE_HOME", &elsewhere),
    );

    assert!(
        !ok,
        "a grant over the default store was honoured under XDG_STATE_HOME: {stderr}"
    );
    assert!(
        stderr.contains(&format!("{default_store}/sandbx/sessions")),
        "{stderr} does not name the default store"
    );
}

/// Whether this host lets an unprivileged process bind-mount `source` at `target` in a
/// namespace of its own, probed with `unshare` alone: sandbx is not in the probe, so a skip
/// cannot hide a regression of it. Covers every way a host withholds the mount (AppArmor's
/// userns restriction on CI runners, `unprivileged_userns_clone=0`, no `unshare` at all).
fn host_allows_the_bind(source: &str, target: &str) -> bool {
    let allowed = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
        .arg(r#"mount --bind "$1" "$2""#)
        .args(["sh", source, target])
        .output()
        .is_ok_and(|output| output.status.success());

    if !allowed {
        eprintln!(
            "SKIPPED: this host denies an unprivileged bind mount, so the second-spelling \
             refusal is untested here"
        );
    }

    allowed
}

/// #546: a bind mount of the home reaches the same objects under a spelling no lexical
/// comparison relates: over the alias, at one transcript inside it, from above the mount
/// point, which Landlock lets a command walk through, and from above the bind's source.
#[test]
fn a_bind_mounted_home_is_refused_in_both_directions() {
    let base = tempfile::tempdir().expect("a temporary directory");
    let base = base.path();
    let source = base.join("src");
    let home = source.join("home");
    let outer = base.join("outer");
    let alias = outer.join("alias");
    let sessions = home.join(".local/state/sandbx/sessions");
    std::fs::create_dir_all(&sessions).expect("a session directory");
    std::fs::create_dir_all(&alias).expect("a mount point");
    std::fs::write(sessions.join("01JA.jsonl"), "").expect("a transcript");
    let source = source.to_str().expect("a UTF-8 source");
    let home = home.to_str().expect("a UTF-8 home");
    let outer = outer.to_str().expect("a UTF-8 parent");
    let alias = alias.to_str().expect("a UTF-8 alias");

    if !host_allows_the_bind(home, alias) {
        return;
    }

    for (named_home, granted) in [
        (home, alias.to_owned()),
        (
            home,
            format!("{alias}/.local/state/sandbx/sessions/01JA.jsonl"),
        ),
        (home, outer.to_owned()),
        (alias, source.to_owned()),
    ] {
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
            .arg(r#"mount --bind "$1" "$2" && exec "$3" sandbox-run --allow-read "$4" -- true"#)
            .args(["sh", home, alias, env!("CARGO_BIN_EXE_sandbx"), &granted])
            .current_dir(PACKAGE)
            .env("HOME", named_home)
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("unshare should start");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reached = format!("{named_home}/.local/state/sandbx/sessions");

        assert!(
            !output.status.success(),
            "{granted} reached the store through a bind mount and was honoured: {stderr}"
        );
        assert!(
            stderr.contains(&format!("refusing to grant {granted}")) && stderr.contains(&reached),
            "{stderr} is not the owned-path refusal of {granted}, reaching {reached}"
        );
    }
}

/// A home that is a mount of its own, under a parent bound elsewhere: the bind's root is the
/// parent's inode, which Landlock's walk up from the store crosses into, so a grant over the
/// bind reaches the store by its ordinary path with no spelling in the home's filesystem.
#[test]
fn a_bound_parent_of_a_mounted_home_is_refused() {
    let base = tempfile::tempdir().expect("a temporary directory");
    let base = base.path();
    let parent = base.join("parent");
    let alias = base.join("alias");
    std::fs::create_dir_all(parent.join("u")).expect("a home mount point");
    std::fs::create_dir_all(&alias).expect("a bind mount point");
    let parent = parent.to_str().expect("a UTF-8 parent");
    let alias = alias.to_str().expect("a UTF-8 alias");
    let home = format!("{parent}/u");

    if !host_allows_the_bind(parent, alias) {
        return;
    }

    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
        .arg(
            r#"mount -t tmpfs none "$1/u" && mkdir -p "$1/u/.local/state/sandbx/sessions" \
               && mount --bind "$1" "$2" && exec "$3" sandbox-run --allow-read "$2" -- true"#,
        )
        .args(["sh", parent, alias, env!("CARGO_BIN_EXE_sandbx")])
        .current_dir(PACKAGE)
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("unshare should start");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "{alias}, a bind of the parent of a mounted home, was honoured: {stderr}"
    );
    assert!(
        stderr.contains(&format!("refusing to grant {alias}"))
            && stderr.contains(&format!("{home}/.local/state/sandbx/sessions")),
        "{stderr} is not the owned-path refusal of {alias}"
    );
}
