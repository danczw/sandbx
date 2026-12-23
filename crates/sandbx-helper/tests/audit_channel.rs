//! The channel helper-side degradations cross, from the parent's side. The re-exec'd
//! helper installs no `tracing` subscriber, so a `Degraded` record crosses as bytes on a
//! pipe in the helper's stdin slot and the parent emits it — hence two properties a wire
//! round-trip cannot check: the command must not reach that pipe, and its own output must
//! stay byte-exact. Whether a run degrades is the host's answer, so only a test holding
//! that answer in a predicate asserts a record present or absent. Gated whole-file, not
//! per test, since `-D warnings` would reject the capture harness as dead code otherwise.
#![cfg(all(feature = "sandbox-integration", target_os = "linux"))]
// Every `Command::new` below spawns the sandbox helper itself; the workspace ban exists
// to stop code executing *around* the sandbox.
#![allow(clippy::disallowed_methods)]

use std::collections::HashSet;
use std::fs::File;
use std::os::unix::fs as unix_fs;
use std::process::{Command, Output, Stdio};
use std::{env, fs, io};

use sandbx_core::{HelperArgs, HelperRefusal, SandboxError, SandboxPolicy, SandboxedCommand};
use tracing::subscriber::with_default;
use tracing_subscriber::layer::SubscriberExt;

use sandbx_helper_fixture::{Captured, bounding_set_is_droppable, vetted};

/// A scratch directory whose own path is already resolved, so granting it grants a path that
/// opens as itself — which the helper requires. `$TMPDIR` is a symlink on some hosts.
fn scratch() -> tempfile::TempDir {
    let root = env::temp_dir()
        .canonicalize()
        .expect("the temporary directory exists");
    tempfile::Builder::new()
        .tempdir_in(root)
        .expect("a temporary directory")
}

/// What a run returned, and the trail it left.
struct Traced<T> {
    result: T,
    lines: Vec<String>,
}

fn capture<T>(f: impl FnOnce() -> T) -> Traced<T> {
    let sink = Captured::default();
    let subscriber = tracing_subscriber::registry().with(sink.clone());
    let result = with_default(subscriber, f);
    Traced {
        result,
        lines: sink.lines(),
    }
}

/// Run `script` under `sh` in a real sandbox, with the trail captured.
fn sandboxed(script: &str, policy: SandboxPolicy) -> Traced<Output> {
    let Traced { result, lines } = capture(|| {
        SandboxedCommand::new("/bin/sh", policy)
            .arg("-c")
            .arg(script)
            .helper(env!("CARGO_BIN_EXE_sandbx-helper"))
            .output()
    });

    Traced {
        result: result.expect("the sandboxed command should have run"),
        lines,
    }
}

/// A host whose LSM strips `CAP_SETPCAP` from a fresh user namespace refuses
/// `PR_CAPBSET_DROP` for real — the case `SECURITY.md` promises a `degraded` record for.
/// Both branches assert, since returning early on one reports `ok` without checking anything.
#[test]
fn the_bounding_set_degrades_only_on_a_refused_drop() {
    let Traced {
        result: output,
        lines,
    } = sandboxed("true", SandboxPolicy::default().allow_system_executables());

    // A command the sandbox refused records no degradation either, so without this the
    // droppable branch passes on a run that never happened.
    assert!(
        output.status.success(),
        "the probe command did not run, so the trail says nothing about the drop: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let recorded = lines.iter().any(|line| {
        line.contains("decision=degraded") && line.contains("mechanism=capability_bounding_set")
    });

    if bounding_set_is_droppable() {
        assert!(
            !recorded,
            "this kernel permits the drop, so nothing should have reported it as \
             degraded: {lines:?}"
        );
    } else {
        assert!(
            recorded,
            "this kernel refuses PR_CAPBSET_DROP, so the bounding set is left as \
             inherited and the trail must say so: {lines:?}"
        );
    }
}

/// Without the inner stage taking the channel off fd 0 and putting `/dev/null` there, the
/// command inherits a writable descriptor onto sandbx's own audit trail. The forged
/// *detail* is the discriminator, not the mechanism name: a host refusing
/// `PR_CAPBSET_DROP` records a real `capability_bounding_set` degradation on this run. The
/// tab must stay a `printf` escape — a literal tab is an `IFS` character, so the shell
/// would split the word and the line would be rejected for having no separator even
/// though the sandbox let it through.
#[test]
fn the_command_cannot_write_the_audit_channel() {
    let Traced {
        result: output,
        lines,
    } = sandboxed(
        // `|| true` so the command's own exit status does not depend on whether
        // fd 0 accepted the write; this test is about where the bytes went.
        r"printf 'capability_bounding_set\tforged-by-the-command\n' >&0 || true",
        SandboxPolicy::default()
            .allow_system_executables()
            .allow_read(vetted("/dev/null"))
            .allow_write(vetted("/dev/null")),
    );

    // Every record but the spawn's own: `Spawned.args` quotes the command, so this fixture
    // is on the trail by design (#249) and matching it there would say nothing about where
    // the *bytes* went. The remaining records are the only ones the channel can forge —
    // `exited` and `failed` carry no model text, and `failed.reason` comes off a closed set.
    assert!(
        !lines
            .iter()
            .filter(|line| !line.starts_with("decision=spawned"))
            .any(|line| line.contains("forged-by-the-command")),
        "the command wrote onto sandbx's audit trail: {lines:?}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Stage 1 holds the write end on its own fd 0 for the whole run, and `/proc` is the host's,
/// so a write grant over it names that descriptor. Landlock is the refusal: following a
/// `/proc/<pid>/fd` link takes ptrace access, which it denies towards a process outside the
/// caller's domain, and stage 1 is never in one. The command finds stage 1 as its parent's
/// parent, procfs showing it host PIDs, and that process's own parent is this one, which is
/// what the first assertion holds it to. Opening its own stdout the same way is the control:
/// the grant reaches a pipe through `/proc`, so the refusal is about whose pipe it is.
#[test]
fn a_proc_write_grant_does_not_reach_the_channel() {
    // No command substitution: `/proc/self` in a subshell is the subshell.
    let script = r#"
        parent_of() {
            while read -r key value; do
                if [ "$key" = PPid: ]; then parent=$value; fi
            done < "/proc/$1/status"
        }
        parent_of self
        parent_of "$parent"
        stage_1=$parent
        parent_of "$stage_1"
        printf 'harness=%s\n' "$parent"
        printf 'own pipe opened\n' > /proc/self/fd/1
        if printf 'capability_bounding_set\tforged-through-proc\n' > "/proc/$stage_1/fd/0"; then
            printf 'channel opened\n'
        fi
    "#;

    let Traced {
        result: output,
        lines,
    } = sandboxed(
        script,
        SandboxPolicy::default()
            .allow_system_executables()
            .allow_read(vetted("/proc"))
            .allow_write(vetted("/proc")),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stdout.contains(&format!("harness={}\n", std::process::id())),
        "the probe did not find stage 1, so what it was refused says nothing: {stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("own pipe opened"),
        "the grant opened no pipe at all, so the refusal below proves nothing: {stdout}\n{stderr}"
    );
    assert!(
        !stdout.contains("channel opened") && stderr.contains("Permission denied"),
        "the command opened stage 1's end of the audit channel: {stdout}\n{stderr}"
    );
    // The spawn record quotes the script, as in the test above.
    assert!(
        !lines
            .iter()
            .filter(|line| !line.starts_with("decision=spawned"))
            .any(|line| line.contains("forged-through-proc")),
        "the command wrote onto sandbx's audit trail: {lines:?}"
    );
}

/// The inner stage keeps the channel across `apply` as a `F_DUPFD_CLOEXEC` duplicate; a
/// plain `dup` would leave the command holding it. Its own test because fd 0 is
/// `/dev/null` by the time the command runs, so the test above probes the slot and this one
/// what survived the `exec` beside it. A range, fd 3 being the lowest the duplicate can take.
#[test]
fn the_command_inherits_no_other_end_of_the_channel() {
    // Over fd 1 too: a probe that reaches stdout would have reached the channel, so the
    // silence below is the sandbox's and not a broken script's.
    let probes: String = (1..=9)
        .map(|fd| format!(r"printf 'capability_bounding_set\tvia-fd-{fd}\n' >&{fd} || true; "))
        .collect();

    let Traced {
        result: output,
        lines,
    } = sandboxed(
        // Trailing `true` so a closed descriptor is not what the run's status reports.
        &format!("{probes}true"),
        SandboxPolicy::default().allow_system_executables(),
    );

    assert!(
        output.status.success(),
        "the probe script did not run, so the trail says nothing about the duplicate: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("via-fd-1"),
        "the probe never wrote anything, so it proves nothing: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    // Not the spawn record, which quotes the probe script in `args` by design (#249); see
    // the test above for why the rest are still the whole of what could be forged.
    assert!(
        !lines
            .iter()
            .filter(|line| !line.starts_with("decision=spawned"))
            .any(|line| line.contains("via-fd-")),
        "the command inherited a descriptor onto sandbx's audit trail: {lines:?}"
    );
}

/// Driven by hand because `SandboxedCommand` builds a well-formed argv and a live
/// supervisor by construction: pid 1 is a supervisor claim no stage can legally receive,
/// so `confirm_parent` refuses on every host. `env_clear` removes the inner stage's
/// environment check as a second reason this could fail, and the stderr assertion
/// attributes the record, several steps here returning `namespace_setup_failed`.
#[test]
fn a_refusal_before_the_exec_names_itself_on_the_channel() {
    use std::io::Read;

    let (mut channel, write_end) = io::pipe().expect("a channel for the helper");

    let mut helper = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"));
    helper
        .env_clear()
        .args([sandbx_core::HELPER_INNER_FLAG, "1", "--sandbx-audit-stdin"])
        .args(HelperArgs::encode(
            &SandboxPolicy::default().allow_system_executables(),
            "/bin/true",
            &[],
            None,
        ))
        .stdin(Stdio::from(write_end));

    let output = helper.output().expect("helper should start");

    // Dropped before the read, which is what makes the read terminate: the `Command`
    // owns this process's copy of the write end.
    drop(helper);

    let mut records = String::new();
    channel
        .read_to_string(&mut records)
        .expect("the channel should be readable");

    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "the stage ran the command instead of refusing a foreign supervisor: {stderr}"
    );
    assert!(
        stderr.contains("sandbox stage is gone"),
        "the stage refused for some other reason, so this says nothing about #157: {stderr}"
    );
    assert_eq!(
        records, "namespace_setup_failed\t\n",
        "a refused run named no reason on the channel\nstderr: {stderr}"
    );
}

/// Driven by hand for the reason the stage 2 case is: `SandboxedCommand` builds a
/// well-formed argv, so an unrecognised flag is a refusal only a hand-built invocation
/// reaches. The stderr assertion attributes the record, several steps here returning
/// `bad_helper_args`.
#[test]
fn stage_1_names_its_own_refusal_on_the_channel() {
    use std::io::Read;

    let (mut channel, write_end) = io::pipe().expect("a channel for the helper");

    let mut helper = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"));
    helper
        .args([
            sandbx_core::HELPER_FLAG,
            &std::process::id().to_string(),
            "--sandbx-audit-stdin",
            "--not-a-flag",
        ])
        .stdin(Stdio::from(write_end));

    let output = helper.output().expect("helper should start");

    // Dropped before the read, which is what makes the read terminate: the `Command`
    // owns this process's copy of the write end.
    drop(helper);

    let mut records = String::new();
    channel
        .read_to_string(&mut records)
        .expect("the channel should be readable");

    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !output.status.success(),
        "the stage accepted an argv it cannot have come from sandbx: {stderr}"
    );
    assert!(
        stderr.contains("unrecognised helper flag"),
        "the stage refused for some other reason, so this says nothing about #160: {stderr}"
    );
    assert_eq!(
        records, "bad_helper_args\t\n",
        "a stage 1 refusal named no reason on the channel\nstderr: {stderr}"
    );
}

/// A record interleaved into the command's own output is indistinguishable from bytes
/// the command wrote.
#[test]
fn the_commands_own_output_carries_no_audit_records() {
    let Traced { result: output, .. } = sandboxed(
        "printf 'to stdout'; printf 'to stderr' >&2",
        SandboxPolicy::default().allow_system_executables(),
    );

    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "to stdout",
        "stdout was not byte-exact"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "to stderr",
        "stderr was not byte-exact"
    );
}

/// Shape, not count: how many records a clean run produces is the host's answer. A blank
/// mechanism is what an empty channel decoding to a record looks like, a repeated one a
/// re-sent short write, and a second spawn record `record_reports` re-emitting on both the
/// timeout and the ordinary path.
#[test]
fn every_record_names_a_real_mechanism_once() {
    let Traced { lines, .. } =
        sandboxed("true", SandboxPolicy::default().allow_system_executables());

    let degraded: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("decision=degraded"))
        .collect();

    // Spelled out rather than read from the crate: these labels are a compatibility
    // surface, so a rename should break the trail's view of them.
    let known = ["capability_bounding_set", "userns_identity_map"];

    for record in &degraded {
        assert!(
            known.iter().any(|m| record.contains(m)),
            "a degradation named a mechanism the crate does not define: {record}"
        );
        assert!(
            !record.contains("detail= "),
            "a degradation reached the trail with no detail: {record}"
        );
    }

    for mechanism in known {
        assert!(
            degraded.iter().filter(|r| r.contains(mechanism)).count() <= 1,
            "{mechanism} reported more than once: {degraded:?}"
        );
    }

    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("decision=spawned"))
            .count(),
        1,
        "expected exactly one spawn record: {lines:?}"
    );
}

/// Without the label neither the trail nor the caller can tell a refused pin from a command
/// that ran and exited 1; the digests ride along on the helper's stderr.
#[test]
fn a_pin_refusal_names_itself_on_the_channel() {
    let dir = scratch();
    let program = dir.path().join("tool");
    fs::copy("/bin/true", &program).unwrap();

    let mut file = File::open(&program).expect("readable");
    let pinned = sandbx_core::Sha256Digest::of_file(&mut file).expect("hash");
    fs::copy("/bin/false", &program).unwrap();

    let policy = SandboxPolicy::default()
        .allow_system_executables()
        .allow_read_execute(vetted(dir.path()));

    let Traced { result, lines } = capture(|| {
        SandboxedCommand::new(program.to_str().unwrap(), policy)
            .helper(env!("CARGO_BIN_EXE_sandbx-helper"))
            .pin_sha256(pinned)
            .output()
    });
    let error = result.expect_err("a refused pin is not a command that ran");

    assert!(
        lines
            .iter()
            .any(|line| line.contains("decision=failed") && line.contains("pin_mismatch")),
        "a refused pin left no record naming itself: {lines:?}"
    );
    assert!(
        matches!(
            error,
            SandboxError::HelperRefused {
                refusal: HelperRefusal::PinMismatch,
                ..
            }
        ),
        "the refusal reached the caller as something else: {error:?}"
    );
    assert!(
        error.to_string().contains(&pinned.to_string()),
        "the expected digest did not reach the caller: {error}"
    );
}

/// Only the stage holding the descriptor can say what it opened, so the mismatch has to
/// cross the channel as a refusal rather than reach the caller as a sandbox never installed
/// (#205). The test redirects the grant *after* vetting it, because vetting resolves: the
/// name the policy carries is a real directory, and it is a symlink to somewhere else by
/// the time the helper opens it.
#[test]
fn a_redirected_grant_names_itself_on_the_channel() {
    let dir = scratch();
    let granted_at = dir.path().join("work");
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&granted_at).unwrap();
    fs::create_dir(&elsewhere).unwrap();

    let policy = SandboxPolicy::default()
        .allow_system_executables()
        .allow_read(vetted(&granted_at));

    fs::remove_dir(&granted_at).unwrap();
    unix_fs::symlink(&elsewhere, &granted_at).unwrap();

    let Traced { result, lines } = capture(|| {
        SandboxedCommand::new("/bin/true", policy)
            .helper(env!("CARGO_BIN_EXE_sandbx-helper"))
            .output()
    });
    let error = result.expect_err("a grant that opened elsewhere is not a command that ran");

    assert!(
        lines
            .iter()
            .any(|line| line.contains("decision=failed") && line.contains("grant_redirected")),
        "a redirected grant left no record naming itself: {lines:?}"
    );
    assert!(
        matches!(
            error,
            SandboxError::HelperRefused {
                refusal: HelperRefusal::GrantRedirected,
                ..
            }
        ),
        "the refusal reached the caller as something else: {error:?}"
    );
    // Both spellings, or the operator cannot tell which grant moved or where it went.
    let message = error.to_string();
    for named in [&granted_at, &elsewhere] {
        assert!(
            message.contains(named.to_str().unwrap()),
            "{} did not reach the caller: {message}",
            named.display()
        );
    }
}

/// The sibling the pin adds (#212): only the stage holding the descriptor can `fstat` it, so a
/// substituted object crosses the channel as a refusal of its own. No symlink and no change of
/// spelling, so a record carrying `grant_redirected` would mean the two checks had collapsed.
#[test]
fn a_substituted_grant_names_itself_on_the_channel() {
    let dir = scratch();
    let granted_at = dir.path().join("work");
    let substitute = dir.path().join("substitute");
    fs::create_dir(&granted_at).unwrap();
    fs::create_dir(&substitute).unwrap();

    let policy = SandboxPolicy::default()
        .allow_system_executables()
        .allow_read(vetted(&granted_at));

    fs::remove_dir(&granted_at).unwrap();
    fs::rename(&substitute, &granted_at).unwrap();

    let Traced { result, lines } = capture(|| {
        SandboxedCommand::new("/bin/true", policy)
            .helper(env!("CARGO_BIN_EXE_sandbx-helper"))
            .output()
    });
    let error = result.expect_err("a grant whose object was replaced is not a command that ran");

    assert!(
        lines
            .iter()
            .any(|line| line.contains("decision=failed") && line.contains("grant_replaced")),
        "a substituted grant left no record naming itself: {lines:?}"
    );
    assert!(
        matches!(
            error,
            SandboxError::HelperRefused {
                refusal: HelperRefusal::GrantReplaced,
                ..
            }
        ),
        "the refusal reached the caller as something else: {error:?}"
    );
    // The grant's own name, or the operator cannot tell which of several moved.
    assert!(
        error.to_string().contains(granted_at.to_str().unwrap()),
        "{} did not reach the caller: {error}",
        granted_at.display()
    );
}

/// The `spawn=` of one record, which this harness writes unquoted.
fn spawn_id(line: &str) -> &str {
    let after = line
        .split_once("spawn=")
        .unwrap_or_else(|| panic!("no spawn id was recorded: {line}"))
        .1;

    after
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("the spawn id is empty: {line}"))
}

/// A run's records all name that run — the spawn, the terminal record, and whatever
/// `degraded` the host put between them. The composition is what needs a real helper: the
/// degradations cross the channel and are emitted after the wait, so nothing but the id
/// ties one to the spawn it weakened (#249).
///
/// Unconditional where `the_bounding_set_degrades_only_on_a_refused_drop` has to branch:
/// whether this host degrades decides how many records there are, not whether they agree.
#[test]
fn every_record_of_one_run_names_that_run() {
    let Traced {
        result: output,
        lines,
    } = sandboxed("true", SandboxPolicy::default().allow_system_executables());

    assert!(
        output.status.success(),
        "the command did not run, so there is no run for the records to name: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        lines.len() >= 2,
        "a spawn and an outcome at the least: {lines:?}"
    );

    let ids: HashSet<&str> = lines.iter().map(|line| spawn_id(line)).collect();
    assert_eq!(
        ids.len(),
        1,
        "one run's records name {} runs between them: {lines:?}",
        ids.len()
    );
    // The guard that makes the count above mean something: records all carrying the
    // no-run sentinel would be one id too, and would tie nothing to anything.
    assert_ne!(
        ids.iter().next().copied(),
        Some("-"),
        "every record of a real run disclaimed having one: {lines:?}"
    );
}
