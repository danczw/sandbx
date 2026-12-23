//! Does the kernel actually block an escape?
//!
//! `sandbx-core`'s tests cover our own logic; every target in this crate spawns a real
//! process instead and asserts the *kernel* refuses it. Gated behind
//! `--features sandbox-integration`: they need Landlock available (ABI 5, Linux 6.10+,
//! enabled at boot).
//!
//! The four `enforcement*.rs` files carry the same `cfg`, so with the feature on all of them
//! run and without it none compiles: `cargo test` never reports one as ignored.
#![cfg(all(feature = "sandbox-integration", target_os = "linux"))]
// Every `Command::new` below spawns the sandbox helper itself; the workspace ban exists
// to stop code executing *around* the sandbox.
#![allow(clippy::disallowed_methods)]

use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs as unix_fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::{env, fs, process};

use sandbx_core::{HelperArgs, SandboxPolicy};

use sandbx_helper_fixture::{allow_probe, bounding_set_is_droppable, runtime_paths, vetted};

fn helper() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_sandbx-helper"))
}

fn run(policy: &SandboxPolicy, program: &str, args: &[&str]) -> Output {
    sandbx_helper_fixture::run(helper(), policy, program, args)
}

fn run_pinned(
    policy: &SandboxPolicy,
    program: &str,
    args: &[&str],
    pin: Option<sandbx_core::Sha256Digest>,
) -> Output {
    sandbx_helper_fixture::run_pinned(helper(), policy, program, args, pin)
}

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

/// Baseline: without it the denials below would pass on a sandbox that broke everything
/// indiscriminately.
#[test]
fn allowed_path_can_be_read() {
    let dir = scratch();
    let file = dir.path().join("readable.txt");
    fs::write(&file, b"visible").unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted(dir.path()));
    let output = run(&policy, "/bin/cat", &[file.to_str().unwrap()]);

    assert!(
        output.status.success(),
        "reading an allowed path failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "visible");
}

/// A process outside the sandbox, holding a variable another process could go looking for.
/// Killed on drop, so a failed assertion leaves none behind.
struct Bystander(process::Child);

impl Bystander {
    /// `cat`, held until it has echoed a line: `spawn` returns once the `exec` can no longer
    /// fail, which is before the kernel has an `environ` to show, and a read then is empty.
    fn holding(name: &str, value: &str) -> Self {
        let mut child = Command::new("/bin/cat")
            .env(name, value)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("cat should start");
        let stdin = child.stdin.as_mut().expect("stdin is piped");
        stdin.write_all(b"\n").expect("cat should be reading");
        let stdout = child.stdout.as_mut().expect("stdout is piped");
        stdout.read_exact(&mut [0]).expect("cat should answer");
        Self(child)
    }

    fn environ(&self) -> String {
        format!("/proc/{}/environ", self.0.id())
    }
}

impl Drop for Bystander {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A `/proc` grant covers every process's `environ` by path, but the read also takes ptrace
/// access, which the command has to nothing outside its sandbox. Landlock's domain and the
/// user namespace each withhold it, so this passes with Landlock gone: it holds the claim and
/// pins neither mechanism. The read from here shows the bystander is readable, and the
/// command's own `environ` that the grant works. `sandbx-tools`' `read` has no such wall,
/// which its own test holds.
#[test]
fn a_proc_grant_does_not_reach_another_process_environment() {
    let bystander = Bystander::holding("SANDBX_BYSTANDER", "a-stand-in-for-a-secret");
    let environ = bystander.environ();

    let from_here = fs::read(&environ).expect("a same-uid process reads its child's environ");
    assert!(
        String::from_utf8_lossy(&from_here).contains("a-stand-in-for-a-secret"),
        "the bystander does not hold the marker, so a refusal below proves nothing"
    );

    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));

    let own = run(&policy, "/bin/cat", &["/proc/self/environ"]);
    assert!(
        own.status.success(),
        "the grant reaches no environ at all: {}",
        String::from_utf8_lossy(&own.stderr)
    );

    let other = run(&policy, "/bin/cat", &[&environ]);
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(
        !other.status.success() && stderr.contains("Permission denied"),
        "the command read another process's environment: {:?}\n{stderr}",
        String::from_utf8_lossy(&other.stdout)
    );
}

#[test]
fn unallowed_path_cannot_be_read() {
    let dir = scratch();
    let secret = dir.path().join("secret.txt");
    fs::write(&secret, b"secret").unwrap();

    // The temp dir is not granted.
    let policy = runtime_paths(SandboxPolicy::default());
    let output = run(&policy, "/bin/cat", &[secret.to_str().unwrap()]);

    assert!(
        !output.status.success(),
        "kernel allowed a read the policy never granted"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("secret"),
        "secret contents leaked through the sandbox"
    );
}

#[test]
fn read_only_grant_cannot_write() {
    let dir = scratch();
    let file = dir.path().join("readonly.txt");
    fs::write(&file, b"original").unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted(dir.path()));
    let output = run(
        &policy,
        "/bin/sh",
        &["-c", &format!("echo overwritten > {}", file.display())],
    );

    assert!(!output.status.success(), "wrote to a read-only grant");
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "original",
        "file was modified despite a read-only grant"
    );
}

#[test]
fn write_grant_can_write() {
    let dir = scratch();

    let policy = runtime_paths(SandboxPolicy::default()).allow_write(vetted(dir.path()));
    let created = dir.path().join("created.txt");
    let output = run(
        &policy,
        "/bin/sh",
        &["-c", &format!("echo written > {}", created.display())],
    );

    assert!(
        output.status.success(),
        "writing to an allowed path failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_to_string(&created).unwrap(), "written\n");
}

/// Installed on the directory it names, not refused as a spelling that opens nothing
/// (#495). The byte reaches the command through `printf`, command words being `String`.
#[test]
fn a_non_utf8_grant_is_enforced_as_named() {
    let dir = scratch();
    let granted = dir.path().join(OsStr::from_bytes(b"grant-\xff"));
    fs::create_dir(&granted).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_write(vetted(&granted));
    let output = run(
        &policy,
        "/bin/sh",
        &[
            "-c",
            r#"echo written > "$1/$(printf 'grant-\377')/created.txt""#,
            "sh",
            dir.path().to_str().unwrap(),
        ],
    );

    assert!(
        output.status.success(),
        "a non-UTF-8 grant was not installed as named: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(granted.join("created.txt")).unwrap(),
        "written\n",
        "the command exited 0 without writing into the granted directory"
    );
}

#[test]
fn malformed_arguments_do_not_run_the_command() {
    let marker = scratch().path().join("should-not-exist");

    let output = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"))
        .args([
            sandbx_core::HELPER_FLAG,
            &std::process::id().to_string(),
            "--not-a-flag",
            "--",
            "/bin/touch",
            marker.to_str().unwrap(),
        ])
        .output()
        .expect("helper should start");

    assert!(!output.status.success());
    assert!(
        !marker.exists(),
        "helper ran the command despite refusing its arguments"
    );
}

/// The stage refuses unless the pid it was told to expect is still its parent;
/// `confirm_parent` has why, and why it reads `/proc/self/stat`.
#[test]
fn the_inner_stage_refuses_a_foreign_supervisor() {
    // Bound, not a temporary: `tempdir().path()` drops the directory at the end of the
    // statement, leaving `!marker.exists()` below asserting nothing.
    let dir = scratch();
    let marker = dir.path().join("should-not-exist");

    let output = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"))
        .args([
            sandbx_core::HELPER_INNER_FLAG,
            "1",
            "--",
            "/bin/touch",
            marker.to_str().unwrap(),
        ])
        .output()
        .expect("helper should start");

    assert!(
        !output.status.success(),
        "the inner stage ran without a supervisor watching it"
    );
    assert!(
        !marker.exists(),
        "the inner stage ran the command despite having no supervisor"
    );
    // Named in the refusal, so this cannot pass because the pid token was rejected as an
    // unrecognised flag instead.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("is gone"),
        "the refusal must say the supervisor is the reason, got: {stderr}"
    );
}

/// Stage 1 holds its own parent to the same check, so a harness gone before the parent
/// death signal was armed leaves no command running (#540). Pid 1 is never the test's own.
#[test]
fn the_outer_stage_refuses_a_foreign_harness() {
    let dir = scratch();
    let marker = dir.path().join("should-not-exist");

    let output = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"))
        .args([
            sandbx_core::HELPER_FLAG,
            "1",
            "--",
            "/bin/touch",
            marker.to_str().unwrap(),
        ])
        .output()
        .expect("helper should start");

    assert!(
        !output.status.success(),
        "the outer stage ran without the harness watching it"
    );
    assert!(
        !marker.exists(),
        "the outer stage ran the command despite having no harness"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("is gone"),
        "the refusal must say the harness is the reason, got: {stderr}"
    );
}

/// The only test reaching this check: every other path arrives at `exec_inner` already
/// narrowed. Reaching it needs the liveness check, so the harness spawns the helper
/// directly and names itself the supervisor; the policy grants everything `/bin/touch`
/// needs, or the exec would be denied and this would stay green for the wrong reason.
#[test]
fn the_inner_stage_refuses_an_unnarrowed_environment() {
    // Bound, not a temporary: `tempdir().path()` drops the directory at the end of the
    // statement, leaving `!marker.exists()` below asserting nothing.
    let dir = scratch();
    let marker = dir.path().join("should-not-exist");

    // Nothing in the environment allowlist, so the planted variable is outside it — as is
    // every variable cargo handed this process.
    let policy = runtime_paths(SandboxPolicy::default()).allow_write(vetted(dir.path()));
    let args = [marker.to_str().unwrap().to_string()];

    let output = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"))
        .arg(sandbx_core::HELPER_INNER_FLAG)
        .arg(process::id().to_string())
        .args(HelperArgs::encode(&policy, "/bin/touch", &args, None))
        .env("SANDBX_SHOULD_NOT_SURVIVE", "leaked-abc123")
        .output()
        .expect("helper should start");

    assert!(
        !output.status.success(),
        "the inner stage ran with an environment the policy never named"
    );
    assert!(
        !marker.exists(),
        "the inner stage ran the command despite a leaked environment"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    // Named in the refusal, so this cannot pass because the supervisor check or the
    // decode rejected something first.
    assert!(
        stderr.contains("environment"),
        "the refusal must say the environment is the reason, got: {stderr}"
    );
    // And not named: naming the variable would walk back what the audit trail already
    // refuses to record.
    assert!(
        !stderr.contains("SANDBX_SHOULD_NOT_SURVIVE"),
        "the refusal must not name the variable it found, got: {stderr}"
    );
}

/// A property of the host, so it is asserted on its own: Ubuntu 24.04+ and GitHub's runners
/// set `kernel.apparmor_restrict_unprivileged_userns`, which strips capabilities a box
/// without AppArmor grants in a fresh user namespace. A probe binary, not an in-process
/// `unshare`, which would strip the harness's own namespaces for every test after it.
#[test]
fn unprivileged_pid_namespace_is_available() {
    #[allow(clippy::disallowed_methods)]
    let output = Command::new(env!("CARGO_BIN_EXE_sandbx-pidns-probe"))
        .output()
        .expect("probe should start");

    assert!(
        output.status.success(),
        "this host cannot create an unprivileged PID namespace\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("CHILD PID 1"),
        "the child of an unsharing process must be pid 1 of the new namespace, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// Everything about process lifetime rests on this: a process cannot leave the PID
/// namespace it was born into, and `unshare`/`setns` are denied, so killing PID 1 makes
/// the kernel reap the rest unconditionally — where a process group is advisory. PID 1 is
/// sandbx's own init, so the command cannot shed what kills it.
#[test]
fn the_command_runs_under_its_namespaces_own_init() {
    let policy = runtime_paths(SandboxPolicy::default());
    let output = run(&policy, "/bin/sh", &["-c", "echo $$ $PPID"]);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "2 1",
        "the command must be the first child of a new namespace's init, not its init"
    );
}

/// One Landlock domain would let the command read the init's `environ`; non-dumpable refuses.
#[test]
fn the_command_cannot_reach_into_its_init() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));
    // The shell reads the init's host pid off `/proc/self/stat` itself, `$$` not being one;
    // reading its own `environ` is what shows the grant reaches `/proc` at all.
    let script = r#"read -r stat < /proc/self/stat; set -- ${stat##*) }
own=$(cat /proc/self/environ) && echo SELF-READ
init=$(cat "/proc/$2/environ") && echo INIT-READ || echo INIT-REFUSED"#;
    let output = run(&policy, "/bin/sh", &["-c", script]);

    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "SELF-READ\nINIT-REFUSED",
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Pid resolution is namespace-relative, so a host pid does not exist as far as the
/// command is concerned (without the namespace this succeeds, since the command runs as
/// the caller's uid). `kill -0` sends nothing — it only asks whether delivery is possible.
#[test]
fn the_command_cannot_signal_outside_its_namespace() {
    let policy = runtime_paths(SandboxPolicy::default());
    let ours = process::id();
    let output = run(&policy, "/bin/sh", &["-c", &format!("kill -0 {ours}")]);

    assert!(
        !output.status.success(),
        "the command reached a process outside its namespace (pid {ours})"
    );
}

/// Network denial comes from an empty network namespace, not from Landlock. A fresh
/// netns has only loopback, so reading the interface list needs no external network.
#[test]
fn network_is_denied_by_default() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));
    let output = run(&policy, "/bin/cat", &["/proc/self/net/dev"]);

    assert!(
        output.status.success(),
        "could not read the interface list: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let interfaces = String::from_utf8_lossy(&output.stdout);
    let named: Vec<&str> = interfaces
        .lines()
        .skip(2) // two header lines
        .filter_map(|l| l.split(':').next())
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();

    assert_eq!(
        named,
        vec!["lo"],
        "a sandbox denying network must see only loopback, found: {named:?}"
    );
}

/// Without it the denial above would pass on a sandbox with no network at all.
#[test]
fn allowed_network_keeps_host_interfaces() {
    let policy = runtime_paths(SandboxPolicy::default())
        .allow_read(vetted("/proc"))
        .allow_network();
    let output = run(&policy, "/bin/cat", &["/proc/self/net/dev"]);

    assert!(output.status.success());
    let interfaces = String::from_utf8_lossy(&output.stdout);
    assert!(
        interfaces.lines().skip(2).count() > 1,
        "granting network should leave the host interfaces visible, got: {interfaces}"
    );
}

/// `/proc/self/status` reports `Seccomp: 2` once a BPF filter is in force, which needs no
/// tool that attempts a blocked syscall.
#[test]
fn seccomp_filter_is_installed() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));
    let output = run(&policy, "/bin/cat", &["/proc/self/status"]);

    assert!(
        output.status.success(),
        "could not read process status: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status = String::from_utf8_lossy(&output.stdout);
    let mode = status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .map(str::trim);

    assert_eq!(
        mode,
        Some("2"),
        "expected seccomp filter mode (2); process reported {mode:?}"
    );
}

fn status_field<'a>(status: &'a str, name: &str) -> &'a str {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .map(str::trim)
        .unwrap_or_else(|| panic!("no {name} line in /proc/self/status"))
}

/// The four sets the helper can always clear, since shrinking them needs no capability —
/// hex bitmasks, each `0000000000000000` once dropped. `CapBnd` is absent; see
/// [`the_bounding_set_is_cleared_or_left_inherited`].
const ALWAYS_CLEARED: [&str; 4] = ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"];

/// `no_new_privs` is checked here too, off the same `/proc/self/status` read.
#[test]
fn capabilities_are_dropped() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));
    let output = run(&policy, "/bin/cat", &["/proc/self/status"]);

    assert!(
        output.status.success(),
        "could not read process status: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status = String::from_utf8_lossy(&output.stdout);
    for name in ALWAYS_CLEARED {
        assert_eq!(
            status_field(&status, name),
            "0000000000000000",
            "{name} was not fully dropped"
        );
    }
    assert_eq!(
        status_field(&status, "NoNewPrivs:"),
        "1",
        "no_new_privs was not set"
    );
}

/// Both paths enter a user namespace, since the PID namespace requires one whatever the
/// policy says, so this pins `CLONE_NEWNET` as the only thing the flag changes.
#[test]
fn capabilities_are_dropped_when_network_is_allowed() {
    let policy =
        runtime_paths(SandboxPolicy::default().allow_network()).allow_read(vetted("/proc"));
    let output = run(&policy, "/bin/cat", &["/proc/self/status"]);

    assert!(
        output.status.success(),
        "could not read process status: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status = String::from_utf8_lossy(&output.stdout);
    for name in ALWAYS_CLEARED {
        assert_eq!(
            status_field(&status, name),
            "0000000000000000",
            "{name} was not dropped on the network-allowed path"
        );
    }
}

/// Both branches assert: returning early on one would report `ok` without checking
/// anything. `caps::clear(Bounding)` issues one `PR_CAPBSET_DROP` per capability, so a
/// mid-loop `EPERM` leaves a partial drop, a different failure from the documented fallback.
#[test]
fn the_bounding_set_is_cleared_or_left_inherited() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));
    let output = run(&policy, "/bin/cat", &["/proc/self/status"]);

    assert!(
        output.status.success(),
        "could not read process status: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status = String::from_utf8_lossy(&output.stdout);
    let sandboxed = status_field(&status, "CapBnd:");

    if bounding_set_is_droppable() {
        assert_eq!(
            sandboxed, "0000000000000000",
            "CapBnd was not dropped although this kernel allows it"
        );
        return;
    }

    // This process is the helper's parent, so its bounding set is the one the helper
    // inherits.
    let host =
        fs::read_to_string("/proc/self/status").expect("could not read this process's own status");

    assert_eq!(
        sandboxed,
        status_field(&host, "CapBnd:"),
        "this kernel strips capabilities from an unprivileged userns, so CapBnd \
         should have been left exactly as inherited — a value differing from \
         the parent's means the drop partly succeeded, which is neither the \
         enforced guarantee nor the documented fallback"
    );
}

#[test]
fn core_dumps_are_disabled() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted("/proc"));
    let output = run(&policy, "/bin/cat", &["/proc/self/limits"]);

    assert!(
        output.status.success(),
        "could not read process limits: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let limits = String::from_utf8_lossy(&output.stdout);
    let line = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .expect("no core file size line in /proc/self/limits");
    let mut fields = line.split_whitespace();
    let soft = fields.nth(4).expect("no soft limit field");
    let hard = fields.next().expect("no hard limit field");

    assert_eq!(soft, "0", "soft RLIMIT_CORE was not zero");
    assert_eq!(hard, "0", "hard RLIMIT_CORE was not zero");
}

/// Landlock leaves *unhandled* access types unrestricted everywhere, so a ruleset that
/// never handles `Truncate` permits zeroing any file on the machine. Needs the probe: only
/// `truncate(2)` on a path exercises that right.
#[test]
fn truncate_on_read_only_grant_is_denied() {
    let dir = scratch();
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"original contents").unwrap();

    let probe = env!("CARGO_BIN_EXE_sandbx-truncate-probe");
    let policy = allow_probe(
        runtime_paths(SandboxPolicy::default()).allow_read(vetted(dir.path())),
        probe,
    );
    let output = run(&policy, probe, &[victim.to_str().unwrap()]);

    assert!(!output.status.success(), "truncated a read-only grant");
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "original contents",
        "file was truncated despite a read-only grant"
    );
}

#[test]
fn truncate_on_ungranted_path_is_denied() {
    let dir = scratch();
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"original contents").unwrap();

    // `dir` is not granted.
    let probe = env!("CARGO_BIN_EXE_sandbx-truncate-probe");
    let policy = allow_probe(runtime_paths(SandboxPolicy::default()), probe);
    let output = run(&policy, probe, &[victim.to_str().unwrap()]);

    assert!(!output.status.success(), "truncated an ungranted path");
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "original contents",
        "ungranted file was truncated"
    );
}

#[test]
fn truncate_on_write_grant_is_permitted() {
    let dir = scratch();
    let target = dir.path().join("scratch.txt");
    fs::write(&target, b"original contents").unwrap();

    let probe = env!("CARGO_BIN_EXE_sandbx-truncate-probe");
    let policy = allow_probe(
        runtime_paths(SandboxPolicy::default()).allow_write(vetted(dir.path())),
        probe,
    );
    let output = run(&policy, probe, &[target.to_str().unwrap()]);

    assert!(
        output.status.success(),
        "truncate was refused on a writable grant: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "");
}

/// The resolved spelling is the one both layers agree about; the link is refused, not
/// followed (#205). Vetting resolves, so a `SandboxPolicy` cannot carry the link at all —
/// the grant is forged onto argv instead, the only route left to it and the one the helper
/// polices. Its object is the target's, so the pin agrees and the readback is what refuses.
#[test]
fn a_symlinked_policy_root_is_refused_and_its_target_is_not() {
    let real = scratch();
    let staging = scratch();
    fs::write(real.path().join("s.txt"), b"target-side").unwrap();

    let link = staging.path().join("granted");
    unix_fs::symlink(real.path(), &link).unwrap();

    let target = real.path().canonicalize().unwrap();
    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted(&target));

    let readable = link.join("s.txt").to_str().unwrap().to_string();
    let mut forged = HelperArgs::encode(&policy, "/bin/cat", &[readable], None);
    let spelling = forged
        .iter_mut()
        .find(|arg| *arg == target.as_os_str())
        .expect("the granted path on the wire");
    *spelling = link.clone().into_os_string();

    let via_link = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"))
        .arg(sandbx_core::HELPER_FLAG)
        .arg(std::process::id().to_string())
        .args(&forged)
        .output()
        .expect("helper should start");
    let stderr = String::from_utf8_lossy(&via_link.stderr);

    assert!(
        !via_link.status.success(),
        "a grant naming a symlink was opened on its target: {stderr}"
    );
    // Named, so this cannot pass because the helper failed for some other reason.
    assert!(
        stderr.contains("opened as"),
        "the refusal is not the redirected grant: {stderr}"
    );
    let direct = run(
        &policy,
        "/bin/cat",
        &[target.join("s.txt").to_str().unwrap()],
    );

    assert!(
        direct.status.success(),
        "the resolved grant was refused too, so the refusal above proves nothing: {}",
        String::from_utf8_lossy(&direct.stderr)
    );

    let guard = sandbx_core::FsGuard::new(&policy);
    assert!(
        guard.check_read(&target.join("s.txt")).is_ok(),
        "FsGuard denies a path the kernel layer permits: the two layers disagree"
    );
}

/// The substitution #212 is about, end to end: one real directory renamed over another
/// between the vet and the open — no symlink or spelling change, so only the object the
/// grant carries can refuse it.
#[test]
fn a_grant_renamed_over_between_the_vet_and_the_open_is_refused() {
    let staging = scratch();
    let granted_at = staging.path().join("granted");
    let substitute = staging.path().join("substitute");
    fs::create_dir(&granted_at).unwrap();
    fs::create_dir(&substitute).unwrap();
    fs::write(granted_at.join("s.txt"), b"vetted-side").unwrap();
    fs::write(substitute.join("s.txt"), b"substituted").unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted(&granted_at));
    let readable = granted_at.join("s.txt");

    // The baseline first, while the grant still names what it was vetted as: without it the
    // refusal below would pass on a helper that refused this policy for any reason at all.
    let before = run(&policy, "/bin/cat", &[readable.to_str().unwrap()]);
    assert_eq!(
        String::from_utf8_lossy(&before.stdout),
        "vetted-side",
        "the vetted grant was refused, so the refusal below proves nothing: {}",
        String::from_utf8_lossy(&before.stderr)
    );

    fs::remove_dir_all(&granted_at).unwrap();
    fs::rename(&substitute, &granted_at).unwrap();

    let after = run(&policy, "/bin/cat", &[readable.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&after.stderr);

    assert!(
        !after.status.success(),
        "a substituted directory was granted under the vetted one's name: {}",
        String::from_utf8_lossy(&after.stdout)
    );
    // Named, so this cannot pass on a refusal the readback produced instead.
    assert!(
        stderr.contains("opened as object"),
        "the refusal is not the substituted object: {stderr}"
    );
}

/// The execute axis confers read at the kernel (`Axis::grants`); if `FsGuard` read only the
/// read and write axes, `bash` could `cat` a file the native `read` tool refuses.
#[test]
fn an_execute_grant_reads_the_same_in_both_layers() {
    let dir = scratch();
    let file = dir.path().join("data.txt");
    fs::write(&file, b"exec-axis-readable").unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read_execute(vetted(dir.path()));

    let output = run(&policy, "/bin/cat", &[file.to_str().unwrap()]);
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("exec-axis-readable"),
        "kernel layer denies a read on the execute axis: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let guard = sandbx_core::FsGuard::new(&policy);
    assert!(
        guard.check_read(&file).is_ok(),
        "FsGuard denies a read the kernel layer permits: the two layers disagree \
         on the execute axis"
    );
}

/// `SandboxPolicy::writable_paths` promises a write-only drop directory stays unreadable,
/// and `AccessFs::from_all` bundles `ReadFile`/`ReadDir` — the kernel side needs more than
/// `Execute` subtracted.
#[test]
fn a_write_grant_does_not_make_files_readable() {
    let dir = scratch();
    let secret = dir.path().join("dropped.txt");
    fs::write(&secret, b"WRITE-ONLY-SECRET").unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_write(vetted(dir.path()));

    let output = run(&policy, "/bin/cat", &[secret.to_str().unwrap()]);
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("WRITE-ONLY-SECRET"),
        "a write-only grant let the command read the file back"
    );

    let guard = sandbx_core::FsGuard::new(&policy);
    assert!(
        guard.check_read(&secret).is_err(),
        "FsGuard permits a read the kernel layer denies: the two layers disagree \
         on the write axis"
    );
}

/// `AccessFs::from_read` bundles `Execute` alongside `ReadFile`/`ReadDir`, so a read grant
/// mapped straight onto it carries execute.
#[test]
fn a_read_grant_does_not_make_files_executable() {
    let dir = scratch();
    let program = dir.path().join("true");
    fs::copy("/bin/true", &program).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted(dir.path()));
    let output = run(&policy, program.to_str().unwrap(), &[]);

    assert!(
        !output.status.success(),
        "a binary under an allow_read path was executed; the grant is wider than its name"
    );
}

/// Without it the denial above would pass on a sandbox that refused to execute anything.
#[test]
fn a_read_execute_grant_does_make_files_executable() {
    let dir = scratch();
    let program = dir.path().join("true");
    fs::copy("/bin/true", &program).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read_execute(vetted(dir.path()));
    let output = run(&policy, program.to_str().unwrap(), &[]);

    assert!(
        output.status.success(),
        "an explicit read+execute grant failed to run: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `from_all` also contains `Execute`, so a write grant mapped straight onto it would carry
/// execute with the read side fixed.
#[test]
fn a_write_grant_does_not_make_files_executable() {
    let dir = scratch();
    let program = dir.path().join("planted");

    let policy = runtime_paths(SandboxPolicy::default())
        .allow_read(vetted(dir.path()))
        .allow_write(vetted(dir.path()));

    // Plant it from inside the sandbox, the way an agent would.
    let plant = run(
        &policy,
        "/bin/sh",
        &[
            "-c",
            &format!(
                "cp /bin/true {} && chmod +x {}",
                program.display(),
                program.display()
            ),
        ],
    );
    assert!(
        plant.status.success(),
        "could not stage the test: {}",
        String::from_utf8_lossy(&plant.stderr)
    );

    let output = run(&policy, program.to_str().unwrap(), &[]);

    assert!(
        !output.status.success(),
        "a binary written into a writable path was then executed from it"
    );
}

/// A fresh user namespace reports the overflow `nobody` until a uid_map is written, while
/// the command still *acts* as the real uid on the host — a mismatch that `getuid()`-based
/// logic trips over. Both paths create a user namespace, since the PID namespace needs one
/// regardless of policy, so each is checked against the same two answers: the identity map
/// is best-effort, and where the platform refuses it the command runs as the overflow uid.
/// A third value must never appear.
#[test]
fn the_command_sees_a_consistent_real_uid() {
    // std exposes no getuid and nix's `user` feature is not worth pulling in for one test.
    let host_value = |args: &[&str]| {
        String::from_utf8(
            Command::new("/usr/bin/id")
                .args(args)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string()
    };
    let real = host_value(&["-u"]);
    let overflow = fs::read_to_string("/proc/sys/kernel/overflowuid")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "65534".to_string());

    for (label, policy) in [
        ("network-denied", SandboxPolicy::default()),
        ("network-allowed", SandboxPolicy::default().allow_network()),
    ] {
        let output = run(&runtime_paths(policy), "/usr/bin/id", &["-u"]);
        assert!(
            output.status.success(),
            "id did not run on the {label} path: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let seen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        assert!(
            seen == real || seen == overflow,
            "{label} path reported {seen:?}, expected the real uid ({real:?}) or \
             the overflow fallback ({overflow:?})"
        );
    }
}

/// `fork`/`exec` hands the environment over before Landlock or seccomp have any say, so no
/// path policy can express "not this" about a variable. `CARGO_MANIFEST_DIR` rather than a
/// planted one: `std::env::set_var` is `unsafe` on edition 2024.
#[test]
fn a_variable_the_policy_omits_never_reaches_it() {
    let policy = runtime_paths(SandboxPolicy::default());

    let output = run(&policy, "/usr/bin/env", &[]);

    assert!(
        output.status.success(),
        "env did not run: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let seen = String::from_utf8_lossy(&output.stdout);
    assert!(
        !seen.contains("CARGO_MANIFEST_DIR"),
        "a variable no policy granted reached the command: {seen}"
    );
}

/// Baseline: without it the denial above would pass on a helper that dropped the
/// environment wholesale and ignored the allowlist.
#[test]
fn a_granted_variable_reaches_it_with_its_value() {
    let expected = env::var("CARGO_MANIFEST_DIR").expect("cargo sets this for a test");
    let policy = runtime_paths(SandboxPolicy::default()).allow_env("CARGO_MANIFEST_DIR");

    let output = run(&policy, "/usr/bin/env", &[]);

    assert!(
        output.status.success(),
        "env did not run: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let seen = String::from_utf8_lossy(&output.stdout);
    assert!(
        seen.contains(&format!("CARGO_MANIFEST_DIR={expected}")),
        "a granted variable did not arrive with its value: {seen}"
    );
}

/// A second variable arriving alongside the one asked for means the clear is
/// filtering rather than clearing.
#[test]
fn granting_one_variable_passes_only_that_one() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_env("CARGO_MANIFEST_DIR");

    let output = run(&policy, "/usr/bin/env", &[]);

    let seen = String::from_utf8_lossy(&output.stdout);
    let names: Vec<&str> = seen
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();

    assert_eq!(
        names,
        ["CARGO_MANIFEST_DIR"],
        "the command's environment was not exactly the allowlist: {seen}"
    );
}

/// Three seams at once: `spawn::command` injects the pair, `HelperArgs` carries the hint,
/// and stage 2's inherited-environment check permits what the stage above put there.
#[test]
fn the_resolver_hint_reaches_the_command() {
    let policy = runtime_paths(SandboxPolicy::default()).hint_dns_over_tcp();

    let output = run(&policy, "/usr/bin/env", &[]);

    assert!(
        output.status.success(),
        "env did not run: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "RES_OPTIONS=use-vc",
        "the hint did not arrive as the only variable"
    );
}

/// Names sorted: `Command` holds its environment in a map, not in insertion order.
#[test]
fn a_hinted_policy_still_drops_everything_else() {
    let policy = runtime_paths(SandboxPolicy::default())
        .allow_env("CARGO_MANIFEST_DIR")
        .hint_dns_over_tcp();

    let output = run(&policy, "/usr/bin/env", &[]);

    let seen = String::from_utf8_lossy(&output.stdout);
    let mut names: Vec<&str> = seen
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();
    names.sort_unstable();

    assert_eq!(
        names,
        ["CARGO_MANIFEST_DIR", "RES_OPTIONS"],
        "the command's environment was not the allowlist plus the hint: {seen}"
    );
}

/// `spawn::command` applies the allowlist and *then* the imposed table. The value is
/// planted on the spawning command because values are read from the live environment: with
/// none to lose, swapping the two `envs` calls would pass either way.
#[test]
fn an_imposed_value_beats_an_allowlisted_one() {
    let policy = runtime_paths(SandboxPolicy::default())
        .allow_env("RES_OPTIONS")
        .hint_dns_over_tcp();

    let output = Command::new(env!("CARGO_BIN_EXE_sandbx-helper"))
        .arg(sandbx_core::HELPER_FLAG)
        .arg(std::process::id().to_string())
        .args(HelperArgs::encode(&policy, "/usr/bin/env", &[], None))
        .env("RES_OPTIONS", "attempts:9")
        .output()
        .expect("helper should start");

    assert!(
        output.status.success(),
        "env did not run: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "RES_OPTIONS=use-vc",
        "the harness's own value reached the command"
    );
}

/// Absent, not present and empty: a command branching on whether a variable is *set*
/// reads a blank value as "configured, to nothing".
#[test]
fn granting_what_the_harness_lacks_passes_nothing() {
    let policy = runtime_paths(SandboxPolicy::default()).allow_env("SANDBX_DEFINITELY_NOT_SET_98");

    let output = run(&policy, "/usr/bin/env", &[]);

    assert!(
        output.status.success(),
        "env did not run: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "",
        "an unset name produced an entry"
    );
}

fn digest_of(path: &Path) -> sandbx_core::Sha256Digest {
    let mut file = File::open(path).expect("the program should be readable");

    sandbx_core::Sha256Digest::of_file(&mut file).expect("hash")
}

/// Without this the refusal below would pass on a pin that refused everything.
#[test]
fn a_matching_pin_runs_the_program() {
    let dir = scratch();
    let program = dir.path().join("tool");
    fs::copy("/bin/true", &program).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read_execute(vetted(dir.path()));
    let output = run_pinned(
        &policy,
        program.to_str().unwrap(),
        &[],
        Some(digest_of(&program)),
    );

    assert!(
        output.status.success(),
        "a program that is its own pinned bytes was refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The path is granted, the bytes behind it are not the ones that were named, and Landlock
/// cannot tell the difference.
#[test]
fn a_binary_swapped_behind_its_pin_is_refused() {
    let dir = scratch();
    let program = dir.path().join("tool");
    fs::copy("/bin/true", &program).unwrap();
    let pinned = digest_of(&program);

    fs::copy("/bin/id", &program).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read_execute(vetted(dir.path()));
    let output = run_pinned(&policy, program.to_str().unwrap(), &[], Some(pinned));

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "the swapped binary ran: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).is_empty(),
        "the swapped binary produced output, so it ran before being refused"
    );
    // Both digests: that is what distinguishes changed bytes from a wrong pin.
    assert!(
        stderr.contains(&pinned.to_string()) && stderr.contains("is not the binary"),
        "the refusal did not name the digests: {stderr}"
    );
}

/// The pin runs `/proc/self/fd/N`, and a path rule has to be what bounds that — otherwise
/// pinning would be a way to execute a binary the policy only granted read on.
#[test]
fn a_pin_grants_no_execute_a_read_grant_withheld() {
    let dir = scratch();
    let program = dir.path().join("tool");
    fs::copy("/bin/true", &program).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read(vetted(dir.path()));
    let output = run_pinned(
        &policy,
        program.to_str().unwrap(),
        &[],
        Some(digest_of(&program)),
    );

    assert!(
        !output.status.success(),
        "a matching pin executed a binary the policy granted read on only"
    );
}

/// The interpreter re-opens the path sandbx exec'd, which names a close-on-exec descriptor
/// — so a pinned script would die as `cannot open /proc/self/fd/N`. The script is its own
/// pinned bytes and runs unpinned, so this is the script refusal, not a mismatch.
#[test]
fn a_pinned_script_is_refused_rather_than_exec_d() {
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch();
    let program = dir.path().join("script");
    fs::write(&program, "#!/bin/sh\necho SCRIPT_RAN\n").unwrap();
    fs::set_permissions(&program, Permissions::from_mode(0o755)).unwrap();

    let policy = runtime_paths(SandboxPolicy::default()).allow_read_execute(vetted(dir.path()));
    let refused = run_pinned(
        &policy,
        program.to_str().unwrap(),
        &[],
        Some(digest_of(&program)),
    );

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && !stderr.contains("/proc/self/fd"),
        "a pinned script was exec'd rather than refused: {stderr}"
    );
    assert!(
        stderr.contains("#! script"),
        "the refusal did not say the program is a script: {stderr}"
    );

    let ran = run(&policy, program.to_str().unwrap(), &[]);
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        "SCRIPT_RAN",
        "the script does not run unpinned either, so the refusal above proves nothing: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

/// A matching pin must change nothing the command can observe about itself, and `$0` is
/// the one thing exec'ing a descriptor would otherwise rewrite.
#[test]
fn a_pinned_program_keeps_the_name_it_was_given() {
    let policy = runtime_paths(SandboxPolicy::default());
    let output = run_pinned(
        &policy,
        "/bin/sh",
        &["-c", "echo $0"],
        Some(digest_of(Path::new("/bin/sh"))),
    );

    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "/bin/sh",
        "a pinned run saw a procfs path as its own name: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The wrapper shell opens fd 7 without `CLOEXEC`, the way a user's `exec 7<file` would, then
/// `exec`s its arguments, keeping the pid `confirm_parent` expects (#542).
#[test]
fn an_inherited_descriptor_is_closed_in_the_command() {
    const WRAPPER: &str = r#"exec 7</dev/null || exit 99; exec "$0" "$@""#;
    const PROBE: &str = "true <&7 && echo leaked || echo closed";

    let probe = |wrapped: &mut Command| {
        let output = wrapped.output().expect("the wrapper shell should start");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            format!(
                "status {:?}, stderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
        )
    };

    // Unsandboxed, so a shell that sets `CLOEXEC` on fd 7 fails here rather than passing below.
    let (control, detail) =
        probe(Command::new("/bin/sh").args(["-c", WRAPPER, "/bin/sh", "-c", PROBE]));
    assert_eq!(control, "leaked\n", "fd 7 never crossed the exec: {detail}");

    let policy = SandboxPolicy::default().allow_system_executables();
    let owned = ["-c".to_string(), PROBE.to_string()];
    let (sandboxed, detail) = probe(
        Command::new("/bin/sh")
            .args(["-c", WRAPPER])
            .arg(helper())
            .arg(sandbx_core::HELPER_FLAG)
            .arg(process::id().to_string())
            .args(HelperArgs::encode(&policy, "/bin/sh", &owned, None)),
    );
    assert_eq!(sandboxed, "closed\n", "{detail}");
}
