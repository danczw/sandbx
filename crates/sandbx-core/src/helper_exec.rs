//! Both stages of the re-exec, and the ordered syscall sequence that confines the command.
//!
//! Stage 1 ([`exec_sandboxed`]) makes the namespaces and hardens the state inherited across
//! `exec`; stage 2 ([`exec_inner`]) is PID 1 of the new PID namespace and starts the command
//! beneath it. [`apply`] sequences [`ruleset`](super::ruleset), [`seccomp`](super::seccomp)
//! and [`hardening`](super::hardening) in the order they have to happen in — one ordered
//! syscall sequence, so one module however long it grows: splitting it would put the ordering
//! requirement across a module boundary.
//!
//! What crosses the audit channel, and in what order; `report` marks a write to it:
//!
//! ```text
//! sandbx             stage 1, channel on fd 0        stage 2, PID 1
//! io::pipe() ──────► decode, harden
//!                    report degradations
//!                    spawn ────────────────────────► fd 0 ──► CLOEXEC duplicate
//!                      or report one refusal         /dev/null ──► fd 0
//!                    wait, no longer reporting       restrict, spawn the command
//!                                                      or report one refusal
//! read to EOF ◄───── relay the exit status ◄──────── drop the duplicate, reap
//! ```

use super::hardening::{
    bind_lifetime_to_parent, confirm_parent, prepare_supervisor, set_no_new_privs,
};
use super::ruleset::{
    FsRule, Requested, RequestedNet, enforcement_verdict, landlock_failed, open_grant, requested,
    with_scope,
};
use super::seccomp::deny_dangerous_syscalls;
use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::{env, fmt, io, process};

use crate::{HelperArgs, SandboxError};

/// Argument telling a helper stage that its stdin is the audit channel.
///
/// Opt-in, and not implied by [`HELPER_FLAG`](crate::HELPER_FLAG): without it a
/// hand-invoked helper would write records into whatever fd 0 happens to be — a terminal is
/// writable, so they appear as the command's own output, and a read-only pipe gives `EBADF`.
/// A degradation then goes unrecorded, the honest outcome with nowhere to record it.
///
/// Stage 1 passes it on to stage 2, both stages reporting their own refusals on it.
pub(crate) const AUDIT_STDIN_FLAG: &str = "--sandbx-audit-stdin";

/// Write already-encoded records to the parent, on the pipe it put in our stdin slot.
///
/// Every failure is swallowed: a lost record, not a reason to refuse a command the parent
/// has already been told is running — a refusal included, the parent still having the
/// relayed exit status.
///
/// The stdin slot because it is the only descriptor std can hand a child without `unsafe`,
/// which this crate forbids; `try_clone_to_owned` makes the inherited fd writable, `Stdin`
/// being a reader over a descriptor opened for writing. See
/// `context/adr-0008-helper-audit-over-stdin.md`.
fn report(records: &str) {
    use std::io::Write;
    use std::os::fd::AsFd;

    if records.is_empty() {
        return;
    }

    let Ok(channel) = io::stdin().as_fd().try_clone_to_owned() else {
        return;
    };

    // One `write_all` for the whole batch: a short write would split a record across
    // two, and the parent skips a line it cannot parse.
    let _ = File::from(channel).write_all(records.as_bytes());
}

/// Narrow this process into the supervisor and start the stage below it, or say why it
/// could not.
///
/// One region, so one site reports every refusal of stage 1's (#160). Both edges are load
/// bearing: stage 2 does not exist anywhere inside here, so at most one refusal reaches the
/// channel, and every refusal inside here is a
/// [`HelperRefusal`](crate::HelperRefusal), so nothing it returns is dropped unreported.
fn start_inner_stage(
    harness: &OsStr,
    exe: PathBuf,
    argv: &[OsString],
    audit_on_stdin: bool,
) -> Result<Child, SandboxError> {
    // First, for the window `bind_lifetime_to_parent` describes; inside the region that
    // reports, so a harness found gone is a refusal on the trail and not an exit 1.
    bind_lifetime_to_parent()?;
    confirm_parent(harness)?;

    // Decoded for this stage's own use: the unshare flags depend on whether the policy
    // grants network. The argv is passed on verbatim — a re-encode would be a second chance
    // for the policy to drift on its way to the stage that enforces it.
    let request = HelperArgs::decode(argv)?;

    let degraded = prepare_supervisor(&request.policy)?;

    // Before the spawn below, so this stage's records reach the channel ahead of anything
    // the stage below reports. Nothing is read back: a best-effort record must not fail a
    // run that is otherwise fine.
    if audit_on_stdin {
        report(&crate::degradation::encode(&degraded));
    }

    // `spawn::command` narrows the environment: a no-op under sandbx, which narrowed ours,
    // and load-bearing for a helper invoked directly.
    let mut inner = crate::spawn::command(exe, &request.policy);
    inner
        .arg(crate::HELPER_INNER_FLAG)
        // So the inner stage can confirm we are still here before it hands control
        // to the command. Host numbering, which is what it reads back from `/proc`.
        .arg(process::id().to_string());

    // Handed down rather than nulled here: a command that could not be `exec`ed is a fact
    // only the stage below has, so taking fd 0 away is its job — see `claim_audit_channel`.
    // Without the flag stdin stays inherited, which a hand-invoked `sandbx-helper` needs
    // for a command that reads its own input.
    if audit_on_stdin {
        inner.arg(AUDIT_STDIN_FLAG);
    }

    inner.args(argv);

    // Not `SpawnFailed`, which the channel does not admit: two callers return it, so it
    // names no single decider.
    inner
        .spawn()
        .map_err(|source| SandboxError::InnerStageFailed {
            detail: "could not start the inner sandbox stage",
            source,
        })
}

/// Supervise a sandboxed command: build the namespaces, then run the inner stage
/// inside them.
///
/// Stage 1 of two. The second re-exec exists for one reason: `unshare(CLONE_NEWPID)` does
/// not move the caller into the new PID namespace, only its children, so the *next* process
/// is PID 1 of it. Letting `Command::spawn` do that forking keeps every call here safe —
/// `fork` would mean `unsafe` and an async-signal-safety hazard in the `fork`/`exec` window
/// — so `unsafe_code = "forbid"` still holds.
///
/// Must run in a freshly executed helper process, never inside sandbx: the namespaces and
/// the capability drops are irreversible for this process, so doing them in sandbx would
/// cage the harness itself.
///
/// On success this never returns: it exits with whatever the command exited with. Any
/// return is an error, and the caller must exit non-zero rather than fall through to
/// running the command unrestricted.
pub(crate) fn exec_sandboxed(argv: &[OsString]) -> Result<Infallible, SandboxError> {
    // The harness's pid, positional ahead of the policy as the supervisor's is in
    // `exec_inner`, and for the same reason.
    let (harness, argv) = argv.split_first().ok_or(SandboxError::BadHelperArgs {
        detail: "helper mode without a parent pid",
    })?;

    // Split off before `decode`, which refuses a flag it does not recognise. Not part of
    // the policy grammar, for the reason the pid above is not: it describes how to report,
    // not what the command may do.
    let (audit_on_stdin, argv) = match argv.split_first() {
        Some((flag, rest)) if flag == AUDIT_STDIN_FLAG => (true, rest),
        _ => (false, argv),
    };

    // Outside the region that reports: its `spawn_failed` is a label the channel does not
    // admit. `/proc/self/exe` unresolved, so the child execs the image it inherited rather
    // than a second lookup of the name.
    let exe = crate::command::self_exe()?;

    let started = start_inner_stage(harness, exe, argv, audit_on_stdin);

    // Without this the trail cannot tell a refusal from a command that ran and exited 1:
    // this stage exits non-zero and the parent has only that status (#160).
    if let (true, Err(error)) = (audit_on_stdin, &started)
        && let Some(refusal) = error.refusal()
    {
        report(&crate::degradation::encode_refusal(refusal));
    }

    let mut child = started?;

    // Off the channel: stage 2 exists by now and may have reported its own, more specific
    // refusal, and the parent's last record wins — so a record here would displace it.
    let status = child.wait().map_err(|source| SandboxError::SpawnFailed {
        detail: "could not wait for the sandboxed command",
        source,
    })?;

    relay(status)
}

/// Exit the way the inner stage exited.
///
/// The caller reads this process's status as the command's. A signalled command arrives as
/// `128 + n` already, from an init; what is re-raised is the inner stage's own death, mostly
/// the kill chain's `SIGKILL`. A raise of `SIGPIPE`, `SIGSEGV` or `SIGBUS` returns instead —
/// Rust's runtime ignores or handles them, and resetting needs `sigaction`, which is `unsafe`
/// — so those fall back to the numbered form.
fn relay(status: ExitStatus) -> Result<Infallible, SandboxError> {
    use std::os::unix::process::ExitStatusExt;

    if status.code().is_none()
        && let Some(signal) = status.signal()
        && let Ok(signal) = nix::sys::signal::Signal::try_from(signal)
    {
        let _ = nix::sys::signal::raise(signal);
    }

    process::exit(exit_code(&status))
}

/// Translate a child's fate into an exit code, the way a shell does.
///
/// A command the sandbox killed dies by signal and has no exit code of its own; reporting 0
/// there would say "succeeded" about a process seccomp shot. A status that is neither is
/// refused with 1 rather than given an invented success. Lives beside `relay`, so
/// `sandbx-cli` reports the same number without deriving it again.
pub fn exit_code(status: &ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;

    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(1)
}

/// Apply a policy to *this* process, then run the requested command as its child.
///
/// Stage 2 of two, the first child of [`exec_sandboxed`] and therefore PID 1 of the PID
/// namespace it created, which it stays: the command is its child and never the init. Every
/// restriction `apply` installs is irreversible and inherited across `fork` and `exec`, which
/// is what makes it stick to the command; non-dumpable is this process's alone. Single-threaded,
/// and must stay so — the parent death signal that ends this process is per thread.
///
/// The command cannot be the init because it runs arbitrary code: `setsid` leaves the group
/// the kill reaches, an `exec` from a second thread drops the death signal (#272), and the
/// kernel clears it on a secure `exec`. Hence the shape of bubblewrap's `do_init`: never
/// `setsid`, never `exec`, reap orphans until the command exits, then exit as it did. The
/// command is the one that leaves, into a group of its own.
///
/// On success this never returns: it exits as the command did. Any return is an error, and
/// the caller must exit non-zero rather than fall through to running the command
/// unrestricted.
pub(crate) fn exec_inner(argv: &[OsString]) -> Result<Infallible, SandboxError> {
    // A positional token ahead of the policy, not part of it: `HelperArgs` describes what
    // the command may do, this who is watching. Apart, the policy grammar and its
    // round-trip stay untouched and a caller reaching `exec_inner` directly cannot pass a
    // policy that smuggles one in.
    let (supervisor, argv) = argv.split_first().ok_or(SandboxError::BadHelperArgs {
        detail: "inner helper mode without a supervisor pid",
    })?;

    // Split off for the reason the pid above is, and in the order stage 1 wrote them.
    let (audit_on_stdin, argv) = match argv.split_first() {
        Some((flag, rest)) if flag == AUDIT_STDIN_FLAG => (true, rest),
        _ => (false, argv),
    };

    // Early, so every refusal below is reportable, and before `apply`, so no filter it
    // installs can be what refuses the `dup` or `/dev/null`. Unreportable above here: a
    // missing supervisor pid, and this call's own failure.
    let mut channel = match audit_on_stdin {
        true => Some(claim_audit_channel()?),
        false => None,
    };

    let keep = channel.as_ref().map(AsRawFd::as_raw_fd);
    let refusal = match restrict_and_spawn(supervisor, argv, keep) {
        Ok(command) => {
            // The command is running, so nothing is left to report on it.
            drop(channel);
            reap_until(command)
        }
        Err(refusal) => refusal,
    };

    // So the trail can tell a refusal from a command that exited 1; swallowed, as in `report`.
    if let (Some(channel), Some(reported)) = (&mut channel, refusal.refusal()) {
        use std::io::Write;

        let _ = channel.write_all(crate::degradation::encode_refusal(reported).as_bytes());
    }

    Err(refusal)
}

/// Restrict this process and start the command below it, or say why it could not.
///
/// The channel is claimed before this is called; nothing here may claim it again. `channel`
/// is its descriptor, present exactly when the audit flag was, which every
/// [`SandboxedCommand`](crate::SandboxedCommand) argv carries and a hand-invoked helper does not.
fn restrict_and_spawn(
    supervisor: &OsStr,
    argv: &[OsString],
    channel: Option<RawFd>,
) -> Result<nix::unistd::Pid, SandboxError> {
    let request = HelperArgs::decode(argv)?;

    bind_lifetime_to_parent()?;
    confirm_parent(supervisor)?;

    // A check, not a re-narrowing: `spawn::command` narrows by construction, so clearing
    // again would leave `environ` identical and say nothing. A caller reaching this stage
    // directly (`HELPER_INNER_FLAG` is no trust boundary) arrives with a full environment
    // and is refused here rather than narrowed. Not folded into `confirm_parent`, a
    // liveness check and no trust boundary either.
    //
    // An error and not an `assert!`: a helper run must end by running the command or by
    // reporting why not, and a panic does neither. The message names no variable, for the
    // reason `records_how_many_variables_passed_not_which` gives.
    //
    // `permits_env` and not `allowed_env`: it also admits what the policy imposes, which
    // `spawn::command` adds too, so an imposed variable cannot refuse the run.
    if env::vars_os().any(|(name, _)| !request.policy.permits_env(&name)) {
        return Err(SandboxError::ProcessHardening {
            detail: "the inner stage inherited a variable the policy does not permit; \
                     an earlier stage did not narrow the environment"
                .to_string(),
        });
    }

    // Before `apply` and the pin's open, which hold descriptors this would close, and before
    // a ruleset that may grant no `/proc` to list them through.
    close_inherited_descriptors(channel)?;

    apply(&request.policy)?;

    // After `apply`, so the descriptor is provably one the policy authorizes: opening first
    // would hash a file no grant covers and report a mismatch where the honest answer is a
    // denied read.
    let image = request
        .pin
        .map(|expected| crate::sha256_digest::open_verified(&request.program, expected))
        .transpose()?;

    use std::os::unix::process::CommandExt;
    // The descriptor that was hashed, named so the kernel opens that same inode; the handle
    // outlives the spawn below, whose child resolves the name before its `exec` closes it.
    let program = image.as_ref().map(crate::sha256_digest::fd_path);
    let program = program.as_deref().unwrap_or(request.program.as_ref());

    let mut command = crate::spawn::command(program, &request.policy);
    // Unconditional, so a matching pin changes nothing the command can observe: without it
    // `$0` would be the procfs path, which `ps` and a multi-call binary both read.
    command.arg0(&request.program);
    command.args(&request.args);
    // A group made inside the namespace: `kill(0, …)` resolves to the caller's group with no
    // namespace check, and the inherited one holds stage 1, untimed sandbx itself (#541). This
    // process stays behind in it, which is what lets `kill_group` reach the namespace. Not for
    // a hand-invoked helper, whose command keeps stdin and would stop on `SIGTTIN` reading a
    // terminal from a background group; the signal scope in `apply` is its only wall.
    if channel.is_some() {
        command.process_group(0);
    }

    // Before the command exists, which shares this process's Landlock domain and so could reach
    // its `/proc/<pid>/mem`. Holds because this process never `exec`s, which resets the flag.
    nix::sys::prctl::set_dumpable(false).map_err(|errno| SandboxError::ProcessHardening {
        detail: format!("could not make the namespace's init non-dumpable: {errno}"),
    })?;

    // Spawned, not `exec`ed: the kill chain ends this process, and a command can leave the group
    // and shed a parent death signal, which is per thread, by `exec`ing from a fresh one.
    command
        .spawn()
        .map(|child| nix::unistd::Pid::from_raw(child.id().cast_signed()))
        .map_err(|source| SandboxError::ExecFailed { source })
}

/// Reap every child until the command exits, then exit as it did.
///
/// This process is the namespace's init, so orphans reparent here and are reaped as they
/// come; exiting is what makes the kernel kill whatever is left. A signalled command comes
/// out as `128 + n`: the kernel discards a signal an init raises at itself.
fn reap_until(command: nix::unistd::Pid) -> ! {
    use nix::sys::wait::{WaitStatus, wait};
    use std::os::unix::process::ExitStatusExt;

    let status = loop {
        match wait() {
            Ok(WaitStatus::Exited(pid, code)) if pid == command => {
                break ExitStatus::from_raw((code & 0xff) << 8);
            }
            Ok(WaitStatus::Signaled(pid, signal, _)) if pid == command => {
                break ExitStatus::from_raw(signal as i32);
            }
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            // No child left to wait for is no command left to report on: exit, which takes
            // the namespace down with it.
            Err(_) => break ExitStatus::from_raw(1 << 8),
        }
    };

    process::exit(exit_code(&status))
}

/// Take the audit channel out of the stdin slot, leaving the command a null one.
///
/// The duplicate is `F_DUPFD_CLOEXEC`, so a successful `exec` closes it and the command
/// inherits `/dev/null`. Both halves matter: a command holding the write end could forge
/// records, or hold the channel open and leave the parent waiting on an EOF that never
/// comes. One half each: `the_command_cannot_write_the_audit_channel` pins the slot,
/// `the_command_inherits_no_other_end_of_the_channel` the duplicate. With the slot left
/// alone, the first finds the command's `printf` on the trail as a `degraded` record.
///
/// Stage 1's own fd 0 stays the channel on purpose: nulling it too would leave that test
/// passing with this barrier gone (`context/adr-0008-helper-audit-over-stdin.md`).
///
/// Fails closed — starting the command with the channel still on fd 0 is the worse outcome.
fn claim_audit_channel() -> Result<File, SandboxError> {
    use std::os::fd::AsFd;

    let refused = |step: &str, source: &dyn fmt::Display| SandboxError::ProcessHardening {
        detail: format!("{step}: {source}"),
    };

    let channel = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|source| refused("could not take the audit channel off stdin", &source))?;

    let null = File::open("/dev/null")
        .map_err(|source| refused("could not open /dev/null for the command", &source))?;

    nix::unistd::dup2_stdin(&null)
        .map_err(|source| refused("could not put /dev/null in the stdin slot", &source))?;

    Ok(File::from(channel))
}

/// Close every descriptor above stderr except `keep`, so the command inherits only fds 0-2
/// (#542). `std` spawns pass on whatever lacks `CLOEXEC`, which includes anything sandbx's own
/// parent left open, and Landlock never checks a descriptor already open.
///
/// `nix::unistd::close` on a raw number, not `close_range`: neither nix nor rustix wraps it,
/// and `libc`'s is `unsafe`. Sound only because no Rust handle owns what it closes: dispatch
/// runs first in `main`, and the one descriptor this stage opened is `keep`. Fails closed: an
/// fd table it cannot list is one it cannot clear.
fn close_inherited_descriptors(keep: Option<RawFd>) -> Result<(), SandboxError> {
    let unlisted = |source: io::Error| SandboxError::ProcessHardening {
        detail: format!("could not list the descriptors to close before the command: {source}"),
    };

    // Collected before closing: the listing holds a descriptor of its own, which shows up in
    // it and is gone by the loop below.
    let open: Vec<RawFd> = fs::read_dir("/proc/self/fd")
        .map_err(unlisted)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(unlisted)?
        .iter()
        .filter_map(|name| name.to_str()?.parse().ok())
        .collect();

    // Results ignored: Linux releases the descriptor whatever `close` returns, and `EBADF`
    // is the listing's own.
    for fd in open.into_iter().filter(|&fd| fd > 2 && Some(fd) != keep) {
        let _ = nix::unistd::close(fd);
    }

    Ok(())
}

/// Install the seccomp filter and the Landlock ruleset on this process; the namespaces and
/// capability drops are already inherited from [`prepare_supervisor`].
///
/// `pub(super)` with no caller outside this module: `hardening`, `ruleset::compat`,
/// `ruleset::requested` and `ruleset::rights` link to it from their docs, and narrowing it
/// breaks those links.
pub(super) fn apply(policy: &crate::SandboxPolicy) -> Result<(), SandboxError> {
    use landlock::{
        CompatLevel, Compatible, NetPort, PathBeneath, Ruleset, RulesetAttr, RulesetCreatedAttr,
    };

    // Ahead of either install, which needs it without `CAP_SYS_ADMIN` and sets it itself: this
    // call is the refusal, see `set_no_new_privs`.
    set_no_new_privs()?;

    deny_dangerous_syscalls(policy)?;

    // One ABI, hard-required in full, so everything handled is enforced and
    // `enforcement_verdict` can refuse a partial result. The negotiation happens inside
    // `requested`, so no ABI is in scope here and the handled set cannot come from a
    // different one than the rules. Destructured for the reason `Requested` gives.
    let Requested {
        handled,
        rules,
        net,
        scoped,
    } = requested(policy)?;

    // Landlock splits `handle_access`, which must precede `create`, from `add_rule`, which
    // must follow it. Decided once so both uses below are gated on the same `Option` and no
    // path installs a port rule without handling the axis.
    let (net_axis, net_ports) = match net {
        RequestedNet::Unhandled => (None, &[][..]),
        RequestedNet::Ports {
            handled,
            granted,
            ports,
        } => (Some((handled, granted)), ports),
    };

    let mut builder = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(handled)
        .map_err(landlock_failed)?;

    if let Some((handled, _)) = net_axis {
        builder = builder.handle_access(handled).map_err(landlock_failed)?;
    }

    builder = with_scope(builder, scoped).map_err(landlock_failed)?;

    let mut ruleset = builder.create().map_err(landlock_failed)?;

    // `Requested` decides what to install; this loop only opens the paths. The axis is for
    // the tests that assert the mapping — the kernel is told the rights and nothing else.
    for FsRule { target, rights, .. } in rules {
        let fd = open_grant(&target)?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rights))
            .map_err(landlock_failed)?;
    }

    // Under the `HardRequirement` set above, a port rule carrying a right the ruleset does
    // not handle is an error rather than a right the kernel quietly drops.
    if let Some((_, granted)) = net_axis {
        for port in net_ports {
            ruleset = ruleset
                .add_rule(NetPort::new(*port, granted))
                .map_err(landlock_failed)?;
        }
    }

    let status = ruleset.restrict_self().map_err(landlock_failed)?;

    enforcement_verdict(status.ruleset)?;

    Ok(())
}

#[cfg(test)]
#[path = "helper_exec_tests.rs"]
mod tests;
