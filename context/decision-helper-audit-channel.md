# The helper: its audit channel, and the one entry point it pins

## The audit channel

Why what the helper learns and sandbx cannot see — a degradation, and a command
that could not be `exec`ed — crosses back as bytes in the **stdin slot** rather
than being logged where it is found (#95, #96).

### The problem

`AuditEvent::Degraded` has two sources, both in `helper_hardening.rs`:
`PR_CAPBSET_DROP` refused, and the uid/gid map unwritten. Both run in helper
**stage 1**, a re-exec'd child of sandbx.

That process installs no `tracing` subscriber. `sandbx_logging::init()` is
called inside the `with_helper_dispatch` closure, which runs only for an
ordinary invocation; the helper routes into `exec_sandboxed` and never returns.
`tracing` drops an event with no subscriber silently and at every level, so a
record emitted there reaches nobody.

The placement is not an oversight; it is load-bearing. Stage 1's stdout and
stderr are pipes sandbx captures and replays verbatim, and the command inherits
them from stage 2. A subscriber in the helper would write sandbx's own audit
records into the output of the command being sandboxed.

So a record at `INFO` still needs somewhere to land (#89, #95). On Ubuntu 24.04+
hosts, where AppArmor's `restrict_unprivileged_userns` makes the bounding-set
drop fail by default, `SECURITY.md` promises the operator that signal.

### Why not a descriptor of its own

An inherited fd at a number passed in argv is not reachable here:
`unsafe_code = "forbid"` is workspace-wide (`Cargo.toml`), and adopting a raw fd
child-side needs `OwnedFd::from_raw_fd` or `BorrowedFd::borrow_raw`, both
`unsafe`.

Checked by experiment rather than assumed. A non-CLOEXEC fd *does* survive
`Command::spawn` and the following `exec`, and `nix::fcntl(F_SETFD)` can clear
CLOEXEC safely on the parent side — so the kernel half works. It is the safe
*adoption* that does not exist. The only descriptors `std` hands a child without
`unsafe` are 0, 1 and 2. The inner stage also closes every descriptor above 2
but its own duplicate of the channel (#542), so a second one would need the same
exemption.

Reporting in-band through the existing protocol is also unavailable.
`HelperArgs` is argv, which is one-directional, and stage 1's exit status is the
*command's*, relayed faithfully by `helper::relay`; spending it on a hardening
note would misreport what the command did.

A subscriber in the helper is the thing the current placement exists to
prevent.

That leaves fd 0. 1 and 2 are the command's output.

### The shape

```
sandbx                      stage 1                 stage 2 / command
------                      -------                 -----------------
io::pipe() ──┐
             └─ write ──►   stdin (fd 0)
                            │ capability_bounding_set\tleft as inherited: EPERM
                            │ decode, harden ─┬─ ok
             bad_helper_args\t  ◄─────────────┘ no: refused
                            ├─ drops its handle
                            └─ spawns ──────────► fd 0 ─► CLOEXEC duplicate
                                                 /dev/null ─► fd 0
                                                 restrict, exec ─┬─ ok: closed
reads to EOF                     namespace_setup_failed\t  ◄─────┘ no: refused
  └─ AuditEvent::degraded(..).emit()
  └─ AuditEvent::exited(..) | ::failed(..)
```

`helper_hardening.rs` returns `Vec<Degraded>` instead of emitting;
`degradation.rs` owns the format and both ends; `exec_sandboxed` writes its
degradations or its one refusal and `exec_inner` writes its one refusal;
`sandboxed_command.rs` reads, decodes and emits.

**Stage 2 reports any refusal, not only a failed `exec`** (#157). It can also refuse
a Landlock ruleset the kernel will not take, a seccomp filter that will not install, a
supervisor already gone, an environment an earlier stage did not narrow — and each of
those exits non-zero, which stage 1 relays on the command's behalf. So the record is
`SandboxError::label` and the trail says `failed reason=<label>`; `exec_failed` is one
member of that set rather than the only thing the channel can carry. The set lives on
`SandboxError`, which owns it because `label` reads the exhaustive match a new
variant has to pass through. The claim on fd 0 sits at the top of `exec_inner`
for this: a refusal is only reportable from a point where the channel is
already in hand.

**Stage 1 reports its own refusals too** (#160), the same gap one stage up: it
exits non-zero, and the parent would otherwise have only that status, so a
malformed argv or a kernel that will not unshare would read as `exited code=1`.

The *region* that reports is what the design is in. `start_inner_stage` holds
everything stage 1 does up to and including the spawn, and only its `Err` is written.
Both edges of that region are load bearing:

- Below it, `child.wait()` failing is not reported. Stage 2 exists by then and may
  have written its own, more specific refusal, and the parent's *last* record wins —
  so a record here would displace it. That is also what keeps the count bounded: each
  stage reports only from above the next stage's existence, so one refusal crosses
  however many stages write, and `RECORD_LIMIT` stays at the steps plus one.
- Above it, `self_exe` is probed in `exec_sandboxed` rather than inside. Its refusal
  is `spawn_failed`, which the channel does not admit; keeping it outside means every
  label the write site can produce is one the reader takes, so the writer and the
  reader agree without a second check at the write. The variant is shared with sandbx
  (`sandboxed_command.rs`), so relabelling it there was not an option.

`inner_stage_failed` is what lets the spawn sit *inside* the region. Stage 1 failing
to start stage 2 would otherwise be `spawn_failed` too, and that label names no single
decider — sandbx returns it about a helper, and stage 1 about its own wait. A channel
record outranks the exit status, so one label for two deciders would let a line claim
a helper that failed to start when one did.

**sandbx emits, not the helper.** One subscriber in the process tree, one timestamp
source, one format, and no `tracing-subscriber` dependency in the helper.

**`--sandbx-audit-stdin` makes it opt-in.** Positional and split off before
`HelperArgs::decode`, which refuses flags it does not recognise — the same
treatment the supervisor pid gets in `exec_inner`, and for the same reason: it
describes how to report, not what the command may do. Without the flag a helper run
by hand writes audit text into whatever fd 0 happens to be — a terminal is
writable, so the records would look like the command's own output, and a read-only
pipe gives `EBADF`. `SandboxedCommand` always passes it because it always sets the
pipe up. Stage 1 hands the flag down to stage 2, which reports on the same
channel.

**Stage 2 claiming fd 0 is the security line.** Stage 1 starts nothing but stage
2, but stage 2 starts the sandboxed command, and an inherited write end would let
it forge records on sandbx's audit trail — or hold the pipe open and leave sandbx
waiting on an EOF that never comes. So before `apply`, where no filter it is
about to install can be what refuses the attempt, stage 2 duplicates fd 0 with
`F_DUPFD_CLOEXEC` (`BorrowedFd::try_clone_to_owned`) and `dup2`s `/dev/null` into
the slot. The command inherits a null stdin and never the duplicate, which is
close-on-exec; stage 2 holds the only live handle until the command is running,
then drops it.

Which is what makes the `exec_failed` record true rather than a guess: `exec`
returns only on failure, so a write past it is reachable only in a world where the
command does not exist. Every other refusal is written before the `exec` is even
attempted, so the same holds for it by position. The alternative — a reserved exit
code — would be forgeable by any command that chose to exit with it.

Fail closed: either step failing is a `ProcessHardening` refusal, not a lost
record. Starting the command with a writable channel on fd 0 is worse than any
record it would have bought.

It is pinned by `the_command_cannot_write_the_audit_channel`, checked by
removing the line: without it the command's `printf` lands on the trail as
`decision=degraded mechanism=capability_bounding_set`. The test's own doc says
why its tab must stay a `printf` escape.
`the_command_inherits_no_other_end_of_the_channel` pins the duplicate.

It is gated on `--sandbx-audit-stdin`, the same flag as the write, because the
flag is what says fd 0 is a channel at all. Without it nothing is written there
and there is nothing to protect, so stdin stays inherited: a hand-invoked
`sandbx-helper` running a command that reads its own input keeps working.

**Defence in depth behind that line.** `decode` accepts only labels in
`Degradation::ALL` and `HelperRefusal::ALL`, two closed sets kept disjoint by a
test, so nothing can name a mechanism or a reason sandbx did not define; the record
count is capped at the steps that exist plus the one refusal that can cross however
many stages write — see the stage 1 note above; and `encode` strips the separator
characters from a detail so one record cannot forge a second. A refusal carries no
detail at all. The reason reaches the operator on the helper's forwarded stderr, and
the parent lifts it off there into `SandboxError::HelperRefused` for its caller, so
the prose crosses once and is relayed, never re-encoded on the wire (#185). The
helper's own `sandbx: sandbox helper failed: ` comes back off as it is lifted: the
relayed error is a `Display` that a caller prefixes again, and
`HELPER_FAILURE_PREFIX` is a const so the writer and the stripper cannot drift.

**The command's output is the other way onto the trail.** `sandbox-run` replays
it onto the streams the records share, so a raw replay would let the command
print a record of its own, or move the cursor back over a real one on a terminal
(#551). Each line of stdout and stderr goes out behind `| ` with every control
but tab and every invisible character replaced (`replayed`); a record starts
with its timestamp's digit, so no replayed line reads as one. Stdout is marked
by default, not only where it is stderr's own object: `ssh` and `docker` without
`-t`, and CI runners, hand sandbx two pipes and merge them after it, where no
`(dev, ino)` comparison can see. `--raw-stdout` is the opt-out for a pipeline
that needs the bytes, and `same_stream` still marks a stdout that is stderr's
own terminal, file or pipe. Marked rather than moved to a stream of its own: a
second descriptor for the trail is an interface every caller would have to
learn, and the marker closes the forgery without one.

`HelperRefusal` is a *subset* of what `SandboxError::label` can return, not all of
it, and the ones it leaves out are the point: `timeout`, `spawn_failed`,
`path_not_allowed`, `unresolvable` and `root_replaced` among them are decisions
sandbx and `FsGuard` make for themselves. No count is given here, because the set
is not maintained here:
`the_reasons_the_helper_does_not_decide_cannot_cross_the_channel` derives it
from every variant, so a new reason lands on one side or the other with no list
to fall behind.

A channel record outranks the exit status, so admitting `timeout` would let a
forged line claim a kill that never happened *and* suppress the real outcome, on
a trail whose whole purpose is that `reason="timeout"` can be filtered. The
criterion is whether the label names one decider, not what failed:
`inner_stage_failed` is in and `spawn_failed` is out although both name a
process that would not start, and `root_replaced` and the admitted
`grant_replaced` name the same substitution, measured the same way, differing
only in which process measured it.

**A record replaces a status, not an error** (#185). `output` returns
`HelperRefused` where it would have returned `Ok` with the helper's exit code, and
leaves an `Err` alone — that `Err` is sandbx's own account of a kill it performed or
a spawn it watched fail, and suppressing it is the thing the excluded labels exist to
prevent. So a refusal written just before a deadline expires stays on the trail as
the cause and still reaches the caller as `TimedOut`, which is the only one of the
two that says retrying with longer might work.

`SandboxError::decided_by` is the one exhaustive place the two sets are mapped, and
`label` and `refusal` both read it. It is half the guarantee: the match makes a new
variant decide, in the same arm that names its label, and
`every_refusal_a_variant_reports_is_one_the_channel_admits` is what stops one
deciding yes and then being left out of `ALL`, where `from_label` would reject the
label its own writer emits and the record would be dropped on arrival.

### What this is not

Not a boundary in the sense Landlock is. Stage 1 holds the write end on its own
fd 0 for its whole lifetime, and `/proc` is the host's procfs un-remounted —
`confirm_parent` depends on reading it. So a policy granting write access over
`/proc` would expose the channel as `/proc/<stage1-pid>/fd/0`, same uid, no ptrace
barrier. The closed label set still bounds the *mechanism*, but `detail` is free
text, so such a policy buys a forged detail on a real mechanism name.

Left as a documented limit rather than closed, and the alternative was weighed:
`nix::unistd::dup2_stdin` could point stage 1's fd 0 at `/dev/null` too, once its
records are written. It was not added, because it would mask the barrier above —
with both in place neither one's removal makes
`the_command_cannot_write_the_audit_channel` fail, and the guard that matters
would stop being the guard that is tested. One barrier on the path untrusted code
actually takes, demonstrably load-bearing, beats two that each look optional.
Stage 2's claim is on that path; stage 1's fd 0 is reachable only through a
`/proc` write grant, which hands the command worse than this anyway, and
`SECURITY.md` says not to.

### Accepted costs

**The stdin slot is claimed.** A sandboxed command run through `SandboxedCommand`
gets a null stdin from stage 2's `dup2`, and cannot be given interactive stdin
without moving this channel to a different carrier: most likely a Unix
socketpair, which would mean either `unsafe` or a dependency that encapsulates
it.

**Everything the channel carries is timestamped after `spawned`.** sandbx reads it
only once the helper has been waited on, so a `degraded` record lands after the
command's own lifetime even though the degradation preceded it, and the terminal
record (#96) is emitted from the same read. The trail is complete but not in causal
order. Reading earlier would mean a thread or a poll loop, which is a lot of
machinery for a handful of records per run — and the fields say what happened;
only the ordering is lossy.

**Not blocking is structural, not lucky.** Nothing drains the pipe while the
helper writes, so a write that filled the buffer would deadlock the very run it is
reporting on. Two mechanisms and one detail-free refusal, each reported at most
once, with the detail capped at 256 characters, is two orders of magnitude inside
the 64 KiB a Linux pipe holds — and the cap is unit-tested, so the bound is a
property of the format rather than a hope about the length of errno strings.
Neither widening the refusal's label set nor letting a second stage report widens the
bound: a stage returns at most one error, and reports only from above the next stage's
existence, so at most one refusal record is on the channel whatever refused.

## The pinned entry point

Why `--pin-sha256` names bytes rather than a path, covers one `execve` rather
than a run, and sits beside the policy rather than inside it. The claim it makes
and the limit it does not cross are in `SECURITY.md`; this is why it has that
shape.

### The gap

A filesystem grant names a path. `SandboxPolicy::allow_read_execute` already says
so — "a directory granted here can run anything that appears in it later" — so
`--allow-exec` is a standing permission to run whatever is at that path when the
command starts, not permission to run the binary the operator was looking at.

The shape that matters is build-then-run. `--allow-exec ./target/debug/mytool
--allow-write ./target` is the natural flag pair for "run the thing you just
built", and it is also the pair that lets the command choose its own binary: in an
agent session the second tool call can rewrite what the first one built. #146
reproduced it — `/tmp/demo/tool` was `/bin/true` when the policy was written and
`/bin/id` when it ran, and Landlock permitted both, because both are that path.

### Not an `Axis` row

`SandboxPolicy` is what a sandboxed process may do, and both enforcement layers
derive from `Axis::grants` (`context/decision-policy.md`). A digest derives
nothing there: it adds no Landlock right, no seccomp rule and no `FsGuard` root,
and a pin grants nothing — a pinned program with no `--allow-exec` still cannot
run. Made a row, it would have to answer what it confers, and the answer is
nothing.

So it is a field on `SandboxedCommand` and on `HelperArgs`, beside `program` and
`args`. That follows `exec_inner`'s precedent for the supervisor pid: a token
ahead of the policy, keeping the policy grammar and its round-trip untouched.
Untouched in fact: `Axis`, `Grants`, `SandboxPolicy::grant`, `paths`,
`granted_paths`, and `Grants::paths` in the CLI. The CLI's flag sits on
`SandboxRun` and not the `Grants` both subcommands flatten, so it is outside
`paths_given()` and a pin cannot suppress the working-directory default — a flag
that granted nothing must not narrow anything either. It is absent from
`agent-run` for a second reason: there the program is the model's to choose, so
the flag would parse, document a guarantee and pin nothing.

### The descriptor, not the path

Hashing a path and then `execve`ing that path is TOCTOU, and the window is exactly
the one the feature exists to close. So `open_verified` opens the program once,
hashes *that handle*, and hands it back; the helper execs `/proc/self/fd/N` for it
and holds the handle across the call. `Sha256Digest::of_file` takes a `&mut File`
and never a path, which makes the honest route the only one the type permits.

Three things that makes true. Landlock dereferences the magic link, so the exec is
still checked against the program's real path and a pinned run needs no grant on
`/proc`. `O_CLOEXEC` on the handle costs nothing for an ELF image: the kernel
opens it in `do_open_execat`, before `flush_old_files` closes anything. And the
open happens *after* `apply`, so the descriptor is provably one the policy
authorizes — opening first would hash a file no grant covers and report a mismatch
where the honest answer is a denied read.

### What the descriptor does not close

Holding one descriptor closes a rename or symlink swap, not a write to the same
inode: `ETXTBSY` starts at `execve`, so a writer with the file open can patch it
between the hash and the exec (#554). SECURITY.md says so rather than claiming
the bytes.

Executing a sealed memfd copy instead (runc's answer to CVE-2019-5736) was built
and rejected. Landlock grants execute on any memfd, which lives on an internal
mount, and refuses a rule naming one with `EBADFD`, so the kernel would check
the copy and never the original. That drops every exec check on the program: an
outer Landlock domain, AppArmor, SELinux, IMA. A userspace re-check by path is
fooled by renaming a read-only directory over an execute grant after `apply`.
And `/proc/self/exe` would name the memfd, which breaks every binary that finds
its libraries through `$ORIGIN`, such as `rustc`. `AT_EXECVE_CHECK` (Linux 6.14)
would restore the checks, but needs a raw `unsafe` syscall, and the `$ORIGIN`
break remains.

### A pinned `#!` script is refused

Not an ELF image, and the exception to the paragraph above. `binfmt_script`
substitutes `bprm->interp` for argv[0] and calls `remove_arg_zero`, so the
interpreter re-opens the path sandbx exec'd — `/proc/self/fd/N`, by then a closed
descriptor. The run dies as `cannot open /proc/self/fd/4`, an error naming nothing
an operator could act on.

Clearing `FD_CLOEXEC` would make it start, and was rejected: the script would then
see `$0 = /proc/self/fd/N`, which breaks `dirname $0` and every multi-call
dispatch — a security flag must not change what the program observes about itself.
So `open_verified` reads the first two bytes and refuses, after the digest
comparison, so a swapped script still reports the mismatch and only an image that
*is* the pinned one is refused for being a script. The message says to pin an ELF
binary or to run the interpreter as the program instead, which is the shape that
works: the interpreter is then the entry point, and the script an argument the pin
does not cover.

A pin also needs read access, which an execute grant alone does not give — a
mode-111 binary runs unpinned and cannot be pinned. That is `PinUnreadable`, whose
message names the missing right rather than letting a `Permission denied` from the
open read as a failed exec.

Symlinks are followed, deliberately. The proposition is "the bytes `execve`
would run hash to this", and `execve` follows them too; the swap is closed by
holding the inode rather than by how it was reached, so `O_NOFOLLOW` would
refuse `/usr/bin/python3` and buy nothing.

`arg0` is restored unconditionally to the program as the caller named it, so a
matching pin changes nothing the command can observe. Without it `$0` would be the
procfs path, which `ps` and a multi-call binary both read.

### No path in the flag

The pin covers the one `execve` sandbx performs, so it applies to one binary — the
program after `--`, already in the argv. `--allow-exec PATH=<sha256>` would name
that path a second time, and attaching a digest to a repeatable path grant implies
it pins each of them. One flag taking exactly one value is the
`--allow-network-port` shape `context/decision-policy.md` blesses: no
lookahead in `decode`, no new `=`-splitting parse family, and `--allow-env`'s "a
flag takes a name, never a pair" stays intact. It also removes the dead-pin case —
with no path to mismatch, a pin cannot silently fail to fire.

It does cost program resolution. sandbx opens the file, so sandbx and not libc's
`execvp` resolves the name, and a bare name would be resolved against the `PATH`
the *policy* imposes — hashing one file and execing another. A pin therefore
requires an absolute program. Resolving `PATH` in sandbx's own code would mean
reimplementing `execvp`'s search inside the security-critical path, for a flag
whose point is naming one exact binary. Unpinned runs are unaffected.

Refused in two places on purpose: the CLI returns a `PolicyError` naming what to
write instead, because only there is the program in scope to put in the advice,
and the wire refuses it again as `BadHelperArgs`, because a hand-built argv does
not pass through the CLI.

### Not trust-on-first-use

TOFU needs somewhere to persist the record (`decision-on-disk-state.md`), and it
pins whatever was on disk the first time: change detection, not authorization.
An explicit digest says what the operator decided. `sandbx hash PATH` exists so
that digest need not be produced by hand: a pin has to be taken before there is a
policy to take it under, which is why that one subcommand confines nothing.

### No warning mode

A mismatch refuses before anything executes. There is no `--pin-warn`, because the
bypass already exists and is omitting the digest. The refusal carries its own label
on the audit channel so the trail can tell it from a command that ran and exited 1;
the two digests reach the operator on stderr, the channel carrying an empty detail
as every other refusal does (*The audit channel*, above).
