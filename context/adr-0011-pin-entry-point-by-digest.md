---
status: accepted
date: 2026-10-06
---

# ADR-0011: The entry point pinned by digest

## Context

A filesystem grant names a path, so `--allow-exec` is standing permission to run
whatever is at that path when the command starts, not the binary the operator
was looking at.

Build-then-run is where that matters. `--allow-exec ./target/debug/mytool
--allow-write ./target` is the natural pair of flags for running what was just
built, and it lets the command choose its own binary: in an agent session the
second tool call can rewrite what the first one built. #146 reproduced it.
`/tmp/demo/tool` was `/bin/true` when the policy was written and `/bin/id` when
it ran, and Landlock permitted both, because both are that path.

## Decision

`--pin-sha256 HEX` refuses the run unless the program after `--` hashes to that
digest. It covers the one `execve` sandbx performs, not what the program goes on
to run.

- **The descriptor is pinned, not the path.** The helper opens the program once,
  hashes that handle, and execs `/proc/self/fd/N` for it. Landlock dereferences
  the magic link, so the exec is still checked against the program's real path
  and needs no grant on `/proc`. The open comes after the policy is applied:
  opening first would hash a file no grant covers, and report a mismatch where
  the honest answer is a denied read.
- **The pin sits beside the policy, not in it.** It is a field on
  `SandboxedCommand` and `HelperArgs`, next to `program` and `args`. The flag is
  on `sandbox-run` alone and does not count as a path flag, so it cannot
  suppress the working-directory default. `agent-run` has no such flag: there
  the model chooses the program, and the flag would document a guarantee and pin
  nothing.
- **A pinned program is an absolute path to a readable ELF binary.** sandbx
  opens the file, so sandbx and not `execvp` resolves the name, and a bare name
  would resolve against the `PATH` the policy imposes: one file hashed, another
  run. The CLI refuses a relative program with advice naming it, and the wire
  refuses it again, because a hand-built argv does not pass through the CLI.
- **A `#!` script is refused**, after the digest comparison, so a swapped script
  still reports the mismatch. The kernel hands the interpreter the path sandbx
  exec'd, which by then names a closed descriptor.
- **A matching pin changes nothing the command can observe.** `arg0` is set to
  the program as the caller named it, since `ps` and a multi-call binary both
  read `$0`.
- **A mismatch refuses before anything executes**, under its own label on the
  audit channel ([ADR-0008](adr-0008-helper-audit-over-stdin.md)).

## Considered options

- **One flag, one digest, for the entry point.** Chosen.
- **Hash the path, then exec the path.** The gap between the two is the window
  the feature exists to close.
- **A row in the axis table.** Both enforcement layers derive from
  `Axis::grants` ([ADR-0003](adr-0003-one-axis-table.md)), and a digest derives
  nothing there: no Landlock right, no seccomp rule, no `FsGuard` root. A pinned
  program with no `--allow-exec` still cannot run.
- **`--allow-exec PATH=<sha256>`.** It names the path a second time and implies
  that a repeatable grant pins each of its paths. It needs a parser for `=`
  pairs, where `--allow-env` takes a name and never a pair. With no path in the
  flag there is none to mismatch, so a pin cannot silently fail to fire.
- **Execute a sealed memfd copy**, runc's answer to CVE-2019-5736 and a fix for
  the write described under Consequences. Built and rejected. Landlock grants
  execute on any memfd, which lives on an internal mount, and refuses a rule
  naming one with `EBADFD`. The kernel would check the copy and never the
  original, so an outer Landlock domain, AppArmor, SELinux and IMA all lose
  their exec check on the program. Re-checking by path in userspace is fooled by
  renaming a read-only directory over an execute grant once the policy is
  applied. `/proc/self/exe` would name the memfd, which breaks every binary that
  finds its libraries through `$ORIGIN`, such as `rustc`. `AT_EXECVE_CHECK`
  (Linux 6.14) would restore the checks, but needs a raw `unsafe` syscall and
  leaves the `$ORIGIN` break.
- **Clear `FD_CLOEXEC` so that a pinned script starts.** The script would see
  `$0 = /proc/self/fd/N`, which breaks `dirname $0` and every multi-call
  dispatch. A security flag must not change what the program observes about
  itself.
- **`O_NOFOLLOW` on the open.** `execve` follows symlinks, and the swap is
  closed by holding the inode, however it was reached. It would refuse
  `/usr/bin/python3` and buy nothing.
- **Resolve a bare name in sandbx.** It means reimplementing `execvp`'s search
  inside the security-critical path, for a flag whose point is naming one exact
  binary.
- **Trust on first use.** It needs a store for the record
  ([ADR-0012](adr-0012-on-disk-state-modes.md)) and pins whatever was on disk
  the first time. That detects change; it does not say what the operator
  decided.
- **A `--pin-warn` mode.** The bypass already exists: omit the digest.

## Consequences

- A rename or symlink swap after the hash cannot redirect the exec. A write to
  the same inode can: `ETXTBSY` starts at `execve`, so a writer with the file
  open can patch it between the hash and the exec (#554). `SECURITY.md` says so
  and does not claim the bytes.
- To pin a script's interpreter, run it as the program. The script is then an
  argument the pin does not cover.
- A pin needs read access, which an execute grant alone does not give. A
  mode-111 binary runs unpinned and cannot be pinned; `PinUnreadable` names the
  missing right.
- `sandbx hash PATH` prints the digest and confines nothing, because a pin is
  taken before there is a policy to take it under.

## Confirmation

- In `sandbx-helper`'s `enforcement.rs`:
  `a_binary_swapped_behind_its_pin_is_refused`,
  `a_pin_grants_no_execute_a_read_grant_withheld`,
  `a_pinned_script_is_refused_rather_than_exec_d` and
  `a_pinned_program_keeps_the_name_it_was_given`.
- `a_pin_never_suppresses_the_cwd_default` holds the flag outside the path
  grants.
- `a_pin_on_a_bare_program_name_is_refused` covers the CLI's refusal, and
  `a_pinned_program_that_is_not_an_absolute_path_is_refused` the wire's.
