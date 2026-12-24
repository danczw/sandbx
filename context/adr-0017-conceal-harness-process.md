---
status: accepted
date: 2026-10-07
---

# ADR-0017: The harness conceals its own process

## Context

A provider key the operator exported is in sandbx's own memory and `environ`.
The harness is not sandboxed, `/proc` is the host's, and procfs publishes both
to every process of the same uid. `--allow-read /proc` therefore reached
`/proc/<harness-pid>/environ`: an operator handed the key to a tool without
naming it to `--allow-env` (#192).

It is the third route of one question, what a harness may do about a grant that
holds something of its own. The other two are files, and
[ADR-0016](adr-0016-refuse-grants-over-owned-paths.md) refuses the grants that
reach them. This one is not on a path sandbx owns.

## Decision

sandbx clears `PR_SET_DUMPABLE` on itself at startup, through
`conceal_process_state`. The kernel then gives `/proc/<pid>/` to root, and a
same-uid reader of `environ`, `mem`, `maps` or `fd/` is refused.

- No policy changes and every subcommand behaves the same. `sandbox-run
  --allow-read /proc` keeps working for everything but sandbx's own entry.
- **It precedes the first sandboxed command, not the first line of `main`.** It
  runs just after argv is parsed, so a refusal exits with the subcommand's own
  code. `auth status` spends 1 on "no key anywhere", so a refusal there has to
  be 2 or a script reads it as an absent key. Nothing has been spawned by then.
- **A failure to clear the flag refuses the run.** The capability bounding set
  is best-effort because its bits cannot be spent on any host. Here the key is
  exposed on the host where the call failed.

## Considered options

- **Conceal the process.** Chosen.
- **Refuse a grant over `/proc`.** Disqualified twice. It is a refusal by name,
  and a list of dangerous directories (`/etc`, `/var`, `/proc`, `/sys`) has a
  silent first omission, depth not being sensitivity. It would also break
  `sandbox-run`, where a command reading `/proc/self/status` is ordinary, the
  operator chose the command, and the key it would be protected from is one the
  operator exported for sandbx to spend.
- **Set the flag in the supervisor too.** The kernel resets it on every `execve`
  of an ordinary binary, so it would cover only the window before the `exec`.
  The namespace's init never `exec`s and does clear it on itself, because the
  command shares its Landlock domain.

## Consequences

- There is no core dump of the harness, and `gdb -p` or `strace -p` against a
  running sandbx is refused.
- The sandboxed command is unaffected, since its own `execve` resets the flag.
  That is correct: its `environ` holds only what the policy passes.
- Other processes stay exposed to the in-process tools, which run outside the
  sandbox: a `/proc` grant lets them read the `environ` of other same-uid
  processes. A sandboxed command is refused that, by Landlock and by its user
  namespace, and is refused the supervisor's audit channel at
  `/proc/<helper-pid>/fd/0` ([ADR-0008](adr-0008-helper-audit-over-stdin.md)).
  `/proc/<harness-pid>/cmdline` stays readable to both. The advice not to grant
  `/proc` stands.

## Confirmation

`a_concealed_process_hides_its_environment_from_its_parent`, in `sandbx-helper`,
reads a probe's `environ` before and after the call. It fails if
`conceal_process_state` stops clearing the flag, and skips on a host that
already hides a child's procfs entry.

`the_binary_hides_its_environment_from_its_parent`, in `sandbx-cli`, reads the
`environ` of the real binary while it waits for a key. It fails if `main` stops
making the call (#589), and skips on the same hosts.

`a_proc_grant_does_not_reach_another_process_environment`, in `sandbx-helper`,
and `a_proc_grant_reaches_another_process_environment`, in `sandbx-tools`, hold
the two halves of what stays exposed.
