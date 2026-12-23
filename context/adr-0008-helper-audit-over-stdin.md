---
status: accepted
date: 2026-10-02
---

# ADR-0008: Helper audit records over the stdin slot

## Context

Two facts are known only inside the helper (#95, #96): a hardening step that did
not take effect, and a command that was refused or could not be started. The
helper is a re-exec of sandbx that installs no `tracing` subscriber, and
`tracing` drops an event with no subscriber silently, so a record emitted there
reaches nobody. `SECURITY.md` promises the operator that signal: on Ubuntu 24.04
and later, AppArmor's `restrict_unprivileged_userns` makes the bounding-set drop
fail by default (#89).

The missing subscriber is deliberate. The helper's stdout and stderr are pipes
sandbx captures and replays, and the command inherits them, so a subscriber
there would write audit records into the command's output.

Without a record, a refusal looks like a result. A stage that refuses exits
non-zero, that status is relayed as the command's own, and the trail says
`exited code=1` about a command that never ran (#157, #160).

## Decision

The helper reports as bytes on a pipe in its **stdin slot**. sandbx reads the
pipe to EOF after waiting on the helper, decodes it, and emits the records.
There is one subscriber in the process tree, one timestamp source and one
format.

- **Each stage reports its own refusals**, and only from a region where the
  stage below does not exist yet. At most one refusal crosses, and a later, less
  specific one cannot displace it. The order of the steps is on
  `helper_exec.rs`.
- **Stage 2 takes the channel off fd 0 before it restricts itself**, leaving
  `/dev/null` there and keeping a close-on-exec duplicate. This is the security
  line. A command holding the write end could forge records, or keep the pipe
  open and leave sandbx waiting for an EOF. If either step fails, the run is
  refused.
- **Labels come from two closed, disjoint sets**, `Degradation::ALL` and
  `HelperRefusal::ALL`. The reader accepts nothing else and caps the record
  count. A refusal carries no detail: its reason travels once, on the helper's
  stderr, and is lifted from there into `SandboxError::HelperRefused` (#185).
- **A label is admitted only if a helper stage is its one decider.** A channel
  record outranks the exit status, so admitting `timeout` would let a forged
  line claim a kill that never happened and suppress the real outcome.
  `spawn_failed` stays out because sandbx returns it as well; stage 1 failing to
  start stage 2 is `inner_stage_failed`. `grant_replaced` is in and
  `root_replaced` is out: they name the same substitution, measured in different
  processes.
- **A record replaces a status, never an error** (#185). An `Err` from the run
  is sandbx's own account of a kill it performed or a spawn it watched fail. A
  refusal written just before a deadline stays on the trail as the cause, and
  the caller still gets `TimedOut`, the only one of the two that says retrying
  with longer might work.
- **`--sandbx-audit-stdin` makes it opt-in.** It is split off ahead of the
  policy because it says how to report, not what the command may do. A helper
  run by hand without it keeps its stdin and writes no records.

## Considered options

- **The stdin slot.** Chosen. 0, 1 and 2 are the only descriptors `std` hands a
  child without `unsafe`, and 1 and 2 are the command's output.
- **A descriptor of its own, its number passed in argv.** Tried. A descriptor
  without `CLOEXEC` survives the spawn, and `nix` clears the flag safely on the
  parent side. Adopting it in the child needs `OwnedFd::from_raw_fd` or
  `BorrowedFd::borrow_raw`, both `unsafe`, and `unsafe_code = "forbid"` is
  workspace-wide. It would also need its own exemption from the inner stage's
  closing of every descriptor above 2 (#542).
- **A subscriber in the helper.** It writes sandbx's records into the command's
  output, and adds `tracing-subscriber` to the helper.
- **The argv protocol.** `HelperArgs` travels one way.
- **A reserved exit code.** The helper's status is the command's, relayed, so
  spending it on a hardening note misreports what the command did. Any command
  could also forge it by exiting with that code.
- **Nulling stage 1's fd 0 as well**, with `nix::unistd::dup2_stdin` once its
  records are written. With both barriers in place, removing either one leaves
  `the_command_cannot_write_the_audit_channel` passing, so the one that matters
  would no longer be the one tested. Stage 1's fd 0 is reachable only through a
  `/proc` write grant, which hands the command worse than this.

## Consequences

- A command run through `SandboxedCommand` has a null stdin. Interactive stdin
  needs another carrier for the channel, most likely a Unix socketpair, which
  means `unsafe` or a dependency that encapsulates it.
- This is not a boundary in the sense Landlock is. Stage 1 holds the write end
  on fd 0 for its whole life, and `/proc` is the host's, so a policy granting
  write over `/proc` exposes it as `/proc/<stage1-pid>/fd/0`. The label sets
  still bound the mechanism; the detail is free text and could be forged.
  `SECURITY.md` says not to grant it. On Linux 6.18 the confined command's own
  open of that path was refused with `EACCES`, while the same open of a pipe it
  held worked. That fits Landlock's rule against tracing a process outside the
  domain, but no test holds it, so sandbx does not claim it.
- Everything the channel carries is timestamped after the command has ended,
  though a degradation precedes it. The trail is complete but not in causal
  order. Reading earlier needs a thread or a poll loop, for a handful of records
  per run.
- Nothing drains the pipe while the helper writes, so a write that filled it
  would deadlock the run. One record per mechanism, one refusal, and a detail
  capped at 256 characters stay far inside the 64 KiB a Linux pipe holds. A new
  refusal label, or another stage that reports, does not change that bound.

## Confirmation

- `the_command_cannot_write_the_audit_channel` and
  `the_command_inherits_no_other_end_of_the_channel`, in `sandbx-helper`, fail
  if stage 2 leaves the channel on fd 0 or keeps an inheritable duplicate.
- `stage_1_names_its_own_refusal_on_the_channel` and
  `a_refusal_before_the_exec_names_itself_on_the_channel` hold each stage to
  reporting.
- `the_reasons_the_helper_does_not_decide_cannot_cross_the_channel` derives the
  excluded labels from every `SandboxError` variant, so there is no list to fall
  behind. `every_refusal_a_variant_reports_is_one_the_channel_admits` catches a
  refusal left out of `HelperRefusal::ALL`, whose record would be dropped on
  arrival.
- `no_degradation_label_is_also_a_refusal` keeps the two sets disjoint, and
  `a_long_detail_is_capped_rather_than_written_whole` holds the detail cap.
