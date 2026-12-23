---
status: accepted
date: 2026-10-01
---

# ADR-0003: One axis table for filesystem policy

## Context

A path grant means something in five places: the Landlock rules
(`helper_ruleset_rights.rs`), the in-process guard (`fs_guard.rs`), the helper
argv (`helper_args.rs`), the audit record (`audit_event.rs`) and the CLI flags
(`sandbx-grants`). Five parallel lists would let one place grant what another
refuses, with nothing to say so.

The kernel side moves by itself. Landlock adds rights with new ABI versions, and
the ABI in use is negotiated per kernel.

## Decision

`Axis::grants` in `sandbox_policy.rs` is the one statement of what a path grant
confers, and every consumer derives from it.

| Axis | read | write | execute |
|---|---|---|---|
| `Read` | yes | | |
| `Write` | | yes | |
| `ReadExecute` | yes | | yes |

- **The set is closed.** `Axis` is a plain enum, not a trait object, and not
  `#[non_exhaustive]`.
- **Two consumers cannot derive and are forced.** `tracing` needs static field
  names and clap needs help text per flag, so the audit counts and
  `Grants::paths` pair a loop over `Axis::ALL` with an exhaustive `match`. A new
  axis fails the build there.
- **Rights are subtractions from the kernel's own sets**, at the negotiated ABI:

  ```
  read  = from_read(abi) & !Execute
  write = from_all(abi)  & !from_read(abi) & !ResolveUnix
  exec  = read | Execute
  unix  = from_all(abi)  &  ResolveUnix      from the flag, not from an axis
  ```

  A target that is not a directory narrows the result to `from_file(abi)`.
- **`--allow-unix-sockets` confers `ResolveUnix`, and no axis does** (#259). It
  lands on every path the policy granted. Masking by `from_all(abi)` keeps
  anything at or below V8 unchanged.
- **Each rule carries its axis**, which `apply` ignores. It is there so a test
  can union the rules for a path and assert that execute comes from
  `ReadExecute` and nothing else.

## Considered options

- **One table with derived consumers.** Chosen.
- **Destructuring `Axis::ALL` at a fixed arity**, to turn a new axis into a
  compile error. Tried and reverted: nothing needs the array's length at compile
  time, and the exhaustive matches already do it.
- **Subtracting `Execute` alone from the write set.** A write grant would then
  confer read at the kernel while `FsGuard` refuses it, and a write-only drop
  directory would be readable.
- **Leaving `ResolveUnix` in the write set.** On the first V9 kernel (Linux 7.1)
  `--allow-unix-sockets`, documented as all or nothing, would acquire a path
  condition: a pathname socket could be dialled only inside a write grant. A
  command that works on V8 would fail on the newer kernel with the same flags.
- **Leaving `ResolveUnix` unhandled while the flag is set.** This is the one
  shape that keeps V8 behaviour across V8 to V9, so it is the likely
  re-proposal. It fails open, makes the flag wider than documented, and lets
  `negotiated_abi` report V9 while asking for a V8 set.
- **Conferring `ResolveUnix` on the read axes as well as the write axis.** One
  bit would have two sources, and `--allow-write` would still carry it with the
  flag off.
- **Enumerating the write set.** `each_axis_confers_exactly_the_documented_set`
  spells the rights out because the code derives them. If the code enumerated
  too, the test would only prove that the code agrees with itself.
- **A fourth `Axis`, or a second rule per axis and path, for unix sockets.** An
  axis whose `Grants` fields mean nothing would need a special case in every
  consumer, and a second rule breaks the invariant of one rule per axis and
  path.

## Consequences

- A right a future ABI adds is denied to a read grant by default. On the write
  axis it runs the other way: `write` is the complement of the read set, so a
  new right outside `from_read` is conferred on every `--allow-write` grant
  until someone notices. Subtracting `ResolveUnix` fixes that instance and not
  the class.
- Policy that is not about a path stays off the table, as `network`,
  `unix_sockets` and the environment do
  ([ADR-0005](adr-0005-environment-allowlist-by-name.md)).
- The CLI departs from the table once: `--allow-write` also grants read. It is
  keyed to `axis.grants().write`, so a later axis conferring write inherits it.
  `SandboxPolicy::allow_write` keeps the write-only form (#49).
- A test whose expectation comes from `grants()` moves with the table and proves
  only that the code is self-consistent. The tests below spell theirs out.
- Two grants reaching one inode by different spellings are unioned by the kernel
  and counted apart in the tests, so the execute assertion holds for a policy
  that names one path one way.

## Confirmation

- `axis_grants_are_the_documented_three_way_claim` pins the table.
- `each_axis_confers_exactly_the_documented_set` pins every right at both ends
  of the ABI range, and fails for an axis with no expectation row. A new
  write-side right shows up as its two columns disagreeing.
- `no_combination_of_grants_confers_execute` covers overlapping grants, and
  `a_write_grant_does_not_make_files_executable` asks a real kernel.
- `no_axis_confers_the_unix_socket_right`,
  `the_unix_socket_flag_is_what_confers_resolve_unix` and
  `the_flag_confers_nothing_below_the_abi_that_has_the_right` cover
  `ResolveUnix`.
