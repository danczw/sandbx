---
status: accepted
date: 2026-10-07
---

# ADR-0018: Grants pinned to the vetted object

## Context

A policy is judged in the harness and its rules are opened in the helper.
Between the two, a granted path can come to mean something else.

Symlinks were closed first (#205). A grant crosses already resolved, and the
helper reads each descriptor back through `/proc/self/fd` and refuses the run if
it names another path. A `rename(2)` of one real directory over another needs no
symlink: the spelling is unchanged, the readback agrees, and Landlock is handed
rules over a directory nobody vetted (#212). It takes write access to the
granted path's parent.

The in-process tools have the same gap between building `FsGuard` and each
access.

## Decision

A grant names an object. `VettedPath` holds the resolved path together with the
`(dev, ino)` it named when the harness vetted it, and `SandboxPolicy::grant`
accepts nothing else.

- **An unpinned grant cannot be built.** The helper refuses a wire grant with no
  pin, and no public constructor can produce one, so an embedder meets the
  requirement as a signature change at `cargo build` and not as a refused run.
  The third token per grant is mandatory: an optional one would make the decoder
  guess whether a token is a pin or the next flag
  ([ADR-0004](adr-0004-policy-crosses-as-argv.md)).
- **Only the harness measures.** `VettedPath::vet` resolves and stats. The
  helper takes the pin off argv and does no I/O in `grant`, because the helper
  is the process a grant is meant to be safe from: resolving there would compare
  against whatever the links point at by then.
- **What is checked is what is pinned.** `Grants::policy` vets once and applies
  [ADR-0016](adr-0016-refuse-grants-over-owned-paths.md)'s refusal to that
  value. `allow_system_executables` vets inside the library, being the one grant
  set a caller gets without vetting a path.
- **The helper compares both.** The readback asks whether the name still leads
  where it led, the stat whether the thing at the end of it is the same thing.
  After the rule is added there is no window: it holds the descriptor, so a
  later rename moves the name and not the rule.
- **`FsGuard` compares the object only, on every access.** A readback there
  would be one process agreeing with itself. The root is the grant's own path
  and is never resolved again; a mismatch refuses that access as `root_replaced`
  and leaves the grant standing.
- **A rule the helper makes for itself is not pinned.** The resolver files
  ([ADR-0015](adr-0015-resolve-names-through-hosts-file.md)) are bind-mounted by
  the helper after the harness judged the policy (#145). A pin the helper took
  there would compare its answer with itself.

## Considered options

- **Pin inside the grant.** Chosen.
- **Accept an unpinned grant.** It makes the comparison opt-in. `SECURITY.md`
  claims default-deny at the library level, and the embedder who would gain most
  from the pin is the one who would not know to ask.
- **A separate pin field, refused at run time when unset.** Identical security
  and a worse failure: the first signal is a refused run, and
  `allow_system_executables` would need its own arm to avoid refusing itself.
- **Inherit the harness's `O_PATH` descriptor through the `exec`.** The cleanest
  close, with nothing to carry or compare. Receiving a descriptor needs
  `from_raw_fd` and passing one needs `pre_exec`, both `unsafe`, against the
  workspace's `unsafe_code = "forbid"`. Rejected on the lint and not on the
  design: it is the shape to return to if the lint gains a carve-out, and it
  would have to exempt that descriptor from the inner stage closing everything
  above 2 but the audit channel (#542). The lint does not block the stat, though
  the text of #212 reads as if it did: `nix` offers it safely over an `AsFd`.
- **Canonicalize in the helper and compare.** It needs no change to the argv,
  and it resolves in the process the grant is meant to be safe from.
- **Re-resolve each root per access in the guard.** A root replaced by a symlink
  then has the guard adopt the link's target as the root (#212).
- **Cache the guard's confirmation.** The cached answer is the window the
  measurement exists to shrink.
- **Add a creation time or generation number to the pin**, to tell a reused
  inode apart. `STATX_BTIME` and `FS_IOC_GETVERSION` each bring a
  filesystem-support matrix, for a case a held descriptor already closes for
  most accesses (#230).
- **Waive the pin for a file `--allow-dns` replaces.** The waiver would be
  decided in the process that made the substitution.

## Consequences

- Each grant costs a stat, each in-process access an `O_PATH` open and an
  `fstat`. The CLI grants read with write, so the helper opens and measures a
  directory granted write twice.
- **A reused inode reads as the vetted object.** A root deleted and re-created
  can get its number back and compare equal on both layers. The `rename(2)` case
  is still caught: a directory that already exists cannot hold the vetted
  number. Where the guard holds a descriptor on the root this fools the verdict
  and not the access; where it goes by path (a file grant, a kernel before 5.6,
  or a name already swapped when the guard was built) it fools both.
- **A remount can read as a substitution.** A filesystem with no backing block
  device gets a new `st_dev` per mount, so a grant on a network or autofs mount
  refuses as `root_replaced` after it remounts. It fails closed and names the
  wrong reason.
- **A bind mounted over a grant after the vet refuses**, since the object
  changed under the same name. Only the capability drop and the seccomp denial
  of the mount calls bound such mounts, and the pin is worth as much as that
  bound.
- **`--allow-dns` beside a grant naming exactly a file it replaces is refused**,
  since the bind would break the pin on a legitimate pair. `--allow-read /etc`
  is unaffected: a bind inside a directory leaves its inode alone.
- A granted root replaced by a symlink is refused, even when the link names the
  vetted object. A run granted write on the root's parent can produce either
  shape itself, so it is not only a racing attacker's case.

## Confirmation

- Helper: `a_grant_renamed_over_after_it_was_vetted_is_refused`,
  `a_grant_redirected_after_it_was_resolved_is_refused` and
  `an_installed_path_is_not_pinned_to_the_object_under_it`; end to end,
  `a_grant_renamed_over_between_the_vet_and_the_open_is_refused`.
- Argv: `a_granted_path_without_its_object_is_refused`.
- Guard: `a_real_directory_put_at_a_granted_name_is_refused` and
  `a_root_replaced_by_a_symlink_is_refused`.
