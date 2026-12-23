---
status: accepted
date: 2026-09-13
---

# ADR-0002: One `FsGuard` refusal for every path outside a grant

## Context

`FsGuard` is the only filesystem enforcement six of the seven built-in tools
meet, because they never spawn a process and Landlock never sees them. Its
refusals travel inside a `tool_result`, so the model reads them.

`canonicalize` fails one way for a missing path (ENOENT), another for an
unreadable parent (EACCES), and succeeds for a path that resolves out of bounds.
Handing the difference back makes the guard a filesystem oracle, and a
prompt-injected model can map the host with it. Inside a grant the difference is
useful and discloses nothing: the caller could list the directory anyway, and a
wrong file name is the agent's to fix.

Two things an attacker controls can reopen the oracle: a symlink planted in a
granted directory, and a granted root replaced by another object
([ADR-0018](adr-0018-pin-grants-to-vetted-object.md)).

## Decision

Every refusal outside the granted roots is the same refusal, and no reason is
drawn from a path a substituted object resolved.

- **One exception, for absence inside a grant.** The nearest ancestor that does
  resolve decides, and only if it speaks for the path below it. It does not when
  a symlink or a `..` sits in between.
- **Absence is a wrong name, by errno**: ENOENT, ENOTDIR and ENAMETOOLONG. It is
  `SandboxError::NotFound`, which `sandbx-tools` maps to `ToolError::Failed` and
  not `Denied` (#180), and which the trail records as `absent` (#187). EACCES
  inside a grant stays `Unresolvable` with a `denied` record. Outside a grant an
  absence is `denied` like any other path, or the trail would disclose what the
  refusal conceals.
- **The root question comes first, on the requested spelling.** `moved_root`
  asks lexically, before anything is resolved, whether the path names a root
  that no longer holds its vetted object. If so the refusal is `root_replaced`,
  for present and absent names alike.
- **The spelling is tested in two forms**, as written and with `.` and `..`
  collapsed. Either match refuses.
- **A substitution reached only by resolving is not named.** Once the spelling
  accuses no root, the caller is told the path is outside, present or absent.
  The walk is the exception: it records `root_replaced` and skips the entry, and
  no caller receives a reason.

## Considered options

- **One refusal, with absence named inside a confirmed grant.** Chosen.
- **Passing the resolution error through.** This is the oracle.
- **The nearest-ancestor rule without the symlink test.** A link is in the grant
  by spelling while its target is anywhere, so a dangling link planted in a
  granted root would answer whether any host path exists.
- **Treating an unconfirmed root as plainly out of bounds.** A present name
  under the substitute would read `root_replaced` and an absent one
  `path_not_allowed`, which is the same oracle one bit wide.
- **Asking about the root after resolution.** Two forms look equivalent and both
  let the substitute pick the verdict. Judging the resolved path returns `Ok`
  for a link leading into a second grant that confirms, so a write could create
  a file under a root the policy no longer holds. Measuring the nearest
  resolving ancestor follows that same link past the root being asked about.
- **One spelling form.** `granted/link/../..` names the root and collapses out
  of it; `other/../granted` reaches the root and names it only once collapsed.
  Collapsing alone also disagrees with the kernel, which resolves a `..` above a
  symlink against the link's target.
- **Treating ENOENT alone as absence.** A path through a regular file fails with
  ENOTDIR and would come back as a refusal, #180 one errno over. The leaf of a
  directory read is the reverse case: ENOTDIR there says the leaf is a file, so
  it is not an absence.

## Consequences

- A symlink that does not resolve inside a grant is refused as out of bounds
  whatever stopped it, so a symlink loop loses its precise reason.
- Where a substitution was reached only by resolving, the trail says
  `path_not_allowed`. The operator still gets `root_replaced` for every moved
  root a path names, and the one who cannot tell the two apart is the one
  probing.
- A granted name that became a symlink needs no rule of its own. If the link
  leads elsewhere the measured object differs and the access is `root_replaced`.
  If it leads back to the vetted object the root confirms, and the resolved path
  is refused as outside.
- Each candidate root costs an open and an `fstat`, so the collapsed form is
  skipped when it equals the spelling.
- A write resolves the parent and not the leaf, and concealment is still decided
  on the path the caller asked for.

## Confirmation

In `sandbx-core/tests/fs_guard.rs`:

- `refusals_outside_the_policy_are_indistinguishable` and
  `write_refusals_outside_the_policy_look_alike` compare present with missing;
- `a_symlink_out_of_a_grant_conceals_its_target_either_way` covers the planted
  link;
- `a_substituted_root_conceals_an_absence` and
  `a_link_planted_in_a_confirmed_root_conceals_an_absence` compare refusal
  labels under a moved root;
- `a_detour_through_dot_dot_does_not_evade_the_root` and
  `a_dot_dot_after_the_root_still_names_it` pin one spelling form each;
- `a_root_linked_back_to_its_vetted_object_is_refused_as_outside` pins the
  relinked root.
