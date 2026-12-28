---
status: accepted
date: 2026-10-07
---

# ADR-0016: Refusal of grants that reach harness-owned paths

## Context

An operator grants a tree, and the tree holds something that is sandbx's rather
than the project's. Write over the session root lets one turn choose what the
next turn is told it said (#173). Read over `~/.config` hands a tool the
provider key in the credential file (#184). A no-flag run with `2> run.log`
grants write over the log that records it, so the command can rewrite its own
`exited` record (#551).

The policy cannot carve the owned path out. Landlock composes rules by union and
has no exclusion form, so a narrower rule adds access and never removes it. That
leaves refusing the grant, or taking the owned thing out of reach by some other
route. [ADR-0017](adr-0017-conceal-harness-process.md) takes the second for
sandbx's own process, which a `/proc` grant reaches (#192).

A refusal here is bound by the rule from
[ADR-0013](adr-0013-no-tool-credential-broker.md): the run subcommands may
differ by a refusal decidable from argv, never by a policy. Whether
`--allow-read ~` reaches the session directory is decided by deriving both
paths, not from argv alone, so the answer has to be the same for every
subcommand.

## Decision

`Grants::policy` refuses any run whose grants reach a path sandbx owns: the
session directory, the credential file, the agent files' directory (#605), the
directory of `tui`'s audit files (#595), and the file stderr is written to when
it is a regular file.

- **Every axis, every subcommand, every route.** Read is refused with write. The
  check covers each path flag, the working-directory default, and the system
  paths every run grants. It lives in `Grants`, which every run subcommand
  flattens, so none can drift from the others. `Grants` cannot tell which
  subcommand is asking, which rules it out for a one-sided refusal and suits one
  that holds for all.
- **Either direction.** A Landlock right covers its subtree, so a grant above an
  owned path and a grant inside one both reach it.
- **By object as well as by name.** Every spelling the mount table gives an
  owned path is compared, and the grant's `(dev, ino)` with that of each of
  their ancestors (#546). A mount table that cannot be read refuses the run.
- **Whether or not anything is stored there.** `agent-run --session` creates the
  transcript during the run its policy was derived for, so a check that asked
  the filesystem would allow the first run and refuse the second. Not depending
  on what is stored also makes the verdict testable without building that state.
  The mount table and a hard link's object are read off the host, but they can
  only add a refusal, and only the hard-link case needs the owned file to exist.
- **No override flag.** The operator's escape is a different `$HOME`, which
  moves what sandbx owns and says where the state went. `XDG_STATE_HOME` and
  `XDG_CONFIG_HOME` are not that escape: the default under `$HOME` is the store
  the next run without them resumes from, and the key it spends. An override
  adds an owned root and frees none.

## Considered options

- **Refuse the grant.** Chosen.
- **Subtract the owned path in the ruleset.** Landlock has no rule that removes
  access, and `SandboxPolicy` holds only grants for the same reason.
- **Decompose the grant into the siblings of the owned path.** A tree is not a
  fixed set: `~/.config` gains a directory the day after the run. The policy
  would drift from what was typed, into one nobody wrote.
- **Strip the owned path from the grant silently.** It derives a different
  policy from the same flags. The symptom is a tool failing on a path the
  operator was told it could read.
- **Warn and continue.** This fails open. The operator who granted the tree by
  mistake is the one who will not read the line.
- **Refuse on `agent-run` only.** The hazard is worst there, but the route is
  not decidable from argv, so a one-sided answer is a policy difference.
- **An `--allow-owned-paths` flag.** The operator the refusal exists for is the
  one who would type it, and it reads as a permission rather than a hazard.
- **Honour a grant naming the owned file exactly.** Naming `credentials.toml` is
  the shortest way to the tool reading the key. The hatch would also serve an
  injected flag in any wrapper script that builds an argv.
- **Allow read over the stderr log**, which a reader could not damage. It would
  be an axis-aware exception for one root.
- **Check against no mounts when the table is unreadable.** Every second
  spelling would be dropped with nothing said.

## Consequences

- `--allow-read ~` and `--allow-read /` are refused wherever `HOME` is set, with
  nothing stored, because every root derives under `$HOME`. This is the refusal
  most likely to be met as a regression. The message names the grant, the owned
  path and what sandbx keeps there; the answer is to grant the trees the command
  needs.
- On WSL2 `--allow-read /mnt` is refused: `/mnt/wslg/distro` is a bind of `/`,
  so the command could walk to the key through it. Grant `/mnt/c`.
- A `$HOME` or `XDG_*` home under a system path refuses every run (#546).
  Debian's `games` user has `HOME=/usr/games`. The system paths cannot be
  dropped, since nothing starts without them, so the message says to move all
  three.
- A relative grant depends on `getcwd` and is refused when that fails (#203). An
  absolute one does not.
- A grant over a project tree, a scratch directory, `/usr`, `/tmp` or `/etc`
  derives as it would without the check, unless one of the cases above applies.
- **An automount nothing has triggered is not seen.** It is in the table only as
  an `autofs` entry of its own device, and the command's own lookup can mount it
  after the policy is set. #561 is open between refusing grants above `autofs`
  points, which costs `--allow-read /proc` on systemd hosts, and triggering them
  first, which can mount NFS or hang.
- **A hard link inside a granted tree is not seen**, since finding one means
  walking every file under the grant. A grant naming the link itself is refused.

## Confirmation

- `a_grant_reaching_an_owned_path_is_refused_on_both` and
  `naming_the_credential_file_itself_is_refused` fail if path flags go
  unchecked, `a_root_inside_an_owned_path_is_refused` if the default does, and
  `a_home_under_the_system_floor_refuses_every_run` if the system paths do.
- `an_xdg_override_still_refuses_the_default_store` holds the `$HOME` rule, and
  `a_grant_reaching_the_log_refuses_the_run` the stderr file.
- `a_grant_reaching_the_agent_files_is_refused` holds the agent files and
  `a_grant_reaching_the_audit_files_is_refused` the audit files, both under
  `tui` as well.
- `a_bind_mounted_home_is_refused_in_both_directions` and
  `a_bound_parent_of_a_mounted_home_is_refused` skip on CI, whose runners
  withhold the bind mount. There the `spellings` unit tests and
  `a_hard_link_to_the_credential_file_is_refused` stand in.
