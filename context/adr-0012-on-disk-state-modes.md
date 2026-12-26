---
status: accepted
date: 2026-10-06
---

# ADR-0012: Two owner-only state roots with different mode rules

## Context

sandbx keeps two kinds of file of its own outside the working directory: an API
key and session transcripts. They fail differently. A leaked key can be rotated. A
leaked conversation cannot: by the time its mode is read, the disclosure has
happened.

A transcript is also replayed to a model that calls tools, so one another user
can write is a history another user chose. The read path is the only place that
can be caught.

## Decision

Two roots, each created `0700` with its files `0600`:

| Root | Holds | Owner |
|---|---|---|
| `$XDG_CONFIG_HOME/sandbx/`, else `~/.config/sandbx/` | `credentials.toml` | `sandbx-auth` |
| `$XDG_STATE_HOME/sandbx/sessions/`, else `~/.local/state/sandbx/sessions/` | `<id>.jsonl`, one per session | named by `sandbx-session-paths`, created and vetted by `sandbx-session-store` through `sandbx-owned-files` |

Neither is ever resolved against the working directory. A relative `$XDG_*_HOME`
falls back to `$HOME`, `$HOME` must be absolute, and neither being absolute is
an error.

The mode rule differs between the two:

| Bits | Credential | Transcript |
|---|---|---|
| group/other write (`0o022`) | refuse | refuse |
| group/other read (`0o044`) | refuse | resume, and say so on stderr |
| group/other execute (`0o011`) | refuse | not tested |

The agent files under the first root, `agents/*.md`, are the operator's to write
and sandbx's only to read (#605). They take the transcript's write rule and no
other: whoever can write one chooses a run's instructions, and a prompt is no
secret. `sandbx-agent-files` applies it to the file and to `agents/`, both of
which it opens through `sandbx-owned-files`.

`sandbx-session-store` names `WRITABLE_BITS` and `READABLE_BITS` separately
where `sandbx-auth` has one `SHARED_BITS`. Do not unify them.

The session store's link, descriptor and owner checks are `sandbx-owned-files`'
(#594), which leaves the mode rule to its caller. `sandbx-auth` keeps its own,
since it follows a link that crate refuses.

Both stores follow the same checks around that rule:

- **The containing directory is checked too.** A user who can write it renames
  their own `0600` file over the target, whatever the target's mode says. ssh's
  `StrictModes` checks a home directory for this reason.
- **Every mode is read through an open descriptor**, never by path. Checking
  first and opening second vets one file and reads another.
- **Links are closed off where each store finds its directory.** The credential
  path vets the parent of the canonicalised file. The session store opens its
  root and each transcript with `O_NOFOLLOW`, and reaches transcripts by
  `openat` on the root's vetted descriptor (#317).
- **The directory's mode is set with an explicit `fchmod`**, because
  `DirBuilderExt::mode` is ignored for a directory that already exists.
- **A transcript or its root owned by another uid is refused**, real and
  effective uid alike (#318). A credential's owner is not read.

The session store narrows a too-wide root on `create` and refuses one another
user can write on `resume`. At create time the directory holds nothing a refusal
would protect. At resume time it holds the transcript about to be replayed.

## Considered options

- **Two roots, two mode rules.** Chosen. ssh draws the same line: it refuses a
  private key on a shared bit and says nothing about `known_hosts`.
- **One mode rule for both.** Refusing a readable transcript would lock an
  operator out of their own history over a umask they have already paid for.
  Accepting a readable key gives up a control that still prompts a rotation.
- **One root.** XDG splits config from state. A credential is something you put
  there; a transcript accumulates. `~/.local/state` is what the spec reserves
  for data that persists between runs and is not worth backing up or sharing
  between machines.
- **Falling back to the working directory.** It would put a key in the tree the
  agent was pointed at. A no-flag `agent-run` grants a tool write there, so a
  transcript inside it would be a history the model's own tools could choose.
- **Vetting `Path::parent` of the credential.** It is lexical: with a symlinked
  `credentials.toml` the directory holding the link is vetted, and the one
  holding the key never looked at.
- **`O_DIRECTORY` on the session root.** Paired with `O_NOFOLLOW`, the kernel
  reports a symlinked directory as `ENOTDIR` and not `ELOOP`. A root that is a
  plain file reports `ENOTDIR` too, so the flag would merge two refusals worth
  telling apart.
- **An ownership check on the credential file.** Reaching a foreign-owned one
  means controlling `$HOME` or `$XDG_CONFIG_HOME`, and by then the attacker
  chooses the file. The transcript check is there because it is free, that root
  being derived and not configurable.
- **Withholding `serde_json`'s error for a torn transcript**, as the credential
  file withholds `toml`'s. `toml` quotes the whole failing line, which can be
  the key. `serde_json` quotes at most one token, to the transcript's owner on
  their own terminal, and dropping it would cost the line and column.

## Consequences

- Following a link at the session root would `fchmod` whatever it points at to
  `0700`, a shared directory included, so `O_NOFOLLOW` matters more there.
- `O_NOFOLLOW` covers the last component only. A symlinked state directory still
  opens, and `$XDG_STATE_HOME` is the supported way to put the store elsewhere.
- Under a setuid launch the real and effective uids differ, so the store refuses
  everything there rather than admit either one's files to the other.
- A tool granted write over the session root rewrites a transcript with your uid
  and leaves it at `0600`, which no mode check can see. The CLI refuses that
  grant instead (#173): [ADR-0016](adr-0016-refuse-grants-over-owned-paths.md).
  The mode check stays, a grant not being the only way in.

## Confirmation

- `sandbx-session-store/tests/permissions.rs`:
  `a_writable_transcript_is_refused`, `a_writable_directory_is_refused`,
  `a_readable_transcript_resumes_and_reports`,
  `a_symlinked_transcript_is_refused`,
  `a_symlinked_root_is_refused_not_narrowed` and
  `a_directory_that_already_existed_wide_is_narrowed`.
- `sandbx-owned-files/tests/owned_dir.rs`:
  `a_directory_another_user_owns_is_refused`,
  `a_file_another_user_owns_is_refused` and
  `a_directory_swapped_after_it_was_opened_is_not_read`. No test drives real and
  effective uids that differ, which needs a setuid launch.
- `sandbx-auth`'s `store_tests.rs`: `a_group_readable_file_is_refused_not_read`,
  `a_shared_directory_is_refused_even_at_mode_600`,
  `a_symlink_is_vetted_where_it_points_not_where_it_sits` and
  `store_narrows_a_directory_it_did_not_create`.
- The roots: `a_relative_state_home_falls_back_to_home` and
  `a_relative_xdg_config_home_falls_back_to_home`.
