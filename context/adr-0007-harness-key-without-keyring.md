---
status: accepted
date: 2026-10-06
---

# ADR-0007: The harness key comes from the environment or a file, not a keyring

## Context

sandbx makes the provider call itself, so it needs one credential: the Anthropic
API key. Reading only `ANTHROPIC_API_KEY` shuts out a user who has not exported
it, so a second source is needed (#109).

Three tiers were designed: the environment, the OS keyring, and a file. sandbx
runs headless, in containers, in CI and over plain ssh, and its release binaries
are static musl. Anything linked into the binary runs with the harness's
privileges and not a tool's, which [SECURITY.md](../SECURITY.md) states as a
limit.

A sandboxed command does not inherit the harness's environment (#98), so a key
exported for sandbx is not in the child's. What a tool may be handed is
[ADR-0013](adr-0013-no-tool-credential-broker.md).

## Decision

`sandbx-auth` tries two sources, in this order:

1. `ANTHROPIC_API_KEY` from the environment, trimmed, a blank value counting as
   unset.
2. `$XDG_CONFIG_HOME/sandbx/credentials.toml`, else
   `~/.config/sandbx/credentials.toml`, at `0600` in a `0700` directory.

The environment comes first so that exporting a variable overrides the stored
key for one shell, with no `auth logout` before it.

There is no keyring tier. It is dropped, not deferred, and no issue tracks it.

Four rules go with the file:

- **A disclosed file is refused, never repaired.** Any group or other bit on the
  file, or on the directory it resolves to, stops the read. Using the key cannot
  undisclose it, and quietly narrowing the mode would hide that the key needs
  rotating. `auth logout` alone tolerates a too-wide file, because refusing
  there would leave the exposed key on disk in order to protect it.
  [ADR-0012](adr-0012-on-disk-state-modes.md) has the mode rule and why a
  transcript's differs.
- **`login` and `logout` refuse a symlinked or hard-linked file.** Each acts on
  one name, so either would report a key replaced or removed that still sits
  under another.
- **`auth login` reads stdin and refuses a terminal.** The documented idiom,
  `read -rs KEY && printf %s "$KEY" | sandbx auth login`, keeps the key out of
  scrollback, shell history and argv.
- **A parse failure reports a line number and withholds the parser's message.**
  `toml::de::Error` quotes the line it failed on, and for an `api_key` missing
  its quotes that line is the key.

`auth status` names the source that answered and exits 0 when a key was found, 1
when neither source has one, and 2 when a source could not be read.

## Considered options

- **Environment, then an owner-only file.** Chosen.
- **The OS keyring through secret-service.** The Linux backend links a D-Bus
  client stack and session crypto into the harness process. That would be the
  largest new attack surface in the binary, guarding a secret a `0600` file also
  guards. It also needs a session bus and an unlocked collection, which are
  absent headless, in a container, in CI and over plain ssh. secret-service has
  no meaningful per-application ACL on Linux: any process running as you can ask
  the daemon. Against an attacker already running as your uid both tiers fall,
  and the file is at least inspectable.
- **The `linux-native` keyring backend.** It is the kernel keyutils session
  keyring, which is memory-only and gone at logout, so it is not storage. It
  wants libkeyutils, a C library, and the release binaries are static musl.
- **Keyring, else file.** A fail-open shape: misreading a locked collection as
  an absent item authenticates with a different credential than the one stored.
- **Prompting for the key on a terminal.** The prompt would echo the key into
  the terminal's scrollback.
- **Taking the key as an argument.** It publishes the key through
  `/proc/<pid>/cmdline` to every process on the host.
- **One exit code for "no key" and "could not read it".** A script running `auth
  status || auth login` would log in over a credential it was merely refused.

## Consequences

- The stored key is plaintext, readable by your uid and by root. Anything
  running as you outside sandbx can read it.
- A user whose umask or copy widened the file has to act: the refusal names the
  `chmod`, and the key should be rotated.
- `sandbx-auth` has no workspace dependency, so nothing it reaches could widen
  what it writes.
- A second provider adapter (#59) brings a second key. `sandbx_auth::ENV_VAR` is
  the constant the environment lookup reads, `auth status` reports on, and
  ADR-0013's refusal compares against.

## Confirmation

In `sandbx-auth`: `the_environment_answers_before_the_file`,
`a_group_readable_file_is_refused_not_read`,
`a_shared_directory_is_refused_even_at_mode_600`,
`discard_removes_a_key_from_a_file_it_would_refuse_to_read`,
`store_refuses_a_symlink_and_keeps_the_link` and
`discard_refuses_a_hard_link_and_keeps_the_key`.

Through the binary, in `sandbx-cli/tests/auth_store.rs`:
`a_refusal_and_an_absent_key_exit_differently`,
`a_malformed_file_is_reported_without_quoting_the_key` and
`login_refuses_a_real_terminal`, which drives a pty (#496).
`login_takes_no_key_argument` holds the argv rule.

Nothing fails if a keyring is added.
