---
status: accepted
date: 2026-10-02
---

# ADR-0005: Environment allowlist by name

## Context

A child inherits its environment at `fork` and `exec`, before Landlock or
seccomp has a say. Every variable the harness held crossed into the sandboxed
command verbatim (#98):

```
$ FAKE_SECRET=leaked-abc123 sandbx sandbox-run --allow-read /usr -- /usr/bin/env | grep FAKE
FAKE_SECRET=leaked-abc123
```

Credential injection (#41) cannot be designed on top of an environment shared in
full. Three `Command`s are built on the way to the command: the harness's spawn
of the helper, stage 1's spawn of stage 2, and stage 2's spawn of the program.

## Decision

A sandboxed command starts with an empty environment plus the variables the
policy names.

- **The policy holds names.** Values are read from the live environment when the
  `Command` is built. A name the harness does not hold contributes nothing, not
  an empty string, because a program can tell the two apart.
- **One factory builds every `Command`.** `spawn::command` clears and re-adds as
  it constructs, and `clippy.toml` bans `Command::new` elsewhere.
- **Stage 2 also checks what it inherited**, and refuses if it finds a variable
  the policy does not permit.
- **`SandboxPolicy::default()` passes nothing.** `Grants::policy` opts into
  `allow_standard_env()` for both run subcommands: `PATH`, `HOME`, `TERM`,
  `LANG`, `LC_ALL`, `LC_CTYPE` and `TZ`.
- **The library skips a name it cannot encode, and `decode` refuses one holding
  `=`.** Such a name holding `=` cannot have come from `encode`, so an argv with
  one speaks another protocol.
- **sandbx may impose a variable only from a compile-time constant.**
  `--dns-over-tcp` sets `RES_OPTIONS=use-vc`
  ([ADR-0009](adr-0009-tcp-only-under-port-allowlist.md) has why), applied after
  the allowlist. A constant tells the command nothing it could not read in the
  binary. `permits_env` covers both sets, or stage 2 would refuse every hinted
  run.

## Considered options

- **An allowlist of names, narrowed in one factory.** Chosen.
- **A denylist of secret-looking names** (`*_KEY`, `*_TOKEN`, `*_SECRET`). It
  guesses at naming and stops covering the harness with the first variable that
  does not match. An allowlist fails as a command that cannot find something.
- **`NAME=VALUE` in the policy.** The policy crosses as readable argv
  ([ADR-0004](adr-0004-policy-crosses-as-argv.md)), so the value would reach the
  process the allowlist keeps it from.
- **A row in the axis table** ([ADR-0003](adr-0003-one-axis-table.md)). An
  `Axis` is keyed by path, and read, write and execute mean nothing about a
  variable name. The precedent is `network` and `unix_sockets`, policy fields
  with their own accessors.
- **Clearing once in the harness and checking in the inner stages.** Stage 1 is
  a supported entry point for any binary that calls `with_helper_dispatch`, so a
  check there turns a legitimate invocation into a refusal.
- **Narrowing by a call at each spawn site** (#101). The sites mask each other,
  so any one call could be deleted with the command's `environ` unchanged and no
  test failing, and a site added later would leak the whole environment.
- **Narrowing again in stage 2.** It would hide whether the stage above did its
  part. The refusal is a `SandboxError` and not an `assert!`, because a panic
  would report a broken invariant as a crash on the command's own stderr.
- **A prefix glob for `LC_*`.** It needs a second grammar on the wire and
  matching on both sides of it, for one convenience.

## Consequences

- The lint stands in for the exhaustive `match` an axis gets: a new spawn site
  does not lint clean unless it narrows, or says in an `#[allow]` that it spawns
  the sandbox itself. `sandbx-helper-fixture` and tests that drive the built
  binary do. The audit field is still written by hand.
- Narrowing the helper's own spawns keeps a secret out of its
  `/proc/<pid>/environ`, which is readable while it lives.
- `HELPER_INNER_FLAG` is public, so stage 2 can be invoked directly. That is a
  test-only route. It refuses an inherited variable the policy does not permit,
  where direct stage 1 use is cleaned, and otherwise runs the command without
  the namespaces.
- An embedder that skips `allow_standard_env()` gets no `PATH`, and the failure
  is inconsistent. `execvp` falls back to `/bin:/usr/bin` on glibc, while dash
  and bash add `/usr/local/bin` and the `sbin` directories. `cat` starts, a tool
  in `~/.cargo/bin` does not, and one in `/usr/local/bin` depends on a shell
  being in the way. The error is `No such file or directory`, with nothing to
  connect it to the environment.
- The audit record counts the allowlist and names no variable, since a record of
  names invites printing values beside them.
- `allow_env("RES_OPTIONS")` on a hinted policy is overridden, which keeps the
  builder total. The CLI refuses the same pair as `PolicyError::ImposedVariable`
  instead of dropping the operator's value in silence.
- `agent-run` refuses the harness's own key by name
  ([ADR-0013](adr-0013-no-tool-credential-broker.md)).

## Confirmation

- `clippy::disallowed_methods` is `deny` for the workspace.
- `a_variable_the_policy_omits_never_reaches_it` reads `/usr/bin/env` through
  the real helper, started by a fixture that clears nothing first.
- `the_inner_stage_refuses_an_unnarrowed_environment` invokes stage 2 directly,
  the one way to reach its check un-narrowed.
- `standard_env_is_the_documented_startup_set` pins the seven names in order,
  and `permits_env_covers_the_allowlist_and_the_hint` the imposed one.
