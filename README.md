# sandbx

[![CI](https://github.com/danczw/sandbx/actions/workflows/ci.yml/badge.svg)](https://github.com/danczw/sandbx/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org)

A security-first AI coding agent harness, written in Rust. Isolation is part of
the harness, not an external container: every command an agent runs goes through
a Landlock + seccomp boundary that fails closed. Claims and non-claims:
[SECURITY.md](SECURITY.md).

> **Pre-alpha.** One question, tools to answer it, a resumable conversation. No
> live session, no interrupt.
>
> Requires Linux 6.10+ with unprivileged user namespaces. Enforced: filesystem
> (Landlock), network (empty netns, or a TCP port allowlist), dangerous syscalls
> (seccomp), process lifetime (PID namespace).

## Try the sandbox

```sh
sandbx sandbox-run -- grep -rn TODO .                        # works: the project you are in
sandbx sandbox-run -- cat /etc/shadow                        # permission denied
sandbx sandbox-run --allow-read /srv -- cat /srv/notes.txt   # works
sandbx sandbox-run --allow-read /srv -- cat /etc/shadow      # permission denied
sandbx sandbox-run -- curl https://example.com               # no network at all
```

### The default policy

Everything is denied unless a flag grants it. Granted without one:

- **read on system binaries and libraries** (`/usr`, `/bin`, `/lib`, `/lib64`);
- **seven environment variables** — see [The environment](#the-environment);
- **read *and write* on the working directory**.

Any path flag — `--allow-read`, `--allow-write`, `--allow-exec` — *replaces* the
working-directory default rather than adding to it: `--allow-read /srv` is read
on `/srv` and nothing else.

That default grants the *directory*, not your toolchain (rustup's
`~/.cargo/bin`, nvm, pyenv live under your home). So `grep` and `cat` need no
flags and `cargo test` needs seven:

```sh
sandbx sandbox-run \
  --allow-exec ~/.cargo/bin --allow-exec ~/.rustup \
  --allow-read ~/.cargo/registry \
  --allow-write . --allow-exec . \
  --allow-write /dev/null --allow-write /tmp \
  -- cargo test --offline
```

- `~/.cargo/bin` the shims, `~/.rustup` the toolchain, `~/.cargo/registry` the
  vendored sources — `--offline` still reads them, and without it cargo reports
  `no matching package named serde_json found`.
- the working directory needs write for `target/` **and** execute for the test
  binary: write does not imply execute.
- `/tmp` for the linker's temporary files.
- `/dev/null` is the trap, and it needs *write*. A build script redirecting a
  child's stdio opens it `O_RDWR`, so `--allow-read /dev` is not enough and you
  get a `PermissionDenied` from inside `build.rs` instead.
- `--offline` because the network is denied; resolving dependencies instead needs
  `--allow-network 443 --allow-read /etc`, which widens what a `build.rs` reaches.

Some working directories are refused rather than granted:

```console
$ cd ~ && sandbx sandbox-run -- true
sandbx: refusing to derive a policy from your home directory /home/you — pass --allow-read PATH and --allow-write PATH for the tree the command needs
```

Refused as a derived root: the filesystem root, `$HOME`, where home directories
live, anything overlapping the system binaries. Every refusal names the flags to
type instead, and the guard governs what `sandbx` derives, never what you ask
for — the `sandbx-grants` crate's `//!` has the whole rule, and `vetted_root`'s
`///` the refusals one by one.

One refusal does govern what you ask for, and no flag lifts it: a granted path
may not reach sandbx's own state — the session store, and the credential file
`auth login` writes. Hence `--allow-read ~` and `--allow-read /` are refused on
both run subcommands.

Read [SECURITY.md](SECURITY.md) first: a write grant over a project tree also
covers `.git/hooks`, `Makefile` and `.cargo/config.toml`, which run outside the
sandbox the next time you build or commit.

### Pinning the program

`--allow-exec` names a path, so it runs whatever is there when the command
starts — paired with write on the same tree, the command can choose its own
binary. `--pin-sha256` names the bytes instead:

```console
$ sandbx sandbox-run --allow-exec /tmp/demo \
    --pin-sha256 "$(sandbx hash /tmp/demo/tool)" -- /tmp/demo/tool
```

- `sandbx hash PATH` prints a digest in the form the flag takes. A mismatch
  refuses the run before anything executes, with both digests on stderr.
- Grants nothing; the program path must be absolute.
- Covers the one program named, not what it spawns: a pinned `/usr/bin/python3`
  is still arbitrary code.
- Refused rather than run unchecked: a `#!` script (pin the interpreter, pass
  the script as an argument), and a program you may execute but not read.

### The environment

The environment is cleared, so a secret in the launching shell does not reach
the command. `--allow-env NAME` passes one through with the value `sandbx` holds;
`--dns-over-tcp` is the one flag that *sets* a value (`RES_OPTIONS=use-vc`).

Granted anyway: `PATH`, `HOME`, `TERM`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`.
Without `PATH`, a bare program name is looked up only in the C library's
fallback (`/bin:/usr/bin`).

### The audit trail

Each run records the policy it ran under and how it ended, on stderr:

```console
$ sandbx sandbox-run --allow-read /srv -- /bin/true
2026-10-28T14:33:42.998120Z  INFO sandbx::audit: decision="spawned" spawn="6dbda.18e2b819e4bc3c87.0" session="-" program="/bin/true" args=[] readable=1 writable=0 executable=4 network="denied" network_ports=0 unix_sockets=false env=7 dns_over_tcp=false dns_names=0 pinned=false
2026-10-28T14:33:43.006933Z  INFO sandbx::audit: decision="exited" spawn="6dbda.18e2b819e4bc3c87.0" session="-" program="/bin/true" code=0
```

Two records per run, tied by `spawn`: one `spawned`, then exactly one of
`exited` or `failed`. Under `sandbx tui` a redirected stderr gets them too. A
terminal stderr is under the screen, so there they go to a file, one per run,
under `$XDG_STATE_HOME/sandbx/audit` (or `~/.local/state/sandbx/audit`), `0600`
in a `0700` directory. Each is written as it happens, and the last line of the
transcript names the file. Nothing expires it, and a command it records can
contain a secret. A file that cannot be opened refuses the run, and once a write
to it fails every further call in the run is refused
([ADR-0026](context/adr-0026-audit-file-under-tui.md)). Seven fields do not read
the way they look:

| field | reads |
|---|---|
| `decision="spawned"` | the *intent* to spawn, written before the helper execs — so it appears for a command that then fails to start — carrying the settled policy |
| `spawn=` | which run this is, unique across processes so several `sandbx` invocations can write one file. Not a pid, which the kernel reuses. `-` on the one `degraded` that belongs to no run, reported while the in-process gate is built |
| `session=` | the session whose transcript holds this run, on every record (the `allowed`, `absent` and `denied` of a file tool too, which carry no `spawn=`, having no run). `-` where there is none: `sandbox-run` has no session, `sandbx agent-run` only with `--session`, and `sandbx tui` always but under `--no-session`. `tui` removes a transcript it started and stored no turn in, so records can name one that is gone |
| `args=` | what the command was asked to do, cut at 512 characters with a `…` where it was cut — so the `-c` string of a `bash` call is on the record, and a longer one only in part |
| `decision="absent"` | a path naming nothing inside a root you granted — no `reason=`. Outside your roots it is a `denied` like any other, so the trail never says which outside paths exist |
| `env=` | how many names were *granted*, not how many crossed: a name `sandbx`'s own environment lacks passes nothing |
| `pinned=` | whether a digest had to match before the exec, not whether it did: a pin that matched leaves no other mark, and a mismatch is already the `reason="pin_mismatch"` record |

A `failed` record carries in `reason=` what refused the run or cut it short —
`timeout` for a `--timeout` kill, `unsupported` for a kernel that cannot enforce,
`landlock` or `seccomp` for one that would not take the ruleset or the filter,
`pin_mismatch` for bytes that are not what was pinned. Read it: each would
otherwise look like a command that ran and exited 1. The set is exhaustive, from
`SandboxError::label`; every record kind, the `degraded` of a best-effort
hardening step included, is documented on `AuditEvent` in
[crates/sandbx-core/src/audit_event.rs](crates/sandbx-core/src/audit_event.rs).

Metadata only, never a command's output, and never on stdout. The command's own
output follows the run, each line of stdout and stderr behind `| ` with control
characters but tab replaced, so a record is the one line starting with a digit
wherever the two streams end up; `--raw-stdout` forwards stdout untouched for a
pipeline that needs its bytes, except where stdout is stderr's own terminal,
file or pipe. For the record alone,
`2>&1 >/dev/null | grep '^[0-9].*sandbx::audit:'`; a plain `2>/dev/null`
discards the command's own stderr too, permission denials included. To keep it,
`2>` a file outside every grant: one a grant reaches, `run.log` in the working
directory of a no-flag run included, refuses the run.

### `sandbox-run` flags

| flag | grants |
|------|--------|
| *(no path flag)*     | read and write on the working directory. Any path flag below replaces this |
| `--allow-read PATH`  | read `PATH`. Repeatable |
| `--allow-write PATH` | write `PATH`. Repeatable |
| `--allow-exec PATH`  | run programs under `PATH` (grants read too). Repeatable |
| `--pin-sha256 HEX`   | refuse the run unless the program named after `--` hashes to `HEX`. Grants nothing, absolute path, once per run |
| `--allow-network`    | IP egress on any TCP port, plus UDP and raw sockets. Shares the host's netns |
| `--allow-network PORT` | IP connect and bind on `PORT` alone, on every host — the kernel matches the port, not the destination. Denies UDP and raw sockets, so names resolve only over TCP. Shares the host's netns. Repeatable |
| `--allow-unix-sockets` | unix-domain sockets. *All* of them, not a chosen path — on a V9 kernel, those inside a granted path |
| `--allow-env NAME`   | inherit `NAME`, with the value `sandbx` itself holds. Repeatable |
| `--allow-dns NAME`   | let `NAME` resolve and nothing else. Grants no path and no port. Repeatable |
| `--dns-over-tcp`     | ask glibc's stub resolver to use TCP, via `RES_OPTIONS=use-vc`. Allowlists no port. Not with `--allow-dns` |
| `--timeout SECONDS`  | kill the command, and every process it spawned, past that. Unset: no limit |
| `--raw-stdout`       | forward the command's stdout as written, not marked `\| ` per line. Needed for binary or CRLF output, which is otherwise corrupted with exit 0. Grants nothing; where stdout is stderr's own stream it is marked anyway |

### Resolving a name

Two routes. Name the hosts the command may resolve, which grants nothing else:

```console
$ sandbx sandbox-run --allow-dns example.com --allow-network 443 \
    --allow-read /etc/ssl/certs -- curl -sSI https://example.com
```

- **It grants no path**, so resolution needs no `--allow-read /etc` — the one
  flag that makes a policy *smaller*. TLS still needs the CA bundle, and that
  read grant is a path flag like any other: it replaces the working-directory
  default. A name you did not list fails at once rather than after a timeout —
  `Could not resolve host`, exit 6.
- **Where `resolv.conf` is a symlink out of `/etc`** — the systemd-resolved
  default — that file gets no read rule and the command gets `EACCES` there.
- **It needs a host where an unprivileged user namespace may mount**, so
  `kernel.apparmor_restrict_unprivileged_userns=1` (Ubuntu's default since 24.04)
  refuses the run rather than leave every name resolving. Narrow fix: an AppArmor
  profile for the `sandbx` binary carrying `userns,`.
- **What it bounds, and the shapes it refuses**, in
  [SECURITY.md](SECURITY.md#what---allow-dns-bounds).

Or leave every name resolvable, over TCP, which is what a port allowlist leaves
room for:

```console
$ sandbx sandbox-run --dns-over-tcp \
    --allow-network 53 --allow-network 443 --allow-read /etc \
    -- curl -sSI https://example.com
```

- `--allow-read` is a path flag, so that line replaces the working-directory
  default: name the command's own tree too, or it loses the read and write it had.
- Where `resolv.conf` is a symlink out of `/etc` — the systemd-resolved default
  — read the target too: `--allow-read /run/systemd/resolve`.
- `--dns-over-tcp` is a request to the resolver inside the command, not something
  `sandbx` enforces, and musl has no equivalent — so this route does not open a
  static musl binary, where `--allow-dns` works on both libcs.

## Authenticate

`agent-run` needs an Anthropic API key. The environment comes first:

```sh
export ANTHROPIC_API_KEY=sk-ant-…
```

Or store it once, and export nothing:

```sh
read -rs KEY && printf %s "$KEY" | sandbx auth login
sandbx auth status   # says which source answered, never prints the key
sandbx auth logout
```

- `auth login` reads stdin and will not prompt, so the key reaches neither your
  terminal, your shell's history nor argv.
- It writes `$XDG_CONFIG_HOME/sandbx/credentials.toml` (or `~/.config/…`) at
  `0600` in a directory at `0700`, and later refuses to read it if anyone but
  you can reach either, naming the `chmod` that fixes it.
- `auth status` exits 0 on a key found, 1 on none, 2 on one refused. A command
  line `auth` would not take exits 64, so a refused file is distinguishable from
  a mistyped flag.
- Exporting the variable wins over the stored key.

The stored key is plaintext; what protects it, and what still reaches it, is in
[SECURITY.md](SECURITY.md).

## Try the agent

`agent-run` asks one question and lets the model use tools to answer it. The same
grants apply, and they are the only thing bounding what the agent reaches:

```sh
sandbx agent-run -- "find the TODO comments under src and list them"
```

That grants the directory you ran it from — also the whole of what a prompt
injection in a file the agent reads can reach. Name a narrower tree, and it
answers by reading that tree alone:

```sh
sandbx agent-run --allow-read ./src -- "find the TODO comments under src"
```

Changing a file takes a second decision — under `agent-run` only the four
read-only tools are approved by default:

```sh
sandbx agent-run \
  --allow-write ./src \
  --allow-tool  edit \
  -- "add a doc comment to every public fn under src"
```

All seven tools are offered to the model — `read`, `write`, `edit`, `ls`,
`grep`, `find`, `bash` — and each one the gate approves still runs through the
same boundary. A path you did not grant is refused there: the model sees a failed
result to work around, and the trail gets one `denied` record per refusal.

The answer streams on stdout; the approved set, then one line per call, goes to
stderr. Read that first stderr line — it is what makes a misplaced `--` obvious,
since `--allow-tool -- write the file` is the bare flag plus a prompt.

```console
sandbx: write /work/notes.md — ran
sandbx: write /etc/hosts — refused by the policy: outside every writable root
sandbx: bash — refused: the `bash` tool is not approved for this run: …
```

To decide each call yourself, `--approve call` asks on your terminal before
every write and every command — `y` for this call, `n` to refuse it, `a` for it
and every later one like it this turn: `write` and `edit` share an `a`, and
`bash` has its own. Read-only calls are not asked about, `--allow-tool` must
still have approved the tool at all, and a run with no terminal refuses to start
rather than falling back to the per-run answer. A long command or file is asked
about a page at a time: enter shows the next, `n` refuses on any, and `y` and
`a` count on the last alone. The per-call lines move to the terminal with the
question, so `2> ~/run.log` cannot leave you answering one call blind.

| flag | |
|------|--|
| `--allow-tool [TOOL]` | approve a tool that does more than read. Repeatable; bare approves all seven. Where `tui` asks per call, it limits which tools it may ask about, and left out it limits none |
| `--approve WHEN`  | `run`, `agent-run`'s default, takes the answer from `--allow-tool` alone; `call`, `tui`'s default, asks per write, edit and command. `a` covers later calls this turn: `write` and `edit` together, `bash` alone |
| `--agent NAME`    | let a named agent answer: a prompt, model and tool list from a file, as below |
| `--model NAME`    | which model to ask, unless the agent sets its own. Default `claude-sonnet-5` |
| `--max-tokens N`  | cap what the model may produce in one round, reasoning included. Default 64000. A tool call cut at the cap does not run and the model is asked for smaller steps; three such rounds in a row end the turn |
| `--max-rounds N`  | cap how many rounds of tool calls one turn may spend. Default 8, plus the wrap-up round below |
| `--no-wrap-up`    | do not spend one more request answering a turn that hit `--max-rounds` |
| `--compact-at TOKENS` | stop sending a resumed conversation's oldest turns once a request passes this many tokens. Off unless given, and lossy: nothing summarises what is left out |
| `--session [ID]`  | save the conversation; bare starts one and prints its id, an id resumes it. Without it `agent-run` saves nothing, and `tui` saves as if it were bare |
| `--no-session`    | `tui` only: do not save the conversation |
| `--system TEXT`   | a system prompt, sent after whatever lines name the run's approved tools and roots |
| `--show-thinking` | print a summary of the model's reasoning on stderr as it arrives. Stored nowhere, and a 400 on models before Claude 4.6 |

An agent is a Markdown file in `~/.config/sandbx/agents/` (or
`$XDG_CONFIG_HOME/sandbx/agents/`), named in lowercase letters, digits and
hyphens. This is `review.md`:

```
+++
description = "Checks changes, never edits"
model = "claude-opus-5-5"
tools = ["read", "ls", "grep", "find"]
+++
You review changes in this repository. Name the file and line of each finding.
```

```sh
sandbx agent-run --agent review -- "what does the last commit break?"
```

Every key is optional, and so is the header. An agent can only narrow a run: a
tool runs if the agent lists it *and* the run offers it, so one listing `bash`
still needs `--allow-tool bash`, or under `tui` your yes. Without `tools` it has
every tool the run offers; with an empty list it has none. A file with an
unknown key, one another user can write, and a symbolic or hard link are
refused, and none is ever read from the directory you run in.

One question, one answer, then the process ends. `sandbx tui` takes the same
flags and draws that turn on a screen instead of streaming it, with the running
call named under the last line of the log. Ctrl-c or escape ends it mid-flight —
a saved session keeping the rounds it finished, and the one it stopped in if it
was running tools, with the output of the call it stopped on withheld, and a
running `bash` command killed and a call that only reads left running, where a
`write` or `edit` finishes first. When the turn ends the screen goes and the
transcript is printed in its place, so the answer stays in your scrollback. It
needs a terminal on stdout, so it refuses a piped run. It asks before each
`write`, `edit` and `bash` unless `--approve run` is given, on the screen, in
rows under the transcript, and one key answers: `y`, `n` or `a`, escape or
ctrl-c refusing the call and ending the turn
([#225](https://github.com/danczw/sandbx/issues/225)). Page down and page up
scroll a question taller than the screen, and `y` and `a` count once its last
row has been shown:

```sh
sandbx tui -- "add a doc comment to every public fn under src"
```

`--allow-tool` limits what it may ask about: with `--allow-tool edit`, a `write`
or a `bash` is refused without a question. `--approve run` asks nothing and
takes `--allow-tool` as the whole answer, as `agent-run` does.

`tui` saves the conversation unless `--no-session` is given. A run that is not
killed ends by printing the command that resumes it, or by removing a session it
started that stored no turn.

Under `agent-run`, `--session` carries a conversation across runs:

```bash
sandbx agent-run --session -- 'remember the number 41'
# sandbx: session 1z8k3p7q started; resume it with --session 1z8k3p7q
sandbx agent-run --session 1z8k3p7q -- 'what number did I ask you to remember?'
```

A session is a plaintext JSONL transcript under `$XDG_STATE_HOME/sandbx/sessions`
(or `~/.local/state/sandbx/sessions`), `0600` in a `0700` directory, holding
whatever a tool read into the conversation. Nothing expires or redacts it, and
resuming one another user can write is refused — [SECURITY.md](SECURITY.md).

| `agent-run` and `tui` exit | means |
|---|---|
| `0` | the model finished its answer |
| `2` | a bound cut the turn short, named on stderr — `--max-tokens` or `--max-rounds`. Out of rounds, one more request answers the turn with no tool, so stdout usually holds a summary a blank line below what arrived before the cap; `--no-wrap-up` skips it, leaving nothing at all if the model opened with a tool call ([#204](https://github.com/danczw/sandbx/pull/204)). A turn whose tool calls `--max-tokens` cut in three rounds in a row ends here too, with no such request ([#598](https://github.com/danczw/sandbx/issues/598)). Under `tui` it also means you interrupted the turn |
| `3` | the terminal went away, so the turn ended there and nobody was watching it. Under `--approve call` that is the terminal it asks on: that call and the ones behind it were refused and no further request was sent. What the turn did before is on stdout and in the session, if one is saved. Under `tui` it is the screen or the keyboard hanging up mid-turn, which ends the turn where it stood: a saved session keeps the rounds it finished and the one it stopped in if it was running tools, and loses it if the model was still writing, so a hangup before the first round finishes streaming stores nothing, the prompt included ([#271](https://github.com/danczw/sandbx/issues/271)). In the wrap-up round after `--max-rounds` it loses only the wrap-up. The audit trail of what it touched is already in its file, or in the one `2>` names |
| `64` | sandbx would not take the command line, so no turn was started and nothing was spawned. The complaint is on stderr, as clap wrote it. `EX_USAGE`, and the same code under every subcommand |
| anything else | it failed before or during the turn, with the reason on stderr. In a saved session, a turn that fails after a round's calls were answered keeps those rounds, and resuming it says so ([#548](https://github.com/danczw/sandbx/issues/548)) |

The table is these two subcommands because `sandbox-run` relays the child's own
code, where a 64 is the child's rather than sandbx's — as a 1, 2 or 3 there
already is.

> **Under `agent-run`, by default nothing asks you before an approved tool call
> runs.** `--allow-tool` is per tool per run, not per call: approve `bash` and
> the model runs every command it chooses. `--approve call`, the default under
> `tui`, needs a terminal, so an unattended run cannot have it. Either way the
> sandbox is the control, not the asking: approve the fewest tools, grant the
> narrowest tree, and read [SECURITY.md](SECURITY.md) first.
>
> `--allow-env ANTHROPIC_API_KEY` is refused here: sandbx makes the provider call
> itself. Every other variable you name is passed in full, so that is the flag to
> think twice about.

## Install

Prebuilt Linux binaries are attached to each
[release](https://github.com/danczw/sandbx/releases), each with a `.sha256`
beside it. Statically linked (musl): no minimum glibc, no runtime dependency
beyond a Linux 6.10+ kernel with unprivileged user namespaces.

The `.sha256` catches a corrupt download, not a swapped one: it sits on the same
page as the archive. From `v0.1.0-alpha.26` on, each archive also carries a
provenance attestation naming the release workflow run and commit that
published it; earlier releases have none. Check it with the
[GitHub CLI](https://cli.github.com/), signed in (`gh auth login`):

```sh
gh attestation verify "sandbx-v<version>-x86_64-unknown-linux-musl.tar.gz" \
  --repo danczw/sandbx \
  --signer-workflow danczw/sandbx/.github/workflows/release.yml
```

`--signer-workflow` is what ties the archive to a release run: `--repo` alone
accepts an attestation from any workflow in the repository.

Or build from source:

```sh
cargo install --git https://github.com/danczw/sandbx sandbx-cli
```

The `sandbx-cli` argument is required — this is a virtual workspace, so the bare
form errors.

## Development

```sh
cargo test --workspace                                 # default suite
cargo test --workspace --features sandbox-integration  # needs Linux kernel ≥ 6.10
cargo test -p sandbx-anthropic \
  --features live-anthropic-tests                      # needs a paid ANTHROPIC_API_KEY
cargo test -p sandbx-turn \
  --features live-anthropic-tests                      # the env key or `sandbx auth`'s
cargo clippy --workspace --all-targets -- -D warnings
git config core.hooksPath .githooks                    # fmt + clippy on commit
```

`unsafe` is forbidden in every crate and spawning a subprocess outside
`sandbx-core` is a clippy error, so the boundary is enforced by the build.

- `cargo doc --open` — the on-ramp for a new engineer: each crate's `//!` says
  what that crate owns and what it refuses.
- `deny.toml` — which crate may depend on which, checked against the graph.
- `context/README.md` — the docs that span crates, in reading order.
- `context/guide-ci.md` — what the hooks run before a commit, and CI after a push.
- `context/guide-testing.md` — what a test must assert, and where it lives.

## License

MIT
