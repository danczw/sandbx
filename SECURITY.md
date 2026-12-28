# Security Policy

sandbx confines what an AI agent can do, so a weakness in that boundary is a bug
in the product. What is claimed, what is not, and how to report what it missed.
The mechanism behind each line is in `context/` and the crate docs.

## Reporting a vulnerability

**Use [private vulnerability reporting](https://github.com/danczw/sandbx/security/advisories/new).**
No public issue for a sandbox escape.

First response within a week. Personal project: no security team, no bounty. You
get an honest assessment, credit if you want it, a public advisory once a fix
ships. Something already under *Known weaknesses* gets the issue number.

## Supported versions

| version | supported |
|---------|-----------|
| latest pre-release | yes |
| anything older | no |

Latest is the highest version number on the
[releases page](https://github.com/danczw/sandbx/releases), not publication
order: pre-1.0 every tag is a pre-release, so GitHub's own "latest" link stays
empty. No backports; fixes ship in the next tag.

## What sandbx claims to enforce

On Linux 6.10+ with unprivileged user namespaces available, for a command run
through `SandboxedCommand`:

| control | mechanism | covers |
|---------|-----------|--------|
| filesystem | Landlock, ABI 5 minimum, negotiated up to the newest ABI the kernel enforces *in full*, hard-required at that level | reads, writes, execution by path, granted separately |
| entry point | SHA-256 over the descriptor the helper execs, when `--pin-sha256` names a digest | which file the one program sandbx executes is, not what it spawns: a rename or symlink swap after the hash cannot redirect the `execve`, a write to the same file can. A mismatch, a `#!` script, or a program granted execute but not read refuses the run before anything executes ([ADR-0011](context/adr-0011-pin-entry-point-by-digest.md)) |
| network | an empty network namespace plus seccomp denial of every socket family but unix, IP and netlink; or, with a port allowlist, Landlock TCP port rules plus seccomp denial of UDP, raw sockets, non-TCP stream protocols, every family but unix and IP, `TCP_ULP` conversion, TCP Fast Open | IP egress, abstract unix sockets and families the netns does not isolate, such as vsock to the hypervisor, when network is withheld; IP connect and bind narrowed to the allowlisted TCP ports when granted per port |
| name resolution | with `--allow-dns NAME`: a `hosts` resolved before the command starts, an `nsswitch.conf` with no `dns` source and a nameserver-less `resolv.conf`, bind-mounted read-only over `/etc` | which names the system resolver (the glibc or musl stub, reading `nsswitch.conf` and `resolv.conf`) returns, not which hosts are reachable; there an unlisted name fails at once, with no nameserver left to ask. A resolver of the command's own, such as DNS over HTTPS or TLS on an allowlisted port, resolves any name. See *[What `--allow-dns` bounds](#what---allow-dns-bounds)* |
| unix sockets | seccomp-bpf on `socket(AF_UNIX)` and a connectionless `socketpair(AF_UNIX)`; Landlock `ResolveUnix` on granted paths from ABI V9 (Linux 7.1) | whether the command may open a unix socket reaching outside itself: one boolean, never a chosen path. A connected `socketpair` is allowed, both halves inside. Which socket it may dial is bounded at V9 only |
| environment | `env_clear`, a name allowlist (`SandboxPolicy::allow_env`), then the constants `SandboxPolicy::imposed_env` sets | which variables the command inherits: everything unnamed is dropped at every spawn stage |
| descriptors | the innermost helper stage closes every descriptor above stderr before installing seccomp and Landlock; a descriptor table it cannot list refuses the run | the command inherits stdin, stdout and stderr only, so a descriptor the harness inherited without `CLOEXEC` does not cross. One passed on purpose (a make jobserver, systemd's `LISTEN_FDS`) is closed too |
| syscalls | seccomp-bpf | a denylist, plus a foreign architecture killed outright. See *[The syscall denylist](#the-syscall-denylist)* |
| process state | prctl, rlimit, capset | `no_new_privs`, `RLIMIT_CORE=0`, empty effective/permitted/inheritable/ambient capability sets (bounding set best-effort, see below) |
| process lifetime | PID namespace whose init is sandbx's own process, a process group, and `PR_SET_PDEATHSIG` armed in both helper stages | every process the command spawned, `setsid` included, is killed when the call ends or the harness dies |
| process signalling | PID namespace, a process group made inside it, Landlock signal scope from ABI 6 (Linux 6.12) | a command cannot signal or name a process outside its namespace, `kill(0, …)` included |

### What `--allow-dns` bounds

- **Resolution, not connection.** An IP literal, or an address already held,
  still reaches an allowlisted port.
- **Only the system resolver is bounded.** DNS over HTTPS or TLS to a nameserver
  on an allowlisted port (443, 853), or any resolver inside the command, answers
  for every name. It reaches nothing an IP literal could not.
- **It grants no path.** The read rules are on the bound files only.
- **Only `hosts` and `networks` change in `nsswitch.conf`**, rewritten to
  `files`. Every other database (accounts in `systemd`, `sss`, LDAP) still looks
  up as on the host.
- **Refused shapes**, each leaving a nameserver that answers for every name:
  `--dns-over-tcp`, bare `--allow-network`, `--allow-unix-sockets` (nscd), or 53
  in the port list; on the CLI also a name allowlist with no IP egress. A
  symlinked `/etc/hosts` or `/etc/nsswitch.conf` is refused too. A symlinked
  `resolv.conf` is bound over its target with no read rule, so reads there fail
  with `EACCES` unless another grant reaches it.
- **Needs a host where an unprivileged user namespace may mount.** Under Ubuntu's
  `kernel.apparmor_restrict_unprivileged_userns=1` the run is refused.

Mechanism and reasons:
[context/guide-sandboxing.md](context/guide-sandboxing.md) and
[ADR-0015](context/adr-0015-resolve-names-through-hosts-file.md).

### The syscall denylist

Beyond the network calls a port allowlist must shut, seccomp-bpf denies:

- process inspection and handles on other processes, `pidfd_getfd` and
  `perf_event_open` included;
- namespace manipulation, and creation on every route: `clone` filtered per
  `CLONE_NEW*` flag, `clone3` answering `ENOSYS`;
- reshaping the filesystem: `mount`, `open_tree`, `open_tree_attr`,
  `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`,
  `umount2`, `pivot_root`, `chroot`;
- loading kernel code (the module calls, `bpf`, `kexec_load`), the keyring,
  `userfaultfd`, `memfd_create`, `io_uring`;
- filesystem notification marks, `inotify_add_watch` and `fanotify_mark`,
  which Landlock does not mediate;
- `reboot`, `swapon`, `swapoff`.

A foreign architecture (i386 on `x86_64`, AArch32 on `aarch64`) is killed
outright; the x32 ABI is refused wholesale.

### Six properties that matter as much as the list

- **It fails closed.** A kernel that cannot enforce the ABI 5 baseline is
  refused, and so is a ruleset only *partly* applied.
- **It is default-deny at the library level.** A `SandboxPolicy` grants nothing
  until something is added; `SandboxPolicy::default()` passes no variables. The
  CLI opts into read on the system binaries and libraries, a handful of
  variables, and, with *no* path flag, read **and write** on the working
  directory, which any path flag replaces. Six shapes of working directory are
  refused outright; the `sandbx-grants` crate docs list them.
- **Grants do not widen each other, with one exception.** Read does not confer
  execute; write confers neither, so a write-only directory stays unreadable.
  `allow_read_execute` grants both; nothing else grants execute. The CLI pairs
  read with every `--allow-write`. The mapping is pinned by tests CI runs on
  x86_64, aarch64 and the static-musl target the release ships
  ([ADR-0003](context/adr-0003-one-axis-table.md),
  [context/guide-ci.md](context/guide-ci.md)).
- **What sandbx keeps for itself is out of a grant's reach.** The CLI refuses a
  path grant reaching the session transcripts, the audit files of `tui`, the
  credential file, the agent files, or the regular file stderr is written to,
  which holds the audit trail of any other run, above or below, on every axis,
  with no override: `--allow-read ~` and
  `--allow-read /` are refused, and so is a no-flag run with `2> run.log` in the
  working directory. The system paths every run grants count, so a `HOME`,
  `XDG_STATE_HOME` or `XDG_CONFIG_HOME` under `/usr` refuses every run; an XDG
  override leaves the default under `HOME` refused too. Reaching is judged on
  every spelling the mount table gives an owned path and on the `(dev, ino)` of
  it and its ancestors; an unreadable mount table refuses the run, and an
  automount not yet triggered is not seen
  ([#561](https://github.com/danczw/sandbx/issues/561)). sandbx clears its own
  dumpable flag, so `/proc/<harness-pid>/environ` is refused even to your uid
  ([ADR-0016](context/adr-0016-refuse-grants-over-owned-paths.md),
  [ADR-0017](context/adr-0017-conceal-harness-process.md)).
- **An agent file cannot widen a run.** A tool runs if the agent lists it and
  the run offers it, so a file listing `bash` runs none without `--allow-tool
  bash`, or under `tui` without the operator's yes, and an empty list runs
  nothing, reads included. No key names a path, the network or the environment.
  Files are read from `$XDG_CONFIG_HOME/sandbx/agents`, else
  `~/.config/sandbx/agents`, never from the working directory, once and before
  the first request. Refused: a file sandbx cannot parse, one another user can
  write or owns, one with a second hard link, a symbolic link, and a directory
  that is a symbolic link or that another user can write or owns
  ([ADR-0025](context/adr-0025-agents-only-narrow.md)).
- **The path a grant was vetted as is the path the kernel is told about.** Each
  grant carries the `(dev, ino)` the harness vetted. The helper refuses the run
  unless each rule's descriptor reads back as the granted spelling and that
  pair, and `FsGuard` re-checks the root on every access. A granted directory
  replaced by `rename(2)` is refused; a granted name that became a symlink is a
  root to neither layer, though both follow it
  ([ADR-0018](context/adr-0018-pin-grants-to-vetted-object.md)).

## What sandbx does *not* claim

- **Non-Linux is unsupported.** `sandbx-core` does not build for it.
- **The harness process itself is not sandboxed**, nor the helper's supervisor
  stage, which runs with your privileges and no Landlock or seccomp. It reads
  `/proc/self/exe` and, under `--allow-dns`, the host's `nsswitch.conf` and
  whatever `getaddrinfo` touches; it writes the user namespace's identity maps
  and the files bound over `/etc`. Any dependency linked into the binary runs
  with the harness's privileges.
- **The helper is re-executed by inode** through `/proc/self/exe`, so a binary
  renamed over sandbx's path cannot redirect the next spawn. Not covered: an
  explicit path given to `SandboxedCommand::helper`, and the *next* `sandbx`
  invocation after a replacement. A no-flag run from a user-level install prefix
  (`~/.cargo/bin`, `~/.local/bin`) grants write over the binary; a
  `/usr`-rooted prefix is refused.
- **In-process tools check a root, then resolve beneath a held descriptor where
  the kernel allows it.** `FsGuard` resolves each access with
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` from a descriptor measured
  against the grant's pin, so a substitution after the check refuses. Three
  cases fall back to check-then-open by path, a window of a few syscalls per
  single-path tool and the whole walk for `find` and `grep`: a kernel below 5.6,
  a grant naming a file, and a granted name swapped during startup. Only the
  last is logged, as `degraded` at `INFO`, and not when the name now holds a
  regular file. A grant on a filesystem with no backing device (network,
  autofs) is refused after it remounts. The bare `FsGuard::check_read` and
  `check_write` bound nothing after the check. Shapes: the `FsGuard` TOCTOU row
  of [context/guide-sandboxing.md](context/guide-sandboxing.md)
  ([#230](https://github.com/danczw/sandbx/issues/230),
  [#275](https://github.com/danczw/sandbx/issues/275)).
- **`read`, `write` and `edit` handle regular files only**, refused after the
  open: a device node in a granted root is still opened (`O_NONBLOCK`,
  `O_NOCTTY`), so a driver acting on open or close does
  ([#544](https://github.com/danczw/sandbx/issues/544)).
- **The pin cannot see a reused inode.** A granted directory deleted and
  re-created can get its inode number back (every time on ext4, measured) and
  then passes both layers. Beneath a held descriptor this fools the verdict, not
  the access; on the by-path fallback it fools both. It takes write access to
  the root's parent
  ([ADR-0018](context/adr-0018-pin-grants-to-vetted-object.md)).
- **Write access to a project tree is write access to what you run in it next.**
  `.git/hooks/*`, `.git/config`, `.cargo/config.toml`, `Makefile`,
  `package.json` scripts, `rust-toolchain`, or `sandbx` itself in a build tree
  or install prefix run unconfined at your next `git commit` or `cargo build`.
  Grant read; keep write to a scratch directory.
- **A pin covers the entry point, not the code the run executes.** After the
  pinned `execve` the program may run anything the filesystem policy permits,
  the default `/usr`, `/bin`, `/lib`, `/lib64` included; a pinned `python3` does
  not pin its script ([#146](https://github.com/danczw/sandbx/issues/146)).
- **A pin does not catch a write to the pinned file.** `ETXTBSY` starts at
  `execve`, so a writer holding the binary open for write, inside the sandbox
  through a grant or outside it, can patch it between the hash and the exec
  ([#554](https://github.com/danczw/sandbx/issues/554)). Pin a binary nothing
  else can write.
- **System directories are not refused by name.** The derived default refuses
  the trees it grants execute on, not `/etc`, `/var`, `/proc` or `/sys`: a
  no-flag run from `/etc` as root gets write there.
- **The boundary is enforced by convention plus tooling.** `unsafe` is forbidden
  workspace-wide and spawning outside `sandbx-core` is a clippy error (allowed
  only in the dev-only `sandbx-helper-fixture`), but a contributor can add raw
  syscalls, and the lint cannot see dependencies: crossterm forks `tput` from
  `PATH` when it cannot read the terminal size, which `tui`'s key reader can
  still trigger when a resize races a hangup
  ([#269](https://github.com/danczw/sandbx/issues/269)).
- **Approval is not enforcement.** `agent-run` takes it per tool per run by
  default, `--approve run`, and `tui` per call, `--approve call`
  ([#165](https://github.com/danczw/sandbx/issues/165),
  [#596](https://github.com/danczw/sandbx/issues/596)). The four read-only tools
  run unasked under both. Under `run`, `write`, `edit` and `bash` are refused
  until `--allow-tool` names them, and then every call to one runs, one a prompt
  injection induced included. `call` asks per write, edit or command: under
  `agent-run` only about tools `--allow-tool` named, under `tui` about all three
  unless `--allow-tool` names fewer. It shows the command, path, content or text
  whole, taking a yes only once its end has been on screen
  ([#563](https://github.com/danczw/sandbx/issues/563)): shown is not read, and
  an `a` covers later calls this turn that are never shown, every `write` and
  `edit` after either, and every `bash` after a `bash`. A path that is a symlink
  is shown as sent, not as the file it leads to
  ([#585](https://github.com/danczw/sandbx/issues/585)). Under `call`,
  `agent-run` refuses to start without a terminal. Each question line opens with
  `sandbx:` in inverse video, which the stripped arguments cannot produce, and
  under `tui` keys typed before the question is drawn, or within 700 ms of it or
  of the last key, are discarded. The model's text can still print a line that
  looks like sandbx's own: newlines pass, and a piped stdout gets control
  characters raw, and a pipe into a program drawing on the same terminal (`|
  cat`) can erase earlier lines. Under `tui`, without the kitty keyboard
  protocol, a held key's first repeat can answer where the terminal's repeat
  delay exceeds 700 ms. A terminal lost mid-run refuses the pending call and
  exits 3 ([#218](https://github.com/danczw/sandbx/issues/218),
  [#264](https://github.com/danczw/sandbx/issues/264)); a command line sandbx
  would not take exits 64 first, so no run's code is reached by mistyping a flag
  ([#265](https://github.com/danczw/sandbx/issues/265)). The model is told the
  granted roots as absolute host paths. Only the sandbox bounds where an
  approved tool reaches
  ([ADR-0010](context/adr-0010-approval-gate-before-spawn.md),
  [ADR-0027](context/adr-0027-ask-by-default-under-tui.md),
  [ADR-0021](context/adr-0021-lost-operator-ends-turn.md)).
- **An agent's tool list bounds which tools run, not what one does.** An agent
  with `bash` and no `read` still reads files through `bash`, within the grants.
  Its prompt is instructions to a model, which can ignore them.
- **A saved session is a plaintext transcript on your disk, and `tui` saves one
  by default.** `--no-session` turns that off; `agent-run` saves only under
  `--session`. It holds prompts, replies, and every tool call's arguments and
  output as JSON lines under `$XDG_STATE_HOME/sandbx/sessions`, else
  `~/.local/state/sandbx/sessions`: a secret any tool read is in it, with no
  encryption, redaction or expiry. Nothing deletes a stored turn; `tui` removes
  only a transcript it created that holds none. A stop while the model is still
  writing loses that round, text you already saw included, and one before the
  first round finishes stores nothing. A call still running when a turn stops is
  stored with its output withheld; what it did still stands. A failed turn keeps
  only the rounds whose calls were answered
  ([#271](https://github.com/danczw/sandbx/issues/271),
  [#548](https://github.com/danczw/sandbx/issues/548)). Enforced: directory
  `0700`, file `0600`, a resume refused when another user can write or owns
  either, and one another user can only read resumed with a warning. A torn
  append resumes from its last whole line
  ([#547](https://github.com/danczw/sandbx/issues/547)). A session open in
  another run is refused by an advisory `flock`, which binds sandbx from
  0.1.0-alpha.28 and nothing else. Path grants reaching the store are refused
  ([#173](https://github.com/danczw/sandbx/issues/173)); a copy or hard link of
  a transcript is not protected
  ([ADR-0012](context/adr-0012-on-disk-state-modes.md)).
- **Under `tui`, the audit trail of a terminal stderr is a plaintext file, with
  no expiry.** Each record is written as it happens, one file per run, under
  `$XDG_STATE_HOME/sandbx/audit`, else `~/.local/state/sandbx/audit`, directory
  `0700`, file `0600`, so a killed process loses none already written; a power
  loss can. It is written under `--no-session` too, and it records commands,
  which can contain a secret. A file that cannot be opened refuses the run, and
  after a write that fails every further call in the run is refused, while calls
  already approved finish unrecorded. A write that stalls holds its call, and a
  stop cannot end a `bash`, `write` or `edit` held so, only killing sandbx can.
  A redirected stderr gets the records instead, and there a failed write stops
  nothing
  ([ADR-0026](context/adr-0026-audit-file-under-tui.md)).
- **Only a spawned command's wall-clock time is bounded**: `bash` at 90 seconds
  by default, `sandbox-run` by an opt-in `--timeout`. The in-process tools are
  bounded by work
  ([`ToolLimits`](crates/sandbx-tools/src/tool_limits.rs)), not time, so a read
  on a stalled filesystem holds its thread until exit. No CPU, memory or
  process-count limit: a fork bomb runs until the call ends.
- **A stop cannot interrupt a `write` or `edit`, and abandons a read.** A stop
  on `tui` kills a running `bash` and stops waiting for `read`, `ls`, `grep` or
  `find`, which run on until done or exit; a running `write` or `edit`
  completes. Nothing already done is undone
  ([#26](https://github.com/danczw/sandbx/issues/26)).
- **A bound on the harness's own loop is not a containment claim.**
  [`TurnLimits`](crates/sandbx-turn/src/turn.rs) caps model requests per turn
  and each one's time, from opening it to its last event, not the tool calls
  between them: sandbx's own work, not what a command can reach.
- **A command killed by a signal reports as exit `128 + n`, not as signalled**,
  since the status passes through the namespace's init.
- **A port allowlist is not a destination allowlist.** `--allow-network 443`
  reaches port 443 on every host: Landlock matches ports only, and seccomp
  cannot read `connect`'s address. Per-host enforcement is declined: a seccomp
  notifier bounds addresses, not hosts, and a proxy is cooperation, not
  enforcement ([#512](https://github.com/danczw/sandbx/issues/512)); and
  `--allow-dns` does not bound destinations either
  ([#145](https://github.com/danczw/sandbx/issues/145)). Under a port list name
  resolution, QUIC, HTTP/3, `ping` and kTLS fail; README's *Resolving a name*
  has two ways round the first, one of which leaves every name resolvable. It
  stops a command reaching an SSH port or a database, not one exfiltrating over
  HTTPS. It is also wider locally than no network: the command joins the host's
  network namespace, so host loopback on an allowlisted port is reachable, and
  the host's abstract unix sockets sit behind only the `AF_UNIX` denial, which
  `--allow-unix-sockets` lifts. `bind` is refused on every unlisted port,
  `bind(0)` included
  ([ADR-0009](context/adr-0009-tcp-only-under-port-allowlist.md),
  [ADR-0014](context/adr-0014-no-per-host-egress.md)).
- **Unix sockets are all-or-nothing.** `--allow-unix-sockets` grants every
  pathname socket the command can reach: an ssh-agent, a docker socket, the
  session bus. Below Landlock ABI V9 (Linux 7.1) a hardcoded `/run/docker.sock`
  is dialable with no grant naming it; from V9 the flag confers `ResolveUnix`
  only on granted paths.
- **A variable you pass through is passed in full**, verbatim, to the command
  and everything it spawns; no redaction or per-tool scoping
  ([ADR-0013](context/adr-0013-no-tool-credential-broker.md)). The one
  exception: the agent subcommands refuse `--allow-env ANTHROPIC_API_KEY`, by
  that name only, against operator mistakes; `sandbox-run` passes it. An
  exported key sits in the harness's environment, whose `/proc` entry sandbx
  conceals ([#192](https://github.com/danczw/sandbx/issues/192)); a `/proc`
  grant lets the in-process tools read the `environ` of other same-uid
  processes, which a sandboxed command is refused.
- **A stored credential is protected from other users, not from the agent.**
  `auth login` writes `$XDG_CONFIG_HOME/sandbx/credentials.toml` at `0600` in a
  `0700` directory, and sandbx refuses to read it if either has a group or other
  bit set; rotate rather than `chmod`. `auth logout` removes a key from a
  too-wide file unless it is linked, and both refuse a symlinked or hard-linked
  file. The key is plaintext, readable by your uid and root. Grants reaching it
  are refused ([#184](https://github.com/danczw/sandbx/issues/184)); a hard link
  to it inside a granted tree is not detected. Anything running as you outside
  sandbx can read it.
- **The audit trail shares stderr with the command, marked, not separated.**
  `sandbox-run` replays the command's stdout and stderr with every line behind
  `| ` and each control but tab, and each invisible character, replaced, so a
  record is the one line that starts with a digit and the command cannot move
  the cursor back over one, wherever the two streams are merged
  ([#551](https://github.com/danczw/sandbx/issues/551)). `--raw-stdout` gives
  that up for stdout unless stdout is stderr's own terminal, file or pipe: two
  streams merged after sandbx, by `ssh` or `docker` without `-t` or a CI log,
  are then forgeable. Line means a line of the stream: on a terminal a long line
  wraps, and the row it wraps onto is unmarked, so judge the trail from a file
  or a `grep`. A log is protected only where sandbx can see it: a hard link to
  the log inside a granted tree is not detected.
- **The policy is visible to the command.** `/proc` inside the sandbox is the
  host's, not remounted for the PID namespace, so it shows host PIDs, and the
  supervisor's `cmdline` exposes the granted paths and allowlisted variable
  names. Values never travel there.
- **The capability bounding set is cleared best-effort.** Where an LSM strips
  `CAP_SETPCAP` in the user namespace (AppArmor's
  `restrict_unprivileged_userns`, default on Ubuntu 24.04+), it stays as
  inherited, logged as `degraded` at `INFO`; with the other four sets empty and
  `no_new_privs` set, no capability can be raised. The audit channel's write end
  is the helper's fd 0. Landlock refuses the command's open of it through
  `/proc`, even under a write grant there. The in-process tools run outside
  Landlock, so do not grant one
  ([ADR-0008](context/adr-0008-helper-audit-over-stdin.md)).
- **Denying `memfd_create` does not stop a descriptor being executed.** One
  obtained another way runs through `/proc/self/fd/N`. Landlock's execute rules
  bound a file on a mounted filesystem; a memfd lives on an internal mount
  Landlock does not check, so one received over a granted unix socket
  (`SCM_RIGHTS`) executes whatever it holds.
- **The sandboxed command is not non-dumpable.** `execve` resets the flag, so it
  has no ptrace-attach protection; `RLIMIT_CORE=0` still suppresses core dumps.
- **A release archive's provenance says which run published it**, not that the
  build is trustworthy: a compromised build is attested all the same, and the
  runner image, the toolchain and `musl-tools` are outside it. sandbx checks
  nothing on download; it protects only users who run `gh attestation verify`
  with `--signer-workflow`, on releases from `v0.1.0-alpha.26` on. The `.sha256`
  beside each archive detects corruption only.

## Known weaknesses

Open, and public on purpose: a sandbox that hides its gaps is worse than one
that names them.

None currently known that let a command reach outside the boundary. Track them
with the [`security` label](https://github.com/danczw/sandbx/labels/security),
which carries exactly one `severity:` rung beside it:

- [**`severity:high`**](https://github.com/danczw/sandbx/labels/severity%3Ahigh):
  escape, or execution that is not restricted as claimed.
- [**`severity:medium`**](https://github.com/danczw/sandbx/labels/severity%3Amedium):
  contained, but only under a condition the sandbox does not itself enforce.
- [**`severity:low`**](https://github.com/danczw/sandbx/labels/severity%3Alow):
  contained and enforced, but narrower or wider than documented.

A rung states what the mechanism guarantees, not how likely the condition is, so
it moves only when the guarantee changes, not because something is hard to reach
or a workaround exists elsewhere.

No open `severity:high` is the same statement as the first sentence above; if
one is filed, that sentence changes with it.

## Not vulnerabilities

Documented behaviour, closed as such: the behaviour each non-claim above
describes, and:

- A command using what it was granted: reading or executing under
  `--allow-read`, the system binaries granted by default, a variable from
  `--allow-env` or the CLI's startup set (`PATH`, `HOME`, `TERM`, `LANG`,
  `LC_ALL`, `LC_CTYPE`, `TZ`), and with no path flag the working directory, read
  and write.
- A command *reading* a path the CLI granted write on. The CLI grants read with
  write; the library keeps them apart (`SandboxPolicy::allow_write`).
- Under a path flag, the command starting in the first *directory* granted
  write, else read, else in sandbx's own working directory.
- A path grant refused for reaching sandbx's own state, on a host with nothing
  stored too, and every run refused while `HOME`, `XDG_STATE_HOME` or
  `XDG_CONFIG_HOME` sits under `/usr`, `/bin`, `/lib` or `/lib64`: *What sandbx
  keeps for itself is out of a grant's reach*.
- An agent subcommand refusing `--allow-env ANTHROPIC_API_KEY` while the
  variable is unset; `sandbox-run` passing it.
- A tool reporting a missing file inside a granted root. Outside every root,
  absence and refusal look the same: an in-grant symlink pointing out is refused
  by the in-process tools whatever its target, and a loop likewise
  ([#187](https://github.com/danczw/sandbx/issues/187)). `bash` can `test -e`
  or `stat` any path, size and timestamps included, since Landlock does not
  govern path resolution or metadata: polling a known name still shows when it
  changes, with the notify marks denied.
- No core dump of sandbx itself, and `gdb -p` or `strace -p` against it refused.
- Refusal on a kernel older than 6.10, with Landlock disabled, or without
  unprivileged user namespaces; failure to build for a non-Linux target.
- A command outliving a killed supervisor (on an untimed call) or harness, on a
  kernel that does not deliver the parent death signal
  ([#540](https://github.com/danczw/sandbx/issues/540); WSL2 per
  [#272](https://github.com/danczw/sandbx/issues/272)). The survivor stays
  confined: unreaped, not unrestricted.
