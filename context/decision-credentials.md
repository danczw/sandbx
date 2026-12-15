# Decision: where a credential comes from, and what a sandboxed tool is handed

Two problems with two different answers. The first part is the *harness's own*
provider call — sandbx authenticating to Anthropic. The second is a credential a
**sandboxed tool** needs: a tool call that legitimately needs a secret — `bash`
running `gh` — has one option, and it is `--allow-env NAME`, which hands over the
value in full. That part is why nothing better is offered, and what is offered
instead. The mechanism that exists is `decision-policy.md`; what
enforces any of it is `guide-sandboxing.md`.

Both rest on a sandboxed command not inheriting the harness's environment (#98):
the policy names what crosses, so a key in sandbx's environment is not in the
child's.

## The harness's own key

Three tiers were designed and two are built. The second source exists so a user
with no `ANTHROPIC_API_KEY` exported can still authenticate (#109).

| Tier | Source | Where |
|---|---|---|
| 1 | `ANTHROPIC_API_KEY` from the environment, trimmed by `nonblank` | `sandbx-auth/src/key.rs`, wrapped in `secrecy::SecretString` |
| 2 | OS keyring | dropped, below |
| 3 | `$XDG_CONFIG_HOME/sandbx/credentials.toml` at `0600` | `sandbx-auth/src/key.rs`, over its `store.rs` |

The two live tiers are tried in that order, and the order is the point: exporting
a variable overrides the stored key for one shell without an `auth logout` first.
`auth status` names which answered, and spends three exit codes to do it — 0
found, 1 neither source has one, 2 a source could not be read. The 1 and the 2 are
deliberately different values: a script running `auth status || auth login` would
otherwise log in over a credential it was merely refused.

A tier-3 file is refused rather than read when any group or other bit is set on
the file *or* on the directory holding it, because a file that was already
disclosed cannot be undisclosed by using it, and a directory another user may
write is one they can substitute a file in. The directory is the canonicalised
one, so a symlinked credential is judged by where the key actually sits rather
than by where the link does. Writing follows no link: `login` renames over the
path and `logout` unlinks it, both acting on the link itself, so both refuse a
symlinked file rather than report a key replaced or removed that still sits at
the target. Acting on the target instead would mean `chmod 0700` on a directory
the operator chose, such as a dotfiles repository. Refused, never repaired: a
mode sandbx quietly narrowed would hide that the key needs rotating. `auth
logout` is the one command that tolerates a too-wide file, because refusing
there would leave the exposed key on disk in order to protect it.

A parse failure reports a line number and withholds the parser's own message.
`toml::de::Error` quotes the line it failed on, and for a hand-written
`api_key = sk-ant-…` missing its quotes that line is the key.

`auth login` takes the key on stdin and refuses a tty rather than prompting. A
prompt would echo the key into the terminal's scrollback, and the obvious
alternative — an argument — would publish it through `/proc/<pid>/cmdline` to
every process on the host. Refusing a tty means the documented idiom is
`read -rs KEY && printf %s "$KEY" | sandbx auth login`, which keeps the key out of
scrollback, shell history and argv alike. The refusal is tested through an
injected `Device`; nothing drives it from a real terminal (#496).

Where the credential file lives, what mode it is created with and why its mode
rule differs from a session transcript's is in
[decision-on-disk-state.md](decision-on-disk-state.md), which covers both of
sandbx's on-disk roots.

### Why the keyring was dropped

Tier 2 is not deferred and there is no issue for it. It would buy less than it
costs:

- The Linux backend is secret-service, which links a D-Bus client stack and
  session crypto into the harness process. That collides with a rule
  [SECURITY.md](../SECURITY.md) already states — anything linked into the binary
  runs with the harness's privileges, not a tool's — making it the largest new
  attack surface in the binary, guarding a secret a `0600` file also guards.
- It is unavailable where sandbx runs. secret-service needs a session bus and an
  unlocked collection: absent headless, in a container, in CI, over plain ssh. The
  `linux-native` backend is the kernel keyutils session keyring, which is
  memory-only and gone at logout, so it is not storage.
- Release binaries are static musl, and `linux-native` wants libkeyutils (C).
- "Keyring, else file" is a fail-open shape: misreading a locked collection as an
  absent item authenticates with a different credential than the one stored.
- Linux secret-service has no meaningful per-application ACL — any process running
  as you can ask the daemon. Against a local attacker already running as your uid
  both tiers fall, and the file is at least inspectable.

## What handing a sandboxed tool a credential would cost

### The only mechanism today passes the value whole

The environment allowlist is by name. `--allow-env GH_TOKEN` reads the value out
of the harness at spawn time and puts it in the child's `environ`, where it is
readable at `/proc/<pid>/environ` by the same uid and inherited across every
`exec` the command makes. There is no redaction, no partial value and no per-tool
scoping, so the allowlist decides *whether* a secret is shared and never how much
of it.

The case that made this concrete is sandbx's own key. `agent-run` resolves
`ANTHROPIC_API_KEY` from the harness's environment, so naming that variable
handed a live provider key to a process whose arguments a model chose while
reading untrusted text.

### A placeholder needs a proxy, and the proxy was declined

The shape OpenShell implements: the sandboxed process sees an opaque
placeholder, and a TLS-terminating proxy substitutes the real credential per
request, only for a destination matching the credential's scope. The secret
never enters the child's memory.

Every component of it — the listener the command can reach, the interception that
catches an uncooperative program, the TLS termination that makes the allowlist
about names, and the resolver that answers for those names — is priced in
`decision-port-allowlist.md`, which reaches the same verdict from the destination
side. Substitution leaves with the termination it needs to read a request, and
the resolver is the one piece that stands without the rest — `--allow-dns NAME`
(#145).

Nor is the dependency free. No crate depends on a server-side HTTP stack: hyper
arrives as `reqwest`'s client, and its `server` feature only through `wiremock`,
a dev-dependency. A new network-facing service with a new trust boundary is a
large thing to add to a project whose claim is that the boundaries are kernel
ones.

### Interception is cooperation, and sandbx ships the binary that defeats it

`HTTP_PROXY` binds only programs that read it, and only for HTTP. A transparent
redirect needs `nftables` rules inside a network namespace, which needs
privileges sandbx does not hold. An `LD_PRELOAD` shim on `connect` is stepped
around by a static binary and by a direct syscall — and the release artifacts are
static musl, so the project's own binaries defeat its own interception.

Write the claim out and the verdict is in the sentence:

> sandbx replaces a credential with a placeholder and resolves the real value only
> for requests whose destination matches its scope — provided the program honours
> `HTTP_PROXY`, is not statically linked and does not `connect` directly; and
> provided you install the CA sandbx generates, after which sandbx reads every
> byte the tool sends.

A claim that cannot be written plainly is the signal the mechanism is not one.

### Termination would widen the boundary it is meant to narrow

Resolving a credential per request means reading the request, which means
terminating TLS, which means the sandboxed command trusts a CA sandbx controls.
Two things follow, both in the wrong direction. The command can be
man-in-the-middled for every destination, not only the credential's. And the
harness reads plaintext it previously could not — bodies a tool sent to a service
that has nothing to do with the secret.

Against the threat this exists for, a model choosing a tool call's arguments from
untrusted text, that is a larger exposure than passing the variable.

### A broker needs a channel the sandbox does not have

The other shape: the credentialed operation runs in the harness, which holds the
secret, and the child asks for it over a channel. Enforcement would be positional
— no step moves the secret — which is weaker than a kernel refusal but honest.

There is no channel. A descriptor of its own was tried and rejected for the audit
log; `decision-helper-audit-channel.md` has the finding, and it is the same here:
`unsafe_code` is forbidden workspace-wide, safe adoption child-side needs
`OwnedFd::from_raw_fd` or `BorrowedFd::borrow_raw`, and the only descriptors `std`
hands a child without `unsafe` are 0, 1 and 2. The kernel half works; the safe
adoption does not exist. The remaining options each buy the secret's privacy with
a wider sandbox:

| Channel | What granting it costs |
|---|---|
| loopback TCP | `--allow-network <port>` drops `CLONE_NEWNET`, so the command runs in the host netns and reaches that port on every routable host, host loopback included |
| unix socket | `--allow-unix-sockets` is all-or-nothing: every pathname socket the filesystem policy can reach, the ssh-agent and the docker socket among them |
| stdin/stdout | already spent on the command's own I/O, which `bash` exists to relay |

"sandbx keeps the credential out of the tool's memory by granting the tool a
network it did not previously have" refutes itself.

### An in-harness built-in would work, and none is built

A built-in whose body performs the operation in-harness needs no channel, the
tool-call protocol being one already: the model sends arguments, the harness
holds the secret and makes the request, and the child never has the value. The
enforcement is positional, the same kind as the `ANTHROPIC_API_KEY` refusal.

None is built (#186), because no caller names the operation. A general
"make an authenticated request" tool is the declined proxy again, with an
unbounded destination. A narrow one (one host, one credential, a fixed set of
operations) is a capability rather than a hole, but only a real caller can say
which host and which operations. And each one is egress the model steers from
the harness, the one process sandbx does not sandbox.

A proposal for one has to bring all of these, or it reopens #186 rather than
closing it:

- **A `RiskLevel` that `--approve call` always asks about.** `ReadOnly`,
  `Writes` and `Executes` each describe the filesystem or a spawn; an
  authenticated request is none of them, and per-call consent matters most here.
- **A stop that reaches it.** An abandoned call runs to completion on its
  blocking thread (`run_turn`'s doc), so a request could leave after the
  operator stopped the turn. The tool is one a stop kills, or one that waits like
  `write` and `edit` and says so.
- **A credential source of its own.** Tier 1 is sandbx's provider key; a second
  credential is not obviously the same store or the same lifetime.
- **An audit record that counts.** A request made on the model's behalf is a
  decision, and `AuditEvent` records metadata, never output.
- **A prompt that fits `CallGate`.** Neither method may wait on anything the
  runtime drives, and the question renders in two places: the controlling
  terminal under `agent-run`, the `tui` screen under `tui`.

### What is left is a refusal, and it is one

`agent-run` refuses `--allow-env ANTHROPIC_API_KEY` — the one name tier 1
dereferences. The claim, plainly:

> sandbx makes the provider call in-process, so no tool call needs that value, and
> `agent-run` will not pass it. Every other variable you name is still passed in
> full.

Enforcement is positional and complete: the value does not reach the child because
no step puts it there. The refusal is decided from argv before a policy is
derived, before a key is read, and before a request goes out, so it needs no
channel, no proxy, no dependency and no field on `SandboxPolicy`.

It is worth being exact about how much this buys. The flags are the operator's — a
hijacked turn cannot pass `--allow-env`. What it removes is operator error:
exporting the key for `agent-run` to spend and then naming it because a tool asked
for a credential, or carrying a `sandbox-run` recipe across to `agent-run`.

### Refused in `agent-run`, passed by `sandbox-run`

Under `sandbox-run` the operator named the program and typed its arguments.
`--allow-env ANTHROPIC_API_KEY -- ./my-llm-script` is a legitimate invocation: the
child *is* the thing calling the provider. Refusing there would override an
operator about a program sandbx did not choose, on the subcommand that exists to
be the honest escape hatch.

Under `agent-run` the child never calls the provider and the arguments are
model-chosen, so there is no invocation where the flag is the right answer and a
refusal forecloses nothing.

The rule that keeps the asymmetry from becoming two policies: **the two
subcommands may differ by a refusal, never by a policy.** `agent-run` may return
`Err` where `sandbox-run` returns `Ok`; it may never return a quietly narrower
`Ok`. `the_policy_matches_what_sandbox_run_derives` asserts the second half across
every axis, and `a_divergence_between_the_run_subcommands_is_a_refusal` pins the
first — the one shape a difference is allowed to take.

Which makes the rule a test to apply to the next route, and the test is
**decidable from argv**. `--allow-env ANTHROPIC_API_KEY` is a name matched
against a constant, so `agent-run` can refuse it with nothing derived. A route
reachable only by asking whether a *granted path contains* one the harness owns
is not: the answer needs the derived policy, which makes a one-sided answer a
policy difference rather than a refusal, and the rule forbids it — so it must be
refused on both subcommands or on neither. That is why the config-directory
route (#184) and the procfs one (#192) are not simply more of this, and why
neither is subtractable either: Landlock composes rules by union with no
exclusion form, as `vetted_root` in `sandbx-grants` records in rejecting a
carve-out for the enforcer binary. The question both leave open is the same
one — what the harness does when a grant it was given contains something the
harness itself owns — and `decision-policy.md` answers it, on both subcommands,
under this rule.

### By name, and without asking the environment

The refusal does not check whether the variable is set, and the first reason is
the hard one: a refusal conditioned on the live environment could not be tested
here at all. `set_var` is `unsafe fn` under edition 2024 and `unsafe_code` is
forbidden even in test binaries, which is why `auth::key::resolve` takes an
injected lookup. A condition no test can reach is a condition that rots.

Second, a flag is a statement of intent, and the intent is refusable whether this
shell exports the key this minute. Third, it makes the answer deterministic: the
same argv gets the same verdict on every host, so the message an operator reports
is the message anybody can reproduce.

### One name the harness owns, not a pattern

A denylist over `*_KEY`, `*_TOKEN`, `*_SECRET` is a *prediction* about naming, and
`decision-policy.md` rejected exactly that shape: wrong on arrival,
and silently stops covering the case the first time a non-matching name appears.

This is an *identity*. The refused name is read from `auth::ENV_VAR`, the same
constant `env_key` dereferences and `auth status` reports on, so it moves with the
constant rather than drifting away from it — including when a second provider
adapter (#59) brings a second one. And the directions are opposite: a denylist
tries to catch secrets it does not know about, while this catches the one secret it
does, and claims nothing about any other name.

`the_credential_refusal_matches_one_exact_name` is where that claim is falsifiable:
`GH_TOKEN`, `ANTHROPIC_API_KEY_OLD`, `MY_ANTHROPIC_API_KEY`, `anthropic_api_key`
and `ANTHROPIC_API_KE` all still derive a policy.

### What the refusal does not close

The `--allow-env` route, which is narrower than "the environment" and has to be
said that way round. Two others reach the same key, neither is a flag this
refusal reads, and each is closed by a mechanism of its own in
`decision-policy.md`:

- A key written by `sandbx auth login` lives under the config home, so a read
  grant covering it would hand the file to a tool — #184. What closes it is a path
  refusal of the same shape as #173's session root, not this check: the route is
  decidable only by comparing paths, which is why it had to be answered for both
  subcommands at once.
- A key the operator *exported* is in the harness's environment, and the harness
  is not sandboxed while procfs is the host's, so a filesystem grant reaching
  `/proc` would reach `/proc/<harness-pid>/environ` — #192. That one is not closed
  by any refusal: the harness conceals its own procfs entry, because `/proc` is a
  path `sandbox-run` may legitimately need. A reader who takes *this* refusal as
  "the environment is handled" still has the wrong conclusion, since every other
  same-uid process's `environ` is reachable through a `/proc` grant.

And handing a tool a credential it legitimately needs is still unanswered. Nothing
above is a mechanism for it. `gh` in `bash` with a real token has exactly one
spelling, and it is `--allow-env` with the value in full.

### What must not happen in the meantime

**No credential value may enter `SandboxPolicy`, and no placeholder may be
recorded before something resolves it.** A policy that carries a value carries it
in argv, the one place a sandboxed command is guaranteed to be able to read it;
that is why the flag is `--allow-env NAME` and not `NAME=VALUE`. A policy carrying
a *placeholder* nothing yet resolves is worse than one carrying a value, because
the next reader of the type assumes a resolution step exists. The axis carries
names, and the single value it imposes is a compile-time constant the child could
read out of the binary it is about to `exec` anyway. A per-run placeholder would
need a new values path through `HelperArgs` encode/decode and the helper's
inherited-environment check — so a placeholder may travel that way and nothing
real ever can. If an intermediate step is wanted it is a separate opt-in type the
enforcement path rejects outright, not a value-bearing field on the existing one.

The same rule covers the refusal. The one name refused is the one the harness
dereferences itself, and no second name joins it until something other than a
naming convention identifies it as a credential.

### What was rejected

**A value-bearing environment axis** — `--allow-env NAME=VALUE`, so the harness
need not hold the secret. It moves the credential out of the harness while leaving
it fully exposed to the child, which is the half that matters, and the value would
cross as argv besides. The flag's shape is the decision, and
`decision-policy.md` is where it was made.

**A refusal by pattern.** Covered above: a prediction about naming, in a project
whose allowlist exists because that prediction fails.

**A warning instead of a refusal.** `--allow-env ANTHROPIC_API_KEY` printing "this
exposes your key" and continuing is a fail-open shape — the same one the keyring
section above rejects for "keyring, else file". The operator who passed
the flag by mistake is the operator who will not read the line, and the one who
meant it has `sandbox-run`.

**Stripping the variable instead of refusing it.** Silently dropping the name
derives a quietly narrower policy from the same flags, which is exactly the
divergence `the_policy_matches_what_sandbox_run_derives` exists to catch, and the
symptom is a tool failing to authenticate with nothing connecting it to a flag that
appeared to be accepted.

**Refusing in `Grants` for both subcommands.** It would read as the simpler
placement — one check, no asymmetry — but it breaks a legitimate `sandbox-run`
invocation, and the refusal belongs where the reason for it is. `Grants` does not
know which subcommand is asking, and should not have to.

### What it costs

Nothing a tool could do before stops working, and no generality was bought either.
The refusal removes one flag from one subcommand, and that flag had no legitimate
use there. What it does not do is answer how a sandboxed tool could be handed a
credential: a brokered capability needs a channel that does not exist, and a
placeholder needs a proxy `decision-port-allowlist.md` declines.

#41 ends in a decision rather than a mechanism, and in one enforceable refusal.

### The mutation check

Delete the `HarnessCredential` check in `AgentRun::policy`:

```
delete the if in AgentRun::policy
   ──► agent_run_refuses_the_harness_credential               fails
       a_divergence_between_the_run_subcommands_is_a_refusal  fails
       the_refusal_lands_before_the_policy_is_derived         fails
       an_exported_credential_is_refused_too                  fails
       the_credential_refusal_outranks_the_home_…             fails
       the_credential_refusal_matches_one_exact_name          passes  ◄── derives nothing
       sandbox_run_still_passes_the_harness_credential        passes  ◄── the other subcommand
       the_refused_variable_is_spelled_out                    passes  ◄── a constant, not a rule
       the_policy_matches_what_sandbox_run_derives            passes  ◄── the surprise
```

The last line is why `a_divergence_…` has to exist. The invariant test the
asymmetry is in tension with — the one asserting the two subcommands derive the
same policy from the same flags — does not notice the refusal going away, because
a refusal is not a policy and that test only compares policies.

Run rather than predicted: the five failures are the five above, and cargo stops
at the first failing binary, so the two spawned cases have to be run with
`--test cwd_policy` to be seen at all.
