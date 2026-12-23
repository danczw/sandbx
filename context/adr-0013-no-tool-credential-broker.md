---
status: accepted
date: 2026-10-07
---

# ADR-0013: No credential broker for sandboxed tools

## Context

A tool call sometimes needs a secret: `bash` running `gh` is one. The only
mechanism is `--allow-env NAME`, which copies the value into the child's
`environ` at spawn. The same uid can then read it at `/proc/<pid>/environ`, and
every `exec` inherits it.

sandbx's own key made this concrete. `agent-run` reads `ANTHROPIC_API_KEY` from
the harness's environment ([ADR-0007](adr-0007-harness-key-without-keyring.md)),
so naming it handed a live key to a process whose arguments a model chose while
reading untrusted text. #41 asked for something better.

## Decision

**sandbx brokers no credential and issues no placeholder.** A tool that needs a
secret gets it through `--allow-env`, in full.

**`agent-run` and `tui` refuse `--allow-env ANTHROPIC_API_KEY`:**

> sandbx makes the provider call in-process, so no tool call needs that value,
> and `agent-run` will not pass it. Every other variable you name is still
> passed in full.

The refusal is decided from argv, before a policy is derived, a key is read or a
request goes out. The name comes from `sandbx_auth::ENV_VAR`, the constant the
harness itself reads. No second name joins it until something other than a
naming convention identifies it as a credential.

**The two subcommands may differ by a refusal, never by a policy.** `agent-run`
may return `Err` where `sandbox-run` returns `Ok`; it may never return a quietly
narrower `Ok`. The test for the next route is whether argv alone decides it.
Whether a granted path contains one the harness owns takes the derived policy,
so that must be refused on both subcommands or on neither.
[ADR-0016](adr-0016-refuse-grants-over-owned-paths.md) applies this to the
credential file (#184).

**No credential value enters `SandboxPolicy`, and no placeholder is recorded
before something resolves it.** A value there crosses in argv, the one place a
sandboxed command is guaranteed to be able to read it. An unresolved placeholder
is worse, because the next reader of the type assumes a resolution step exists.
Any intermediate step is a separate opt-in type that enforcement rejects.

## Considered options

- **Refuse the one name the harness spends, and broker nothing.** Chosen.
- **A placeholder resolved by a TLS-terminating proxy**, the shape OpenShell
  implements. It needs a listener, interception, termination and a resolver,
  priced and declined in [ADR-0014](adr-0014-no-per-host-egress.md). The harness
  would read all the tool sends, a larger exposure than the variable.
- **A broker in the harness, asked over a channel.** No safe channel exists. A
  descriptor of its own fails as it did for the audit log
  ([ADR-0008](adr-0008-helper-audit-over-stdin.md)): `unsafe_code` is forbidden,
  and `std` hands a child only 0, 1 and 2 without it. The table after this list
  prices the rest.
- **An in-harness built-in that makes the request.** It would work, the
  tool-call protocol being a channel already. None is built (#186): a general
  one is the declined proxy with an unbounded destination, and a narrow one
  needs a real caller to say which host and which operations. Either is egress
  the model steers from the harness, the one process sandbx does not sandbox.
- **`--allow-env NAME=VALUE`.** The child still holds the secret, and the value
  crosses as argv.
- **Refusing by pattern** (`*_KEY`, `*_TOKEN`, `*_SECRET`). A prediction about
  naming, which [ADR-0005](adr-0005-environment-allowlist-by-name.md) rejects.
  The refused name is an identity, claiming nothing about any other.
- **A warning.** Fail-open: the operator who passed the flag by mistake is the
  one who will not read the line.
- **Stripping the variable.** A quietly narrower policy, seen only as a tool
  failing to authenticate.
- **Refusing in `Grants`, for both subcommands.** Under `sandbox-run` the
  operator chose the program, and `--allow-env ANTHROPIC_API_KEY --
  ./my-llm-script` is legitimate: the child is what calls the provider.
- **Refusing only when the variable is set.** One argv would get a different
  verdict per host, and no in-process test could reach it, `set_var` being
  `unsafe`.

What each channel costs:

| Channel | What granting it costs |
|---|---|
| loopback TCP | `--allow-network <port>` drops `CLONE_NEWNET`: the command joins the host netns and reaches that port on every routable host, host loopback included |
| unix socket | `--allow-unix-sockets` is all-or-nothing: every pathname socket the policy can reach, the ssh-agent and the docker socket among them |
| stdin/stdout | already spent on the command's own I/O, which `bash` exists to relay |

The claim a placeholder would leave sandbx making:

> sandbx replaces a credential with a placeholder and resolves the real value
> only for requests whose destination matches its scope, provided the program
> honours `HTTP_PROXY`, is not statically linked and does not `connect`
> directly; and provided you install the CA sandbx generates, after which sandbx
> reads every byte the tool sends.

## Consequences

- The refusal removes operator error only. A hijacked turn cannot pass flags.
- It is positional and not a kernel refusal: the value stays out of the child
  because no step puts it there.
- The refusal closes the `--allow-env` route only. ADR-0016 closes a grant over
  the credential file (#184), and
  [ADR-0017](adr-0017-conceal-harness-process.md) the harness's own entry under
  `/proc` (#192). A `/proc` grant still lets the in-process tools read the
  `environ` of other same-uid processes, which a sandboxed command is refused.
- Reopening #186 takes a proposal that brings all of these: a `RiskLevel` that
  `--approve call` always asks about, none of the three describing an
  authenticated request; a stop that reaches it, or a wait like `write`'s, since
  an abandoned call runs to completion; a credential source of its own, a second
  secret not obviously sharing the provider key's store or lifetime; an audit
  record, as metadata and never output; and a prompt that fits `CallGate`
  ([ADR-0010](adr-0010-approval-gate-before-spawn.md)) on both the terminal and
  the `tui` screen.

## Confirmation

In `sandbx-cli/tests/agent_run.rs`: `agent_run_refuses_the_harness_credential`,
`a_divergence_between_the_run_subcommands_is_a_refusal`,
`the_refusal_lands_before_the_policy_is_derived` and
`the_credential_refusal_matches_one_exact_name`.
`the_policy_matches_what_sandbox_run_derives` holds the policy half of the rule,
and `sandbox_run_still_passes_the_harness_credential` the other subcommand.
