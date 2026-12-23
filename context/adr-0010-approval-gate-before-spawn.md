---
status: accepted
date: 2026-10-06
---

# ADR-0010: An approval gate asked before each tool call is spawned

## Context

The model asks for a tool and `sandbx-tools` runs it. Something has to decide
whether that happens: `sandbx-turn` asks, `sandbx-approval` holds the trait, and
`sandbx-cli` answers.

Tools run on `spawn_blocking`, and a blocking task cannot be cancelled (#26):
dropping its `JoinHandle` leaves it running to completion. A stop abandons that
handle only for a call that reads. A `write` or an `edit` is waited for, because
its effect lands either way.

`agent-run` is non-interactive, so the gate also needs an answer for a run with
no operator to prompt.

## Decision

**`CallGate` is asked before the spawn.** `answer_calls` calls `approve` after
resolving the tool's name and before `spawn_blocking`, the only position where a
refusal means anything. It calls `settled` once per `tool_use` block that was
decided on, whatever became of it (#169).

**Neither method may wait on anything the runtime drives.** Both run on the
async task, with no `spawn_blocking` of their own. Waiting on a tokio primitive,
a channel a task feeds or a lock a task holds stalls every other task, and
deadlocks the turn on the current-thread runtime `sandbx-cli` builds.
`Handle::block_on` panics in a runtime thread and `blocking_recv` panics in
async context, so neither is a way out. A descriptor or a thread no task feeds
is outside the rule, which is what
[ADR-0019](adr-0019-per-call-consent-on-terminal.md) relies on. Nothing else is
in flight while the gate decides: a batch of reads is asked about in full before
any is spawned, and any other call runs alone (#242).

**Two refusals sit above the gate**, so no caller has to invent a verdict for
them: a name no tool answers to, and a tool `Turn::tools` did not offer. Without
the second, a caller offering `[Read, Ls]` with an allow-all gate would run an
injected `bash`, because `from_name` resolves against every built-in.

**A refusal is a `tool_result` marked `is_error`**, carrying the gate's reason
as its text. The model may answer in prose or ask for a tool the gate allows,
and `max_rounds` bounds one that keeps retrying.

**argv answers, and denies by default**, before the first request goes out:

| argv | effect |
|---|---|
| absent | the four `ReadOnly` tools run; `write`, `edit` and `bash` are refused |
| `--allow-tool write` | that tool as well; repeatable |
| bare `--allow-tool` | every tool |

A bare flag beside a named one narrows to the named one, the fail-closed reading
`--allow-network` also takes. An unknown name is a usage error.

**The model is offered all seven tools**, and the gate does the narrowing.

**Risk is a field of each tool's `SPEC`**, so a new tool declares its
`RiskLevel` or fails to compile.

## Considered options

- **A synchronous trait asked before the spawn.** Chosen. Staying sync keeps
  `run_turn`'s future `Send` and keeps a return-position `impl Trait` off the
  trait.
- **A gate consulted concurrently with the call**, a `select!` over the decision
  and the `JoinHandle`. It would answer "denied" about a `write` that had
  already landed.
- **A closure.** It holds the verdict and not what became of the call, and a
  second parameter is one a caller could leave out.
- **A `TurnError` for a refused call.** A refused call is a healthy turn, not a
  failed one. Ending a turn has its own verdict:
  [ADR-0021](adr-0021-lost-operator-ends-turn.md).
- **An audit record for a refused call.** `AuditEvent::Denied` records what the
  sandbox refused a running tool. A call that never ran touched nothing, and the
  per-call line and the `tool_result` already record it.
- **Offering only the approved tools.** It would be a second, independent
  refusal, since `answer_calls` enforces the offered set above the gate. It
  costs the signal that tells an operator which flag to pass. In a live run
  asked to write a file with no flag, the model tried `bash`, read the refusal
  and switched to `write`. The system prompt names the approved set before the
  first request (#197), so the refusal is not the model's only route to it.
- **A denylist of risky tools in the CLI.** A new tool would be silently missing
  from it.
- **Accepting an unknown tool name.** `--allow-tool shell` would exit 0 having
  approved nothing, while whoever typed it believed `bash` was allowed.

## Consequences

- One mistake in `approves`, or in a tool's declared `RiskLevel`, is enough for
  a `bash` to run, because the offered set is not a second line. Revisit it if a
  second caller appears.
- The gate decides whether a call may run, not whether it should: an approved
  call runs, and sandbx bounds what it can reach.
- `--allow-tool bash` covers every command the model chooses, including one a
  prompt injection induced (#165). ADR-0019 adds the narrower answer.
- The blocking rule is a precondition on whoever implements `CallGate`. The type
  system does not check it.
- The line reporting a call comes from `settled` and not `approve`, so a call
  the gate approved and the policy refused reads as a refusal.

## Confirmation

In `sandbx-turn/tests/turn_loop.rs`: `the_gate_sees_a_call_before_it_runs`,
`a_denied_call_never_reaches_the_tool`, `a_denial_never_ends_the_turn`,
`an_unknown_name_never_reaches_the_gate` and
`an_un_offered_tool_never_reaches_the_gate`.
`documented_call_shape_stays_spawnable` stops compiling if the future loses
`Send`.

`the_risk_each_tool_carries_is_documented`, in `sandbx-tools`, spells the levels
out by hand, so a `bash` reclassified as read-only fails it. In `sandbx-cli`,
`the_read_only_tools_need_no_flag` and
`mixing_a_bare_flag_with_a_tool_narrows_to_the_tool` hold the argv table, and
`an_unknown_tool_name_is_refused_loudly` the usage error. Nothing tests the
blocking rule.
