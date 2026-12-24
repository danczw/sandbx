---
status: accepted
date: 2026-10-08
---

# ADR-0021: A lost operator ends the turn and exits 3

## Context

Under `--approve call` ([ADR-0019](adr-0019-per-call-consent-on-terminal.md)) a
terminal can hang up while a question is on it. A gate that can no longer be
asked is not a gate that said no.

Answering such a call as a plain `Deny` refuses it correctly and promptly, and
then costs twice (#218). The turn goes round again and opens another provider
stream, paid for with nobody at the other end. The process also exits 0, so an
unattended caller reads a vanished operator as success.

`tui` has the same event with no question in flight. A terminal that hangs up
mid-turn leaves the turn running with nobody watching what it does, whether or
not a call is being asked about (#264).

## Decision

**A lost channel is a third verdict.** `ApprovalDecision::Abort { reason }`
answers the call as a `Deny` would, refuses every call behind it in the round
without asking, and ends the turn as `TurnStop::GateAborted`. `agent-run` and
`tui` exit 3.

- **It fails closed.** The abort never lets a call through. Calls behind it are
  refused, one to a tool already covered by `a` included: that `a` was a
  judgement about the tool, not permission to run it with nobody watching.
- **The round is answered in full.** A `tool_use` with no matching `tool_result`
  is a transcript no provider takes back, and this one is stored and resumed.
- **No further request is sent.** The wrap-up round is skipped whatever
  `--no-wrap-up` says, there being no longer anyone to have asked for it.
- **The trigger is the CLI's and the mechanism is the turn's.** Only the layer
  that reads the terminal can tell a channel failure from an operator's `n`.

**`tui` ends the turn on a hangup with no question open**, on the same rule and
with the same code. `sandbx-tui-input` has to detect it, because crossterm
answers a hung-up pty with zero bytes forever and no error. The turn stops
through `run_turn_until`, and there is no call to deny.

**3 is a code of its own:**

| code | meaning |
|---|---|
| 0 | the model finished its answer |
| 1 | the run failed |
| 2 | a bound the operator chose, or their interrupt, cut the turn short |
| 3 | the operator could no longer be asked, or could no longer see the turn |
| 64 | a usage error |

3 wins over a `max_tokens` cut, a bound being recoverable by raising a flag
where this is not.

## Considered options

- **A third verdict that ends the turn, with its own exit code.** Chosen.
- **`Deny` for a lost channel.** Recoverable by design, so the round loop still
  iterates up to `max_rounds` times, opening a stream each time.
- **A latch in the CLI, read after `run_turn` returns.** It would close "exits
  0" and leave "keeps paying".
- **A `TurnError`.** An abort is the gate working, not the turn breaking. As an
  error it would exit as a crash and be stored under `failed` beside every other
  fault (#548). As a stop it keeps its own stored stop, which tells a resume
  that nobody was left to approve.
- **A payload on `TurnStop::GateAborted`.** `TurnStop` stays `Copy`, and the
  reason is already in the last `tool_result` and the gate's `settled` line.
- **A sixth `Outcome`.** The aborting call reports `Outcome::Denied` with the
  channel's reason verbatim, which the per-call line already renders.
- **Exit 2.** It means a bound cut the turn short. A lost operator is neither a
  bound nor anything they configured, and the two can co-occur, so a caller
  would have to grep stderr. A usage error exits 64 for the same reason: clap's
  default 2 would make a mistyped flag and a cut round one number (#265).
- **Probing the terminal with a write, to tell one typed `VEOF` from a close.**
  `read` returns 0 for both. A device that still accepts a write is still there,
  so a probe would separate them, but both readings mean nobody is answering.
- **Letting a failed `tui` screen take the exit code.** It would report a lost
  operator as a generic failure (#257).

## Consequences

- One typed `VEOF` at the question ends the turn.
- sandbx handles no `SIGHUP`, so a terminal emulator closing its window kills it
  at 129. 3 is for a hangup that raised none, as under `nohup` or `setsid`.
- Under `agent-run` three records survive without a live terminal: the exit
  code, the stderr line, and the `tool_result` in a stored session. They survive
  because consent is on a third device, so stdout and stderr can both be
  redirected without breaking the exchange. Asked on stdin, the run would lose
  every record with the device it was asked on.
- The code is the one of the three another failure can take. Under `agent-run`
  stdout carries the answer, so a stdout that could not be written exits 1. The
  stderr line is written before that check, so it still says why the turn
  stopped.
- Under `tui` the records are thinner. The per-call line is drawn and not
  written until the transcript is printed afterwards (#224), and `--session` is
  off unless asked for. Only the exit code survives unconditionally, so no
  failure of the screen may take it. The closing account survives a dead
  terminal only where stderr is redirected.
- A hangup with no question open keeps the rounds before it. It keeps the one it
  lands in if that was running tools, every call answered and the running one's
  output withheld. A round the model was still writing is lost, as for an
  interrupt (#271). A running `bash` is killed, a read is left running, and a
  `write` or `edit` finishes (#26).

## Confirmation

- `sandbx-turn/tests/turn_loop.rs`:
  `an_abort_ends_the_turn_where_a_deny_goes_on` and
  `the_calls_after_an_abort_are_answered_not_run`.
- `agent_run_tests.rs`: `a_lost_terminal_exits_three_without_asking_again` and
  `a_lost_terminal_still_stores_the_turn`.
- `agent_gate_tests.rs`: `each_answer_is_one_decision` and
  `a_covered_call_aborts_once_the_terminal_is_gone`.
- `agent_prompt_tests.rs`: `a_terminal_that_hung_up_aborts_without_blocking`,
  `a_terminal_that_cannot_be_cleared_is_stopped` and
  `a_refusal_is_not_a_lost_channel`.
- `tui`: `a_lost_terminal_aborts_rather_than_refuses`,
  `a_hangup_stops_the_turn_and_a_keypress_outranks_it` and
  `a_latched_screen_failure_does_not_replace_a_code_the_turn_earned`.
- `every_finished_turn_has_one_code_and_its_lines` holds the code table for a
  finished turn.
