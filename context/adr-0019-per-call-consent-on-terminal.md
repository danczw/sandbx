---
status: superseded by [ADR-0027](adr-0027-ask-by-default-under-tui.md)
date: 2026-10-07
---

# ADR-0019: Per-call consent, asked on the operator's terminal

## Context

`--allow-tool` is one decision per tool per run
([ADR-0010](adr-0010-approval-gate-before-spawn.md)). Once `bash` is approved,
every command the model chooses runs, including one a prompt injection induced
(#165).

Asking per call needs a channel to the operator. Under `agent-run` stdout
carries the model's answer and is piped, and the prompt comes from argv. Under
`tui` a full screen covers the terminal, so the question needs a place on it
(#225).

## Decision

**`--approve call` asks before each call that writes or runs a program**, below
argv's answer. argv is the ceiling and the operator the floor: the flag can
narrow what `--allow-tool` approved and never widen it.

- **argv is consulted first.** A prompt that could only ever be refused is
  fatigue with no decision in it, and it teaches an operator to answer `y`.
- **A read-only call is never asked about.** #165 describes a twenty-prompt
  turn, and a `read` has no answer worth taking.
- **`y` allows, `n` denies, `a` allows and covers later calls to that tool.** An
  `a` holds for one tool: across tools, one keystroke would be a bare
  `--allow-tool`.

**Where it is asked depends on the front end, and what is asked does not.** One
function, `question`, builds the text for both, so the arguments, the
512-character cap and the strip read the same. The cap on what is asked, and the
abort on a short pane below, were replaced by
[ADR-0024](adr-0024-show-whole-call-before-consent.md).

| | `agent-run` | `tui` |
|---|---|---|
| asked on | `/dev/tty` | the screen it took |
| answered by | a line read from `/dev/tty` | one bare lowercase key, from the key thread |
| account of each call | `/dev/tty` | the screen |

Question and account share one channel. With the account on stderr, `2> run.log`
would leave an operator answering call N+1 having not seen what call N did.

**No channel, no run.** With no `/dev/tty`, `agent-run --approve call` refuses
before the first request and names the flag to drop. A channel lost mid-run ends
the turn: [ADR-0021](adr-0021-lost-operator-ends-turn.md).

**An answer cannot predate its question.** Canonical mode queues a finished line
until something reads it, so a `y` typed at a question forged in the model's
prose would answer the real one. Both input layers, the kernel's queue and the
reader's buffer, are discarded before each question. Under `tui` the question is
drawn first and opened to keys second. The other order costs a consent; this
one, at worst, a keystroke.

**Under `tui`, what cannot be seen is not asked.** A failed draw, or a pane too
short for the whole question, aborts (#539). An interrupt or a hangup outranks a
queued `y`, and the interrupt outranks the hangup. A stop given earlier outranks
an `a`, because a covered `write` or `edit` could not be cancelled (#26).

Both reads block inside `approve`, which ADR-0010 permits: no runtime task feeds
`/dev/tty` or the key thread.

## Considered options

- **Ask on the terminal, below argv, per call that does more than read.**
  Chosen.
- **Ask on stdin or stdout.** Neither end is free to hold a conversation: stdout
  is the answer, and is piped.
- **Fall back to the argv answer with no terminal.** Fail-closed against the
  default and fail-open against the request: an operator who asked for a
  decision per call would be served one per run without being told.
- **Strip the model's prose so it cannot forge a question.** It would mangle the
  answer the operator asked for. On a terminal stdout escape sequences are
  neutralised, and the prose stays.
- **Show arguments raw.** They are model-chosen, and a path carrying ANSI
  escapes rewrites the question being answered.
- **Replace newlines like other control characters.** A heredoc shown as a row
  of U+FFFD is a command consented to unread, so line breaks are spelled out.
- **Name a call by whichever argument is present.** No input type refuses an
  unknown field, so a `bash` call carrying a decoy `path` would be named by the
  path. The subject is keyed off the tool.
- **A timeout on the wait.** There is none on either surface. Under `tui` every
  way the reader can stop wakes the wait, so a dead thread cannot leave the
  operator at a frozen screen.
- **Asking again after an unknown key under `tui`.** The key is ignored, a typo
  not being consent. `agent-run`, which reads whole lines, does ask again.

## Consequences

- The terminal is shared with the model. A counterfeit that makes the real
  question look already answered is possible on both surfaces, and no flush
  reaches it. The terminal question's prefix is in inverse video, and `tui`
  draws a gutter mark no model text can draw, so a forged line can be told apart
  by its missing mark. A piped stdout goes out raw, so with `| cat` onto the
  same terminal the inverse video can be forged too.
- Neither mode decides whether a call should happen. An operator answering `y`
  to arguments they did not read has approved the call as surely as a flag would
  have.
- An argument past the cap is marked as cut, with no way to see the rest. A `y`
  to it approves text nobody read.
- Under `tui` consent is not a third device: the question, the answer and the
  account all leave with the terminal that carried them.

## Confirmation

- Order and scope, in `agent_gate_tests.rs`:
  `a_tool_argv_never_approved_is_refused_without_asking`,
  `a_read_only_call_is_not_asked_about`,
  `an_operator_can_refuse_what_argv_approved`,
  `all_is_remembered_for_that_tool_and_for_no_other`,
  `a_covered_call_is_refused_once_the_turn_is_interrupted`,
  `a_run_that_asks_on_a_terminal_reports_there_too` and
  `a_decoy_path_cannot_stand_in_for_the_command_that_runs`.
- The terminal, in `agent_prompt_tests.rs`:
  `an_answer_typed_before_the_question_is_not_read_as_its_answer`.
  `a_run_with_no_terminal_to_ask_on_names_the_flag` holds the refusal.
- The screen, in `tui_modal_tests.rs`:
  `the_question_is_drawn_then_armed_then_waited_on_then_taken_down`,
  `a_question_that_could_not_be_drawn_is_never_asked` and
  `a_latched_stop_is_said_without_a_question`.
