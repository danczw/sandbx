---
status: accepted
date: 2026-12-28
---

# ADR-0027: Ask per call by default under `tui`

Supersedes [ADR-0019](adr-0019-per-call-consent-on-terminal.md). What it decided
about how a call is asked about is carried over below. What changes is when
`tui` asks, and what an `a` covers.

## Context

`--allow-tool` is one decision per tool per run
([ADR-0010](adr-0010-approval-gate-before-spawn.md)): once `bash` is approved,
every command the model chooses runs, including one a prompt injection induced
(#165). `--approve call` asks per call instead, and was off by default on both
subcommands.

That default fits `agent-run`, which may have nobody at the terminal. Under
`tui` an operator is at the screen, and the default still refused every `write`,
`edit` and `bash`, or ran them unasked once a flag had named them (#596).

An `a` covered one tool, so a turn that both wrote and edited files asked for
the same consent twice.

## Decision

**`tui` asks before each `write`, `edit` and `bash` by default.** `agent-run`
asks only when told to.

| | `agent-run` | `tui` |
|---|---|---|
| `--approve` left out | `run` | `call` |
| `call`, no `--allow-tool` | the three are refused | the three are asked about |
| `call`, `--allow-tool edit` | `edit` is asked about, the others refused | the same |
| `run` | `--allow-tool` decides | the same |

This departs from ADR-0010's argv table in one row, `--allow-tool` left out, and
only under `tui` while it asks. For the same reason an agent that lists `bash`
([ADR-0025](adr-0025-agents-only-narrow.md)) needs no `--allow-tool bash` there:
each command is asked about. The agent still only narrows.

**An `a` holds for the turn, and covers one kind of change.** On a `write` or an
`edit` it covers both: they are one decision, a change to a file, and which of
the two the model picks tells the operator nothing. On a `bash` it covers `bash`
alone, and no other `a` covers a `bash`, because a command can do anything the
sandbox allows. The question says which. This holds wherever sandbx asks,
`agent-run --approve call` included.

**Carried over from ADR-0019:**

- **argv is consulted first**, and an `a` lifts nothing it withheld. A question
  that could only be refused teaches an operator to answer `y`.
- **A read-only call is never asked about.** #165 describes a twenty-prompt
  turn, and a `read` has no answer worth taking.
- **What is asked is the same on both**, built by one function. Where differs:
  `agent-run` asks on `/dev/tty` and reads a line, `tui` asks on the screen it
  took and reads one bare lowercase key. The call is shown whole before a yes
  counts ([ADR-0024](adr-0024-show-whole-call-before-consent.md)).
- **Question and account share one channel.** With the account on stderr, `2>
  run.log` would leave an operator answering call N+1 blind to call N.
- **No channel, no run.** With no `/dev/tty`, `agent-run --approve call` refuses
  before the first request. A channel lost mid-run ends the turn
  ([ADR-0021](adr-0021-lost-operator-ends-turn.md)).
- **An answer cannot predate its question.** The kernel's queue and the reader's
  buffer are discarded before each question. `tui` draws the question first and
  opens it to keys second.
- **A stop outranks everything given earlier.** An interrupt outranks a hangup,
  a queued `y` and an `a`, because a covered `write` or `edit` cannot be
  cancelled (#26).

Both reads block inside `approve`, which ADR-0010 permits: no runtime task feeds
`/dev/tty` or the key thread.

## Considered options

- **Ask by default under `tui`, and share one `a` between `write` and `edit`.**
  Chosen.
- **The same default on both subcommands.** Asking would refuse every
  `agent-run` without a terminal. Not asking leaves `tui` as it was.
- **An `a` that lasts the session.** One early answer would cover every later
  change, `.git/hooks` and `Makefile` included, which run outside the sandbox at
  the next commit or build.
- **An `a` for one command or prefix.** It rests on reading shell text
  correctly, which is where published advisories for other tools come from
  ([GHSA-xq4m-mc3c-vvg3](https://github.com/advisories/GHSA-xq4m-mc3c-vvg3),
  [GHSA-q6hp-29g8-7j6j](https://github.com/advisories/GHSA-q6hp-29g8-7j6j)). The
  sandbox bounds the command either way.
- **An `a` for every tool.** One keystroke would be a bare `--allow-tool`.
- **Ask on stdin or stdout.** Neither is free: stdout is the answer, and is
  piped.
- **Fall back to the argv answer with no terminal.** An operator who asked for a
  decision per call would be served one per run without being told.
- **Strip the model's prose so it cannot forge a question.** It would mangle the
  answer the operator asked for.
- **Show arguments raw, or replace their newlines.** Raw, an escape in a path
  rewrites the question. Replaced, a heredoc is consented to unread. Line breaks
  are spelled out.
- **Name a call by whichever argument is present.** No input type refuses an
  unknown field, so a `bash` carrying a decoy `path` would be named by the path.
- **A timeout on the wait.** Every way the key reader can stop wakes the wait,
  so a dead thread cannot leave the operator at a frozen screen.

## Consequences

- `--allow-tool` left out means two things. Each subcommand has its own `--help`
  text for it and for `--approve`, and its own reading: `ToolSet::from_flag` for
  a run that asks nobody and for `agent-run`, `ToolSet::from_flag_asking` for a
  `tui` that asks. The second over a gate with no operator would run every tool,
  so one `--approve` value decides both.
- A `tui` run that relied on refusals now gets questions. `--approve run`
  restores them.
- A `tui` run with `--allow-tool bash` and no `--approve` ran its commands
  unasked, and now asks.
- More questions mean more answers given unread. The sandbox is still what
  bounds a call, and an `a` still covers calls that are never shown.
- The question names a symlink and not the file behind it (#585), which matters
  more where asking is the default.
- The terminal is shared with the model, which can print a line that looks like
  sandbx's. The terminal question's prefix is in inverse video, and `tui` draws
  a gutter mark no model text can draw. A piped stdout goes out raw, so with `|
  cat` onto the same terminal the inverse video can be forged too.

## Confirmation

- The default, in `tui_tests.rs`:
  `each_call_that_does_more_than_read_is_asked_about_by_default`,
  `an_agent_narrows_what_is_asked_about`,
  `a_run_with_no_flag_asks_on_the_screen` and
  `each_subcommand_states_its_own_default`. `agent-run`'s, in
  `agent_run_tests.rs`: `an_agent_run_asks_nothing_by_default`.
- What an `a` covers, in `agent_gate_tests.rs`:
  `all_covers_both_file_changes_and_never_bash` and
  `all_covers_no_tool_the_command_line_left_out`.
- Order and scope, there too:
  `a_tool_argv_never_approved_is_refused_without_asking`,
  `a_read_only_call_is_not_asked_about`,
  `an_operator_can_refuse_what_argv_approved`,
  `a_covered_call_is_refused_once_the_turn_is_interrupted`,
  `a_run_that_asks_on_a_terminal_reports_there_too` and
  `a_decoy_path_cannot_stand_in_for_the_command_that_runs`. - The whole call, in
  `tui_modal_tests.rs`: `no_call_is_approved_with_part_of_it_unshown`. - The
  terminal, in `agent_prompt_tests.rs`:
  `an_answer_typed_before_the_question_is_not_read_as_its_answer`. In
  `agent_run_tests.rs`, `a_run_with_no_terminal_to_ask_on_names_the_flag`. - The
  screen, in `tui_modal_tests.rs`:
  `the_question_is_drawn_then_armed_then_waited_on_then_taken_down`,
  `a_question_that_could_not_be_drawn_is_never_asked` and
  `a_latched_stop_is_said_without_a_question`.
