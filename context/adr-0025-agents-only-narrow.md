---
status: accepted
date: 2026-12-26
---

# ADR-0025: Agent files that only narrow a run

## Context

An agent file gives a prompt, a model and a tool list a name, so that moving
from planning to reviewing does not mean retyping three flags (#605). Such a
file is written once and then trusted on every later run, and its text is
instructions to a model that calls tools.

That makes two questions worth settling before anybody relies on an answer: what
a file may change about a run, and where one may come from. A project would like
to ship its own agents, and an agent that needs `bash` would like to bring it.

## Decision

**An agent only narrows.** A tool runs if the agent lists it and the run offers
it: the four read-only tools always, `write`, `edit` and `bash` as
`--allow-tool` says. An empty list is no tool, a read included. No key names a
path, the network or the environment, and an unknown key is refused. What a run
can do is on its command line, whichever agent answers.

**Agent files come from the config home alone**,
`$XDG_CONFIG_HOME/sandbx/agents/`, else `~/.config/sandbx/agents/`, and never
from the working directory. The directory is one of the paths no grant may reach
([ADR-0016](adr-0016-refuse-grants-over-owned-paths.md)).

**A file that is not understood is refused, and never read as something
wider.** Dropping a header would drop its `tools` with it, and an agent without
`tools` has every tool the run offers. So a header that is not closed or does not come
first, a first line that nearly is `+++`, a `---` header and an unknown key all
stop the run and name the file.

**The gate enforces the list, and the request does not.** All seven tools stay
in the request, since the API wants the definition of any call it replays. One
check, `ToolSet` in `sandbx-cli`, holds the run's list and the agent's.

**The header is TOML between `+++` lines.** `sandbx-auth` already depends on a
TOML parser, nothing in the workspace parses YAML, and a parser runs with the
harness's privileges.

## Considered options

- **Narrow only.** Chosen.
- **Let an agent approve tools or grant paths.** One line in a file read months
  ago would widen a run whose command line says nothing of it.
- **Read agents from the project, too.** A clone supplies the files, and a
  no-flag run lets a tool write there. One run could write the instructions of
  the next.
- **Read them from the project once the operator has approved each.** The
  approval has to be stored and tied to the file's content, for a file that
  `cp` moves to the config home.
- **Leave the tools an agent does not list out of the request.** A resumed
  session that called one is then refused by the API.
- **Accept a link to an agent file**, for a dotfile repository. A symbolic
  link's target and a hard link's other name can lie inside a grant, where a
  tool could rewrite the file, so both are refused. A symbolic link above the
  directory, `~/.config` itself, is followed.
- **YAML between `---` lines, as other tools have it.** It costs a second
  parser, and the files could not be shared: required keys, tool names and model
  names differ. The delimiter names the format, so YAML can be added without
  breaking a file.

## Consequences

- An agent that lists `bash` still needs `--allow-tool bash` on each run.
- The list bounds which tools the model reaches, not what an approved one does.
  `bash` can read a file whether or not the agent lists `read`.
- An agent kept in a dotfile repository is copied into place, not linked.
- A prompt cannot hold a line that is `+++` alone unless the file has a header.
- A project's agents have to be copied to the config home by hand.
- A file sandbx refuses stops `tui`, which reads them all. `agent-run` reads the
  one it is told to, so a broken file costs a script nothing.

## Confirmation

- The gate, in `sandbx-cli`'s `agent_gate_tests.rs`:
  `a_tool_runs_only_if_offered_and_listed` and
  `an_agent_with_an_empty_list_can_call_nothing`; through a whole turn, in
  `agent_drive_tests.rs`: `an_agent_narrows_the_turn_and_not_the_request`.
- The directory: `an_agent_in_the_working_directory_is_never_read` in
  `sandbx-cli/tests/agent_files.rs`, and
  `a_grant_reaching_the_agent_files_is_refused` in `tests/cwd_policy.rs`.
- The refusals, in `sandbx-agent-files`: `tests/load.rs` for the file and
  `header_tests.rs` for its header, where
  `a_near_miss_of_the_delimiter_is_refused`,
  `a_header_that_does_not_come_first_is_refused` and
  `an_editors_additions_do_not_hide_a_header` hold the third rule.
