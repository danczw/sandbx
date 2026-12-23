# Spec: a live session with switchable agents in `sandbx tui`

Working name: rolodx. No command, crate or file carries it. Terms are defined in `context/glossary.md`.

This file is temporary. Once the issues in section 9 are filed they carry the work, and this file is deleted before merge.

## 1. Goal

`sandbx tui` runs one turn and exits. It becomes a live session: the operator sends one message after another, and switches between named agents that share the conversation. Everything an agent does still goes through the existing tools, approval gate, sandbox and audit trail.

The first use case is coding in one repository, for example with agents that plan, build and review. Nothing in the code names a use case, so an agent for drafting text is only another file.

Linux only, Anthropic adapter only, one operator, no server.

## 2. Agents

An agent is a Markdown file in `$XDG_CONFIG_HOME/sandbx/agents/`, else `~/.config/sandbx/agents/`. The file name without `.md` is the agent's name: lowercase letters, digits and hyphens.

```
+++
description = "Checks changes, never edits"
model = "claude-opus-5-5"
tools = ["read", "ls", "grep", "find"]
+++
You review changes in this repository...
```

| Key | Missing means |
|---|---|
| `description` | `/agents` lists the name alone |
| `model` | the run's `--model`; an agent's own `model` wins over it |
| `tools` | every tool the run offers; an empty list means none |

Rules:

- **Narrow only.** The run offers the four read-only tools always, and `write`, `edit` and `bash` as the command line allows. A tool can run only if the active agent also lists it, read-only tools included. All seven stay in the request, and the gate refuses the rest. The existing `approves` check cannot be reused: it reads an empty list as every tool. File, network and environment grants belong to the run and no agent changes them.
- **Never from the working directory.** A cloned repository cannot supply an agent, and the agents directory joins the paths no grant may reach, so no tool can rewrite one.
- **Fail at startup.** A `---` header, a header that is never closed, an unknown key, an unknown tool, an invalid name, a file or directory another user can write or owns, or one that is a symbolic link stops the run with an error naming the file. A link's target can lie inside a grant.
- **Prompt order.** sandbx's own lines about tools and directories, then `--system`, then the agent's prompt.
- Files are read once, at startup. `tui` reads them all; `agent-run` reads only the one `--agent` names. `--agent NAME` works on both.

With no agent chosen, the default agent answers: today's behaviour, with no extra prompt. `default` is a reserved name.

## 3. Switching

- `@name message` at the start of a message sends it to that agent, who stays active until the next switch. `@default` returns to the default agent.
- `@name` alone switches and sends nothing.
- An unknown name is an error on screen; nothing is sent and the text stays in the box. `@` anywhere else is text, and a space in front of a message sends it as text.
- The first message on the command line is read the same way.
- Only the operator switches. No agent calls another.
- Every agent sees the whole session. Each stored assistant message gains the optional fields `agent` and `model`, and the screen shows the agent's name.
- When the agent changes, sandbx puts one line in front of the operator's next message in the request: `[sandbx: replies since the last line like this are from "build"; "review" answers next]`. It is built from the stored fields and is the same on every request.
- Resuming a session restores its last agent. If that agent's file is gone, nothing is sent until the operator picks one, because falling back to the default could widen the tools. `agent-run --session` uses its own command line and names the last agent on stderr.

## 4. Live session

**Input**

- Enter sends. Shift+Enter adds a line where the terminal can report it, and Ctrl+J adds one everywhere. Pasted line breaks never send.
- PageUp and PageDown scroll the conversation, or an approval question while one is up.
- Ctrl-C or Esc stops the running turn and keeps the session. Ctrl-C clears a box that holds text; on an empty box, two presses quit, so a press that arrives as a turn ends does not.
- A turn that stopped or failed before its first round finished is not stored. The screen says so, and the message returns to the input box.
- The input box is locked while a turn runs, so a letter meant for a message cannot answer an approval question.

**Commands**

| Command | Does |
|---|---|
| `/handover` | asks the active agent for a summary and opens a new session with it |
| `/new` | starts an empty session, keeping the agent |
| `/agents` | lists the agents, their models and tools |
| `/help` | lists commands and keys |
| `/quit` | ends the run |

A message is a command only when a single word starting with `/` is all of it. An unknown command is an error on screen; nothing is sent and the text stays in the box.

**Starting**

- `sandbx tui` opens an empty input box. `sandbx tui -- "text"` sends the text as the first message and stays open.
- The policy is derived and pinned once, at startup, for the whole run.
- `/new` and `/handover` keep the grants and the roots already open. Audit records carry the new session's ID.
- A failed turn shows its error and the session goes on.
- At `--max-rounds`, sandbx asks whether to continue: yes gives the turn the same number of rounds again, no ends it with a closing summary. It asks with `--approve run` too, and only under `tui`. The default is 50 under `tui` and stays 8 under `agent-run`.
- `--max-tokens` defaults to 64000 per round and the time limit on one round to 1800 seconds, for `agent-run` too. A tool call cut at the limit never runs; the model gets an error asking for smaller steps, and three rounds in a row with a cut call fail the turn.

**Saving**

- Sessions are saved by default in the existing store. `--no-session` turns that off and `--session ID` resumes, drawing the earlier turns. Each ID is shown when its session starts, and all are printed on exit.
- A session created in this run that holds no stored turn is removed on exit, `/new` and `/handover`.
- Under `--no-session` the conversation is held in memory and works the same.
- A turn that cannot be written is said on screen, and the session takes no further message, because a turn written behind half a line would make the transcript unreadable.
- `agent-run` still saves nothing without `--session`.

## 5. Approval and audit

- Under `tui`, `write`, `edit` and `bash` ask before each call by default, with no `--allow-tool` needed. `--allow-tool` limits which tools may be asked about. `--approve run` restores approval from the command line alone. `agent-run` keeps its defaults.
- An `a` answer approves every later file change (`write` and `edit` together) or every later `bash` call, and ends with the turn. No answer is matched on command text, and none lasts the session.
- #563 comes first: today the question cuts an argument at 512 characters, so a call can be approved without being fully shown. It has to show all of it, `bash` commands included. A question taller than the screen scrolls, and `y` or `a` counts only once its last row has been shown; today such a question ends the turn.
- `tui` writes each audit record to a file as it happens, in its own directory beside the sessions, `0600` in `0700`, out of reach of every grant. A file that cannot be opened refuses the run, and after a failed write the gate refuses every further call.
- The audit trail also records each approval and refusal, and who gave it. Today a call the operator refuses is only in the transcript, by a decision in `context/decision-approval-gate.md` that this reverses.
- `--no-session` does not turn the audit file off. If stderr is redirected, records go there and only there, as today.

## 6. Context and cost

- `/handover` is the main way to keep a session short. The active agent writes the summary without calling tools, and it lands in the new session's input box, where the operator corrects it before sending. Its first line is always `Handover from session <ID>:`, or `Handover:` under `--no-session`, so model text cannot be read as a command. The old session stays saved.
- `--compact-at` stays available and off by default. It leaves the oldest messages out and summarises nothing.
- The adapter turns on the API's automatic prompt caching. Switching agents changes the system prompt, so the first request after a switch writes the cache again.
- The status bar shows the active agent and the full prompt size, cached tokens included.

## 7. Not in v1

Later, each with its own issue: a session picker, skills in the Agent Skills format, an OpenAI-compatible adapter.

Dropped from the earlier draft of this spec:

| Dropped | Because |
|---|---|
| `/sent N` and capture files | saying "I sent option 2, here is the reply" in the chat does the same |
| `file:<path>` blocks | the `write` and `edit` tools do this behind the approval gate |
| Per-role `inputs` | agents read files themselves |
| Strategy store and `/lesson` | model-written text would steer every later session unseen; a lesson goes into an agent file by hand |
| `workspace.toml` and project folders | configuration in the working directory is writable by tools and arrives with a clone |
| `models.require_suffix`, `guards.require_marker` | they guard one kind of provider; they return with a second adapter |
| OS keyring | rejected in `context/decision-credentials.md` |
| Windows | sandbx is Linux only |

## 8. Where the code goes

| Module | Holds | Issue |
|---|---|---|
| The gate, `sandbx-cli` | the tools a run and an agent may use, consent, the decision and who made it. `Terminal` and `Modal` only put a question and return the answer | 15 |
| `Conversation`, `sandbx-session-bridge` | the messages of a session over many turns, stored or in memory, and the numbering between request and transcript | 16 |
| `sandbx-owned-files`, new | the checks on a file or directory only sandbx's user may touch | 17 |
| `run_turn_until`, `sandbx-turn` | going on after the round cap, asked through `CallGate`, so the turn keeps its reasoning blocks and an earlier `a` | 18 |
| The session loop, `sandbx-cli`, new | the operator's lines, the turns and the commands, behind a trait with the screen and a scripted adapter | 5 |
| `ExecutionContext`, `sandbx-tools` | the same open roots under a new session ID | 19 |
| The agent loader, new crate | a name in, a checked agent or an error out | 7 |

The gate and the session loop stay in `sandbx-cli`, which is their only user. There is no provider trait.

## 9. Issues

In the order to work on them. #563 comes first.

| # | Issue | Needs |
|---|---|---|
| 0 | Tracking issue | |
| 15 | Refactor: consent and tools in the gate | #563 |
| 16 | Refactor: a conversation of many turns | |
| 17 | Refactor: checks on files sandbx owns | |
| 1 | Audit records to a file | 17 |
| 2 | Ask by default under `tui` | #563, 15 |
| 13 | Audit records for approvals and refusals | 15 |
| 14 | Output limit and cut tool calls | |
| 3 | Input box and scrolling | 16 |
| 4 | Save sessions by default under `tui` | 16 |
| 18 | Ask whether to go on at the round cap | 15 |
| 5 | Live session | 1, 2, 3, 4 |
| 19 | `/new` | 5 |
| 6 | Prompt caching | |
| 7 | Agent files | 15, 17 |
| 8 | Switching agents | 5, 7, 13 |
| 9 | `/handover` | 19 |
| 10 | Session picker, later | 4, 5 |
| 11 | Skills, later | 5, 7 |
| 12 | OpenAI-compatible adapter, later | |

Each issue changes `SECURITY.md` and the README where its behaviour changes what they say.
