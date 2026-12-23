# Spec: rolodx, a role-based chat TUI

A lean, single-user terminal chat client for OpenAI-compatible APIs. Roles share one transcript, hand over to later sessions, and feed a central store of learned strategies. Domain-agnostic: a workspace config defines the roles, nothing in the code names a domain.

## 1. Lessons from earlier setups

Drawn from two earlier setups: role templates for a CLI chat client, then a web chat UI with a context-injecting filter.

Kept:
- One prompt per role, kept in plain files.
- Context assembled fresh from files on every send, so edits apply without restarting.
- `/sent N`: record which option the user used outside the tool and the external reply that came back.
- Role output saved from fenced `file:<path>` blocks, limited by a per-role path allowlist.
- Strategies ranked by tag overlap with the project.
- One log line per send and per saved file.

Dropped:
- A new chat per role, which forced manual handovers. Here, roles switch inline.
- Config stored in an app database that needed re-importing after every change. Here, config lives in tracked TOML and markdown.
- Chat titles that changed on every role switch.
- Unbounded transcripts. Cost and quality degrade as a chat grows, so sessions stay short and hand over.

## 2. Concepts

| Term | Meaning |
|---|---|
| Workspace | Folder with `workspace.toml`: provider, models, roles, context inputs, guards |
| Project | Subfolder of a workspace, one unit of work; holds `task.md`, notes, `log.md`, `sessions/`, `handovers/` |
| Session | One transcript, `sessions/NN.jsonl`; resumable |
| Role | Name, prompt file, model, context inputs, writable paths, optional log-line regex |
| Handover | Summary written by a role at session end; auto-loaded into the project's next session |
| Strategy | General, reusable lesson in the central store; fields Tags, Applies to, Pattern, Evidence, Sources |
| Knowledge file | Tracked reference doc a workspace loads into chosen roles |

## 3. Functional requirements

1. **Role switching**:
   - `@role <message>` sends the message to that role, and the role stays active for later sends.
   - Every turn is stored and shown with its role label.
   - A role sees the whole shared transcript under its own system prompt.
2. **Context assembly**: on each send, build the system message from:
   - the role prompt;
   - that role's declared inputs: project files, a log tail of N lines, the latest K handovers, the top M strategies, knowledge files.
   - Files that are missing are skipped. Each input has a character cap.
3. **`/sent N [reply]`**:
   - Saves the Nth fenced `text` block from the last turn of the active role, plus the pasted reply, to the role's capture folder, numbered.
   - It refuses if the last turn came from another role.
4. **File writes**:
   - After each reply, the tool saves the reply's `file:<path>` blocks if the role's allowlist matches the path, and logs each one.
   - It supports two path aliases: `handover/next` resolves to the next number, `strategy/<name>` resolves to the central store.
5. **Session end**:
   - `/handover` asks a permitted role for a handover.
   - `/lesson` asks for a generalised strategy. It shows the role the existing strategy names, so the role updates a strategy instead of adding a duplicate.
6. **Sessions**:
   - The tool lists projects and sessions, and resumes any session.
   - `/new` starts the next session, seeded with the handovers.
7. **Commands**: `/model`, `/role`, `/context` (preview what would be sent and its token estimate), `/cost`, `/quit`.

## 4. Guards

All guards are config-driven, and all run before any network call. A failed guard blocks the send and shows the reason.

- `models.allow`: an explicit model allowlist. No syncing of the provider's model list.
- `models.require_suffix`: a string every model id must end with.
- `guards.require_marker`: a file and line that must exist in the project's ancestry before the provider is called. This is a per-project opt-in for sending content to that provider.
- `strategies.share`: when false, lessons stay in the workspace store and never reach the central store.
- API keys come from an environment variable or the OS keyring. Keys are never stored in config, logs or transcripts.

## 5. Non-functional

- Token streaming over SSE.
- Markdown rendering, with code blocks numbered so `/sent N` is unambiguous.
- Reliable multi-line paste through bracketed paste.
- A single static binary that runs on Windows and in WSL.
- No telemetry and no network calls except to the configured provider and declared feed URLs.
- Flat files only, no database.

## 6. Architecture

| Module | Job |
|---|---|
| `config` | load and validate `workspace.toml`, resolve paths |
| `guards` | model allowlist, suffix, marker, share flag |
| `context` | assemble system message per role and send |
| `api` | OpenAI-compatible chat completions, streaming, usage |
| `store` | sessions JSONL, captures, file-block writes, handovers, strategies, log |
| `roles` | role lookup, `@role` parsing, allowlists |
| `tui` | transcript view, input box, status line, pickers |

Candidate crates: `ratatui`, `crossterm`, `tokio`, `reqwest` with SSE, `serde`, `serde_json`, `toml`, `pulldown-cmark`, `keyring`.

## 7. Data layout

```
<workspace>/
  workspace.toml
  roles/<role>.md              role prompts
  knowledge/*.md               reference docs
  <project>/
    task.md
    log.md
    captures/<role>/NN.txt, NN-reply.txt
    sessions/NN.jsonl
    handovers/NN.md
~/.local/share/rolodx/strategies/<name>.md   central store (configurable)
```

Example `workspace.toml`:

```toml
[provider]
base_url = "https://api.example.com/v1"
key_env = "EXAMPLE_API_KEY"

[models]
allow = ["model-a", "model-b"]
default = "model-a"

[roles.plan]
prompt = "roles/plan.md"
inputs = ["task.md", "log:30", "handovers:1", "strategies:4", "knowledge/*.md"]
writes = ["notes.md"]

[roles.review]
prompt = "roles/review.md"
model = "model-b"
inputs = ["task.md", "log:30"]
writes = ["handover/next", "strategy/*"]
```

## 8. Non-goals

- No automated interaction with external sites, including posting, form submission or browser control.
- No multiple users, server, sync or database.
- No tool calling in the MVP.

## 9. Open questions

- Provider quirks in SSE framing, usage reporting and reasoning-token fields.
- Paste limits in Windows Terminal compared with WSL terminals.
- Markdown rendering cost: write a minimal renderer or adopt a crate.
- The token estimator: a provider-reported count or a local approximation.
- Which sandbx crates to reuse: `sandbx-sse`, `sandbx-session-*`, `sandbx-compact`, `sandbx-screen`, `sandbx-tui-*`, `sandbx-text`, plus a new OpenAI-compatible adapter beside `sandbx-anthropic`.

## 10. Phases

1. **MVP**:
   - config and guards;
   - streaming chat;
   - `@role`;
   - context assembly;
   - `file:` writes and `/sent`;
   - the log.
2. **Usable**:
   - sessions and resume;
   - handovers and `/new`;
   - the strategy store with `/lesson`;
   - project and session pickers;
   - `/context`.
3. **Polish**:
   - edit and regenerate;
   - search across sessions;
   - `/cost`;
   - tests for context and file-write rules.
