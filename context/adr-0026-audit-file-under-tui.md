---
status: accepted
date: 2026-12-28
---

# ADR-0026: A `tui` audit file, and no call without it

## Context

`tui` draws on the alternate screen, which covers a terminal stderr and gives
back nothing written to it. The audit trail goes to stderr, so `tui` held it in
memory until the screen closed. A signal before then lost all of it (#485). For
one turn the loss was small. In a session that stays open (#602) it would be
hours of commands.

A file can stop taking records where memory did not: a disk fills. The operator
is looking at a screen and not at the file, so something has to decide what the
run does next.

## Decision

**Where stderr is a terminal, `tui` writes each record to a file as it is
emitted**, one file per run, in `$XDG_STATE_HOME/sandbx/audit/`, else
`~/.local/state/sandbx/audit/`. A redirected stderr gets the records itself and
no file is made.

- **Opened as a transcript is.** Directory `0700`, file `0600`, neither of them a
  symbolic link, through `sandbx-owned-files`
  ([ADR-0012](adr-0012-on-disk-state-modes.md)). A link above the directory is
  followed, as there. The file is always a new one.
- **Out of a grant's reach**, on every subcommand
  ([ADR-0016](adr-0016-refuse-grants-over-owned-paths.md)).
- **Separate from the session.** It is written under `--no-session` too. A record
  names its session where there is one, so the two can be joined.

**A run that cannot write its trail stops acting.** A file that cannot be opened
refuses the run before any request. After a write that fails, the gate refuses
every call it is asked about, a read included, for the rest of the run. Calls
already approved finish, and the screen says once why.

**Nothing is written after a failed write.** The file is then the trail up to
where it broke, and its last line may be cut short.

## Considered options

- **A file, written as each record is emitted.** Chosen.
- **A signal handler that writes the held trail out.** `SIGKILL` admits none.
- **Records in the session transcript.** A run under `--no-session` would have
  no trail, and a transcript is replayed to the model, which has no use for one.
- **One file for every run.** Two runs would write it at once, and a record can
  be longer than what one write keeps whole.
- **Say it on the screen and go on.** The run would act with nobody able to say
  later what it did.
- **End the turn, as a lost operator does**
  ([ADR-0021](adr-0021-lost-operator-ends-turn.md)). The operator is still there
  and the model can still answer from what it has read.
- **Try again on the next record.** A disk with room again would leave a gap in
  the middle of the file that nothing in it marks.
- **Hand records to a thread that writes them.** A stop would never wait, but a
  command could run before its record was in the file, and a signal would lose
  what was queued.
- **Refuse only the calls that write or run a program.** A read is on the trail
  because what was read can matter as much as what was written.

## Consequences

- The file records commands, which can contain a secret. Nothing expires or
  redacts it.
- A run refused after the file was opened, for its policy or a missing key,
  leaves an empty file.
- The turn keeps the exit code it earned: a caller learns of a lost trail from
  the account and not from the code.
- A call waits for its record. Where the filesystem of the file stalls, a stop
  still abandons a read, and the line naming the file says the last records may
  be missing. It cannot end a `bash`, `write` or `edit` whose record is stalled:
  the run then hangs until the write returns or the process is killed.
- Records survive a killed process. They are not synced to the disk, so the last
  ones may not survive a power loss.
- Under `agent-run` and `sandbox-run`, and under `tui` with stderr redirected, a
  failed write to stderr stops nothing.

## Confirmation

- In `sandbx-cli`'s `tui_tests.rs`: `a_killed_run_leaves_every_record_in_the_file`
  and `no_call_runs_once_a_record_was_lost`, which also holds that a failed
  write puts nothing on stderr.
- In `sandbx-cli/tests/tui_audit.rs`: `only_a_terminal_stderr_gets_a_file` and
  `a_file_that_cannot_be_opened_refuses_the_run`.
- `a_grant_reaching_the_audit_files_is_refused` in `tests/cwd_policy.rs`.
- In `sandbx-logging`: `a_record_goes_to_the_file_and_not_to_stderr` for the
  modes, and `the_first_failed_write_is_the_last`.
