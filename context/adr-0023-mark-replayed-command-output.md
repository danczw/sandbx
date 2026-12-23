---
status: accepted
date: 2026-12-23
---

# ADR-0023: A marker on replayed command output

## Context

`sandbox-run` captures the command's stdout and stderr and replays them once the
command has ended. The audit trail is written to stderr, the same stream.
Replayed raw, the command could print a line in the format of a record, or on a
terminal move the cursor back over a real one and erase it (#551).

[ADR-0008](adr-0008-helper-audit-over-stdin.md) keeps the command off the
channel the helper reports on. This is the other way onto the trail.

Stdout reaches it too. A shared terminal or `&>` puts both streams on one
object, which sandbx can see. `ssh` and `docker` without `-t`, and CI runners,
hand sandbx two pipes and merge them afterwards, which it cannot.

## Decision

Each line of the command's stdout and stderr is replayed behind `| `. A record
starts with its timestamp's digit and sandbx's own lines with `sandbx: `, so no
replayed line reads as either.

- **Control characters are replaced** with U+FFFD, and so are invisible ones.
  Tab is kept, because it only moves the cursor forward. A Unicode line
  separator is spelled out as an escape, since a log viewer may break the line
  there and start an unmarked row.
- **Stdout is marked by default**, even where it is a stream of its own.
- **`--raw-stdout` opts stdout out**, for a pipeline that needs the bytes. Where
  stdout is stderr's own terminal, file or pipe, it is marked anyway. A
  descriptor that cannot be inspected counts as shared.

Stderr has no opt-out.

## Considered options

- **Mark both streams, with an opt-out for stdout.** Chosen.
- **Mark stdout only where it is the same open object as stderr**, compared by
  `(dev, ino)`. Built first, and replaced the same day: the comparison sees only
  merges made before sandbx starts, and `ssh`, `docker` and CI runners merge
  after it.
- **A stream of its own for the trail.** A second descriptor is an interface
  every caller would have to learn, and the marker closes the forgery without
  one.

## Consequences

- Without `--raw-stdout`, binary or CRLF output is corrupted and the run still
  exits 0: `sandbx sandbox-run -- tar c . > x.tar` writes a broken archive. The
  flag's help text says so.
- With `--raw-stdout`, a stdout merged into stderr after sandbx can carry a
  forged record.
- A line is a line of the stream. On a terminal a long line wraps, and the row
  it wraps onto is unmarked, so `SECURITY.md` says to judge the trail from a
  file or a `grep`.
- `grep '^[0-9].*sandbx::audit:'` over stderr selects the records.

The marker protects the stream, not a file it is redirected to. A log inside a
grant is one the command could edit, and
[ADR-0016](adr-0016-refuse-grants-over-owned-paths.md) covers refusing that.

## Confirmation

- In `sandbx-cli`'s `audit_stream.rs`: `a_command_cannot_print_an_audit_record`,
  `a_shared_log_marks_the_command_stdout`,
  `a_separate_stdout_is_marked_by_default` and
  `raw_stdout_is_still_marked_beside_the_trail`.
- In `sandbox_run_tests.rs`: `a_cursor_control_cannot_reach_the_terminal` and
  `a_line_separator_is_spelled`.
