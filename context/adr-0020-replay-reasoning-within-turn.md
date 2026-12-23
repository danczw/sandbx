---
status: accepted
date: 2026-10-07
---

# ADR-0020: Reasoning replayed within its turn only

## Context

Extended thinking is on by default on every Claude 5 model with no `thinking`
field in the request, at `display: "omitted"`. Each assistant turn then carries
a `thinking` block with empty text and a real `signature`. This was observed
against the published docs on 2026-10-07; a model family that changes the
default reopens this decision.

Within a tool-use turn those blocks must go back complete and unmodified. A
mid-turn mismatch does not error: the API strips or disables thinking for that
request. A broken replay costs reasoning continuity and a prompt cache rewrite
every tool round, with nothing in the output to say so (#217).

A block is valid only while the top-level `system`, the `tools` set and every
message before it are unchanged. Otherwise the request is a 400 by default. The
API permits removing thinking from the start, oldest first; from the end; or all
of it; and once removed it stays removed. What fails is a gap.
`redacted_thinking` counts as reasoning on the same terms, with an opaque `data`
field in place of text and signature, so a filter on `type == "thinking"` alone
opens a gap.

## Decision

A reasoning block is replayed inside the turn that produced it and nowhere else.

1. Blocks live only in the turn's own `produced`. They are stripped from
   `TurnOutcome::messages`, so none reaches the caller, the transcript or a
   later turn's `history`.
2. `history` therefore never holds one, and no compaction cut can strand one.
3. A deepened cut strips `produced` once (`drop_thinking`, in `sandbx-turn`),
   and blocks produced afterwards replay against the new prefix.
4. `sandbx-session-bridge` drops them again on the way to storage. Rule 1 means
   nothing reaches that function; it is the last edge before the file and cheap
   to hold.

sandbx sends no beta header and does not set `prefix_mismatch_behavior`.

## Considered options

- **Replay within the turn, strip at its end.** Chosen. The API requires the
  first half and explicitly allows the second.
- **Store the signature in the transcript.** It bets that a resumed conversation
  rebuilds a byte-identical prefix, and a 400 is the good outcome of that bet. A
  resumed prefix is a rewrite, so the block is invalid anyway, and the signature
  is opaque, so nothing downstream can read it.
- **`prefix_mismatch_behavior`.** It lets a mismatched request through with the
  reasoning silently dropped, which is the failure in #217 adopted as a setting.
  An error is how a future edit that opens a gap gets found.
- **`display: "updates"`.** It needs a beta header and puts raw reasoning in
  front of the operator in place of a summary. `display: "summarized"` needs no
  header and is what `Thinking::Visible` asks for.

## Consequences

- Reasoning continuity holds within a turn. It is lost across turns and across a
  mid-turn cut, both of which the API permits.
- `sandbx-session-message` needs no `Content` variant for reasoning:
  `stored_block` names both kinds and returns `None`.
- `Prompt::thinking` is an `Option<Thinking>` with one variant, because an
  absent field already means the provider's default.
- An unsigned block is dropped before it is emitted, since replaying one is a
  400.

## Confirmation

- In `sandbx-turn`, `thinking_is_replayed_in_turn_and_never_out`,
  `redacted_thinking_is_stripped_from_the_outcome` and
  `a_deepened_cut_drops_the_reasoning_already_sent`.
- In `sandbx-cli`, `a_stored_turn_carries_no_reasoning`.
- In `sandbx-anthropic`,
  `an_unsigned_thinking_block_is_dropped_without_an_error`.
