---
status: accepted
date: 2026-10-02
---

# ADR-0006: `EventStream` as the provider seam

## Context

Four crates meet at the model provider: `sandbx-prompt` holds what is asked for,
`sandbx-event` what comes back, `sandbx-anthropic` the one adapter between them,
and `sandbx-turn` the loop driving it. There is one backend. A `Provider` enum
existed, with one variant whose methods passed straight through.

A second adapter (#59) would break two things if the vendor leaked into shared
types: the return type of `stream_chat`, and any request parameter shaped like
one vendor's API.

## Decision

The seam is a return type. `AnthropicClient::stream_chat` returns `EventStream`,
and `run_turn` takes a closure that yields one:

```rust
F: AsyncFnMut(Prompt) -> Result<EventStream, ProviderError>
```

There is no provider trait, no provider enum and no capability negotiation. The
client is hand-rolled `reqwest` and `rustls`, with no wrapper crate.

What is fixed is where the vendor's vocabulary stops:

- **Requests.** `Prompt` and its tree carry no `Serialize`. `sandbx-prompt` has
  no `serde` dependency (#364), so the orphan rule makes the compiler refuse an
  impl anywhere but in an adapter. `body.rs` owns every field name and omission
  rule.
- **Responses.** `StopReason` is a neutral enum with `Other(String)` in
  `sandbx-event` (#365). The table from wire string to variant is private to the
  adapter. `sandbx-turn` names the enum in `TurnOutcome::round_stop` (#190) and
  does not re-export it, so the type has one path.
- **Errors.** `ProviderError` classifies nothing as retryable. That judgement
  belongs where the adapter builds the error, and with no backoff layer there is
  none to make (#306). It carries vendor strings as prose and cannot match on
  one.

The rules confine the vendor's vocabulary, not its name, which the adapter crate
carries openly (#368).

## Considered options

- **A closure returning `EventStream`.** Chosen. A test double is a closure over
  the same alias, so no published double is needed (#305).
- **A `Provider` trait or enum.** Built and deleted (#90). One adapter and a
  test double are two producers of `EventStream` and one of `Provider`: the
  alias was the seam in use, and the enum only looked like one.
- **A wrapper crate such as `genai` or `rig-core`.** Every new capability would
  wait on someone else's abstraction, and SSE accumulation, the hard part, is
  where a generic wrapper helps least.

## Consequences

- `EventStream` and `ProviderError` are a crate of their own, `sandbx-provider`
  (#366), so a consumer can name the seam without an edge to a client.
  `sandbx-turn` has none outside its tests, and `sandbx-cli` has one only
  because it builds the client. The alias's `Item` names the error, so the two
  cannot be separated.
- The neutral shape is informed by one wire format, so a second backend will
  still move something. It will not have to move a vendor name out of a shared
  type.
- `Prompt::thinking` is the exception: its presence is a claim about what a
  provider can do. [ADR-0020](adr-0020-replay-reasoning-within-turn.md) has why
  it is one variant.
- Deleting the enum was cheap only because nothing but a test had named it. That
  the loop was written before the seam was settled is not a precedent.

## Confirmation

`deny.toml` bans a dependency on `sandbx-anthropic` from any crate but
`sandbx-cli` and `sandbx-turn`, whose edge is a dev-dependency.
