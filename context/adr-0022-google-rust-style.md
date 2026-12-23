---
status: accepted
date: 2026-10-24
---

# ADR-0022: The Google Rust style guide, with recorded departures

## Context

The workspace needed one set of style rules, and a way to tell a deliberate
departure from an oversight. [Google's
guide](https://google.github.io/styleguide/rustguide.html) tags five rules
`[chrome]`. The tag records which codebase asked for a rule, not whether the
rule travels. A reader who takes the tag as "out of scope" concludes that phases
3 and 4 of the migration build on rules the repo skips.
[#328](https://github.com/danczw/sandbx/issues/328) tracks that migration, and
its phase sub-issues hold the status.

## Decision

The code follows the guide, with these choices:

- **Two `[chrome]` rules are adopted on their merits**, small crates and the
  flat file layout. They assume nothing beyond Cargo.
- **Three are skipped**: no async, no `std::thread`, and the import mechanism.
  So is the Chrome bullet of "use the right per-codebase test framework". These
  four assume Chrome's runtime or build system.
- **`src/` is flat in every crate** (#333). A leaf module with a primary item is
  named after it, module and file both: `SandboxError` is
  `error::sandbox_error`, in `sandbox_error.rs`. Any other leaf's file takes its
  module path joined with `_`, so `helper_ruleset_rights.rs` is
  `helper::ruleset::rights`. A `#[path]` on every nested `mod` line keeps the
  module tree.
- **`sandbx-core` stays one large crate.** `VettedPath::from_wire` and the
  constructors beside it are `pub(crate)` because policy, vetting, `fs_guard`
  and the helper share a crate. Split, each becomes `pub`, and a caller could
  mint a `VettedPath` for a path nothing checked.
  [ADR-0018](adr-0018-pin-grants-to-vetted-object.md) is why that matters.
- **`sandbx-core` follows the library rules, every other crate the application
  rules.** Core's callers are the eight crates that depend on it and cannot
  change in lockstep with it.
- **`#[non_exhaustive]` is refused, in core too.** The guide asks for it on
  enums other teams consume, and there are no other teams, so this is not a
  departure. Adding an axis has to break every match over axes. The attribute
  would turn that compile error into a wildcard arm taken silently, the defect
  [ADR-0003](adr-0003-one-axis-table.md) exists to prevent.

## Considered options

- **Google's guide with its departures written down**, and not a house style.
  Chosen.
- **Splitting `core` along its module seams.** The guide allows a large crate
  for "a large foundational library", which reads as permission to split once
  someone finds a tidier boundary. The boundary is the visibility, so there is
  none.
- **Naming a file after its last segment** (`rights.rs`). `core` alone would
  hold two `resolver.rs`, `helper::resolver` and the crate's own (#449).

## Consequences

- A file name does not always spell its module path: `helper_refusal.rs` is
  `error::helper_refusal`, `sandbx-cli`'s `agent_error.rs` is
  `error::agent_error`, and `requested.rs` is `helper::ruleset::requested`. The
  `#[path]` naming the file is where its parent is found.
- A primary-item name can take the spelling a later joined name would produce,
  so a new joined name is checked against the files already there.
- A crate root's code modules carry no `#[path]`. Its test sibling does, being
  named after the crate (`guide-testing.md`). That sibling-file layout is a
  local preference (#328, decision 4) and not a departure: it costs the guide's
  import rules nothing.
- The large crate is the one departure, and the deep module tree follows from
  it. If it is revisited, both go.
- No lint knows what the guide says, so an unrecorded departure is caught only
  by a reviewer who has read both. The dependency check and the public-API diff
  cover the two costliest cases, a crate reaching across a boundary and a
  visibility widening.
