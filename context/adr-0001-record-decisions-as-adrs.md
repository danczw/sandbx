---
status: accepted
date: 2026-12-23
---

# ADR-0001: Architecture decision records in `context/`

## Context

Why a choice was made lived in nine `decision-*.md` files, 3,526 lines in all.
Each mixed the decision with the mechanism that carries it out, and several held
more than one: #323 had merged records by theme, which left `decision-policy.md`
at 1,356 lines and seven decisions. None carried a status or a date, so a reader
could not tell whether a choice still stood.

Three published practices agree on the shape of the fix:

- [Nygard's 2011
  post](https://www.cognitect.com/blog/2011/11/15/documenting-architecture-decisions),
  where the format comes from: one decision per record, one or two pages,
  sections for context, decision, status and consequences, numbers that are
  never reused, and a reversed decision kept and marked superseded.
- [MADR 4.0.0](https://github.com/adr/madr/tree/4.0.0/template): status and date
  as YAML front matter, a list of the options considered, and an optional
  section on how compliance is confirmed.
- [Microsoft's Well-Architected
  guidance](https://learn.microsoft.com/en-us/azure/well-architected/architect-role/architecture-decision-record):
  the records are an append-only log, and a record is not a design guide.

## Decision

A choice that spans crates is recorded as `context/adr-NNNN-slug.md`, one
decision per file.

- **Front matter** holds `status` (`proposed`, `accepted`, `deprecated` or
  `superseded by ADR-NNNN`) and `date`, the day the decision first landed.
- **Sections**, in order: Context, Decision, Considered options, Consequences,
  Confirmation. Considered options puts the chosen one first. Confirmation names
  the tests or lints that fail if the decision is undone, and is left out where
  nothing does.
- **Length** is one or two pages. How the mechanism works goes in the `//!` or
  `///` of the item that does it, or in a `guide-*.md` where it spans crates.
- **Numbers** are sequential and never reused. 0002 to 0023 were written from
  the `decision-*.md` files, in the order each subject was first recorded. A
  later change of mind can give one a later date than its neighbour.
- **An accepted decision is not rewritten.** Reversing one takes a new record,
  and the old one is marked superseded with a link. Paths, links and typos are
  corrected in place.

What earns a record at all is `CLAUDE.md`'s rule: it backs a `SECURITY.md`
claim, or it warns off an alternative someone is likely to propose again.

## Considered options

- **One record per decision, flat in `context/`.** Chosen. The `adr-` prefix is
  what `context_docs.rs` recognises a citation by, so a bare file name in a
  comment is still checked.
- **`docs/adr/NNNN-slug.md`**, the path several ADR tools expect. It splits the
  cross-crate docs over two directories, and a name with no prefix cannot be
  told from any other numbered file in a comment.
- **One record per old file.** Citations become a rename, but the policy,
  network and credentials files stay several decisions each, and none of those
  could be superseded without the rest.

## Consequences

- #323's merges are undone. A reader after one theme follows links between
  records, and `context/README.md` lists them in reading order.
- A record can fall behind the code. It says what was decided on its date;
  rustdoc says what the code does now.
- `docs/release-notes/` still names the old files, because it describes past
  releases.

## Confirmation

`every_doc_a_citation_names_exists` fails on a citation of a missing record, and
`the_reading_order_names_every_doc` on a record `context/README.md` does not
list. Nothing checks the front matter or the sections.
