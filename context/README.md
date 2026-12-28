# context/

What spans crates. A fact about one crate lives in that crate's rustdoc, so start
with `cargo doc --open`: each crate's `//!` says what it owns and what it refuses,
and that is the vocabulary the docs here assume. Which crate may depend on which
is `deny.toml`, checked against the graph by `.github/scripts/deny-wrappers.py`.

`guide-` describes a subsystem as it currently is; `adr-` records one decision and
why it was made, and stays useful after the code moves.
`adr-0001-record-decisions-as-adrs.md` has the format, and what to do when a
decision changes.

## Reading order

`SECURITY.md` comes first: it is what is claimed.

### How the sandbox is built

1. `guide-sandboxing.md`: how the claims are enforced
2. `adr-0003-one-axis-table.md`: why filesystem policy is one table
3. `adr-0004-policy-crosses-as-argv.md`: how a policy reaches the helper
4. `adr-0018-pin-grants-to-vetted-object.md`: why a grant carries an inode
5. `adr-0002-conceal-fs-guard-refusals.md`: why a refusal does not say what is
   there
6. `adr-0005-environment-allowlist-by-name.md`: why a command starts with an
   empty environment
7. `adr-0016-refuse-grants-over-owned-paths.md`: what happens when a grant
   covers a path sandbx owns
8. `adr-0017-conceal-harness-process.md`: why sandbx hides its own `/proc` entry
   and does not refuse `/proc`

### Network

9. `adr-0009-tcp-only-under-port-allowlist.md`: why a TCP port list costs UDP
10. `adr-0015-resolve-names-through-hosts-file.md`: why a name allowlist is a
    hosts file and not a responder
11. `adr-0014-no-per-host-egress.md`: what bounding egress to a host would cost

### The helper and the audit trail

12. `adr-0008-helper-audit-over-stdin.md`: how a decision made inside the helper
    gets out
13. `adr-0011-pin-entry-point-by-digest.md`: why one flag names bytes where a
    grant names a path
14. `adr-0023-mark-replayed-command-output.md`: why a command's output is marked
15. `adr-0026-audit-file-under-tui.md`: where the trail goes when a screen covers
    stderr, and what a run does once it cannot be written

### The agent

16. `adr-0006-event-stream-provider-seam.md`: why there is no provider trait
17. `adr-0020-replay-reasoning-within-turn.md`: why a reasoning block is replayed
    inside a turn and nowhere else
18. `adr-0010-approval-gate-before-spawn.md`: what sits between the model and a
    tool, and how much it claims
19. `adr-0027-ask-by-default-under-tui.md`: when and where an operator is asked,
    call by call, and what an `a` covers
20. `adr-0019-per-call-consent-on-terminal.md`: superseded by the one above
21. `adr-0024-show-whole-call-before-consent.md`: why a yes waits for the end of
    a long call
22. `adr-0021-lost-operator-ends-turn.md`: what a turn does when nobody is left
    to ask
23. `adr-0025-agents-only-narrow.md`: what an agent file may change about a run,
    and where one is read from

### Credentials and state on disk

24. `adr-0007-harness-key-without-keyring.md`: where the provider key comes from
25. `adr-0013-no-tool-credential-broker.md`: why a sandboxed tool is handed no
    credential, and the one name that is refused
26. `adr-0012-on-disk-state-modes.md`: what sandbx writes outside the working
    directory, and who may read it

### Working on the repo

27. `adr-0001-record-decisions-as-adrs.md`: how decisions are recorded
28. `adr-0022-google-rust-style.md`: which style guide the code follows, and
    where it departs from it
29. `guide-testing.md`: what a test has to assert, where it lives, and how long
    its name may be
30. `guide-ci.md`: what runs before a push, and what runs after
31. `guide-release-notes.md`: which half of a release body is written by hand,
    and which GitHub generates
32. `glossary.md`: the words for a conversation with a model, and which ones to
    avoid

## One home per fact

A fact lives in one place, and a second mention is a pointer to it. A comment
that has grown into an essay means the essay belongs here or in the crate's
`//!`, and the code needs a one-line pointer. Nothing measures a doc's length, so
the bound is placement, not size.
