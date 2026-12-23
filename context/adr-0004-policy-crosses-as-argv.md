---
status: accepted
date: 2026-10-02
---

# ADR-0004: The policy crosses into the helper as argv

## Context

A spawned command is confined by a helper process that applies the policy to
itself. The policy therefore leaves the harness and crosses two process
boundaries:

```
sandbx ──argv──► helper stage 1 (supervisor) ──same argv──► stage 2 ──► apply()
```

The environment is cleared at every stage
([ADR-0005](adr-0005-environment-allowlist-by-name.md)), so it cannot carry the
policy. Argv survives the re-exec, but it is not private: `/proc` in the sandbox
is the host's, so the command can read the supervisor's `/proc/<pid>/cmdline`.
Its own is overwritten by the `exec`.

## Decision

`HelperArgs::encode` writes the policy, the program, its arguments and an
optional image pin as argv, and `HelperArgs::decode` reads them back.

- **Argv carries variable names, never values.** `--dns-over-tcp` keeps the rule
  by carrying a flag for a pair the policy holds as a constant.
- **Every decode failure is a refusal.** An unrecognised flag is an error and is
  never skipped.
- **Every flag has a fixed arity.** A path flag takes a path and its
  `<dev>:<ino>` pin. `--allow-network-port` takes one port, where the CLI's
  `--allow-network` takes an optional one.
- **Each path flag is spelled once.** `axis_for` is a reverse lookup over
  `path_flag`, so a flag `encode` can emit is one `decode` accepts.
- **Stage 1 hands its argv to stage 2 verbatim.**
- **Neither side is trusted**, and nothing in the argv is a trust boundary. The
  helper only narrows. The supervisor pid stage 2 takes is checked for liveness
  and authorizes nothing.
- **A failed helper run cannot fall through to the ordinary path.**
  `with_helper_dispatch` takes that path as a closure the helper arms cannot
  reach, each arm matches a `Result<Infallible, _>`, and the exit code is
  `#[must_use]`.
- **`apply` holds no ABI.** `requested` negotiates one with the kernel and
  returns the handled set and the rules built from it.

## Considered options

- **Argv.** Chosen, as the channel that survives every stage.
- **The environment.** It is what the policy governs, and it is cleared.
- **The CLI's own spellings on the wire.** An optional port value would make
  `decode` guess whether the next token looks like a port, in the code that
  gates enforcement. Flags with no value, or one mandatory value, need no
  lookahead, so `--dns-over-tcp` and `--pin-sha256` are spelled alike on both
  sides.
- **Re-encoding in stage 1.** It is a second chance for the policy to drift on
  its way to the stage that enforces it.
- **Deriving the handled set and the rules as two expressions in `apply`.** They
  could then come from different ABIs. `AccessFs::from_all` is constant across
  V5 to V8, so no kernel-free test would see a divergence there; the structure
  rules it out instead.

## Consequences

- Everything in the policy is visible to the command it confines. Paths, ports
  and variable names are disclosed, so no secret may enter the policy.
- `apply` needs a Landlock-capable kernel, not root and not namespaces. It runs
  with no capabilities in a different process from the one that made the
  namespaces, and the design is unprivileged user namespaces throughout.
- The policy-to-Landlock mapping takes the ABI as a parameter, so it is testable
  at both ends of the negotiable range without a kernel. The ladder takes its
  probe as a parameter too: which errors step down a rung and which refuse is
  the part worth testing, and without the seam no test reaches the refusing arm
  (#87).
- The image pin rides beside the policy and not inside it
  ([ADR-0011](adr-0011-pin-entry-point-by-digest.md)). The object pin rides
  inside each grant ([ADR-0018](adr-0018-pin-grants-to-vetted-object.md)).

## Confirmation

- `round_trips_a_grant_on_every_axis` and `unknown_flag_is_rejected` cover the
  codec, and `the_wire_carries_the_name_and_not_the_value` the disclosure rule.
- `the_handled_set_and_the_rules_come_from_one_abi` pins the join in
  `requested_at`.
- `a_non_verdict_error_refuses_without_stepping_down` reaches the ladder's
  refusing arm.
