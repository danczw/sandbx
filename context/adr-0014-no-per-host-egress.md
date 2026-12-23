---
status: accepted
date: 2026-10-07
---

# ADR-0014: No per-host egress allowlist

## Context

`--allow-network 443` bounds egress to a port and not to a host. It stops a
command reaching an SSH port or a database. It does not stop one exfiltrating
over HTTPS.

No rule sandbx installs sees a destination. Landlock's network rule is a port
and a set of rights, with no address in it. seccomp compares register values,
and the `sockaddr` is behind a pointer the filter cannot follow. A destination
becomes a value in two places only: a proxy that terminates the connection and
opens its own, and a supervisor that seccomp hands the call to. The first sees a
name only if the client sends one. The second never sees a name.

The project keeps three kinds of verb apart. A kernel refusal is
**enforcement**, a mechanism a program can ignore is **cooperation**, and one
that reads what it did not read before is a **widening**.

## Decision

sandbx does not bound egress to a host, and `SECURITY.md` says so. There is no
egress proxy and no seccomp notifier. The pieces a proxy needs were priced one
by one:

| Piece | What it is |
|---|---|
| a listener the command can reach | a transport, and granting it widens the sandbox |
| interception of an unmodified command | cooperation |
| TLS termination, so the allowlist is about names | widening |
| credential substitution per destination | widening, following termination |
| a resolver bounding which names resolve | enforcement, of resolution only |

Only the resolver is built.
[ADR-0015](adr-0015-resolve-names-through-hosts-file.md) has it.

**No host field enters `SandboxPolicy` before something enforces it, and no name
allowlist either.** The type is read as the record of what was granted, so a
field nothing honours tells its next reader that a grant is respected. This rule
kept #42 to ports. An intermediate step, if one is wanted, is a separate opt-in
type the enforcement path rejects outright. `dns_names` met the rule by entering
together with the mounts that honour it and the enforcement tests (#145). The
same rule holds for a credential placeholder
([ADR-0013](adr-0013-no-tool-credential-broker.md)).

## Considered options

- **Ports only, with per-host egress a stated non-claim.** Chosen.
- **A terminating proxy.** Each part fails on its own:
  - The *listener* needs a network or a unix socket the command did not have. A
    proxy that bounds egress by granting a network refutes itself.
    [ADR-0013](adr-0013-no-tool-credential-broker.md) prices each channel.
  - *Interception* binds only programs that agree to it. `HTTP_PROXY` reaches
    programs that read it, and only for HTTP. An `LD_PRELOAD` shim on `connect`
    is stepped around by a static binary and by a direct syscall, and sandbx's
    own release binaries are static musl.
  - *Termination* makes the command trust a CA sandbx controls. The command can
    then be intercepted for every destination, and the harness reads plaintext
    it could not read before.
- **The same proxy, with the claim scoped to cooperating clients.** Honest as a
  sentence and wrong as a product. It is a new network-facing service with its
  own trust boundary, in a project whose claim is that the boundaries are kernel
  ones, and no crate depends on a server-side HTTP stack outside its tests.
- **Filtering on SNI without termination.** It avoids the widening and is still
  cooperation, a weaker kind than `HTTP_PROXY` because it looks like inspection.
  The client composes the name. One that omits it, sends one name and asks for
  another in the `Host` header, or uses Encrypted ClientHello reaches the
  address it dialled regardless.
- **seccomp user notification.** Added 2026-11-16 (#512). The harness copies the
  address out of the command's memory, checks `SECCOMP_IOCTL_NOTIF_ID_VALID`,
  connects on a socket of its own and installs that socket in the command with
  `SECCOMP_IOCTL_NOTIF_ADDFD` (Linux 5.9, atomic with the reply from 5.14).
  Acting on its own copy avoids the race that seccomp_unotify(2) warns of for
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, which "must not be used to make security
  policy decisions about the system call". So this is enforcement, and the
  command could keep an empty network namespace. rootless-containers'
  bypass4netns works this way. Four costs decline it:
  - It bounds an address and not a host. A CDN edge serves every tenant behind
    it, so an allowlisted API on a shared edge admits an attacker's site on the
    same edge.
  - It needs `unsafe` or a C library. The workspace forbids `unsafe_code`, and
    `seccompiler` 0.5 has no notification API.
  - It puts a parser of hostile memory in the unsandboxed harness, for every
    `connect` of the whole run.
  - The installed socket is not the one the command configured. `O_NONBLOCK`,
    its `EINPROGRESS` and every option set before `connect` would have to be
    replicated.
- **`nftables` redirect in a network namespace.** The one interception a static
  binary cannot step around. It needs the namespace a port allowlist gives up,
  and privileges sandbx does not hold and should not acquire.
- **A cgroup BPF program on `connect4` and `connect6`.** It sees the destination
  in the kernel. Loading one needs `CAP_BPF` and `CAP_NET_ADMIN` in the initial
  user namespace, which an unprivileged sandbx does not hold.
- **A host field recorded now and enforced later.** The case the rule on
  `SandboxPolicy` exists to stop.

## Consequences

- HTTPS exfiltration on an allowlisted port stays possible, and is a stated
  non-claim.
- Credential substitution leaves with the termination it needs to read a
  request.
- A proposal for per-host egress has to write its claim out first. The proxy's
  cannot be written without the conditions that empty it:

> sandbx bounds egress to the hosts you allowlisted — provided the program
> honours `HTTP_PROXY`, is not statically linked and does not `connect`
> directly; and provided you install the CA sandbx generates, after which sandbx
> reads every byte the tool sends.
