---
status: accepted
date: 2026-10-07
---

# ADR-0015: Allowlisted names through a hosts file

## Context

A port allowlist denies UDP and `AF_NETLINK`
([ADR-0009](adr-0009-tcp-only-under-port-allowlist.md)), so `getaddrinfo` has
one transport left: TCP, on a port the operator names. `--dns-over-tcp` uses it,
but it leaves every name resolvable, needs a read grant on `/etc`, and does
nothing for a static musl binary.

[ADR-0014](adr-0014-no-per-host-egress.md) declines a per-host egress allowlist.
Resolution is different, because sandbx can hold the whole of the system
resolver's route to a name: with nothing left to answer on the one transport,
that resolver has nowhere else to ask for an unlisted one. That needs no
interception and no TLS termination.

## Decision

`--allow-dns NAME` (#145) bounds which names resolve. The helper resolves each
listed name through `getaddrinfo` before the command starts. It then binds its
own `hosts`, `nsswitch.conf` and `resolv.conf` read-only over `/etc`, in a mount
namespace the command inherits. `hosts: files` removes glibc's `dns` source, so
an unlisted name is not asked over any transport. The `resolv.conf` with no
nameserver is for musl, which ignores `nsswitch.conf`.

The claim, whose short form is the *name resolution* row of `SECURITY.md`:

> sandbx resolves the names you allowlisted itself, before the command starts,
> and gives the command a hosts file holding those addresses and no nameserver
> at all. The system resolver does not resolve a name you did not list. This
> bounds which names it resolves; it does not bound where the command connects:
> an address the command already holds, or obtains by any route other than
> resolution, is reachable on any allowlisted port exactly as before.

- **An unlisted name is absent, not refused.** `getaddrinfo` returns
  `EAI_NONAME` at once, with no timeout.
- **A policy that leaves the system resolver another source is refused.** That
  is `--dns-over-tcp`, a bare `--allow-network`, port 53 in the list, and
  `--allow-unix-sockets`: glibc asks nscd over a pathname socket before it reads
  `nsswitch.conf`. `SandboxPolicy::unbounded_resolution` decides these four, so
  an embedder meets them as well as an operator. The CLI alone refuses a fifth,
  a name allowlist with no egress, which is pointless and not unenforceable.
- **A grant naming one of the three files is refused.** It is pinned to the
  host's file ([ADR-0018](adr-0018-pin-grants-to-vetted-object.md)), which the
  bind has replaced. The match is on each file's own name and on what it
  resolves to, not on a prefix, so `--allow-read /etc` beside the flag still
  works.
- **A host that cannot be bounded is refused**: one with no `hosts` file, which
  is the whole mechanism; one with no `nsswitch.conf`, where glibc keeps its
  built-in `dns` source; and one where `hosts` or `nsswitch.conf` is a symlink,
  where the bind lands on the target and a write grant on `/etc` could replace
  the link.
- **The audit trail records a count**, `dns_names` on `Spawned`, and no name.

## Considered options

- **Files rendered before the command starts.** Chosen. They are fixed for the
  run, where a responder would answer whatever the command asked it.
- **A DNS responder of sandbx's own, over TCP.** It cannot be built
  unprivileged. In the host's network namespace, which a port allowlist keeps,
  an unprivileged `bind` to `127.0.0.1:53` is `EACCES`,
  `net.ipv4.ip_unprivileged_port_start` being 1024. Inside a namespace sandbx
  owns the bind succeeds, but there is no route out, so a resolved name is
  unreachable. A higher port does not help: `resolv.conf` cannot name one, in
  glibc or musl. A `REFUSED` answer goes with the responder that would send it.
- **`NXDOMAIN` for an unlisted name.** A policy refusal presented as a fact
  about the world, and cacheable as one.
- **An `nsswitch.conf` written whole by sandbx.** It would put `passwd: files`
  over a host whose accounts come from `systemd`, `sss` or LDAP, and leave a
  command unable to resolve its own uid. Only the `hosts` and `networks` lines
  are replaced.
- **A per-name audit record.** `Spawned` carries counts of what was granted and
  never the values, and an internal host name is itself infrastructure.

## Consequences

- An IP literal, or any address the command already holds, still reaches an
  allowlisted port. This is not egress enforcement.
- Only the system resolver is bounded. A resolver of the command's own, such as
  DNS over HTTPS or TLS on an allowlisted port, resolves any name. It reaches
  nothing an IP literal could not.
- An unlisted name looks like a typo. The advice printed after a failed run
  names `--allow-dns NAME` first of its two answers.
- `--allow-dns` makes `--allow-read /etc` unnecessary. The read rules it adds
  reach sandbx's own files and nothing else. A symlinked `resolv.conf` gets
  none, so reading it fails unless another grant reaches it.
- It is the only route to a name for a static musl binary, because musl reads
  `/etc/hosts`.
- It needs a host where an unprivileged user namespace may mount. Elsewhere the
  run is refused.
- A run without the flag unshares no mount namespace and reads the host's own
  `/etc`.

## Confirmation

- Against a real kernel, in `enforcement_resolver.rs`:
  `a_name_the_allowlist_does_not_hold_does_not_resolve`,
  `the_command_is_left_no_dns_source_and_no_nameserver`,
  `the_hosts_file_is_not_writable_under_a_write_grant` and
  `a_run_without_the_flag_resolves_as_it_did_before`.
- `a_name_allowlist_beside_a_reachable_nameserver_is_unenforceable` and
  `a_grant_naming_a_file_the_resolver_binds_over_is_refused` for the refused
  policies.
- `a_database_that_is_not_about_a_name_is_left_as_the_host_had_it` for the
  copied lines, and `records_how_many_names_may_resolve_not_which` for the
  count.
