---
status: accepted
date: 2026-10-05
---

# ADR-0009: TCP only under a port allowlist

## Context

`--allow-network 443` (#42) says egress reaches port 443 and nowhere else.
Landlock's port rules police TCP bind and connect, and UDP only from ABI V10
(Linux 7.2). On an older kernel with UDP left open the sentence is false: a
command confined to one TCP port could still send datagrams to any host on any
port.

Three other routes falsify it too. Each reaches a TCP port without passing the
hook the port rules hang off: a stream socket carrying a protocol other than
TCP, a stream socket in a family that tunnels IP, and TCP Fast Open.

`SECURITY.md` may not overstate the sandbox, so either the claim is weakened or
the transports that falsify it are denied.

## Decision

The claim stays and the transports go. While the policy is
`NetworkPolicy::Ports`, seccomp denies these beside Landlock's port rules:

| Call | Denied | What it closes |
|---|---|---|
| `socket` | every type but `SOCK_STREAM`, outside `AF_UNIX` | UDP, raw sockets, SCTP by `SOCK_SEQPACKET` |
| `socket`, `socketpair` | every family but unix and IP | families that dial TCP inside the kernel, such as `AF_SMC` |
| `socket` | an IP stream protocol other than TCP | MPTCP, which Landlock does not count as TCP |
| `setsockopt` | `TCP_ULP` | a permitted TCP socket converted to SMC after `socket` |
| `sendto`, `sendmsg`, `sendmmsg` | `MSG_FASTOPEN` | a connect made inside a send |

The kernel call path behind each is on its rule in `helper_seccomp_rules.rs`.

- **Type and family are allowlists.** A value a later kernel assigns is refused
  with no edit. `TCP_ULP` goes as a whole option, because the protocol name is
  behind a pointer seccomp cannot follow.
- **The rules apply at V10 too.** The filter is installed before the Landlock
  ABI is negotiated, so it cannot tell which kernel it is on.
- **They belong to `Ports` alone**, by an exhaustive match, so a fourth network
  state does not compile until someone answers for it. The family rule is the
  exception: it also covers `Denied`, with `AF_NETLINK` added, because vsock's
  guest transports never enter the empty network namespace and an offline
  command reached a host listener at CID 2 (#543).
- **`--dns-over-tcp` is the way to a name.** It sets `RES_OPTIONS=use-vc`, which
  moves glibc's stub resolver to TCP 53. It opens no port: the operator still
  writes `--allow-network 53`. It is a hint and not enforcement, so the API
  spells it `hint_dns_over_tcp` and not `allow_`.

## Considered options

- **Deny the transports.** Chosen.
- **Weaken the claim.** The claim is the product.
- **Deny datagrams under `Denied` as well.** An empty network namespace gives a
  datagram nowhere to go, so this confines nothing more, and it would cost
  `AF_NETLINK`, which glibc's `getaddrinfo` needs in the most-used
  configuration.
- **Deny them under `AnyPort`.** The operator asked for unrestricted egress. A
  sandbox narrower than its flag is the same defect as one wider: the
  documentation and the mechanism disagree.
- **A Landlock port list for `Denied`, as a second layer.** It would break
  `bind` on loopback for every default run, which programs use for local IPC,
  gain nothing over the empty namespace, and make the default path depend on
  Landlock's net handling having succeeded.
- **UDP on port 53 only.** seccomp gates `socket`, where no port exists yet, and
  `connect`'s address is behind a pointer. Landlock can express it from V10
  (`ConnectSendUdp`), at three costs, and every older kernel still needs the
  denial (#522). `BindUdp` on port 0 has to be granted beside it, because an
  unbound socket's first datagram binds an ephemeral port. The `socket` rule has
  to narrow to `SOCK_DGRAM` with protocol 0 or `IPPROTO_UDP`, or ICMP datagram
  sockets pass with it. And seccomp has to learn the negotiated ABI.
- **Deny at `connect` and `sendto` and not at `socket`.** The destination is
  behind a pointer there too.
- **A denylist of `SOCK_DGRAM` and `SOCK_RAW`, or of the families known to
  tunnel.** It guesses what the fields can mean.
- **Set `RES_OPTIONS=use-vc` whenever a port list is in force.** It would
  override, without being asked, a `resolv.conf` option the operator may have
  set.
- **Let `--dns-over-tcp` open port 53 itself.** The audit trail would show a
  port nobody named.

## Consequences

- **Name resolution fails by default.** `getaddrinfo` reaches neither a UDP
  nameserver nor `AF_NETLINK`, so `--allow-network 443 -- curl
  https://example.com` fails at resolution and not at connect.
- **`--dns-over-tcp` does not reach every command.** musl has no equivalent (it
  uses TCP only after a truncated reply), and a command with its own resolver
  ignores `RES_OPTIONS`. It also needs a read grant on `/etc`, which no default
  covers. [ADR-0015](adr-0015-resolve-names-through-hosts-file.md) has the other
  route.
- **`bind` fails on every unlisted port**, `bind` to port 0 included, because
  Landlock handles `BindTcp` with `ConnectTcp`. An HTTP mock on `127.0.0.1:0`
  works under the default policy and fails under a port list.
- **The command joins the host's network namespace.** A port rule inside an
  empty one would have nothing to permit. `--allow-network 8080` therefore
  reaches a developer's own `127.0.0.1:8080`, and the host's abstract unix
  sockets sit behind the `AF_UNIX` denial alone, which `--allow-unix-sockets`
  lifts. A port allowlist is narrower than `Denied` on remote ports and wider on
  what is local.
- **Also gone**: QUIC and HTTP/3, `ping`, MPTCP, SCTP, vsock, Bluetooth, TCP
  Fast Open for a client that asks by flag, in-process kTLS and `espintcp`. A
  bare `--allow-network` loses none of this. Vsock reaches the hypervisor,
  egress a port list makes no promise about, so it is refused and not silently
  permitted.
- **Offline, the family rule costs** `AF_ALG` (which cryptsetup and OpenSSL's
  `afalg` engine can use), `AF_PACKET`, `AF_CAN`, vsock and Bluetooth.

## Confirmation

- In `helper_seccomp_tests_sockets.rs`, one or more `a_port_list_denies_…` tests
  per denied row. `a_port_list_denies_udp_with_cloexec_set` fails if the type is
  compared without the kernel's mask.
- For the scope, `an_unrestricted_grant_permits_udp`,
  `a_denied_policy_permits_udp_in_an_empty_netns` and
  `withheld_network_denies_families_outside_netns`.
- Against a real kernel, `udp_is_refused_under_a_port_allowlist` and
  `bind_is_confined_to_the_allowlisted_ports`. For `--dns-over-tcp`,
  `the_resolver_hint_allowlists_no_port`.
