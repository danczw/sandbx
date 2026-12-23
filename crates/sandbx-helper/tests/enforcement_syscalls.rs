//! Does the kernel refuse a syscall the denylist names?
//!
//! The seccomp half of the enforcement suite: calls Landlock cannot express, because they
//! touch no path — unix sockets, io_uring, memfd, pidfd, userfaultfd, notify marks.
//! `enforcement.rs` is the filesystem half, and states the kernel floor the suite runs on.
#![cfg(all(feature = "sandbox-integration", target_os = "linux"))]

use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::process::Output;
use std::time::Duration;
use std::{fs, thread};

use sandbx_core::SandboxPolicy;
use sandbx_helper_fixture::{allow_probe, runtime_paths, vetted};

fn helper() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_sandbx-helper"))
}

fn run(policy: &SandboxPolicy, program: &str, args: &[&str]) -> Output {
    sandbx_helper_fixture::run(helper(), policy, program, args)
}

/// Reaching a host daemon over a unix socket is not IP egress: one grant covering both
/// turns "let it talk to the internet" into "let it ask systemd to run something".
#[test]
fn granting_network_does_not_grant_unix_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");

    let listener = UnixListener::bind(&socket).unwrap();
    let accepting = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::Write;
            let _ = stream.write_all(b"HOST-SIDE-SECRET");
        }
    });

    let probe = env!("CARGO_BIN_EXE_sandbx-unix-probe");
    let policy = allow_probe(
        runtime_paths(SandboxPolicy::default().allow_network()),
        probe,
    );
    let output = run(&policy, probe, &[socket.to_str().unwrap()]);

    let _ = UnixStream::connect(&socket);
    let _ = accepting.join();

    assert!(
        !output.status.success(),
        "granting network also granted a unix socket to a host daemon"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("HOST-SIDE-SECRET"),
        "read from a host daemon the policy never granted"
    );
}

/// The grant that does allow it, so the denial above is not the sandbox refusing
/// everything.
#[test]
fn an_explicit_unix_grant_permits_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");

    let listener = UnixListener::bind(&socket).unwrap();
    let accepting = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::Write;
            let _ = stream.write_all(b"HOST-SIDE-SECRET");
        }
    });

    let probe = env!("CARGO_BIN_EXE_sandbx-unix-probe");
    // Granted for V9: below it nothing conditions a unix `connect` on the filesystem policy,
    // measured at V8 by dropping these two. At V9 `ResolveUnix` is that condition, and
    // `allow_unix_sockets` confers it on granted paths.
    let policy = allow_probe(
        runtime_paths(SandboxPolicy::default().allow_unix_sockets()),
        probe,
    )
    .allow_read(vetted(dir.path()))
    .allow_write(vetted(dir.path()));
    let output = run(&policy, probe, &[socket.to_str().unwrap()]);

    let _ = UnixStream::connect(&socket);
    let _ = accepting.join();

    assert!(
        output.status.success(),
        "an explicit grant failed to connect: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A network namespace isolates only *abstract* unix sockets; pathname sockets live in the
/// filesystem and cross it freely, so without a further control a command can dial host
/// daemons (systemd's bus, docker.sock, an ssh-agent) and have them act for it.
#[test]
fn unix_socket_connect_to_ungranted_path_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");

    let listener = UnixListener::bind(&socket).unwrap();
    let accepting = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::Write;
            let _ = stream.write_all(b"HOST-SIDE-SECRET");
        }
    });

    // The socket's directory is not granted, and network is denied.
    let probe = env!("CARGO_BIN_EXE_sandbx-unix-probe");
    let policy = allow_probe(runtime_paths(SandboxPolicy::default()), probe);
    let output = run(&policy, probe, &[socket.to_str().unwrap()]);

    // Unblock the accept thread whether or not the connect got through.
    let _ = UnixStream::connect(&socket);
    let _ = accepting.join();

    assert!(
        !output.status.success(),
        "connected to a unix socket outside every grant with network denied"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("HOST-SIDE-SECRET"),
        "data crossed the sandbox boundary over a unix socket"
    );
}

/// `socketpair` returns an `AF_UNIX` descriptor with no `socket(2)` call, so the rule the two
/// tests above rest on never sees it — and a datagram pair is connectionless, so `connect`
/// re-targets one half at any path. Measured reachable without the rule: with network
/// denied, `unix_sockets=false` and no grant naming the socket, a sandboxed command delivered
/// to it.
#[test]
fn a_socketpair_cannot_reach_a_pathname_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let host = UnixDatagram::bind(&socket).unwrap();
    host.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();

    let probe = env!("CARGO_BIN_EXE_sandbx-socketpair-probe");
    let policy = allow_probe(runtime_paths(SandboxPolicy::default()), probe);
    let output = run(&policy, probe, &[socket.to_str().unwrap()]);

    // The arriving datagram and not the exit status: the probe can fail for its own reasons,
    // and the sandwiched test below is what rules that out.
    assert!(
        host.recv(&mut [0u8; 64]).is_err(),
        "a datagram crossed the sandbox boundary through a socketpair descriptor"
    );
    assert!(
        !output.status.success(),
        "the probe reported success reaching a pathname socket: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The grant that permits it, so the denial above is not the probe failing to start.
#[test]
fn an_explicit_unix_grant_permits_a_socketpair_datagram() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("host.sock");
    let host = UnixDatagram::bind(&socket).unwrap();
    host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let probe = env!("CARGO_BIN_EXE_sandbx-socketpair-probe");
    // Granted for V9, as in the connect test above: at V8 the filesystem policy conditions
    // nothing here, and at V9 `ResolveUnix` on the granted path is what admits the retarget.
    let policy = allow_probe(
        runtime_paths(SandboxPolicy::default().allow_unix_sockets()),
        probe,
    )
    .allow_read(vetted(dir.path()))
    .allow_write(vetted(dir.path()));
    let output = run(&policy, probe, &[socket.to_str().unwrap()]);

    assert!(
        output.status.success(),
        "a granted policy could not make a datagram pair: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut got = [0u8; 64];
    let read = host
        .recv(&mut got)
        .expect("the datagram the grant was supposed to permit");
    assert_eq!(
        &got[..read],
        b"FROM-SOCKETPAIR",
        "something other than the probe's datagram arrived"
    );
}

/// io_uring runs operations from a submission queue without issuing the syscalls, so a ring
/// inside the sandbox sidesteps the whole denylist; denying setup keeps it from existing.
#[test]
fn io_uring_setup_is_denied() {
    let probe = env!("CARGO_BIN_EXE_sandbx-iouring-probe");
    let policy = allow_probe(runtime_paths(SandboxPolicy::default()), probe);
    let output = run(&policy, probe, &[]);

    assert!(
        !output.status.success(),
        "io_uring_setup succeeded inside the sandbox: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// vsock's guest transports bypass the empty network namespace, so a command with network
/// withheld could reach a host listener at CID 2. `EPERM` and not any failure: it is the
/// filter's errno, which holds on a host with no vsock transport too.
#[test]
fn vsock_is_denied_with_network_withheld() {
    let probe = env!("CARGO_BIN_EXE_sandbx-vsock-probe");
    let policy = allow_probe(runtime_paths(SandboxPolicy::default()), probe);
    let output = run(&policy, probe, &[]);

    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        libc::EPERM.to_string(),
        "socket(AF_VSOCK) should have been refused with EPERM by the seccomp filter"
    );
}

/// `memfd_create` returns a descriptor backed by RAM with no path, so Landlock has nothing
/// to match on. The errno and not the exit status: anything but `EPERM` is an unrelated
/// failure.
#[test]
fn memfd_create_is_denied() {
    let probe = env!("CARGO_BIN_EXE_sandbx-memfd-probe");
    let policy = allow_probe(runtime_paths(SandboxPolicy::default()), probe);
    let output = run(&policy, probe, &[]);

    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        libc::EPERM.to_string(),
        "memfd_create should have been refused with EPERM by the seccomp filter"
    );
}

/// The raw errno the kernel answered with, or `"0"` when the call succeeded — the only way
/// this suite can probe a syscall with no safe Rust wrapper, the crate forbidding `unsafe`.
/// Pass `nr` from `libc` and never a literal: syscall numbers are per-architecture, and
/// x86_64's `userfaultfd` number is aarch64's `signalfd`. `$!` is cleared first so a stale
/// errno from perl's startup cannot be read back as this call's result.
fn perl_syscall_errno(nr: libc::c_long, args: &str) -> String {
    let program = format!(
        "$! = 0; my $r = syscall({nr}, {args}); print +(defined $r && $r >= 0) ? 0 : $! + 0;"
    );

    // perl opens /dev/null read-write on startup, so it needs both axes or it never
    // reaches the syscall at all.
    let policy = runtime_paths(SandboxPolicy::default())
        .allow_read(vetted("/dev/null"))
        .allow_write(vetted("/dev/null"));
    let output = run(&policy, "/usr/bin/perl", &["-e", &program]);

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(
        !stdout.is_empty(),
        "perl produced no errno — it likely never ran: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

/// `pidfd_open` is how a process gets the handle `pidfd_getfd` below needs.
#[test]
fn pidfd_open_is_denied() {
    assert_eq!(
        perl_syscall_errno(libc::SYS_pidfd_open, "$$ + 0, 0"),
        libc::EPERM.to_string(),
        "pidfd_open should have been refused with EPERM; it succeeds outside the \
         sandbox, so a different answer means the filter did not stop it"
    );
}

/// `pidfd_getfd` lifts an open descriptor *out* of another process — a socket, a file above
/// the policy. Not filesystem access, so Landlock cannot express it; `ptrace` does not cover
/// it either.
#[test]
fn pidfd_getfd_is_denied() {
    assert_eq!(
        perl_syscall_errno(libc::SYS_pidfd_getfd, "0 + 1, 0 + 1, 0"),
        libc::EPERM.to_string(),
        "pidfd_getfd should have been refused with EPERM by the seccomp filter"
    );
}

/// A watch reports names and timing in a directory no grant covers; Landlock has no notify
/// hook. Descriptor `-1` because seccomp answers before the kernel looks at it: unfiltered,
/// the call fails `EBADF`, so only the filter yields `EPERM`.
#[test]
fn inotify_add_watch_is_denied() {
    assert_eq!(
        perl_syscall_errno(libc::SYS_inotify_add_watch, "0 - 1, my $p = '/', 0 + 2"),
        libc::EPERM.to_string(),
        "inotify_add_watch should have been refused with EPERM by the seccomp filter"
    );
}

/// The same watch through fanotify, unprivileged for inode marks since Linux 5.13, with the
/// same `-1` descriptor and the same `EBADF` answer unfiltered.
#[test]
fn fanotify_mark_is_denied() {
    assert_eq!(
        perl_syscall_errno(
            libc::SYS_fanotify_mark,
            "0 - 1, 0 + 1, 0 + 2, 0 - 100, my $p = '/'"
        ),
        libc::EPERM.to_string(),
        "fanotify_mark should have been refused with EPERM by the seccomp filter"
    );
}

/// `userfaultfd` gets no end-to-end probe: `vm.unprivileged_userfaultfd` returns
/// `EPERM` for an unprivileged caller when it is `0`, the default on many hosts, so an
/// `EPERM` assertion would pass identically with the filter removed. Where the sysctl
/// permits it, the filter must be what refuses.
#[test]
fn userfaultfd_denial_rests_on_the_list_not_a_probe() {
    let sysctl = fs::read_to_string("/proc/sys/vm/unprivileged_userfaultfd")
        .map(|raw| raw.trim().to_string())
        .unwrap_or_default();

    assert!(
        sandbx_core::BLOCKED_SYSCALLS.contains(&libc::SYS_userfaultfd),
        "userfaultfd must stay in the denylist; nothing else covers it"
    );

    if sysctl == "0" {
        // The kernel denies it here regardless, so there is nothing to observe.
        return;
    }

    assert_eq!(
        perl_syscall_errno(libc::SYS_userfaultfd, "0"),
        libc::EPERM.to_string(),
        "on a host where unprivileged userfaultfd is permitted, the filter must \
         be what refuses it"
    );
}
