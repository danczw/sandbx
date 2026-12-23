//! Does the seccomp denylist still contain what the security docs claim?
//! `sandbx-helper`'s `enforcement_syscalls.rs` probes four entries end to end, so another could
//! leave the list with every test still passing while `SECURITY.md` went on promising it.
//! Weaker evidence than a probe — the number is in the list the filter is built from, not
//! refused by the kernel — but it is all that is available for syscalls with no safe
//! wrapper. Not behind `sandbox-integration`, since it spawns nothing and runs where the
//! enforcement suite cannot.
#![cfg(target_os = "linux")]

use sandbx_core::BLOCKED_SYSCALLS;

/// Every syscall the docs say is denied, paired with the name to report when it is
/// missing. Adding a syscall to the denylist means adding it here too.
const CLAIMED: &[(&str, libc::c_long)] = &[
    // Inspect or modify other processes.
    ("ptrace", libc::SYS_ptrace),
    ("process_vm_readv", libc::SYS_process_vm_readv),
    ("process_vm_writev", libc::SYS_process_vm_writev),
    // Reshape the filesystem out from under Landlock.
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("pivot_root", libc::SYS_pivot_root),
    ("chroot", libc::SYS_chroot),
    // The same, through the descriptor-based mount API, which never calls `mount`.
    ("open_tree", libc::SYS_open_tree),
    // Raw, as in the denylist, and swapped with it once libc names it for x86_64 and aarch64.
    ("open_tree_attr", 467),
    ("move_mount", libc::SYS_move_mount),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("fspick", libc::SYS_fspick),
    ("mount_setattr", libc::SYS_mount_setattr),
    // Escape or re-create namespaces.
    ("setns", libc::SYS_setns),
    ("unshare", libc::SYS_unshare),
    // Load code into the kernel.
    ("init_module", libc::SYS_init_module),
    ("finit_module", libc::SYS_finit_module),
    ("delete_module", libc::SYS_delete_module),
    ("bpf", libc::SYS_bpf),
    ("kexec_load", libc::SYS_kexec_load),
    // Kernel keyring.
    ("add_key", libc::SYS_add_key),
    ("request_key", libc::SYS_request_key),
    ("keyctl", libc::SYS_keyctl),
    // Tracing infrastructure.
    ("perf_event_open", libc::SYS_perf_event_open),
    // A route around every other rule in the filter.
    ("io_uring_setup", libc::SYS_io_uring_setup),
    ("io_uring_enter", libc::SYS_io_uring_enter),
    ("io_uring_register", libc::SYS_io_uring_register),
    // Anonymous in-memory files, which have no path for Landlock to match.
    ("memfd_create", libc::SYS_memfd_create),
    // Handles on other processes, and fault handling that hands an attacker the pause.
    ("userfaultfd", libc::SYS_userfaultfd),
    ("pidfd_open", libc::SYS_pidfd_open),
    ("pidfd_getfd", libc::SYS_pidfd_getfd),
    // Filesystem notifications, which Landlock does not mediate.
    ("inotify_add_watch", libc::SYS_inotify_add_watch),
    ("fanotify_mark", libc::SYS_fanotify_mark),
    // Whole-machine effects.
    ("reboot", libc::SYS_reboot),
    ("swapon", libc::SYS_swapon),
    ("swapoff", libc::SYS_swapoff),
];

#[test]
fn every_claimed_syscall_is_actually_denied() {
    let missing: Vec<&str> = CLAIMED
        .iter()
        .filter(|(_, nr)| !BLOCKED_SYSCALLS.contains(nr))
        .map(|(name, _)| *name)
        .collect();

    assert!(
        missing.is_empty(),
        "these syscalls are documented as denied but are not in \
         BLOCKED_SYSCALLS: {missing:?}. Nothing outside that list denies them, \
         so they are permitted inside the sandbox and the security docs now \
         overstate the boundary. Fix by restoring the entries in \
         crates/sandbx-core/src/helper_seccomp_rules.rs — or, if the removal was \
         deliberate, \
         drop the claim from SECURITY.md in the same change."
    );
}

/// The direction that drifts: the test above passes while a syscall added to the filter goes
/// unclaimed. It stops at the arrays — `CLAIMED` is a hand mirror, so a count stated in prose
/// is still unchecked.
#[test]
fn every_denied_syscall_is_one_the_docs_claim() {
    let unclaimed: Vec<libc::c_long> = BLOCKED_SYSCALLS
        .iter()
        .filter(|nr| !CLAIMED.iter().any(|(_, claimed)| claimed == *nr))
        .copied()
        .collect();

    assert!(
        unclaimed.is_empty(),
        "these syscall numbers are denied but named by no claim: {unclaimed:?}. Numbers and \
         not names because an unclaimed entry is one nothing here names — each is spelled \
         `libc::SYS_*` in BLOCKED_SYSCALLS, in \
         crates/sandbx-core/src/helper_seccomp_rules.rs, which is where to read the name off. \
         The boundary is wider than the docs describe, which is how a count in SECURITY.md or \
         context/guide-sandboxing.md goes stale. Fix by adding them to CLAIMED above and to \
         the syscalls row in SECURITY.md."
    );
}

/// A duplicate is otherwise invisible: `deny_dangerous_syscalls` collects the list into a
/// `BTreeMap`, one entry per syscall number.
#[test]
fn the_denylist_has_no_duplicate_entries() {
    let mut seen = BLOCKED_SYSCALLS.to_vec();
    seen.sort_unstable();
    let before = seen.len();
    seen.dedup();

    assert_eq!(
        seen.len(),
        before,
        "BLOCKED_SYSCALLS lists the same syscall more than once; the filter \
         deduplicates it, so the extra entry is dead weight in a list that is \
         read as a security claim"
    );
}
