//! The host-side entry into helper mode: the two argv flags, and the handoff. Must run
//! before anything else in a `main`. A path out of here that neither runs the command nor
//! reports why not is a command that runs unrestricted, which is why both helper stages
//! return `Infallible` on success and every arm below is exhaustive.

use std::ffi::OsString;
use std::process::ExitCode;

/// Argument that marks a process as running in helper mode; the host binary checks for it
/// before doing anything else and hands off to [`with_helper_dispatch`].
pub const HELPER_FLAG: &str = "--sandbx-core-exec";

/// Argument that marks a process as the inner stage of helper mode. Internal protocol:
/// the supervisor started by [`HELPER_FLAG`] re-execs this binary with this flag once the
/// namespaces exist, making that child PID 1 of the new PID namespace. Public only so a
/// test can invoke the inner stage directly; elsewhere it runs a command without the
/// namespaces confining it. The pid it carries is checked for liveness, not authorization
/// — what confines the command is namespaces, seccomp and Landlock.
pub const HELPER_INNER_FLAG: &str = "--sandbx-core-exec-inner";

/// How a helper process announces, on its own stderr, that it refused. A const because the
/// parent strips it back off when it lifts that stderr into
/// [`SandboxError::HelperRefused`](crate::SandboxError::HelperRefused), and a writer and a
/// stripper that spell it twice drift apart.
pub(crate) const HELPER_FAILURE_PREFIX: &str = "sandbx: sandbox helper failed: ";

/// Run helper mode if `argv[1]` is one of the two flags, else `ordinary_main`. Call first
/// in `main`, before any threads start or any descriptor is opened; it cannot enforce that.
/// The inner stage closes every fd above 2 by number, beneath whatever handle owns it. A
/// failure exits non-zero; one while waiting on the inner stage may follow the command
/// running, restricted.
#[must_use = "a helper run that failed must exit non-zero"]
pub fn with_helper_dispatch<I, F>(argv: I, ordinary_main: F) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
    F: FnOnce() -> ExitCode,
{
    let argv: Vec<OsString> = argv.into_iter().collect();

    // argv[0] is this program's own name.
    let Some((flag, helper_args)) = argv.get(1..).and_then(<[OsString]>::split_first) else {
        return ordinary_main();
    };

    let error = match flag.to_str() {
        Some(HELPER_FLAG) => match crate::helper::exec_sandboxed(helper_args) {
            Err(error) => error,
        },
        Some(HELPER_INNER_FLAG) => match crate::helper::exec_inner(helper_args) {
            Err(error) => error,
        },
        _ => return ordinary_main(),
    };
    eprintln!("{HELPER_FAILURE_PREFIX}{error}");
    ExitCode::FAILURE
}
