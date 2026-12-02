//! Applies a sandbox policy to itself, then runs the requested command as its child. Usage:
//! `sandbx-helper --sandbx-core-exec PARENT_PID [POLICY]... -- PROGRAM [ARGS]...`, the
//! parent pid being the caller's own and the policy flags whatever
//! [`sandbx_core::HelperArgs`] encodes, in a two-stage supervisor the second
//! stage ([`sandbx_core::HELPER_INNER_FLAG`]) describes. Standalone so the enforcement path
//! tests end-to-end; a shipped sandbx re-execs into [`sandbx_core::with_helper_dispatch`] instead.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    // This binary has no ordinary mode, so "not helper mode" is a usage error.
    sandbx_core::with_helper_dispatch(env::args_os(), || {
        eprintln!(
            "sandbx-helper: expected {} as the first argument",
            sandbx_core::HELPER_FLAG
        );
        ExitCode::FAILURE
    })
}
