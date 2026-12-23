//! The closed set of refusals a helper stage reports on the audit channel, and `decided_by`,
//! the one match giving each error its [`Decider`] and label. The set is a subset of the labels:
//! a record outranks the exit status, so admitting one the parent or [`FsGuard`](crate::FsGuard)
//! decides itself would let a forged line claim an outcome that never happened
//! (`context/adr-0008-helper-audit-over-stdin.md`).

use crate::SandboxError;
use Decider::{Helper, Parent};

/// How much of the helper's stderr a relayed refusal carries: four `Display` lines' worth,
/// more than any refusal the helper writes. Nothing downstream bounds it — `ToolLimits`
/// caps a command's output, not an error's detail, and this reaches a model in a `tool_result`.
const STDERR_LIMIT: usize = 4096;

/// A refusal a helper stage reported for itself, rather than running the command. A type
/// and not a string: the parent turns one of these back into an audit record and an error
/// for its caller, so a label accepted on trust would let whatever wrote the channel name
/// the reason a run did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperRefusal {
    /// The stage could not parse its argv — [`SandboxError::BadHelperArgs`].
    BadHelperArgs,

    /// The kernel refused the ruleset — [`SandboxError::Landlock`].
    Landlock,

    /// A granted path opened as a different one — [`SandboxError::GrantRedirected`].
    GrantRedirected,

    /// A granted path opened as a different object — [`SandboxError::GrantReplaced`].
    GrantReplaced,

    /// The syscall filter would not install — [`SandboxError::Seccomp`].
    Seccomp,

    /// The namespaces could not be created — [`SandboxError::NamespaceSetupFailed`].
    NamespaceSetupFailed,

    /// This process is not a state a command may be born into —
    /// [`SandboxError::ProcessHardening`].
    ProcessHardening,

    /// The supervisor could not start the stage below it —
    /// [`SandboxError::InnerStageFailed`].
    InnerStageFailed,

    /// The innermost stage could not start the command — [`SandboxError::ExecFailed`].
    ExecFailed,

    /// The program is not the bytes it was pinned to — [`SandboxError::PinMismatch`].
    PinMismatch,

    /// A pinned program could not be read — [`SandboxError::PinUnreadable`].
    PinUnreadable,

    /// A pinned program is a `#!` script — [`SandboxError::PinnedScript`].
    PinnedScript,

    /// This kernel cannot enforce a sandbox — [`SandboxError::Unsupported`].
    Unsupported,
}

impl HelperRefusal {
    /// Every refusal that can cross the channel; drives `from_label`.
    pub const ALL: [Self; 13] = [
        Self::BadHelperArgs,
        Self::Landlock,
        Self::GrantRedirected,
        Self::GrantReplaced,
        Self::Seccomp,
        Self::NamespaceSetupFailed,
        Self::ProcessHardening,
        Self::InnerStageFailed,
        Self::ExecFailed,
        Self::PinMismatch,
        Self::PinUnreadable,
        Self::PinnedScript,
        Self::Unsupported,
    ];

    /// The name this refusal carries on the wire and in the audit trail, and the one
    /// [`label`](crate::SandboxError::label) reads for the variant it relays. A trail is
    /// filtered by these strings, so they are a compatibility surface.
    pub const fn label(self) -> &'static str {
        match self {
            Self::BadHelperArgs => "bad_helper_args",
            Self::Landlock => "landlock",
            Self::GrantRedirected => "grant_redirected",
            Self::GrantReplaced => "grant_replaced",
            Self::Seccomp => "seccomp",
            Self::NamespaceSetupFailed => "namespace_setup_failed",
            Self::ProcessHardening => "process_hardening",
            Self::InnerStageFailed => "inner_stage_failed",
            Self::ExecFailed => "exec_failed",
            Self::PinMismatch => "pin_mismatch",
            Self::PinUnreadable => "pin_unreadable",
            Self::PinnedScript => "pinned_script",
            Self::Unsupported => "unsupported",
        }
    }

    /// The refusal `label` names, if it names one at all. A lookup over [`ALL`](Self::ALL)
    /// rather than a second `match`, so a label [`label`](Self::label) can emit is one this
    /// accepts by construction.
    pub(crate) fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|known| known.label() == label)
    }

    /// This refusal as the error the caller gets, carrying what the helper said about it.
    /// From the stderr, not the channel — a refusal record carries no detail, so the helper's
    /// own `Display` is the only prose that exists, lossily decoded since these bytes are a
    /// pipe rather than a bounded record. `HELPER_FAILURE_PREFIX` comes back off: this is a
    /// `Display` a caller prefixes again, and the CLI printing `sandbx: {error}` over it
    /// would read as `sandbx: sandbx: `.
    pub(crate) fn relayed(self, stderr: &[u8]) -> SandboxError {
        let relayed = String::from_utf8_lossy(stderr);
        let relayed = relayed.trim();

        SandboxError::HelperRefused {
            refusal: self,
            detail: relayed
                .strip_prefix(crate::command::dispatch::HELPER_FAILURE_PREFIX)
                .unwrap_or(relayed)
                .chars()
                .take(STDERR_LIMIT)
                .collect(),
        }
    }
}

/// Whether a helper stage may report an error on the channel, carrying what a trail calls it.
pub(super) enum Decider {
    /// A helper stage alone decides it; the label is the refusal's.
    Helper(HelperRefusal),
    /// Not a helper's to report: the parent or [`FsGuard`](crate::FsGuard) decided it, or it
    /// is a refusal already relayed.
    Parent(&'static str),
}

impl SandboxError {
    /// This error's [`Decider`]: exhaustive, so a new variant picks its side and label in one arm.
    /// The test is whether a helper stage is the label's only decider, not what failed:
    /// `spawn_failed` has two, and `timeout` is the parent's own act.
    pub(super) fn decided_by(&self) -> Decider {
        match self {
            Self::BadHelperArgs { .. } => Helper(HelperRefusal::BadHelperArgs),
            Self::Landlock { .. } => Helper(HelperRefusal::Landlock),
            // Only the stage holding the descriptor can compare what it opened against what
            // it was told to open, so this is helper-decided by construction.
            Self::GrantRedirected { .. } => Helper(HelperRefusal::GrantRedirected),
            // Same reason: only the stage holding the descriptor can `fstat` it, and the
            // harness's own measurement is the pin it is compared against.
            Self::GrantReplaced { .. } => Helper(HelperRefusal::GrantReplaced),
            Self::Seccomp { .. } => Helper(HelperRefusal::Seccomp),
            Self::NamespaceSetupFailed { .. } => Helper(HelperRefusal::NamespaceSetupFailed),
            Self::ProcessHardening { .. } => Helper(HelperRefusal::ProcessHardening),
            Self::InnerStageFailed { .. } => Helper(HelperRefusal::InnerStageFailed),
            Self::ExecFailed { .. } => Helper(HelperRefusal::ExecFailed),
            Self::PinMismatch { .. } => Helper(HelperRefusal::PinMismatch),
            Self::PinUnreadable { .. } => Helper(HelperRefusal::PinUnreadable),
            Self::PinnedScript { .. } => Helper(HelperRefusal::PinnedScript),
            Self::Unsupported { .. } => Helper(HelperRefusal::Unsupported),
            Self::PathNotAllowed { .. } => Parent("path_not_allowed"),
            Self::Unresolvable { .. } => Parent("unresolvable"),
            Self::NotFound { .. } => Parent("not_found"),
            Self::NotAFile { .. } => Parent("not_a_file"),
            // `FsGuard`'s per-access measurement.
            Self::RootReplaced { .. } => Parent("root_replaced"),
            // The harness's own vetting.
            Self::GrantUnpinnable { .. } => Parent("grant_unpinnable"),
            Self::SpawnFailed { .. } => Parent("spawn_failed"),
            // Decided past dispatch, which no helper runs (#192).
            Self::ProcessConcealment { .. } => Parent("process_concealment"),
            // Both decided off the policy, before the spawn.
            Self::UnboundedResolution { .. } => Parent("unbounded_resolution"),
            Self::GrantBoundByResolver { .. } => Parent("grant_bound_by_resolver"),
            // The word the operator typed and the docs use, so a trail reader greps for it.
            Self::TimedOut { .. } => Parent("timeout"),
            // Decided by the caller's token, not by anything the command did.
            Self::Cancelled => Parent("cancelled"),
            // The relay's own output: reporting it would be a second crossing. Borrowed, so a
            // trail filtered by `reason=` cannot tell which side of the channel decided it.
            Self::HelperRefused { refusal, .. } => Parent(refusal.label()),
        }
    }

    /// This error as the refusal a helper stage may report, if it is one.
    pub(crate) fn refusal(&self) -> Option<HelperRefusal> {
        match self.decided_by() {
            Helper(refusal) => Some(refusal),
            Parent(_) => None,
        }
    }
}

#[cfg(test)]
#[path = "helper_refusal_tests.rs"]
mod tests;
