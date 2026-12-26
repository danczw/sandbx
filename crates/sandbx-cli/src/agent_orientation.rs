//! What the model is told about where it is and what it may call, before the first request.
//!
//! Its own module because it changes for a different reason than the rest of `agent-run`.
//! A run that names its roots and its approved tools up front spends no rounds probing
//! refused paths or reaching for refused tools (#178, #197).
//!
//! The roots are named here because nothing below can name them: no tool sees the policy,
//! and a refusal has to keep a path outside every root indistinguishable, or a sequence of
//! probes reads back as a map of the host. Above the tool boundary the policy is still the
//! operator's own text, not something a `tool_result` carries back.

use std::path::{Path, PathBuf};

use sandbx_agent_files::Agent;
use sandbx_core::{Axis, GrantedPath, SandboxPolicy, VettedPath};
use sandbx_tools::BuiltinTool;

use super::gate::ToolSet;

/// The system prompt one run sends: its approved tools, its roots, then the operator's and
/// the agent's.
///
/// `--system` and the agent's prompt are appended rather than replacing: an operator who
/// overrode the roots by accident would be back to probing. A section with nothing to say is
/// left out — naming all seven tools describes a boundary the run does not have, and roots
/// mean nothing to a model with no tool to reach them with.
pub(super) fn system_prompt(
    policy: &SandboxPolicy,
    tools: &ToolSet,
    operator: Option<&str>,
    agent: &Agent,
) -> Option<String> {
    let approved = tools.names();
    let roots = work_roots(policy);
    let start = start_root(policy, &roots);

    let said = [
        (approved.len() < BuiltinTool::ALL.len()).then(|| tools_line(&approved)),
        (!roots.is_empty() && !approved.is_empty())
            .then(|| roots_line(&named(&roots), start.as_deref())),
        operator.map(ToString::to_string),
        agent.prompt.clone(),
    ];

    let prompt = said.into_iter().flatten().collect::<Vec<_>>().join("\n\n");

    (!prompt.is_empty()).then_some(prompt)
}

/// The tools sentence, as the model reads it.
///
/// Says the rest are offered rather than absent: the request carries all seven schemas,
/// so a model told these are its only tools would distrust the list in front of it.
fn tools_line(approved: &[&str]) -> String {
    if approved.is_empty() {
        return "No tool may be called in this run. The tools are offered but refused, and a \
                call to one comes back without running; answer without one."
            .to_owned();
    }

    format!(
        "Only these tools are approved for this run: {}. The others are offered but \
         refused, and a call to one comes back without running; do not reach for one.",
        approved.join(", ")
    )
}

/// The roots sentence, as the model reads it.
///
/// It admits the system binaries without listing them: a model told every other path is
/// refused may decline a command that would in fact have started. `start` is `None` where
/// there is nothing true to say: either the policy grants nowhere to be and the cwd is
/// inherited, or [`start_root`] dropped a directory this sentence leaves out.
fn roots_line(roots: &[String], start: Option<&Path>) -> String {
    let starts_in = start.map_or_else(String::new, |root| {
        format!(
            " A `bash` command starts in {}, and a relative path in one resolves from there.",
            root.display()
        )
    });

    format!(
        "Your tools take absolute paths and reach only these directories and what they \
         contain: {}.{starts_in} Apart from the system binaries a command needs to start, \
         every other path is refused; do not search for one.",
        roots.join(", ")
    )
}

/// The granted roots worth naming, each with the access it carries.
///
/// The system binaries every run gets are left out, being a host map in a transcript. One
/// entry per path and not per grant, the derived default granting read and write on one root.
fn work_roots(policy: &SandboxPolicy) -> Vec<WorkRoot> {
    let system = spellings(&SandboxPolicy::default().allow_system_executables());
    let mut roots: Vec<WorkRoot> = Vec::new();

    for GrantedPath { axis, vetted } in policy.granted_paths() {
        // Re-vetted only as a test, never named: the guard compares the grant whole, so a root
        // resolving elsewhere, holding another directory, or gone grants nothing.
        if !VettedPath::vet(vetted.path()).is_ok_and(|now| &now == vetted) {
            continue;
        }
        let path = vetted.path().to_path_buf();

        if system.contains(&path) {
            continue;
        }

        let access = match axis {
            Axis::Read => "read",
            Axis::Write => "write",
            Axis::ReadExecute => "run",
        };

        match roots.iter_mut().find(|known| known.path == path) {
            // `--allow-read X --allow-write X` grants read twice, `Grants::policy` adding
            // it to every write, and `(read, read, write)` reads as a second grant.
            Some(root) if !root.access.contains(&access) => root.access.push(access),
            Some(_) => {}
            None => roots.push(WorkRoot {
                path,
                access: vec![access],
            }),
        }
    }

    roots
}

/// One root [`work_roots`] names, and the access it carries, as the sentence words it.
struct WorkRoot {
    path: PathBuf,
    access: Vec<&'static str>,
}

/// [`work_roots`] as the sentence spells them.
fn named(roots: &[WorkRoot]) -> Vec<String> {
    roots
        .iter()
        .map(|root| format!("{} ({})", root.path.display(), root.access.join(", ")))
        .collect()
}

/// Where a command starts, when that is one of the roots [`work_roots`] named.
///
/// Both spellings come off the same grants, so the two cannot name one directory two ways.
/// Dropped when absent from the list: under `--allow-read /usr --allow-read /work` a command
/// starts in the system binaries, which the sentence leaves out and calls refused.
fn start_root(policy: &SandboxPolicy, roots: &[WorkRoot]) -> Option<PathBuf> {
    let start = policy.working_root()?.to_path_buf();

    roots.iter().any(|root| root.path == start).then_some(start)
}

/// Every path `policy` grants, in the form the guard compares against.
fn spellings(policy: &SandboxPolicy) -> Vec<PathBuf> {
    policy
        .granted_paths()
        .map(|grant| grant.vetted.path().to_path_buf())
        .collect()
}

#[cfg(test)]
#[path = "agent_orientation_tests.rs"]
mod tests;
