use super::super::gate::{self, ToolSet};
use super::{system_prompt, tools_line};
use sandbx_agent_files::Agent;
use sandbx_core::{SandboxPolicy, VettedPath};
use sandbx_tools::BuiltinTool;
use std::fs;
use std::os::unix::fs as unix_fs;
use std::path::Path;

use clap::Parser;

/// `path`, pinned to the object it names — the shape every grant takes (#212).
fn vetted(path: impl AsRef<Path>) -> VettedPath {
    VettedPath::vet(path).expect("an existing path to pin the grant to")
}

/// A directory that exists, an unresolvable grant being named by neither the guard nor
/// the prompt, and its canonical name, which is the form the prompt holds.
fn work() -> Work {
    let dir = tempfile::tempdir().expect("a temp dir");
    let named = dir
        .path()
        .canonicalize()
        .expect("it exists")
        .display()
        .to_string();
    Work { dir, named }
}

/// What [`work`] made: the directory, which has to outlive every use of its name, and that
/// name.
struct Work {
    dir: tempfile::TempDir,
    named: String,
}

/// The prompt a default run sends. Never `None`: four of the seven tools are always
/// approved, so there is always a set to name.
fn granted(policy: SandboxPolicy) -> String {
    system_prompt(&policy, &ToolSet::from_flag(None), None, &Agent::default())
        .expect("the approved tools are always named")
}

/// The prompt a real invocation produces.
///
/// Driven through argv because the duplicate `read` the `sandbx-core` builder cannot
/// produce is what `Grants::policy` adds alongside every write.
fn derived(argv: &[&str]) -> String {
    let args = match crate::Cli::parse_from(argv).command {
        crate::Command::AgentRun(args) => args,
        other => panic!("{other:?} is not agent-run"),
    };

    system_prompt(
        &args.policy().expect("a derived policy"),
        &args.tool_set(&Agent::default()),
        None,
        &Agent::default(),
    )
    .expect("a root to name")
}

#[test]
fn the_prompt_names_a_granted_root_and_its_access() {
    let Work { dir: work, named } = work();
    let prompt = granted(
        SandboxPolicy::default()
            .allow_read(vetted(work.path()))
            .allow_write(vetted(work.path())),
    );

    assert!(
        prompt.contains(&format!("{named} (read, write)")),
        "a root granted twice should be named once, with both; got {prompt:?}"
    );
}

/// The README's own `agent-run` line, for which `(read, read, write)` would read as a
/// grant the run does not hold.
#[test]
fn a_root_granted_read_and_write_is_named_once_each() {
    let Work { dir: work, named } = work();
    let path = work.path().to_str().expect("utf-8");

    let prompt = derived(&[
        "sandbx",
        "agent-run",
        "--allow-read",
        path,
        "--allow-write",
        path,
        "--",
        "go",
    ]);

    assert!(
        prompt.contains(&format!("{named} (read, write)")),
        "got {prompt:?}"
    );
}

/// The flags take a path verbatim, and the tools take only absolute ones — so a grant
/// named as given would send the model looking for the form it can actually pass. Driven
/// through argv, the only route a non-canonical spelling still has: the policy holds
/// vetted paths, which resolve at the vet, so the flag is where the two forms differ.
#[test]
fn a_grant_is_named_in_the_form_the_guard_holds() {
    let Work { dir: work, named } = work();
    // Absolute but not canonical, which `..` makes without a `chdir` a sibling test
    // would race against.
    fs::create_dir(work.path().join("inner")).expect("a nested dir");
    let detour = work.path().join("inner").join("..");

    let prompt = derived(&[
        "sandbx",
        "agent-run",
        "--allow-read",
        detour.to_str().expect("utf-8"),
        "--",
        "go",
    ]);

    assert!(
        prompt.contains(&format!("{named} (read)")),
        "got {prompt:?}"
    );
    assert!(
        !prompt.contains(".."),
        "the grant was named as given: {prompt:?}"
    );
}

/// Pinned against the policy the child is actually spawned with, not a literal: naming a
/// directory the spawn doesn't use is the refusal #191 is about, reported as orientation.
#[test]
fn the_prompt_names_where_a_command_starts() {
    let Work { dir: work, named } = work();
    let policy = SandboxPolicy::default()
        .allow_read(vetted("/etc"))
        .allow_write(vetted(work.path()));
    let start = policy
        .working_root()
        .expect("a writable root to start in")
        .canonicalize()
        .expect("it exists");

    assert!(
        granted(policy).contains(&format!("starts in {named}")),
        "the prompt does not name the directory the command is spawned in"
    );
    assert_eq!(
        start.display().to_string(),
        named,
        "the prompt named a directory other than the one the spawn uses"
    );
}

/// A start directory the roots sentence left out would contradict its own next clause,
/// which calls every path it did not name refused.
#[test]
fn a_start_directory_the_roots_leave_out_is_not_named() {
    let Work { dir: work, named } = work();
    let policy = SandboxPolicy::default()
        .allow_read(vetted("/usr"))
        .allow_read(vetted(work.path()));

    assert_eq!(
        policy.working_root(),
        Some(Path::new("/usr")),
        "the policy does not start where this asserts nothing is said about"
    );

    let prompt = granted(policy);
    assert!(
        prompt.contains(&format!("{named} (read)")),
        "got {prompt:?}"
    );
    assert!(!prompt.contains("starts in"), "got {prompt:?}");
}

/// The one policy that inherits the cwd, so there is nothing true to tell the model. The
/// root is named all the same, or the clause would be absent for having nothing to say.
#[test]
fn a_run_granted_nowhere_to_be_is_told_nothing_about_starting() {
    let Work { dir: work, named } = work();
    let prompt = granted(SandboxPolicy::default().allow_read_execute(vetted(work.path())));

    assert!(prompt.contains(&format!("{named} (run)")), "got {prompt:?}");
    assert!(!prompt.contains("starts in"), "got {prompt:?}");
}

/// Compared against the whole tools sentence: a roots sentence over an empty list names
/// no path either, so a check for one would pass with the guard gone. Granted while it
/// exists and removed after — a grant naming nothing is unconstructible, one carrying
/// the object it was vetted against (#212).
#[test]
fn a_grant_that_resolves_to_nothing_is_not_named() {
    let Work { dir: work, .. } = work();
    let gone = work.path().join("granted-then-gone");
    fs::create_dir(&gone).expect("a dir to grant");

    let policy = SandboxPolicy::default().allow_read(vetted(&gone));
    fs::remove_dir(&gone).expect("it goes away before the prompt is built");

    let prompt = granted(policy);

    assert_eq!(
        prompt,
        tools_line(&ToolSet::from_flag(None).names()),
        "a name that holds nothing grants nothing, so the prompt must not claim it"
    );
}

/// Naming it would send the model at a root the guard refuses every path under (#212).
#[test]
fn a_grant_that_became_a_symlink_is_not_named() {
    let Work { dir: work, .. } = work();
    let root = work.path().join("root");
    let elsewhere = work.path().join("elsewhere");
    fs::create_dir(&root).expect("a dir to grant");
    fs::create_dir(&elsewhere).expect("somewhere for it to point");

    let policy = SandboxPolicy::default().allow_read(vetted(&root));
    fs::remove_dir(&root).expect("the granted name to come free");
    unix_fs::symlink(&elsewhere, &root).expect("a link at the granted name");

    let prompt = granted(policy);

    assert_eq!(
        prompt,
        tools_line(&ToolSet::from_flag(None).names()),
        "a root that resolves elsewhere grants nothing, so the prompt must not claim it"
    );
}

/// The spelling cannot tell this one: a root renamed over still resolves to itself.
#[test]
fn a_grant_renamed_over_is_not_named() {
    let Work { dir: work, .. } = work();
    let root = work.path().join("root");
    let other = work.path().join("other");
    fs::create_dir(&root).expect("a dir to grant");
    fs::create_dir(&other).expect("another real directory");

    let policy = SandboxPolicy::default().allow_read(vetted(&root));
    fs::remove_dir(&root).expect("the granted name to come free");
    fs::rename(&other, &root).expect("a substitution at the same name");

    let prompt = granted(policy);

    assert_eq!(
        prompt,
        tools_line(&ToolSet::from_flag(None).names()),
        "a root holding another object grants nothing, so the prompt must not claim it"
    );
}

#[test]
fn a_read_only_root_is_never_named_as_writable() {
    let Work { dir: work, named } = work();
    let prompt = granted(SandboxPolicy::default().allow_read(vetted(work.path())));

    assert!(
        prompt.contains(&format!("{named} (read)")),
        "got {prompt:?}"
    );
    assert!(!prompt.contains("write"), "got {prompt:?}");
}

#[test]
fn the_system_binaries_stay_out_of_the_prompt() {
    let prompt = granted(SandboxPolicy::default().allow_system_executables());

    assert_eq!(
        prompt,
        tools_line(&ToolSet::from_flag(None).names()),
        "a run granted nothing of its own has no roots to name"
    );
}

/// Owned up to without being listed: a model that read "every other path is refused"
/// may decline a command the sandbox would have let start.
#[test]
fn the_sentence_admits_the_system_binaries_exist() {
    let Work { dir: work, .. } = work();
    let prompt = granted(SandboxPolicy::default().allow_read(vetted(work.path())));

    assert!(prompt.contains("system binaries"), "got {prompt:?}");
    assert!(
        !prompt.contains("/usr/bin"),
        "the host was mapped: {prompt:?}"
    );
}

#[test]
fn the_prompt_names_the_tools_a_run_approved() {
    let prompt = granted(SandboxPolicy::default());

    assert!(prompt.contains("read, ls, grep, find"), "got {prompt:?}");
    assert!(
        !prompt.contains("bash"),
        "a refused tool was named as approved: {prompt:?}"
    );
}

/// The tool the model reached for second, having spent a round on `write` first (#197).
#[test]
fn an_approved_tool_joins_the_named_set() {
    let prompt = system_prompt(
        &SandboxPolicy::default(),
        &ToolSet::from_flag(Some(&[BuiltinTool::Edit])),
        None,
        &Agent::default(),
    )
    .expect("the approved tools are named");

    assert!(
        prompt.contains("read, edit, ls, grep, find"),
        "got {prompt:?}"
    );
    assert!(!prompt.contains("write"), "got {prompt:?}");
}

/// A bare `--allow-tool` refuses nothing, so a sentence about the rest describes no run.
#[test]
fn no_tool_is_named_when_every_tool_is_approved() {
    let Work { dir: work, named } = work();
    let prompt = system_prompt(
        &SandboxPolicy::default().allow_read(vetted(work.path())),
        &ToolSet::from_flag(Some(&[])),
        None,
        &Agent::default(),
    )
    .expect("a root to name");

    assert!(prompt.contains(&named), "got {prompt:?}");
    // The sentence's own words and not a tool name: the roots sentence names `bash` to
    // say where a command starts, which is not the tools sentence coming back.
    assert!(!prompt.contains("approved for this run"), "got {prompt:?}");
}

#[test]
fn nothing_is_sent_when_there_is_nothing_to_say() {
    assert_eq!(
        system_prompt(
            &SandboxPolicy::default(),
            &ToolSet::from_flag(Some(&[])),
            None,
            &Agent::default(),
        ),
        None
    );
}

/// The model cannot pass a flag mid-turn; `ArgvGate::approve`'s refusal is where it reads
/// one.
#[test]
fn the_prompt_never_names_the_flag_to_the_model() {
    let prompt = granted(SandboxPolicy::default());

    assert!(!prompt.contains(gate::ALLOW_TOOL), "got {prompt:?}");
}

#[test]
fn the_roots_sit_between_the_tools_and_the_operator() {
    let Work { dir: work, named } = work();
    let prompt = system_prompt(
        &SandboxPolicy::default().allow_read(vetted(work.path())),
        &ToolSet::from_flag(None),
        Some("be terse"),
        &Agent::default(),
    )
    .expect("all three sections");

    let tools = prompt.find("grep").expect("the approved tools");
    let roots = prompt.find(&named).expect("the roots");
    let operator = prompt.find("be terse").expect("the operator's text");
    assert!(tools < roots && roots < operator, "got {prompt:?}");
}

/// Nothing granted and nothing refused, so there is no boundary left to describe.
#[test]
fn an_operator_prompt_can_be_the_whole_prompt() {
    assert_eq!(
        system_prompt(
            &SandboxPolicy::default(),
            &ToolSet::from_flag(Some(&[])),
            Some("be terse"),
            &Agent::default(),
        )
        .as_deref(),
        Some("be terse")
    );
}

/// An agent called `review` that says `prompt` and lists `tools`.
fn agent(prompt: &str, tools: Option<&[BuiltinTool]>) -> Agent {
    Agent {
        name: "review".parse().expect("a valid name"),
        prompt: Some(prompt.to_owned()),
        tools: tools.map(<[BuiltinTool]>::to_vec),
        ..Agent::default()
    }
}

/// Last, so nothing sandbx or the operator says about the run reads as the agent's.
#[test]
fn the_agents_prompt_follows_the_operators() {
    let Work { dir: work, named } = work();
    let prompt = system_prompt(
        &SandboxPolicy::default().allow_read(vetted(work.path())),
        &ToolSet::from_flag(None),
        Some("be terse"),
        &agent("you review", None),
    )
    .expect("all four sections");

    let at = |part: &str| prompt.find(part).unwrap_or_else(|| panic!("no {part}"));
    assert!(at("grep") < at(&named), "got {prompt:?}");
    assert!(at(&named) < at("be terse"), "got {prompt:?}");
    assert!(prompt.ends_with("be terse\n\nyou review"), "got {prompt:?}");
}

/// What the agent can run and not what the command line allows, which here is every tool.
#[test]
fn the_tools_named_are_the_agents() {
    let agent = agent("you review", Some(&[BuiltinTool::Grep, BuiltinTool::Read]));
    let prompt = system_prompt(
        &SandboxPolicy::default(),
        &ToolSet::from_flag(Some(&[])).narrowed_by(&agent),
        None,
        &agent,
    )
    .expect("the tools are named");

    assert!(
        prompt.contains("for this run: read, grep."),
        "got {prompt:?}"
    );
    for other in ["write", "bash", "edit", "find"] {
        assert!(!prompt.contains(other), "{other} is named in {prompt:?}");
    }
}

#[test]
fn an_agent_with_no_tool_is_told_so_and_no_root() {
    let Work { dir: work, named } = work();
    let agent = agent("you plan", Some(&[]));
    let prompt = system_prompt(
        &SandboxPolicy::default().allow_read(vetted(work.path())),
        &ToolSet::from_flag(None).narrowed_by(&agent),
        None,
        &agent,
    )
    .expect("it is told");

    assert!(
        prompt.starts_with("No tool may be called"),
        "got {prompt:?}"
    );
    assert!(!prompt.contains(&named), "got {prompt:?}");
}
