//! Tool output must stay bounded.
//!
//! Not a security problem — output stays inside the allowed roots — but one broad
//! `grep` can consume the whole context window, evicting the conversation that
//! explains what the agent was doing. The marker matters as much as the cap: a
//! silently truncated list looks complete, and the model concludes from it.

use sandbx_core::{SandboxPolicy, VettedPath};
use sandbx_tools::{BuiltinTool, ExecutionContext, ToolLimits};
use serde_json::json;
use std::fs;
use std::path::Path;

/// `path`, pinned to the object it names — the shape every grant takes (#212).
fn vetted(path: impl AsRef<Path>) -> VettedPath {
    VettedPath::vet(path).expect("an existing path to pin the grant to")
}

fn context(policy: SandboxPolicy, limits: ToolLimits) -> ExecutionContext {
    ExecutionContext::new(policy).with_limits(limits)
}

/// A tree with `count` files, each containing one match.
fn tree_with_matches(count: usize) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a temp dir");
    for i in 0..count {
        fs::write(root.path().join(format!("f{i}.txt")), "needle\n").expect("a matching file");
    }
    root
}

#[test]
fn grep_caps_the_number_of_hits() {
    let root = tree_with_matches(50);
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_entries(10),
    );

    let out = BuiltinTool::Grep
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "pattern": "needle" }),
            &ctx,
        )
        .unwrap();

    let hits = out
        .content()
        .lines()
        .filter(|l| l.contains("needle"))
        .count();
    assert_eq!(hits, 10, "cap not applied:\n{}", out.content());
}

#[test]
fn grep_says_when_it_truncated() {
    let root = tree_with_matches(50);
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_entries(10),
    );

    let out = BuiltinTool::Grep
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "pattern": "needle" }),
            &ctx,
        )
        .unwrap();

    assert!(
        out.content().contains("truncated"),
        "no truncation marker:\n{}",
        out.content()
    );
}

/// A marker on a complete result makes the marker mean nothing.
#[test]
fn grep_does_not_mark_a_complete_result() {
    let root = tree_with_matches(3);
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_entries(10),
    );

    let out = BuiltinTool::Grep
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "pattern": "needle" }),
            &ctx,
        )
        .unwrap();

    assert!(
        !out.content().contains("truncated"),
        "marked a complete result:\n{}",
        out.content()
    );
}

/// One minified line holds the whole file, so a hit is the file.
#[test]
fn grep_cuts_a_long_line_around_the_match() {
    let root = tempfile::tempdir().unwrap();
    let side = "x".repeat(512 * 1024);
    let file = root.path().join("app.min.js");
    fs::write(file, format!("{side}needle{side}")).unwrap();
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default(),
    );

    let out = BuiltinTool::Grep
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "pattern": "needle" }),
            &ctx,
        )
        .unwrap();

    assert!(out.content().contains("needle"), "the match was cut away");
    assert!(
        out.content().len() < 2 * 1024,
        "a hit of {} bytes",
        out.content().len()
    );
}

/// The bytes of a listing's results, its `... ` markers excluded, each line's newline
/// counted.
fn result_bytes(content: &str) -> usize {
    content
        .lines()
        .filter(|line| !line.starts_with("... "))
        .map(|line| line.len() + 1)
        .sum()
}

/// Each hit is ~1 KiB, so 50 of them pass a 4 KiB `max_bytes` well before the 200-entry cap.
#[test]
fn grep_caps_hits_by_bytes() {
    let root = tempfile::tempdir().unwrap();
    for i in 0..50 {
        let line = format!("needle {}\n", "x".repeat(1000));
        fs::write(root.path().join(format!("f{i:02}.txt")), line).unwrap();
    }
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(4096),
    );

    let out = BuiltinTool::Grep
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "pattern": "needle" }),
            &ctx,
        )
        .unwrap();

    let shown = result_bytes(out.content());
    assert!(shown > 0, "nothing shown, so the cap is untested");
    assert!(shown <= 4096 + 1, "{shown} bytes of results");
    assert!(
        out.content().contains(" of 50 results"),
        "{}",
        out.content()
    );
}

/// Names of 200 bytes, so 50 paths pass a 2 KiB `max_bytes` well before the entry cap.
#[test]
fn find_caps_paths_by_bytes() {
    let root = tempfile::tempdir().unwrap();
    for i in 0..50 {
        let name = format!("f{i:02}{}", "n".repeat(197));
        fs::write(root.path().join(name), "").unwrap();
    }
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(2048),
    );

    let out = BuiltinTool::Find
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "name": "f" }),
            &ctx,
        )
        .unwrap();

    let shown = result_bytes(out.content());
    assert!(shown > 0, "nothing shown, so the cap is untested");
    assert!(shown <= 2048 + 1, "{shown} bytes of results");
    assert!(
        out.content().contains(" of 50 results"),
        "{}",
        out.content()
    );
}

#[test]
fn find_caps_and_marks() {
    let root = tree_with_matches(50);
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_entries(5),
    );

    let out = BuiltinTool::Find
        .execute(
            json!({ "path": root.path().to_str().unwrap(), "name": "f" }),
            &ctx,
        )
        .unwrap();

    assert_eq!(
        out.content().lines().filter(|l| l.contains(".txt")).count(),
        5
    );
    assert!(
        out.content().contains("truncated"),
        "got:\n{}",
        out.content()
    );
}

#[test]
fn ls_caps_and_marks() {
    let root = tree_with_matches(50);
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_entries(7),
    );

    let out = BuiltinTool::Ls
        .execute(json!({ "path": root.path().to_str().unwrap() }), &ctx)
        .unwrap();

    assert_eq!(
        out.content().lines().filter(|l| l.contains(".txt")).count(),
        7
    );
    assert!(
        out.content().contains("truncated"),
        "got:\n{}",
        out.content()
    );
}

/// `read` is capped by bytes, not entries: one file, arbitrarily long.
#[test]
fn read_caps_by_bytes_and_marks() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("big.txt");
    fs::write(&file, "x".repeat(10_000)).unwrap();

    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(100),
    );

    let out = BuiltinTool::Read
        .execute(json!({ "path": file.to_str().unwrap() }), &ctx)
        .unwrap();

    assert!(
        out.content().contains("truncated"),
        "got:\n{}",
        out.content()
    );
    assert!(
        out.content().len() < 500,
        "content not truncated: {} bytes",
        out.content().len()
    );
}

#[test]
fn read_does_not_mark_a_file_that_fits() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("small.txt");
    fs::write(&file, "short").unwrap();

    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(100),
    );

    let out = BuiltinTool::Read
        .execute(json!({ "path": file.to_str().unwrap() }), &ctx)
        .unwrap();

    assert_eq!(out.content(), "short");
}

#[test]
fn read_truncates_on_a_character_boundary() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("wide.txt");
    // Three-byte characters, so most byte offsets land mid-character.
    fs::write(&file, "日".repeat(1000)).unwrap();

    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(100),
    );

    let out = BuiltinTool::Read
        .execute(json!({ "path": file.to_str().unwrap() }), &ctx)
        .unwrap();

    assert!(out.content().contains('日'));
    assert!(out.content().contains("truncated"));
}

/// A procfs file reports a length of 0 whatever it holds, so only a bound on the read
/// itself cuts it. Every process has more than 100 bytes of mappings.
#[test]
fn read_cuts_a_file_that_reports_no_size() {
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted("/proc/self/maps")),
        ToolLimits::default().with_max_bytes(100),
    );

    let out = BuiltinTool::Read
        .execute(json!({ "path": "/proc/self/maps" }), &ctx)
        .unwrap();

    assert!(
        out.content().contains("truncated"),
        "got:\n{}",
        out.content()
    );
    assert!(out.content().len() < 500, "{} bytes", out.content().len());
    // The handle's 0 is not the file's size, so no total is claimed.
    assert!(!out.content().contains(" of 0 "), "got:\n{}", out.content());
}

/// The model narrows a read by knowing how much it did not see.
#[test]
fn read_names_the_size_of_a_cut_file() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("big.txt");
    fs::write(&file, "x".repeat(3 * 1024 * 1024)).unwrap();

    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(100),
    );

    let out = BuiltinTool::Read
        .execute(json!({ "path": file.to_str().unwrap() }), &ctx)
        .unwrap();

    assert!(
        out.content()
            .ends_with("... truncated: showing 100 of 3145728 bytes"),
        "got:\n{}",
        out.content()
    );
}

/// An invalid byte inside a cut head fails, though the read never saw the rest.
#[test]
fn read_refuses_an_invalid_byte_in_the_head() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("blob.bin");
    let mut body = vec![b'a'; 1000];
    body[10] = 0xff;
    fs::write(&file, body).unwrap();

    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(100),
    );

    let err = BuiltinTool::Read
        .execute(json!({ "path": file.to_str().unwrap() }), &ctx)
        .unwrap_err();

    assert!(
        matches!(err, sandbx_tools::ToolError::Failed { .. }),
        "got {err:?}"
    );
}

/// `max_bytes` is the embedder's to raise, but `read` stops at 2 MiB whatever it is set
/// to. Sparse and 8 GiB, so a read that took the whole file and cut it afterwards would
/// not finish: the bound has to be on the read itself.
#[test]
fn read_stops_at_the_cap_past_max_bytes() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("big.txt");
    fs::File::create(&file).unwrap().set_len(8 << 30).unwrap();
    let ctx = context(
        SandboxPolicy::default().allow_read(vetted(root.path())),
        ToolLimits::default().with_max_bytes(usize::MAX),
    );

    let out = BuiltinTool::Read
        .execute(json!({ "path": file.to_str().unwrap() }), &ctx)
        .unwrap();

    assert!(
        out.content()
            .ends_with("... truncated: showing 2097152 of 8589934592 bytes"),
        "{} bytes",
        out.content().len()
    );
}
