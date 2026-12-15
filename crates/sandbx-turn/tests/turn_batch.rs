//! Public contract of `run_turn` for a round of several calls: in what order the gate and
//! the model hear about them (#242). Which calls overlap, and what a stop does to those in
//! flight, is pinned in `tools_tests.rs`, where a call can be held running on demand.

use std::fs;
use std::path::Path;

use sandbx_approval::{ApprovalDecision, CallGate, Settled, ToolCall};
use sandbx_core::SandboxPolicy;
use sandbx_event::StopReason;
use sandbx_prompt::{ContentBlock, RequestMessage};
use sandbx_tools::BuiltinTool;
use sandbx_turn::run_turn;
use sandbx_turn_fixture::{Script, call_id, ctx, stop, text, turn, vetted};

/// A gate that allows everything and logs `ask:{name}` and `settle:{name}` as they happen,
/// so the interleaving of the two is the assertion.
#[derive(Default)]
struct Logged(Vec<String>);

impl CallGate for Logged {
    fn approve(&mut self, call: ToolCall<'_>) -> ApprovalDecision {
        self.0.push(format!("ask:{}", call.tool.name()));
        ApprovalDecision::Allow
    }

    fn settled(&mut self, call: Settled<'_>) {
        self.0.push(format!("settle:{}", call.name));
    }
}

fn path_of(path: &Path) -> serde_json::Value {
    serde_json::json!({ "path": path.to_str().expect("a temp path is UTF-8") })
}

/// The `(tool_use_id, content)` of each `tool_result` in a user turn, in order.
fn answers(message: &RequestMessage) -> Vec<(&str, &str)> {
    message
        .content
        .iter()
        .map(|block| match block {
            ContentBlock::ToolResult {
                tool_use_id,
                content,
                ..
            } => (tool_use_id.as_str(), content.as_str()),
            other => panic!("not a tool_result: {other:?}"),
        })
        .collect()
}

/// A `write` is asked about only once the reads before it have settled: nothing is in
/// flight while the gate decides, which is what lets `--approve call` block on `/dev/tty`.
#[tokio::test]
async fn a_write_waits_for_the_reads_before_it() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("note.txt");
    fs::write(&file, "before").unwrap();
    let mut script = Script::new([
        vec![
            call_id("read", "read", path_of(&file)),
            call_id("ls", "ls", path_of(root.path())),
            call_id(
                "write",
                "write",
                serde_json::json!({ "path": file.to_str().unwrap(), "content": "after" }),
            ),
            call_id("again", "read", path_of(&file)),
            stop(StopReason::ToolUse),
        ],
        vec![text("Done."), stop(StopReason::EndTurn)],
    ]);
    let mut gate = Logged::default();

    let outcome = run_turn(
        async |r| script.open(r).await,
        turn(
            &[],
            &[BuiltinTool::Read, BuiltinTool::Ls, BuiltinTool::Write],
        ),
        &ctx(SandboxPolicy::default()
            .allow_read(vetted(root.path()))
            .allow_write(vetted(root.path()))),
        |_| {},
        &mut gate,
    )
    .await
    .unwrap();

    assert_eq!(
        gate.0,
        [
            "ask:read",
            "ask:ls",
            "settle:read",
            "settle:ls",
            "ask:write",
            "settle:write",
            "ask:read",
            "settle:read",
        ],
        "the reads are asked together, and the write is a barrier on both sides"
    );
    let results = answers(&outcome.messages[1]);
    assert_eq!(
        results[0],
        ("read", "before"),
        "the first read ran before the write"
    );
    assert_eq!(results[3], ("again", "after"), "the last read ran after it");
}

/// A refusal between two reads settles in its place, not ahead of the reads it sits among:
/// the operator's lines and the model's results read in the order the model asked.
#[tokio::test]
async fn results_and_settles_keep_the_order_asked() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("note.txt");
    fs::write(&file, "text").unwrap();
    let mut script = Script::new([
        vec![
            call_id("one", "read", path_of(&file)),
            call_id("two", "rm", serde_json::json!({})),
            call_id("three", "read", path_of(&file)),
            stop(StopReason::ToolUse),
        ],
        vec![text("Done."), stop(StopReason::EndTurn)],
    ]);
    let mut gate = Logged::default();

    let outcome = run_turn(
        async |r| script.open(r).await,
        turn(&[], &[BuiltinTool::Read]),
        &ctx(SandboxPolicy::default().allow_read(vetted(root.path()))),
        |_| {},
        &mut gate,
    )
    .await
    .unwrap();

    assert_eq!(
        gate.0,
        [
            "ask:read",
            "ask:read",
            "settle:read",
            "settle:rm",
            "settle:read"
        ],
        "an unknown name never reaches `approve`, and settles between the reads around it"
    );
    let ids: Vec<_> = answers(&outcome.messages[1])
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(
        ids,
        ["one", "two", "three"],
        "one result per call, in order"
    );
}
