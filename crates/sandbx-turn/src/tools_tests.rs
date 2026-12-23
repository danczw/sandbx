use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sandbx_approval::{ApprovalDecision, CallGate, Settled, ToolCall};
use sandbx_core::SandboxPolicy;
use sandbx_prompt::ContentBlock;
use sandbx_tools::{BuiltinTool, Cancel, ExecutionContext, RiskLevel, ToolError, ToolOutput};
use serde_json::json;

use super::{Answers, Execute, answer_calls, finished};
use crate::{CallFate, StoppedCall};

/// When the tests below raise the stop: long enough that every call has been spawned.
const STOP_AFTER: Duration = Duration::from_millis(200);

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

/// Releases every read [`parked`] holds when dropped, so the runtime's drop, which waits
/// for its blocking threads, is not left waiting on one.
#[derive(Default)]
struct Release(Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// An executor whose read-only calls stay in flight until `release` drops, standing in for
/// a read that cannot finish. Any other call only marks `ran`. Five seconds at most, so a
/// stop that waits for a read fails its bound rather than hanging the test on a `Release`
/// that drops only after the answers.
fn parked(release: &Release, ran: &Arc<AtomicBool>) -> impl Execute {
    let (released, ran) = (Arc::clone(&release.0), Arc::clone(ran));

    move |tool: &BuiltinTool, _: serde_json::Value, _: &ExecutionContext| {
        if tool.risk() != RiskLevel::ReadOnly {
            ran.store(true, Ordering::SeqCst);
            return Ok(ToolOutput::new("ran".to_string()));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !released.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        Ok(ToolOutput::new("released".to_string()))
    }
}

/// A context whose stop is raised [`STOP_AFTER`] from now.
fn stopped_soon() -> ExecutionContext {
    let cancel = Cancel::new();
    let raise = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(STOP_AFTER).await;
        raise.raise();
    });
    ExecutionContext::new(SandboxPolicy::default()).with_cancel(cancel)
}

fn call(id: &str, name: &str, input: serde_json::Value) -> ContentBlock {
    ContentBlock::ToolUse {
        id: id.to_string(),
        name: name.to_string(),
        input,
    }
}

/// The `(tool_use_id, content)` of each answer, in order.
fn contents(answers: &Answers) -> Vec<(&str, &str)> {
    answers
        .results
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

/// Each read waits up to five seconds for the other to start, so run one after the other
/// the first fails instead of finishing. `a` finishes last, so an order of results that
/// followed completion would read `b, a`.
#[tokio::test]
async fn reads_in_one_round_run_together() {
    let started = Arc::new(AtomicUsize::new(0));
    let execute = move |_: &BuiltinTool, input: serde_json::Value, _: &ExecutionContext| {
        started.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        while started.load(Ordering::SeqCst) < 2 {
            if Instant::now() > deadline {
                return Err(ToolError::Failed {
                    subject: "read".to_string(),
                    detail: "ran alone".to_string(),
                });
            }
            thread::sleep(Duration::from_millis(5));
        }
        let path = input["path"].as_str().expect("a path").to_string();
        if path == "a" {
            thread::sleep(Duration::from_millis(50));
        }
        Ok(ToolOutput::new(path))
    };
    let blocks = [
        call("first", "read", json!({ "path": "a" })),
        call("second", "read", json!({ "path": "b" })),
    ];

    let answers = answer_calls(
        &blocks,
        &ExecutionContext::new(SandboxPolicy::default()),
        &[BuiltinTool::Read],
        &mut Logged::default(),
        execute,
    )
    .await;

    assert_eq!(
        contents(&answers),
        [("first", "a"), ("second", "b")],
        "both reads ran at once, answered in the order asked"
    );
}

/// A stop that lands while the reads ahead of a `write` run ends the round there: the
/// operator is never asked about a call behind the stop, and it is answered as not run.
#[tokio::test]
async fn a_stop_during_the_reads_skips_the_write() {
    let release = Release::default();
    let wrote = Arc::new(AtomicBool::new(false));
    let blocks = [
        call("read", "read", json!({})),
        call("write", "write", json!({})),
    ];
    let mut gate = Logged::default();

    let answers = answer_calls(
        &blocks,
        &stopped_soon(),
        &[BuiltinTool::Read, BuiltinTool::Write],
        &mut gate,
        parked(&release, &wrote),
    )
    .await;

    assert_eq!(
        gate.0,
        ["ask:read", "settle:read"],
        "the write behind the stop was put to the gate"
    );
    assert!(!wrote.load(Ordering::SeqCst), "a write behind the stop ran");
    let results = contents(&answers);
    assert!(
        results[1].1.starts_with("not run"),
        "the write is answered as never run, got {results:?}"
    );
}

/// A stop abandons a batch's reads together, not one `STOP_POLL` after another, and says
/// each may have done something: a killed `bash` shares the text (#26).
#[tokio::test]
async fn a_stop_abandons_a_batch_at_once() {
    const READS: usize = 20;
    let release = Release::default();
    let blocks: Vec<_> = (0..READS)
        .map(|n| call(&format!("call{n}"), "read", json!({})))
        .collect();
    let started = Instant::now();

    let answers = answer_calls(
        &blocks,
        &stopped_soon(),
        &[BuiltinTool::Read],
        &mut Logged::default(),
        parked(&release, &Arc::default()),
    )
    .await;
    let waited = started.elapsed().saturating_sub(STOP_AFTER);

    assert!(
        waited < Duration::from_millis(400),
        "the stop waited {waited:?} on {READS} reads: a poll each, not one for the batch"
    );
    assert!(
        answers.results.iter().all(|block| matches!(
            block,
            ContentBlock::ToolResult {
                is_error: Some(true),
                ..
            }
        )),
        "an abandoned read is answered as an error, so a resume does not take it as output"
    );
    assert_eq!(
        answers.stopped_calls,
        [StoppedCall {
            tool: BuiltinTool::Read,
            fate: CallFate::Abandoned,
        }; READS],
        "every read was left running"
    );
    let results = contents(&answers);
    assert_eq!(results.len(), READS, "every parked read is answered");
    for (id, content) in results {
        assert!(
            content.contains("cancelled") && content.contains("already done"),
            "{id} was not answered as abandoned: {content}"
        );
    }
}

/// A call that returns once stopped is reported by what it returned, and the `tool_result`
/// stored for it says the same. One that returned before the stop is not reported at all.
#[tokio::test]
async fn a_stopped_call_is_reported_by_how_it_ended() {
    type Returns = fn() -> Result<ToolOutput, ToolError>;
    let cases: [(Returns, CallFate, &str); 4] = [
        (
            || {
                Err(ToolError::Cancelled {
                    subject: "run".to_string(),
                })
            },
            CallFate::Cut,
            "cancelled",
        ),
        (
            || Ok(ToolOutput::new("done".to_string())),
            CallFate::Finished,
            "its effect stands",
        ),
        (
            || {
                Err(ToolError::Failed {
                    subject: "run".to_string(),
                    detail: "no".to_string(),
                })
            },
            CallFate::Failed,
            "did not succeed",
        ),
        (|| panic!("boom"), CallFate::Failed, "did not succeed"),
    ];

    for (returns, fate, told) in cases {
        let execute = move |tool: &BuiltinTool, _: serde_json::Value, ctx: &ExecutionContext| {
            if *tool == BuiltinTool::Read {
                return Ok(ToolOutput::new("read".to_string()));
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ctx.cancelled() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            returns()
        };

        let answers = answer_calls(
            &[
                call("before", "read", json!({})),
                call("during", "bash", json!({})),
            ],
            &stopped_soon(),
            &[BuiltinTool::Read, BuiltinTool::Bash],
            &mut Logged::default(),
            execute,
        )
        .await;

        assert_eq!(
            answers.stopped_calls,
            [StoppedCall {
                tool: BuiltinTool::Bash,
                fate,
            }]
        );
        let results = contents(&answers);
        assert_eq!(results[0].1, "read", "{fate:?}");
        assert!(results[1].1.contains(told), "{fate:?}: got {results:?}");
    }
}

/// Calls settle in the order asked, so a read that returned behind one still running is
/// reported too: its output is withheld, though the stop did not cut it short.
#[tokio::test]
async fn a_read_done_behind_a_running_one_is_reported_as_finished() {
    let release = Release::default();
    let park = parked(&release, &Arc::default());
    let execute = move |tool: &BuiltinTool, input: serde_json::Value, ctx: &ExecutionContext| {
        if *tool == BuiltinTool::Read {
            return Ok(ToolOutput::new("small".to_string()));
        }
        park(tool, input, ctx)
    };

    let answers = answer_calls(
        &[
            call("slow", "grep", json!({})),
            call("fast", "read", json!({})),
        ],
        &stopped_soon(),
        &[BuiltinTool::Grep, BuiltinTool::Read],
        &mut Logged::default(),
        execute,
    )
    .await;

    assert_eq!(
        answers.stopped_calls,
        [
            StoppedCall {
                tool: BuiltinTool::Grep,
                fate: CallFate::Abandoned,
            },
            StoppedCall {
                tool: BuiltinTool::Read,
                fate: CallFate::Finished,
            },
        ]
    );
    let results = contents(&answers);
    assert!(results[1].1.contains("withheld"), "got {results:?}");
}

/// A panic is answered as a failure and flagged, so its round is kept with every call
/// answered and the turn still ends on it (#548).
#[tokio::test]
async fn a_panicked_call_is_answered_as_a_failure() {
    let joined =
        tokio::task::spawn_blocking(|| -> Result<ToolOutput, ToolError> { panic!("boom") }).await;

    let (result, panicked) = finished("ls", Some(joined));

    assert!(panicked, "a panic is flagged, so the turn still ends on it");
    assert!(
        matches!(&result, Err(ToolError::Failed { subject, detail })
            if subject == "ls" && detail == "the tool panicked"),
        "got {result:?}"
    );
}

/// A call a stop abandoned is cancelled, not panicked.
#[test]
fn an_abandoned_call_is_cancelled() {
    let (result, panicked) = finished("grep", None);

    assert!(!panicked, "an abandoned call ended nothing but itself");
    assert!(
        matches!(&result, Err(ToolError::Cancelled { subject }) if subject == "grep"),
        "got {result:?}"
    );
}
