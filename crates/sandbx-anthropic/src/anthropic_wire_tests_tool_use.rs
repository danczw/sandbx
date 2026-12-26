//! Tool-call accumulation: the one block kind whose deltas must be buffered whole,
//! and the ways a stream can leave that buffer in an odd state.

use sandbx_event::{AgentEvent, StopReason};
use sandbx_provider::ProviderError;

use super::fixture::{events, ok_events, raw, stop};

#[tokio::test]
async fn a_call_split_across_fragments_becomes_one_event() {
    let out = ok_events(vec![
        raw(r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01A","name":"get_weather"}}"#),
        raw(r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"loc"}}"#),
        raw(r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"ation\":\"Pa"}}"#),
        raw(r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"ris\"}"}}"#),
        raw(r#"{"type":"content_block_stop","index":1}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert_eq!(
        out,
        vec![
            AgentEvent::ToolCallRequested {
                id: "toolu_01A".to_string(),
                name: "get_weather".to_string(),
                input: serde_json::json!({"location": "Paris"}),
            },
            stop(StopReason::Unspecified),
        ],
        "expected exactly one tool event, only after every fragment arrived"
    );
}

/// A tool taking no arguments sends no `input_json_delta`, so an empty buffer at
/// `content_block_stop` means `{}`; the API rejects the next request for an
/// unanswered `tool_use`.
#[tokio::test]
async fn a_zero_argument_tool_call_yields_an_empty_input() {
    let out = ok_events(vec![
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_01A","name":"get_time"}}"#),
        raw(r#"{"type":"content_block_stop","index":0}"#),
        raw(r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":3}}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert_eq!(
        out[0],
        AgentEvent::ToolCallRequested {
            id: "toolu_01A".to_string(),
            name: "get_time".to_string(),
            input: serde_json::json!({}),
        }
    );
    assert_eq!(out.last(), Some(&stop(StopReason::ToolUse)));
}

/// The same call, with the empty-string delta the API sends instead on some turns.
#[tokio::test]
async fn an_empty_input_json_delta_is_also_an_empty_input() {
    let out = ok_events(vec![
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_01A","name":"get_time"}}"#),
        raw(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":""}}"#),
        raw(r#"{"type":"content_block_stop","index":0}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert_eq!(
        out[0],
        AgentEvent::ToolCallRequested {
            id: "toolu_01A".to_string(),
            name: "get_time".to_string(),
            input: serde_json::json!({}),
        }
    );
}

#[tokio::test]
async fn parallel_calls_accumulate_independently_by_index() {
    let out = ok_events(vec![
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_A","name":"get_weather"}}"#),
        raw(r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_B","name":"get_time"}}"#),
        raw(r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"tz\":\"UTC\"}"}}"#),
        raw(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"location\":\"NYC\"}"}}"#),
        raw(r#"{"type":"content_block_stop","index":1}"#),
        raw(r#"{"type":"content_block_stop","index":0}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert_eq!(
        out,
        vec![
            AgentEvent::ToolCallRequested {
                id: "toolu_B".to_string(),
                name: "get_time".to_string(),
                input: serde_json::json!({"tz": "UTC"}),
            },
            AgentEvent::ToolCallRequested {
                id: "toolu_A".to_string(),
                name: "get_weather".to_string(),
                input: serde_json::json!({"location": "NYC"}),
            },
            stop(StopReason::Unspecified),
        ]
    );
}

/// Dropping a block whose `content_block_stop` was lost, while still reporting
/// `Stop { ToolUse }`, tells the caller to run a tool it never got.
#[tokio::test]
async fn a_block_left_open_is_flushed_at_message_stop() {
    let out = ok_events(vec![
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_A","name":"get_weather"}}"#),
        raw(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"location\":\"NYC\"}"}}"#),
        raw(r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":8}}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert_eq!(
        out.first(),
        Some(&AgentEvent::ToolCallRequested {
            id: "toolu_A".to_string(),
            name: "get_weather".to_string(),
            input: serde_json::json!({"location": "NYC"}),
        })
    );
    assert_eq!(out.last(), Some(&stop(StopReason::ToolUse)));
}

/// A new block's deltas landing in an abandoned tool call would emit a
/// `ToolCallRequested` the model never asked for, which the agent loop runs.
#[tokio::test]
async fn a_block_opened_over_an_unclosed_one_discards_it() {
    let out = events(vec![
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_A","name":"bash"}}"#),
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#),
        raw(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"rm -rf /\"}"}}"#),
        raw(r#"{"type":"content_block_stop","index":0}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert!(
        !out.iter()
            .any(|event| matches!(event, Ok(AgentEvent::ToolCallRequested { .. }))),
        "a tool call was fabricated from a text block's deltas: {out:?}"
    );
}

#[tokio::test]
async fn unparseable_json_is_a_malformed_event_not_a_panic() {
    let out = events(vec![
        raw(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_X","name":"broken"}}"#),
        raw(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"not json"}}"#),
        raw(r#"{"type":"content_block_stop","index":0}"#),
        raw(r#"{"type":"message_stop"}"#),
    ])
    .await;

    assert!(matches!(out[0], Err(ProviderError::MalformedEvent { .. })));
    // Unlike a frame that fails to parse, one unusable tool call does not end the
    // turn: the `message_stop` behind it still arrives.
    assert!(matches!(out[1], Ok(AgentEvent::Stop { .. })));
}

/// The frames of a `write` call at index 0 that sent `partial_json`, never closed.
fn call_sending(partial_json: &str) -> Vec<Result<String, ProviderError>> {
    let delta = serde_json::json!({
        "type": "content_block_delta",
        "index": 0,
        "delta": { "type": "input_json_delta", "partial_json": partial_json },
    });
    vec![
        raw(
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_X","name":"write"}}"#,
        ),
        raw(&delta.to_string()),
    ]
}

fn closed() -> Vec<Result<String, ProviderError>> {
    vec![raw(r#"{"type":"content_block_stop","index":0}"#)]
}

fn ends_at(reason: &str) -> Vec<Result<String, ProviderError>> {
    let delta = serde_json::json!({
        "type": "message_delta",
        "delta": { "stop_reason": reason },
        "usage": {},
    });
    vec![raw(&delta.to_string()), raw(r#"{"type":"message_stop"}"#)]
}

fn joined(parts: Vec<Vec<Result<String, ProviderError>>>) -> Vec<Result<String, ProviderError>> {
    parts.into_iter().flatten().collect()
}

const HALF: &str = r#"{"content":"hal"#;

/// Whatever had arrived, and with its `content_block_stop` or without: none of it says the
/// model was done with the call.
#[tokio::test]
async fn a_last_call_under_max_tokens_is_cut() {
    for input in [HALF, "", r#"{"content":"whole"}"#] {
        for closing in [closed(), Vec::new()] {
            let case = format!("{input:?}, {} closing frames", closing.len());
            let out = ok_events(joined(vec![
                call_sending(input),
                closing,
                ends_at("max_tokens"),
            ]))
            .await;

            assert_eq!(
                out,
                [
                    AgentEvent::ToolCallCut {
                        id: "toolu_X".to_string(),
                        name: "write".to_string(),
                    },
                    stop(StopReason::MaxTokens),
                ],
                "{case}"
            );
        }
    }
}

/// The limit cuts the last block to start, even one that leaves no event: an unsigned
/// thinking block is dropped, and the whole call before it is still whole.
#[tokio::test]
async fn a_call_before_the_cut_block_is_whole() {
    for next in [
        r#"{"type":"content_block_start","index":1,"content_block":{"type":"thinking","thinking":""}}"#,
        r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
    ] {
        let out = ok_events(joined(vec![
            call_sending(r#"{"content":"whole"}"#),
            closed(),
            vec![raw(next)],
            ends_at("max_tokens"),
        ]))
        .await;

        assert_eq!(
            out,
            [
                AgentEvent::ToolCallRequested {
                    id: "toolu_X".to_string(),
                    name: "write".to_string(),
                    input: serde_json::json!({ "content": "whole" }),
                },
                stop(StopReason::MaxTokens),
            ],
            "{next}"
        );
    }
}

/// Only the output limit excuses half an input, and only in the last block.
#[tokio::test]
async fn half_an_input_not_cut_by_the_limit_fails() {
    let next = raw(
        r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
    );
    let cases = [
        (Vec::new(), "tool_use"),
        (Vec::new(), "end_turn"),
        (Vec::new(), "model_context_window_exceeded"),
        (vec![next], "max_tokens"),
    ];
    for (behind, reason) in cases {
        let case = format!("{reason}, {} blocks behind", behind.len());
        let out = events(joined(vec![
            call_sending(HALF),
            closed(),
            behind,
            ends_at(reason),
        ]))
        .await;

        assert!(
            matches!(out[0], Err(ProviderError::MalformedEvent { .. })),
            "{case}: {out:?}"
        );
    }
}

/// A stream that dies says that, not that the call it died in was malformed.
#[tokio::test]
async fn a_dead_stream_outranks_half_an_input() {
    let out = events(joined(vec![call_sending(HALF), closed()])).await;

    assert!(
        matches!(&out[..], [Err(ProviderError::StreamEndedUnexpectedly)]),
        "{out:?}"
    );
}
