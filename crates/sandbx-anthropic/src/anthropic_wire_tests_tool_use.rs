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

/// A tool call at `index` whose arguments stop part-way.
fn half_a_call(index: u32) -> Vec<Result<String, ProviderError>> {
    vec![
        raw(&format!(
            r#"{{"type":"content_block_start","index":{index},"content_block":{{"type":"tool_use","id":"toolu_X","name":"write"}}}}"#
        )),
        raw(&format!(
            r#"{{"type":"content_block_delta","index":{index},"delta":{{"type":"input_json_delta","partial_json":"{{\"content\":\"hal"}}}}"#
        )),
    ]
}

fn block_stop(index: u32) -> Result<String, ProviderError> {
    raw(&format!(
        r#"{{"type":"content_block_stop","index":{index}}}"#
    ))
}

fn ends_at(reason: &str) -> Vec<Result<String, ProviderError>> {
    vec![
        raw(&format!(
            r#"{{"type":"message_delta","delta":{{"stop_reason":"{reason}"}},"usage":{{"output_tokens":8}}}}"#
        )),
        raw(r#"{"type":"message_stop"}"#),
    ]
}

/// The turn loop answers the cut call, so it has to arrive as one. With its
/// `content_block_stop` and without: a cut can lose that frame too.
#[tokio::test]
async fn a_call_cut_at_max_tokens_arrives_empty() {
    for closing in [vec![block_stop(0)], Vec::new()] {
        let closed = !closing.is_empty();
        let out = ok_events(
            [half_a_call(0), closing, ends_at("max_tokens")]
                .into_iter()
                .flatten()
                .collect(),
        )
        .await;

        assert_eq!(
            out.first(),
            Some(&AgentEvent::ToolCallRequested {
                id: "toolu_X".to_string(),
                name: "write".to_string(),
                input: serde_json::json!({}),
            }),
            "closed: {closed}"
        );
        assert_eq!(
            out.last(),
            Some(&stop(StopReason::MaxTokens)),
            "closed: {closed}"
        );
    }
}

/// Only the output limit excuses half an input.
#[tokio::test]
async fn half_an_input_under_another_reason_fails() {
    for reason in ["tool_use", "end_turn", "model_context_window_exceeded"] {
        let out = events(
            [half_a_call(0), vec![block_stop(0)], ends_at(reason)]
                .into_iter()
                .flatten()
                .collect(),
        )
        .await;

        assert!(
            matches!(out[0], Err(ProviderError::MalformedEvent { .. })),
            "{reason}: {out:?}"
        );
    }
}

/// The limit cuts the last block, so a broken one with a block behind it was broken by
/// something else.
#[tokio::test]
async fn half_an_input_before_another_block_fails() {
    let next = raw(
        r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
    );
    let out = events(
        [
            half_a_call(0),
            vec![block_stop(0), next, block_stop(1)],
            ends_at("max_tokens"),
        ]
        .into_iter()
        .flatten()
        .collect(),
    )
    .await;

    assert!(
        matches!(out[0], Err(ProviderError::MalformedEvent { .. })),
        "{out:?}"
    );
}

/// A stream that dies says that, not that the call it died in was malformed.
#[tokio::test]
async fn a_dead_stream_outranks_half_an_input() {
    let out = events(
        [half_a_call(0), vec![block_stop(0)]]
            .into_iter()
            .flatten()
            .collect(),
    )
    .await;

    assert!(
        matches!(&out[..], [Err(ProviderError::StreamEndedUnexpectedly)]),
        "{out:?}"
    );
}
