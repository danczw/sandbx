//! Rebuilding one round's assistant message from the deltas it arrives as.
//!
//! Content comes off the wire as increments, so the blocks here are assembled rather than
//! received.

use std::mem;

use futures_util::StreamExt;
use sandbx_compact::PromptUsage;
use sandbx_event::{AgentEvent, StopReason};
use sandbx_prompt::ContentBlock;
use sandbx_provider::EventStream;

use crate::TurnError;

/// What one round of streaming came to.
pub(crate) struct Round {
    pub(crate) blocks: Vec<ContentBlock>,
    /// The call the output limit cut, which came after every block in `blocks`. Kept out of
    /// them so that nothing walking them can run it.
    pub(crate) cut_call: Option<CutCall>,
    pub(crate) usage: Option<PromptUsage>,
    pub(crate) reason: StopReason,
}

/// A call that never finished arriving.
pub(crate) struct CutCall {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// Drain one stream into the content blocks it describes, keeping its token counts.
///
/// The counts are last-one-wins rather than summed: Anthropic restates them cumulatively on
/// every `message_delta`, so adding them up would multiply the figure. Depends on `Usage`
/// arriving before `Stop`, since the `Stop` arm returns and anything behind it is never
/// seen. `sandbx-anthropic`'s `anthropic_wire_tests_usage.rs` pins that order; the
/// failure would be silent, the counts always `None` and compaction never firing.
pub(crate) async fn accumulate<O>(
    stream: &mut EventStream,
    observe: &mut O,
) -> Result<Round, TurnError>
where
    O: FnMut(&AgentEvent),
{
    let mut blocks = Vec::new();
    let mut pending = String::new();
    let mut usage = None;
    let mut cut_call = None;

    while let Some(event) = stream.next().await {
        let event = event.map_err(TurnError::Provider)?;
        observe(&event);

        match event {
            AgentEvent::Text { delta } => pending.push_str(&delta),
            AgentEvent::ToolCallRequested { id, name, input } => {
                // Before the tool block: the API reads a content array in order, and the
                // text introducing a call precedes it.
                flush(&mut pending, &mut blocks);
                blocks.push(ContentBlock::ToolUse { id, name, input });
            }
            AgentEvent::ToolCallCut { id, name } => {
                flush(&mut pending, &mut blocks);
                cut_call = Some(CutCall { id, name });
            }
            // Each flushed before its own block, for `ToolCallRequested`'s reason.
            AgentEvent::ThinkingBlock { text, signature } => {
                flush(&mut pending, &mut blocks);
                blocks.push(ContentBlock::Thinking { text, signature });
            }
            AgentEvent::RedactedThinking { data } => {
                flush(&mut pending, &mut blocks);
                blocks.push(ContentBlock::RedactedThinking { data });
            }
            AgentEvent::Usage {
                input_tokens,
                cache_read_tokens,
                cache_write_tokens,
                // The reply, not the request; `observe` saw the whole event above.
                output_tokens: _,
            } => {
                usage = Some(PromptUsage {
                    input_tokens,
                    cache_read_tokens,
                    cache_write_tokens,
                });
            }
            AgentEvent::Stop { reason } => {
                flush(&mut pending, &mut blocks);
                return Ok(Round {
                    blocks,
                    cut_call,
                    usage,
                    reason,
                });
            }
            // A renderer's increment; the block it belongs to arrives whole as
            // `ThinkingBlock`, which is what can be replayed.
            AgentEvent::Thinking { .. } => {}
        }
    }

    Err(TurnError::StreamEndedWithoutStop)
}

fn flush(pending: &mut String, blocks: &mut Vec<ContentBlock>) {
    if !pending.is_empty() {
        blocks.push(ContentBlock::Text {
            text: mem::take(pending),
        });
    }
}
