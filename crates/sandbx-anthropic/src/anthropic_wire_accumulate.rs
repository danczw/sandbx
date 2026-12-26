//! Folding a sequence of [`super::payload`] frames into [`AgentEvent`]s.
//!
//! Two invariants live here: an unmodeled tag is skipped rather than ending the
//! stream, and a turn ends exactly once — an [`AgentEvent::Stop`] at `message_stop`,
//! or an `Err` if it never arrives.

use std::collections::{BTreeMap, VecDeque};
use std::mem;
use std::pin::Pin;

use futures_util::Stream;
use sandbx_event::{AgentEvent, StopReason};
use sandbx_provider::ProviderError;

use super::payload::{RawContentBlockStart, RawDelta, RawStreamEvent, RawUsage};

fn stop_reason(value: &str) -> StopReason {
    match value {
        "end_turn" => StopReason::EndTurn,
        "tool_use" => StopReason::ToolUse,
        "max_tokens" => StopReason::MaxTokens,
        "stop_sequence" => StopReason::StopSequence,
        other => StopReason::Other(other.to_string()),
    }
}

/// Per-index accumulation state for a block whose deltas mean nothing until they are
/// buffered whole.
///
/// Both kinds here for one reason: their pieces arrive across frames and only the
/// complete block can be replayed. `text` needs no entry — its deltas are each
/// useful on their own.
enum OpenBlock {
    ToolUse {
        id: String,
        name: String,
        partial_json: String,
    },
    Thinking {
        text: String,
        /// `None` until the block's one `signature_delta` arrives. A block that
        /// closes still holding `None` is dropped rather than emitted.
        signature: Option<String>,
    },
}

/// Map a stream of raw SSE frames into [`AgentEvent`]s.
///
/// `Send` is stated, and the result fused, for the reasons [`sandbx_sse::tokenize`] gives.
pub(crate) fn event_stream(
    raw: impl Stream<Item = Result<String, ProviderError>> + Send,
) -> impl futures_util::stream::FusedStream<Item = Result<AgentEvent, ProviderError>> + Send {
    futures_util::StreamExt::fuse(futures_util::stream::unfold(
        WireState {
            raw: Box::pin(raw),
            blocks: BTreeMap::new(),
            usage: RawUsage::default(),
            stop_reason: None,
            held: None,
            pending: VecDeque::new(),
            ended: false,
        },
        next_agent_event,
    ))
}

/// A closed tool call, held until the stream says whether the output limit cut it.
struct HeldCall {
    id: String,
    name: String,
    /// The arguments, or why they did not parse.
    input: Result<serde_json::Value, ProviderError>,
}

struct WireState<S> {
    raw: Pin<Box<S>>,
    /// Keyed by block index. A `BTreeMap`, not a `HashMap`: blocks still open when the
    /// turn ends flush in index order, which a randomized iteration order would make
    /// unreproducible.
    blocks: BTreeMap<u32, OpenBlock>,
    /// The turn's counts so far, each field the most recent value reported for it.
    usage: RawUsage,
    /// Held until `message_stop` — `message_delta` reporting a reason is not itself
    /// the end of the stream.
    stop_reason: Option<StopReason>,
    /// Held because the stop reason arrives after the block closes. The next content frame
    /// releases it, belonging to a later block when only the last can have been cut; else
    /// `message_stop` settles it. A stream that ends without either drops it, as it drops a
    /// block still open.
    held: Option<HeldCall>,
    pending: VecDeque<Result<AgentEvent, ProviderError>>,
    ended: bool,
}

impl RawUsage {
    /// Overlay a newer report: each field it carries wins, each field it omits keeps
    /// the value held, since `message_delta` restates the counts cumulatively.
    fn absorb(&mut self, newer: Self) {
        self.input_tokens = newer.input_tokens.or(self.input_tokens);
        self.output_tokens = newer.output_tokens.or(self.output_tokens);
        self.cache_creation_input_tokens = newer
            .cache_creation_input_tokens
            .or(self.cache_creation_input_tokens);
        self.cache_read_input_tokens = newer
            .cache_read_input_tokens
            .or(self.cache_read_input_tokens);
    }

    /// Whether any count was reported; a turn with none emits no
    /// [`AgentEvent::Usage`] rather than one full of zeros.
    fn reported(&self) -> bool {
        *self != Self::default()
    }
}

impl<S> WireState<S> {
    fn push_usage(&mut self) {
        if !self.usage.reported() {
            return;
        }
        let RawUsage {
            input_tokens,
            output_tokens,
            cache_creation_input_tokens,
            cache_read_input_tokens,
        } = mem::take(&mut self.usage);
        self.pending.push_back(Ok(AgentEvent::Usage {
            input_tokens,
            output_tokens,
            cache_write_tokens: cache_creation_input_tokens,
            cache_read_tokens: cache_read_input_tokens,
        }));
    }

    /// Queue every block still open when the turn ended.
    ///
    /// From `message_stop` only, covering a turn that ends properly with a block whose
    /// `content_block_stop` went missing: dropping a tool call would leave
    /// `Stop { reason: ToolUse }` telling the caller to run a tool it never got. The
    /// paths that end without `message_stop` do not flush — a truncated block's JSON
    /// is incomplete, so flushing would put a `MalformedEvent` ahead of the honest
    /// [`ProviderError::StreamEndedUnexpectedly`].
    fn flush_open_blocks(&mut self) {
        for (index, block) in mem::take(&mut self.blocks) {
            self.close(index, block);
        }
    }

    /// Queue what a block that just closed is worth.
    ///
    /// Nothing for an unsigned thinking block: its signature is what makes it replayable, so
    /// passing one on would seed a caller's history with a block the next request is rejected
    /// for. An empty signature counts as none.
    fn close(&mut self, index: u32, block: OpenBlock) {
        match block {
            OpenBlock::ToolUse {
                id,
                name,
                partial_json,
            } => {
                self.release_held();
                let input = tool_input(index, &partial_json);
                self.held = Some(HeldCall { id, name, input });
            }
            OpenBlock::Thinking { text, signature } => {
                if let Some(signature) = signature.filter(|value| !value.is_empty()) {
                    self.pending
                        .push_back(Ok(AgentEvent::ThinkingBlock { text, signature }));
                }
            }
        }
    }

    /// Queue a held call the output limit did not cut: malformed if its input did not parse.
    fn release_held(&mut self) {
        if let Some(HeldCall { id, name, input }) = self.held.take() {
            self.pending
                .push_back(input.map(|input| AgentEvent::ToolCallRequested { id, name, input }));
        }
    }

    /// Settle a held call at `message_stop`, the first point the stop reason is final.
    ///
    /// Cut even where its input parsed or was empty: neither says the model was done with it.
    fn settle_held(&mut self) {
        if self.stop_reason != Some(StopReason::MaxTokens) {
            self.release_held();
        } else if let Some(HeldCall { id, name, .. }) = self.held.take() {
            self.pending
                .push_back(Ok(AgentEvent::ToolCallCut { id, name }));
        }
    }
}

/// A closed `tool_use` block's arguments.
fn tool_input(index: u32, partial_json: &str) -> Result<serde_json::Value, ProviderError> {
    // A tool call taking no arguments sends no `input_json_delta`, or one carrying
    // `""`, so an empty buffer means `{}` and not a parse failure. Reporting it as
    // malformed would leave a `Stop { ToolUse }` the caller cannot answer, and the API
    // rejects the next request for an unanswered `tool_use`.
    if partial_json.trim().is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(partial_json).map_err(|source| ProviderError::MalformedEvent {
        detail: format!("tool_use input for block {index}: {source}"),
    })
}

async fn next_agent_event<S>(
    mut state: WireState<S>,
) -> Option<(Result<AgentEvent, ProviderError>, WireState<S>)>
where
    S: Stream<Item = Result<String, ProviderError>>,
{
    use futures_util::StreamExt;

    loop {
        if let Some(event) = state.pending.pop_front() {
            return Some((event, state));
        }
        if state.ended {
            return None;
        }

        let data = match state.raw.next().await {
            Some(Ok(data)) => data,
            Some(Err(error)) => {
                state.ended = true;
                state.push_usage();
                state.pending.push_back(Err(error));
                continue;
            }
            None => {
                state.ended = true;
                state.push_usage();
                state
                    .pending
                    .push_back(Err(ProviderError::StreamEndedUnexpectedly));
                continue;
            }
        };

        // A CDN or proxy heartbeat, which `sandbx-sse` reports as a frame with an empty
        // payload. Treating `""` as malformed would end a healthy turn the moment an
        // intermediary inserted one.
        if data.trim().is_empty() {
            continue;
        }

        let parsed: RawStreamEvent = match serde_json::from_str(&data) {
            Ok(parsed) => parsed,
            Err(source) => {
                state.ended = true;
                state.pending.push_back(Err(ProviderError::MalformedEvent {
                    detail: format!("unrecognized stream event: {source}"),
                }));
                continue;
            }
        };

        if matches!(
            parsed,
            RawStreamEvent::ContentBlockStart { .. }
                | RawStreamEvent::ContentBlockDelta { .. }
                | RawStreamEvent::ContentBlockStop { .. }
        ) {
            state.release_held();
        }

        match parsed {
            RawStreamEvent::MessageStart { message } => state.usage.absorb(message.usage),
            RawStreamEvent::ContentBlockStart {
                index,
                content_block,
            } => {
                // An unaccumulated start still clears the index: a stream that reuses
                // one without closing it — `tool_use` at 0, then `text` at 0 — would
                // otherwise accumulate the text deltas into the abandoned tool call
                // and emit a `ToolCallRequested` the model never asked for.
                match content_block {
                    RawContentBlockStart::ToolUse { id, name } => {
                        state.blocks.insert(
                            index,
                            OpenBlock::ToolUse {
                                id,
                                name,
                                partial_json: String::new(),
                            },
                        );
                    }
                    RawContentBlockStart::Thinking { thinking } => {
                        state.blocks.insert(
                            index,
                            OpenBlock::Thinking {
                                text: thinking,
                                signature: None,
                            },
                        );
                    }
                    // Whole already, so it is emitted here rather than accumulated.
                    RawContentBlockStart::RedactedThinking { data } => {
                        state.blocks.remove(&index);
                        state
                            .pending
                            .push_back(Ok(AgentEvent::RedactedThinking { data }));
                    }
                    RawContentBlockStart::Text { .. } | RawContentBlockStart::Unknown => {
                        state.blocks.remove(&index);
                    }
                }
            }
            RawStreamEvent::ContentBlockDelta { index, delta } => match delta {
                RawDelta::TextDelta { text } => {
                    state
                        .pending
                        .push_back(Ok(AgentEvent::Text { delta: text }));
                }
                RawDelta::ThinkingDelta { thinking } => {
                    // Emitted for a renderer *and* accumulated for the replay: one
                    // pass, two consumers with different needs.
                    if let Some(OpenBlock::Thinking { text, .. }) = state.blocks.get_mut(&index) {
                        text.push_str(&thinking);
                    }
                    state
                        .pending
                        .push_back(Ok(AgentEvent::Thinking { delta: thinking }));
                }
                RawDelta::SignatureDelta { signature: value } => {
                    if let Some(OpenBlock::Thinking { signature, .. }) =
                        state.blocks.get_mut(&index)
                    {
                        // Appended, not assigned: one frame per block is what the API
                        // sends today, but a signature is kilobytes of base64 arriving
                        // under a `_delta` tag, and keeping only the last fragment of a
                        // split one is a 400 on the next request.
                        signature.get_or_insert_default().push_str(&value);
                    }
                }
                RawDelta::InputJsonDelta { partial_json } => {
                    if let Some(OpenBlock::ToolUse {
                        partial_json: buffered,
                        ..
                    }) = state.blocks.get_mut(&index)
                    {
                        buffered.push_str(&partial_json);
                    }
                }
                RawDelta::Unknown => {}
            },
            RawStreamEvent::ContentBlockStop { index } => {
                if let Some(block) = state.blocks.remove(&index) {
                    state.close(index, block);
                }
            }
            RawStreamEvent::MessageDelta { delta, usage } => {
                // Recorded, not emitted: the counts are cumulative and several of
                // these arrive, so one `Usage` is queued at the end of the turn.
                state.usage.absorb(usage);
                if let Some(reason) = delta.stop_reason {
                    state.stop_reason = Some(stop_reason(&reason));
                }
            }
            RawStreamEvent::MessageStop => {
                state.ended = true;
                state.flush_open_blocks();
                state.settle_held();
                state.push_usage();
                // Always a `Stop`, even when no frame named a reason: the alternative
                // is a stream that runs out, indistinguishable from a truncation.
                state.pending.push_back(Ok(AgentEvent::Stop {
                    reason: state.stop_reason.take().unwrap_or(StopReason::Unspecified),
                }));
            }
            RawStreamEvent::Ping | RawStreamEvent::Unknown => {}
            RawStreamEvent::Error { error } => {
                state.ended = true;
                state.push_usage();
                state.pending.push_back(Err(ProviderError::ApiError {
                    status: None,
                    kind: error.kind,
                    message: error.message,
                }));
            }
        }
    }
}
