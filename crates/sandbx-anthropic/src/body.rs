//! A [`Prompt`] in the shape `POST /v1/messages` wants.
//!
//! Every wire field name, every omission rule and the `stream` constant live here
//! and nowhere else — this module is the whole of what [`sandbx_prompt`] refuses to
//! know. Hand-written rather than derived, because several rules are conditional and
//! `serde`'s attributes cannot express them.
//!
//! Every impl below is on a local wrapper because the orphan rule requires it, the
//! types being another crate's — not because a wrapper reads better. [`Body`] is
//! `pub(super)` and the rest private, which keeps the wrappers inside `anthropic.rs` even
//! if the types ever move back into one crate.

use sandbx_prompt::{
    ContentBlock, Prompt, RequestMessage, Role, Thinking, ToolChoice, ToolDefinition,
};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

pub(super) struct Body<'a>(pub(super) &'a Prompt);

impl Serialize for Body<'_> {
    /// The destructuring `let` makes a field added to [`Prompt`] later fail to
    /// compile until it is written out here.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Prompt {
            model,
            max_output_tokens,
            system,
            messages,
            tools,
            tool_choice,
            thinking,
        } = self.0;

        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("model", model)?;
        map.serialize_entry("max_tokens", max_output_tokens)?;
        // Omitted, not `null`: the API rejects a null `system`, and an empty `tools`
        // alongside replayed `tool_use` blocks.
        if let Some(system) = system {
            map.serialize_entry("system", system)?;
        }
        map.serialize_entry(
            "messages",
            &Seq {
                items: messages,
                shape: MessageBody,
            },
        )?;
        if !tools.is_empty() {
            map.serialize_entry(
                "tools",
                &Seq {
                    items: tools,
                    shape: ToolBody,
                },
            )?;
        }
        // Only alongside `tools`: the API rejects a choice over tools that were not
        // defined, so an empty list with a choice set is a request it refuses.
        if let Some(tool_choice) = tool_choice.filter(|_| !tools.is_empty()) {
            map.serialize_entry("tool_choice", &ToolChoiceBody(tool_choice))?;
        }
        if let Some(thinking) = thinking {
            map.serialize_entry("thinking", &ThinkingBody(*thinking))?;
        }
        // Not a `Prompt` field: this client has no non-streaming path.
        map.serialize_entry("stream", &true)?;
        map.end()
    }
}

/// A slice, each element serialized through the wire shape `W`.
struct Seq<'a, T, W> {
    items: &'a [T],
    shape: fn(&'a T) -> W,
}

impl<'a, T, W: Serialize> Serialize for Seq<'a, T, W> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.items.iter().map(self.shape))
    }
}

struct MessageBody<'a>(&'a RequestMessage);

impl Serialize for MessageBody<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let RequestMessage { role, content } = self.0;
        let role = match role {
            Role::User => "user",
            Role::Assistant => "assistant",
        };

        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("role", role)?;
        map.serialize_entry(
            "content",
            &Seq {
                items: content,
                shape: BlockBody,
            },
        )?;
        map.end()
    }
}

struct BlockBody<'a>(&'a ContentBlock);

impl Serialize for BlockBody<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        match self.0 {
            ContentBlock::Text { text } => {
                map.serialize_entry("type", "text")?;
                map.serialize_entry("text", text)?;
            }
            ContentBlock::Thinking { text, signature } => {
                map.serialize_entry("type", "thinking")?;
                // The text's wire name is `thinking`, not `text`, and the signature
                // is not optional: the API rejects a thinking block missing either.
                map.serialize_entry("thinking", text)?;
                map.serialize_entry("signature", signature)?;
            }
            ContentBlock::RedactedThinking { data } => {
                map.serialize_entry("type", "redacted_thinking")?;
                map.serialize_entry("data", data)?;
            }
            ContentBlock::ToolUse { id, name, input } => {
                map.serialize_entry("type", "tool_use")?;
                map.serialize_entry("id", id)?;
                map.serialize_entry("name", name)?;
                map.serialize_entry("input", input)?;
            }
            ContentBlock::ToolResult {
                tool_use_id,
                content,
                is_error,
            } => {
                map.serialize_entry("type", "tool_result")?;
                map.serialize_entry("tool_use_id", tool_use_id)?;
                map.serialize_entry("content", content)?;
                if let Some(is_error) = is_error {
                    map.serialize_entry("is_error", is_error)?;
                }
            }
        }
        map.end()
    }
}

struct ToolBody<'a>(&'a ToolDefinition);

impl Serialize for ToolBody<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ToolDefinition {
            name,
            description,
            schema,
        } = self.0;

        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("name", name)?;
        map.serialize_entry("description", description)?;
        map.serialize_entry("input_schema", schema)?;
        map.end()
    }
}

struct ToolChoiceBody(ToolChoice);

impl Serialize for ToolChoiceBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let kind = match self.0 {
            ToolChoice::None => "none",
        };

        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("type", kind)?;
        map.end()
    }
}

struct ThinkingBody(Thinking);

impl Serialize for ThinkingBody {
    /// `type: "adaptive"`, never the `enabled`/`budget_tokens` form: that one is
    /// deprecated on Claude 4.6 and a 400 on 4.7 and every Claude 5 model.
    ///
    /// `display` governs only whether the summary text comes back. Blocks are billed
    /// and replayed the same either way, so the replay path does not depend on this.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let display = match self.0 {
            Thinking::Visible => "summarized",
        };

        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("type", "adaptive")?;
        map.serialize_entry("display", display)?;
        map.end()
    }
}

#[cfg(test)]
#[path = "body_tests.rs"]
mod tests;
