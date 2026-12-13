use std::fmt;
use std::time::Duration;

use sandbx_compact::PromptUsage;
use sandbx_prompt::RequestMessage;
use sandbx_provider::ProviderError;

/// A turn that did not finish, and what it had settled before it failed.
///
/// The settled rounds come back because their calls may have run: a `write` landed, a `bash`
/// ran, and a caller that stored nothing would resume as if neither had (#548).
#[derive(Debug)]
pub struct TurnFailure {
    /// Why the turn did not finish.
    pub error: TurnError,

    /// Every round whose calls were all answered, oldest first, reasoning dropped as in
    /// [`TurnOutcome::messages`](crate::TurnOutcome::messages).
    ///
    /// Empty, or ending on a user turn of results: the round the failure landed in is kept
    /// only when it got as far as answering its calls, a panicking one answered as an error.
    /// So it is as legal to send again as a
    /// [`TurnStop::RoundLimit`](crate::TurnStop::RoundLimit) transcript.
    pub messages: Vec<RequestMessage>,

    /// What the last request that finished streaming reported, as
    /// [`TurnOutcome::usage`](crate::TurnOutcome::usage).
    pub usage: Option<PromptUsage>,

    /// How many history messages that request left out, the carried floor before one did.
    /// Paired with [`usage`](Self::usage), so the two describe one request.
    pub withheld: usize,
}

impl fmt::Display for TurnFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for TurnFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Why a turn did not finish.
///
/// A tool that fails is not an error here: a refused or malformed call goes back to the model
/// as a `tool_result` marked `is_error`, the turn still healthy. Only a turn-ending failure
/// reaches this type, carried by [`TurnFailure`] beside the rounds it settled.
#[derive(Debug)]
pub enum TurnError {
    /// The provider failed, either before the stream opened or partway through it.
    ///
    /// Carried rather than flattened, so a caller can match the variant, e.g. a 429's wait.
    Provider(ProviderError),

    /// The stream ended without ever reporting that the turn was over.
    ///
    /// A wire-format or test-double fault: a real provider always ends with `AgentEvent::Stop`
    /// or an `Err`, never silence — which a caller could not tell from a truncated turn.
    StreamEndedWithoutStop,

    /// The model stopped producing content while a tool call was still unanswered.
    ///
    /// The transcript ends in a `tool_result` the model never answered, so it is not an
    /// answer; the empty round is dropped and the ones before it kept. Unlike an empty
    /// *first* round, where nothing is unanswered, so that comes back as an empty turn.
    EndedMidToolUse,

    /// One round outran its streaming bound and the turn was abandoned.
    ///
    /// Distinct from [`Provider`](Self::Provider): the stream was healthy, so a retry may
    /// well succeed.
    TimedOut {
        /// The bound it exceeded.
        after: Duration,
    },

    /// A tool's blocking task did not return a result.
    ///
    /// Almost always a panic in the tool, though a runtime shut down mid-flight looks the
    /// same; typed rather than resumed, so it names the tool instead of taking down the
    /// task that owns the turn. Its round is kept, the call answered as failed, read-only
    /// calls already running beside it with their results, and none not yet started run.
    ToolPanicked {
        /// The tool that was running.
        name: String,
    },
}

impl fmt::Display for TurnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(error) => write!(f, "provider failed: {error}"),
            Self::StreamEndedWithoutStop => {
                write!(f, "the turn's event stream ended without a stop event")
            }
            Self::EndedMidToolUse => {
                f.write_str("the turn ended with a tool result the model never answered")
            }
            Self::TimedOut { after } => {
                write!(f, "a round did not finish streaming within {after:?}")
            }
            Self::ToolPanicked { name } => write!(f, "the {name} tool panicked"),
        }
    }
}

impl std::error::Error for TurnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            Self::StreamEndedWithoutStop
            | Self::EndedMidToolUse
            | Self::TimedOut { .. }
            | Self::ToolPanicked { .. } => None,
        }
    }
}
