use sandbx_tools::{ToolError, ToolOutput};

use super::finished;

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
