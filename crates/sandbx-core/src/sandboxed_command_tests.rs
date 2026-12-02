use super::{drain, record_reports, take};
use std::sync::{Arc, Mutex};
use std::{fmt, io};

/// What `record_reports` makes of a channel, without a helper to write one. The write
/// end is dropped before the read, which is what makes the read terminate.
fn reported(channel: &str) -> Option<crate::HelperRefusal> {
    // A mint of its own: these assert on the refusal `record_reports` returns rather
    // than on the records it emits.
    read_channel(channel, &crate::SpawnId::next(), None).refused
}

/// `record_reports` over a crafted channel, with whatever it emitted.
///
/// Here rather than against a real helper because **whether a run degrades is the
/// host's answer**: a kernel that drops the bounding set cleanly emits no `degraded` at
/// all, so `audit_channel.rs`'s real-helper tests cannot reach this path on most
/// machines and a regression in it would go unmeasured.
fn read_channel(channel: &str, spawn: &crate::SpawnId, session: Option<&str>) -> Reported {
    use std::io::Write;
    use tracing_subscriber::layer::SubscriberExt;

    let (read, mut write) = io::pipe().expect("a pipe for the channel");
    write.write_all(channel.as_bytes()).expect("the channel");
    drop(write);

    let sink = Captured::default();
    let subscriber = tracing_subscriber::registry().with(sink.clone());
    let refused =
        tracing::subscriber::with_default(subscriber, || record_reports(read, spawn, session));

    Reported {
        refused,
        lines: sink.0.lock().unwrap().clone(),
    }
}

/// What [`read_channel`] got back: the refusal reported, and the records emitted.
struct Reported {
    refused: Option<crate::HelperRefusal>,
    lines: Vec<String>,
}

/// Collects audit records as `field=value ` text, emitted on the calling thread so a
/// thread-local subscriber sees them.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Captured {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != crate::AUDIT_TARGET {
            return;
        }
        let mut visitor = Collect(String::new());
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }
}

struct Collect(String);

impl tracing::field::Visit for Collect {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push_str(&format!("{}={value} ", field.name()));
    }
}

/// The id `record_reports` puts on a degradation is the run it weakened;
/// `AuditEvent::Degraded`'s `spawn` has why position cannot stand in for it.
#[test]
fn a_degradation_names_the_run_that_weakened() {
    let run = crate::SpawnId::next();
    let Reported { refused, lines } = read_channel(
        "capability_bounding_set\tleft as inherited\n",
        &run,
        Some("abc123"),
    );

    assert_eq!(refused, None, "a degradation is not a refusal");
    assert_eq!(lines.len(), 1, "one degradation, one record: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("decision=degraded"), "got: {line}");
    assert!(
        line.contains(&format!("spawn={} ", run.as_str())),
        "the degradation named another run than the one it weakened: {line}"
    );
    assert!(
        line.contains("session=abc123 "),
        "the degradation did not reach the transcript its run is stored in: {line}"
    );
}

/// The anti-vacuity half of the case above: a channel with nothing on it emits nothing,
/// so the assertions there are about a record the channel produced.
#[test]
fn an_empty_channel_emits_no_degradation() {
    let Reported { refused, lines } = read_channel("", &crate::SpawnId::next(), None);

    assert_eq!(refused, None, "an empty channel refused the run");
    assert!(lines.is_empty(), "got: {lines:?}");
}

#[test]
fn a_refusal_on_the_channel_becomes_the_runs_reason() {
    assert_eq!(
        reported("process_hardening\t\n"),
        Some(crate::HelperRefusal::ProcessHardening),
        "a stage that refused did not name its reason"
    );
}

#[test]
fn a_degradation_alone_is_not_a_refusal() {
    assert_eq!(
        reported("capability_bounding_set\tleft as inherited\n"),
        None,
        "a degraded run was reported as one that never started"
    );
}

#[test]
fn an_unknown_reason_does_not_reach_the_trail() {
    assert_eq!(
        reported("not_a_refusal\t\n"),
        None,
        "the channel named a reason sandbx does not define"
    );
}

/// A flood is held to the cap and still read to EOF: the writer only finishes because the
/// reader kept draining a pipe whose buffer is a fraction of what was written (#540).
#[test]
fn a_capped_drain_keeps_the_cap_and_reads_to_the_end() {
    use std::io::Write;

    let (reader, mut writer) = io::pipe().expect("a pipe");
    let flood = std::thread::spawn(move || writer.write_all(&[b'x'; 1 << 20]));

    let drained = drain(Some(reader), 1000);

    flood
        .join()
        .expect("the writer does not panic")
        .expect("the reader drained every byte");
    drained.reader.join().expect("the reader does not panic");
    assert_eq!(take(&drained.buffer).len(), 1000);
}
