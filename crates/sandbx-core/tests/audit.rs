//! Public contract of audit emission.
//!
//! The trail answers "what did the agent do to my machine", so it is a product
//! feature rather than debug output: events must be emitted at a level that is on
//! by default and carry enough to reconstruct a decision.

use std::collections::HashSet;
use std::fs::Permissions;
use std::os::unix::fs as unix_fs;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{fmt, fs, io};

use sandbx_core::{
    AUDIT_TARGET, Access, AuditEvent, FsGuard, Pinning, SandboxError, SandboxPolicy,
    SandboxedCommand, SpawnId,
};
use tracing::subscriber::with_default;
use tracing_subscriber::layer::SubscriberExt;

/// `path`, pinned to the object it names — the shape every grant takes (#212).
fn vetted(path: impl AsRef<Path>) -> sandbx_core::VettedPath {
    sandbx_core::VettedPath::vet(path).expect("an existing path to pin the grant to")
}

/// Collects audit events so a test can assert on what was recorded.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<String>>>);

impl Captured {
    fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .expect("the sink is held only to copy or push")
            .clone()
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Captured {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != AUDIT_TARGET {
            return;
        }
        let mut visitor = Collect(String::new());
        event.record(&mut visitor);
        self.0
            .lock()
            .expect("the sink is held only to copy or push")
            .push(visitor.0);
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

/// A `wait(2)` status with no process to spawn: the exit code sits in the byte above
/// the signal bits.
fn status(raw: i32) -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;

    ExitStatus::from_raw(raw)
}

fn capture(f: impl FnOnce()) -> Vec<String> {
    let sink = Captured::default();
    let subscriber = tracing_subscriber::registry().with(sink.clone());
    with_default(subscriber, f);
    sink.lines()
}

/// The `reason=` field of one refusal, to the end of the line: `AuditEvent::Denied` emits it
/// last, so two lines with different subjects can still be compared on this one field.
fn reason(line: &str) -> &str {
    line.split_once("reason=")
        .map(|(_, reason)| reason.trim())
        .unwrap_or_else(|| panic!("no reason was recorded: {line}"))
}

/// The `spawn=` of one record. This harness writes a `&str` field unquoted, so the id runs
/// to the next space.
fn spawn_id(line: &str) -> &str {
    let after = line
        .split_once("spawn=")
        .unwrap_or_else(|| panic!("no spawn id was recorded: {line}"))
        .1;

    after
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("the spawn id is empty: {line}"))
}

#[test]
fn records_an_allowed_execution() {
    let lines = capture(|| {
        AuditEvent::allowed("bash", None, "/bin/ls").emit();
    });

    assert_eq!(lines.len(), 1, "expected exactly one audit event");
    let line = &lines[0];
    assert!(line.contains("decision=allowed"), "got: {line}");
    assert!(line.contains("tool=bash"), "got: {line}");
    assert!(line.contains("subject=/bin/ls"), "got: {line}");
}

#[test]
fn records_a_refusal_with_its_reason() {
    let lines = capture(|| {
        AuditEvent::denied("read", None, "/etc/shadow", "outside every readable root").emit();
    });

    let line = &lines[0];
    assert!(line.contains("decision=denied"), "got: {line}");
    assert!(line.contains("outside every readable root"), "got: {line}");
}

/// `denied` would name a refusal nothing made, and a model guessing filenames inside a
/// grant leaves nothing else on the trail.
#[test]
fn an_in_grant_miss_records_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));
    let missing = root.path().join("absent.txt");

    let lines = capture(|| {
        let _ = guard.check_read(&missing);
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("decision=absent"), "got: {line}");
    assert!(line.contains("tool=read"), "got: {line}");
    assert!(line.contains(&missing.display().to_string()), "got: {line}");
    assert!(!line.contains("reason"), "absence explains nothing: {line}");
}

/// Outside every root, that a path does not exist is exactly the fact withheld.
#[test]
fn a_miss_outside_every_root_is_not_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    // Not named "absent": the subject is the path, and a substring assertion on the
    // decision must not be satisfiable by the filename.
    let lines = capture(|| {
        let _ = guard.check_read(&elsewhere.path().join("nope.txt"));
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=denied"), "got: {}", lines[0]);
    assert!(!lines[0].contains("decision=absent"), "got: {}", lines[0]);
}

/// In-grant by its spelling, out of grant by where it points: `absent` here would read as
/// "this host path does not exist" for whatever target the agent chose.
#[cfg(unix)]
#[test]
fn an_absence_behind_a_symlink_is_not_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let probe = root.path().join("probe");
    unix_fs::symlink(elsewhere.path().join("gone.txt"), &probe).unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    let lines = capture(|| {
        let _ = guard.check_read(&probe);
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=denied"), "got: {}", lines[0]);
    assert!(!lines[0].contains("decision=absent"), "got: {}", lines[0]);
}

/// `decision=` records the access, and a check is not one (#182).
#[test]
fn a_check_that_opens_nothing_records_nothing() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("present.txt");
    fs::write(&file, b"x").unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    let lines = capture(|| {
        guard.check_read(&file).unwrap();
    });

    assert!(lines.is_empty(), "got: {lines:?}");
}

#[test]
fn an_opened_file_records_the_access() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("present.txt");
    fs::write(&file, b"x").unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    let lines = capture(|| {
        guard.open_read(&file).unwrap();
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=allowed"), "got: {}", lines[0]);
    assert!(lines[0].contains("tool=read"), "got: {}", lines[0]);
}

/// EISDIR stands in for the class, a check-to-open swap not being raceable here. The
/// reason must not say the path would not resolve: it had, and the policy had allowed it.
#[test]
fn an_access_that_fails_after_the_check_is_a_refusal() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("not-a-file");
    fs::create_dir(&dir).unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_write(vetted(root.path())));

    let lines = capture(|| {
        let _ = guard.open_write(&dir);
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=denied"), "got: {}", lines[0]);
    assert!(
        lines[0].contains("access did not complete"),
        "got: {}",
        lines[0]
    );
}

/// The open succeeds and only the type refuses, so an `allowed` recorded at the open would
/// claim an access that never happened. A device, not a FIFO: the capture is on this
/// thread, which a blocking open would hang.
#[test]
fn a_device_open_records_one_refusal() {
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted("/dev/zero")));

    let lines = capture(|| {
        let _ = guard.open_read(Path::new("/dev/zero"));
    });

    assert_eq!(lines.len(), 1, "one access, one record: {lines:?}");
    assert!(
        lines[0].contains("decision=denied"),
        "a refused type is not an allowed read: {}",
        lines[0]
    );
    assert_eq!(
        reason(&lines[0]),
        "not a regular file",
        "the reason an operator filters type refusals by"
    );
}

/// A record per entry would name thousands of files the walk only listed.
#[test]
fn a_walk_records_one_access() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a.txt"), b"x").unwrap();
    fs::create_dir(root.path().join("sub")).unwrap();
    fs::write(root.path().join("sub").join("b.txt"), b"x").unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    let lines = capture(|| {
        guard.walk_readable(root.path(), 100).unwrap();
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=allowed"), "got: {}", lines[0]);
    assert!(
        lines[0].contains(&root.path().display().to_string()),
        "got: {}",
        lines[0]
    );
}

#[test]
fn a_listed_directory_records_the_access() {
    let root = tempfile::tempdir().unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    let lines = capture(|| {
        guard.read_dir(root.path()).unwrap().unwrap();
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=allowed"), "got: {}", lines[0]);
}

/// ENOTDIR here is the leaf being a regular file, which `check_read` just resolved, so
/// `absent` would name a path demonstrably there. Still an attempt, so still recorded.
#[test]
fn listing_a_regular_file_is_not_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("not-a-dir.txt");
    fs::write(&file, b"x").unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));

    let lines = capture(|| {
        let _ = guard.read_dir(&file);
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=denied"), "got: {}", lines[0]);
}

/// Silence would be an access attempt with no record, and `absent` a lie — it is there.
#[test]
fn a_listing_the_host_refuses_records_a_refusal() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let locked = root.path().join("locked");
    fs::create_dir(&locked).unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(root.path())));
    fs::set_permissions(&locked, Permissions::from_mode(0o000)).unwrap();

    let lines = capture(|| {
        let _ = guard.read_dir(&locked);
    });

    fs::set_permissions(&locked, Permissions::from_mode(0o700)).unwrap();

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=denied"), "got: {}", lines[0]);
    assert!(
        lines[0].contains("access did not complete"),
        "got: {}",
        lines[0]
    );
}

#[test]
fn an_absent_write_parent_records_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_write(vetted(root.path())));

    let lines = capture(|| {
        let _ = guard.check_write(&root.path().join("nodir").join("out.txt"));
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=absent"), "got: {}", lines[0]);
    assert!(lines[0].contains("tool=write"), "got: {}", lines[0]);
}

/// `Denied` carries a reason because "denied" alone is not actionable; `Absent` has
/// none to carry, and `tracing` would otherwise vary the event's field set.
#[test]
fn records_an_absence_without_a_reason() {
    let lines = capture(|| {
        AuditEvent::absent("read", None, "/srv/nope").emit();
    });

    let line = &lines[0];
    assert!(line.contains("decision=absent"), "got: {line}");
    assert!(line.contains("subject=/srv/nope"), "got: {line}");
    assert!(!line.contains("reason"), "got: {line}");
}

/// The one `check_write` refusal that emitted nothing, where every sibling did (#183).
#[test]
fn a_path_naming_no_file_records_its_refusal() {
    let root = tempfile::tempdir().unwrap();
    let guard = FsGuard::new(&SandboxPolicy::default().allow_write(vetted(root.path())));

    // The tail needs an absent parent: a bare `..` canonicalizes and never reaches
    // the branch, so the obvious fixture passes whether the fix is there or not.
    let lines = capture(|| {
        let _ = guard.check_write(&root.path().join("nodir").join(".."));
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(lines[0].contains("decision=denied"), "got: {}", lines[0]);
    assert!(
        lines[0].contains("path names no file to write"),
        "got: {}",
        lines[0]
    );
}

/// A moved root and a path outside every root are both `decision=denied`, so the reason is all
/// an operator counting substitutions has, and it has to agree with the caller's (#212).
#[test]
fn a_moved_root_records_the_reason_it_returns() {
    let work = tempfile::tempdir().unwrap();
    let granted = work.path().join("granted");
    let other = work.path().join("other");
    fs::create_dir(&granted).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(granted.join("notes.txt"), b"hello").unwrap();

    let guard = FsGuard::new(&SandboxPolicy::default().allow_read(vetted(&granted)));
    fs::remove_dir_all(&granted).unwrap();
    fs::rename(&other, &granted).unwrap();

    let mut error = None;
    let lines = capture(|| error = guard.check_read(&granted.join("notes.txt")).err());
    let error = error.expect("a refused read of a substituted root");

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("decision=denied"), "got: {line}");
    assert!(line.contains("tool=read"), "got: {line}");
    assert_eq!(
        error.label(),
        "root_replaced",
        "the caller was told {error}"
    );
    assert!(
        !line.contains(Access::Read.outside()),
        "the trail read as out of bounds while the caller was told the root moved: {line}"
    );
}

/// The walk is the one refusal with no caller to tell, so the trail is the whole report: a link
/// into a moved root recorded as out of bounds hides the substitution (#212).
#[test]
fn a_link_into_a_moved_root_records_the_swap() {
    let work = tempfile::tempdir().unwrap();
    let walked = work.path().join("walked");
    let linked = work.path().join("linked");
    let other = work.path().join("other");
    fs::create_dir(&walked).unwrap();
    fs::create_dir(&linked).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(linked.join("target.txt"), b"hello").unwrap();
    // The substitute holds the name too, or the link dangles after the swap and the walk
    // drops it for being unresolvable — a refusal for the wrong reason to be asserting on.
    fs::write(other.join("target.txt"), b"planted").unwrap();
    unix_fs::symlink(linked.join("target.txt"), walked.join("link")).unwrap();

    let guard = FsGuard::new(
        &SandboxPolicy::default()
            .allow_read(vetted(&walked))
            .allow_read(vetted(&linked)),
    );
    // The root the link leads into, not the one being walked: the walk's own root still
    // confirms, so the entry is refused for where it resolves to.
    fs::remove_dir_all(&linked).unwrap();
    fs::rename(&other, &linked).unwrap();

    let mut walk = None;
    let lines = capture(|| walk = guard.walk_readable(&walked, 16).ok());
    let walk = walk.expect("the walked root itself still confirms");

    assert!(walk.files.is_empty(), "got: {:?}", walk.files);
    let refused = lines
        .iter()
        .find(|line| line.contains("decision=denied"))
        .unwrap_or_else(|| panic!("no refusal was recorded: {lines:?}"));

    // Against the record a direct read of the same moved root writes, the reason being a
    // private const: asserting only that it is not `outside` would pass on any other reason.
    let mut direct = None;
    let expected = capture(|| direct = guard.check_read(&linked.join("target.txt")).err());
    assert_eq!(
        direct
            .expect("a refused read of the substituted root")
            .label(),
        "root_replaced",
        "the sibling read this is measured against refused for another reason"
    );
    assert_eq!(expected.len(), 1, "got: {expected:?}");
    assert_eq!(
        reason(refused),
        reason(&expected[0]),
        "the walk and a direct read refuse the same substitution differently: \
         {refused} against {}",
        expected[0]
    );
}

/// Audit that only appears under `RUST_LOG=debug` is off for everyone who did
/// not opt in.
#[test]
fn is_emitted_at_info_not_debug() {
    let lines = capture(|| {
        AuditEvent::allowed("bash", None, "/bin/ls").emit();
    });
    assert_eq!(lines.len(), 1);

    let sink = Captured::default();
    let subscriber = tracing_subscriber::registry()
        .with(sink.clone())
        .with(tracing::level_filters::LevelFilter::INFO);
    with_default(subscriber, || {
        AuditEvent::allowed("bash", None, "/bin/ls").emit();
    });

    assert_eq!(
        sink.lines().len(),
        1,
        "audit event was filtered out at INFO; it must not be a debug-level event"
    );
}

#[test]
fn records_the_policy_shape_of_a_spawn() {
    let policy = SandboxPolicy::default()
        .allow_read(vetted("/usr"))
        .allow_write(vetted("/tmp"))
        .allow_read_execute(vetted("/bin"))
        .allow_unix_sockets()
        .allow_env("PATH")
        .allow_env("HOME");

    let lines = capture(|| {
        AuditEvent::spawned(
            "/bin/cat",
            "",
            &SpawnId::next(),
            None,
            &policy,
            Pinning::Unpinned,
        )
        .emit();
    });

    let line = &lines[0];
    assert!(line.contains("readable=1"), "got: {line}");
    assert!(line.contains("writable=1"), "got: {line}");
    assert!(line.contains("executable=1"), "got: {line}");
    assert!(line.contains("network=denied"), "got: {line}");
    assert!(line.contains("network_ports=0"), "got: {line}");
    assert!(line.contains("unix_sockets=true"), "got: {line}");
    assert!(line.contains("env=2"), "got: {line}");
    assert!(line.contains("dns_over_tcp=false"), "got: {line}");
    assert!(line.contains("dns_names=0"), "got: {line}");
    assert!(line.contains("pinned=false"), "got: {line}");
}

/// The count, not the names: an internal host name is infrastructure the trail has no reason
/// to carry, and it is the length of the allowlist rather than how many of them resolved.
#[test]
fn records_how_many_names_may_resolve_not_which() {
    let policy = SandboxPolicy::default()
        .allow_dns("vault.internal.example")
        .allow_dns("api.example.com");

    let lines = capture(|| {
        AuditEvent::spawned(
            "/bin/cat",
            "",
            &SpawnId::next(),
            None,
            &policy,
            Pinning::Unpinned,
        )
        .emit();
    });

    let line = &lines[0];
    assert!(line.contains("dns_names=2"), "got: {line}");
    assert!(!line.contains("vault.internal.example"), "got: {line}");
}

/// A matching pin leaves no other mark: the run succeeds exactly as an unpinned one does.
#[test]
fn records_whether_the_entry_point_was_pinned() {
    for (pin, recorded) in [
        (Pinning::Unpinned, "pinned=false"),
        (Pinning::Pinned, "pinned=true"),
    ] {
        let lines = capture(|| {
            AuditEvent::spawned(
                "/bin/cat",
                "",
                &SpawnId::next(),
                None,
                &SandboxPolicy::default(),
                pin,
            )
            .emit();
        });

        let line = &lines[0];
        assert!(line.contains(recorded), "got: {line}");
    }
}

/// The digest is no secret — it is in `/proc/self/cmdline` — but a boolean keeps every
/// record the same width.
#[test]
fn records_that_a_run_was_pinned_and_not_which_digest() {
    let lines = capture(|| {
        AuditEvent::spawned(
            "/bin/cat",
            "",
            &SpawnId::next(),
            None,
            &SandboxPolicy::default(),
            Pinning::Pinned,
        )
        .emit();
    });

    let line = &lines[0];
    assert!(line.contains("pinned=true"), "got: {line}");
    assert!(
        !line.contains("sha256") && !line.contains("digest"),
        "the record named a digest: {line}"
    );
}

/// Without this field the trail would under-report the environment: `env` does not count
/// an imposed variable.
#[test]
fn records_whether_a_spawn_set_the_resolver_hint() {
    for (policy, recorded) in [
        (SandboxPolicy::default(), "dns_over_tcp=false"),
        (
            SandboxPolicy::default().hint_dns_over_tcp(),
            "dns_over_tcp=true",
        ),
    ] {
        let lines = capture(|| {
            AuditEvent::spawned(
                "/bin/cat",
                "",
                &SpawnId::next(),
                None,
                &policy,
                Pinning::Unpinned,
            )
            .emit();
        });

        let line = &lines[0];
        assert!(line.contains(recorded), "got: {line}");
    }
}

/// `env` is the length of the allowlist, so counting an imposed variable there would
/// report a name the operator never passed.
#[test]
fn the_hint_is_not_counted_as_an_allowlisted_name() {
    let policy = SandboxPolicy::default()
        .allow_env("PATH")
        .hint_dns_over_tcp();

    let lines = capture(|| {
        AuditEvent::spawned(
            "/bin/cat",
            "",
            &SpawnId::next(),
            None,
            &policy,
            Pinning::Unpinned,
        )
        .emit();
    });

    let line = &lines[0];
    assert!(line.contains("env=1"), "got: {line}");
    assert!(!line.contains("RES_OPTIONS"), "got: {line}");
}

/// A trail that collapsed `any` and `ports` into one label could not say whether a spawn
/// was allowlisted.
#[test]
fn records_which_shape_of_network_grant_a_spawn_had() {
    for (policy, network, count) in [
        (SandboxPolicy::default(), "denied", 0),
        (SandboxPolicy::default().allow_network(), "any", 0),
        (
            SandboxPolicy::default()
                .allow_network_port(443)
                .allow_network_port(80),
            "ports",
            2,
        ),
    ] {
        let lines = capture(|| {
            AuditEvent::spawned(
                "/bin/cat",
                "",
                &SpawnId::next(),
                None,
                &policy,
                Pinning::Unpinned,
            )
            .emit();
        });

        let line = &lines[0];
        assert!(line.contains(&format!("network={network} ")), "got: {line}");
        assert!(
            line.contains(&format!("network_ports={count} ")),
            "got: {line}"
        );
    }
}

/// A name on the trail is one edit away from the value beside it; the count is
/// enough.
#[test]
fn records_how_many_variables_passed_not_which() {
    let policy = SandboxPolicy::default().allow_env("AWS_SECRET_ACCESS_KEY");

    let lines = capture(|| {
        AuditEvent::spawned(
            "/bin/cat",
            "",
            &SpawnId::next(),
            None,
            &policy,
            Pinning::Unpinned,
        )
        .emit();
    });

    let line = &lines[0];
    assert!(line.contains("env=1"), "got: {line}");
    assert!(!line.contains("AWS_SECRET_ACCESS_KEY"), "got: {line}");
}

#[test]
fn records_a_degraded_hardening_step() {
    let run = SpawnId::next();
    let lines = capture(|| {
        AuditEvent::degraded(
            "userns_identity_map",
            Some(&run),
            None,
            "permission denied, running as nobody",
        )
        .emit();
    });

    assert_eq!(lines.len(), 1, "expected exactly one audit event");
    let line = &lines[0];
    assert!(line.contains("decision=degraded"), "got: {line}");
    assert!(
        line.contains("mechanism=userns_identity_map"),
        "got: {line}"
    );
    assert!(line.contains("running as nobody"), "got: {line}");
    // A degradation falls between a spawn and its outcome, so naming the run is what keeps
    // the middle of the sequence from being attributed by position (#249).
    assert_eq!(
        spawn_id(line),
        run.as_str(),
        "the degradation names another run than the one it weakened: {line}"
    );
}

/// A policy whose granted root has been swapped for another directory, so building a guard
/// over it reports `rooted_access`. The root is `work`-relative, which keeps the swap and
/// the grant in one scratch tree.
fn substituted_root(work: &Path) -> SandboxPolicy {
    let granted = work.join("granted");
    let other = work.join("other");
    fs::create_dir(&granted).expect("the granted directory");
    fs::create_dir(&other).expect("the substitute directory");

    let policy = SandboxPolicy::default().allow_read(vetted(&granted));
    fs::remove_dir_all(&granted).expect("the granted directory goes");
    fs::rename(&other, &granted).expect("the substitute takes its name");

    policy
}

/// `rooted_access` is the one `degraded` with no run to name: the guard is built before
/// anything is spawned, and what it weakens is every access for the session rather than
/// one spawn.
#[test]
fn a_degradation_outside_a_run_records_the_absence() {
    let work = tempfile::tempdir().unwrap();
    let policy = substituted_root(work.path());

    let lines = capture(|| {
        let _ = FsGuard::new(&policy);
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(
        lines[0].contains("mechanism=rooted_access"),
        "got: {}",
        lines[0]
    );
    assert_eq!(
        spawn_id(&lines[0]),
        "-",
        "a step belonging to no run named one: {}",
        lines[0]
    );
}

/// The session it *does* have, which by the case above is the whole of what it weakens — so
/// a record disclaiming one is the most misleading shape this could take. The guard reports
/// while it is built, which is why naming the session is a constructor's job (#249).
#[test]
fn a_degradation_outside_a_run_still_names_the_session() {
    let work = tempfile::tempdir().unwrap();
    let policy = substituted_root(work.path());

    let lines = capture(|| {
        let _ = FsGuard::for_session(&policy, "abc123");
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    assert!(
        lines[0].contains("mechanism=rooted_access"),
        "got: {}",
        lines[0]
    );
    assert!(
        lines[0].contains("session=abc123 "),
        "the weakened session is the one thing this record is about: {}",
        lines[0]
    );
    // Still no run: a session is not a spawn, and the sentinel has to survive the other
    // field being filled in.
    assert_eq!(
        spawn_id(&lines[0]),
        "-",
        "a step belonging to no run named one: {}",
        lines[0]
    );
}

#[test]
fn records_the_code_a_command_exited_with() {
    for code in [0, 42] {
        let lines = capture(|| {
            AuditEvent::exited("/bin/true", &SpawnId::next(), None, &status(code << 8)).emit();
        });

        assert_eq!(lines.len(), 1, "expected exactly one audit event");
        let line = &lines[0];
        assert!(line.contains("decision=exited"), "got: {line}");
        assert!(line.contains(&format!("code={code} ")), "got: {line}");
    }
}

/// The number on the trail is the number `sandbx` exits with, so a command seccomp shot
/// reads as a death rather than as a success.
#[test]
fn records_a_signal_death_the_way_a_shell_does() {
    let lines = capture(|| {
        AuditEvent::exited("/bin/sh", &SpawnId::next(), None, &status(libc::SIGKILL)).emit();
    });

    let line = &lines[0];
    assert!(line.contains("decision=exited"), "got: {line}");
    assert!(
        line.contains(&format!("code={} ", 128 + libc::SIGKILL)),
        "got: {line}"
    );
}

/// A killed run has no status of its own, and `exited code=137` would claim the command
/// chose that fate.
#[test]
fn records_a_timeout_as_a_failed_run() {
    let killed = SandboxError::TimedOut {
        after: Duration::from_secs(1),
    };

    let lines = capture(|| {
        AuditEvent::failed("/bin/sh", &SpawnId::next(), None, killed.label()).emit();
    });

    let line = &lines[0];
    assert!(line.contains("decision=failed"), "got: {line}");
    assert!(line.contains("reason=timeout"), "got: {line}");
}

/// The label, not the `Display` prose: a trail is filtered by one and not the other.
#[test]
fn records_a_failure_to_start_under_its_own_reason() {
    let refused = SandboxError::SpawnFailed {
        detail: "could not start the sandbox helper",
        source: io::Error::from(io::ErrorKind::NotFound),
    };

    let lines = capture(|| {
        AuditEvent::failed("/bin/sh", &SpawnId::next(), None, refused.label()).emit();
    });

    let line = &lines[0];
    assert!(line.contains("reason=spawn_failed"), "got: {line}");
    assert!(!line.contains("timeout"), "got: {line}");
}

#[test]
fn an_exec_failure_and_a_spawn_failure_differ() {
    let missing = SandboxError::ExecFailed {
        source: io::Error::from(io::ErrorKind::NotFound),
    };

    assert_ne!(
        missing.label(),
        SandboxError::SpawnFailed {
            detail: "could not start the sandbox helper",
            source: io::Error::from(io::ErrorKind::NotFound),
        }
        .label(),
        "a command that was never executed reads as a helper that never started"
    );

    let lines = capture(|| {
        AuditEvent::failed("/nonexistent", &SpawnId::next(), None, missing.label()).emit();
    });

    assert!(lines[0].contains("reason=exec_failed"), "got: {}", lines[0]);
}

/// Below the default level the trail would record every spawn and no result.
#[test]
fn an_outcome_is_emitted_at_info_not_debug() {
    let sink = Captured::default();
    let subscriber = tracing_subscriber::registry()
        .with(sink.clone())
        .with(tracing::level_filters::LevelFilter::INFO);
    with_default(subscriber, || {
        AuditEvent::exited("/bin/true", &SpawnId::next(), None, &status(0)).emit();
    });

    assert_eq!(
        sink.lines().len(),
        1,
        "the outcome was filtered out at INFO; how a run ended must not be debug-level"
    );
}

/// A spawn and its outcome are paired by `spawn` rather than by position or by `program`:
/// two runs of one program interleave, and a pid is reused (#249). Both still carry
/// `program`, which is what a reader scans by.
#[test]
fn a_spawn_and_its_outcome_share_one_spawn_id() {
    let lines = capture(|| {
        let _ = SandboxedCommand::new("/bin/true", SandboxPolicy::default())
            .helper("/nonexistent/helper")
            .output();
    });

    assert_eq!(lines.len(), 2, "a spawn and its outcome, got: {lines:?}");
    for line in &lines {
        assert!(line.contains("program=/bin/true"), "got: {line}");
    }
    // Different decisions, or one record compared against itself would pass.
    assert!(
        lines[0].contains("decision=spawned") && lines[1].contains("decision=failed"),
        "got: {lines:?}"
    );

    let id = spawn_id(&lines[0]);
    assert!(!id.is_empty(), "the spawn record named no run: {lines:?}");
    assert_eq!(
        id,
        spawn_id(&lines[1]),
        "the outcome names another run than the spawn it closes: {lines:?}"
    );
}

/// The id is minted in `output` and not in `new`, which takes `&self` — so one builder run
/// twice is two runs, and a reader has to be able to tell them apart.
#[test]
fn two_runs_of_one_command_take_two_spawn_ids() {
    let command =
        SandboxedCommand::new("/bin/true", SandboxPolicy::default()).helper("/nonexistent/helper");

    let lines = capture(|| {
        let _ = command.output();
        let _ = command.output();
    });

    assert_eq!(
        lines.len(),
        4,
        "two spawns and two outcomes, got: {lines:?}"
    );

    let ids: HashSet<&str> = lines.iter().map(|line| spawn_id(line)).collect();
    assert_eq!(
        ids.len(),
        2,
        "one builder run twice emitted one id, so its two runs are indistinguishable: {ids:?}"
    );
}

/// `sandbox-run` is the shape with no session to name, and the sentinel is what keeps the
/// field set from varying between it and `agent-run`.
#[test]
fn a_run_with_no_session_records_the_absence() {
    let lines = capture(|| {
        let _ = SandboxedCommand::new("/bin/true", SandboxPolicy::default())
            .helper("/nonexistent/helper")
            .output();
    });

    assert_eq!(lines.len(), 2, "got: {lines:?}");
    for line in &lines {
        assert!(line.contains("session=- "), "got: {line}");
    }
}

/// The positive per mechanism: without it, a `session` field hard-coded to the sentinel
/// would pass the case above.
#[test]
fn a_run_under_a_session_records_its_id() {
    let lines = capture(|| {
        let _ = SandboxedCommand::new("/bin/true", SandboxPolicy::default())
            .helper("/nonexistent/helper")
            .session("abc123")
            .output();
    });

    assert_eq!(lines.len(), 2, "got: {lines:?}");
    for line in &lines {
        assert!(line.contains("session=abc123 "), "got: {line}");
    }
}

/// Each entry point that records, run under `guard`, with the decision each must have taken.
/// Six of the seven built-ins leave no record but these (#429).
fn guard_accesses(guard: impl FnOnce(&Path) -> FsGuard) -> Vec<(String, &'static str)> {
    let root = tempfile::tempdir().expect("a directory to grant");
    let file = root.path().join("present.txt");
    fs::write(&file, b"x").expect("a file to read");
    let elsewhere = tempfile::tempdir().expect("a directory outside the grant");
    let guard = guard(root.path());

    let lines = capture(|| {
        guard.open_read(&file).expect("a granted read");
        guard
            .open_write(&root.path().join("out.txt"))
            .expect("a granted write");
        guard
            .read_dir(root.path())
            .expect("a granted listing")
            .expect("a listable directory");
        let _ = guard.check_read(&root.path().join("absent.txt"));
        let _ = guard.check_read(&elsewhere.path().join("nope.txt"));
        let _ = guard.check_write(&root.path().join("nodir").join(".."));
        guard
            .walk_readable(root.path(), 100)
            .expect("a granted walk");
    });

    let decisions = [
        "allowed", "allowed", "allowed", "absent", "denied", "denied", "allowed",
    ];
    assert_eq!(lines.len(), decisions.len(), "got: {lines:?}");
    for (line, decision) in lines.iter().zip(decisions) {
        assert!(
            line.contains(&format!("decision={decision} ")),
            "got: {line}"
        );
    }
    lines.into_iter().zip(decisions).collect()
}

fn read_write(root: &Path) -> SandboxPolicy {
    SandboxPolicy::default()
        .allow_read(vetted(root))
        .allow_write(vetted(root))
}

#[test]
fn every_access_record_names_the_guards_session() {
    let accesses = guard_accesses(|root| FsGuard::for_session(&read_write(root), "abc123"));

    for (line, decision) in &accesses {
        assert!(
            line.contains("session=abc123 "),
            "a `decision={decision}` record did not name the guard's session: {line}"
        );
    }
}

/// The negative: a `session` field wired to some value regardless would pass the case
/// above, and here writes something other than the sentinel.
#[test]
fn an_access_with_no_session_records_the_absence() {
    let accesses = guard_accesses(|root| FsGuard::new(&read_write(root)));

    for (line, decision) in &accesses {
        assert!(
            line.contains("session=- "),
            "a `decision={decision}` record outside a session named one: {line}"
        );
    }
}

/// `program` is `/bin/sh` for every `bash` call, so `args` is the only record of what ran.
/// Both asserted on one line: they are adjacent `&str` parameters, so a transposition
/// compiles and reads plausibly.
#[test]
fn the_spawn_record_carries_the_commands_args() {
    let lines = capture(|| {
        let _ = SandboxedCommand::new("/bin/sh", SandboxPolicy::default())
            .helper("/nonexistent/helper")
            .arg("-c")
            .arg("echo hi")
            .output();
    });

    let spawned = lines
        .iter()
        .find(|line| line.contains("decision=spawned"))
        .unwrap_or_else(|| panic!("no spawn was recorded: {lines:?}"));

    assert!(spawned.contains("program=/bin/sh"), "got: {spawned}");
    assert!(
        spawned.contains(r#"args=["-c", "echo hi"]"#),
        "the trail names the interpreter and not what it was asked to run: {spawned}"
    );
}

#[test]
fn a_helper_that_cannot_start_closes_the_trail() {
    let lines = capture(|| {
        let _ = SandboxedCommand::new("/bin/true", SandboxPolicy::default())
            .helper("/nonexistent/helper")
            .output();
    });

    assert_eq!(lines.len(), 2, "got: {lines:?}");
    assert!(lines[0].contains("decision=spawned"), "got: {lines:?}");
    assert!(lines[1].contains("decision=failed"), "got: {lines:?}");
    assert!(lines[1].contains("reason=spawn_failed"), "got: {lines:?}");
}

/// A degradation recorded below the default level is a weaker sandbox with no
/// trace of why.
#[test]
fn a_degradation_is_emitted_at_info_not_debug() {
    let sink = Captured::default();
    let subscriber = tracing_subscriber::registry()
        .with(sink.clone())
        .with(tracing::level_filters::LevelFilter::INFO);
    with_default(subscriber, || {
        AuditEvent::degraded(
            "capability_bounding_set",
            Some(&SpawnId::next()),
            None,
            "operation not permitted",
        )
        .emit();
    });

    assert_eq!(
        sink.lines().len(),
        1,
        "degradation was filtered out at INFO; a weakened sandbox must not be a debug-level event"
    );
}

/// A granted name that no longer holds its vetted object when the guard opens it loses the
/// descriptor its accesses would have resolved beneath (#230), for the whole session. That is
/// fail-safe — the per-access confirmation still bounds it — but it is a substitution rather
/// than a property of the host, so an operator is told rather than left to infer it from an
/// absence. No race needed: the swap lands before the guard is built, not during an access.
#[test]
fn a_root_that_lost_its_object_records_the_weakened_access() {
    let work = tempfile::tempdir().unwrap();
    let granted = work.path().join("granted");
    let other = work.path().join("other");
    fs::create_dir(&granted).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(granted.join("notes.txt"), b"vetted").unwrap();
    fs::write(other.join("notes.txt"), b"planted").unwrap();

    let policy = SandboxPolicy::default().allow_read(vetted(&granted));
    fs::remove_dir_all(&granted).unwrap();
    fs::rename(&other, &granted).unwrap();

    let lines = capture(|| {
        let _ = FsGuard::new(&policy);
    });

    assert_eq!(lines.len(), 1, "got: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("decision=degraded"), "got: {line}");
    assert!(line.contains("mechanism=rooted_access"), "got: {line}");
    assert!(
        line.contains("no longer reaches the directory it was vetted on"),
        "got: {line}"
    );
}

/// The other shapes the same substitution takes, and the reason they need their own test: a
/// directory swap is the *loudest*, and an attacker reading the guard picks whichever is
/// quiet. A symlink at the granted name reaches another object, which the pin sees; a
/// symlink to the vetted object reaches the right one by the wrong route, which only the
/// strict open sees. Both cost the root its descriptor exactly as a directory swap does.
///
/// A granted directory replaced by a *regular file* is deliberately absent, and it is the
/// pin's documented floor rather than a gap here: ext4 hands the new file the directory's
/// freed inode number — measured, `2096:1468374` for both across repeats — so the pin
/// compares equal and the guard cannot tell it from the legal `--allow-read /etc/hosts`
/// shape below. `SECURITY.md`'s reused-inode non-claim is where that lives.
#[test]
fn every_visible_shape_of_substituted_root_records_the_weakened_access() {
    for shape in ["symlink", "symlink-to-the-vetted-object"] {
        let work = tempfile::tempdir().unwrap();
        let granted = work.path().join("granted");
        let elsewhere = work.path().join("elsewhere");
        fs::create_dir(&granted).unwrap();
        fs::create_dir(&elsewhere).unwrap();

        let policy = SandboxPolicy::default().allow_read(vetted(&granted));
        let aside = work.path().join("aside");

        match shape {
            "symlink" => {
                fs::remove_dir_all(&granted).unwrap();
                unix_fs::symlink(&elsewhere, &granted).unwrap();
            }
            // The vetted object is still what the name reaches, but only through a link, so
            // the pin alone cannot see it — the strict open is what refuses this one.
            _ => {
                fs::rename(&granted, &aside).unwrap();
                unix_fs::symlink(&aside, &granted).unwrap();
            }
        }

        let lines = capture(|| {
            let _ = FsGuard::new(&policy);
        });

        assert_eq!(lines.len(), 1, "{shape}: got {lines:?}");
        assert!(
            lines[0].contains("mechanism=rooted_access"),
            "{shape}: got {}",
            lines[0]
        );
    }
}

/// A grant naming a file is legal — `--allow-write /dev/null`, and every path the resolver
/// binds over — and has no directory to resolve beneath. Nothing was substituted, so it
/// must stay silent, or the record cries wolf on an ordinary policy.
#[test]
fn a_file_grant_records_nothing_when_the_guard_is_built() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("hosts");
    fs::write(&file, b"127.0.0.1 localhost").unwrap();
    let policy = SandboxPolicy::default().allow_read(vetted(&file));

    let lines = capture(|| {
        let _ = FsGuard::new(&policy);
    });

    assert!(lines.is_empty(), "a file grant is ordinary: {lines:?}");
}

/// One record per root, not per grant entry. `granted_paths` yields a path once per axis,
/// and `--allow-write` on the shipped CLI adds the matching read grant — so the ordinary
/// shape would report one substituted root twice and an operator counting them overcount.
#[test]
fn a_root_on_two_axes_records_its_weakened_access_once() {
    let work = tempfile::tempdir().unwrap();
    let granted = work.path().join("granted");
    let other = work.path().join("other");
    fs::create_dir(&granted).unwrap();
    fs::create_dir(&other).unwrap();

    let policy = SandboxPolicy::default()
        .allow_read(vetted(&granted))
        .allow_write(vetted(&granted));
    fs::remove_dir_all(&granted).unwrap();
    fs::rename(&other, &granted).unwrap();

    let lines = capture(|| {
        let _ = FsGuard::new(&policy);
    });

    assert_eq!(lines.len(), 1, "one root, one record: {lines:?}");
}

/// The anti-vacuity half: a grant whose object is intact records nothing at all. Without
/// it the assertion above would pass on a guard that announced every root it opened.
#[test]
fn an_intact_root_records_nothing_when_the_guard_is_built() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("notes.txt"), b"x").unwrap();
    let policy = SandboxPolicy::default().allow_read(vetted(root.path()));

    let lines = capture(|| {
        let _ = FsGuard::new(&policy);
    });

    assert!(
        lines.is_empty(),
        "building a guard is not an access: {lines:?}"
    );
}
