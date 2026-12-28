use std::ffi::OsString;
use std::path::PathBuf;

use sandbx_session_error::SessionError;

use super::{agents_directory, audit_directory, sessions_directory};

/// An environment of the pairs given, and nothing else.
fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
    let pairs: Vec<(String, OsString)> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), OsString::from(*value)))
        .collect();

    move |name| {
        pairs
            .iter()
            .find(|(stored, _)| stored == name)
            .map(|(_, value)| value.clone())
    }
}

#[test]
fn xdg_state_home_wins_when_it_is_absolute() {
    let lookup = env(&[("XDG_STATE_HOME", "/var/state"), ("HOME", "/home/u")]);

    assert_eq!(
        sessions_directory(&lookup).unwrap(),
        PathBuf::from("/var/state/sandbx/sessions")
    );
}

#[test]
fn home_supplies_the_default_state_directory() {
    let lookup = env(&[("HOME", "/home/u")]);

    assert_eq!(
        sessions_directory(&lookup).unwrap(),
        PathBuf::from("/home/u/.local/state/sandbx/sessions")
    );
}

#[test]
fn a_relative_state_home_falls_back_to_home() {
    let lookup = env(&[("XDG_STATE_HOME", "state"), ("HOME", "/home/u")]);

    assert_eq!(
        sessions_directory(&lookup).unwrap(),
        PathBuf::from("/home/u/.local/state/sandbx/sessions")
    );
}

#[test]
fn a_blank_variable_counts_as_unset() {
    let lookup = env(&[("XDG_STATE_HOME", ""), ("HOME", "/home/u")]);

    assert_eq!(
        sessions_directory(&lookup).unwrap(),
        PathBuf::from("/home/u/.local/state/sandbx/sessions")
    );
}

#[test]
fn a_relative_home_is_refused_not_resolved() {
    let lookup = env(&[("HOME", "relative")]);

    assert!(matches!(
        sessions_directory(&lookup),
        Err(SessionError::NoStateHome)
    ));
}

#[test]
fn neither_variable_set_is_refused() {
    let lookup = env(&[]);

    assert!(matches!(
        sessions_directory(&lookup),
        Err(SessionError::NoStateHome)
    ));
}

#[test]
fn agent_files_are_found_below_the_config_home() {
    for (pairs, expected) in [
        (
            &[("XDG_CONFIG_HOME", "/x/conf"), ("HOME", "/home/u")][..],
            Some("/x/conf/sandbx/agents"),
        ),
        (
            &[("HOME", "/home/u")][..],
            Some("/home/u/.config/sandbx/agents"),
        ),
        // Relative, so it would be read below the working directory.
        (
            &[("XDG_CONFIG_HOME", "conf"), ("HOME", "/home/u")][..],
            Some("/home/u/.config/sandbx/agents"),
        ),
        (&[("HOME", "relative")][..], None),
        (&[][..], None),
    ] {
        assert_eq!(
            agents_directory(&env(pairs)),
            expected.map(PathBuf::from),
            "the wrong directory under {pairs:?}"
        );
    }
}

/// Beside the transcripts, and by the same fallback.
#[test]
fn audit_files_are_kept_below_the_state_home() {
    for (pairs, expected) in [
        (
            &[("XDG_STATE_HOME", "/var/state"), ("HOME", "/home/u")][..],
            Some("/var/state/sandbx/audit"),
        ),
        (
            &[("XDG_STATE_HOME", "state"), ("HOME", "/home/u")][..],
            Some("/home/u/.local/state/sandbx/audit"),
        ),
        (&[("HOME", "relative")][..], None),
        (&[][..], None),
    ] {
        assert_eq!(
            audit_directory(&env(pairs)),
            expected.map(PathBuf::from),
            "the wrong directory under {pairs:?}"
        );
    }
}
