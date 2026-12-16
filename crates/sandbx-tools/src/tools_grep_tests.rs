use super::{MAX_LINE_BYTES, excerpt};

const NEEDLE: &str = "needle";

/// The window, a character finished past it, and a `...` at each end.
const MOST_SHOWN: usize = MAX_LINE_BYTES + 3 + 6;

/// `filler` on both sides of [`NEEDLE`], and where the needle starts.
fn line_around(filler: &str, repeat: usize) -> (String, usize) {
    let side = filler.repeat(repeat);
    (format!("{side}{NEEDLE}{side}"), side.len())
}

#[test]
fn a_line_under_the_cap_is_whole() {
    let line = format!("let {NEEDLE} = 1;");

    assert_eq!(
        excerpt(&line, 4, NEEDLE.len()),
        line,
        "a line under {MAX_LINE_BYTES} bytes was cut"
    );
}

#[test]
fn a_long_line_keeps_the_match_within_the_cap() {
    let (line, at) = line_around("x", 100_000);

    let cut = excerpt(&line, at, NEEDLE.len());

    assert!(cut.contains(NEEDLE), "the match was cut away: {cut}");
    assert!(cut.starts_with("...") && cut.ends_with("..."), "{cut}");
    assert!(cut.len() <= MOST_SHOWN, "{} bytes", cut.len());
}

#[test]
fn a_match_at_the_start_is_cut_only_after() {
    let line = format!("{NEEDLE}{}", "x".repeat(100_000));

    let cut = excerpt(&line, 0, NEEDLE.len());

    assert!(cut.starts_with(NEEDLE), "{cut}");
    assert!(cut.ends_with("..."), "{cut}");
    assert_eq!(
        cut.len(),
        MAX_LINE_BYTES + 3,
        "not a full window plus its one marker"
    );
}

/// The window is pulled back from the end rather than left short.
#[test]
fn a_match_at_the_end_is_cut_only_before() {
    let line = format!("{}{NEEDLE}", "x".repeat(100_000));

    let cut = excerpt(&line, line.len() - NEEDLE.len(), NEEDLE.len());

    assert!(cut.ends_with(NEEDLE), "{cut}");
    assert!(cut.starts_with("..."), "{cut}");
    assert_eq!(
        cut.len(),
        MAX_LINE_BYTES + 3,
        "the window was left short, not pulled back from the end"
    );
}

/// Three-byte filler puts the pulled-back start mid-character; snapping it down would
/// drag the end back into the match.
#[test]
fn a_multibyte_line_keeps_a_match_at_its_end() {
    let line = format!("{}{NEEDLE}", "€".repeat(100_000));

    let cut = excerpt(&line, line.len() - NEEDLE.len(), NEEDLE.len());

    assert!(cut.ends_with(NEEDLE), "the match was cut: {cut}");
}

/// Indentation before a cut is trimmed as a short line's is, not shown after the `...`.
#[test]
fn a_cut_window_is_trimmed_inside_its_markers() {
    let line = format!("{}{NEEDLE}{}", " ".repeat(3000), "x".repeat(3000));

    let cut = excerpt(&line, 3000, NEEDLE.len());

    assert!(
        cut.starts_with("...needle"),
        "blank kept after the marker: {cut}"
    );
}

/// The trim stops at the match: a blank pattern in a blank line would trim to nothing.
#[test]
fn a_blank_match_survives_the_trim() {
    let pattern = "    ";
    let line = format!("{}{}", " ".repeat(3000), "x".repeat(3000));

    let cut = excerpt(&line, 2000, pattern.len());

    assert!(cut.contains(pattern), "the match was trimmed away: {cut:?}");
}

/// Two-byte filler on an odd offset puts both cuts mid-character unless snapped; slicing
/// there panics.
#[test]
fn a_cut_lands_on_a_character_boundary() {
    let (line, at) = line_around("é", 100_001);
    let line = format!("x{line}");

    let cut = excerpt(&line, at + 1, NEEDLE.len());

    assert!(cut.contains(NEEDLE), "{cut}");
    assert!(cut.len() <= MOST_SHOWN, "{} bytes", cut.len());
}

#[test]
fn a_pattern_past_the_cap_is_bounded() {
    let pattern = "p".repeat(MAX_LINE_BYTES * 2);
    let line = format!("{}{pattern}{}", "x".repeat(10), "x".repeat(10));

    let cut = excerpt(&line, 10, pattern.len());

    assert!(cut.len() <= MOST_SHOWN, "{} bytes", cut.len());
}
