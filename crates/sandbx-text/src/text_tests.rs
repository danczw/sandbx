use super::{invisible, line_separator};

/// Every single arm, and *both* endpoints of every range, as literals rather than read
/// off the table: one fixture per range pins only the end it names, so narrowing
/// `200b..=200f` to `200b..=200d` would pass while U+200E and U+200F reached a terminal.
#[test]
fn every_arm_of_the_denylist_holds() {
    let singles = "\u{00ad}\u{034f}\u{061c}\u{06dd}\u{070f}\u{08e2}\
                   \u{3164}\u{feff}\u{ffa0}\u{110bd}\u{110cd}";
    let bounds = "\u{0600}\u{0605}\u{0890}\u{0891}\u{115f}\u{1160}\u{17b4}\u{17b5}\
                  \u{180b}\u{180f}\u{200b}\u{200f}\u{202a}\u{202e}\u{2060}\u{2064}\
                  \u{2066}\u{206f}\u{fe00}\u{fe0f}\
                  \u{fff9}\u{fffb}\u{1bca0}\u{1bca3}\u{1d173}\u{1d17a}\u{13430}\u{1343f}\
                  \u{e0000}\u{e007f}\u{e0100}\u{e01ef}";
    // `180b..=180f` spans two categories, `Cf` at U+180E and `Mn` around it, so a split
    // into arms by category could drop one of these and leave both endpoints passing.
    let interior = "\u{180c}\u{180d}\u{180e}";

    for c in singles
        .chars()
        .chain(bounds.chars())
        .chain(interior.chars())
    {
        assert!(invisible(c), "U+{:04X} passed", c as u32);
    }
    // Counted, so a fixture deleted rather than edited is caught. A new *arm* is not:
    // nothing can count `matches!`'s arms, so one added there needs its fixtures here.
    assert_eq!(singles.chars().count(), 11);
    assert_eq!(bounds.chars().count(), 32);
    assert_eq!(interior.chars().count(), 3);
}

/// Not vacuous, and not a blanket yes: prose and a path have to pass through whole.
#[test]
fn text_that_renders_is_left_alone() {
    for c in "ls /work/notes.md — naïve 日本語 ✓".chars() {
        assert!(!invisible(c), "U+{:04X} refused", c as u32);
    }
    // Just outside a range at each end, and the gap between two adjacent ones: a range
    // widened by one takes a codepoint that renders, which is the error the other way.
    let outside =
        "\u{05ff}\u{0606}\u{1161}\u{17b3}\u{17b6}\u{180a}\u{1810}\u{2065}\u{fe10}\u{e0080}";
    for c in outside.chars() {
        assert!(!invisible(c), "U+{:04X} refused", c as u32);
    }
}

/// Both separators, and neither neighbour: widened onto U+202A, every sink would spell
/// or break on a bidi override it now replaces, and no sink test holds U+202A.
#[test]
fn only_the_two_separators_break_a_line() {
    assert!(line_separator('\u{2028}') && line_separator('\u{2029}'));
    assert!(!line_separator('\u{2027}') && !line_separator('\u{202a}'));
    assert!(!line_separator('\n'), "`\\n` is each sink's own to spell");
}
