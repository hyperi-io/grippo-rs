// Project:   grippo
// File:      crates/grippo/src/sub/text/space.rs
// Purpose:   White space runs cut to one space
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! White space is what [`char::is_whitespace`] says it is, Unicode's `White_Space`: U+0009 to
//! U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F and
//! U+3000. Python's `str.split` and `\s` take U+001C to U+001F as well.

use std::borrow::Cow;
use std::ops::Range;

use crate::sub::kernel::kernel::word::{TOPS, below};

/// `text` with each run of white space as one space and none at either end, borrowed where no
/// run needed a change.
///
/// ```
/// use grippo::text::collapse_whitespace;
///
/// assert_eq!(collapse_whitespace("  one\t two\r\n\n three "), "one two three");
/// ```
#[must_use]
pub fn collapse_whitespace(text: &str) -> Cow<'_, str> {
    let text = text.trim();
    let mut out = String::new();
    let mut from = 0;
    while let Some(run) = next_run(text, from) {
        if from == 0 {
            out.reserve_exact(text.len());
        }
        out.push_str(&text[from..run.start]);
        out.push(' ');
        from = run.end;
    }
    if from == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[from..]);
    Cow::Owned(out)
}

/// The first run of white space at or after `from` that isn't one space.
fn next_run(text: &str, from: usize) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    let mut at = from;
    loop {
        at = next_mark(bytes, at)?;
        let rest = &text[at..];
        let len = rest.len() - rest.trim_start().len();
        if len > 1 || (len == 1 && bytes[at] != b' ') {
            // A space isn't marked for white space past ASCII behind it.
            let spaced = at > from && bytes[at - 1] == b' ';
            return Some(at - usize::from(spaced)..at + len);
        }
        // Letters past ASCII are passed over as one stretch.
        at += rest
            .char_indices()
            .skip(1)
            .find(|&(_, c)| c.is_ascii() || c.is_whitespace())
            .map_or(rest.len(), |(i, _)| i);
    }
}

/// The first byte at or after `at` that is a control, is past ASCII, or is a space with a space
/// or a control behind it.
fn next_mark(bytes: &[u8], mut at: usize) -> Option<usize> {
    while at < bytes.len() {
        let rest = &bytes[at..];
        let word = rest.first_chunk::<8>().map_or_else(
            // The lanes past the end hold a letter, which is never marked.
            || {
                let filler = u64::from_le_bytes([b'a'; 8]);
                let tail = rest.iter().rev();
                tail.fold(filler, |word, &b| (word << 8) | u64::from(b))
            },
            |chunk| u64::from_le_bytes(*chunk),
        );
        let low = below(word, 0x21);
        let marks = below(word, 0x20) | (low & (low >> 8)) | (word & TOPS);
        if marks != 0 {
            return Some(at + (marks.trailing_zeros() / 8) as usize);
        }
        // A space in the last lane is read again beside the byte behind it.
        at += 8 - (low >> 63) as usize;
    }
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::shared_tests::corpus;
    use super::*;

    /// Holds one text to what a developer writes by hand, and says whether it was copied.
    fn holds(text: &str) -> bool {
        let have = collapse_whitespace(text);
        let want = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(have, want, "{text:?}");
        let copied = matches!(have, Cow::Owned(_));
        assert_eq!(copied, have != text.trim(), "{text:?}");
        copied
    }

    #[test]
    fn each_character_at_each_place_in_a_word() {
        let odd = "\u{1}\u{1c}\u{1f}!\u{7f}\u{84}\u{e9}\u{200b}\u{feff}\u{1f600}".chars();
        let spaces = ('\0'..=char::MAX).filter(|c| c.is_whitespace());
        assert_eq!(spaces.clone().count(), 25);
        for c in spaces.chain(odd) {
            for at in 0..18 {
                let (pad, end) = (&"abcdefghijklmnopqr"[..at], &"stuvwxyz"[at % 8..]);
                for text in [
                    format!("{pad}{c}{end}"),
                    format!("{pad} {c}{end}"),
                    format!("{pad}{c} {end}"),
                    format!("{pad}{c}{c}{end}"),
                    format!("{pad} {c}"),
                    format!("{c} {pad}\u{3b1}\u{3b2} {c}{end}"),
                ] {
                    holds(&text);
                }
            }
        }
    }

    #[test]
    fn real_text_reads_as_split_and_join() {
        let (mut ran, mut copied) = (0, 0);
        for tag in ["prose", "naughty", "text", "yaml", "commands", "syslog"] {
            for (_, _, bytes) in corpus::files(tag) {
                let text = String::from_utf8_lossy(&bytes);
                copied += usize::from(holds(&text));
                for line in text.split('\n') {
                    copied += usize::from(holds(line));
                    ran += 1;
                }
            }
        }
        assert!(ran > 5_000 && copied > 1_000, "{copied} of {ran} copied");
    }

    proptest! {
        #[test]
        fn any_text_reads_as_split_and_join(
            text in "([a-z]{0,9}|\\PC|[ \t\n\r\x0b\x0c\x1c]|\u{85}|\u{a0}|\u{2003}|\u{3000}){0,40}",
            any in any::<String>(),
        ) {
            holds(&text);
            holds(&any);
        }

        #[test]
        fn each_lane_under_a_byte_is_marked_and_no_other(bytes: [u8; 8], n in 1_u8..=128) {
            let marks = below(u64::from_le_bytes(bytes), n).to_le_bytes();
            prop_assert_eq!(marks, bytes.map(|b| if b < n { 0x80 } else { 0 }));
        }
    }

    #[test]
    fn the_cost_grows_with_the_text() {
        let mut tally = corpus::Tally::default();
        for seed in ["a b ", " \t", "\u{3b1}", " \u{a0}", "\x01", "a  "] {
            tally.scales("collapse", seed.as_bytes(), corpus::Join::NONE, |text| {
                let text = std::str::from_utf8(text).unwrap();
                std::hint::black_box(collapse_whitespace(text));
            });
        }
        tally.finish("collapse_whitespace");
    }
}
