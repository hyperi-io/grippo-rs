// Project:   grippo
// File:      crates/grippo/src/sub/core/fold.rs
// Purpose:   ASCII case folds on the stack and case-blind lookups in a table of names
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! ASCII case folds with no heap copy: text lower-cased into a stack buffer, and a
//! table of lower-case names searched without regard to case.

/// `text` in ASCII lower case at the front of `buf`, or `None` when it doesn't fit.
pub fn lower_into<'b, const N: usize>(text: &[u8], buf: &'b mut [u8; N]) -> Option<&'b [u8]> {
    let lowered = buf.get_mut(..text.len())?;
    lowered.copy_from_slice(text);
    lowered.make_ascii_lowercase();
    Some(lowered)
}

/// The entry of `table` that `text` equals without regard to ASCII case. The
/// table's names are in lower case.
pub fn find_fold<T: Copy>(table: &[(&[u8], T)], text: &[u8]) -> Option<T> {
    table
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(text))
        .map(|&(_, found)| found)
}

/// Whether `text` ends with `suffix` without regard to ASCII case.
pub fn ends_with_fold(text: &[u8], suffix: &[u8]) -> bool {
    text.len()
        .checked_sub(suffix.len())
        .is_some_and(|at| text[at..].eq_ignore_ascii_case(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_into_folds_text_up_to_the_buffer_and_refuses_past_it() {
        let mut buf = [0_u8; 64];
        for (text, want) in [
            ("", Some("")),
            ("Content-Type", Some("content-type")),
            ("sp\u{c4}N", Some("sp\u{c4}n")),
            ("\u{212a}BD", Some("\u{212a}bd")),
        ] {
            let got =
                lower_into(text.as_bytes(), &mut buf).map(|b| std::str::from_utf8(b).unwrap());
            assert_eq!(got, want, "{text:?}");
        }
        for (len, fits) in [(63, true), (64, true), (65, false), (200, false)] {
            let text = "W".repeat(len);
            let got = lower_into(text.as_bytes(), &mut buf);
            assert_eq!(
                got.map(<[u8]>::to_vec),
                fits.then(|| "w".repeat(len).into_bytes()),
                "{len}"
            );
        }
    }

    #[test]
    fn find_fold_reads_a_table_in_any_case() {
        let table: [(&[u8], u8); 3] = [(b"text/csv", 1), (b"text/xml", 2), (b"", 3)];
        for (text, want) in [
            (&b"text/csv"[..], Some(1)),
            (b"TEXT/Xml", Some(2)),
            (b"", Some(3)),
            (b"text/cs", None),
            (b"text/csvv", None),
            (b"text/ xml", None),
        ] {
            assert_eq!(find_fold(&table, text), want, "{text:?}");
        }
    }

    #[test]
    fn ends_with_fold_reads_a_suffix_in_any_case() {
        for (text, want) in [
            (&b"application/ld+JSON"[..], true),
            (b"+json", true),
            (b"json", false),
            (b"", false),
            (b"a+jsoN ", false),
        ] {
            assert_eq!(ends_with_fold(text, b"+json"), want, "{text:?}");
        }
    }
}
