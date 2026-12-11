// Project:   grippo
// File:      crates/grippo/src/sub/core/fold.rs
// Purpose:   Case-blind lookups in a table of lower-case names
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A table of lower-case names searched without regard to ASCII case, with no
//! lower-case copy of the text.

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
