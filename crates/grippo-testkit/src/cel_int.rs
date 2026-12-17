// Project:   grippo
// File:      crates/grippo-testkit/src/cel_int.rs
// Purpose:   How a field's text reads as a CEL integer, for picking bench inputs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The integer reading of a field's text that CEL's `int()` gives. A bench that picks its
//! columns reads them here, so the reader under test plays no part in the pick.

/// `text` as an integer the way CEL's `int()` reads a field: `0x` then hex digits, else an
/// optional sign and decimal digits, blanks trimmed.
#[must_use]
pub fn int_text(text: &str) -> Option<i64> {
    let text = text.trim();
    match text.strip_prefix("0x") {
        Some(hex) if !hex.starts_with(['+', '-']) => {
            i64::try_from(u64::from_str_radix(hex, 16).ok()?).ok()
        }
        Some(_) => None,
        None => text.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::int_text;

    #[test]
    fn int_text_reads_cel_forms_and_refuses_the_rest() {
        let cases = [
            ("42", Some(42)),
            (" -7 ", Some(-7)),
            ("0x1f", Some(31)),
            ("0x+1", None),
            ("0x-1", None),
            ("0xFFFFFFFFFFFFFFFF", None),
            ("1.5", None),
            ("", None),
        ];
        for (text, want) in cases {
            assert_eq!(int_text(text), want, "{text:?}");
        }
    }
}
