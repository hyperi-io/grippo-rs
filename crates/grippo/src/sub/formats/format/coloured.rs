// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/coloured.rs
// Purpose:   A record that holds terminal control sequences, read as the record without them
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A line a terminal, `grep --color` or a log viewer coloured reads as the
//! line without its control sequences. A format with a marker that opens it
//! (`CEF:`, `LEEF:`) takes the marker after leading codes, and reads a record
//! that holds a code from a copy with them taken out, so its values copy.

use memchr::memchr;

use crate::sub::core::terminal::{ESC, after_codes, stripped, unstripped_offset};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed};

/// How a field's value reaches the sink: lent from the record, or copied from
/// a line the control sequences were taken out of.
pub(super) trait Lend<'a, 'b> {
    fn put(out: &mut dyn FieldSink<'a>, name: &str, value: &'b [u8]);
}

/// Values lent from the record itself.
pub(super) struct Lent;

impl<'a> Lend<'a, 'a> for Lent {
    #[inline]
    fn put(out: &mut dyn FieldSink<'a>, name: &str, value: &'a [u8]) {
        out.field(name, FieldValue::borrowed(value, Hint::Text));
    }
}

/// Values copied out of a line that lives for this call alone.
pub(super) struct Copied;

impl<'a, 'b> Lend<'a, 'b> for Copied {
    fn put(out: &mut dyn FieldSink<'a>, name: &str, value: &'b [u8]) {
        out.field_copy(name, value, Hint::Text);
    }
}

/// A format read through [`parse`].
pub(super) trait Coloured {
    /// The marker a record opens with.
    const MARKER: &'static [u8];

    /// Reads `input`, which starts with [`Self::MARKER`], writing each value as
    /// `L` says.
    ///
    /// # Errors
    ///
    /// As [`crate::sub::parser::parse::Parser::parse`].
    fn read<'a, 'b, L: Lend<'a, 'b>>(
        input: &'b [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError>;
}

/// `F` reading `input`: as it is when it holds no control sequence, else as the
/// record without them.
///
/// # Errors
///
/// As [`crate::sub::parser::parse::Parser::parse`].
#[inline]
pub(super) fn parse<'a, F: Coloured>(
    input: &'a [u8],
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    if !input.starts_with(F::MARKER) {
        return if input.first() == Some(&ESC) {
            coloured::<F>(input, out)
        } else {
            Ok(Parsed::NoMatch)
        };
    }
    if memchr(ESC, input).is_some() {
        return coloured::<F>(input, out);
    }
    F::read::<Lent>(input, out)
}

/// A record that holds a control sequence. Its marker may follow some, which
/// is what the format's signature says too.
#[cold]
#[inline(never)]
fn coloured<'a, F: Coloured>(
    input: &'a [u8],
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    if !after_codes(input).starts_with(F::MARKER) {
        return Ok(Parsed::NoMatch);
    }
    let Some(clean) = stripped(input) else {
        return F::read::<Lent>(input, out);
    };
    F::read::<Copied>(&clean, out).map_err(|e| match e {
        ParseError::Malformed { offset, reason } => ParseError::Malformed {
            offset: unstripped_offset(input, offset),
            reason,
        },
        other => other,
    })
}

/// `rec` once for each place a terminal puts a colour code: before the
/// marker, round the whole line, round every token, before the attributes at
/// `attrs_at`, and `grep --color` round a part of the last value.
#[cfg(test)]
pub(super) fn colourings(rec: &[u8], attrs_at: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut tokens = b"\x1b[34m".to_vec();
    for &b in rec {
        if matches!(b, b'|' | b'=' | b'\t' | b' ') {
            tokens.extend_from_slice(b"\x1b[0m");
            tokens.push(b);
            tokens.extend_from_slice(b"\x1b[33m");
        } else {
            tokens.push(b);
        }
    }
    tokens.extend_from_slice(b"\x1b[0m");
    let last = rec
        .iter()
        .rposition(|&b| b == b'=')
        .map_or(rec.len() - 1, |at| at + 1);
    let mid = (last + (rec.len() - last) / 2).min(rec.len() - 1);
    vec![
        (
            "before the marker",
            [&b"\x1b[01;32m\x1b[K"[..], rec].concat(),
        ),
        ("whole line", [&b"\x1b[32m"[..], rec, b"\x1b[0m"].concat()),
        ("every token", tokens),
        (
            "before the attributes",
            [&rec[..attrs_at], b"\x1b[36m", &rec[attrs_at..]].concat(),
        ),
        (
            "inside the last value",
            [
                &rec[..mid],
                b"\x1b[01;31m\x1b[K",
                &rec[mid..=mid],
                b"\x1b[m\x1b[K",
                &rec[mid + 1..],
            ]
            .concat(),
        ),
    ]
}
