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
//!
//! One window decides a header everywhere. [`header_window`] is the first
//! [`HEADER_MAX`] bytes of the record read with its control sequences out, and
//! the signature, the first look at a coloured record, the write-back's locate
//! and its edits all test that window with the format's own header reader. So
//! they agree, and each refuses a record with no header after reading that
//! much of it, before it copies anything. [`locate_all`] maps the read's spans
//! back onto the line.

use std::borrow::Cow;
use std::ops::Range;

use memchr::{memchr, memchr3};

pub(super) use crate::sub::core::terminal::HEADER_MAX;
use crate::sub::core::terminal::{
    ESC, Gaps, after_codes_capped, code_len, stripped, unstripped_offset,
};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, SinkMark};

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

    /// Whether `window`, a record's [`header_window`], holds a header that
    /// [`Self::read`] takes. It may say `true` for a record the read refuses,
    /// and never `false` for one it takes. The format's signature calls it
    /// too, so the two agree.
    fn header_fits(window: &[u8]) -> bool;

    /// Where [`Self::read`] read each field of `plain`, a record with no
    /// control sequence in it, in the order it wrote them.
    fn locate(plain: &[u8]) -> Option<Vec<Range<usize>>>;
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
    if !opens_with::<F>(input) {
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

/// The first [`HEADER_MAX`] bytes of `record` read with its control sequences
/// out, borrowed when it holds none there. The sequences met up to the end of
/// that stretch total at most [`HEADER_MAX`] bytes, and the window ends where
/// the first one that takes it past that begins. So it is made of at most
/// twice that as written, and the walk reads no more.
pub(super) fn header_window(record: &[u8]) -> Cow<'_, [u8]> {
    let record = &record[..record.len().min(2 * HEADER_MAX)];
    let (mut end, mut at, mut removed) = (record.len().min(HEADER_MAX), 0, 0);
    while let Some(esc) = record
        .get(at..end)
        .and_then(|rest| memchr(ESC, rest))
        .map(|found| at + found)
    {
        let len = code_len(&record[esc..]);
        removed += len;
        if removed > HEADER_MAX {
            end = esc;
            break;
        }
        end = (end + len).min(record.len());
        at = esc + len.max(1);
    }
    if removed == 0 {
        Cow::Borrowed(&record[..end])
    } else {
        plain(&record[..end])
    }
}

/// Where the `n`th unescaped `|` of `span`, a record that opens with its
/// marker, is at or after `from`, when the bytes up to it hold no `ESC`, so they
/// read the same with the control sequences out as they do as written. `None`
/// when `span` opens with an `ESC`, one comes first, a backslash is followed by
/// one, or the pipe isn't in the first [`HEADER_MAX`] bytes. One search for
/// `|`, `\` or `ESC` crosses a field.
pub(super) fn clean_pipe(span: &[u8], from: usize, n: usize) -> Option<usize> {
    if span.first() == Some(&ESC) {
        return None;
    }
    let span = &span[..span.len().min(HEADER_MAX)];
    let (mut found, mut i) = (0, from);
    loop {
        let at = i + memchr3(b'|', b'\\', ESC, span.get(i..)?)?;
        match span[at] {
            b'|' => {
                found += 1;
                if found == n {
                    return Some(at);
                }
                i = at + 1;
            }
            b'\\' if span.get(at + 1) != Some(&ESC) => i = at + 2,
            _ => return None,
        }
    }
}

/// What `decide` makes of the [`header_window`] of `record`. A reader of a
/// header stops at the last byte it needs, so when `clean_end` gives the length
/// of a prefix that holds what `decide` reads and no `ESC`, `decide` of the
/// prefix is what it makes of the window, and the window isn't built. A plain
/// record with a short header costs the walk that finds its pipes.
pub(super) fn header_with<R>(
    record: &[u8],
    clean_end: impl Fn(&[u8]) -> Option<usize>,
    decide: impl Fn(&[u8]) -> R,
) -> R {
    let Some(end) = clean_end(record) else {
        return decide(&header_window(record));
    };
    decide(&record[..end])
}

/// Whether the [`header_window`] of `record` holds a header `header_fits`
/// takes. `clean_end` finding the header's pipes in a plain prefix says so
/// without reading them again: a header with every pipe it needs is one the
/// format reads. Otherwise `header_fits` reads the window.
pub(super) fn fits(
    record: &[u8],
    clean_end: impl Fn(&[u8]) -> Option<usize>,
    header_fits: impl Fn(&[u8]) -> bool,
) -> bool {
    clean_end(record).is_some() || header_fits(&header_window(record))
}

/// Whether `input` opens with `F`'s marker, after any control sequences but
/// not among them, and its [`header_window`] holds a header `F` reads.
fn opens_with<F: Coloured>(input: &[u8]) -> bool {
    after_codes_capped(input).starts_with(F::MARKER) && F::header_fits(&header_window(input))
}

/// `input` with its control sequences out, borrowed when it holds none.
pub(super) fn plain(input: &[u8]) -> Cow<'_, [u8]> {
    stripped(input).map_or(Cow::Borrowed(input), Cow::Owned)
}

/// [`Parser::locate_all`](crate::sub::parser::parse::Parser::locate_all) for
/// `F`: where each field of `input` was read from, a field inside a control
/// sequence's gap included, so a write-back replaces the value with the codes
/// it held and keeps the codes around it.
pub(super) fn locate_all<F: Coloured>(input: &[u8]) -> Option<Vec<Range<usize>>> {
    if !opens_with::<F>(input) {
        return None;
    }
    let Some(clean) = stripped(input) else {
        return F::locate(input);
    };
    let spans = F::locate(&clean)?;
    let gaps = Gaps::of(input);
    Some(spans.into_iter().map(|span| gaps.span(span)).collect())
}

/// A sink that keeps where each value sat in `base` and nothing else, for a
/// reader of `base` that hands its values on as they are.
pub(super) struct Spans<'c> {
    base: &'c [u8],
    ranges: Vec<Range<usize>>,
}

impl<'c> Spans<'c> {
    pub(super) const fn new(base: &'c [u8]) -> Self {
        Self {
            base,
            ranges: Vec::new(),
        }
    }

    pub(super) fn into_ranges(self) -> Vec<Range<usize>> {
        self.ranges
    }

    /// Where `value` is in the base, or an empty range at its start when it
    /// is a value the reader made.
    fn place(&mut self, value: &[u8]) {
        let at = self.base.subslice_range(value).map_or(0..0, Range::from);
        self.ranges.push(at);
    }
}

impl<'a> FieldSink<'a> for Spans<'_> {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.place(&value.bytes);
    }

    fn field_copy(&mut self, _name: &str, bytes: &[u8], _hint: Hint) {
        self.place(bytes);
    }

    fn push_prefix(&mut self, _prefix: &str) {}

    fn pop_prefix(&mut self) {}

    fn mark(&self) -> SinkMark {
        SinkMark(self.ranges.len())
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.ranges.truncate(mark.0);
    }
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

/// What `decide` makes of `line`, with a control sequence put before each byte
/// of it in turn and at its end except inside the `marker` that opens it, is
/// what it makes of the line's [`header_window`], whether [`header_with`] reads
/// a prefix of the line instead of the window or not.
#[cfg(test)]
pub(super) fn assert_quick_look_is_whole<R: PartialEq + std::fmt::Debug>(
    line: &[u8],
    marker: usize,
    clean_end: impl Fn(&[u8]) -> Option<usize>,
    decide: impl Fn(&[u8]) -> R,
) {
    for code in [&b""[..], b"\x1b[1m", b"\x1b[0;31m\x1b[K"] {
        for at in (0..=line.len()).filter(|&at| at == 0 || at >= marker) {
            let coded = [&line[..at], code, &line[at..]].concat();
            assert_eq!(
                header_with(&coded, &clean_end, &decide),
                decide(&header_window(&coded)),
                "{}",
                String::from_utf8_lossy(&coded).escape_debug()
            );
        }
    }
}

/// [`fits`] of `line`, with a control sequence put before each byte of it in
/// turn and at its end except inside the `marker` that opens it, is what
/// `header_fits` makes of its [`header_window`].
#[cfg(test)]
pub(super) fn assert_fits_is_the_window(
    line: &[u8],
    marker: usize,
    clean_end: impl Fn(&[u8]) -> Option<usize>,
    header_fits: impl Fn(&[u8]) -> bool,
) {
    for code in [&b""[..], b"\x1b[1m", b"\x1b[0;31m\x1b[K"] {
        for at in (0..=line.len()).filter(|&at| at == 0 || at >= marker) {
            let coded = [&line[..at], code, &line[at..]].concat();
            assert_eq!(
                fits(&coded, &clean_end, &header_fits),
                header_fits(&header_window(&coded)),
                "{}",
                String::from_utf8_lossy(&coded).escape_debug()
            );
        }
    }
}

/// What `parser` reads of `line`: how the read ended and the fields it wrote.
#[cfg(test)]
pub(super) fn read_outcome(
    parser: &dyn crate::sub::parser::parse::Parser,
    line: &[u8],
) -> (&'static str, Vec<(String, Vec<u8>)>) {
    use crate::sub::parser::parse::Fields;

    let mut out = Fields::new();
    let ended = match parser.parse(line, &mut out) {
        Ok(Parsed::Done) => "done",
        Ok(Parsed::NoMatch) => "no match",
        Ok(_) => "other",
        Err(_) => "error",
    };
    let fields = out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec()));
    (ended, fields.collect())
}

/// `line` with a control sequence put before each byte of it in turn, and at
/// its end, except inside the `marker` that opens it: every one reads as `line`
/// does, and the parser's signature takes each one if it takes `line`.
#[cfg(test)]
pub(super) fn assert_codes_change_nothing(
    parser: &dyn crate::sub::parser::parse::Parser,
    line: &[u8],
    marker: usize,
) {
    let want = read_outcome(parser, line);
    for code in [&b"\x1b[1m"[..], b"\x1b[0;31m\x1b[K"] {
        for at in (0..=line.len()).filter(|&at| at == 0 || at >= marker) {
            let coloured = [&line[..at], code, &line[at..]].concat();
            let shown = String::from_utf8_lossy(&coloured)
                .escape_debug()
                .to_string();
            let got = read_outcome(parser, &coloured);
            assert_eq!(got, want, "{shown}");
            assert_eq!(
                parser.signature().may_match(&coloured),
                parser.signature().may_match(line),
                "{shown}"
            );
        }
    }
}
