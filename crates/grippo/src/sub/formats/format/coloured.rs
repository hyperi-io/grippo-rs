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
//! whose header or values hold a code from a copy with them taken out, so its
//! values copy.
//!
//! [`header`] decides a record everywhere: the signature, the write-back's
//! locate and its edits take it, and so does the read of a record with an
//! `ESC`, so they agree. It walks the record as written and passes over each
//! control sequence it meets, so it copies nothing and refuses a record with
//! no header after reading at most twice [`HEADER_MAX`] bytes. [`locate_all`]
//! maps the read's spans back onto the line.

use std::borrow::Cow;
use std::ops::Range;

use memchr::{memchr, memchr2, memchr3};

pub(super) use crate::sub::core::terminal::HEADER_MAX;
use crate::sub::core::terminal::{ESC, after_codes_capped, code_len, stripped, written};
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

/// Why a record has no header.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop {
    /// The header ends, or isn't there, in the first [`HEADER_MAX`] bytes.
    Short,
    /// A header the format refuses as malformed, from this byte as written.
    Malformed { offset: usize, reason: &'static str },
}

impl Stop {
    /// What the read of the record says of it.
    const fn refusal(self) -> Result<Parsed, ParseError> {
        match self {
            Self::Short => Ok(Parsed::NoMatch),
            Self::Malformed { offset, reason } => Err(ParseError::Malformed { offset, reason }),
        }
    }
}

/// What a look at a header finds: the header, or why there is none.
pub(super) type Look<H> = Result<H, Stop>;

/// A walk along a header as written, which with `CODED` passes over its control
/// sequences and gives offsets that leave them out.
pub(super) struct Scan<'r, const CODED: bool> {
    record: &'r [u8],
    /// Where the header must end, as written: [`HEADER_MAX`] bytes past the
    /// length of the sequences passed.
    cap: usize,
    /// The next byte, as written.
    pub(super) at: usize,
    /// The bytes of the sequences passed, at most [`HEADER_MAX`].
    codes: usize,
}

impl<'r, const CODED: bool> Scan<'r, CODED> {
    /// The offset of the next byte with the sequences before it out.
    #[inline]
    pub(super) const fn offset(&self) -> usize {
        self.at - self.codes
    }

    /// The next byte, past any sequences in front of it.
    #[inline]
    pub(super) fn peek(&mut self) -> Look<u8> {
        if CODED && self.record.get(self.at) == Some(&ESC) {
            self.pass()?;
        }
        let byte = self.record.get(self.at).filter(|_| self.at < self.cap);
        byte.copied().ok_or(Stop::Short)
    }

    /// Passes the sequences that start at the next byte, and says whether any
    /// did.
    #[cold]
    #[inline(never)]
    fn pass(&mut self) -> Look<bool> {
        let from = self.at;
        // The most bytes a header and its sequences may take.
        let record = &self.record[..self.record.len().min(2 * HEADER_MAX)];
        while let len @ 1.. = record.get(self.at..).map_or(0, code_len) {
            self.at += len;
            self.codes += len;
        }
        if self.codes > HEADER_MAX {
            return Err(Stop::Short);
        }
        self.cap = (HEADER_MAX + self.codes).min(self.record.len());
        Ok(self.at > from)
    }

    /// Passes the bytes from here up to a `|`, `=` or `\\`, or an `ESC` that
    /// may start a sequence. Each piece searched is four times the last, so a
    /// long field costs a search or two and a field of `ESC`s one short one an
    /// `ESC`.
    #[cfg(feature = "format-leef")]
    #[inline]
    pub(super) fn pass_text(&mut self) {
        let mut most = 64;
        loop {
            let rest = self.record.get(self.at..self.cap).unwrap_or_default();
            let piece = &rest[..rest.len().min(most)];
            let mut len = memchr3(b'|', b'=', b'\\', piece).unwrap_or(piece.len());
            if CODED {
                len = memchr(ESC, &piece[..len]).unwrap_or(len);
            }
            self.at += len;
            if len < most {
                return;
            }
            most *= 4;
        }
    }

    /// The offsets of the next `N` pipes no backslash escapes, leaving the
    /// scan past the last. One search crosses a field.
    #[allow(
        clippy::inline_always,
        reason = "the walk is on the signature's and the read's path, and a call returns its array through memory"
    )]
    #[inline(always)]
    pub(super) fn pipes<const N: usize>(&mut self) -> Look<[usize; N]> {
        let mut ends = [0; N];
        let mut span = &self.record[..self.cap];
        for end in &mut ends {
            loop {
                let rest = span.get(self.at..).ok_or(Stop::Short)?;
                let hit = if CODED {
                    memchr3(b'|', b'\\', ESC, rest)
                } else {
                    memchr2(b'|', b'\\', rest)
                };
                self.at += hit.ok_or(Stop::Short)?;
                let byte = span[self.at];
                if byte == b'|' {
                    break;
                }
                let passed = if byte == b'\\' {
                    self.at += 1;
                    self.peek()?;
                    false
                } else {
                    self.pass()?
                };
                span = &self.record[..self.cap];
                self.at += usize::from(!passed);
            }
            *end = self.offset();
            self.at += 1;
        }
        Ok(ends)
    }

    /// The bytes from `from`, as written, to the next, with their sequences
    /// out.
    #[inline]
    pub(super) fn since(&self, from: usize) -> Cow<'r, [u8]> {
        let bytes = &self.record[from..self.at];
        let clean = CODED.then(|| stripped(bytes)).flatten();
        clean.map_or(Cow::Borrowed(bytes), Cow::Owned)
    }
}

/// A format read through [`parse`].
pub(super) trait Coloured {
    /// The marker a record opens with.
    const MARKER: &'static [u8];

    /// What the read needs of a header: where its fields end, and where the
    /// rest starts, counted with the control sequences out.
    type Head: Copy;

    /// The header at `scan`, which is past [`Self::MARKER`], leaving the scan
    /// at the first byte it didn't read. Without `CHECKED` only whether there
    /// is one is wanted, and what it says may be left out.
    fn look<const CODED: bool, const CHECKED: bool>(scan: &mut Scan<'_, CODED>)
    -> Look<Self::Head>;

    /// Whether the bytes after `head` are read as written, control sequences
    /// and all.
    #[inline]
    fn verbatim(_head: Self::Head) -> bool {
        false
    }

    /// Reads `input`, whose header is `head`, writing each value as `L` says.
    fn read<'a, 'b, L: Lend<'a, 'b>>(
        input: &'b [u8],
        head: Self::Head,
        out: &mut dyn FieldSink<'a>,
    );

    /// Where [`Self::read`] read each field of `plain`, a record with no
    /// control sequence in it, in the order it wrote them.
    fn locate(plain: &[u8], head: Self::Head) -> Vec<Range<usize>>;
}

/// The header of a record, and how the record is read past it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Header<H> {
    pub(super) head: H,
    /// The first byte the look didn't read, as written.
    end: usize,
    /// Whether a control sequence comes before `end`.
    coded: bool,
    /// How much of the record has its control sequences taken out.
    coded_len: usize,
}

/// The header of `record`, whose marker may follow control sequences.
#[inline]
pub(super) fn header<F: Coloured>(record: &[u8]) -> Look<Header<F::Head>> {
    walk::<F, true, true>(record, codes_before::<F>(record))
}

/// The length of the control sequences `record` opens with, none where its
/// marker does.
#[inline]
fn codes_before<F: Coloured>(record: &[u8]) -> usize {
    if record.starts_with(F::MARKER) {
        return 0;
    }
    record.len() - after_codes_capped(record).len()
}

/// The header of `record`, its marker past the `codes` bytes of the control
/// sequences it opens with.
#[allow(
    clippy::inline_always,
    reason = "a call returns the header through memory, which the read and the signature then copy"
)]
#[inline(always)]
fn walk<F: Coloured, const CODED: bool, const CHECKED: bool>(
    record: &[u8],
    codes: usize,
) -> Look<Header<F::Head>> {
    if !record[codes..].starts_with(F::MARKER) {
        return Err(Stop::Short);
    }
    let mut scan = Scan::<CODED> {
        record,
        cap: (HEADER_MAX + codes).min(record.len()),
        at: codes + F::MARKER.len(),
        codes,
    };
    let head = F::look::<CODED, CHECKED>(&mut scan)?;
    let coded_len = if F::verbatim(head) {
        scan.at
    } else {
        record.len()
    };
    Ok(Header {
        head,
        end: scan.at,
        coded: CODED && scan.codes > 0,
        coded_len,
    })
}

/// Whether `F` takes `record` for its own, so a signature anchored on its
/// marker says what the read does. A malformed header counts, so the read that
/// reports it is reached, and so what the header says goes unread.
#[inline]
pub(super) fn fits<F: Coloured>(record: &[u8]) -> bool {
    let found = walk::<F, true, false>(record, codes_before::<F>(record));
    !matches!(found, Err(Stop::Short))
}

impl<H> Header<H> {
    /// `input`, the header's record, as it is read past its control sequences,
    /// or `None` when it is read as it is.
    #[inline]
    fn without_codes(&self, input: &[u8]) -> Option<Vec<u8>> {
        if !self.coded && memchr(ESC, &input[self.end..self.coded_len]).is_none() {
            return None;
        }
        self.strip(input)
    }

    #[cold]
    #[inline(never)]
    fn strip(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut clean = stripped(&input[..self.coded_len])?;
        clean.extend_from_slice(&input[self.coded_len..]);
        Some(clean)
    }
}

/// `F` reading `input`: as it is when it holds no control sequence the read
/// must take out, else as a copy without them. A walk that knows no sequence
/// settles a record with no `ESC` in it, or in all a refused header may take.
///
/// # Errors
///
/// As [`crate::sub::parser::parse::Parser::parse`].
#[allow(
    clippy::inline_always,
    reason = "each format's parse has one call site, and the header's look and the read stay in one frame"
)]
#[inline(always)]
pub(super) fn parse<'a, F: Coloured>(
    input: &'a [u8],
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    let mut clean_header = None;
    if input.starts_with(F::MARKER) {
        match walk::<F, false, true>(input, 0) {
            Ok(found) => match memchr(ESC, input) {
                None => {
                    F::read::<Lent>(input, found.head, out);
                    return Ok(Parsed::Done);
                }
                Some(esc) if esc >= found.end => clean_header = Some(found),
                Some(_) => {}
            },
            Err(stop) if memchr(ESC, &input[..input.len().min(HEADER_MAX)]).is_none() => {
                return stop.refusal();
            }
            Err(_) => {}
        }
    } else if input.first() != Some(&ESC) {
        return Ok(Parsed::NoMatch);
    }
    parse_coded::<F>(input, clean_header, out)
}

/// [`parse`] of a record that holds an `ESC`, with its header where the first is past it.
#[cold]
#[inline(never)]
fn parse_coded<'a, F: Coloured>(
    input: &'a [u8],
    clean_header: Option<Header<F::Head>>,
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    let found = match clean_header.map_or_else(|| header::<F>(input), Ok) {
        Ok(found) => found,
        Err(stop) => return stop.refusal(),
    };
    match found.without_codes(input) {
        None => F::read::<Lent>(input, found.head, out),
        Some(clean) => F::read::<Copied>(&clean, found.head, out),
    }
    Ok(Parsed::Done)
}

/// [`Parser::locate_all`](crate::sub::parser::parse::Parser::locate_all) for
/// `F`: where each field of `input` was read from, a field inside a control
/// sequence's gap included, so a write-back replaces the value with the codes
/// it held and keeps the codes around it.
pub(super) fn locate_all<F: Coloured>(input: &[u8]) -> Option<Vec<Range<usize>>> {
    let found = header::<F>(input).ok()?;
    let Some(clean) = found.without_codes(input) else {
        return Some(F::locate(input, found.head));
    };
    let spans = F::locate(&clean, found.head);
    Some(written(&input[..found.coded_len], spans))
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

/// Where a test puts a control sequence in a line of `len` bytes, outside the
/// `marker` that opens it: before each byte and at the end of a short line, else
/// near both ends, near the cap and at every 251st byte.
#[cfg(test)]
fn places(len: usize, marker: usize) -> impl Iterator<Item = usize> {
    let near = move |at: usize| at <= 64 || at + 64 >= len || at.abs_diff(HEADER_MAX) <= 64;
    (0..=len).filter(move |&at| {
        (at == 0 || at >= marker) && (len <= 1024 || near(at) || at.is_multiple_of(251))
    })
}

/// The header of `line`, with a control sequence put at each of its [`places`],
/// is the header of the line without it.
#[cfg(test)]
pub(super) fn assert_header_is_the_plain_one<F: Coloured>(line: &[u8], marker: usize)
where
    F::Head: PartialEq + std::fmt::Debug,
{
    for code in [&b""[..], b"\x1b[1m", b"\x1b[0;31m\x1b[K"] {
        for at in places(line.len(), marker) {
            let coded = [&line[..at], code, &line[at..]].concat();
            let plain = stripped(&coded).unwrap_or_else(|| coded.clone());
            let want = if after_codes_capped(&coded).starts_with(F::MARKER) {
                header::<F>(&plain).map(|found| found.head)
            } else {
                Err(Stop::Short)
            };
            let want = want.map_err(|stop| match stop {
                Stop::Malformed { offset, reason } => Stop::Malformed {
                    offset: written(&coded, Some(offset..offset + 1))[0].start,
                    reason,
                },
                Stop::Short => stop,
            });
            let got = header::<F>(&coded).map(|found| found.head);
            let shown = String::from_utf8_lossy(&coded).escape_debug().to_string();
            assert_eq!(fits::<F>(&coded), want != Err(Stop::Short), "{shown}");
            assert_eq!(got, want, "{shown}");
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

/// `line` with a control sequence put at each of its [`places`] in turn: every
/// one reads as `line` does, and the parser's signature takes each one if it
/// takes `line`.
#[cfg(test)]
pub(super) fn assert_codes_change_nothing(
    parser: &dyn crate::sub::parser::parse::Parser,
    line: &[u8],
    marker: usize,
) {
    let want = read_outcome(parser, line);
    for code in [&b"\x1b[1m"[..], b"\x1b[0;31m\x1b[K"] {
        for at in places(line.len(), marker) {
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The first `N` unescaped `|` of `span`, one byte at a time, or why there
    /// are fewer.
    fn pipes_by_byte<const N: usize>(span: &[u8]) -> Look<[usize; N]> {
        let mut ends = [0; N];
        let (mut found, mut i) = (0, 0);
        while found < N {
            match span.get(i).ok_or(Stop::Short)? {
                b'\\' => i += 2,
                b'|' => {
                    ends[found] = i;
                    found += 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        Ok(ends)
    }

    fn pipes<const N: usize>(record: &[u8]) -> Look<[usize; N]> {
        let mut scan = Scan::<true> {
            record,
            cap: record.len(),
            at: 0,
            codes: 0,
        };
        scan.pipes()
    }

    proptest! {
        /// Pipes are found where a walk of one byte at a time finds them in the
        /// bytes with their control sequences out, past escapes, and a
        /// backslash at the end of the span ends the search.
        #[test]
        fn the_pipes_are_where_a_byte_walk_finds_them(
            parts in proptest::collection::vec(
                proptest::sample::select(vec![&b"|"[..], b"\\", b"a", b"=", b"\x1b", b"\x1b[1m", b"\x1b[|", b"\xFF"]),
                0..40,
            ),
        ) {
            let span = parts.concat();
            let plain = stripped(&span).unwrap_or_else(|| span.clone());
            prop_assert_eq!(pipes::<1>(&span), pipes_by_byte(&plain));
            prop_assert_eq!(pipes::<3>(&span), pipes_by_byte(&plain));
            prop_assert_eq!(pipes::<7>(&span), pipes_by_byte(&plain));
        }
    }
}
