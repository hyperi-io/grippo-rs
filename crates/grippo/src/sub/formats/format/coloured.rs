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
//! One look at the header decides a record everywhere. [`header`] looks at it
//! as written, and where that meets a control sequence it looks at
//! [`header_window`], the first [`HEADER_MAX`] bytes of the record read with
//! its codes out. The signature, the read, the write-back's locate and its
//! edits all take that look, so they agree, and a record with no header is
//! refused after reading that much of it, before anything is copied.
//! [`locate_all`] maps the read's spans back onto the line.

use std::borrow::Cow;
use std::ops::Range;

use memchr::{memchr, memchr2, memchr3};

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

/// Why a look at a header found none.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop {
    /// A control sequence comes among the bytes the look read, so they may read
    /// differently with the codes out.
    Coded,
    /// The header ends, or isn't there, in the first [`HEADER_MAX`] bytes.
    Short,
    /// A header the format refuses as malformed, from this byte.
    Malformed { offset: usize, reason: &'static str },
}

/// What a look at a header finds: the header, or why there is none.
pub(super) type Look<H> = Result<H, Stop>;

/// A format read through [`parse`].
pub(super) trait Coloured {
    /// The marker a record opens with.
    const MARKER: &'static [u8];

    /// What the read needs of a header: where its fields end, and where the
    /// rest starts.
    type Head: Copy;

    /// The header of `bytes`, which start with [`Self::MARKER`], read as far as
    /// [`HEADER_MAX`] and no further. With `CODED` it takes `bytes` as written
    /// and stops with [`Stop::Coded`] at a control sequence among the bytes it
    /// reads, and without it `bytes` are a record with its control sequences
    /// out. The bytes up to the header's end hold no control sequence.
    fn look<const CODED: bool>(bytes: &[u8]) -> Look<Self::Head>;

    /// Whether [`Self::look`] finds a header or one the format refuses as
    /// malformed, which the signature of a format takes for its own so that the
    /// read reports it. A format may skip the work of reading what it finds.
    #[inline]
    fn probe<const CODED: bool>(bytes: &[u8]) -> Look<()> {
        match Self::look::<CODED>(bytes) {
            Ok(_) | Err(Stop::Malformed { .. }) => Ok(()),
            Err(stop) => Err(stop),
        }
    }

    /// Where the bytes after `head` start. [`Self::look`] read none of them, so
    /// a control sequence there leaves the header as it is.
    fn head_end(head: Self::Head) -> usize;

    /// Where `head` says the record is read as written from, counted with the
    /// header's control sequences out, or `None` when they come out of all of
    /// it.
    #[inline]
    fn verbatim_from(_head: Self::Head) -> Option<usize> {
        None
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

/// The first `N` unescaped `|` of `bytes` at or after `from` and before `until`,
/// within the first [`HEADER_MAX`] bytes, where a backslash escapes the byte
/// after it. One search for `|`, `\` or, when `CODED`, `ESC` crosses a field. A
/// control sequence is no byte, so with `CODED` an `ESC` before the `N`th pipe,
/// or after a backslash, stops the walk with [`Stop::Coded`].
#[allow(
    clippy::inline_always,
    reason = "the walk is on the signature's and the read's path, and a call returns its array through memory"
)]
#[inline(always)]
pub(super) fn pipes<const CODED: bool, const N: usize>(
    bytes: &[u8],
    from: usize,
    until: usize,
) -> Look<[usize; N]> {
    let span = &bytes[..bytes.len().min(until).min(HEADER_MAX)];
    let mut ends = [0; N];
    let (mut found, mut i) = (0, from);
    while found < N {
        let rest = span.get(i..).ok_or(Stop::Short)?;
        let hit = if CODED {
            memchr3(b'|', b'\\', ESC, rest)
        } else {
            memchr2(b'|', b'\\', rest)
        };
        let at = i + hit.ok_or(Stop::Short)?;
        match span[at] {
            b'|' => {
                ends[found] = at;
                found += 1;
                i = at + 1;
            }
            b'\\' if !CODED || span.get(at + 1) != Some(&ESC) => i = at + 2,
            _ => return Err(Stop::Coded),
        }
    }
    Ok(ends)
}

/// What `F` makes of a record's header.
pub(super) enum Header<H> {
    /// The record isn't `F`'s: no marker, or no header in the first
    /// [`HEADER_MAX`] bytes.
    Refuse,
    /// A header `F` refuses as malformed, and where, in the record as written.
    Malformed { offset: usize, reason: &'static str },
    /// A header as written, with no control sequence in it.
    Clean(H),
    /// A header that reads as one once the control sequences among its bytes,
    /// or in front of its marker, are out.
    Coded(H),
}

/// `F`'s look at the header of `record`.
#[inline]
pub(super) fn header<F: Coloured>(record: &[u8]) -> Header<F::Head> {
    if !record.starts_with(F::MARKER) {
        return if record.first() == Some(&ESC) {
            coded_header::<F>(record)
        } else {
            Header::Refuse
        };
    }
    match F::look::<true>(record) {
        Ok(head) => Header::Clean(head),
        Err(Stop::Short) => Header::Refuse,
        Err(Stop::Malformed { offset, reason }) => Header::Malformed { offset, reason },
        Err(Stop::Coded) => coded_header::<F>(record),
    }
}

/// [`header`] for a record whose control sequences may come before its marker
/// or among its header's bytes: the marker follows the codes that open it, and
/// the [`header_window`] holds the header.
#[cold]
#[inline(never)]
fn coded_header<F: Coloured>(record: &[u8]) -> Header<F::Head> {
    if !after_codes_capped(record).starts_with(F::MARKER) {
        return Header::Refuse;
    }
    match in_window(record, F::look::<false>) {
        Ok(head) => Header::Coded(head),
        Err(Stop::Malformed { offset, reason }) => Header::Malformed {
            offset: unstripped_offset(record, offset),
            reason,
        },
        Err(Stop::Short | Stop::Coded) => Header::Refuse,
    }
}

/// Whether `F` takes `record` for its own, so a signature anchored on its
/// marker says what the read does. A malformed header counts, so the read that
/// reports it is reached.
#[inline]
pub(super) fn fits<F: Coloured>(record: &[u8]) -> bool {
    if record.starts_with(F::MARKER) {
        match F::probe::<true>(record) {
            Ok(()) => return true,
            Err(Stop::Short) => return false,
            Err(_) => {}
        }
    }
    coded_fits::<F>(record)
}

/// [`fits`] for a record whose control sequences may come before its marker or
/// among its header's bytes.
#[cold]
#[inline(never)]
fn coded_fits<F: Coloured>(record: &[u8]) -> bool {
    after_codes_capped(record).starts_with(F::MARKER)
        && in_window(record, F::probe::<false>).is_ok()
}

/// How `F` reads a record.
enum Plan<H> {
    /// It isn't `F`'s.
    No,
    /// Its header is malformed, and where.
    Malformed { offset: usize, reason: &'static str },
    /// As it is.
    Plain(H),
    /// As this copy, which has its control sequences out.
    Copy(H, Vec<u8>),
}

/// The plan for `input`, with the header looked at for control sequences. A
/// record with a clean header is read as it is unless something after the
/// header holds a control sequence, and then it is copied.
#[inline]
fn plan<F: Coloured>(input: &[u8]) -> Plan<F::Head> {
    match header::<F>(input) {
        Header::Clean(head) => {
            if memchr(ESC, &input[F::head_end(head)..]).is_none() {
                return Plan::Plain(head);
            }
            without_codes::<F>(input, head)
                .map_or(Plan::Plain(head), |clean| Plan::Copy(head, clean))
        }
        Header::Coded(head) => coded_plan::<F>(input, head),
        Header::Refuse => Plan::No,
        Header::Malformed { offset, reason } => Plan::Malformed { offset, reason },
    }
}

/// The plan for a record whose header holds a control sequence, which is read
/// from a copy without them. `head` is the look at the window, and stands where
/// the record holds no sequence to take out.
#[cold]
#[inline(never)]
fn coded_plan<F: Coloured>(input: &[u8], head: F::Head) -> Plan<F::Head> {
    let Some(clean) = without_codes::<F>(input, head) else {
        return Plan::Plain(head);
    };
    F::look::<false>(&clean).map_or(Plan::No, |head| Plan::Copy(head, clean))
}

/// How much of `input`, whose header is `head`, has its control sequences
/// taken out.
fn coded_len<F: Coloured>(input: &[u8], head: F::Head) -> usize {
    F::verbatim_from(head).map_or(input.len(), |at| unstripped_offset(input, at - 1) + 1)
}

/// `input` as `F` reads it past its control sequences, or `None` when it takes
/// none out.
fn without_codes<F: Coloured>(input: &[u8], head: F::Head) -> Option<Vec<u8>> {
    let len = coded_len::<F>(input, head);
    let mut clean = stripped(&input[..len])?;
    clean.extend_from_slice(&input[len..]);
    Some(clean)
}

/// `F` reading `input`: as it is when it holds no control sequence the read
/// must take out, else as the record without them.
///
/// A record that starts with the marker is looked at as if it had no control
/// sequence, and stands when the first one is past the header. That costs the
/// look at the header and one search for a sequence, as a record with none
/// does. A header the look refuses stands when the first [`HEADER_MAX`] bytes
/// hold no sequence, and anything else is looked at again with the sequences
/// in mind.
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
    if input.starts_with(F::MARKER) {
        match F::look::<false>(input) {
            Ok(head) => match memchr(ESC, input) {
                None => {
                    F::read::<Lent>(input, head, out);
                    return Ok(Parsed::Done);
                }
                Some(esc) if esc >= F::head_end(head) => {
                    parse_copy::<F>(input, head, out);
                    return Ok(Parsed::Done);
                }
                Some(_) => {}
            },
            // The look read bytes that hold no control sequence, so what it
            // refused stands as it is.
            Err(Stop::Short) if no_code_in_header(input) => return Ok(Parsed::NoMatch),
            Err(Stop::Malformed { offset, reason }) if no_code_in_header(input) => {
                return Err(ParseError::Malformed { offset, reason });
            }
            Err(_) => {}
        }
    } else if input.first() != Some(&ESC) {
        return Ok(Parsed::NoMatch);
    }
    parse_checked::<F>(input, out)
}

/// Whether the first [`HEADER_MAX`] bytes of `input` hold no control sequence.
#[inline]
fn no_code_in_header(input: &[u8]) -> bool {
    memchr(ESC, &input[..input.len().min(HEADER_MAX)]).is_none()
}

/// [`parse`] for a record whose header holds no control sequence and whose
/// later bytes hold one.
#[cold]
#[inline(never)]
fn parse_copy<'a, F: Coloured>(input: &'a [u8], head: F::Head, out: &mut dyn FieldSink<'a>) {
    match without_codes::<F>(input, head) {
        Some(clean) => F::read::<Copied>(&clean, head, out),
        None => F::read::<Lent>(input, head, out),
    }
}

/// [`parse`] for every record the first look doesn't settle: one that holds a
/// control sequence among its header's bytes or before its marker, or has no
/// header as it stands.
#[cold]
#[inline(never)]
fn parse_checked<'a, F: Coloured>(
    input: &'a [u8],
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    match plan::<F>(input) {
        Plan::Plain(head) => F::read::<Lent>(input, head, out),
        Plan::Copy(head, clean) => F::read::<Copied>(&clean, head, out),
        Plan::Malformed { offset, reason } => {
            return Err(ParseError::Malformed { offset, reason });
        }
        Plan::No => return Ok(Parsed::NoMatch),
    }
    Ok(Parsed::Done)
}

/// What `look` makes of the [`header_window`] of `record`, of 1 KiB and then
/// four times as much until it takes the header or the window is [`HEADER_MAX`].
/// So a look at a short header copies no more than 1 KiB.
fn in_window<T>(record: &[u8], look: impl Fn(&[u8]) -> Look<T>) -> Look<T> {
    let mut cap = 1024;
    loop {
        let seen = look(&header_window(record, cap));
        if seen.is_ok() || cap >= HEADER_MAX {
            return seen;
        }
        cap *= 4;
    }
}

/// The first `cap` bytes of `record` read with its control sequences
/// out, borrowed when it holds none there. The sequences met up to the end of
/// that stretch total at most [`HEADER_MAX`] bytes, and the window ends where
/// the first one that takes it past that begins. So it is made of at most
/// twice that as written, and the walk reads no more.
pub(super) fn header_window(record: &[u8], cap: usize) -> Cow<'_, [u8]> {
    let record = &record[..record.len().min(2 * HEADER_MAX)];
    let (mut end, mut at, mut removed) = (record.len().min(cap), 0, 0);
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

/// `input` with its control sequences out, borrowed when it holds none.
pub(super) fn plain(input: &[u8]) -> Cow<'_, [u8]> {
    stripped(input).map_or(Cow::Borrowed(input), Cow::Owned)
}

/// [`Parser::locate_all`](crate::sub::parser::parse::Parser::locate_all) for
/// `F`: where each field of `input` was read from, a field inside a control
/// sequence's gap included, so a write-back replaces the value with the codes
/// it held and keeps the codes around it.
pub(super) fn locate_all<F: Coloured>(input: &[u8]) -> Option<Vec<Range<usize>>> {
    match plan::<F>(input) {
        Plan::Plain(head) => Some(F::locate(input, head)),
        Plan::Copy(head, clean) => {
            let spans = F::locate(&clean, head);
            let gaps = Gaps::of(&input[..coded_len::<F>(input, head)]);
            Some(spans.into_iter().map(|span| gaps.span(span)).collect())
        }
        Plan::No | Plan::Malformed { .. } => None,
    }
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

/// What `header` makes of `line`, with a control sequence put at each of its
/// [`places`], is
/// what the format's look makes of the line's [`header_window`], whether
/// `header` reads the line as written or the window.
#[cfg(test)]
pub(super) fn assert_header_is_the_window<F: Coloured>(line: &[u8], marker: usize)
where
    F::Head: PartialEq + std::fmt::Debug,
{
    #[derive(Debug, PartialEq)]
    enum Seen<H> {
        None,
        Found(H),
        Malformed(usize, &'static str),
    }

    for code in [&b""[..], b"\x1b[1m", b"\x1b[0;31m\x1b[K"] {
        for at in places(line.len(), marker) {
            let coded = [&line[..at], code, &line[at..]].concat();
            let want = if after_codes_capped(&coded).starts_with(F::MARKER) {
                match F::look::<false>(&header_window(&coded, HEADER_MAX)) {
                    Ok(head) => Seen::Found(head),
                    Err(Stop::Malformed { offset, reason }) => {
                        Seen::Malformed(unstripped_offset(&coded, offset), reason)
                    }
                    Err(_) => Seen::None,
                }
            } else {
                Seen::None
            };
            let got = match header::<F>(&coded) {
                Header::Clean(head) | Header::Coded(head) => Seen::Found(head),
                Header::Malformed { offset, reason } => Seen::Malformed(offset, reason),
                Header::Refuse => Seen::None,
            };
            let shown = String::from_utf8_lossy(&coded).escape_debug().to_string();
            assert_eq!(fits::<F>(&coded), want != Seen::None, "{shown}");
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

    /// The first `N` unescaped `|` at or after `from` and before `until`, one
    /// byte at a time, or why there are fewer. With `coded` an `ESC` is no
    /// byte and a backslash before one escapes none.
    fn pipes_by_byte<const N: usize>(
        span: &[u8],
        from: usize,
        until: usize,
        coded: bool,
    ) -> Look<[usize; N]> {
        let span = &span[..span.len().min(until).min(HEADER_MAX)];
        let mut ends = [0; N];
        let (mut found, mut i) = (0, from);
        while found < N {
            match span.get(i).ok_or(Stop::Short)? {
                &ESC if coded => return Err(Stop::Coded),
                b'\\' if coded && span.get(i + 1) == Some(&ESC) => return Err(Stop::Coded),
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

    proptest! {
        /// Pipes are found where a walk of one byte at a time finds them, past
        /// escapes, and a backslash at the end of the span ends the search.
        /// With `CODED` a control sequence stops the walk where it is met.
        #[test]
        fn the_pipes_are_where_a_byte_walk_finds_them(
            span in proptest::collection::vec(
                proptest::sample::select(vec![b'|', b'\\', b'a', b'=', ESC, 0xFF]),
                0..40,
            ),
            from in 0_usize..8,
            until in 0_usize..48,
        ) {
            prop_assert_eq!(pipes::<false, 1>(&span, from, until), pipes_by_byte(&span, from, until, false));
            prop_assert_eq!(pipes::<false, 3>(&span, from, until), pipes_by_byte(&span, from, until, false));
            prop_assert_eq!(pipes::<false, 7>(&span, from, usize::MAX), pipes_by_byte(&span, from, usize::MAX, false));
            prop_assert_eq!(pipes::<true, 1>(&span, from, until), pipes_by_byte(&span, from, until, true));
            prop_assert_eq!(pipes::<true, 5>(&span, from, usize::MAX), pipes_by_byte(&span, from, usize::MAX, true));
        }
    }
}
