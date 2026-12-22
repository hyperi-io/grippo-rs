// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/leef.rs
// Purpose:   The Log Event Extended Format parser, versions 1.0 and 2.0
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `LEEF:Version|Vendor|Product|ProductVersion|EventID|` then attributes.
//!
//! LEEF 1.0 separates attributes with a tab. LEEF 2.0 adds a header field
//! naming the separator, as one character or as its code point in 1 to 4 hex
//! digits (`x5E`, `0x5E`, `x2022`), with a tab when it is empty. A 2.0 header
//! whose sixth field holds `=` has left the separator out: that field is the
//! first attribute, and a tab separates them. Each attribute is `key=value`,
//! split at its first `=`. The header's pipes, and that first `=` when the
//! separator is left out, fall in the record's first 16 KiB.
//!
//! A line that holds terminal control sequences, such as the colours a
//! terminal or `grep --color` writes, reads as the line without them. Its
//! `LEEF:` may follow some, and its fields are copied from the line they were
//! taken out of. A header that names `ESC` as the separator has no colour
//! codes among its attributes, which are read as written.

use std::ops::Range;

use memchr::{memchr, memchr3, memmem};

use super::coloured::{self, Coloured, Copied, Header, Lend, Look, Stop};
use crate::sub::core::path::key_part_flagged;
use crate::sub::core::terminal::ESC;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, ParseError, Parsed, Parser, trim_end_by};
use crate::sub::signature::signature::Signature;

/// The header field names, in order.
pub const HEADER: [&str; 5] = [
    "version",
    "vendor",
    "product",
    "product_version",
    "event_id",
];

/// The LEEF parser, registered as `leef`.
#[derive(Debug, Clone)]
pub struct Leef {
    signature: Signature,
}

impl Default for Leef {
    fn default() -> Self {
        Self::new()
    }
}

impl Leef {
    /// A LEEF parser.
    ///
    /// # Panics
    ///
    /// Never: the signature's literal is fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored(["LEEF:"])
            .after_codes_capped()
            .verify(|span, _| coloured::fits::<Record>(span))
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: `LEEF:` is a non-empty literal"));
        Self { signature }
    }
}

/// What separates a record's attributes: the UTF-8 bytes of one character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Separator {
    bytes: [u8; 4],
    len: usize,
}

impl Separator {
    const fn of(c: char) -> Self {
        let mut bytes = [0; 4];
        let len = c.encode_utf8(&mut bytes).len();
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Where `hay` first holds the separator.
    fn find(&self, hay: &[u8]) -> Option<usize> {
        match self.as_bytes() {
            &[byte] => memchr(byte, hay),
            bytes => memmem::find(hay, bytes),
        }
    }
}

/// LEEF 2.0's separator field: one character, or its code point as `xH` to
/// `xHHHH` or `0xH` to `0xHHHH`. Empty is a tab.
fn separator(field: &[u8]) -> Option<Separator> {
    if field.is_empty() {
        return Some(TAB);
    }
    let hex = field
        .strip_prefix(b"0x")
        .or_else(|| field.strip_prefix(b"x"))
        .filter(|h| (1..=4).contains(&h.len()) && h.iter().all(u8::is_ascii_hexdigit));
    if let Some(digits) = hex {
        let code = digits.iter().fold(0, |code, &digit| {
            code << 4 | char::from(digit).to_digit(16).unwrap_or_default()
        });
        return char::from_u32(code).map(Separator::of);
    }
    let mut chars = std::str::from_utf8(field).ok()?.chars();
    let one = chars.next()?;
    chars.next().is_none().then(|| Separator::of(one))
}

/// A tab, which separates the attributes of a header that names no other.
const TAB: Separator = Separator::of('\t');

/// What a header says of its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Head {
    /// Where each of the five header fields ends.
    ends: [usize; 5],
    /// What separates the attributes.
    sep: Separator,
    /// Where the attributes start.
    attrs_at: usize,
    /// The first byte the look didn't read: the attributes' start, or for a
    /// header with the separator left out the `=` that says so.
    end: usize,
}

const BAD_SEPARATOR: &str =
    "a LEEF 2.0 separator that is not one character or its code point as xH to xHHHH";

impl Parser for Leef {
    fn name(&self) -> &'static str {
        "leef"
    }

    /// It has no settings, so every instance is the stock one.
    fn is_stock(&self) -> bool {
        true
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn hands_on_body(&self) -> bool {
        false
    }

    /// The reader undoes no escape, so a value goes in as it is, and is
    /// refused where it would end its field early: a header field holding an
    /// unescaped `|` or ending in a lone `\`, an attribute holding the
    /// separator or ending in a line end.
    fn escape_value(
        &self,
        input: &[u8],
        field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        if field < HEADER.len() {
            let mut i = 0;
            while i < value.len() {
                match value[i] {
                    b'\\' => i += 2,
                    b'|' => return None,
                    _ => i += 1,
                }
            }
            if i > value.len() {
                return None;
            }
        } else {
            let sep = if input.is_empty() {
                TAB
            } else {
                match coloured::header::<Record>(input) {
                    Header::Clean(head) | Header::Coded(head) => head.sep,
                    Header::Refuse | Header::Malformed { .. } => return None,
                }
            };
            if sep.find(value).is_some() || matches!(value.last(), Some(b'\n' | b'\r')) {
                return None;
            }
        }
        out.extend_from_slice(value);
        Some(at)
    }

    fn locate_all(&self, input: &[u8]) -> Option<Vec<Range<usize>>> {
        coloured::locate_all::<Record>(input)
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        coloured::parse::<Record>(input, out)
    }
}

/// The header of `bytes`, which start with `LEEF:`: the five pipes, and for a
/// 2.0 header what follows the fifth. Its sixth field names the separator,
/// unless an `=` comes first, when that field is the first attribute and a tab
/// separates them. [`sixth`] finds which in one pass, so a complete header costs
/// no more of the record than its own bytes.
/// With `CHECKED` the sixth field is read as a separator, and a malformed one
/// stops the look.
#[allow(
    clippy::inline_always,
    reason = "a look that isn't inlined returns its header through memory, which the read and the signature then copy"
)]
#[inline(always)]
fn head<const CODED: bool, const CHECKED: bool>(bytes: &[u8]) -> Look<Head> {
    let ends = coloured::pipes::<CODED, 5>(bytes, 5, coloured::HEADER_MAX)?;
    let from = ends[4] + 1;
    if !bytes[5..ends[0]].starts_with(b"2") {
        return Ok(Head {
            ends,
            sep: TAB,
            attrs_at: from,
            end: from,
        });
    }
    match sixth::<CODED>(bytes, from)? {
        Sixth::Pipe(sixth) => {
            let sep = if CHECKED {
                separator(&bytes[from..sixth]).ok_or(Stop::Malformed {
                    offset: from,
                    reason: BAD_SEPARATOR,
                })?
            } else {
                TAB
            };
            Ok(Head {
                ends,
                sep,
                attrs_at: sixth + 1,
                end: sixth + 1,
            })
        }
        Sixth::Eq(eq) => Ok(Head {
            ends,
            sep: TAB,
            attrs_at: from,
            end: eq,
        }),
    }
}

/// What ends a 2.0 header's sixth field first.
enum Sixth {
    /// An unescaped `|`: the field names the separator.
    Pipe(usize),
    /// An `=`, escaped or not: the field is the first attribute.
    Eq(usize),
}

/// The first unescaped `|` or `=` at or after `from` in the first
/// [`coloured::HEADER_MAX`] bytes. A backslash escapes the byte after it, except
/// that an `=` there still ends the field. One search for `|`, `=` or `\` crosses
/// it. A control sequence is no byte, so with `CODED` an `ESC` before the byte
/// that ends the field, or after a backslash, stops the look with [`Stop::Coded`].
#[allow(
    clippy::inline_always,
    reason = "the look is on the signature's and the read's path, and a call returns its result through memory"
)]
#[inline(always)]
fn sixth<const CODED: bool>(bytes: &[u8], from: usize) -> Look<Sixth> {
    let span = &bytes[..bytes.len().min(coloured::HEADER_MAX)];
    let mut i = from;
    loop {
        let rest = span.get(i..).ok_or(Stop::Short)?;
        let Some(hit) = memchr3(b'|', b'=', b'\\', rest) else {
            return Err(if CODED && memchr(ESC, rest).is_some() {
                Stop::Coded
            } else {
                Stop::Short
            });
        };
        if CODED && memchr(ESC, &rest[..hit]).is_some() {
            return Err(Stop::Coded);
        }
        let at = i + hit;
        match span[at] {
            b'|' => return Ok(Sixth::Pipe(at)),
            b'=' => return Ok(Sixth::Eq(at)),
            _ => match span.get(at + 1) {
                Some(b'=') => return Ok(Sixth::Eq(at + 1)),
                Some(&ESC) if CODED => return Err(Stop::Coded),
                _ => i = at + 2,
            },
        }
    }
}

/// The LEEF reader [`coloured::parse`] runs.
struct Record;

impl Coloured for Record {
    const MARKER: &'static [u8] = b"LEEF:";

    type Head = Head;

    #[allow(
        clippy::inline_always,
        reason = "a look that isn't inlined returns its header through memory, which the read and the signature then copy"
    )]
    #[inline(always)]
    fn look<const CODED: bool>(bytes: &[u8]) -> Look<Head> {
        head::<CODED, true>(bytes)
    }

    /// As [`Self::look`], without reading the separator field a 2.0 header
    /// names, which a malformed one is counted a header for.
    #[allow(
        clippy::inline_always,
        reason = "the signature's check of a header runs on every record the format's marker opens"
    )]
    #[inline(always)]
    fn probe<const CODED: bool>(bytes: &[u8]) -> Look<()> {
        match head::<CODED, false>(bytes) {
            Ok(_) | Err(Stop::Malformed { .. }) => Ok(()),
            Err(stop) => Err(stop),
        }
    }

    fn head_end(head: Head) -> usize {
        head.end
    }

    /// The attributes of a header that names `ESC` as their separator hold no
    /// control sequences.
    fn verbatim_from(head: Head) -> Option<usize> {
        (head.sep.as_bytes() == [ESC]).then_some(head.attrs_at)
    }

    fn locate(plain: &[u8], head: Head) -> Vec<Range<usize>> {
        let mut spans = coloured::Spans::new(plain);
        read::<Copied>(plain, head, &mut spans);
        spans.into_ranges()
    }

    fn read<'a, 'b, L: Lend<'a, 'b>>(input: &'b [u8], head: Head, out: &mut dyn FieldSink<'a>) {
        read::<L>(input, head, out);
    }
}

/// Reads `input`, which starts `LEEF:` and has the header `head`, writing its
/// fields as `L` says.
#[inline]
fn read<'a, 'b, L: Lend<'a, 'b>>(input: &'b [u8], head: Head, out: &mut dyn FieldSink<'a>) {
    let mut start = 5;
    for (name, end) in HEADER.iter().zip(head.ends) {
        L::put(out, name, &input[start..end]);
        start = end + 1;
    }
    let end = trim_end_by(input, b"\n\r").len();
    let attrs = &input[head.attrs_at.min(end)..end];
    match head.sep.as_bytes() {
        &[byte] => attributes::<L>(attrs, 1, |rest| memchr(byte, rest), out),
        bytes => attributes::<L>(attrs, bytes.len(), |rest| memmem::find(rest, bytes), out),
    }
}

/// Writes each `key=value` attribute of `attrs`. `find` gives where the next
/// separator is in what is left, and `width` is how long the separator is.
#[inline]
fn attributes<'a, 'b, L: Lend<'a, 'b>>(
    attrs: &'b [u8],
    width: usize,
    find: impl Fn(&[u8]) -> Option<usize>,
    out: &mut dyn FieldSink<'a>,
) {
    // A valid whole holds a valid key, so only a record that isn't checks each.
    let text = std::str::from_utf8(attrs).ok();
    let mut from = 0;
    loop {
        let rest = &attrs[from..];
        let found = find(rest);
        let pair = &rest[..found.unwrap_or(rest.len())];
        let mut quoted = false;
        let eq = pair.iter().position(|&b| {
            quoted |= matches!(b, b'.' | b'[' | b']' | b'"');
            b == b'='
        });
        if let Some(eq) = eq.filter(|&eq| eq > 0)
            && let Some(key) = text.map_or_else(
                || std::str::from_utf8(&pair[..eq]).ok(),
                |text| text.get(from..from + eq),
            )
        {
            L::put(out, &key_part_flagged(key, quoted), &pair[eq + 1..]);
        }
        let Some(at) = found else { break };
        from += at + width;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::core::path::key_part;
    use crate::sub::parser::parse::{FieldValue, Fields, Hint};

    fn parse(line: &str) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        let p = Leef::new().parse(line.as_bytes(), &mut out);
        let fields = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (p, fields)
    }

    fn get<'f>(fields: &'f [(String, String)], name: &str) -> Option<&'f str> {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The outcome and the fields `parse` gives `line`.
    fn read(line: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
        let mut out = Fields::new();
        let outcome = Leef::new().parse(line, &mut out);
        let fields = out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec()));
        (format!("{outcome:?}"), fields.collect())
    }

    /// The first unescaped `|` at or after `i` in the first `HEADER_MAX` bytes
    /// of `span`, one byte at a time.
    fn next_pipe(span: &[u8], mut i: usize) -> Option<usize> {
        let span = &span[..span.len().min(coloured::HEADER_MAX)];
        loop {
            match span.get(i)? {
                b'\\' => i += 2,
                b'|' => return Some(i),
                _ => i += 1,
            }
        }
    }

    /// The header of `input`, found as a reader of the whole record finds it:
    /// the five pipes, then for a 2.0 header the sixth field up to its pipe or
    /// the cap, which holds the first attribute when it holds an `=`.
    fn head_by_search(input: &[u8]) -> Look<Head> {
        let mut ends = [0; 5];
        let mut from = 5;
        for end in &mut ends {
            *end = next_pipe(input, from).ok_or(Stop::Short)?;
            from = *end + 1;
        }
        if !input[5..ends[0]].starts_with(b"2") {
            return Ok(Head {
                ends,
                sep: TAB,
                attrs_at: from,
                end: from,
            });
        }
        let sixth = next_pipe(input, from);
        let cap = input.len().min(coloured::HEADER_MAX);
        let field = &input[from..sixth.unwrap_or(cap)];
        if let Some(eq) = field.iter().position(|&b| b == b'=') {
            return Ok(Head {
                ends,
                sep: TAB,
                attrs_at: from,
                end: from + eq,
            });
        }
        let sixth = sixth.ok_or(Stop::Short)?;
        let sep = separator(field).ok_or(Stop::Malformed {
            offset: from,
            reason: BAD_SEPARATOR,
        })?;
        Ok(Head {
            ends,
            sep,
            attrs_at: sixth + 1,
            end: sixth + 1,
        })
    }

    /// What `line` read as when each attribute was found by a `memmem` search
    /// for the separator and each key was checked as UTF-8 and read again for
    /// quotes, and the header was found by a search for each pipe.
    fn by_search(line: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
        fn walk<'a>(input: &'a [u8], out: &mut Fields<'a>) -> Result<Parsed, ParseError> {
            if !input.starts_with(b"LEEF:") {
                return Ok(Parsed::NoMatch);
            }
            let head = match head_by_search(input) {
                Ok(head) => head,
                Err(Stop::Malformed { offset, reason }) => {
                    return Err(ParseError::Malformed { offset, reason });
                }
                Err(_) => return Ok(Parsed::NoMatch),
            };
            let (sep, attrs_at) = (head.sep, head.attrs_at);
            let mut start = 5;
            for (name, end) in HEADER.iter().zip(head.ends) {
                out.field(name, FieldValue::borrowed(&input[start..end], Hint::Text));
                start = end + 1;
            }
            let end = trim_end_by(input, b"\n\r").len();
            let mut rest = Some(&input[attrs_at.min(end)..end]);
            while let Some(current) = rest {
                let pair = if let Some(at) = memmem::find(current, sep.as_bytes()) {
                    rest = Some(&current[at + sep.len..]);
                    &current[..at]
                } else {
                    rest = None;
                    current
                };
                let Some(eq) = pair.iter().position(|&b| b == b'=') else {
                    continue;
                };
                let Ok(key) = std::str::from_utf8(&pair[..eq]) else {
                    continue;
                };
                if !key.is_empty() {
                    let name = key_part(std::borrow::Cow::Borrowed(key));
                    out.field(&name, FieldValue::borrowed(&pair[eq + 1..], Hint::Text));
                }
            }
            Ok(Parsed::Done)
        }
        let mut out = Fields::new();
        let outcome = walk(line, &mut out);
        let fields = out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec()));
        (format!("{outcome:?}"), fields.collect())
    }

    #[cfg(feature = "record")]
    #[test]
    fn a_dotted_attribute_key_is_written_quoted_and_reads_back_whole() {
        for (name, value) in [(r#"["a.b"]"#, "1"), ("c", "2")] {
            let mut out = Fields::new();
            Leef::new()
                .parse(
                    b"LEEF:1.0|Microsoft|MSExchange|4.0 SP1|15345|a.b=1\tc=2\n",
                    &mut out,
                )
                .unwrap();
            let got = out
                .get(name)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
            assert_eq!(got.as_deref(), Some(value), "{name}");
            {
                use crate::sub::record::record::Record;
                let keys: Vec<_> = crate::sub::core::path::keys(name).collect();
                let at = (&out).find(&keys[..]).unwrap();
                assert_eq!((&out).text(at).unwrap(), value, "{name}");
            }
        }
    }

    #[test]
    fn leef_1_uses_tabs() {
        let (p, f) = parse(
            "LEEF:1.0|Microsoft|MSExchange|4.0 SP1|15345|src=10.50.1.1\tdst=2.10.20.20\tsev=5\n",
        );
        assert!(matches!(p, Ok(Parsed::Done)));
        assert_eq!(get(&f, "vendor"), Some("Microsoft"));
        assert_eq!(get(&f, "product_version"), Some("4.0 SP1"));
        assert_eq!(get(&f, "event_id"), Some("15345"));
        assert_eq!(get(&f, "src"), Some("10.50.1.1"));
        assert_eq!(get(&f, "sev"), Some("5"));
    }

    #[test]
    fn leef_2_names_its_separator() {
        let (_, f) =
            parse("LEEF:2.0|Lancope|StealthWatch|1.0|41|^|src=10.0.1.8^dst=10.0.0.5^msg=a=b c");
        assert_eq!(get(&f, "dst"), Some("10.0.0.5"));
        assert_eq!(
            get(&f, "msg"),
            Some("a=b c"),
            "a value keeps every = after the first"
        );
        let (_, f) = parse("LEEF:2.0|V|P|1|E|x7C|a=1|b=2");
        assert_eq!(get(&f, "b"), Some("2"), "x7C is |");
        let (_, f) = parse("LEEF:2.0|V|P|1|E|0x5E|a=1^b=2");
        assert_eq!(get(&f, "b"), Some("2"));
        let (_, f) = parse("LEEF:2.0|V|P|1|E||a=1\tb=2");
        assert_eq!(get(&f, "b"), Some("2"), "an empty separator field is a tab");
    }

    /// The separator as the IBM guide writes it: a code point of 1 to 4 hex
    /// digits, or a character of more than one byte, and a header that leaves
    /// the field out.
    #[test]
    fn leef_2_separators_are_characters_and_code_points() {
        let cases = [
            ("LEEF:2.0|V|P|1|E|x2022|a=1\u{2022}b=2", "b"),
            ("LEEF:2.0|V|P|1|E|0x2022|a=1\u{2022}b=2", "b"),
            ("LEEF:2.0|V|P|1|E|\u{2022}|a=1\u{2022}b=2", "b"),
            ("LEEF:2.0|V|P|1|E|x5|a=1\u{5}b=2", "b"),
            ("LEEF:2.0|V|P|1|E|xe9|a=1\u{e9}b=2", "b"),
            ("LEEF:2.0|V|P|1|E|a=1\tb=2", "b"),
            ("LEEF:2.0|V|P|1|E|a=1\tb=x|y", "b"),
        ];
        for (line, key) in cases {
            let (p, f) = parse(line);
            assert!(matches!(p, Ok(Parsed::Done)), "{line:?}: {p:?}");
            assert_eq!(get(&f, "a"), Some("1"), "{line:?}");
            assert!(get(&f, key).is_some(), "{line:?}: {f:?}");
        }
        let (_, f) = parse("LEEF:2.0|V|P|1|E|a=1\tb=x|y");
        assert_eq!(get(&f, "b"), Some("x|y"));
        for bad in [
            "LEEF:2.0|V|P|1|E|xD800|a=1",
            "LEEF:2.0|V|P|1|E|x12345|a=1",
            "LEEF:2.0|V|P|1|E|xZZ|a=1",
            "LEEF:2.0|V|P|1|E|ab|a=1",
        ] {
            assert!(
                matches!(parse(bad).0, Err(ParseError::Malformed { .. })),
                "{bad}"
            );
        }
    }

    /// A header that names `ESC` as the separator has no colour codes among
    /// its attributes: they are read, located and written back as they are,
    /// with the header coloured or not.
    #[test]
    fn an_escape_named_as_the_separator_is_no_colour_code() {
        let parser = Leef::new();
        for named in ["x1B", "0x1b", "x001B", "\u{1b}"] {
            for (before, vendor) in [
                ("", "V"),
                ("\u{1b}[32m", "V"),
                ("", "V\u{1b}[0m"),
                ("\u{1b}[1m", "\u{1b}[31mV"),
            ] {
                let line =
                    format!("{before}LEEF:2.0|{vendor}|P|1|E|{named}|a=1\u{1b}[foo]=2\u{1b}[0m");
                let (got, fields) = parse(&line);
                assert!(matches!(got, Ok(Parsed::Done)), "{line:?}: {got:?}");
                let attrs =
                    [("a", "1"), (r#"["[foo]"]"#, "2")].map(|(n, v)| (n.to_owned(), v.to_owned()));
                assert_eq!(fields[HEADER.len()..], attrs, "{line:?}");
                assert_eq!(get(&fields, "vendor"), Some("V"), "{line:?}");
                let spans = parser.locate_all(line.as_bytes()).unwrap();
                let found: Vec<&str> = spans.into_iter().map(|span| &line[span]).collect();
                let want: Vec<&str> = fields.iter().map(|(_, v)| v.as_str()).collect();
                assert_eq!(found, want, "{line:?}");
                assert_eq!(escaped(&line, 5, "x\u{1b}y"), None, "{line:?}");
                assert_eq!(escaped(&line, 5, "xy").as_deref(), Some("xy"), "{line:?}");
            }
        }
    }

    /// Real LEEF in syslog from the corpus: every record's attributes split.
    #[test]
    fn corpus_records_split_into_attributes() {
        use grippo_testkit::corpus;
        let mut records = 0;
        for (_, _, bytes) in corpus::files("leef") {
            for (_, line) in corpus::lines(&bytes) {
                let Some(at) = memmem::find(line, b"LEEF:") else {
                    continue;
                };
                assert_eq!(read(&line[at..]), by_search(&line[at..]));
                for broken in corpus::utf8_variants(&line[at..]) {
                    assert_eq!(read(&broken), by_search(&broken));
                }
                let mut out = Fields::new();
                let got = Leef::new().parse(&line[at..], &mut out);
                assert!(matches!(got, Ok(Parsed::Done)), "{got:?}");
                assert!(
                    out.len() > HEADER.len(),
                    "{}",
                    String::from_utf8_lossy(line)
                );
                records += 1;
            }
        }
        assert!(records > 0, "no LEEF record in the corpus");
    }

    /// Real LEEF from the corpus, wrapped in colour codes anywhere a terminal
    /// writes them, reads as the same record without them.
    #[test]
    fn coloured_corpus_records_read_as_the_plain_ones() {
        use grippo_testkit::corpus;
        let mut records = 0;
        for (_, _, bytes) in corpus::files("leef") {
            for (_, line) in corpus::lines(&bytes) {
                let Some(at) = memmem::find(line, b"LEEF:") else {
                    continue;
                };
                let rec = &line[at..];
                let plain = read(rec);
                assert!(plain.0.contains("Done"), "{plain:?}");
                let attrs_at = Record::look::<false>(rec)
                    .expect("a corpus record has a header")
                    .attrs_at;
                for (place, line) in coloured::colourings(rec, attrs_at) {
                    assert_eq!(
                        read(&line),
                        plain,
                        "{place}: {}",
                        String::from_utf8_lossy(&line).escape_debug()
                    );
                }
                records += 1;
            }
        }
        assert!(records > 0, "no LEEF record in the corpus");
    }

    /// A control sequence at any byte of a LEEF record, an escaped header
    /// delimiter and a 2.0 separator field among them, reads as the record
    /// without it, and the signature takes whatever the reader does.
    #[test]
    fn a_code_at_any_byte_reads_as_the_record_without_it() {
        use grippo_testkit::corpus;

        let parser = Leef::new();
        let by_hand: &[&[u8]] = &[
            b"LEEF:1.0|V\\\\|P|1|E|a=1\tb=2",
            b"LEEF:1.0|a\\|b|P|1|E|a=1",
            b"LEEF:1.0|V\\\\\\|P|1|E|a=1",
            b"LEEF:2.0|V|P|1|E|^|a=1^b=2",
            b"LEEF:2.0|V|P|1|E|a=1\tb=2",
            b"LEEF:1.0|V\\|P|1|E|a=1",
            b"LEEF:1.0|V\\\\|P|1|E|a=1",
            b"LEEF:1.0|V|P|1|E",
        ];
        for line in by_hand {
            coloured::assert_codes_change_nothing(&parser, line, 5);
        }
        let mut records = 0;
        for (_, _, bytes) in corpus::files("leef") {
            for (_, line) in corpus::lines(&bytes) {
                let Some(at) = memmem::find(line, b"LEEF:") else {
                    continue;
                };
                coloured::assert_codes_change_nothing(&parser, &line[at..], 5);
                records += 1;
            }
        }
        assert!(records > 0, "no LEEF record in the corpus");
    }

    /// A header's pipes, or a 2.0 header's first `=` when it names no
    /// separator, all lie in the first `HEADER_MAX` bytes of the record read
    /// without its codes: the last of them at the last of those bytes reads,
    /// one byte on it doesn't, and a code at any byte changes neither.
    #[test]
    fn a_header_must_close_inside_the_cap() {
        let parser = Leef::new();
        let max = coloured::HEADER_MAX;
        let rows: [(&str, [Vec<u8>; 2]); 2] = [
            (
                "fifth pipe",
                [max - 16, max - 15]
                    .map(|vendor| [&b"LEEF:1.0|"[..], &vec![b'v'; vendor], b"|P|1|E|a=1"].concat()),
            ),
            (
                "first key",
                [max - 18, max - 17]
                    .map(|key| [&b"LEEF:2.0|V|P|1|E|"[..], &vec![b'k'; key], b"=1\tb=2"].concat()),
            ),
        ];
        for (name, [fits, over]) in rows {
            assert_eq!(coloured::read_outcome(&parser, &fits).0, "done", "{name}");
            assert_eq!(
                coloured::read_outcome(&parser, &over).0,
                "no match",
                "{name}"
            );
            coloured::assert_codes_change_nothing(&parser, &fits, 5);
            coloured::assert_codes_change_nothing(&parser, &over, 5);
        }
    }

    /// A header read as written is the header of its window, with a code at
    /// any byte, for headers that end before and at the cap, for 1.0 and 2.0,
    /// and for the separator an edit reads from it.
    #[test]
    fn a_header_is_the_header_of_its_window() {
        let last = coloured::HEADER_MAX - 17;
        for vendor in [0, 1, 200, last - 1, last, last + 1] {
            for (head, tail) in [
                (&b"LEEF:1.0|"[..], &b"|P|1|E|a=1"[..]),
                (b"LEEF:2.0|", b"|P|1|E|^|a=1^b=2"),
                (b"LEEF:2.0|", b"|P|1|E|a\\=1|b"),
                (b"LEEF:2.0|", b"|P|1|E|ab|a=1"),
            ] {
                let line = [head, &vec![b'v'; vendor], tail].concat();
                coloured::assert_header_is_the_window::<Record>(&line, 5);
            }
        }
        let longest = coloured::HEADER_MAX - 18;
        for len in [longest - 1, longest, longest + 1] {
            for tail in [&b"|a=1"[..], b"=1", b""] {
                let line = [&b"LEEF:2.0|V|P|1|E|"[..], &vec![b'k'; len], tail].concat();
                coloured::assert_header_is_the_window::<Record>(&line, 5);
            }
        }
        for line in [
            &b"LEEF:1.0|V\\|P|1|E|a=1"[..],
            b"LEEF:1.0|V\\\\|P|1|E|a=1",
            b"LEEF:1.0|V|P|1|E",
            b"LEEF:2.0|V|P|1|E|a=1\tb=x|y",
            b"LEEF:2.0|V|P|1|E|xZZ|a=1",
            b"LEEF:2.0|V|P|1|E|",
            b"LEEF:2.0|V|P|1|E|\\=|a=1",
            b"LEEF:2.0|V|P|1|E|\\|=|a",
            b"LEEF:2.0|V|P|1|E|^|\\=1^b",
            b"LEEF:2.0|V|P|1|E|ab\\",
        ] {
            coloured::assert_header_is_the_window::<Record>(line, 5);
        }
    }

    /// The codes in front of a header's last pipe total at most
    /// `HEADER_MAX` bytes, so a record with more is refused before it is read.
    #[test]
    fn a_header_holds_at_most_the_cap_of_codes() {
        let parser = Leef::new();
        let line =
            |codes: usize| [&b"LEEF:1.0|"[..], &b"\x1b[1m".repeat(codes), b"V|P|1|E|a=1"].concat();
        let fits = line(coloured::HEADER_MAX / 4);
        assert_eq!(coloured::read_outcome(&parser, &fits).0, "done");
        assert!(parser.signature().may_match(&fits));
        let over = line(coloured::HEADER_MAX / 4 + 1);
        assert_eq!(coloured::read_outcome(&parser, &over).0, "no match");
        assert!(!parser.signature().may_match(&over));
        assert_eq!(parser.locate_all(&over), None);
    }

    /// Where each field of a coloured record was read from is where the line
    /// holds it: the value with its codes stripped is what the reader wrote,
    /// a code inside a value is inside its range, and the ranges don't overlap.
    #[test]
    fn a_coloured_records_fields_are_located_in_the_line() {
        use crate::sub::core::terminal::stripped;
        use grippo_testkit::corpus;

        let parser = Leef::new();
        let (mut records, mut inside) = (0, 0);
        for (_, _, bytes) in corpus::files("leef") {
            for (_, line) in corpus::lines(&bytes) {
                let Some(at) = memmem::find(line, b"LEEF:") else {
                    continue;
                };
                let rec = &line[at..];
                let attrs_at = Record::look::<false>(rec)
                    .expect("a corpus record has a header")
                    .attrs_at;
                for (place, line) in coloured::colourings(rec, attrs_at) {
                    let spans = parser
                        .locate_all(&line)
                        .unwrap_or_else(|| panic!("{place}: no places"));
                    let mut out = Fields::new();
                    parser.parse(&line, &mut out).unwrap();
                    assert_eq!(spans.len(), out.len(), "{place}");
                    let mut after = 0;
                    for ((name, value), span) in out.iter().zip(&spans) {
                        assert!(
                            after <= span.start && span.end <= line.len(),
                            "{place} {name}"
                        );
                        after = span.end;
                        let found = &line[span.clone()];
                        let clean = stripped(found).unwrap_or_else(|| found.to_vec());
                        assert_eq!(clean, value.bytes.as_ref(), "{place} {name}");
                        inside += usize::from(found.contains(&ESC));
                    }
                }
                records += 1;
            }
        }
        assert!(records > 0, "no LEEF record in the corpus");
        assert!(inside > 0, "no field held a code");
    }

    /// The attribute separator a 2.0 header names is read from the header with
    /// its codes out, so a value holding it is refused in a coloured record too.
    #[test]
    fn a_coloured_headers_separator_is_the_one_a_value_is_checked_against() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("\x1b[32mLEEF:2.0|V|P|1|E|^|a=1^b=2", "x^y", None),
            ("\x1b[32mLEEF:2.0|V|P|1|E|^|a=1^b=2", "x\ty", Some("x\ty")),
            ("LEEF:2.0|V\x1b[0m|P|1|E|^|a=1^b=2", "x^y", None),
            ("LEEF:2.0|V|P|1|E|\x1b[1m^|a=1^b=2", "x^y", None),
            ("\x1b[32mLEEF:1.0|V|P|1|E|a=1\tb=2", "x\ty", None),
            ("\x1b[32mLEEF:1.0|V|P|1|E|a=1\tb=2", "x^y", Some("x^y")),
        ];
        for &(record, value, want) in cases {
            let got = escaped(record, 5, value);
            assert_eq!(got.as_deref(), want, "{record:?} {value:?}");
        }
    }

    /// The separator read from a record's header is the one read from the
    /// whole record with its codes out, with a code at any byte of it.
    #[test]
    fn the_separator_from_the_header_is_the_one_from_the_whole_record() {
        use grippo_testkit::corpus;

        let want = |line: &[u8]| {
            Record::look::<false>(&coloured::plain(line))
                .ok()
                .map(|head| head.sep.as_bytes().to_vec())
        };
        let got = |line: &[u8]| match coloured::header::<Record>(line) {
            Header::Clean(head) | Header::Coded(head) => Some(head.sep.as_bytes().to_vec()),
            Header::Refuse | Header::Malformed { .. } => None,
        };
        let mut lines: Vec<Vec<u8>> = [
            &b"LEEF:1.0|V|P|1|E|a=1\tb=2"[..],
            b"LEEF:1.0|V|P|1|E",
            b"LEEF:2.0|V|P|1|E|a=1\tb=2",
            b"LEEF:2.0|V|P|1|E|ab",
            b"LEEF:2.0|V|P|1|E|a=1\tb=x|y",
            b"LEEF:2.0|V|P|1|E|a\\=1|b",
            b"LEEF:2.0|V|P|1|E|^|a=1^b=x|y",
            b"LEEF:2.0|V|P|1|E|^|a=1^b=2",
            b"LEEF:2.0|V|P|1|E||a=1\tb=2",
            b"LEEF:2.0|V|P|1|E|x5E|a=1^b=2",
            b"LEEF:2.0|V|P|1|E|0x2022|a=1\xe2\x80\xa2b=2",
            b"LEEF:2.0|V|P|1|E|xZZ|a=1",
            b"LEEF:2.0|V|P|1|E|^\\|a=1",
            b"LEEF:2.0|V|P\\|1|E|^|a=1",
        ]
        .iter()
        .map(|line| line.to_vec())
        .collect();
        for (_, _, bytes) in corpus::files("leef") {
            for (_, line) in corpus::lines(&bytes) {
                if let Some(at) = memmem::find(line, b"LEEF:") {
                    lines.push(line[at..].to_vec());
                }
            }
        }
        for line in &lines {
            for code in [&b"\x1b[1m"[..], b"\x1b[0;31m\x1b[K"] {
                for at in std::iter::once(0).chain(5..=line.len()) {
                    let coloured = [&line[..at], code, &line[at..]].concat();
                    assert_eq!(
                        got(&coloured),
                        want(&coloured),
                        "{}",
                        String::from_utf8_lossy(&coloured).escape_debug()
                    );
                }
            }
            assert_eq!(got(line), want(line), "{}", line.escape_ascii());
        }
    }

    /// What a colour code does to a record that holds one: nothing a reader
    /// sees, and no code the reader can't tell is one.
    #[test]
    fn colour_codes_change_a_read_only_where_they_are_codes() {
        // (line, outcome, a field it reads)
        let cases: &[(&str, &str, Option<(&str, &str)>)] = &[
            ("\x1b[32mLEEF:1.0|V|P|1|E|a=1", "Done", Some(("a", "1"))),
            ("LEEF:1.0|V|P|1|E|a=1\x1b[0m2", "Done", Some(("a", "12"))),
            (
                "LEEF:1.0|V|P|1|E|a=x\x1b[31",
                "Done",
                Some(("a", "x\x1b[31")),
            ),
            ("LEEF:1.0|V|P|1|E|a=\x1b[31 y", "Done", Some(("a", ""))),
            (
                "LEEF:\x1b[1m2.0\x1b[0m|V|P|1|E|^|a=1^b=2",
                "Done",
                Some(("b", "2")),
            ),
            ("LE\x1b[0mEF:1.0|V|P|1|E|a=1", "NoMatch", None),
            ("\x1b[0mCEF:0|V|P|1|E|n|5|a=1", "NoMatch", None),
            ("\x1b[0m", "NoMatch", None),
            ("\x1b[32mLEEF:1.0|V|P|1", "NoMatch", None),
        ];
        for &(line, outcome, field) in cases {
            let (got, fields) = parse(line);
            let at = line.escape_debug().to_string();
            assert_eq!(format!("{got:?}"), format!("Ok({outcome})"), "{at}");
            if let Some((name, value)) = field {
                assert_eq!(get(&fields, name), Some(value), "{at}");
            }
        }
        // A malformed header names the byte of the line it was read from.
        let line = "\x1b[32mLEEF:2.0|V|P|1|E|ab|x=1";
        let Err(ParseError::Malformed { offset, .. }) = parse(line).0 else {
            panic!("{line:?} reads");
        };
        assert_eq!(&line[offset..offset + 2], "ab");
    }

    #[test]
    fn short_or_bad_records() {
        assert!(matches!(parse("LEEF:1.0|V|P|1").0, Ok(Parsed::NoMatch)));
        assert!(matches!(
            parse("LEEF:2.0|V|P|1|E|ab|x=1").0,
            Err(ParseError::Malformed { .. })
        ));
        let (p, f) = parse("LEEF:2.0|V|P|1|E|");
        assert!(matches!(p, Ok(Parsed::NoMatch)));
        assert_eq!(f, Vec::<(String, String)>::new());
        assert!(!Leef::new().signature().may_match(b"LEEF:1.0|V|P"));
    }

    /// `value` written as field `field` of `record`, `None` when refused.
    fn escaped(record: &str, field: usize, value: &str) -> Option<String> {
        let mut out = Vec::new();
        let at = 0..0;
        let span =
            Leef::new().escape_value(record.as_bytes(), field, at, value.as_bytes(), &mut out);
        span.map(|_| String::from_utf8(out).unwrap())
    }

    #[test]
    fn values_go_in_as_they_are_or_are_refused() {
        let v1 = "LEEF:1.0|V|P|1|E|a=1";
        let v2 = "LEEF:2.0|V|P|1|E|^|a=1";
        let cases: &[(&str, usize, &str, Option<&str>)] = &[
            (v1, 1, r"a\|b", Some(r"a\|b")),
            (v1, 1, "a|b", None),
            (v1, 1, "ends\\", None),
            (v1, 1, r"a\\", Some(r"a\\")),
            (v1, 5, "a=b|c ^", Some("a=b|c ^")),
            (v1, 5, "a\tb", None),
            (v1, 5, "ends\n", None),
            (v2, 5, "a\tb", Some("a\tb")),
            (v2, 5, "a^b", None),
            ("LEEF:2.0|V|P|1|E|bad|a=1", 5, "a", None),
            ("", 5, "a=b", Some("a=b")),
        ];
        for &(record, field, value, want) in cases {
            let got = escaped(record, field, value);
            assert_eq!(got.as_deref(), want, "{record} {field} {value:?}");
        }
    }

    proptest::proptest! {
        /// A header field and an attribute the escaper takes read back as
        /// written, in LEEF 1.0 and 2.0.
        #[test]
        fn a_written_value_reads_back(
            vendor in r"[a-z|\\= ^\t]{0,12}",
            value in r"[a-z|\\= ^\t\n]{0,12}",
            v2 in proptest::bool::ANY,
        ) {
            let head = if v2 { "LEEF:2.0|V|P|1|E|^|" } else { "LEEF:1.0|V|P|1|E|" };
            let sep = if v2 { "^" } else { "\t" };
            let record = format!("{head}a=1{sep}z=2");
            let (Some(vendor_out), Some(value_out)) =
                (escaped(&record, 1, &vendor), escaped(&record, 5, &value))
            else {
                return Ok(());
            };
            let head = head.replacen("|V|", &format!("|{vendor_out}|"), 1);
            let (p, f) = parse(&format!("{head}a={value_out}{sep}z=2"));
            proptest::prop_assert!(matches!(p, Ok(Parsed::Done)));
            proptest::prop_assert_eq!(get(&f, "vendor"), Some(vendor.as_str()));
            proptest::prop_assert_eq!(get(&f, "a"), Some(value.as_str()));
            proptest::prop_assert_eq!(get(&f, "z"), Some("2"));
        }

        /// Records read as they did when attributes were found by a search
        /// for the separator: both versions, separators of one byte and of
        /// several, keys holding `.`, `[`, `]` and `"`, and bytes that are not
        /// UTF-8.
        #[test]
        fn the_scan_reads_what_the_search_read(
            head in proptest::sample::select(vec![
                "LEEF:1.0|V|P|1|E|",
                "LEEF:1.0|V|P|1|E|^|a=1\t",
                "LEEF:2.0|V|P|1|E|^|",
                "LEEF:2.0|V|P|1|E|x09|",
                "LEEF:2.0|V|P|1|E||",
                "LEEF:2.0|V|P|1|E|x2022|",
                "LEEF:2.0|V|P|1|E|\u{2022}|",
                "LEEF:2.0|V|P|1|E|x5E|",
                "LEEF:2.0|V|P|1|E|ab|",
                "LEEF:2.0|V|P|1|E|",
                "LEEF:2.0|V|P|1|E|a=1|",
            ]),
            parts in proptest::collection::vec(
                {
                    use proptest::strategy::{Just, Strategy};
                    proptest::prop_oneof![
                        "[a-zA-Z0-9_.\\[\\]\"-]{1,5}".prop_map(String::into_bytes),
                        Just(b"=".to_vec()),
                        Just(b"^".to_vec()),
                        Just(b"\t".to_vec()),
                        Just(b"|".to_vec()),
                        Just(b"\\".to_vec()),
                        Just(b" ".to_vec()),
                        Just(b"\n".to_vec()),
                        Just("\u{2022}".as_bytes().to_vec()),
                        Just(vec![0xFF]),
                    ]
                },
                0..24,
            ),
        ) {
            let mut line = head.as_bytes().to_vec();
            line.extend(parts.concat());
            proptest::prop_assert_eq!(read(&line), by_search(&line));
            proptest::prop_assert_eq!(Record::look::<false>(&line), head_by_search(&line));
            proptest::prop_assert_eq!(Record::look::<true>(&line), head_by_search(&line));
        }
    }
}
