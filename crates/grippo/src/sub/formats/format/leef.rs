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
//! split at its first `=`.
//!
//! A line that holds terminal control sequences, such as the colours a
//! terminal or `grep --color` writes, reads as the line without them. Its
//! `LEEF:` may follow some, and its fields are copied from the line they were
//! taken out of.

use std::ops::Range;

use memchr::{memchr, memchr2, memmem};

use crate::sub::core::path::key_part_flagged;
use crate::sub::core::terminal::{ESC, after_codes, stripped, unstripped_offset};
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{
    FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, trim_end_by,
};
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
            .after_codes(true)
            .verify(|span, _| pipes::<5>(after_codes(span)).is_some())
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: `LEEF:` is a non-empty literal"));
        Self { signature }
    }
}

/// The first `N` unescaped `|` after `LEEF:`, or `None` with fewer.
fn pipes<const N: usize>(span: &[u8]) -> Option<[usize; N]> {
    pipes_from(span, 5)
}

/// The first `N` unescaped `|` at or after `from`, or `None` with fewer. Each
/// is found by a search for `|` or `\`, which crosses a field in one call.
fn pipes_from<const N: usize>(span: &[u8], mut i: usize) -> Option<[usize; N]> {
    let mut ends = [0; N];
    let mut found = 0;
    while found < N {
        let at = i + memchr2(b'|', b'\\', span.get(i..)?)?;
        if span[at] == b'|' {
            ends[found] = at;
            found += 1;
            i = at + 1;
        } else {
            i = at + 2;
        }
    }
    Some(ends)
}

/// What separates a record's attributes: the UTF-8 bytes of one character.
#[derive(Debug, Clone, Copy)]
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
        return Some(Separator::of('\t'));
    }
    let hex = field
        .strip_prefix(b"0x")
        .or_else(|| field.strip_prefix(b"x"))
        .filter(|h| (1..=4).contains(&h.len()) && h.iter().all(u8::is_ascii_hexdigit));
    if let Some(digits) = hex {
        let code = u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
        return char::from_u32(code).map(Separator::of);
    }
    let mut chars = std::str::from_utf8(field).ok()?.chars();
    let one = chars.next()?;
    chars.next().is_none().then(|| Separator::of(one))
}

/// Where each of a header's pipes is: the five of the fields, and a sixth when
/// a 2.0 header has one, `usize::MAX` when it doesn't or the header is 1.0.
fn header_ends(input: &[u8]) -> Option<[usize; 6]> {
    let [first, second, third, fourth, fifth] = pipes::<5>(input)?;
    let sixth = if input[5..first].starts_with(b"2") {
        pipes_from::<1>(input, fifth + 1).map_or(usize::MAX, |[pipe]| pipe)
    } else {
        usize::MAX
    };
    Some([first, second, third, fourth, fifth, sixth])
}

/// Where a record's attributes start, and what is wrong when they can't.
enum Layout {
    /// Attributes from this byte, split at the separator.
    Attributes(Separator, usize),
    /// A 2.0 header with nothing after its fifth field to read.
    Short,
    /// A 2.0 separator field that isn't one, and where it starts.
    Bad(usize),
}

fn layout(input: &[u8], ends: [usize; 6]) -> Layout {
    if !input[5..ends[0]].starts_with(b"2") {
        return Layout::Attributes(Separator::of('\t'), ends[4] + 1);
    }
    let from = ends[4] + 1;
    let field = &input[from..ends[5].min(input.len())];
    if field.contains(&b'=') {
        return Layout::Attributes(Separator::of('\t'), from);
    }
    if ends[5] == usize::MAX {
        return Layout::Short;
    }
    separator(field).map_or(Layout::Bad(from), |sep| {
        Layout::Attributes(sep, ends[5] + 1)
    })
}

/// The separator between a record's attributes: a tab, or LEEF 2.0's own.
fn attribute_separator(input: &[u8]) -> Option<Separator> {
    match layout(input, header_ends(input)?) {
        Layout::Attributes(sep, _) => Some(sep),
        Layout::Short | Layout::Bad(_) => None,
    }
}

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
                Separator::of('\t')
            } else {
                attribute_separator(input)?
            };
            if sep.find(value).is_some() || matches!(value.last(), Some(b'\n' | b'\r')) {
                return None;
            }
        }
        out.extend_from_slice(value);
        Some(at)
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        if !input.starts_with(b"LEEF:") {
            return if input.first() == Some(&ESC) {
                coloured(input, out)
            } else {
                Ok(Parsed::NoMatch)
            };
        }
        if memchr(ESC, input).is_some() {
            return coloured(input, out);
        }
        read::<Lent>(input, out)
    }
}

/// How a field's value reaches the sink: lent from the record, or copied from
/// a line the control sequences were taken out of.
trait Lend<'a, 'b> {
    fn put(out: &mut dyn FieldSink<'a>, name: &str, value: &'b [u8]);
}

/// Values lent from the record itself.
struct Lent;

impl<'a> Lend<'a, 'a> for Lent {
    #[inline]
    fn put(out: &mut dyn FieldSink<'a>, name: &str, value: &'a [u8]) {
        out.field(name, FieldValue::borrowed(value, Hint::Text));
    }
}

/// Values copied out of a line that lives for this call alone.
struct Copied;

impl<'a, 'b> Lend<'a, 'b> for Copied {
    fn put(out: &mut dyn FieldSink<'a>, name: &str, value: &'b [u8]) {
        out.field_copy(name, value, Hint::Text);
    }
}

/// A record that holds a control sequence, read as the record without them.
/// The `LEEF:` may follow some, which is what its signature says too.
#[cold]
#[inline(never)]
fn coloured<'a>(input: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
    if !after_codes(input).starts_with(b"LEEF:") {
        return Ok(Parsed::NoMatch);
    }
    let Some(clean) = stripped(input) else {
        return read::<Lent>(input, out);
    };
    read::<Copied>(&clean, out).map_err(|e| match e {
        ParseError::Malformed { offset, reason } => ParseError::Malformed {
            offset: unstripped_offset(input, offset),
            reason,
        },
        other => other,
    })
}

/// Reads `input`, which starts `LEEF:`, writing its fields as `L` says.
#[inline]
fn read<'a, 'b, L: Lend<'a, 'b>>(
    input: &'b [u8],
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    let Some(ends) = header_ends(input) else {
        return Ok(Parsed::NoMatch);
    };
    let (sep, attrs_at) = match layout(input, ends) {
        Layout::Attributes(sep, at) => (sep, at),
        Layout::Short => return Ok(Parsed::NoMatch),
        Layout::Bad(offset) => {
            return Err(ParseError::Malformed {
                offset,
                reason: "a LEEF 2.0 separator that is not one character or its code point as xH to xHHHH",
            });
        }
    };
    let mut start = 5;
    for (name, end) in HEADER.iter().zip(ends) {
        L::put(out, name, &input[start..end]);
        start = end + 1;
    }
    let end = trim_end_by(input, b"\n\r").len();
    let attrs = &input[attrs_at.min(end)..end];
    // A valid whole holds a valid key, so only a record that isn't checks each.
    let text = std::str::from_utf8(attrs).ok();
    let mut from = 0;
    loop {
        let rest = &attrs[from..];
        let found = sep.find(rest);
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
        from += at + sep.len;
    }
    Ok(Parsed::Done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::core::path::key_part;
    use crate::sub::parser::parse::Fields;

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

    /// What `line` read as when each attribute was found by a `memmem` search
    /// for the separator and each key was checked as UTF-8 and read again for
    /// quotes, and a 1.0 header's pipes were sought on to a sixth.
    fn by_search(line: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
        fn walk<'a>(input: &'a [u8], out: &mut Fields<'a>) -> Result<Parsed, ParseError> {
            if !input.starts_with(b"LEEF:") {
                return Ok(Parsed::NoMatch);
            }
            let Some(ends) = pipes::<6>(input)
                .or_else(|| pipes::<5>(input).map(|e| [e[0], e[1], e[2], e[3], e[4], usize::MAX]))
            else {
                return Ok(Parsed::NoMatch);
            };
            let (sep, attrs_at) = match layout(input, ends) {
                Layout::Attributes(sep, at) => (sep, at),
                Layout::Short => return Ok(Parsed::NoMatch),
                Layout::Bad(offset) => {
                    return Err(ParseError::Malformed {
                        offset,
                        reason: "a LEEF 2.0 separator that is not one character or its code point as xH to xHHHH",
                    });
                }
            };
            let mut start = 5;
            for (name, end) in HEADER.iter().zip(ends) {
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

    /// `rec` with each of `|`, `=` and a tab in a colour of its own, as a log
    /// colouriser writes a line: every field's text sits between two codes.
    fn token_coloured(rec: &[u8]) -> Vec<u8> {
        let mut out = b"\x1b[34m".to_vec();
        for &b in rec {
            if matches!(b, b'|' | b'=' | b'\t') {
                out.extend_from_slice(b"\x1b[0m");
                out.push(b);
                out.extend_from_slice(b"\x1b[33m");
            } else {
                out.push(b);
            }
        }
        out.extend_from_slice(b"\x1b[0m");
        out
    }

    /// `rec` once for each place a terminal puts a colour code: before
    /// `LEEF:`, round the whole line, round every token, before the
    /// attributes, and `grep --color` round a part of the last value.
    fn coloured(rec: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let ends = header_ends(rec).expect("a corpus record has a header");
        let Layout::Attributes(_, attrs_at) = layout(rec, ends) else {
            panic!("a corpus record has attributes");
        };
        let last = rec.iter().rposition(|&b| b == b'=').unwrap() + 1;
        let mid = last + (rec.len() - last) / 2;
        vec![
            ("before LEEF:", [&b"\x1b[01;32m\x1b[K"[..], rec].concat()),
            ("whole line", [&b"\x1b[32m"[..], rec, b"\x1b[0m"].concat()),
            ("every token", token_coloured(rec)),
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
                for (place, line) in coloured(rec) {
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

    /// The first `N` unescaped `|` at or after `i`, one byte at a time.
    fn pipes_by_byte<const N: usize>(span: &[u8], mut i: usize) -> Option<[usize; N]> {
        let mut ends = [0; N];
        let mut found = 0;
        while found < N {
            match span.get(i)? {
                b'\\' => i += 2,
                b'|' => {
                    ends[found] = i;
                    found += 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        Some(ends)
    }

    proptest::proptest! {
        /// Pipes are found where a walk of one byte at a time finds them, past
        /// escapes, and a backslash at the end of the span ends the search.
        #[test]
        fn the_pipes_are_where_a_byte_walk_finds_them(
            span in proptest::collection::vec(
                proptest::sample::select(vec![b'|', b'\\', b'a', b'=', ESC, 0xFF]),
                0..40,
            ),
            from in 0_usize..8,
        ) {
            proptest::prop_assert_eq!(pipes_from::<1>(&span, from), pipes_by_byte::<1>(&span, from));
            proptest::prop_assert_eq!(pipes_from::<3>(&span, from), pipes_by_byte::<3>(&span, from));
            proptest::prop_assert_eq!(pipes_from::<5>(&span, from), pipes_by_byte::<5>(&span, from));
        }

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
        }
    }
}
