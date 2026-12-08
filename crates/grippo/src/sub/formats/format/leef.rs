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

use std::borrow::Cow;
use std::ops::Range;

use memchr::memmem;

use crate::sub::core::path::key_part;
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
            .verify(|span, _| pipes::<5>(span).is_some())
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: `LEEF:` is a non-empty literal"));
        Self { signature }
    }
}

/// The first `N` unescaped `|` after `LEEF:`, or `None` with fewer.
fn pipes<const N: usize>(span: &[u8]) -> Option<[usize; N]> {
    let mut ends = [0; N];
    let mut found = 0;
    let mut i = 5;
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

/// Where each of a header's pipes is: the five of the fields, and a sixth
/// when there is one, `usize::MAX` when there isn't.
fn header_ends(input: &[u8]) -> Option<[usize; 6]> {
    pipes::<6>(input)
        .or_else(|| pipes::<5>(input).map(|e| [e[0], e[1], e[2], e[3], e[4], usize::MAX]))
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

/// `attrs` split at each `sep`.
fn split<'a>(attrs: &'a [u8], sep: &[u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut rest = Some(attrs);
    std::iter::from_fn(move || {
        let current = rest?;
        if let Some(at) = memmem::find(current, sep) {
            rest = Some(&current[at + sep.len()..]);
            Some(&current[..at])
        } else {
            rest = None;
            Some(current)
        }
    })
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
            if memmem::find(value, sep.as_bytes()).is_some()
                || matches!(value.last(), Some(b'\n' | b'\r'))
            {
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
            return Ok(Parsed::NoMatch);
        }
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
            out.field(name, FieldValue::borrowed(&input[start..end], Hint::Text));
            start = end + 1;
        }
        let end = trim_end_by(input, b"\n\r").len();
        let attrs = &input[attrs_at.min(end)..end];
        for pair in split(attrs, sep.as_bytes()) {
            let Some(eq) = pair.iter().position(|&b| b == b'=') else {
                continue;
            };
            let Ok(key) = std::str::from_utf8(&pair[..eq]) else {
                continue;
            };
            if !key.is_empty() {
                out.field(
                    &key_part(Cow::Borrowed(key)),
                    FieldValue::borrowed(&pair[eq + 1..], Hint::Text),
                );
            }
        }
        Ok(Parsed::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    }
}
