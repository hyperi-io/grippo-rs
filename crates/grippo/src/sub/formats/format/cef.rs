// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/cef.rs
// Purpose:   The Common Event Format parser
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `CEF:Version|Vendor|Product|DeviceVersion|SignatureID|Name|Severity|Extension`.
//!
//! The header's seven fields split on unescaped `|`, with `\|` and `\\`
//! escaped, and all seven pipes fall in the record's first 4 KiB. The extension is `key=value` pairs, and a value runs to the space
//! before the next unescaped `key=`, so it may hold spaces. `\=`, `\\`, `\n`
//! and `\r` are escaped in a value.

use std::ops::Range;

use memchr::memchr2;

use super::coloured::{self, Coloured, Lend};
use crate::sub::core::path::{KeyRun, key_part_flagged};
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, Hint, ParseError, Parsed, Parser, trim_end_by};
use crate::sub::signature::signature::Signature;

/// The header field names, in order.
pub const HEADER: [&str; 7] = [
    "version",
    "device_vendor",
    "device_product",
    "device_version",
    "signature_id",
    "name",
    "severity",
];

/// The CEF parser, registered as `cef`.
#[derive(Debug, Clone)]
pub struct Cef {
    signature: Signature,
}

impl Default for Cef {
    fn default() -> Self {
        Self::new()
    }
}

impl Cef {
    /// A CEF parser.
    ///
    /// # Panics
    ///
    /// Never: the signature's literal is fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored(["CEF:"])
            .after_codes_capped()
            .verify(|span, _| coloured::fits(span, clean_end, header_fits))
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: `CEF:` is a non-empty literal"));
        Self { signature }
    }
}

/// The end of each header field, the seventh being the start of the extension
/// less one. `None` with fewer than seven unescaped `|` in the first
/// [`coloured::HEADER_MAX`] bytes. Each is found by a search for `|` or `\`,
/// which crosses a field in one call.
fn header_ends(span: &[u8]) -> Option<[usize; 7]> {
    let span = &span[..span.len().min(coloured::HEADER_MAX)];
    let mut ends = [0; 7];
    let mut n = 0;
    let mut i = 4;
    while n < 7 {
        let at = i + memchr2(b'|', b'\\', span.get(i..)?)?;
        if span[at] == b'|' {
            ends[n] = at;
            n += 1;
            i = at + 1;
        } else {
            i = at + 2;
        }
    }
    Some(ends)
}

/// The length of the plain prefix of `record` that holds the seven pipes of
/// a header, `None` when a control sequence comes first.
fn clean_end(record: &[u8]) -> Option<usize> {
    coloured::clean_pipe(record, 4, 7).map(|pipe| pipe + 1)
}

/// Whether `window`, a record's [`coloured::header_window`], holds the seven
/// pipes of a header.
fn header_fits(window: &[u8]) -> bool {
    header_ends(window).is_some()
}

/// Appends `bytes` to `out` with `\x` for each `x` that `map` gives a byte for
/// read as that byte.
fn unescape_into(bytes: &[u8], map: fn(u8) -> Option<u8>, out: &mut Vec<u8>) {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && let Some(&next) = bytes.get(i + 1)
            && let Some(plain) = map(next)
        {
            out.push(plain);
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
}

/// Writes `bytes` unescaped under `name` in the sink's buffer.
fn write_escaped(out: &mut dyn FieldSink<'_>, name: &str, bytes: &[u8], map: fn(u8) -> Option<u8>) {
    out.field_with(name, Hint::Text, bytes.len(), &mut |buf| {
        unescape_into(bytes, map, buf);
    });
}

/// Writes `bytes` under `name` as `L` says when it holds no backslash.
fn write_unescaped<'a, 'b, L: Lend<'a, 'b>>(
    out: &mut dyn FieldSink<'a>,
    name: &str,
    bytes: &'b [u8],
    map: fn(u8) -> Option<u8>,
) {
    if bytes.contains(&b'\\') {
        write_escaped(out, name, bytes, map);
    } else {
        L::put(out, name, bytes);
    }
}

const fn header_escape(b: u8) -> Option<u8> {
    match b {
        b'|' | b'\\' => Some(b),
        _ => None,
    }
}

const fn value_escape(b: u8) -> Option<u8> {
    match b {
        b'=' | b'\\' => Some(b),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        _ => None,
    }
}

/// The next `key=` at or after `from`: the key's start, its `=`, and whether
/// the key holds a `.`, `[` or `]`, which a field name writes quoted. The scan
/// jumps between `=` and `\`, so a value is crossed in one search, and sets
/// `escaped` when it meets a backslash.
fn next_key(ext: &[u8], mut from: usize, escaped: &mut bool) -> Option<(usize, usize, bool)> {
    while let Some(found) = memchr2(b'=', b'\\', ext.get(from..)?) {
        let at = from + found;
        if ext[at] == b'\\' {
            *escaped = true;
            from = at + 2;
            continue;
        }
        let mut quoted = false;
        let len = ext[..at]
            .iter()
            .rev()
            .take_while(|&&b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') {
                    return true;
                }
                let dotted = matches!(b, b'.' | b'[' | b']');
                quoted |= dotted;
                dotted
            })
            .count();
        let start = at - len;
        if len > 0 && (start == 0 || ext[start - 1] == b' ') {
            return Some((start, at, quoted));
        }
        from = at + 1;
    }
    None
}

/// A `key=value` pair of the extension, as ranges of it.
struct Pair {
    key: Range<usize>,
    /// The value with its trailing spaces cut.
    value: Range<usize>,
    /// Whether the key is written quoted.
    quoted: bool,
    /// Whether the value holds a backslash.
    escaped: bool,
}

/// The extension's pairs in order.
struct Pairs<'e> {
    ext: &'e [u8],
    next: Option<(usize, usize, bool)>,
}

impl<'e> Pairs<'e> {
    fn new(ext: &'e [u8]) -> Self {
        Self {
            ext,
            next: next_key(ext, 0, &mut false),
        }
    }
}

impl Iterator for Pairs<'_> {
    type Item = Pair;

    fn next(&mut self) -> Option<Pair> {
        let (k, eq, quoted) = self.next?;
        let mut escaped = false;
        self.next = next_key(self.ext, eq + 1, &mut escaped);
        let end = self
            .next
            .map_or(self.ext.len(), |(n, ..)| n.saturating_sub(1));
        let from = (eq + 1).min(end);
        let mut value = &self.ext[from..end];
        while let [rest @ .., b' '] = value {
            value = rest;
        }
        Some(Pair {
            key: k..eq,
            value: from..from + value.len(),
            quoted,
            escaped,
        })
    }
}

/// Where the extension starts in `input` and where it ends: past the seventh
/// `|`, and before the line end.
fn extension(input: &[u8], ends: &[usize; 7]) -> (usize, usize) {
    let tail = trim_end_by(input, b" \t\n\r\x0c").len();
    ((ends[6] + 1).min(tail), tail)
}

impl Parser for Cef {
    fn name(&self) -> &'static str {
        "cef"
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

    /// A header field escapes `\` and `|`, an extension value `\`, `=`, and
    /// line ends as `\n` and `\r`. An extension value ending in other
    /// whitespace is refused, since the reader trims it.
    ///
    /// A backslash that escapes nothing reads as itself, such as the one in
    /// `C:\Users`, so a value holding one is owned and its escaped form isn't
    /// in the input. [`Parser::locate_all`] finds the value there instead.
    fn escape_value(
        &self,
        _input: &[u8],
        field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let header = field < HEADER.len();
        if !header
            && value
                .last()
                .is_some_and(|&b| b.is_ascii_whitespace() && !matches!(b, b'\n' | b'\r'))
        {
            return None;
        }
        for &b in value {
            let escaped: &[u8] = match b {
                b'\\' => b"\\\\",
                b'|' if header => b"\\|",
                b'=' if !header => b"\\=",
                b'\n' if !header => b"\\n",
                b'\r' if !header => b"\\r",
                _ => {
                    out.push(b);
                    continue;
                }
            };
            out.extend_from_slice(escaped);
        }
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

/// The CEF reader [`coloured::parse`] runs.
struct Record;

impl Coloured for Record {
    const MARKER: &'static [u8] = b"CEF:";

    fn header_fits(window: &[u8]) -> bool {
        header_fits(window)
    }

    fn locate(plain: &[u8]) -> Option<Vec<Range<usize>>> {
        let ends = header_ends(plain)?;
        let mut spans = Vec::with_capacity(HEADER.len() + 8);
        let mut start = 4;
        for end in ends {
            spans.push(start..end);
            start = end + 1;
        }
        let (from, tail) = extension(plain, &ends);
        spans.extend(
            Pairs::new(&plain[from..tail]).map(|p| from + p.value.start..from + p.value.end),
        );
        Some(spans)
    }

    fn read<'a, 'b, L: Lend<'a, 'b>>(
        input: &'b [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let Some(ends) = header_ends(input) else {
            return Ok(Parsed::NoMatch);
        };
        let mut start = 4;
        for (name, end) in HEADER.iter().zip(ends) {
            write_unescaped::<L>(out, name, &input[start..end], header_escape);
            start = end + 1;
        }
        let (from, tail) = extension(input, &ends);
        let ext = &input[from..tail];
        let keys = KeyRun::new(ext);
        for pair in Pairs::new(ext) {
            let name = keys.key(pair.key).unwrap_or_default();
            let name = key_part_flagged(name, pair.quoted);
            let value = &ext[pair.value];
            if pair.escaped {
                write_escaped(out, &name, value, value_escape);
            } else {
                L::put(out, &name, value);
            }
        }
        Ok(Parsed::Done)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;
    use crate::sub::core::terminal::ESC;
    use crate::sub::parser::parse::FieldValue;

    /// `bytes` unescaped, borrowed when it holds no backslash.
    fn unescape(bytes: &[u8], map: fn(u8) -> Option<u8>) -> FieldValue<'_> {
        if !bytes.contains(&b'\\') {
            return FieldValue::borrowed(bytes, Hint::Text);
        }
        let mut out = Vec::with_capacity(bytes.len());
        unescape_into(bytes, map, &mut out);
        FieldValue::owned(out, Hint::Text)
    }
    use crate::sub::core::path::key_part;
    use crate::sub::parser::parse::{Fields, SinkMark};

    fn parse(line: &str) -> (Parsed, Vec<(String, String)>) {
        let mut out = Fields::new();
        let p = Cef::new().parse(line.as_bytes(), &mut out).unwrap();
        let fields = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (p, fields)
    }

    fn get<'f>(fields: &'f [(String, String)], name: &str) -> &'f str {
        &fields.iter().find(|(n, _)| n == name).unwrap().1
    }

    /// Every field is found where it was read, so its escaped form isn't
    /// needed: the bytes there decode to the field's value.
    #[test]
    fn locate_all_finds_each_field_where_it_was_read() {
        let lines = [
            r"CEF:0|Acme|Gate|1.0|100|login|5|src=10.0.0.1 msg=hello act=allow",
            r"CEF:0|Acme|Ga\|te|1.0|100|C:\Users\bob in|5|msg=C:\Users\bob a\=b \\x act=allow  ",
            r"CEF:0|a|b|1|2|n|3|a= b=2 c=",
            "CEF:0|a|b|1|2|n|3|k=line\\none\r\n",
            "CEF:0|a|b|1|2|n|3|",
        ];
        for line in lines {
            let mut out = Fields::new();
            Cef::new().parse(line.as_bytes(), &mut out).unwrap();
            let spans = Cef::new().locate_all(line.as_bytes()).unwrap();
            assert_eq!(spans.len(), out.len(), "{line}");
            for (i, (name, value)) in out.iter().enumerate() {
                let span = spans[i].clone();
                let map = if i < HEADER.len() {
                    header_escape
                } else {
                    value_escape
                };
                let read = unescape(&line.as_bytes()[span], map);
                assert_eq!(read.bytes, value.bytes, "{line}: {name}");
            }
        }
        assert_eq!(Cef::new().locate_all(b"not cef"), None);
    }

    #[cfg(feature = "record")]
    #[test]
    fn a_dotted_extension_key_is_written_quoted_and_reads_back_whole() {
        for (name, value) in [(r#"["a.b"]"#, "1"), ("c", "2")] {
            let mut out = Fields::new();
            Cef::new()
                .parse(b"CEF:0|a|b|1|2|n|3|a.b=1 c=2", &mut out)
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
    fn a_full_record_reads_header_and_extension() {
        let (p, f) = parse(
            "CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|src=10.0.0.1 dst=2.1.2.2 spt=1232\n",
        );
        assert_eq!(p, Parsed::Done);
        assert_eq!(get(&f, "device_vendor"), "Security");
        assert_eq!(get(&f, "name"), "worm successfully stopped");
        assert_eq!(get(&f, "severity"), "10");
        assert_eq!(get(&f, "src"), "10.0.0.1");
        assert_eq!(get(&f, "spt"), "1232");
        assert_eq!(f.len(), 10);
    }

    #[test]
    fn escapes_and_spaces_follow_the_spec() {
        let (_, f) = parse(
            r"CEF:0|ven\|dor|prod|1|id|na\\me|5|msg=hello world  act=a\=b c\\d cs1Label=x\ny",
        );
        assert_eq!(get(&f, "device_vendor"), "ven|dor");
        assert_eq!(get(&f, "name"), r"na\me");
        assert_eq!(get(&f, "msg"), "hello world");
        assert_eq!(get(&f, "act"), r"a=b c\d");
        assert_eq!(get(&f, "cs1Label"), "x\ny");
    }

    #[test]
    fn an_equals_inside_a_word_is_not_a_key() {
        let (_, f) = parse("CEF:0|v|p|1|id|n|5|request=http://x/?a=b c=d");
        assert_eq!(get(&f, "request"), "http://x/?a=b");
        assert_eq!(get(&f, "c"), "d");
    }

    #[test]
    fn a_short_header_is_no_match_and_writes_nothing() {
        let (p, f) = parse("CEF:0|v|p|1");
        assert_eq!(p, Parsed::NoMatch);
        assert_eq!(f, Vec::<(String, String)>::new());
        assert!(!Cef::new().signature().may_match(b"CEF:0|v|p|1"));
        assert!(Cef::new().signature().may_match(b"CEF:0|v|p|1|i|n|5|"));
    }

    #[test]
    fn an_empty_extension_is_a_record() {
        let (p, f) = parse("CEF:1|v|p|1|id|n|Low|");
        assert_eq!(p, Parsed::Done);
        assert_eq!(f.len(), 7);
        assert_eq!(get(&f, "severity"), "Low");
    }

    /// `value` escaped as field `field`, `None` when refused.
    fn escaped(field: usize, value: &str) -> Option<String> {
        let mut out = Vec::new();
        let span = Cef::new().escape_value(b"", field, 0..0, value.as_bytes(), &mut out);
        span.map(|_| String::from_utf8(out).unwrap())
    }

    #[test]
    fn values_escape_as_header_or_extension() {
        let cases: &[(usize, &str, Option<&str>)] = &[
            (5, r"a|b\c=d", Some(r"a\|b\\c=d")),
            (5, "line\nend ", Some("line\nend ")),
            (7, r"a|b\c=d", Some(r"a|b\\c\=d")),
            (7, "x\r\ny", Some(r"x\r\ny")),
            (7, "ends in a space ", None),
            (7, "ends in a tab\t", None),
            (7, "ends in a line end\n", Some(r"ends in a line end\n")),
            (7, "", Some("")),
        ];
        for &(field, value, want) in cases {
            assert_eq!(escaped(field, value).as_deref(), want, "{field} {value:?}");
        }
    }

    proptest::proptest! {
        /// An escaped header field and extension value read back as written.
        #[test]
        fn an_escaped_value_reads_back(
            name in r"[a-z|\\= \n\r]{0,12}",
            value in r"[a-z|\\= \n\r]{0,12}[a-z|\\=\n\r]",
        ) {
            let line = format!(
                "CEF:0|v|p|1|id|{}|5|k={} z=1",
                escaped(5, &name).unwrap(),
                escaped(7, &value).unwrap(),
            );
            let (p, f) = parse(&line);
            proptest::prop_assert_eq!(p, Parsed::Done);
            proptest::prop_assert_eq!(get(&f, "name"), name.as_str());
            proptest::prop_assert_eq!(get(&f, "k"), value.as_str());
            proptest::prop_assert_eq!(get(&f, "z"), "1");
        }
    }

    /// The spec writes a backslash in an extension value as `\\`, and `\n` and
    /// `\r` are its line ends. A sender that writes one backslash into a
    /// Windows path or a `DOMAIN\user` has sent `\n` or `\r`, and is read as
    /// the spec reads it. The doubled form reads back as written.
    #[test]
    fn a_backslash_before_n_or_r_is_the_specs_line_end() {
        let read = |line: &str| {
            let mut out = Fields::new();
            Cef::new().parse(line.as_bytes(), &mut out).unwrap();
            out.iter()
                .map(|(k, v)| (k.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
                .collect::<Vec<_>>()
        };
        let single = read(r"CEF:0|v|p|1|100|n|5|duser=CORP\rsmith fname=C:\Windows\notepad.exe");
        assert_eq!(single[7], ("duser".to_owned(), "CORP\rsmith".to_owned()));
        assert_eq!(
            single[8],
            ("fname".to_owned(), "C:\\Windows\notepad.exe".to_owned())
        );
        let doubled =
            read(r"CEF:0|v|p|1|100|n|5|duser=CORP\\rsmith fname=C:\\Windows\\notepad.exe");
        assert_eq!(doubled[7], ("duser".to_owned(), r"CORP\rsmith".to_owned()));
        assert_eq!(
            doubled[8],
            ("fname".to_owned(), r"C:\Windows\notepad.exe".to_owned())
        );
    }

    /// Each field a parser writes: its name, its bytes and whether it handed
    /// them over owned.
    #[derive(Default)]
    struct Seen(Vec<(String, Vec<u8>, bool)>);

    impl<'a> FieldSink<'a> for Seen {
        fn field(&mut self, name: &str, value: FieldValue<'a>) {
            let owned = matches!(value.bytes, Cow::Owned(_));
            self.0
                .push((name.to_owned(), value.bytes.into_owned(), owned));
        }
        fn push_prefix(&mut self, _prefix: &str) {}
        fn pop_prefix(&mut self) {}
        fn mark(&self) -> SinkMark {
            SinkMark(self.0.len())
        }
        fn rollback(&mut self, mark: SinkMark) {
            self.0.truncate(mark.0);
        }
    }

    /// What the parser writes for `line`, `None` when it isn't CEF.
    fn read(line: &[u8]) -> Option<Vec<(String, Vec<u8>, bool)>> {
        let mut out = Seen::default();
        let parsed = Cef::new().parse(line, &mut out).unwrap();
        (parsed == Parsed::Done).then_some(out.0)
    }

    /// The fields the extension read as when it was walked a byte at a time:
    /// every byte tested, each key found by walking back from its `=`, and a
    /// value cut at the space before the next key.
    fn byte_walk(line: &[u8]) -> Option<Vec<(String, Vec<u8>, bool)>> {
        let ends = header_ends(line).filter(|_| line.starts_with(b"CEF:"))?;
        let mut fields = Vec::new();
        let mut start = 4;
        for (name, end) in HEADER.iter().zip(ends) {
            let value = unescape(&line[start..end], header_escape);
            let owned = matches!(value.bytes, Cow::Owned(_));
            fields.push(((*name).to_owned(), value.bytes.into_owned(), owned));
            start = end + 1;
        }
        let (from, tail) = extension(line, &ends);
        let ext = &line[from..tail];
        let key_byte =
            |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'[' | b']');
        let mut keys = Vec::new();
        let mut at = 0;
        while at < ext.len() {
            match ext[at] {
                b'\\' => at += 2,
                b'=' => {
                    let key = ext[..at]
                        .iter()
                        .rposition(|&b| !key_byte(b))
                        .map_or(0, |p| p + 1);
                    if key < at && (key == 0 || ext[key - 1] == b' ') {
                        keys.push((key, at));
                    }
                    at += 1;
                }
                _ => at += 1,
            }
        }
        for (i, &(key, eq)) in keys.iter().enumerate() {
            let end = keys.get(i + 1).map_or(ext.len(), |&(next, _)| next - 1);
            let value = unescape(trim_end_by(&ext[eq + 1..end], b" "), value_escape);
            let name = std::str::from_utf8(&ext[key..eq]).unwrap_or_default();
            let owned = matches!(value.bytes, Cow::Owned(_));
            fields.push((
                key_part(Cow::Borrowed(name)).into_owned(),
                value.bytes.into_owned(),
                owned,
            ));
        }
        Some(fields)
    }

    /// Real CEF from the corpus, wrapped in colour codes anywhere a terminal
    /// writes them, reads as the same record without them.
    #[test]
    fn coloured_corpus_records_read_as_the_plain_ones() {
        let by_name = |line: &[u8]| {
            read(line).map(|fields| {
                fields
                    .into_iter()
                    .map(|(name, value, _)| (name, value))
                    .collect::<Vec<_>>()
            })
        };
        let mut records = 0;
        grippo_testkit::corpus::for_each_record("cef", |r| {
            let Some(at) = memchr::memmem::find(r.bytes, b"CEF:") else {
                return;
            };
            let rec = &r.bytes[at..];
            let Some(plain) = by_name(rec) else { return };
            let attrs_at = header_ends(rec).map_or(rec.len(), |ends| ends[6] + 1);
            for (place, line) in super::super::coloured::colourings(rec, attrs_at) {
                assert_eq!(by_name(&line).as_ref(), Some(&plain), "{place}: {}", r.at());
            }
            records += 1;
        });
        assert!(records > 0, "no CEF record in the corpus");
    }

    /// A control sequence at any byte of a CEF record, an escaped header
    /// delimiter and an escaped backslash among them, reads as the record
    /// without it, and the signature takes whatever the reader does.
    #[test]
    fn a_code_at_any_byte_reads_as_the_record_without_it() {
        let parser = Cef::new();
        let by_hand: &[&[u8]] = &[
            b"CEF:0|V\\\\|P|1|E|n|5|a=1 b=2",
            b"CEF:0|a\\|b|P|1|E|n|5|a=1",
            b"CEF:0|V\\\\\\|P|1|E|n|5|a=1",
            b"CEF:0|V|P|1|E|n|5|a=C:\\Users\\bob b=x\\=y",
            b"CEF:0|V|P|1|E|n|5|",
            b"CEF:0|V\\|P|1|E|n|5|a=1",
            b"CEF:0|V\\\\|P|1|E|n|5|a=1",
            b"CEF:0|V|P|1|E|n|5",
        ];
        for line in by_hand {
            coloured::assert_codes_change_nothing(&parser, line, 4);
        }
        let mut records = 0;
        grippo_testkit::corpus::for_each_record("cef", |r| {
            let Some(at) = memchr::memmem::find(r.bytes, b"CEF:") else {
                return;
            };
            coloured::assert_codes_change_nothing(&parser, &r.bytes[at..], 4);
            records += 1;
        });
        assert!(records > 0, "no CEF record in the corpus");
    }

    /// A header's pipes all lie in the first `HEADER_MAX` bytes of the record
    /// read without its codes: the seventh at the last of them reads, one byte
    /// on it doesn't, and a code at any byte changes neither.
    #[test]
    fn a_header_must_close_inside_the_cap() {
        let parser = Cef::new();
        let last = coloured::HEADER_MAX - 17;
        for (vendor, ended) in [(last, "done"), (last + 1, "no match")] {
            let line = [&b"CEF:0|"[..], &vec![b'v'; vendor], b"|p|1|e|n|5|a=1"].concat();
            assert_eq!(coloured::read_outcome(&parser, &line).0, ended, "{vendor}");
            coloured::assert_codes_change_nothing(&parser, &line, 4);
        }
    }

    /// A header read from the plain prefix that holds it is the header the
    /// whole window gives, with a code at any byte, for headers that end
    /// before and at the cap and for ones with an escape in them.
    #[test]
    fn a_quick_look_at_a_header_is_the_whole_look() {
        let last = coloured::HEADER_MAX - 17;
        for vendor in [0, 1, 200, last - 1, last, last + 1] {
            let line = [&b"CEF:0|"[..], &vec![b'v'; vendor], b"|p|1|e|n|5|a=1"].concat();
            coloured::assert_quick_look_is_whole(&line, 4, clean_end, header_fits);
            coloured::assert_fits_is_the_window(&line, 4, clean_end, header_fits);
        }
        for line in [
            &b"CEF:0|V\\|P|1|E|n|5|a=1"[..],
            b"CEF:0|V\\\\|P|1|E|n|5|a=1",
            b"CEF:0|V|P|1|E|n|5",
        ] {
            coloured::assert_quick_look_is_whole(line, 4, clean_end, header_fits);
            coloured::assert_fits_is_the_window(line, 4, clean_end, header_fits);
        }
    }

    /// The codes in front of a header's last pipe total at most
    /// `HEADER_MAX` bytes, so a record with more is refused before it is read.
    #[test]
    fn a_header_holds_at_most_the_cap_of_codes() {
        let parser = Cef::new();
        let line = |codes: usize| {
            [
                &b"CEF:0|"[..],
                &b"\x1b[1m".repeat(codes),
                b"v|p|1|e|n|5|a=1",
            ]
            .concat()
        };
        let fits = line(coloured::HEADER_MAX / 4);
        assert_eq!(coloured::read_outcome(&parser, &fits).0, "done");
        assert!(parser.signature().may_match(&fits));
        let over = line(coloured::HEADER_MAX / 4 + 1);
        assert_eq!(coloured::read_outcome(&parser, &over).0, "no match");
        assert!(!parser.signature().may_match(&over));
        assert_eq!(parser.locate_all(&over), None);
    }

    /// Where each field of a coloured record was read from is where the line
    /// holds it: the value with its codes stripped and unescaped is what the
    /// reader wrote, a code inside a value is inside its range, and the ranges
    /// don't overlap.
    #[test]
    fn a_coloured_records_fields_are_located_in_the_line() {
        use crate::sub::core::terminal::stripped;

        let parser = Cef::new();
        let (mut records, mut inside) = (0, 0);
        grippo_testkit::corpus::for_each_record("cef", |r| {
            let Some(at) = memchr::memmem::find(r.bytes, b"CEF:") else {
                return;
            };
            let rec = &r.bytes[at..];
            let Some(ends) = header_ends(rec) else {
                return;
            };
            let mut plain = Fields::new();
            if !matches!(parser.parse(rec, &mut plain), Ok(Parsed::Done)) {
                return;
            }
            for (place, line) in coloured::colourings(rec, ends[6] + 1) {
                let spans = parser
                    .locate_all(&line)
                    .unwrap_or_else(|| panic!("{place}: no places"));
                let mut out = Fields::new();
                parser.parse(&line, &mut out).unwrap();
                assert_eq!(spans.len(), out.len(), "{place}: {}", r.at());
                let mut after = 0;
                for (i, ((name, value), span)) in out.iter().zip(&spans).enumerate() {
                    assert!(
                        after <= span.start && span.end <= line.len(),
                        "{place} {name}"
                    );
                    after = span.end;
                    let found = &line[span.clone()];
                    let clean = stripped(found).unwrap_or_else(|| found.to_vec());
                    let map = if i < HEADER.len() {
                        header_escape
                    } else {
                        value_escape
                    };
                    assert_eq!(
                        unescape(&clean, map).bytes,
                        value.bytes,
                        "{place} {name}: {}",
                        r.at()
                    );
                    inside += usize::from(found.contains(&ESC));
                }
            }
            records += 1;
        });
        assert!(records > 0, "no CEF record in the corpus");
        assert!(inside > 0, "no field held a code");
    }

    /// What a colour code does to a record that holds one: nothing a reader
    /// sees, and no code the reader can't tell is one.
    #[test]
    fn colour_codes_change_a_read_only_where_they_are_codes() {
        // (line, a field it reads, when it reads)
        let cases: &[(&str, Option<(&str, &str)>)] = &[
            ("\x1b[32mCEF:0|V|P|1|E|n|5|a=1", Some(("a", "1"))),
            ("CEF:0|V|P|1|E|n|5|a=1\x1b[0m", Some(("a", "1"))),
            ("CEF:0|V|P|1|E|n|5|a=x\x1b[31", Some(("a", "x\x1b[31"))),
            (
                "CEF:\x1b[1m0\x1b[0m|V|P|1|E|n|5|a=1",
                Some(("version", "0")),
            ),
            ("CE\x1b[0mF:0|V|P|1|E|n|5|a=1", None),
            ("\x1b[0mLEEF:1.0|V|P|1|E|a=1", None),
            ("\x1b[0m", None),
            ("\x1b[32mCEF:0|V|P|1", None),
        ];
        for &(line, field) in cases {
            let (parsed, fields) = parse(line);
            let at = line.escape_debug().to_string();
            assert_eq!(parsed == Parsed::Done, field.is_some(), "{at}");
            if let Some((name, value)) = field {
                assert_eq!(get(&fields, name), value, "{at}");
            }
        }
    }

    #[test]
    fn every_corpus_line_reads_as_the_byte_walk_read_it() {
        let lines = grippo_testkit::corpus::for_each_record("cef", |r| {
            assert_eq!(read(r.bytes), byte_walk(r.bytes), "{}:{}", r.file, r.line);
        });
        assert!(lines > 0);
    }

    /// A record whose extension isn't UTF-8, or holds a non-ASCII character in a
    /// value or beside a key, still has the keys the byte walk finds.
    #[test]
    fn every_corpus_line_keeps_its_keys_when_its_utf8_is_broken() {
        grippo_testkit::corpus::for_each_record("cef", |r| {
            for line in grippo_testkit::corpus::utf8_variants(r.bytes) {
                assert_eq!(read(&line), byte_walk(&line), "{}:{}", r.file, r.line);
            }
        });
    }

    /// [`header_ends`] one byte at a time.
    fn header_ends_by_byte(span: &[u8]) -> Option<[usize; 7]> {
        let mut ends = [0; 7];
        let mut n = 0;
        let mut i = 4;
        while n < 7 {
            match span.get(i)? {
                b'\\' => i += 2,
                b'|' => {
                    ends[n] = i;
                    n += 1;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        Some(ends)
    }

    proptest::proptest! {
        /// The header's pipes are where a walk of one byte at a time finds
        /// them, past escapes, and a backslash at the end ends the search.
        #[test]
        fn the_header_pipes_are_where_a_byte_walk_finds_them(
            span in proptest::collection::vec(
                proptest::sample::select(vec![b'|', b'|', b'|', b'\\', b'a', b'=', 0xFF]),
                0..40,
            ),
        ) {
            proptest::prop_assert_eq!(header_ends(&span), header_ends_by_byte(&span));
        }

        /// An extension built from keys, `=`, `\=`, `\\`, spaces inside values
        /// and trailing spaces reads as the byte walk read it.
        #[test]
        fn the_scan_reads_what_the_byte_walk_read(
            parts in proptest::collection::vec(
                proptest::prop_oneof![
                    "[a-zA-Z0-9_.\\[\\]-]{1,6}",
                    proptest::strategy::Just("=".to_owned()),
                    proptest::strategy::Just(r"\=".to_owned()),
                    proptest::strategy::Just(r"\\".to_owned()),
                    proptest::strategy::Just(r"\n".to_owned()),
                    proptest::strategy::Just(r"\".to_owned()),
                    proptest::strategy::Just(" ".to_owned()),
                    proptest::strategy::Just("  ".to_owned()),
                    proptest::strategy::Just("\t".to_owned()),
                ],
                0..24,
            ),
        ) {
            let line = format!("CEF:0|v|p|1|id|n|5|{}", parts.concat());
            proptest::prop_assert_eq!(read(line.as_bytes()), byte_walk(line.as_bytes()));
        }
    }
}
