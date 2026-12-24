// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/query.rs
// Purpose:   A query string or form body, application/x-www-form-urlencoded
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `a=1&b=x+y`, as a URL's query or a form body writes it.
//!
//! Pairs split on `&` and a pair on its first `=`. A name and its value are
//! percent-decoded with `+` as a space, a `%` without two hex digits kept as
//! written and bytes that aren't UTF-8 as U+FFFD, the WHATWG reading. A name
//! written twice is written twice, so the sink holds a list. A pair with no
//! `=` has an empty value, and one with an empty name writes nothing. The line
//! ends that close the input are dropped, where the standard keeps them.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::ops::Range;

use memchr::{memchr, memchr2};

use crate::sub::core::path::{KeyRun, key_part};
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{
    FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, trim_end_by,
};
use crate::sub::signature::signature::Signature;
use crate::sub::text::uri::percent::{self, BadEscape, Mode, Plus, Utf8};

/// The WHATWG form reading: never fails.
const FORM: Mode = Mode::new(Plus::Space, BadEscape::Keep, Utf8::Replace);

/// The query string parser, registered as `query`.
#[derive(Debug, Clone)]
pub struct Query {
    signature: Signature,
}

impl Default for Query {
    fn default() -> Self {
        Self::new()
    }
}

impl Query {
    /// A query string parser.
    #[must_use]
    pub fn new() -> Self {
        let signature = super::empty_signature();
        Self { signature }
    }
}

/// `at` of `input` as the name of a field, decoded and borrowed from the input
/// where nothing changes.
fn decode_name<'a>(input: &'a [u8], keys: &KeyRun<'a>, at: Range<usize>) -> Cow<'a, str> {
    let decoded = keys.key(at.clone()).map_or_else(
        || {
            let ascii = ascii_of(&input[at]);
            percent::decode(&ascii, FORM).map(|d| Cow::Owned(d.into_owned()))
        },
        |text| percent::decode(text, FORM),
    );
    decoded.unwrap_or_else(|_| unreachable!("invariant: FORM keeps bad escapes and bad bytes"))
}

/// `text` with each raw byte past ASCII written as its `%XX`, so a byte of text
/// that isn't UTF-8 can join an escaped byte into one character.
fn ascii_of(text: &[u8]) -> String {
    let mut ascii = String::with_capacity(text.len() * 3);
    for &b in text {
        if b.is_ascii() {
            ascii.push(char::from(b));
        } else {
            let _ = write!(ascii, "%{b:02X}");
        }
    }
    ascii
}

/// Writes `at` of `input` as the value of `name`: borrowed where nothing
/// changes, otherwise decoded straight into the sink's buffer.
fn write_value<'a>(
    out: &mut dyn FieldSink<'a>,
    name: &str,
    input: &'a [u8],
    keys: &KeyRun<'a>,
    at: Range<usize>,
) {
    let decode = |text: &str, buf: &mut Vec<u8>| match percent::decode_into(text, FORM, buf) {
        Ok(true) => {}
        Ok(false) => buf.extend_from_slice(text.as_bytes()),
        Err(_) => unreachable!("invariant: FORM keeps bad escapes and bad bytes"),
    };
    match keys.key(at.clone()) {
        Some(text) if memchr2(b'%', b'+', text.as_bytes()).is_none() => {
            out.field(name, FieldValue::text(Cow::Borrowed(text)));
        }
        Some(text) => out.field_with(name, Hint::Text, text.len(), &mut |buf| decode(text, buf)),
        None => {
            let ascii = ascii_of(&input[at]);
            out.field_with(name, Hint::Text, ascii.len(), &mut |buf| {
                decode(&ascii, buf);
            });
        }
    }
}

impl Parser for Query {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "query"
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let input = trim_end_by(input, b"\r\n");
        let keys = KeyRun::new(input);
        let mut any = false;
        let mut start = 0;
        while start < input.len() {
            let end = memchr(b'&', &input[start..]).map_or(input.len(), |at| start + at);
            let name_end = memchr(b'=', &input[start..end]).map_or(end, |at| start + at);
            let name = decode_name(input, &keys, start..name_end);
            let value_at = (name_end + 1).min(end);
            start = end + 1;
            if name.is_empty() {
                continue;
            }
            write_value(out, &key_part(name), input, &keys, value_at..end);
            any = true;
        }
        Ok(if any { Parsed::Done } else { Parsed::NoMatch })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::sub::parser::parse::Fields;

    type Rows = Vec<(String, String)>;

    fn read(input: &[u8]) -> (Parsed, Rows) {
        let mut out = Fields::new();
        let parsed = Query::new().parse(input, &mut out).unwrap();
        let rows = out
            .iter()
            .map(|(k, v)| (k.to_owned(), String::from_utf8(v.bytes.to_vec()).unwrap()))
            .collect();
        (parsed, rows)
    }

    /// What `form_urlencoded` reads, less pairs with an empty name, each
    /// name as the sink writes it.
    fn oracle(input: &[u8]) -> Rows {
        form_urlencoded::parse(input)
            .filter(|(k, _)| !k.is_empty())
            .map(|(k, v)| (key_part(k).into_owned(), v.into_owned()))
            .collect()
    }

    #[test]
    fn query_strings() {
        // An input, then the pairs it writes. None writes nothing.
        let rows: &[(&[u8], &[(&str, &str)])] = &[
            (b"a=1&b=x+y", &[("a", "1"), ("b", "x y")]),
            (b"q=caf%C3%A9&n=%41%42", &[("q", "caf\u{e9}"), ("n", "AB")]),
            (b"a=1&a=2&a=", &[("a", "1"), ("a", "2"), ("a", "")]),
            (b"flag&x=1", &[("flag", ""), ("x", "1")]),
            (b"a=b=c", &[("a", "b=c")]),
            (b"&&a=1&&", &[("a", "1")]),
            (
                b"bad=100%&pct=%+5&hex=%zz",
                &[("bad", "100%"), ("pct", "% 5"), ("hex", "%zz")],
            ),
            (b"u=%FF&v=\xff", &[("u", "\u{fffd}"), ("v", "\u{fffd}")]),
            (b"x=\xc3%A9&y=%C3\xa9", &[("x", "\u{e9}"), ("y", "\u{e9}")]),
            (b"my+key=1&a.b=2", &[("my key", "1"), (r#"["a.b"]"#, "2")]),
            (b"=x&%3D=y", &[("=", "y")]),
            (b"q=\"x\"", &[("q", "\"x\"")]),
            (b"", &[]),
            (b"&", &[]),
            (b"=1&=2", &[]),
        ];
        for (input, want) in rows {
            let shown = String::from_utf8_lossy(input);
            let (parsed, got) = read(input);
            let want: Rows = want
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(got, want, "{shown}");
            assert_eq!(got, oracle(input), "{shown} against form_urlencoded");
            let done = if want.is_empty() {
                Parsed::NoMatch
            } else {
                Parsed::Done
            };
            assert_eq!(parsed, done, "{shown}");
        }
    }

    /// The query strings in the corpus's access logs, each also with `\u{e9}` and a
    /// lone `\xff` put at its end and in front of its last `=`.
    #[test]
    fn corpus_query_strings_read_as_form_urlencoded_does_whatever_their_utf8() {
        let mut seen = 0;
        grippo_testkit::corpus::for_each_record("access", |r| {
            let Some(at) = memchr(b'?', r.bytes) else {
                return;
            };
            let rest = &r.bytes[at + 1..];
            let end = rest.iter().position(|&b| b == b' ' || b == b'"');
            let query = &rest[..end.unwrap_or(rest.len())];
            if !query.contains(&b'=') {
                return;
            }
            let variants = grippo_testkit::corpus::utf8_variants(query);
            for input in std::iter::once(query.to_vec()).chain(variants) {
                let shown = String::from_utf8_lossy(&input);
                assert_eq!(read(&input).1, oracle(&input), "{shown}");
            }
            seen += 1;
        });
        assert!(seen > 10, "{seen} query strings");
    }

    #[test]
    fn a_value_with_nothing_to_decode_is_borrowed() {
        let mut out = Fields::new();
        Query::new().parse(b"a=plain&b=x%20y", &mut out).unwrap();
        assert_eq!((out.lent_at(0), out.lent_at(1)), (true, false));
    }

    proptest! {
        #[test]
        fn reads_as_form_urlencoded_does(input in prop::collection::vec(
            prop::sample::select(&b"ab=&+%2Fz\xc3\xa9\xff."[..]), 0..40)
        ) {
            prop_assert_eq!(read(&input).1, oracle(&input));
        }
    }

    /// The line end a record split at `\n` leaves isn't part of its last value.
    #[test]
    fn a_line_end_after_the_query_is_not_in_its_last_value() {
        for input in [&b"a=1&b=2\n"[..], b"a=1&b=2\r\n", b"a=1&b=2\r\r\n"] {
            let (parsed, rows) = read(input);
            assert_eq!(parsed, Parsed::Done);
            assert_eq!(rows.last(), Some(&("b".to_owned(), "2".to_owned())));
        }
    }
}
