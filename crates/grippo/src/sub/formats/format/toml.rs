// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/toml.rs
// Purpose:   The TOML parser: one document an input into fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One TOML document an input, its fields named as `ndjson` names them.
//!
//! A table's keys join it with `.`, and an array is written as `ndjson` writes
//! one, so `[[server]]` tables are one JSON field, `server`.
//!
//! TOML is config, read once, so it goes through the `toml` crate rather than
//! one of grippo's own scanners: it doesn't need the speed. A table's keys
//! come out in key order, or in file order when a crate in the build turns on
//! `toml`'s `preserve_order`. A string that holds no escape is
//! borrowed. An integer in hex, octal or binary is written in decimal, a date
//! or time is hinted `Timestamp` as TOML writes it, and `inf` and `nan` are
//! text.

use std::borrow::Cow;
use std::io::Write as _;

use ::toml::de::{DeInteger, DeTable, DeValue};

use super::tree::{Tree, each_scalar};
use crate::sub::core::number::Number;
use crate::sub::core::path::key_part;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// The TOML parser, registered as `toml`.
#[derive(Debug, Clone)]
pub struct Toml {
    signature: Signature,
}

impl Default for Toml {
    fn default() -> Self {
        Self::new()
    }
}

impl Toml {
    /// A TOML parser.
    ///
    /// # Panics
    ///
    /// Never: an empty signature always builds.
    #[must_use]
    pub fn new() -> Self {
        let signature = super::empty_signature();
        Self { signature }
    }
}

fn text(s: Cow<'_, str>, hint: Hint) -> FieldValue<'_> {
    match s {
        Cow::Borrowed(s) => FieldValue::borrowed(s.as_bytes(), hint),
        Cow::Owned(s) => FieldValue::owned(s.into_bytes(), hint),
    }
}

/// An integer as a number, or its digits as text when it doesn't fit `i64`.
fn integer(
    tree: &mut Tree<'_, '_>,
    name: Option<&str>,
    n: &DeInteger<'_>,
) -> Result<(), ParseError> {
    match i64::from_str_radix(n.as_str(), n.radix()) {
        Ok(i) => tree.number(name, Number::Int(i)),
        Err(_) => tree.copy(name, n.to_string().as_bytes(), Hint::Text),
    }
}

fn walk<'a>(
    tree: &mut Tree<'_, 'a>,
    name: Option<&str>,
    value: DeValue<'a>,
) -> Result<(), ParseError> {
    match value {
        DeValue::String(s) => tree.scalar(name, text(s, Hint::Text))?,
        DeValue::Integer(n) if n.radix() == 10 => {
            let digits = n.as_str();
            if digits.parse::<i64>().is_ok() {
                tree.copy(name, digits.as_bytes(), Hint::Int)?;
            } else {
                integer(tree, name, &n)?;
            }
        }
        DeValue::Integer(n) => integer(tree, name, &n)?,
        DeValue::Float(f) => {
            let digits = f.as_str();
            let hint = if digits.ends_with("inf") || digits.ends_with("nan") {
                Hint::Text
            } else {
                Hint::Float
            };
            tree.copy(name, digits.as_bytes(), hint)?;
        }
        DeValue::Boolean(b) => {
            let text: &'static [u8] = if b { b"true" } else { b"false" };
            tree.scalar(name, FieldValue::borrowed(text, Hint::Bool))?;
        }
        DeValue::Datetime(d) => {
            tree.with(name, Hint::Timestamp, 32, &mut |out| {
                let _ = write!(out, "{d}");
            })?;
        }
        DeValue::Array(items) => {
            let each = each_scalar(&items, |item| {
                !matches!(item.get_ref(), DeValue::Array(_) | DeValue::Table(_))
            });
            tree.list(name, each, |tree| {
                items
                    .into_iter()
                    .try_for_each(|item| walk(tree, name, item.into_inner()))
            })?;
        }
        DeValue::Table(table) if table.is_empty() => tree.empty_map(name)?,
        DeValue::Table(table) => {
            tree.map(name, |tree| entries(tree, table))?;
        }
    }
    Ok(())
}

fn entries<'a>(tree: &mut Tree<'_, 'a>, table: DeTable<'a>) -> Result<(), ParseError> {
    for (key, value) in table {
        let key = key_part(key.into_inner());
        walk(tree, Some(&key), value.into_inner())?;
    }
    Ok(())
}

impl Parser for Toml {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "toml"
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
        let doc = std::str::from_utf8(input).map_err(|e| ParseError::Malformed {
            offset: e.valid_up_to(),
            reason: "TOML that isn't UTF-8",
        })?;
        out.input_text(doc);
        let table = DeTable::parse(doc).map_err(|e| ParseError::Malformed {
            offset: e.span().map_or(0, |s| s.start.min(input.len())),
            reason: "TOML that doesn't parse",
        })?;
        let mut tree = Tree::new(out, input);
        let walked = tree.map(None, |tree| entries(tree, table.into_inner()));
        tree.finish(walked)?;
        Ok(Parsed::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    fn read(doc: &str) -> (Result<Parsed, ParseError>, Vec<(String, String, Hint)>) {
        let mut out = Fields::new();
        out.push_prefix("outer.");
        let got = Toml::new().parse(doc.as_bytes(), &mut out);
        out.pop_prefix();
        out.field("after", FieldValue::borrowed(b"1", Hint::Int));
        let mut rows: Vec<(String, String, Hint)> = out
            .iter()
            .map(|(n, v)| {
                (
                    n.to_owned(),
                    String::from_utf8_lossy(&v.bytes).into_owned(),
                    v.hint,
                )
            })
            .collect();
        assert_eq!(
            rows.pop().map(|r| r.0),
            Some("after".to_owned()),
            "prefixes popped"
        );
        (got, rows)
    }

    /// A number in another base is written as a number. Text in base 10 is
    /// written as it was, copied.
    #[test]
    fn numbers_are_written_natively() {
        let doc = b"port = 8_080\nhex = 0x1F\noct = 0o17\nbin = 0b101\nratio = 1.50\nneg = -1\nbig = 18446744073709551615\nok = true\n";
        let numbers = crate::sub::formats::format::native_sink::agree(&Toml::new(), doc);
        assert_eq!(numbers, [Number::Int(5), Number::Int(31), Number::Int(15)]);
    }

    #[test]
    fn documents_read_into_fields_or_fail_whole() {
        use Hint::{Bool, Float, Int, Json, Text, Timestamp};
        type Want = Result<&'static [(&'static str, &'static str, Hint)], &'static str>;
        let cases: &[(&str, Want)] = &[
            (
                "title = \"web\"\nport = 8_080\nhex = 0x1F\nratio = 1.50\nup = true\nwhen = 1979-05-27T07:32:00Z\n\n[server]\nhost = 'h\\1'\nips = [\"10.0.0.1\", \"fe80::1\"]\n\n[server.\"a.b\"]\nk = -1\n",
                Ok(&[
                    ("outer.hex", "31", Int),
                    ("outer.port", "8080", Int),
                    ("outer.ratio", "1.50", Float),
                    ("outer.server[\"a.b\"].k", "-1", Int),
                    ("outer.server.host", "h\\1", Text),
                    ("outer.server.ips", "10.0.0.1", Text),
                    ("outer.server.ips", "fe80::1", Text),
                    ("outer.title", "web", Text),
                    ("outer.up", "true", Bool),
                    ("outer.when", "1979-05-27T07:32:00Z", Timestamp),
                ]),
            ),
            (
                "[[srv]]\nn = 1\n[[srv]]\nn = 2\nt = { a = [[1], {b = 'x'}] }\nf = inf\nbig = 0xFFFFFFFFFFFFFFFF\n",
                Ok(&[(
                    "outer.srv",
                    r#"[{"n":1},{"big":"0xFFFFFFFFFFFFFFFF","f":"inf","n":2,"t":{"a":[[1],{"b":"x"}]}}]"#,
                    Json,
                )]),
            ),
            (
                "[[s]]\nd = 1979-05-27T07:32:00Z\n'a.b' = 1\nf = 1e999\n[e]\n",
                Ok(&[
                    ("outer.e", "{}", Json),
                    (
                        "outer.s",
                        r#"[{"a.b":1,"d":"1979-05-27T07:32:00Z","f":"1e999"}]"#,
                        Json,
                    ),
                ]),
            ),
            ("", Ok(&[])),
            ("# just a comment\n", Ok(&[])),
            ("k = \n", Err("malformed")),
            ("k = 1\nk = 2\n", Err("malformed")),
            ("[a\nk=1\n", Err("malformed")),
            ("just text", Err("malformed")),
        ];
        for &(doc, want) in cases {
            let (got, rows) = read(doc);
            match (got, want) {
                (Ok(Parsed::Done), Ok(want)) => {
                    let rows: Vec<(&str, &str, Hint)> = rows
                        .iter()
                        .map(|r| (r.0.as_str(), r.1.as_str(), r.2))
                        .collect();
                    assert_eq!(rows, want, "{doc:?}");
                }
                (Err(ParseError::Malformed { offset, .. }), Err("malformed")) => {
                    assert!(offset <= doc.len());
                    assert!(rows.is_empty(), "{doc:?} wrote {rows:?}");
                }
                (got, want) => panic!("{doc:?}: {got:?}, want {want:?}"),
            }
        }
    }

    /// 32,000 names of 32 bytes fit the 1 MiB a small document may write, where a `.` too many
    /// for the quoted key would not.
    #[test]
    fn a_quoted_key_is_charged_as_it_is_written() {
        let doc = format!("{}.\".\"=[{}]", "a".repeat(27), "0,".repeat(32_000));
        let mut out = Fields::new();
        let got = Toml::new().parse(doc.as_bytes(), &mut out);
        assert!(matches!(got, Ok(Parsed::Done)), "{got:?}");
        assert_eq!(out.len(), 32_000);
        assert_eq!(out.name_at(0).map(str::len), Some(32));
    }

    #[test]
    fn a_plain_string_is_borrowed_and_nesting_is_bounded() {
        let mut out = Fields::new();
        Toml::new()
            .parse(b"a = 'x'\nb = \"e\\tx\"\n", &mut out)
            .unwrap();
        let borrowed: Vec<bool> = (0..out.len()).map(|i| out.lent_at(i)).collect();
        assert_eq!(borrowed, [true, false]);
        let deep = format!("a = {}1{}\n", "[".repeat(70), "]".repeat(70));
        let mut out = Fields::new();
        let got = Toml::new().parse(deep.as_bytes(), &mut out);
        assert!(
            matches!(
                got,
                Err(ParseError::Limit { .. } | ParseError::Malformed { .. })
            ),
            "{got:?}"
        );
        assert!(out.is_empty());
    }
}
