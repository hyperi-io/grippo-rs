// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/yaml.rs
// Purpose:   The YAML parser: one document an input into fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One YAML document an input, its fields named as `ndjson` names a JSON
//! record's: a nested key joins its parents with `.`, a list is written as
//! `ndjson` writes an array, and a `null` value writes nothing.
//!
//! YAML is config, read once, so it goes through noyalib rather than one of
//! grippo's own scanners: it doesn't need the speed. noyalib reads YAML 1.2,
//! borrows a string that holds no escape, and bounds the document: 64
//! containers deep, 1,024 expansions of an alias, its node and event counts,
//! and the nodes all aliases expand to at 100 times the events read so far,
//! so aliases of aliases can't multiply a short document into a large tree.
//! A stream of several documents is split by framing first:
//! `multi_line` with `start: "---"`.

use std::borrow::Cow;

use noyalib::borrowed::{BorrowedValue, from_str_borrowed_with_config};
use noyalib::{ErrorKind, Number, ParserConfig, ParserLimits};

use super::tree::{MAX_DEPTH, Tree, each_scalar};
use crate::sub::core::number::Number as Num;
use crate::sub::core::path::key_part;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// The YAML parser, registered as `yaml`.
#[derive(Debug, Clone)]
pub struct Yaml {
    signature: Signature,
    config: ParserConfig,
}

impl Default for Yaml {
    fn default() -> Self {
        Self::new()
    }
}

impl Yaml {
    /// A YAML parser.
    ///
    /// # Panics
    ///
    /// Never: an empty signature always builds.
    #[must_use]
    pub fn new() -> Self {
        let signature = super::empty_signature();
        let mut limits = ParserLimits::default();
        limits.max_depth = MAX_DEPTH;
        limits.max_documents = 1;
        limits.alias_jump_event_factor = Some(100);
        Self {
            signature,
            config: ParserConfig::new().with_limits(limits),
        }
    }
}

/// Write `value` under `name`.
fn walk<'a>(
    tree: &mut Tree<'_, 'a>,
    name: Option<&str>,
    value: BorrowedValue<'a>,
) -> Result<(), ParseError> {
    match value {
        BorrowedValue::Null => tree.null(name),
        BorrowedValue::Bool(b) => {
            let text: &'static [u8] = if b { b"true" } else { b"false" };
            tree.scalar(name, FieldValue::borrowed(text, Hint::Bool))?;
        }
        BorrowedValue::Number(n) => number(tree, name, &n)?,
        BorrowedValue::String(s) => tree.scalar(name, text(s))?,
        BorrowedValue::Sequence(items) => {
            let each = each_scalar(&items, |item| {
                !matches!(
                    item,
                    BorrowedValue::Null | BorrowedValue::Sequence(_) | BorrowedValue::Mapping(_)
                )
            });
            tree.list(name, each, |tree| {
                items
                    .into_iter()
                    .try_for_each(|item| walk(tree, name, item))
            })?;
        }
        BorrowedValue::Mapping(map) if map.is_empty() => tree.empty_map(name)?,
        BorrowedValue::Mapping(map) => {
            tree.map(name, |tree| {
                map.into_iter()
                    .try_for_each(|(key, item)| walk(tree, Some(&key_part(key)), item))
            })?;
        }
    }
    Ok(())
}

/// A number as a value: an integer in base 10, a float in its shortest form,
/// and an infinity or NaN as text.
fn number(tree: &mut Tree<'_, '_>, name: Option<&str>, n: &Number) -> Result<(), ParseError> {
    match *n {
        Number::Integer(i) => tree.number(name, Num::Int(i)),
        Number::Float(f) if f.is_finite() => tree.number(name, Num::Float(f)),
        Number::Float(f) => tree.scalar(
            name,
            FieldValue::owned(format!("{f}").into_bytes(), Hint::Text),
        ),
        // An unsigned integer, when a crate in the build turns on noyalib's `lossless-u64`.
        _ => tree.scalar(
            name,
            FieldValue::owned(n.to_string().into_bytes(), Hint::Int),
        ),
    }
}

fn text(s: Cow<'_, str>) -> FieldValue<'_> {
    match s {
        Cow::Borrowed(s) => FieldValue::borrowed(s.as_bytes(), Hint::Text),
        Cow::Owned(s) => FieldValue::owned(s.into_bytes(), Hint::Text),
    }
}

impl Parser for Yaml {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "yaml"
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
            reason: "YAML that isn't UTF-8",
        })?;
        out.input_text(doc);
        let value = from_str_borrowed_with_config(doc, &self.config).map_err(|e| {
            if e.kind() == ErrorKind::Budget {
                ParseError::Limit {
                    what: "a YAML document past a bound: depth, alias expansions, nodes or documents",
                }
            } else {
                ParseError::Malformed {
                    offset: e.location().map_or(0, |l| l.index().min(input.len())),
                    reason: "YAML that doesn't parse",
                }
            }
        })?;
        match value {
            BorrowedValue::Mapping(_) => {
                let mut tree = Tree::new(out, input.len());
                let walked = walk(&mut tree, None, value);
                tree.finish(walked)?;
                Ok(Parsed::Done)
            }
            BorrowedValue::Null => Ok(Parsed::Done),
            _ => Ok(Parsed::NoMatch),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    /// A field as written: name, text, hint, and whether it was borrowed.
    type Row = (String, String, Hint, bool);

    fn read(doc: &str) -> (Result<Parsed, ParseError>, Vec<Row>) {
        let mut out = Fields::new();
        out.field("kept", FieldValue::borrowed(b"1", Hint::Int));
        let got = Yaml::new().parse(doc.as_bytes(), &mut out);
        out.field("after", FieldValue::borrowed(b"1", Hint::Int));
        let rows: Vec<Row> = out
            .iter()
            .enumerate()
            .map(|(i, (n, v))| {
                (
                    n.to_owned(),
                    String::from_utf8_lossy(&v.bytes).into_owned(),
                    v.hint,
                    out.lent_at(i),
                )
            })
            .collect();
        assert_eq!(rows.first().map(|r| r.0.as_str()), Some("kept"));
        assert_eq!(
            rows.last().map(|r| r.0.as_str()),
            Some("after"),
            "prefixes popped"
        );
        (got, rows[1..rows.len() - 1].to_vec())
    }

    /// A number reaches the sink as a number, and its text is the one a plain
    /// sink holds.
    #[test]
    fn numbers_are_written_natively() {
        use Num::{Float, Int};
        let doc =
            b"a: 1\nb: -2\nc: 1.50\nd: .inf\ne: true\nf: s\ng: 0x1F\nh: [3, 4]\ni: {j: 4.5}\n";
        let numbers = crate::sub::formats::format::native_sink::agree(&Yaml::new(), doc);
        assert_eq!(
            numbers,
            [
                Int(1),
                Int(-2),
                Float(1.5),
                Int(31),
                Int(3),
                Int(4),
                Float(4.5)
            ]
        );
    }

    #[test]
    fn documents_read_into_fields_or_fail_whole() {
        use Hint::{Bool, Float, Int, Json, Text};
        type Want = Result<&'static [(&'static str, &'static str, Hint)], &'static str>;
        let cases: &[(&str, Want)] = &[
            (
                "host:\n  name: web01\n  ip: [10.0.0.1, 'fe80::1']\nlevel: info\nn: 1.50\nk: 0x1F\nok: true\ngone: ~\nmsg: \"a \\\"q\\\" word\"\n",
                Ok(&[
                    ("host.name", "web01", Text),
                    ("host.ip", "10.0.0.1", Text),
                    ("host.ip", "fe80::1", Text),
                    ("level", "info", Text),
                    ("n", "1.5", Float),
                    ("k", "31", Int),
                    ("ok", "true", Bool),
                    ("msg", "a \"q\" word", Text),
                ]),
            ),
            (
                "a.b: 1\nlist:\n  - {x: 1}\n  - [2, [3]]\n  - !!str 4\nlit: |\n  two\n  lines\n",
                Ok(&[
                    ("[\"a.b\"]", "1", Int),
                    ("list", r#"[{"x":1},[2,[3]],"4"]"#, Json),
                    ("lit", "two\nlines\n", Text),
                ]),
            ),
            (
                "q:\n  - {a.b: 1, e: {}, n: ~, i: .inf}\n  - 2\n",
                Ok(&[("q", r#"[{"a.b":1,"e":{},"n":null,"i":"inf"},2]"#, Json)]),
            ),
            (
                "q:\n  - {k: \"a\\\"b\\\\c\\nd\"}\n",
                Ok(&[("q", r#"[{"k":"a\"b\\c\nd"}]"#, Json)]),
            ),
            (
                "base: &b {port: 80}\nweb: *b\ninf: .inf\n",
                Ok(&[
                    ("base.port", "80", Int),
                    ("web.port", "80", Int),
                    ("inf", "inf", Text),
                ]),
            ),
            ("--- \nk: v\n...\n", Ok(&[("k", "v", Text)])),
            ("", Ok(&[])),
            ("# only a comment\n", Ok(&[])),
            ("just text", Err("no match")),
            ("- a\n- b\n", Err("no match")),
            ("k: [1, 2\n", Err("malformed")),
            ("k: v\n  bad: indent\n", Err("malformed")),
            ("a: *nowhere\n", Err("malformed")),
            ("a: 1\n---\nb: 2\n", Err("limit")),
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
                (Ok(Parsed::NoMatch), Err("no match"))
                | (Err(ParseError::Malformed { .. }), Err("malformed"))
                | (Err(ParseError::Limit { .. }), Err("limit")) => {
                    assert!(rows.is_empty(), "{doc:?} wrote {rows:?}");
                }
                (got, want) => panic!("{doc:?}: {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn a_plain_string_is_borrowed() {
        let (got, rows) = read("a: plain\nb: \"esc\\tape\"\n");
        assert!(matches!(got, Ok(Parsed::Done)));
        let borrowed: Vec<bool> = rows.iter().map(|r| r.3).collect();
        assert_eq!(borrowed, [true, false]);
    }

    /// A billion-laughs document and one nested past the bound are limits,
    /// with nothing written.
    #[test]
    fn expansion_and_depth_are_bounded() {
        let mut laughs = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
        for level in 1..12 {
            let prev = char::from(b'a' + level - 1);
            let name = char::from(b'a' + level);
            let refs = vec![format!("*{prev}"); 10].join(", ");
            laughs.push_str(&[name.to_string(), format!(": &{name} [{refs}]\n")].concat());
        }
        let at = |levels: usize| {
            let mut doc = String::new();
            for i in 0..levels {
                doc.push_str(&"  ".repeat(i));
                doc.push_str("k:\n");
            }
            doc.push_str(&"  ".repeat(levels));
            doc.push_str("v: 1\n");
            doc
        };
        assert!(matches!(read(&at(MAX_DEPTH - 2)).0, Ok(Parsed::Done)));
        for doc in [laughs, at(MAX_DEPTH + 1), at(500)] {
            let (got, rows) = read(&doc);
            assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
            assert_eq!(rows.len(), 0);
        }
    }

    #[test]
    fn bad_bytes_fail_before_any_field() {
        let mut out = Fields::new();
        let got = Yaml::new().parse(b"k: \xff\n", &mut out);
        assert!(matches!(got, Err(ParseError::Malformed { offset: 3, .. })));
        assert!(out.is_empty());
    }
}
