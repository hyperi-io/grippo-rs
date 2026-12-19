// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/msgpack.rs
// Purpose:   The MessagePack parser: one map an input into fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One `MessagePack` map an input, its fields named as `ndjson` names a JSON
//! record's: a nested key joins its parents with `.`, an array is written as
//! `ndjson` writes one, and a `nil` value writes nothing.
//!
//! `MessagePack` is binary, so it goes through rmpv rather than a walker of
//! grippo's own. A string or binary value is borrowed from the input, and a string that
//! isn't UTF-8 is copied as its bytes. A key
//! that is a number or a boolean is written as its text, and an extension
//! value as its data bytes. An input that isn't a map is no match, and bytes
//! after the map are `Malformed`. Nesting past 64 containers, the root
//! counted, is `ParseError::Limit`.
//!
//! `auto` offers it, in a registry that holds it, on a map or array marker
//! byte and bytes that aren't UTF-8, so `signature().may_match(payload)`
//! answers whether a payload is `MessagePack`. It reads only a map: an array is
//! offered and declined.

use std::borrow::Cow;

use rmpv::decode::{Error, read_value_ref_with_max_depth};
use rmpv::{Integer, ValueRef};

use super::tree::{MAX_DEPTH, Tree, each_scalar};
use crate::sub::core::number::Number;
use crate::sub::core::path::key_part;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// The `MessagePack` parser, registered as `msgpack`.
#[derive(Debug, Clone)]
pub struct Msgpack {
    signature: Signature,
}

/// Whether `span` isn't UTF-8. No UTF-8 starts with a byte from 0x80 to 0xc1,
/// which settles a fixmap or fixarray without a scan.
const fn not_text(span: &[u8]) -> bool {
    matches!(span.first(), Some(0x80..=0xc1)) || std::str::from_utf8(span).is_err()
}

impl Default for Msgpack {
    fn default() -> Self {
        Self::new()
    }
}

impl Msgpack {
    /// A `MessagePack` parser.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored((0x80..=0x9f_u8).chain(0xdc..=0xdf).map(|marker| [marker]))
            .verify(|span, _| not_text(span))
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: the marker literals are non-empty"));
        Self { signature }
    }
}

/// A float as a number, or an infinity or NaN as text.
fn float(tree: &mut Tree<'_, '_>, name: Option<&str>, f: f64) -> Result<(), ParseError> {
    if f.is_finite() {
        tree.number(name, Number::Float(f))
    } else {
        tree.scalar(
            name,
            FieldValue::owned(f.to_string().into_bytes(), Hint::Text),
        )
    }
}

/// An integer as the narrowest number that holds it.
fn integer(n: Integer) -> Number {
    n.as_i64().map_or_else(
        || Number::from_u64(n.as_u64().unwrap_or_default()),
        Number::Int,
    )
}

/// A scalar key's text.
fn key<'a>(k: &ValueRef<'a>) -> Result<Cow<'a, str>, ParseError> {
    let text = match k {
        ValueRef::String(s) => {
            return (*s)
                .into_str()
                .map(Cow::Borrowed)
                .ok_or(ParseError::Malformed {
                    offset: 0,
                    reason: "a `MessagePack` key that isn't UTF-8",
                });
        }
        ValueRef::Integer(n) => n.to_string(),
        ValueRef::Boolean(b) => b.to_string(),
        ValueRef::F32(f) => format!("{f:?}"),
        ValueRef::F64(f) => format!("{f:?}"),
        _ => {
            return Err(ParseError::Malformed {
                offset: 0,
                reason: "a `MessagePack` key that isn't a string, number or boolean",
            });
        }
    };
    Ok(Cow::Owned(text))
}

fn walk<'a>(
    tree: &mut Tree<'_, 'a>,
    name: Option<&str>,
    value: ValueRef<'a>,
) -> Result<(), ParseError> {
    match value {
        ValueRef::Nil => tree.null(name),
        ValueRef::Boolean(b) => {
            let text: &'static [u8] = if b { b"true" } else { b"false" };
            tree.scalar(name, FieldValue::borrowed(text, Hint::Bool))?;
        }
        ValueRef::Integer(n) => tree.number(name, integer(n))?,
        ValueRef::F32(f) => float(tree, name, f64::from(f))?,
        ValueRef::F64(f) => float(tree, name, f)?,
        ValueRef::String(s) => {
            let value = s.into_str().map_or_else(
                || FieldValue::owned(s.into_bytes(), Hint::Text),
                |text| FieldValue::borrowed(text.as_bytes(), Hint::Text),
            );
            tree.scalar(name, value)?;
        }
        ValueRef::Binary(b) | ValueRef::Ext(_, b) => {
            tree.scalar(name, FieldValue::borrowed(b, Hint::Text))?;
        }
        ValueRef::Array(items) => {
            let each = each_scalar(&items, |item| {
                !matches!(item, ValueRef::Nil | ValueRef::Array(_) | ValueRef::Map(_))
            });
            tree.list(name, each, |tree| {
                items
                    .into_iter()
                    .try_for_each(|item| walk(tree, name, item))
            })?;
        }
        ValueRef::Map(entries) if entries.is_empty() => tree.empty_map(name)?,
        ValueRef::Map(entries) => {
            tree.map(name, |tree| {
                entries.into_iter().try_for_each(|(k, v)| {
                    let key = key_part(key(&k)?);
                    walk(tree, Some(&key), v)
                })
            })?;
        }
    }
    Ok(())
}

impl Parser for Msgpack {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "msgpack"
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    /// A map of 32K entries or more can hold bytes that read as UTF-8, which
    /// the signature rules out for `auto`.
    fn gated_by_signature(&self) -> bool {
        false
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        // fixmap, map 16 and map 32.
        if !matches!(input.first(), Some(0x80..=0x8f | 0xde | 0xdf)) {
            return Ok(Parsed::NoMatch);
        }
        let mut rest = input;
        // rmpv spends two of its depth on a container and three on a string
        // leaf, so `Tree` holds the 64.
        let rmpv_depth = 2 * MAX_DEPTH + 3;
        let value = read_value_ref_with_max_depth(&mut rest, rmpv_depth).map_err(|e| match e {
            Error::DepthLimitExceeded => ParseError::Limit {
                what: "`MessagePack` nested deeper than 64 levels",
            },
            _ => ParseError::Malformed {
                offset: input.len() - rest.len(),
                reason: "`MessagePack` that ends early or holds a reserved byte",
            },
        })?;
        if !rest.is_empty() {
            return Err(ParseError::Malformed {
                offset: input.len() - rest.len(),
                reason: "bytes after the `MessagePack` map",
            });
        }
        let mut tree = Tree::new(out, input.len());
        let walked = walk(&mut tree, None, value);
        tree.finish(walked)?;
        Ok(Parsed::Done)
    }
}

#[cfg(test)]
mod tests {
    use rmpv::Value;

    use super::*;
    use crate::sub::parser::parse::Fields;

    fn encode(value: &Value) -> Vec<u8> {
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, value).unwrap();
        buf
    }

    fn map(entries: Vec<(&str, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::from(k), v))
                .collect(),
        )
    }

    type Row = (String, Vec<u8>, Hint);

    fn rows(out: &Fields<'_>) -> Vec<Row> {
        out.iter()
            .map(|(n, v)| (n.to_owned(), v.bytes.to_vec(), v.hint))
            .collect()
    }

    /// The fields an input writes, or the error it gives.
    type Want<'a> = Result<Vec<(&'a str, &'a [u8], Hint)>, &'a str>;

    /// A number reaches the sink as a number, and its text is the one a plain
    /// sink holds.
    #[test]
    fn numbers_are_written_natively() {
        use Number::{Float, Int, UInt};
        let doc = encode(&map(vec![
            ("a", Value::from(7)),
            ("neg", Value::from(-3)),
            ("big", Value::from(u64::MAX)),
            ("edge", Value::from(i64::MAX)),
            ("f", Value::F32(0.25)),
            ("d", Value::F64(1.5)),
            ("nan", Value::F64(f64::NAN)),
            ("s", "text".into()),
            ("l", Value::Array(vec![1.into(), Value::F64(2.0)])),
        ]));
        let numbers = crate::sub::formats::format::native_sink::agree(&Msgpack::new(), &doc);
        assert_eq!(
            numbers,
            [
                Int(7),
                Int(-3),
                UInt(u64::MAX),
                Int(i64::MAX),
                Float(0.25),
                Float(1.5),
                Int(1),
                Float(2.0),
            ]
        );
    }

    #[test]
    fn maps_read_into_fields_or_fail_whole() {
        use Hint::{Bool, Float, Int, Json, Text};
        let nested = map(vec![
            (
                "host",
                map(vec![
                    ("name", "web01".into()),
                    ("ip", Value::Array(vec!["10.0.0.1".into(), 7.into()])),
                ]),
            ),
            ("n", Value::F64(1.5)),
            ("f", Value::F32(0.25)),
            ("big", Value::from(u64::MAX)),
            ("neg", Value::from(-3)),
            ("ok", true.into()),
            ("gone", Value::Nil),
            ("gaps", Value::Array(vec![Value::Nil, 1.into()])),
            ("a.b", Value::Binary(vec![0, 1])),
            ("x", Value::Ext(5, b"ext".to_vec())),
            (
                "l",
                Value::Array(vec![
                    map(vec![("k", "v".into())]),
                    Value::Array(vec![1.into()]),
                ]),
            ),
        ]);
        let odd_keys = Value::Map(vec![(1.into(), "one".into()), (true.into(), "t".into())]);
        let mut trailing = encode(&map(vec![("a", 1.into())]));
        trailing.push(0xc0);
        let deep = (0..70).fold(Value::from(1), |v, _| map(vec![("a", v)]));
        // 64 containers, the root counted, with a string at the bottom.
        let maps = |n| (0..n).fold(Value::from("x"), |v, _| map(vec![("a", v)]));
        let lists = |n| {
            map(vec![(
                "a",
                (1..n).fold(Value::from("x"), |v, _| Value::Array(vec![v])),
            )])
        };
        let deepest = vec!["a"; 64].join(".");
        let nested_lists = format!("{}\"x\"{}", "[".repeat(63), "]".repeat(63));
        let cases: Vec<(Vec<u8>, Want<'_>)> = vec![
            (encode(&maps(64)), Ok(vec![(deepest.as_str(), b"x", Text)])),
            (encode(&maps(65)), Err("limit")),
            (
                encode(&lists(64)),
                Ok(vec![("a", nested_lists.as_bytes(), Json)]),
            ),
            (encode(&lists(65)), Err("limit")),
            (
                encode(&nested),
                Ok(vec![
                    ("host.name", b"web01", Text),
                    ("host.ip", b"10.0.0.1", Text),
                    ("host.ip", b"7", Int),
                    ("n", b"1.5", Float),
                    ("f", b"0.25", Float),
                    ("big", b"18446744073709551615", Int),
                    ("neg", b"-3", Int),
                    ("ok", b"true", Bool),
                    ("gaps", b"[null,1]", Json),
                    ("[\"a.b\"]", &[0, 1], Text),
                    ("x", b"ext", Text),
                    ("l", br#"[{"k":"v"},[1]]"#, Json),
                ]),
            ),
            (
                encode(&odd_keys),
                Ok(vec![("1", b"one", Text), ("true", b"t", Text)]),
            ),
            (encode(&Value::Map(vec![])), Ok(vec![])),
            (encode(&Value::Array(vec![1.into()])), Err("no match")),
            (encode(&Value::from("text")), Err("no match")),
            (Vec::new(), Err("no match")),
            (
                encode(&map(vec![("a", "long string".into())]))[..6].to_vec(),
                Err("malformed"),
            ),
            (trailing, Err("malformed")),
            (vec![0x81, 0xc1, 0x01], Err("malformed")),
            (
                encode(&Value::Map(vec![(Value::Array(vec![]), 1.into())])),
                Err("malformed"),
            ),
            (
                // A one-entry map whose key is the string `\xff`.
                vec![0x81, 0xa1, 0xff, 0x01],
                Err("malformed"),
            ),
            (encode(&deep), Err("limit")),
        ];
        for (input, want) in cases {
            let mut out = Fields::new();
            out.push_prefix("outer.");
            let got = Msgpack::new().parse(&input, &mut out);
            out.pop_prefix();
            out.field("after", FieldValue::borrowed(b"1", Hint::Int));
            let mut got_rows = rows(&out);
            assert_eq!(
                got_rows.pop().map(|r| r.0),
                Some("after".to_owned()),
                "{input:x?}"
            );
            match (got, want) {
                (Ok(Parsed::Done), Ok(want)) => {
                    let want: Vec<Row> = want
                        .into_iter()
                        .map(|(n, v, h)| {
                            (
                                format!("outer.{n}").replace("outer.[", "outer["),
                                v.to_vec(),
                                h,
                            )
                        })
                        .collect();
                    assert_eq!(got_rows, want, "{input:x?}");
                }
                (Ok(Parsed::NoMatch), Err("no match"))
                | (Err(ParseError::Malformed { .. }), Err("malformed"))
                | (Err(ParseError::Limit { .. }), Err("limit")) => {
                    assert!(got_rows.is_empty(), "{input:x?} wrote {got_rows:?}");
                }
                (got, want) => panic!("{input:x?}: {got:?}, want {want:?}"),
            }
        }
    }

    /// Whether the signature claims `bytes`.
    fn claims(bytes: &[u8]) -> bool {
        Msgpack::new().signature().may_match(bytes)
    }

    /// A map or array marker opens `MessagePack` unless the bytes are UTF-8
    /// text, which a 0xdc to 0xdf marker can also open.
    #[test]
    fn the_signature_claims_a_map_or_array_marker_on_bytes_that_arent_text() {
        for first in 0..=u8::MAX {
            assert_eq!(
                claims(&[first, 0xff]),
                matches!(first, 0x80..=0x9f | 0xdc..=0xdf),
                "{first:#04x}"
            );
        }
        let cases: &[(&[u8], bool)] = &[
            (b"", false),
            (br#"{"a":1}"#, false),
            (b"[", false),
            (&[0x81, 0xa1, b'a', 0x01], true),
            (&[0x90], true),
            (&[0x92, 0x01, 0x02], true),
            (&[0xde, 0x00, 0x01, 0xa1, b'a', 0x01], true),
            (&[0xdc, 0x00, 0x01, 0x01], true),
            (&[0xdf, 0, 0, 0, 1, 0xa1, b'a', 0x01], true),
            (&[0xdd, 0, 0, 0, 1, 0x01], true),
            (&[0xc0], false),
            (&[0xa1, b'a'], false),
            (&[0x01], false),
            // Syriac, Arabic supplement, Thaana and N'Ko, one for each of 0xdc to 0xdf.
            ("\u{710}\u{720}\u{717}".as_bytes(), false),
            ("\u{750}\u{751}".as_bytes(), false),
            ("\u{78b}\u{7a8}".as_bytes(), false),
            ("\u{7ca}\u{7cb}".as_bytes(), false),
            // Opens as 0xdc text does, then holds a byte that no UTF-8 does.
            (&[0xdc, 0x90, b'a', 0xff], true),
        ];
        for &(bytes, want) in cases {
            assert_eq!(claims(bytes), want, "{bytes:x?}");
        }
    }

    /// Fluent Bit's 10,000 records, each an `[EventTime, {..}]` array, and
    /// every encoding in the `MessagePack` test suite: a map or an array is
    /// claimed, and a number, string or nil is not.
    #[test]
    fn real_messagepack_is_claimed_by_its_marker() {
        let stream = grippo_testkit::corpus::file_bytes(
            "fluent-bit-msgpack",
            "tests/internal/data/mp/apache_10k.mp",
        );
        let mut rest = stream.as_slice();
        let mut records = 0_usize;
        while !rest.is_empty() {
            let whole = rest;
            rmpv::decode::read_value_ref(&mut rest).unwrap();
            let record = &whole[..whole.len() - rest.len()];
            assert!(claims(record), "record {records}: {record:x?}");
            records += 1;
        }
        assert_eq!(records, 10_000);

        let suite = grippo_testkit::corpus::file_bytes(
            "msgpack-test-suite",
            "dist/msgpack-test-suite.json",
        );
        let suite: serde_json::Value = serde_json::from_slice(&suite).unwrap();
        let (mut claimed, mut refused) = (0_usize, 0_usize);
        for case in suite
            .as_object()
            .unwrap()
            .values()
            .flat_map(|c| c.as_array().unwrap())
        {
            for hex in case["msgpack"].as_array().unwrap() {
                let encoding: Vec<u8> = hex
                    .as_str()
                    .unwrap()
                    .split('-')
                    .map(|byte| u8::from_str_radix(byte, 16).unwrap())
                    .collect();
                let opens_one = matches!(encoding[0], 0x80..=0x9f | 0xdc..=0xdf);
                assert_eq!(claims(&encoding), opens_one, "{encoding:x?}");
                if opens_one {
                    claimed += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert!(
            claimed > 20 && refused > 100,
            "{claimed} claimed, {refused} not"
        );
    }

    #[test]
    fn strings_are_borrowed() {
        let input = encode(&map(vec![
            ("s", "text".into()),
            ("b", Value::Binary(vec![1])),
        ]));
        let mut out = Fields::new();
        Msgpack::new().parse(&input, &mut out).unwrap();
        assert!((0..out.len()).all(|i| out.lent_at(i)));
    }

    /// A JSON value as `MessagePack`, numbers whole or `f64`.
    #[cfg(feature = "format-ndjson")]
    fn to_msgpack(json: &serde_json::Value) -> Value {
        match json {
            serde_json::Value::Null => Value::Nil,
            serde_json::Value::Bool(b) => Value::Boolean(*b),
            serde_json::Value::Number(n) => n
                .as_i64()
                .map(Value::from)
                .or_else(|| n.as_u64().map(Value::from))
                .unwrap_or_else(|| Value::F64(n.as_f64().unwrap())),
            serde_json::Value::String(s) => Value::from(s.as_str()),
            serde_json::Value::Array(items) => Value::Array(items.iter().map(to_msgpack).collect()),
            serde_json::Value::Object(map) => Value::Map(
                map.iter()
                    .map(|(k, v)| (Value::from(k.as_str()), to_msgpack(v)))
                    .collect(),
            ),
        }
    }

    #[cfg(feature = "format-ndjson")]
    mod generated {
        use proptest::prelude::*;

        use super::*;
        use crate::sub::formats::format::ndjson::Ndjson;

        fn value() -> impl Strategy<Value = serde_json::Value> {
            let leaf = prop_oneof![
                Just(serde_json::Value::Null),
                any::<bool>().prop_map(serde_json::Value::from),
                any::<i64>().prop_map(serde_json::Value::from),
                "[a-z0-9 .:\u{e9}\"]{0,12}".prop_map(serde_json::Value::from),
            ];
            leaf.prop_recursive(4, 40, 5, |inner| {
                prop_oneof![
                    prop::collection::vec(inner.clone(), 0..5).prop_map(serde_json::Value::from),
                    prop::collection::btree_map("[a-z.]{1,6}", inner, 0..5)
                        .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
                ]
            })
        }

        proptest! {
            /// The same record as JSON through `ndjson` and as `MessagePack`
            /// through `msgpack` writes the same fields.
            #[test]
            fn msgpack_writes_what_ndjson_writes(
                entries in prop::collection::btree_map("[a-z.]{1,6}", value(), 0..6),
            ) {
                let json = serde_json::Value::Object(entries.into_iter().collect());
                let text = serde_json::to_vec(&json).unwrap();
                let packed = encode(&to_msgpack(&json));
                let mut want = Fields::new();
                Ndjson::new().parse(&text, &mut want).unwrap();
                let mut got = Fields::new();
                Msgpack::new().parse(&packed, &mut got).unwrap();
                prop_assert_eq!(rows(&got), rows(&want));
            }
        }
    }
}
