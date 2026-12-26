// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/msgpack.rs
// Purpose:   The MessagePack parser: one map an input into fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One `MessagePack` map or array an input, its fields named as `ndjson` names a
//! JSON record's.
//!
//! A nested key joins its parents with `.`, an array is written as `ndjson`
//! writes one, and a `nil` value writes nothing. Each element of a top-level
//! array goes under its index as a path reads it, so Fluent Bit's
//! `[time, {"log": ..}]` is `[0]` and `[1].log`.
//!
//! `MessagePack` is binary, so it goes through rmpv rather than a walker of
//! grippo's own. A string or binary value is borrowed from the input, and a string that
//! isn't UTF-8 is copied as its bytes. A key that is a number or a boolean is
//! written as its text, and an extension value as its data bytes. In a field of
//! JSON text, binary and extension data that isn't UTF-8 is base64. An input
//! that isn't a map or an array is no match, and bytes after it are `Malformed`,
//! as is the reserved marker `0xc1`.
//! Nesting past 64 containers, the root counted, is `ParseError::Limit`.
//!
//! `auto` never picks it: [`Msgpack::looks_like`] is the sniff for a transport
//! that chooses a decoder before it has a chain.

use std::borrow::Cow;
use std::fmt::NumBuffer;

use rmpv::decode::{Error, read_value_ref_with_max_depth};
use rmpv::{Integer, ValueRef};

use super::msgpack_head::{HEADS, Kind, RESERVED};
use super::msgpack_looks_like;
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
    /// Never: an empty signature always builds.
    #[must_use]
    pub fn new() -> Self {
        let signature = super::empty_signature();
        Self { signature }
    }

    /// Whether `payload` opens as a `MessagePack` map or array and isn't UTF-8
    /// text: [`msgpack_looks_like`], which a build without `format-msgpack` has.
    #[must_use]
    pub const fn looks_like(payload: &[u8]) -> bool {
        msgpack_looks_like(payload)
    }
}

/// An integer as the narrowest number that holds it.
fn integer(n: Integer) -> Number {
    n.as_i64().map_or_else(
        || Number::from_u64(n.as_u64().unwrap_or_default()),
        Number::Int,
    )
}

/// A scalar key's text. `k` was read from `input`.
fn key<'a>(input: &[u8], k: &ValueRef<'a>) -> Result<Cow<'a, str>, ParseError> {
    let text = match k {
        ValueRef::String(s) => {
            return (*s).into_str().map(Cow::Borrowed).ok_or_else(|| {
                let at = input.subslice_range(s.as_bytes());
                let bad = s.as_err().map_or(0, std::str::Utf8Error::valid_up_to);
                ParseError::Malformed {
                    offset: at.map_or(0, |at| at.start) + bad,
                    reason: "a `MessagePack` key that isn't UTF-8",
                }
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

/// The bytes of `[`, the digits of the largest `usize`, and `]`.
const INDEX_NAME: usize = 22;

/// `[index]`, the name of that element of a top-level array.
fn index_name(index: usize, buf: &mut [u8; INDEX_NAME]) -> &str {
    let mut digits = NumBuffer::new();
    let digits = index.format_into(&mut digits).as_bytes();
    let end = digits.len() + 2;
    buf[0] = b'[';
    buf[1..=digits.len()].copy_from_slice(digits);
    buf[end - 1] = b']';
    std::str::from_utf8(&buf[..end]).unwrap_or_else(|_| unreachable!("invariant: ASCII"))
}

/// A top-level array, each element under its index. Out of line, so a map's
/// parse doesn't carry the array's frame.
#[inline(never)]
fn by_index<'a>(tree: &mut Tree<'_, 'a>, items: Vec<ValueRef<'a>>) -> Result<(), ParseError> {
    tree.list(None, false, |tree| {
        let mut buf = [0; INDEX_NAME];
        items
            .into_iter()
            .enumerate()
            .try_for_each(|(i, item)| walk(tree, Some(index_name(i, &mut buf)), item))
    })
}

/// Where the reserved marker 0xc1 stands in `input`, which holds one value
/// rmpv read whole and read that marker as nil.
fn reserved_marker(input: &[u8]) -> Option<usize> {
    let (mut at, mut left) = (0_usize, 1_u64);
    while left > 0 {
        let rest = input.get(at..)?;
        let head = HEADS[usize::from(*rest.first()?)];
        let len = head.length(rest);
        left -= 1;
        at += usize::from(head.len);
        match head.kind {
            Kind::Reserved => return Some(at - 1),
            Kind::Whole => {}
            Kind::Body => at = at.checked_add(usize::try_from(len).ok()?)?,
            Kind::Items => left = left.saturating_add(len),
            Kind::Pairs => left = left.saturating_add(len.saturating_mul(2)),
        }
    }
    None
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
        ValueRef::F32(f) => tree.float(name, f64::from(f))?,
        ValueRef::F64(f) => tree.float(name, f)?,
        ValueRef::String(s) => {
            let value = s.into_str().map_or_else(
                || FieldValue::owned(s.into_bytes(), Hint::Text),
                |text| FieldValue::borrowed(text.as_bytes(), Hint::Text),
            );
            tree.scalar(name, value)?;
        }
        ValueRef::Binary(b) | ValueRef::Ext(_, b) => {
            let (bytes, hint) = (tree.binary(b), Hint::Text);
            tree.scalar(name, FieldValue { bytes, hint })?;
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
                    let key = key_part(key(tree.input, &k)?);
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

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        // fixmap, fixarray, and array and map 16 and 32.
        if !matches!(input.first(), Some(0x80..=0x9f | 0xdc..=0xdf)) {
            return match input.first() {
                Some(0xc1) => Err(ParseError::Malformed {
                    offset: 0,
                    reason: RESERVED,
                }),
                _ => Ok(Parsed::NoMatch),
            };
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
                reason: "`MessagePack` that ends early",
            },
        })?;
        if !rest.is_empty() {
            return Err(ParseError::Malformed {
                offset: input.len() - rest.len(),
                reason: "bytes after the `MessagePack` map or array",
            });
        }
        // rmpv reads the reserved marker as nil, so it is looked for where a byte of it stands.
        if let Some(at) = memchr::memchr(0xc1, input).and_then(|_| reserved_marker(input)) {
            return Err(ParseError::Malformed {
                offset: at,
                reason: RESERVED,
            });
        }
        let mut tree = Tree::new(out, input);
        let walked = match value {
            ValueRef::Array(items) => by_index(&mut tree, items),
            value => walk(&mut tree, None, value),
        };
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
            // JSON text holds no raw bytes, so there they are base64. Fluent Bit's
            // `[[time, metadata], record]` has such a time, an extension.
            (
                encode(&map(vec![
                    ("a", Value::Array(vec![Value::Binary(vec![0xff])])),
                    (
                        "b",
                        Value::Array(vec![Value::Ext(0, vec![0xfe, 0]), map(vec![])]),
                    ),
                    ("c", Value::Array(vec![Value::Binary(b"text".to_vec())])),
                ])),
                Ok(vec![
                    ("a", br#"["/w=="]"#, Json),
                    ("b", br#"["/gA=",{}]"#, Json),
                    ("c", br#"["text"]"#, Json),
                ]),
            ),
            (
                encode(&odd_keys),
                Ok(vec![("1", b"one", Text), ("true", b"t", Text)]),
            ),
            (encode(&Value::Map(vec![])), Ok(vec![])),
            (encode(&Value::from("text")), Err("no match")),
            (Vec::new(), Err("no match")),
            (
                encode(&map(vec![("a", "long string".into())]))[..6].to_vec(),
                Err("malformed"),
            ),
            (trailing, Err("malformed")),
            (vec![0x81, 0xc1, 0x01], Err("malformed")),
            // The reserved marker as a value, which rmpv reads as nil, and as a byte of a body or a number.
            (vec![0x81, 0xa1, b'a', 0xc1], Err("malformed")),
            (vec![0x81, 0xa1, b'a', 0x91, 0xc1], Err("malformed")),
            (
                vec![0x81, 0xa1, b'a', 0xa1, 0xc1],
                Ok(vec![("a", &[0xc1], Text)]),
            ),
            (
                vec![0x81, 0xa1, b'a', 0xc4, 0x01, 0xc1],
                Ok(vec![("a", &[0xc1], Text)]),
            ),
            (
                vec![0x81, 0xa1, b'a', 0xcc, 0xc1],
                Ok(vec![("a", b"193", Int)]),
            ),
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

    /// Where a map or array breaks the format: the first bad byte of a key, or the reserved
    /// marker, at the root as anywhere else.
    #[test]
    fn a_malformed_input_says_where() {
        for (input, at) in [
            (&[0x82, 0xa1, b'a', 0x01, 0xa1, 0xff, 0x02][..], 5),
            (&[0x82, 0xa1, b'a', 0x01, 0xa2, b'b', 0xff, 0x02], 6),
            (&[0x92, 0x01, 0x81, 0xa1, 0xff, 0x02], 4),
            (&[0xc1], 0),
            (&[0x91, 0xc1], 1),
        ] {
            let got = Msgpack::new().parse(input, &mut Fields::new());
            let Err(ParseError::Malformed { offset, .. }) = got else {
                panic!("{input:x?}: {got:?}");
            };
            assert_eq!(offset, at, "{input:x?}");
        }
    }

    /// What `input` writes, or the kind of failure it gives, with the sink as
    /// it was before it when it fails.
    fn read(input: &[u8]) -> Result<Vec<Row>, &'static str> {
        let mut out = Fields::new();
        out.field("kept", FieldValue::borrowed(b"1", Hint::Int));
        let got = Msgpack::new().parse(input, &mut out);
        let mut written = rows(&out);
        assert_eq!(written.remove(0).0, "kept");
        let kind = match got {
            Ok(Parsed::Done) => return Ok(written),
            Ok(Parsed::NoMatch) => "no match",
            Err(ParseError::Malformed { .. }) => "malformed",
            Err(ParseError::Limit { .. }) => "limit",
            other => panic!("{input:x?}: {other:?}"),
        };
        assert!(written.is_empty(), "{input:x?} wrote {written:?}");
        Err(kind)
    }

    fn row(name: &str, bytes: &[u8], hint: Hint) -> Row {
        (name.to_owned(), bytes.to_vec(), hint)
    }

    /// A top-level array writes each element under its index, as a path reads
    /// one: `[0]`, and `[1].k` for a key of a map element.
    #[test]
    fn a_top_level_array_is_read_by_index() {
        use Hint::{Bool, Int, Json, Text};
        let pair = Value::Array(vec![
            7.into(),
            map(vec![("k", "v".into()), ("n", map(vec![("x", 1.into())]))]),
        ]);
        let forward = Value::Array(vec![
            "tag".into(),
            Value::Array(vec![
                Value::Array(vec![1.into(), map(vec![("a", 1.into())])]),
                Value::Array(vec![2.into(), map(vec![("a", 2.into())])]),
            ]),
        ]);
        let tagged = Value::Array(vec!["tag".into(), 1.into(), map(vec![("a", 1.into())])]);
        let wrapped = |n: usize| (0..n).fold(Value::from("x"), |v, _| Value::Array(vec![v]));
        let maps = |n: usize| (0..n).fold(Value::from("x"), |v, _| map(vec![("a", v)]));
        let nested_lists = format!("{}\"x\"{}", "[".repeat(63), "]".repeat(63));
        let deepest = format!("[0]{}", ".a".repeat(63));
        let mut truncated = encode(&Value::Array(vec![1.into(), 2.into(), 3.into()]));
        truncated.pop();
        let mut trailing = encode(&Value::Array(vec![1.into()]));
        trailing.push(0xc0);
        let one = |v: Value| Value::Array(vec![v]);
        let cases: Vec<(Vec<u8>, Result<Vec<Row>, &str>)> = vec![
            (encode(&Value::Array(vec![])), Ok(vec![])),
            (
                encode(&Value::Array(vec![1.into()])),
                Ok(vec![row("[0]", b"1", Int)]),
            ),
            (
                encode(&Value::Array(vec!["a".into(), 2.into(), true.into()])),
                Ok(vec![
                    row("[0]", b"a", Text),
                    row("[1]", b"2", Int),
                    row("[2]", b"true", Bool),
                ]),
            ),
            (
                encode(&Value::Array(vec![Value::Nil, 1.into()])),
                Ok(vec![row("[1]", b"1", Int)]),
            ),
            (
                encode(&pair),
                Ok(vec![
                    row("[0]", b"7", Int),
                    row("[1].k", b"v", Text),
                    row("[1].n.x", b"1", Int),
                ]),
            ),
            (
                encode(&tagged),
                Ok(vec![
                    row("[0]", b"tag", Text),
                    row("[1]", b"1", Int),
                    row("[2].a", b"1", Int),
                ]),
            ),
            (
                encode(&forward),
                Ok(vec![
                    row("[0]", b"tag", Text),
                    row("[1]", br#"[[1,{"a":1}],[2,{"a":2}]]"#, Json),
                ]),
            ),
            (
                encode(&Value::Array(vec![
                    Value::Array(vec![1.into(), 2.into()]),
                    Value::Array(vec!["a".into()]),
                ])),
                Ok(vec![
                    row("[0]", b"1", Int),
                    row("[0]", b"2", Int),
                    row("[1]", br#"["a"]"#, Json),
                ]),
            ),
            (
                encode(&Value::Array(vec![map(vec![]), Value::Array(vec![])])),
                Ok(vec![row("[0]", b"{}", Json), row("[1]", b"[]", Json)]),
            ),
            (
                encode(&one(wrapped(63))),
                Ok(vec![row("[0]", nested_lists.as_bytes(), Json)]),
            ),
            (encode(&one(wrapped(64))), Err("limit")),
            (encode(&one(maps(63))), Ok(vec![row(&deepest, b"x", Text)])),
            (encode(&one(maps(64))), Err("limit")),
            (truncated, Err("malformed")),
            (trailing, Err("malformed")),
            (vec![0x92, 0x01, 0xc1], Err("malformed")),
            (vec![0x92, 0x01, 0x81, 0xc1, 0x01], Err("malformed")),
            (
                vec![0x92, 0x01, 0xa1, 0xc1],
                Ok(vec![row("[0]", b"1", Int), row("[1]", &[0xc1], Text)]),
            ),
            (
                // A 32-bit length of 4 billion elements, and none of them there.
                vec![0xdd, 0xff, 0xff, 0xff, 0xff, 0x01],
                Err("malformed"),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(read(&input), want, "{input:x?}");
        }
    }

    /// Every array in the test suite, in each of its fixarray, array 16 and
    /// array 32 encodings, reads as the JSON array it stands for does.
    #[test]
    fn the_test_suites_arrays_read_by_index() {
        let suite = grippo_testkit::corpus::file_bytes(
            "msgpack-test-suite",
            "dist/msgpack-test-suite.json",
        );
        let suite: serde_json::Value = serde_json::from_slice(&suite).unwrap();
        let mut encodings = 0_usize;
        for case in ["40.array.yaml", "42.nested.yaml"]
            .into_iter()
            .flat_map(|file| suite[file].as_array().unwrap())
            .filter(|case| case.get("array").is_some())
        {
            let want: Vec<Row> = case["array"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let name = format!("[{i}]");
                    match item {
                        serde_json::Value::Number(n) => {
                            row(&name, n.to_string().as_bytes(), Hint::Int)
                        }
                        serde_json::Value::String(s) => row(&name, s.as_bytes(), Hint::Text),
                        serde_json::Value::Array(_) => {
                            row(&name, item.to_string().as_bytes(), Hint::Json)
                        }
                        serde_json::Value::Object(o) if o.is_empty() => {
                            row(&name, b"{}", Hint::Json)
                        }
                        other => panic!("{other} isn't in the suite's arrays"),
                    }
                })
                .collect();
            for hex in case["msgpack"].as_array().unwrap() {
                let encoding: Vec<u8> = hex
                    .as_str()
                    .unwrap()
                    .split('-')
                    .map(|byte| u8::from_str_radix(byte, 16).unwrap())
                    .collect();
                assert_eq!(read(&encoding).unwrap(), want, "{encoding:x?}");
                encodings += 1;
            }
        }
        assert_eq!(encodings, 20);
    }

    /// Fluent Bit's 10,000 records are each an `[EventTime, {"log": ..}]`
    /// array, which reads as the time at `[0]` and the line at `[1].log`.
    #[test]
    fn fluent_bit_records_read_by_index() {
        let stream = grippo_testkit::corpus::file_bytes(
            "fluent-bit-msgpack",
            "tests/internal/data/mp/apache_10k.mp",
        );
        let mut rest = stream.as_slice();
        let mut records = 0_usize;
        while !rest.is_empty() {
            let whole = rest;
            let value = rmpv::decode::read_value_ref(&mut rest).unwrap();
            let record = &whole[..whole.len() - rest.len()];
            let ValueRef::Array(pair) = value else {
                panic!("record {records} isn't an array");
            };
            let (ValueRef::Ext(0, time), ValueRef::Map(entries)) = (&pair[0], &pair[1]) else {
                panic!("record {records} isn't [EventTime, map]");
            };
            let ValueRef::String(line) = &entries[0].1 else {
                panic!("record {records} has no log line");
            };
            let want = vec![
                row("[0]", time, Hint::Text),
                row("[1].log", line.as_bytes(), Hint::Text),
            ];
            assert_eq!(read(record).unwrap(), want, "record {records}");
            records += 1;
        }
        assert_eq!(records, 10_000);
    }

    /// Fluent Bit's 10,000 records, each an `[EventTime, {..}]` array, and
    /// every encoding in the `MessagePack` test suite: a map or an array
    /// looks like `MessagePack`, and a number, string or nil doesn't.
    #[test]
    fn real_messagepack_looks_like_it_by_its_marker() {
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
            assert!(Msgpack::looks_like(record), "record {records}: {record:x?}");
            records += 1;
        }
        assert_eq!(records, 10_000);

        let suite = grippo_testkit::corpus::file_bytes(
            "msgpack-test-suite",
            "dist/msgpack-test-suite.json",
        );
        let suite: serde_json::Value = serde_json::from_slice(&suite).unwrap();
        let (mut sniffed, mut refused) = (0_usize, 0_usize);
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
                assert_eq!(Msgpack::looks_like(&encoding), opens_one, "{encoding:x?}");
                if opens_one {
                    sniffed += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert!(
            sniffed > 20 && refused > 100,
            "{sniffed} sniffed, {refused} not"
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
