// Project:   grippo
// File:      crates/grippo/src/sub/json/json/paths/tests.rs
// Purpose:   Tests for reading many JSON paths in one pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Field paths read from raw JSON, against `serde_json` reading the same
//! record into a value tree, and against the whole-key-first reading done on
//! that tree.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use proptest::prelude::*;
use serde_json::{Map, Number, Value};

use super::*;
use crate::sub::json::path::PathError;

/// How a table case names its path.
#[derive(Debug, Clone, Copy)]
enum P {
    Text(&'static str),
    Keys(&'static [&'static str]),
    Whole(&'static str),
    Pointer(&'static str),
}

impl P {
    fn path(self) -> Path {
        match self {
            Self::Text(text) => Path::parse(text).unwrap(),
            Self::Keys(keys) => Path::from_keys(keys.iter().copied()).unwrap(),
            Self::Whole(text) => Path::whole_key_first(text).unwrap(),
            Self::Pointer(text) => Path::from_pointer(text).unwrap(),
        }
    }
}

const fn found(text: &'static str, kind: Kind) -> Slot<'static> {
    Slot::Found(Raw {
        text,
        kind,
        start: 0,
    })
}

/// The slot with a found value's offset dropped, to compare with [`found`].
const fn bare(slot: Slot<'_>) -> Slot<'_> {
    match slot {
        Slot::Found(Raw { text, kind, .. }) => Slot::Found(Raw {
            text,
            kind,
            start: 0,
        }),
        other => other,
    }
}

const S: Kind = Kind::Str;
const N: Kind = Kind::Number;
const O: Kind = Kind::Map;
const A: Kind = Kind::List;
const B: Kind = Kind::Bool;
const Z: Kind = Kind::Null;

const ROOT: Slot<'static> = Slot::MissingRoot;
const FIELD1: Slot<'static> = Slot::MissingField(1);
const FIELD2: Slot<'static> = Slot::MissingField(2);
const BAD: Slot<'static> = Slot::Malformed;

/// Record, path, the slot it reads.
const CASES: &[(&str, P, Slot<'static>)] = &[
    // A step, and a key with a dot in it.
    (r#"{"a":{"b":"x"}}"#, P::Text("a.b"), found(r#""x""#, S)),
    (r#"{"a":{"b":"x"}}"#, P::Text(r#"["a.b"]"#), ROOT),
    (r#"{"a":{"b":"x"}}"#, P::Whole("a.b"), found(r#""x""#, S)),
    (r#"{"a.b":"x"}"#, P::Text(r#"["a.b"]"#), found(r#""x""#, S)),
    (r#"{"a.b":"x"}"#, P::Text("a.b"), Slot::MissingRoot),
    (r#"{"a.b":"x"}"#, P::Whole("a.b"), found(r#""x""#, S)),
    (r#"{"a":{"b.c":1}}"#, P::Text(r#"a["b.c"]"#), found("1", N)),
    // Array elements by index, and JSON Pointers, whose numeric segment is a
    // key in an object and an index in an array.
    (
        r#"[{"message":"m"}]"#,
        P::Pointer("/0/message"),
        found(r#""m""#, S),
    ),
    ("[]", P::Pointer("/18446744073709551616"), ROOT),
    (
        r#"{"a":[1]}"#,
        P::Pointer("/a/18446744073709551616"),
        FIELD1,
    ),
    (
        r#"{"18446744073709551616":1}"#,
        P::Pointer("/18446744073709551616"),
        found("1", N),
    ),
    (
        r#"{"data":[{"x":1}],"n":1}"#,
        P::Pointer("/data"),
        found(r#"[{"x":1}]"#, A),
    ),
    (
        r#"{"data":[{"x":1},{"x":2}]}"#,
        P::Text("data[1].x"),
        found("2", N),
    ),
    (
        r#"{"data":[{"x":1},{"x":2}]}"#,
        P::Pointer("/data/1/x"),
        found("2", N),
    ),
    (r#"{"data":[1,2]}"#, P::Text("data[2]"), FIELD1),
    (r#"{"data":[]}"#, P::Text("data[0]"), FIELD1),
    (
        r#"{"data":[]}"#,
        P::Text("data[0].x"),
        Slot::MissingField(1),
    ),
    (
        r#"{"data":{"0":"k"}}"#,
        P::Pointer("/data/0"),
        found(r#""k""#, S),
    ),
    (
        r#"{"data":{"0":"k"}}"#,
        P::Text("data[0]"),
        Slot::WrongParentType(1),
    ),
    (
        r#"{"data":[5]}"#,
        P::Text(r#"data["0"]"#),
        Slot::WrongParentType(1),
    ),
    (
        r#"{"data":"x"}"#,
        P::Pointer("/data/0"),
        Slot::WrongParentType(1),
    ),
    ("[1, 2]", P::Text("[1]"), found("2", N)),
    ("[1,2]", P::Text("a"), Slot::WrongParentType(0)),
    (r#"{"a":1}"#, P::Text("[0]"), Slot::WrongParentType(0)),
    (r#"{"a":[[1,2],[3]]}"#, P::Text("a[0][1]"), found("2", N)),
    (r#"{"a":[[1,2],[3]]}"#, P::Text("a[1][0]"), found("3", N)),
    (
        r#"{"a":[ "s" , {"b":[true]} ]}"#,
        P::Text("a[1].b[0]"),
        found("true", B),
    ),
    (r#"{"a":[1,2"#, P::Text("a[0]"), found("1", N)),
    (r#"{"a":[1"#, P::Text("a[0]"), BAD),
    (r#"{"a":[1,"#, P::Text("a[1]"), BAD),
    (r#"{"a":[1}"#, P::Text("a[1]"), BAD),
    (r#"{"a/b":1,"m~n":2}"#, P::Pointer("/a~1b"), found("1", N)),
    (r#"{"a/b":1,"m~n":2}"#, P::Pointer("/m~0n"), found("2", N)),
    (r#"{"01":3}"#, P::Pointer("/01"), found("3", N)),
    (r#"["x","y"]"#, P::Pointer("/01"), Slot::WrongParentType(0)),
    (r#"["x","y"]"#, P::Pointer("/-"), Slot::WrongParentType(0)),
    (r#"{"":4}"#, P::Pointer("/"), found("4", N)),
    // The empty pointer is the root: the whole record's first value, read to
    // its end, and malformed when that is cut short.
    (
        r#"{"a":{"b":1}}"#,
        P::Pointer(""),
        found(r#"{"a":{"b":1}}"#, O),
    ),
    (r#"{"a":{"b":1}}"#, P::Text("a.b"), found("1", N)),
    (
        r#" [1, {"a":2}] tail"#,
        P::Pointer(""),
        found(r#"[1, {"a":2}]"#, A),
    ),
    (r#" [1, {"a":2}] tail"#, P::Pointer("/1/a"), found("2", N)),
    (r#"{"a":1}"#, P::Pointer(""), found(r#"{"a":1}"#, O)),
    (r#"{"a":1}"#, P::Pointer("/0"), ROOT),
    ("[]", P::Pointer(""), found("[]", A)),
    ("{}", P::Pointer(""), found("{}", O)),
    (r#" "s\"q" "#, P::Pointer(""), found(r#""s\"q""#, S)),
    ("12", P::Pointer(""), found("12", N)),
    ("-0.5e3 ", P::Pointer(""), found("-0.5e3", N)),
    ("true", P::Pointer(""), found("true", B)),
    ("null\n", P::Pointer(""), found("null", Z)),
    (r#"{"a":1"#, P::Pointer(""), BAD),
    (r#"{"a":1"#, P::Text("a"), BAD),
    ("[1,", P::Pointer(""), BAD),
    ("tru", P::Pointer(""), BAD),
    ("01", P::Pointer(""), BAD),
    (r#""open"#, P::Pointer(""), BAD),
    ("  ", P::Pointer(""), BAD),
    ("x", P::Pointer(""), BAD),
    // Every type, numbers as written.
    (r#"{"n":1.50}"#, P::Text("n"), found("1.50", N)),
    (r#"{"n":-0}"#, P::Text("n"), found("-0", N)),
    (r#"{"n":1E+3}"#, P::Text("n"), found("1E+3", N)),
    (
        r#"{"n":18446744073709551616}"#,
        P::Text("n"),
        found("18446744073709551616", N),
    ),
    (r#"{"t":true}"#, P::Text("t"), found("true", B)),
    (r#"{"f":false}"#, P::Text("f"), found("false", B)),
    (r#"{"z":null}"#, P::Text("z"), found("null", Z)),
    (r#"{"s":""}"#, P::Text("s"), found(r#""""#, S)),
    (r#"{"o":{}}"#, P::Text("o"), found("{}", O)),
    (r#"{"l":[]}"#, P::Text("l"), found("[]", A)),
    (r#"{"s":"a\"b"}"#, P::Text("s"), found(r#""a\"b""#, S)),
    // Escaped keys compare decoded.
    (r#"{"\u0061":1}"#, P::Text("a"), found("1", N)),
    (r#"{"a\"b":1}"#, P::Text(r#"["a\"b"]"#), found("1", N)),
    (
        r#"{"\ud83d\ude00":2}"#,
        P::Keys(&["\u{1F600}"]),
        found("2", N),
    ),
    (r#"{"\/x":3}"#, P::Text("/x"), found("3", N)),
    (r#"{"a\nb":4}"#, P::Keys(&["a\nb"]), found("4", N)),
    (r#"{"\u00e9":5}"#, P::Keys(&["\u{e9}"]), found("5", N)),
    (r#"{"\u00E9":5}"#, P::Keys(&["\u{e9}"]), found("5", N)),
    (r#"{"\u0061bcdefgh":1,"a":2}"#, P::Text("a"), found("2", N)),
    ("{\"a\nb\":4}", P::Keys(&["a\nb"]), BAD),
    // A raw control character in a key is malformed where that key is wanted,
    // and a key no path wants is passed over.
    ("{\"a\nb\":4,\"good\":2}", P::Keys(&["a\nb"]), BAD),
    ("{\"a\nb\":4,\"good\":2}", P::Text("good"), found("2", N)),
    (
        "{\"x\":{\"a\u{1}\":1,\"good\":2}}",
        P::Keys(&["x", "a\u{1}"]),
        BAD,
    ),
    (
        "{\"x\":{\"a\u{1}\":1,\"good\":2}}",
        P::Text("x.good"),
        found("2", N),
    ),
    (r#"{"\q":1}"#, P::Text("a"), BAD),
    (r#"{"\ud800":1}"#, P::Text("a"), BAD),
    (r#"{"\ud800\u0041":1}"#, P::Text("a"), BAD),
    (r#"{"\udc00":1}"#, P::Text("a"), BAD),
    // A found string is read once, whatever it holds: escapes, text past ASCII, a key that
    // matches only after it is decoded.
    (
        r#"{"a":"a\nb\\c\/d\"e"}"#,
        P::Text("a"),
        found(r#""a\nb\\c\/d\"e""#, S),
    ),
    (
        r#"{"a":"caf\u00e9"}"#,
        P::Text("a"),
        found(r#""caf\u00e9""#, S),
    ),
    (
        "{\"a\":\"caf\u{e9}\u{1F600}\"}",
        P::Text("a"),
        found("\"caf\u{e9}\u{1F600}\"", S),
    ),
    (
        r#"{"a":"\ud83d\ude00\ud83d\ude00"}"#,
        P::Text("a"),
        found(r#""\ud83d\ude00\ud83d\ude00""#, S),
    ),
    (r#"{"a":"x\\"}"#, P::Text("a"), found(r#""x\\""#, S)),
    (r#"{"a":"\""}"#, P::Text("a"), found(r#""\"""#, S)),
    (
        r#"{"\u0061":"v\n","b":"w"}"#,
        P::Text("a"),
        found(r#""v\n""#, S),
    ),
    (
        r#"{"a":"v","\u0062":"w\u00e9"}"#,
        P::Text("b"),
        found(r#""w\u00e9""#, S),
    ),
    (r#"{"a":"x","a":"\q"}"#, P::Text("a"), found(r#""x""#, S)),
    (
        r#"{"a":{"b":"c\u0041"},"d":"e"}"#,
        P::Text("a.b"),
        found(r#""c\u0041""#, S),
    ),
    (
        r#"{"a":["p","q\n"]}"#,
        P::Text("a[1]"),
        found(r#""q\n""#, S),
    ),
    // A string that breaks where it is read is malformed, wherever in it the break is.
    (r#"{"a":"\ud800\u0041"}"#, P::Text("a"), BAD),
    (r#"{"a":"\udc00"}"#, P::Text("a"), BAD),
    (r#"{"a":"\ud83d\ud83d"}"#, P::Text("a"), BAD),
    (r#"{"a":"ab\u00e"}"#, P::Text("a"), BAD),
    (r#"{"a":"ab\u00e""#, P::Text("a"), BAD),
    (r#"{"a":"x\"#, P::Text("a"), BAD),
    (r#"{"a":"x\""#, P::Text("a"), BAD),
    (r#"{"a":"\"}"#, P::Text("a"), BAD),
    ("{\"a\":\"x\u{1}y\"}", P::Text("a"), BAD),
    ("{\"a\":\"x\u{1f}\"}", P::Text("a"), BAD),
    ("{\"a\":\"x\u{7f}\"}", P::Text("a"), found("\"x\u{7f}\"", S)),
    ("{\"a\":\"\u{e9}\\q\"}", P::Text("a"), BAD),
    // The same strings in a value no path wants are passed by their quotes.
    (r#"{"x":"\ud800","a":1}"#, P::Text("a"), found("1", N)),
    ("{\"x\":\"\u{1}\",\"a\":1}", P::Text("a"), found("1", N)),
    // A node with few keys matches a member by its quoted bytes, so a key that is another's
    // prefix, extension or escaped spelling must still match only its own.
    (r#"{"ab":1,"a":2}"#, P::Text("a"), found("2", N)),
    (r#"{"a":1,"ab":2}"#, P::Text("ab"), found("2", N)),
    (r#"{"abc":1}"#, P::Text("ab"), ROOT),
    (r#"{"a":1}"#, P::Text("ab"), ROOT),
    (r#"{"ab\u0063":1}"#, P::Text("abc"), found("1", N)),
    (r#"{"a\u0062c":1,"abc":2}"#, P::Text("abc"), found("1", N)),
    (r#"{"abc":1,"a\u0062c":2}"#, P::Text("abc"), found("1", N)),
    (r#"{"":1}"#, P::Keys(&[""]), found("1", N)),
    (r#"{"x":1,"":2}"#, P::Keys(&[""]), found("2", N)),
    ("{\"\u{e9}\":3}", P::Keys(&["\u{e9}"]), found("3", N)),
    ("{\"\u{e9}x\":3}", P::Keys(&["\u{e9}"]), ROOT),
    (r#"{"a":{"ab":1,"b":2}}"#, P::Text("a.b"), found("2", N)),
    (r#"{"a":{"ab":1}}"#, P::Text("a.b"), FIELD1),
    // Whitespace anywhere JSON allows it.
    ("{ \"a\" :\t{\n\"b\" : 1 } }", P::Text("a.b"), found("1", N)),
    (
        "{ \"a\" :\t{\n\"b\" : 1 } }",
        P::Text("a"),
        found("{\n\"b\" : 1 }", O),
    ),
    ("  \r\n{\"a\":1}", P::Text("a"), found("1", N)),
    // Nesting.
    (
        r#"{"a":{"b":{"c":{"d":[1,{"e":2}]}}}}"#,
        P::Text("a.b.c.d"),
        found(r#"[1,{"e":2}]"#, A),
    ),
    (
        r#"{"a":{"b":{"c":{"d":[1,{"e":2}]}}}}"#,
        P::Text("a.b.c.d.e"),
        Slot::WrongParentType(4),
    ),
    // A parent that isn't an object, the record itself included.
    (
        r#"{"a":[{"b":1}]}"#,
        P::Text("a.b"),
        Slot::WrongParentType(1),
    ),
    (r#"{"a":"s"}"#, P::Text("a.b.c"), Slot::WrongParentType(1)),
    (
        r#"{"a":{"b":5}}"#,
        P::Text("a.b.c"),
        Slot::WrongParentType(2),
    ),
    (r#"{"a":null}"#, P::Text("a.b"), Slot::WrongParentType(1)),
    ("[1]", P::Text("a"), Slot::WrongParentType(0)),
    (r#""s""#, P::Text("a"), Slot::WrongParentType(0)),
    ("7", P::Text("a"), Slot::WrongParentType(0)),
    // Missing keys and parents.
    (r#"{"x":1}"#, P::Text("a"), ROOT),
    (r#"{"x":1}"#, P::Text("a.b"), Slot::MissingRoot),
    (r#"{"a":{}}"#, P::Text("a.b.c"), Slot::MissingField(1)),
    (r#"{"a":{}}"#, P::Text("a.b"), FIELD1),
    ("{}", P::Text("a"), ROOT),
    // The first of two equal keys wins.
    (r#"{"a":1,"a":2}"#, P::Text("a"), found("1", N)),
    (
        r#"{"a":{"b":1},"a":{"b":2}}"#,
        P::Text("a.b"),
        found("1", N),
    ),
    (r#"{"a":{"x":1},"a":{"b":2}}"#, P::Text("a.b"), FIELD1),
    (r#"{"\u0061":1,"a":2}"#, P::Text("a"), found("1", N)),
    // Malformed where read.
    ("", P::Text("a"), BAD),
    ("   ", P::Text("a"), BAD),
    ("x", P::Text("a"), BAD),
    (r#"{"a":"#, P::Text("a"), BAD),
    (r#"{"a":tru}"#, P::Text("a"), BAD),
    (r#"{"a":nul}"#, P::Text("a"), BAD),
    (r#"{"a":01}"#, P::Text("a"), BAD),
    (r#"{"a":1.}"#, P::Text("a"), BAD),
    (r#"{"a":-}"#, P::Text("a"), BAD),
    (r#"{"a":1e}"#, P::Text("a"), BAD),
    (r#"{"a":+1}"#, P::Text("a"), BAD),
    (r#"{"a":"\x"}"#, P::Text("a"), BAD),
    (r#"{"a":"\ud800"}"#, P::Text("a"), BAD),
    (r#"{"a":"\u12"}"#, P::Text("a"), BAD),
    ("{\"a\":\"\t\"}", P::Text("a"), BAD),
    (r#"{"a":"x"#, P::Text("a"), BAD),
    (r#"{"a":1"#, P::Text("a"), BAD),
    (r#"{"a":1x}"#, P::Text("a"), BAD),
    (r#"{"a":1"}"#, P::Text("a"), BAD),
    (r#"{"a" 1}"#, P::Text("a"), BAD),
    (r#"{"a":1 "b":2}"#, P::Text("b"), BAD),
    ("{a:1}", P::Text("a"), BAD),
    (r#"{"a":{"b":1"#, P::Text("a"), BAD),
    (r#"{"a":[1,"]""#, P::Text("a"), BAD),
    (r#"{"a":[\"]}"#, P::Text("a"), BAD),
    // A value passed over is read by its brackets and quotes only, and so are
    // the insides of a found container.
    (r#"{"x":tru,"a":1}"#, P::Text("a"), found("1", N)),
    (r#"{"x":"\q","a":1}"#, P::Text("a"), found("1", N)),
    (r#"{"x":[1,{"y":2]],"a":1}"#, P::Text("a"), found("1", N)),
    (r#"{"a":[1,2}}"#, P::Text("a"), found("[1,2}", A)),
    (r#"{"a":{"b":1,"c":[}}"#, P::Text("a.b"), found("1", N)),
    // What was decided before a fault keeps its answer.
    (r#"{"a":1,"b":tru"#, P::Text("a"), found("1", N)),
    (r#"{"a":1,"b":tru"#, P::Text("c"), BAD),
    (r#"{"a":{"x":1},"b":tru"#, P::Text("a.y"), FIELD1),
    (r#"{"a":{"x":1},"b":tru"#, P::Text("a.x"), found("1", N)),
    // Bytes after the last wanted value aren't read.
    (r#"{"a":1,"b":"#, P::Text("a"), found("1", N)),
    (r#"{"a":1} trailing"#, P::Text("a"), found("1", N)),
    (r#"{"a":{"b":1,"c":tru"#, P::Text("a.b"), found("1", N)),
    (r#"{"a":{"b":1},"c":tru"#, P::Text("a.b"), found("1", N)),
];

fn alone(json: &str, path: P) -> Slot<'_> {
    let paths = Paths::new([path.path()]);
    let mut slots = Slots::new();
    bare(paths.read_with(json.as_bytes(), &mut slots).get(0).unwrap())
}

#[test]
fn table_cases_read_alone() {
    for &(json, path, want) in CASES {
        assert_eq!(alone(json, path), want, "{path:?} in {json}");
    }
}

#[test]
fn table_cases_read_together_per_record() {
    // A set holding every path a record's cases name reads each as it reads
    // alone. On a record serde_json rejects it may meet the fault sooner,
    // because walking into a container checks more than skipping it.
    let mut by_record: BTreeMap<&str, Vec<(P, Slot<'static>)>> = BTreeMap::new();
    for &(json, path, want) in CASES {
        by_record.entry(json).or_default().push((path, want));
    }
    let mut slots = Slots::new();
    for (json, cases) in by_record {
        let paths = Paths::new(cases.iter().map(|(p, _)| p.path()));
        let values = paths.read_with(json.as_bytes(), &mut slots);
        let valid = serde_json::from_str::<Value>(json).is_ok();
        for ((path, want), got) in cases.iter().zip(values.iter().map(bare)) {
            assert!(
                got == *want || (!valid && got == BAD),
                "{path:?} in {json}: {got:?}, alone {want:?}"
            );
        }
    }
}

/// Records that aren't text, path, the slot it reads. A found value holds UTF-8 or it is malformed,
/// and a value or key nothing wants isn't looked at.
const BYTE_CASES: &[(&[u8], P, Slot<'static>)] = &[
    (
        b"{\"a\":\"caf\xc3\xa9\"}",
        P::Text("a"),
        found("\"caf\u{e9}\"", S),
    ),
    (
        b"{\"a\":\"\xf0\x9f\x98\x80\"}",
        P::Text("a"),
        found("\"\u{1F600}\"", S),
    ),
    (
        b"{\"a\":\"\\u00e9\xc3\xa9\"}",
        P::Text("a"),
        found("\"\\u00e9\u{e9}\"", S),
    ),
    (b"{\"a\":\"\xff\"}", P::Text("a"), BAD),
    (b"{\"a\":\"\x80\"}", P::Text("a"), BAD),
    (b"{\"a\":\"caf\xc3\"}", P::Text("a"), BAD),
    (b"{\"a\":\"\xc0\x80\"}", P::Text("a"), BAD),
    (b"{\"a\":\"\xed\xa0\x80\"}", P::Text("a"), BAD),
    (b"{\"a\":\"\xf0\x9f\x98\"}", P::Text("a"), BAD),
    (b"{\"a\":\"\\u00e9\xff\"}", P::Text("a"), BAD),
    (b"{\"a\":[\"\xff\"]}", P::Text("a"), BAD),
    (b"{\"x\":\"\xff\",\"a\":1}", P::Text("a"), found("1", N)),
    (b"{\"a\":1,\"x\":\"\xff\"}", P::Text("a"), found("1", N)),
    (b"{\"\xff\":1,\"a\":2}", P::Text("a"), found("2", N)),
    (
        b"{\"a\":\"k\xc3\xa9\",\"b\":\"\xff\"}",
        P::Text("a"),
        found("\"k\u{e9}\"", S),
    ),
    (b"{\"a\":\"k\",\"b\":\"\xff\"}", P::Text("b"), BAD),
];

/// `json` after `pad` spaces, so the strings in it start at each place of a vector step.
fn padded(pad: usize, json: &[u8]) -> Vec<u8> {
    [&vec![b' '; pad][..], json].concat()
}

#[test]
fn a_found_value_that_isnt_utf8_is_malformed_at_any_alignment() {
    let mut slots = Slots::new();
    for &(json, path, want) in BYTE_CASES {
        for pad in [0, 1, 7, 15, 16, 17, 31, 32, 33] {
            let json = padded(pad, json);
            let paths = Paths::new([path.path()]);
            let got = bare(paths.read_with(&json, &mut slots).get(0).unwrap());
            assert_eq!(got, want, "{path:?} in {}", String::from_utf8_lossy(&json));
        }
    }
}

/// A break put at each place of strings from a few bytes to past two vector blocks: a control
/// byte, a bad escape, a lone surrogate and a byte that isn't UTF-8 make the string malformed. An
/// escape, a delete, a letter past ASCII and a quote that is escaped leave it as it was.
#[test]
fn a_string_breaks_wherever_the_break_is_and_nowhere_else() {
    let breaks: &[(&[u8], bool)] = &[
        (b"\x01", false),
        (b"\x1f", false),
        (b"\\q", false),
        (b"\\u12", false),
        (b"\\ud800", false),
        (b"\\ud800\\u0041", false),
        (b"\\udc00", false),
        (b"\xff", false),
        (b"\xc3", false),
        (b"\\n", true),
        (b"\\\"", true),
        (b"\\\\", true),
        (b"\\u00e9", true),
        (b"\\ud83d\\ude00", true),
        (b"\x7f", true),
        (b"\xc3\xa9", true),
    ];
    let paths = Paths::new([Path::parse("a").unwrap()]);
    let mut slots = Slots::new();
    for len in [
        0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 160, 300,
    ] {
        for at in 0..=len {
            for &(bytes, fine) in breaks {
                for pad in [0, 3, 16] {
                    let mut json = padded(pad, b"{\"a\":\"");
                    json.extend(std::iter::repeat_n(b'x', at));
                    json.extend_from_slice(bytes);
                    json.extend(std::iter::repeat_n(b'x', len - at));
                    json.extend_from_slice(b"\",\"b\":1}");
                    let got = paths.read_with(&json, &mut slots).get(0).unwrap();
                    let from = pad + 5;
                    let to = json.len() - 7;
                    match got {
                        Slot::Found(raw) if fine => {
                            assert_eq!(raw.text().as_bytes(), &json[from..to]);
                            assert_eq!(raw.span(), from..to);
                        }
                        Slot::Malformed if !fine => {}
                        other => panic!(
                            "{bytes:?} at {at} of {len}, pad {pad}: {other:?} in {}",
                            String::from_utf8_lossy(&json)
                        ),
                    }
                }
            }
        }
    }
}

/// A record cut at every byte keeps a found string whole or says malformed, never a shorter one.
#[test]
fn a_string_cut_at_any_byte_is_whole_or_malformed() {
    let json =
        "{\"x\":\"p\\u00e9\",\"a\":\"caf\u{e9}\\n\\ud83d\\ude00\\\\\\\"z\",\"b\":\"q\"}".as_bytes();
    let paths = Paths::new([Path::parse("a").unwrap(), Path::parse("b").unwrap()]);
    let (mut whole, mut part) = (Slots::new(), Slots::new());
    let full: Vec<Slot<'_>> = paths.read_with(json, &mut whole).iter().collect();
    assert!(full.iter().all(|slot| slot.found().is_some()), "{full:?}");
    for cut in 0..=json.len() {
        let bytes = &json[..cut];
        for (i, got) in paths.read_with(bytes, &mut part).iter().enumerate() {
            assert!(
                got == full[i] || got == BAD,
                "{got:?} cut at {cut}, whole {:?}",
                full[i]
            );
        }
    }
}

/// A node with up to 8 keys matches a member by its quoted bytes and one with more searches, and
/// both read the same, in a record that holds the keys in reverse beside near misses.
#[test]
fn keys_below_one_node_read_alike_by_comparison_and_by_search() {
    let mut slots = Slots::new();
    for n in [1, 2, 7, 8, 9, 10, 20] {
        let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        let paths = Paths::new(keys.iter().map(|k| Path::from_keys([k.as_str()]).unwrap()));
        let mut json = String::from(r#"{"zz":0,"k":0,"k99":0"#);
        for i in (0..n).rev() {
            write!(json, r#","k{i}":{i}"#).unwrap();
        }
        json.push_str(r#","k1x":0,"k1":9}"#);
        let values = paths.read_with(json.as_bytes(), &mut slots);
        for (i, got) in values.iter().enumerate() {
            let text = got.found().map(|raw| raw.text().to_owned());
            assert_eq!(text, Some(i.to_string()), "k{i} of {n} in {json}");
        }
    }
}

/// A key a record can only spell with an escape is searched for, beside keys it spells plain.
#[test]
fn a_key_that_needs_an_escape_is_found_beside_plain_ones() {
    let paths = Paths::new(
        [&["a"][..], &["a\"b"], &["c\u{1}"], &["d"]]
            .map(|keys| Path::from_keys(keys.iter().copied()).unwrap()),
    );
    let mut slots = Slots::new();
    let json = r#"{"a\"b":1,"c":2,"a":3,"c\u0001":4,"d":5}"#;
    let got: Vec<Option<&str>> = paths
        .read_with(json.as_bytes(), &mut slots)
        .iter()
        .map(|slot| slot.found().map(Raw::text))
        .collect();
    assert_eq!(got, [Some("3"), Some("1"), Some("4"), Some("5")]);
    let raw = "{\"a\":3,\"c\u{1}\":4,\"d\":5}";
    let got: Vec<Slot<'_>> = paths.read_with(raw.as_bytes(), &mut slots).iter().collect();
    assert_eq!(got[0].found().map(Raw::text), Some("3"));
    assert_eq!(got[2], BAD);
}

/// A read of some slots of a set gives each of them what a set of those paths
/// alone gives, whatever the record holds and whichever slots are wanted.
#[test]
fn a_read_of_some_slots_is_a_read_of_a_set_of_those_paths() {
    let mut by_record: BTreeMap<&str, Vec<P>> = BTreeMap::new();
    for &(json, path, _) in CASES {
        by_record.entry(json).or_default().push(path);
    }
    let mut scratch = Slots::new();
    let mut other = Slots::new();
    for (json, cases) in by_record {
        let cases = &cases[..cases.len().min(8)];
        let all = Paths::new(cases.iter().map(|p| p.path()));
        for mask in 1_u32..1 << cases.len() {
            let chosen: Vec<usize> = (0..cases.len()).filter(|i| mask >> i & 1 == 1).collect();
            let mut wanted = Wanted::default();
            for &i in &chosen {
                wanted.insert(i);
            }
            let some = all.read_some_with(json.as_bytes(), &mut scratch, &wanted);
            let alone = Paths::new(chosen.iter().map(|&i| cases[i].path()));
            let want = alone.read_with(json.as_bytes(), &mut other);
            for (at, &i) in chosen.iter().enumerate() {
                assert_eq!(
                    some.get(i).map(bare),
                    want.get(at).map(bare),
                    "slots {chosen:?} of {cases:?} in {json}"
                );
            }
        }
    }
}

/// A read of some slots through an array gives each of them what a set of those paths alone gives.
/// A child nobody wants sits between wanted ones, two children share an index, and the record is
/// cut, empty or faulty in an element nobody reads.
#[test]
fn a_masked_array_walk_skips_a_dead_child_between_live_ones() {
    let texts = [
        "l[0]", "l[1].k", "l[2]", "l.2.q", "/l/2/q", "l.2", "l[4].z", "m[0]",
    ];
    let path = |text: &str| {
        let parse = if text.starts_with('/') {
            Path::from_pointer
        } else {
            Path::parse
        };
        parse(text).unwrap()
    };
    let all = Paths::new(texts.map(path));
    let records = [
        r#"{"l":[10,{"k":1},"x",[7],{"z":3}],"m":[0]}"#,
        r#"{"l":[10,{"k":1},{"q":2},[7],{"z":3}],"m":[]}"#,
        r#"{"l":[],"m":[1]}"#,
        r#"{"l":[10,{"k":1},"x""#,
        r#"{"l":[10,tru,"x"],"m":[0]}"#,
        r#"{"l":[10,1,2,3,4,5],"m":[ 1 ]}"#,
        r#"{"l":[10,1,x],"m":[0]}"#,
        r#"{"l":{"2":{"q":2}},"m":[0]}"#,
        r#"{"l":[1,2,3,4,5,6,7],"m":[0"#,
    ];
    let mut scratch = Slots::new();
    let mut other = Slots::new();
    for json in records {
        for mask in 1_u32..1 << texts.len() {
            let chosen: Vec<usize> = (0..texts.len()).filter(|i| mask >> i & 1 == 1).collect();
            let mut wanted = Wanted::default();
            for &i in &chosen {
                wanted.insert(i);
            }
            let some = all.read_some_with(json.as_bytes(), &mut scratch, &wanted);
            let alone = Paths::new(chosen.iter().map(|&i| path(texts[i])));
            let want = alone.read_with(json.as_bytes(), &mut other);
            for (at, &i) in chosen.iter().enumerate() {
                assert_eq!(
                    some.get(i).map(bare),
                    want.get(at).map(bare),
                    "slots {chosen:?} of {texts:?} in {json}"
                );
            }
        }
    }
}

/// A read of some slots enters only the keys that lead to them.
#[test]
fn a_read_of_some_slots_walks_only_the_branches_that_lead_to_them() {
    let paths = Paths::new([
        Path::parse("a.b.c").unwrap(),
        Path::parse("a.d").unwrap(),
        Path::parse("x.y").unwrap(),
        Path::parse("z").unwrap(),
        Path::parse("l[1].k").unwrap(),
    ]);
    let record = br#"{"a":{"b":{"c":1,"q":2},"d":3},"x":{"y":4},"z":5,"l":[0,{"k":6}]}"#;
    let mut slots = Slots::new();
    let entered = |wanted: &[usize], slots: &mut Slots| {
        let mut set = Wanted::default();
        for &i in wanted {
            set.insert(i);
        }
        paths.read_some_with(record, slots, &set).visited()
    };
    // The record, and then each node on a path to a wanted slot.
    assert_eq!(entered(&[0, 1, 2, 3, 4], &mut slots), 11);
    assert_eq!(paths.read_with(record, &mut slots).visited(), 11);
    assert_eq!(entered(&[2], &mut slots), 3);
    assert_eq!(entered(&[3], &mut slots), 2);
    assert_eq!(entered(&[1], &mut slots), 3);
    assert_eq!(entered(&[0], &mut slots), 4);
    assert_eq!(entered(&[4], &mut slots), 4);
    assert_eq!(entered(&[2, 3], &mut slots), 4);
    assert_eq!(entered(&[], &mut slots), 0);
}

#[test]
fn a_path_deeper_than_the_walk_reads_is_malformed_not_a_stack_overflow() {
    let mut slots = Slots::new();
    let rows = [
        (127, found("1", N)),
        (128, found("1", N)),
        (129, BAD),
        (100_000, BAD),
    ];
    for (depth, want) in rows {
        let paths = Paths::new([Path::from_keys(std::iter::repeat_n("a", depth)).unwrap()]);
        let json = format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
        let got = bare(paths.read_with(json.as_bytes(), &mut slots).get(0).unwrap());
        assert_eq!(got, want, "objects {depth}");
        let paths = Paths::new([Path::from_pointer(&"/0".repeat(depth)).unwrap()]);
        let json = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let got = bare(paths.read_with(json.as_bytes(), &mut slots).get(0).unwrap());
        assert_eq!(got, want, "arrays {depth}");
    }
    // A path past the depth hides no other path's value, before it or after it.
    let deep = format!("{}1{}", r#"{"a":"#.repeat(200), "}".repeat(200));
    let paths = Paths::new([
        Path::from_keys(std::iter::repeat_n("a", 200)).unwrap(),
        P::Text("b").path(),
    ]);
    for json in [
        format!(r#"{},"b":2}}"#, &deep[..deep.len() - 1]),
        format!(r#"{{"b":2,{}"#, &deep[1..]),
    ] {
        let values = paths.read_with(json.as_bytes(), &mut slots);
        let got: Vec<Slot<'_>> = values.iter().map(bare).collect();
        assert_eq!(got, [BAD, found("2", N)], "{json}");
    }
}

#[test]
fn a_key_found_inside_an_object_keeps_its_answer_past_a_later_fault() {
    let paths = Paths::new([
        P::Text("a").path(),
        P::Text("a.b").path(),
        P::Text("a.c").path(),
    ]);
    let mut slots = Slots::new();
    let values = paths.read_with(br#"{"a":{"b":1,"x":tru"#, &mut slots);
    let got: Vec<Slot<'_>> = values.iter().map(bare).collect();
    assert_eq!(got, [BAD, found("1", N), BAD]);
    // So does a key two paths reach through one element, spelt as an index and as a pointer.
    let (index, pointer) = (P::Text("[0].v").path(), Path::from_pointer("/0/v").unwrap());
    for both in [[&index, &pointer], [&pointer, &index]] {
        let paths = Paths::new(both.map(Path::clone));
        let values = paths.read_with(br#"[{"v":1,"#, &mut slots);
        let got: Vec<Slot<'_>> = values.iter().map(bare).collect();
        assert_eq!(got, [found("1", N); 2], "{both:?}");
    }
}

#[test]
fn a_prefix_and_a_path_below_it_read_together() {
    let paths = Paths::new([P::Text("a").path(), P::Text("a.b").path()]);
    let mut slots = Slots::new();
    let values = paths.read_with(br#"{"a":{"b":1,"c":[2,3]},"d":4}"#, &mut slots);
    assert_eq!(
        values.get(0).map(bare),
        Some(found(r#"{"b":1,"c":[2,3]}"#, O))
    );
    assert_eq!(values.get(1).map(bare), Some(found("1", N)));
    assert_eq!(
        values.get(1).and_then(Slot::found).map(Raw::span),
        Some(10..11)
    );
    assert_eq!(values.get(2), None);
    assert_eq!(values.len(), 2);
}

#[test]
fn an_empty_set_reads_nothing() {
    let paths = Paths::new([]);
    let mut slots = Slots::new();
    let values = paths.read_with(b"{", &mut slots);
    assert!(paths.is_empty() && values.is_empty());
    assert_eq!(values.get(0), None);
}

#[test]
fn one_scratch_serves_sets_of_any_size() {
    let small = Paths::new([P::Text("a").path()]);
    let large =
        Paths::new((0..50).map(|i| Path::from_keys([format!("k{i}"), "v".into()]).unwrap()));
    let mut record = String::from("{");
    for i in 0..50 {
        let comma = if i == 0 { "" } else { "," };
        write!(record, r#"{comma}"k{i}":{{"v":{i}}}"#).unwrap();
    }
    record.push('}');
    let mut slots = Slots::new();
    for _ in 0..2 {
        let one = small.read_with(br#"{"a":1}"#, &mut slots).get(0);
        assert_eq!(one.map(bare), Some(found("1", N)));
        let values = large.read_with(record.as_bytes(), &mut slots);
        for (i, slot) in values.iter().enumerate() {
            assert_eq!(slot.found().map(Raw::text), Some(i.to_string().as_str()));
        }
    }
}

#[test]
fn strings_decode_their_escapes() {
    for (json, want) in [
        (r#""plain""#, "plain"),
        (r#""a\"b\\c\/d""#, "a\"b\\c/d"),
        (r#""\b\f\n\r\t""#, "\u{8}\u{c}\n\r\t"),
        (r#""\u0041\u00e9\u20ac""#, "A\u{e9}\u{20ac}"),
        (r#""\ud83d\ude00!""#, "\u{1F600}!"),
        (r#""\u0000""#, "\0"),
        (r#""""#, ""),
    ] {
        let record = format!(r#"{{"s":{json}}}"#);
        let raw = alone(&record, P::Text("s")).found().unwrap();
        assert_eq!(raw.text(), json);
        assert_eq!(raw.to_str().as_deref(), Some(want), "{json}");
        assert_eq!(
            matches!(raw.to_str(), Some(Cow::Borrowed(_))),
            !json.contains('\\')
        );
    }
    let number = alone(r#"{"n":1}"#, P::Text("n")).found().unwrap();
    assert_eq!(number.to_str(), None);
}

#[test]
fn paths_parse_from_text() {
    let ok: &[(&str, &[&str])] = &[
        ("a", &["a"]),
        ("a.b.c", &["a", "b", "c"]),
        (r#"["a.b"]"#, &["a.b"]),
        (r#"a["b.c"].d"#, &["a", "b.c", "d"]),
        (r#"a["b"]["c"]"#, &["a", "b", "c"]),
        (r#"["A\n"]"#, &["A\n"]),
        (r#"[""]"#, &[""]),
        ("a b.c-d", &["a b", "c-d"]),
        ("\u{e9}.\u{1F600}", &["\u{e9}", "\u{1F600}"]),
        ("a]b", &["a]b"]),
    ];
    for &(text, keys) in ok {
        assert_eq!(
            Path::parse(text),
            Path::from_keys(keys.iter().copied()),
            "{text}"
        );
        assert_eq!(text.parse::<Path>(), Path::parse(text));
    }
    let syntax = |at, why| {
        Err(PathError::Syntax {
            offset: at,
            reason: why,
        })
    };
    let bad: &[(&str, Result<Path, PathError>)] = &[
        ("", Err(PathError::Empty)),
        ("a..b", syntax(2, "a key name")),
        (".a", syntax(0, "a key name")),
        ("a.", syntax(2, "a key name")),
        (r#"a.["b"]"#, syntax(2, "a key name")),
        (r#"["a""#, syntax(4, "`]` after the key")),
        (r#"["a"]x"#, syntax(5, "`.` or `[` after `]`")),
        ("[a]", syntax(1, "a JSON string after `[`")),
        (r#"["\q"]"#, syntax(1, "a JSON string")),
        (r#"["a"#, syntax(1, "a closing quote")),
    ];
    for (text, want) in bad {
        assert_eq!(&Path::parse(text), want, "{text}");
    }
    assert_eq!(Path::from_keys(Vec::<String>::new()), Err(PathError::Empty));
    let steps = |steps: Vec<Step>| Ok(Path::steps(steps));
    let key = |k: &str| Step::Key(k.to_owned());
    let either = |k: &str, i| Step::Either(k.to_owned(), i);
    let indexed: &[(Result<Path, PathError>, Result<Path, PathError>)] = &[
        (Path::parse("a[0]"), steps(vec![key("a"), Step::Index(0)])),
        (
            Path::parse("[12].b"),
            steps(vec![Step::Index(12), key("b")]),
        ),
        (
            Path::parse(r#"a["0"][3]"#),
            steps(vec![key("a"), key("0"), Step::Index(3)]),
        ),
        (
            Path::parse("a[01]"),
            syntax(2, "an index with no leading zero"),
        ),
        (Path::parse("a[1"), syntax(3, "`]` after the index")),
        (Path::parse("a[1x]"), syntax(3, "`]` after the index")),
        (
            Path::parse("a[99999999999999999999999]"),
            syntax(2, "an index that fits a usize"),
        ),
        (
            Path::from_pointer("/data/0/x"),
            steps(vec![key("data"), either("0", 0), key("x")]),
        ),
        (
            Path::from_pointer("/a~1b/~0/10"),
            steps(vec![key("a/b"), key("~"), either("10", 10)]),
        ),
        (
            Path::from_pointer("/01/-/"),
            steps(vec![key("01"), key("-"), key("")]),
        ),
        (
            Path::from_pointer("/99999999999999999999999"),
            steps(vec![either("99999999999999999999999", usize::MAX)]),
        ),
        (Path::from_pointer(""), steps(vec![])),
        (
            Path::from_pointer("a/b"),
            syntax(0, "`/` to start a pointer"),
        ),
        (Path::from_pointer("/a~2"), syntax(2, "`~0` or `~1`")),
        (Path::from_pointer("/a~"), syntax(2, "`~0` or `~1`")),
    ];
    for (got, want) in indexed {
        assert_eq!(got, want);
    }
    // The root shows as empty text, which `parse` and `from_keys` still reject.
    assert_eq!(Path::from_pointer("").unwrap().to_string(), "");
    assert_ne!(Path::from_pointer(""), Path::from_pointer("/"));
    assert_eq!(
        Path::whole_key_first("a.b.c.d.e.f.g.h.i"),
        Err(PathError::TooManyParts { parts: 9 })
    );
    assert!(Path::whole_key_first("a.b.c.d.e.f.g.h").is_ok());
}

#[test]
fn whole_key_first_tries_the_whole_key_then_each_dot_from_the_left() {
    let path = Path::whole_key_first("a.b.c").unwrap();
    let (readings, plain) = path.readings();
    let want: Vec<Vec<Step>> = [
        &["a.b.c"][..],
        &["a", "b.c"],
        &["a", "b", "c"],
        &["a.b", "c"],
    ]
    .iter()
    .map(|keys| keys.iter().map(|k| Step::Key((*k).to_owned())).collect())
    .collect();
    assert_eq!(readings, want);
    assert_eq!(plain, 2);
    let cases: &[(&str, Slot<'static>)] = &[
        (r#"{"a":{"b.c":1},"a.b":{"c":2}}"#, found("1", N)),
        (r#"{"a.b.c":0,"a":{"b.c":1}}"#, found("0", N)),
        (r#"{"a.b":{"c":2},"a":{"b":{"c":3}}}"#, found("3", N)),
        (r#"{"a":5,"a.b":{"c":2}}"#, found("2", N)),
        (r#"{"a":{"b":{}}}"#, FIELD2),
        (r#"{"a":{"b":7}}"#, Slot::WrongParentType(2)),
        (r#"{"x":1}"#, Slot::MissingRoot),
        (r#"{"a":{"b.c":tru}}"#, BAD),
        // A reading tried earlier and still open at a fault leaves the answer unknown.
        (r#"{"a":{"b.c":1},"a.b":"#, BAD),
        (r#"{"a.b.c":0,"a":"#, found("0", N)),
    ];
    for &(json, want) in cases {
        assert_eq!(alone(json, P::Whole("a.b.c")), want, "{json}");
    }
}

/// Path, what it reads.
type Expect = (&'static str, Slot<'static>);

fn reads_as(json: &str, cases: &[Expect], whole_key_first: bool) {
    let paths = Paths::new(cases.iter().map(|(text, _)| {
        if whole_key_first {
            Path::whole_key_first(text).unwrap()
        } else {
            Path::from_keys(text.split('.')).unwrap()
        }
    }));
    let mut slots = Slots::new();
    let values = paths.read_with(json.as_bytes(), &mut slots);
    for ((text, want), got) in cases.iter().zip(values.iter()) {
        assert_eq!(bare(got), *want, "{text}");
    }
}

#[test]
fn the_receivers_paths_on_a_receiver_record() {
    // Required fields and routing keys split on every dot, with the header keys appended at the tail.
    let record = r#"{"message":"m","event":{"original":"raw","dataset":"web.access"},"tags":{"event":{"org_id":"o1"},"event_category":"auth"},"version":"1.1","host":"h1","short_message":"s","level":6,"data_stream":{"dataset":"logs.web"},"org_id":"o1","_source":"syslog","_org_id":"acme","_timestamp_received":"2026-11-30T10:00:00Z"}"#;
    reads_as(
        record,
        &[
            ("_source", found(r#""syslog""#, S)),
            ("_org_id", found(r#""acme""#, S)),
            ("_timestamp_received", found(r#""2026-11-30T10:00:00Z""#, S)),
            ("_timestamp_received_original", ROOT),
            ("event.original", found(r#""raw""#, S)),
            ("log.original", Slot::MissingRoot),
            (
                "tags",
                found(
                    r#"{"event":{"org_id":"o1"},"event_category":"auth"}"#,
                    Kind::Map,
                ),
            ),
            ("message", found(r#""m""#, S)),
            ("tags.event.org_id", found(r#""o1""#, S)),
            ("org_id", found(r#""o1""#, S)),
            ("tags.event_category", found(r#""auth""#, S)),
            ("version", found(r#""1.1""#, S)),
            ("host", found(r#""h1""#, S)),
            ("short_message", found(r#""s""#, S)),
            ("level", found("6", N)),
            ("data_stream.dataset", found(r#""logs.web""#, S)),
            ("event.dataset", found(r#""web.access""#, S)),
        ],
        false,
    );
    // A required `a.b` misses a literal dotted key, as the receiver's split does.
    reads_as(r#"{"a.b":1}"#, &[("a.b", Slot::MissingRoot)], false);
}

#[test]
fn the_loaders_paths_on_a_loader_record() {
    let record = r#"{"_timestamp":"2026-11-30T10:00:00Z","event_category":"network","tags":{"event":{"category":"flow"}},"ResourceAttributes":{"service.name":"checkout","host.name":"n1"},"host":{"name":"web-1"},"srcip":"10.0.0.1","_source":"otlp","_org_id":"acme"}"#;
    // The router splits on every dot.
    reads_as(
        record,
        &[
            ("_source", found(r#""otlp""#, S)),
            ("_org_id", found(r#""acme""#, S)),
            ("event_category", found(r#""network""#, S)),
            ("tags.event.category", found(r#""flow""#, S)),
            ("ResourceAttributes.service.name", Slot::MissingField(1)),
        ],
        false,
    );
    // The extractor reads whole key first, and `first()` takes the first path found.
    reads_as(
        record,
        &[
            ("ResourceAttributes.service.name", found(r#""checkout""#, S)),
            ("ResourceAttributes.host.name", found(r#""n1""#, S)),
            ("_timestamp", found(r#""2026-11-30T10:00:00Z""#, S)),
            ("host.name", found(r#""web-1""#, S)),
            ("src_ip", ROOT),
            ("srcip", found(r#""10.0.0.1""#, S)),
            ("source_ip", ROOT),
        ],
        true,
    );
    // The two rules answer `a.b.c` differently on one record.
    let split = r#"{"a":{"b.c":1},"a.b":{"c":2}}"#;
    reads_as(split, &[("a.b.c", found("1", N))], true);
    reads_as(split, &[("a.b.c", Slot::MissingField(1))], false);
}

#[test]
fn the_archivers_paths_on_an_archiver_record() {
    let record = r#"{"event_type":"login","tags":{"event_type":"auth"},"payload":{"big":[1,2,3]},"_source":"grpc","_org_id":"acme"}"#;
    reads_as(
        record,
        &[
            ("_org_id", found(r#""acme""#, S)),
            ("_source", found(r#""grpc""#, S)),
            ("tags.event_type", found(r#""auth""#, S)),
            ("event_type", found(r#""login""#, S)),
        ],
        false,
    );
    // A literal dotted key is the default segment under the archiver's split, found whole key first.
    let dotted = r#"{"tags.event_type":"x"}"#;
    reads_as(dotted, &[("tags.event_type", Slot::MissingRoot)], false);
    reads_as(dotted, &[("tags.event_type", found(r#""x""#, S))], true);
}

#[test]
fn scalos_rule_fields_on_a_windows_dns_event() {
    // The catalogue's Windows DNS fields, as scalo's rules read them from an endpoint agent.
    let record = r#"{"event":{"dns":{"type":"query","question":{"name":"example.com","type":"A"},"response_code":"NOERROR"},"network":{"transport":"udp"},"source":{"ip":"10.0.0.5"},"destination":{"ip":"10.0.0.53"}},"n":1.50}"#;
    reads_as(
        record,
        &[
            ("event.dns.type", found(r#""query""#, S)),
            ("event.dns.question.name", found(r#""example.com""#, S)),
            ("event.dns.question.type", found(r#""A""#, S)),
            ("event.dns.response_code", found(r#""NOERROR""#, S)),
            ("event.network.transport", found(r#""udp""#, S)),
            ("event.source.ip", found(r#""10.0.0.5""#, S)),
            ("event.destination.ip", found(r#""10.0.0.53""#, S)),
            ("event.parse_error", FIELD1),
            ("n", found("1.50", N)),
        ],
        false,
    );
    reads_as(r#"{"a":1,"a":2}"#, &[("a", found("1", N))], false);
}

#[test]
fn types_are_send_and_sync() {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<Path>();
    send_sync::<PathError>();
    send_sync::<Paths>();
    send_sync::<Slots>();
    send_sync::<Values<'static, 'static>>();
    send_sync::<Slot<'static>>();
}

/// The container closer one byte at a time, whose answers the block scan must give.
fn reference_close(json: &[u8], from: usize) -> Option<usize> {
    let mut depth = 1_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, &b) in json.iter().enumerate().skip(from) {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'\\' => return None,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn closes_agree(json: &[u8], from: usize) {
    assert_eq!(
        close(json, from).ok(),
        reference_close(json, from),
        "from {from}: {:?}",
        String::from_utf8_lossy(json)
    );
}

#[test]
fn the_block_closer_agrees_on_every_short_string_across_block_edges() {
    let alphabet = b"]\"\\x[";
    for len in 0..=5_u32 {
        for n in 0..alphabet.len().pow(len) {
            let mut body = Vec::new();
            let mut k = n;
            for _ in 0..len {
                body.push(alphabet[k % alphabet.len()]);
                k /= alphabet.len();
            }
            for before in [0, 1, 31, 59, 62, 63, 64, 65, 127] {
                for prefix in [0, 7] {
                    let mut json = vec![b'['; prefix];
                    json.extend(std::iter::repeat_n(b' ', before));
                    json.extend_from_slice(&body);
                    json.push(b']');
                    closes_agree(&json, prefix);
                }
            }
        }
    }
}

/// Bytes the closer reads specially, backslashes weighted up, plus filler.
const STRUCTURAL: &[u8] = b"{}[]\"\\\\x ,:";

/// Writes JSON with whitespace and escapes picked from a seed.
pub(in crate::sub::json::json) struct Style {
    pub(in crate::sub::json::json) seed: u64,
    pub(in crate::sub::json::json) spaces: bool,
    pub(in crate::sub::json::json) escapes: bool,
}

impl Style {
    fn pick(&mut self, n: u64) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed % n
    }

    pub(in crate::sub::json::json) fn space(&mut self, out: &mut String) {
        if self.spaces {
            out.push_str(["", " ", "\n  ", "\t", "\r\n"][usize::try_from(self.pick(5)).unwrap()]);
        }
    }

    pub(in crate::sub::json::json) fn string(&mut self, s: &str, out: &mut String) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' if self.pick(2) == 0 => out.push_str("\\n"),
                '\t' if self.pick(2) == 0 => out.push_str("\\t"),
                '/' if self.escapes && self.pick(2) == 0 => out.push_str("\\/"),
                c if u32::from(c) < 0x20 || (self.escapes && self.pick(3) == 0) => {
                    let mut units = [0; 2];
                    for unit in c.encode_utf16(&mut units) {
                        if self.pick(2) == 0 {
                            write!(out, "\\u{unit:04x}").unwrap();
                        } else {
                            write!(out, "\\u{unit:04X}").unwrap();
                        }
                    }
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    pub(in crate::sub::json::json) fn write(&mut self, v: &Value, out: &mut String) {
        match v {
            Value::String(s) => self.string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        self.space(out);
                        out.push(',');
                    }
                    self.space(out);
                    self.write(item, out);
                }
                self.space(out);
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                for (i, (key, item)) in map.iter().enumerate() {
                    if i > 0 {
                        self.space(out);
                        out.push(',');
                    }
                    self.space(out);
                    self.string(key, out);
                    self.space(out);
                    out.push(':');
                    self.space(out);
                    self.write(item, out);
                }
                self.space(out);
                out.push('}');
            }
            scalar => out.push_str(&scalar.to_string()),
        }
    }
}

/// `record` written four ways: compact, spaced, escaped, and both.
fn written(record: &Value, seed: u64) -> [String; 4] {
    [(false, false), (true, false), (false, true), (true, true)].map(|(spaces, escapes)| {
        let mut style = Style {
            seed: seed | 1,
            spaces,
            escapes,
        };
        let mut out = String::new();
        style.space(&mut out);
        style.write(record, &mut out);
        style.space(&mut out);
        out
    })
}

/// Keys shared by records and paths, so paths often hit: dots, escapes, past ASCII, empty, long.
pub(in crate::sub::json::json) const KEYS: &[&str] = &[
    "a",
    "b",
    "c",
    "a.b",
    "b.c",
    "",
    "k\"q",
    "x\\y",
    "\u{e9}",
    "\u{1F600}",
    "t\tab",
    "/s",
    "a key longer than any short one",
];

fn key() -> impl Strategy<Value = String> {
    prop::sample::select(KEYS).prop_map(str::to_owned)
}

fn object(fields: BTreeMap<String, Value>) -> Value {
    Value::Object(fields.into_iter().collect::<Map<String, Value>>())
}

pub(in crate::sub::json::json) fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_filter_map("finite", |f| Number::from_f64(f).map(Value::Number)),
        key().prop_map(Value::String),
        "[a-z\\[\\]{}\"\\\\/ ]{0,90}".prop_map(Value::String),
        prop::collection::vec(any::<char>(), 0..12)
            .prop_map(|cs| Value::String(cs.into_iter().collect())),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::btree_map(key(), inner, 0..6).prop_map(object),
        ]
    })
}

fn record() -> impl Strategy<Value = Value> {
    prop_oneof![
        9 => prop::collection::btree_map(key(), value(), 0..8).prop_map(object),
        1 => value(),
    ]
}

/// Every key path in `record` through objects, at most four deep.
fn real_paths(record: &Value, above: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    if let Value::Object(map) = record
        && above.len() < 4
    {
        for (key, item) in map {
            above.push(key.clone());
            out.push(above.clone());
            real_paths(item, above, out);
            above.pop();
        }
    }
}

/// `serde_json`'s tree of the record as written, which is what a found value's text is
/// compared with: its float parsing isn't exact, so the generated tree isn't.
fn parsed(json: &str) -> Result<Value, TestCaseError> {
    serde_json::from_str(json).map_err(|e| TestCaseError::fail(format!("{json}: {e}")))
}

/// What `serde_json`'s tree holds at `keys`.
fn expect<'v>(record: &'v Value, keys: &[String]) -> Result<&'v Value, Slot<'static>> {
    let mut at = record;
    for (i, key) in keys.iter().enumerate() {
        let Value::Object(map) = at else {
            return Err(Slot::WrongParentType(i));
        };
        at = map.get(key).ok_or(if i == 0 {
            Slot::MissingRoot
        } else {
            Slot::MissingField(i)
        })?;
    }
    Ok(at)
}

/// The whole-key-first reading done on `serde_json`'s tree.
fn whole_key_first<'v>(map: &'v Map<String, Value>, path: &str) -> Option<&'v Value> {
    if let Some(v) = map.get(path) {
        return Some(v);
    }
    path.match_indices('.')
        .find_map(|(dot, _)| match map.get(&path[..dot]) {
            Some(Value::Object(child)) => whole_key_first(child, &path[dot + 1..]),
            _ => None,
        })
}

const fn kind_of(v: &Value) -> Kind {
    match v {
        Value::Null => Kind::Null,
        Value::Bool(_) => Kind::Bool,
        Value::Number(_) => Kind::Number,
        Value::String(_) => Kind::Str,
        Value::Array(_) => Kind::List,
        Value::Object(_) => Kind::Map,
    }
}

fn agrees(
    got: Slot<'_>,
    want: Result<&Value, Slot<'static>>,
    json: &str,
) -> Result<(), TestCaseError> {
    match (got, want) {
        (Slot::Found(raw), Ok(v)) => {
            prop_assert_eq!(raw.kind(), kind_of(v));
            let reparsed: Value = serde_json::from_str(raw.text())
                .map_err(|e| TestCaseError::fail(format!("{}: {e}", raw.text())))?;
            prop_assert_eq!(&reparsed, v);
            prop_assert!(
                json.as_bytes()
                    .as_ptr_range()
                    .contains(&raw.text().as_ptr())
            );
            prop_assert_eq!(
                raw.span().start,
                raw.text().as_ptr().addr() - json.as_ptr().addr()
            );
            prop_assert_eq!(&json[raw.span()], raw.text());
            if let Value::String(s) = v {
                let decoded = raw.to_str();
                prop_assert_eq!(decoded.as_deref(), Some(s.as_str()));
            }
        }
        (got, Err(miss)) => prop_assert_eq!(got, miss),
        (got, Ok(v)) => prop_assert!(false, "{:?} where {} is", got, v),
    }
    Ok(())
}

/// Cases per property over generated records, whose recursive generator costs far more than a read.
const RECORD_CASES: u32 = 1024;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(RECORD_CASES))]

    #[test]
    fn slots_agree_with_serde_json(
        record in record(),
        extra in prop::collection::vec(prop::collection::vec(key(), 1..5), 0..12),
        seed in any::<u64>(),
    ) {
        let mut wanted = Vec::new();
        real_paths(&record, &mut Vec::new(), &mut wanted);
        wanted.truncate(40);
        wanted.extend(extra);
        let paths = Paths::new(wanted.iter().map(|keys| Path::from_keys(keys.iter().cloned()).unwrap()));
        let mut slots = Slots::new();
        for json in written(&record, seed) {
            let tree = parsed(&json)?;
            let values = paths.read_with(json.as_bytes(), &mut slots);
            for (keys, got) in wanted.iter().zip(values.iter()) {
                agrees(got, expect(&tree, keys), &json)?;
            }
        }
    }

    #[test]
    fn pointers_agree_with_serde_json(
        record in record(),
        extra in prop::collection::vec(prop::collection::vec(prop_oneof![key(), (0_usize..4).prop_map(|i| i.to_string())], 1..4), 0..8),
        seed in any::<u64>(),
    ) {
        let mut wanted = Vec::new();
        real_pointers(&record, "", &mut wanted);
        wanted.truncate(40);
        wanted.extend(extra.iter().map(|segments| {
            let mut pointer = String::new();
            for s in segments {
                write!(pointer, "/{}", s.replace('~', "~0").replace('/', "~1")).unwrap();
            }
            pointer
        }));
        wanted.push(String::new());
        let paths = Paths::new(wanted.iter().map(|p| Path::from_pointer(p).unwrap()));
        let mut slots = Slots::new();
        for json in written(&record, seed) {
            let tree = parsed(&json)?;
            let values = paths.read_with(json.as_bytes(), &mut slots);
            for (pointer, got) in wanted.iter().zip(values.iter()) {
                match (got, tree.pointer(pointer)) {
                    (Slot::Found(_), Some(v)) => agrees(got, Ok(v), &json)?,
                    (Slot::Found(raw), None) => prop_assert!(false, "{} found {:?} in {}", pointer, raw, json),
                    (Slot::Malformed, _) => prop_assert!(false, "{} malformed in {}", pointer, json),
                    (miss, Some(v)) => prop_assert!(false, "{} gave {:?} where {} is, in {}", pointer, miss, v, json),
                    (_, None) => {}
                }
            }
        }
    }

    #[test]
    fn whole_key_first_agrees_with_the_reading_on_a_tree(
        record in record(),
        joined in prop::collection::vec(prop::collection::vec(key(), 1..5), 1..10),
        seed in any::<u64>(),
    ) {
        let texts: Vec<String> = joined.iter().map(|keys| keys.join(".")).collect();
        let paths = Paths::new(texts.iter().map(|t| Path::whole_key_first(t).unwrap()));
        let mut slots = Slots::new();
        for json in written(&record, seed) {
            let tree = parsed(&json)?;
            let values = paths.read_with(json.as_bytes(), &mut slots);
            for (text, got) in texts.iter().zip(values.iter()) {
                let plain: Vec<String> = text.split('.').map(str::to_owned).collect();
                let want = match &tree {
                    Value::Object(map) => whole_key_first(map, text)
                        .ok_or_else(|| expect(&tree, &plain).err().unwrap_or(ROOT)),
                    _ => Err(Slot::WrongParentType(0)),
                };
                agrees(got, want, &json)?;
            }
        }
    }

    #[test]
    fn a_cut_record_keeps_each_answer_or_says_malformed(
        record in record(),
        extra in prop::collection::vec(prop::collection::vec(key(), 1..4), 0..8),
        cut in any::<prop::sample::Index>(),
        seed in any::<u64>(),
    ) {
        let mut wanted = Vec::new();
        real_paths(&record, &mut Vec::new(), &mut wanted);
        wanted.truncate(20);
        wanted.extend(extra);
        let paths = Paths::new(wanted.iter().map(|keys| Path::from_keys(keys.iter().cloned()).unwrap()));
        let (mut whole, mut part) = (Slots::new(), Slots::new());
        for json in written(&record, seed) {
            let bytes = json.as_bytes();
            let short = &bytes[..cut.index(bytes.len() + 1)];
            let full = paths.read_with(bytes, &mut whole);
            let shortened = paths.read_with(short, &mut part);
            for (a, b) in full.iter().zip(shortened.iter()) {
                prop_assert!(b == a || b == BAD, "{:?} cut, {:?} whole", b, a);
            }
        }
    }

    /// Each slot a read of some slots gives is what a set of the wanted paths
    /// alone gives, on a record whole, cut short, and with a raw tab where its
    /// key had an escape.
    #[test]
    fn a_read_of_some_slots_gives_what_the_wanted_paths_alone_give(
        record in record(),
        extra in prop::collection::vec(prop::collection::vec(key(), 1..5), 0..12),
        picks in prop::collection::vec(any::<bool>(), 64),
        cut in any::<prop::sample::Index>(),
        seed in any::<u64>(),
    ) {
        let mut paths = Vec::new();
        real_paths(&record, &mut Vec::new(), &mut paths);
        paths.truncate(40);
        paths.extend(extra);
        let path = |i: usize| Path::from_keys(paths[i].iter().cloned()).unwrap();
        let all = Paths::new((0..paths.len()).map(path));
        let chosen: Vec<usize> = (0..paths.len()).filter(|&i| picks[i]).collect();
        let mut wanted = Wanted::default();
        for &i in &chosen {
            wanted.insert(i);
        }
        let alone = Paths::new(chosen.iter().map(|&i| path(i)));
        let (mut scratch, mut other) = (Slots::new(), Slots::new());
        for json in written(&record, seed) {
            let raw = json.replace("\\t", "\t");
            for text in [&json, &raw] {
                let bytes = text.as_bytes();
                for bytes in [bytes, &bytes[..cut.index(bytes.len() + 1)]] {
                    let some = all.read_some_with(bytes, &mut scratch, &wanted);
                    let want = alone.read_with(bytes, &mut other);
                    for (at, &i) in chosen.iter().enumerate() {
                        prop_assert_eq!(
                            some.get(i),
                            want.get(at),
                            "path {:?} of {:?} wanted {:?} in {}",
                            &paths[i],
                            &paths,
                            &chosen,
                            String::from_utf8_lossy(bytes)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_block_closer_agrees_on_generated_bytes(
        prefix in prop::collection::vec(prop::sample::select(STRUCTURAL), 0..130),
        body in prop::collection::vec(prop::sample::select(STRUCTURAL), 0..300),
    ) {
        let mut json = prefix.clone();
        json.extend_from_slice(&body);
        closes_agree(&json, prefix.len());
    }
}

/// Pieces of a string's contents JSON's grammar and UTF-8 each have an opinion on.
const STRING_PIECES: &[&[u8]] = &[
    b"a",
    b"xyz",
    b"\"",
    b"\\",
    b"\\\"",
    b"\\\\",
    b"\\/",
    b"\\b",
    b"\\n",
    b"\\t",
    b"\\q",
    b"\\u",
    b"\\u00e9",
    b"\\u12",
    b"\\ud83d\\ude00",
    b"\\ud83d",
    b"\\ud800\\u0041",
    b"\\ude00",
    b"\x00",
    b"\x01",
    b"\x1f",
    b"\x7f",
    b"\xc3\xa9",
    b"\xe2\x82\xac",
    b"\xf0\x9f\x98\x80",
    b"\xc3",
    b"\xff",
    b"\x80",
    b"\xed\xa0\x80",
    b"\xc0\x80",
];

/// What surrounds the string a property reads: the bytes before it, the path to it, and the bytes after.
const STRING_SHAPES: [(&[u8], &str, &[u8]); 3] = [
    (br#"{"a":"#, "a", b"}"),
    (br#"{"x":1,"a":"#, "a", br#","z":2}"#),
    (br#"{"o":{"x":[],"a":"#, "o.a", br#"},"z":2}"#),
];

/// A string's contents: a run of letters of a length that puts the pieces at any place of a
/// vector step, the pieces, and another run.
fn string_body() -> impl Strategy<Value = Vec<u8>> {
    (
        0_usize..150,
        prop::collection::vec(prop::sample::select(STRING_PIECES), 0..16),
        0_usize..150,
    )
        .prop_map(|(before, pieces, after)| {
            [vec![b'x'; before], pieces.concat(), vec![b'y'; after]].concat()
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// A string found in a record is the string `serde_json` reads from the same bytes, with the
    /// text it ends at, or it is malformed where `serde_json` refuses it.
    #[test]
    fn a_found_string_is_the_string_serde_json_reads(
        body in string_body(),
        shape in 0_usize..3,
    ) {
        let (open, path, close) = STRING_SHAPES[shape];
        let mut json = open.to_vec();
        json.push(b'"');
        json.extend_from_slice(&body);
        json.push(b'"');
        json.extend_from_slice(close);
        let value = &json[open.len()..];
        let mut stream = serde_json::Deserializer::from_slice(value).into_iter::<String>();
        let want = stream.next().and_then(Result::ok).map(|s| (s, stream.byte_offset()));
        let paths = Paths::new([Path::parse(path).unwrap()]);
        let got = paths.read_with(&json, &mut Slots::new()).get(0).unwrap();
        match (got, want) {
            (Slot::Found(raw), Some((s, end))) => {
                prop_assert_eq!(raw.text().as_bytes(), &value[..end]);
                prop_assert_eq!(raw.span().start, open.len());
                let decoded = raw.to_str();
                prop_assert_eq!(decoded.as_deref(), Some(s.as_str()));
            }
            (Slot::Malformed, None) => {}
            (got, want) => prop_assert!(
                false,
                "{:?} where serde_json gives {:?}, in {}",
                got,
                want,
                String::from_utf8_lossy(&json)
            ),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// A string checked on its own, as the walk hands it over with its own quotes, is accepted
    /// where `serde_json` reads it and refused where it doesn't, with a control byte after an
    /// escape included. The body stops where a quote would close the string.
    #[test]
    fn a_string_checked_alone_is_the_string_serde_json_reads(body in string_body()) {
        let mut rest = body.iter();
        let mut end = body.len();
        while let Some(&b) = rest.next() {
            match b {
                b'\\' => _ = rest.next(),
                b'"' => {
                    end = body.len() - rest.len() - 1;
                    break;
                }
                _ => {}
            }
        }
        let body = &body[..end];
        let json = [b"\"".as_slice(), body, b"\""].concat();
        let want = serde_json::from_slice::<String>(&json).is_ok();
        let got = checked(Kind::Str, &json).is_some();
        prop_assert_eq!(got, want, "{}", String::from_utf8_lossy(&json));
    }
}

/// Every pointer to a value in `v`, through objects and arrays.
fn real_pointers(v: &Value, at: &str, out: &mut Vec<String>) {
    let mut step = |segment: &str, child: &Value| {
        let pointer = format!("{at}/{}", segment.replace('~', "~0").replace('/', "~1"));
        out.push(pointer.clone());
        real_pointers(child, &pointer, out);
    };
    match v {
        Value::Object(map) => map.iter().for_each(|(k, child)| step(k, child)),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(i, child)| step(&i.to_string(), child)),
        _ => {}
    }
}

/// The plain read is the read with scratch of the caller's, on a record that
/// finds, misses and breaks.
#[test]
fn a_plain_read_gives_what_the_read_with_scratch_gives() {
    let paths = Paths::new(["a", "b.c", "d[0]", "e"].map(|p| Path::parse(p).unwrap()));
    let mut slots = Slots::new();
    for json in [
        &br#"{"a":1,"b":{"c":"x"},"d":[2]}"#[..],
        br#"{"a":1,"b":[0]}"#,
        br#"{"a":1,"b""#,
        b"",
    ] {
        let plain: Vec<Slot<'_>> = paths.read(json, |values| values.iter().collect());
        let with: Vec<Slot<'_>> = paths.read_with(json, &mut slots).iter().collect();
        assert_eq!(plain, with, "{}", String::from_utf8_lossy(json));
    }
}

/// The text of the first path's value.
fn first_text<'a>(values: Values<'_, 'a>) -> Option<&'a str> {
    values.get(0).and_then(Slot::found).map(Raw::text)
}

/// A read inside a read of the same thread gets scratch of its own, and both
/// give their record's values.
#[test]
fn a_read_inside_a_read_gets_scratch_of_its_own() {
    let paths = Paths::new([Path::parse("a").unwrap()]);
    let got = paths.read(br#"{"a":1}"#, |outer| {
        let inner = paths.read(br#"{"a":22}"#, first_text);
        (first_text(outer), inner)
    });
    assert_eq!(got, (Some("1"), Some("22")));
}

/// The thread keeps no scratch a large set grew past the cap.
#[test]
fn a_large_read_leaves_no_large_scratch_with_the_thread() {
    let keys: Vec<String> = (0..4_000).map(|i| format!("k{i}")).collect();
    let paths = Paths::new(keys.iter().map(|k| Path::parse(k).unwrap()));
    let json = br#"{"k3999":1}"#;
    assert_eq!(paths.read(json, |values| values.iter().count()), 4_000);
    assert!(Lease::take(&SLOTS).room() <= crate::sub::core::lease::KEEP_BYTES);
    // Each key keeps its own slot and no more, so a set's size follows its paths.
    let words: usize = paths.ends.iter().map(|slots| slots.high.len()).sum();
    assert!(words <= keys.len(), "{words} words");
}
