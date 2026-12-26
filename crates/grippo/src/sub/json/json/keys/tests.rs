// Project:   grippo
// File:      crates/grippo/src/sub/json/json/keys/tests.rs
// Purpose:   Tests for reading and splicing a JSON object's top-level keys
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Top-level keys read, stripped and set on raw JSON, against `serde_json`
//! reading the same bytes, and the consumers' own cases.

use proptest::prelude::*;
use serde_json::Value;

use super::super::paths::tests::{KEYS, Style, value};
use super::*;

/// Every top-level member in order, duplicates kept, each value as
/// `serde_json` reads it, once `serde_json` reads the whole record.
/// The index is held to the generated records by the first property below.
fn pairs(json: &[u8]) -> Result<Vec<(String, Value)>, String> {
    serde_json::from_slice::<Value>(json).map_err(|e| e.to_string())?;
    let mut index = KeyIndex::new();
    let members = index.read(json).map_err(|e| e.to_string())?;
    members
        .iter()
        .map(|m| {
            let value = serde_json::from_slice(&json[m.value_span()]).map_err(|e| e.to_string())?;
            Ok((m.name().into_owned(), value))
        })
        .collect()
}

/// The suffix every table parks under.
const PARK: &str = "_original";

/// How a table case names an edit.
#[derive(Debug, Clone, Copy)]
enum E {
    Strip(&'static str),
    /// A string value.
    Str(&'static str, &'static str, P),
    /// JSON text.
    Json(&'static str, &'static str, P),
}

/// How a table case parks.
#[derive(Debug, Clone, Copy)]
enum P {
    Never,
    Always,
    IfChanged,
}

impl P {
    const fn park(self) -> Park<'static> {
        match self {
            Self::Never => Park::Never,
            Self::Always => Park::Always(PARK),
            Self::IfChanged => Park::IfChanged(PARK),
        }
    }
}

impl E {
    fn edit(self) -> Edit<'static> {
        match self {
            Self::Strip(name) => Edit::strip(name),
            Self::Str(name, s, p) => Edit::set(name, Text::string(s), p.park()),
            Self::Json(name, json, p) => Edit::set(name, Text::json(json).unwrap(), p.park()),
        }
    }
}

/// What a splice should give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    /// The record as it came, unwritten.
    Same,
    /// These bytes, written.
    Bytes(&'static str),
    Err(KeyError),
}

const fn bad(at: usize) -> Out {
    Out::Err(KeyError::Malformed { offset: at })
}

const fn not_object(kind: Kind) -> Out {
    Out::Err(KeyError::NotAnObject(kind))
}

impl Out {
    /// `None` for the record as it came, else the bytes written.
    fn owned(self) -> Result<Option<String>, KeyError> {
        match self {
            Self::Same => Ok(None),
            Self::Bytes(text) => Ok(Some(text.to_owned())),
            Self::Err(e) => Err(e),
        }
    }
}

fn spliced(record: &[u8], edits: &[E]) -> Result<Option<String>, KeyError> {
    let edits: Vec<Edit<'static>> = edits.iter().map(|e| e.edit()).collect();
    let mut index = KeyIndex::new();
    let mut members = index.read(record)?;
    let mut out = b"prefix".to_vec();
    match members.splice(&edits, &mut out)? {
        Spliced::Unchanged(bytes) => {
            assert_eq!(
                bytes.as_ptr(),
                record.as_ptr(),
                "an unchanged record is borrowed"
            );
            assert_eq!(out, b"prefix", "nothing is written");
            Ok(None)
        }
        Spliced::Written(bytes) => {
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert_eq!(out.len(), b"prefix".len() + text.len(), "a splice appends");
            Ok(Some(text))
        }
    }
}

fn check_cases(cases: &[(&str, &[E], Out)]) {
    for &(record, edits, want) in cases {
        let got = spliced(record.as_bytes(), edits);
        assert_eq!(got, want.owned(), "{edits:?} on {record}");
        if let Ok(Some(text)) = &got
            && serde_json::from_str::<Value>(record).is_ok()
        {
            assert!(pairs(text.as_bytes()).is_ok(), "{text} isn't JSON");
        }
    }
}

const SOURCE: E = E::Str("_source", "web", P::IfChanged);

/// Record, edits, what the splice gives.
const SPLICES: &[(&str, &[E], Out)] = &[
    // A strip takes the comma before the member, or after it when it's first.
    (
        r#"{"_org_id":"a","x":1}"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"x":1}"#),
    ),
    (
        r#"{"x":1,"_org_id":"a"}"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"x":1}"#),
    ),
    (
        r#"{"x":1,"_org_id":"a","y":2}"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"x":1,"y":2}"#),
    ),
    (
        r#"{"_org_id":"a"}"#,
        &[E::Strip("_org_id")],
        Out::Bytes("{}"),
    ),
    (
        r#"{ "_org_id" : "a" , "x" : 1 }"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{ "x" : 1 }"#),
    ),
    (
        r#"{"x":1 , "_org_id":"a" }"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"x":1 }"#),
    ),
    (
        r#" {"a":1,"b":2,"c":3} "#,
        &[E::Strip("a"), E::Strip("b"), E::Strip("c")],
        Out::Bytes(" {} "),
    ),
    (
        r#"{"a":1,"b":2,"c":3}"#,
        &[E::Strip("a"), E::Strip("c")],
        Out::Bytes(r#"{"b":2}"#),
    ),
    // A strip removes every member of the name, however its key is spelled.
    (
        r#"{"a":1,"_org_id":"x","b":2,"_org_id":"y"}"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"a":1,"b":2}"#),
    ),
    (
        r#"{"\u005forg_id":"a","x":1}"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"x":1}"#),
    ),
    (
        r#"{"a":{"_org_id":1},"_org_id":2}"#,
        &[E::Strip("_org_id")],
        Out::Bytes(r#"{"a":{"_org_id":1}}"#),
    ),
    (r#"{"x":1}"#, &[E::Strip("_org_id")], Out::Same),
    (r#"{"x":1}"#, &[], Out::Same),
    // A set the record lacks goes before the closing brace.
    (
        r#"{"x":1}"#,
        &[SOURCE],
        Out::Bytes(r#"{"x":1,"_source":"web"}"#),
    ),
    ("{}", &[SOURCE], Out::Bytes(r#"{"_source":"web"}"#)),
    ("{ }", &[SOURCE], Out::Bytes(r#"{ "_source":"web"}"#)),
    (
        " { } \n",
        &[SOURCE],
        Out::Bytes(" { \"_source\":\"web\"} \n"),
    ),
    // A set the record holds takes the value in place, and parks as asked.
    (r#"{"_source":"web"}"#, &[SOURCE], Out::Same),
    (
        r#"{"_source":"web"}"#,
        &[E::Str("_source", "web", P::Never)],
        Out::Same,
    ),
    (
        r#"{"_source":"web"}"#,
        &[E::Str("_source", "web", P::Always)],
        Out::Bytes(r#"{"_source":"web","_source_original":"web"}"#),
    ),
    (
        r#"{"_source":"spoof","a":1}"#,
        &[SOURCE],
        Out::Bytes(r#"{"_source":"web","a":1,"_source_original":"spoof"}"#),
    ),
    (
        r#"{"_source":"spoof","a":1}"#,
        &[E::Str("_source", "web", P::Never)],
        Out::Bytes(r#"{"_source":"web","a":1}"#),
    ),
    (r#"{"_source":"w\u0065b"}"#, &[SOURCE], Out::Same),
    (
        r#"{"n":1.50}"#,
        &[E::Json("n", "1.50", P::IfChanged)],
        Out::Same,
    ),
    (
        r#"{"n":1.50}"#,
        &[E::Json("n", "1.5", P::IfChanged)],
        Out::Bytes(r#"{"n":1.5,"n_original":1.50}"#),
    ),
    (
        r#"{"s":"a\/b"}"#,
        &[E::Json("s", r#""a/b""#, P::IfChanged)],
        Out::Same,
    ),
    // A string compares decoded, escaped on either side or both.
    (
        r#"{"s":"a\u0062"}"#,
        &[E::Json("s", r#""\u0061b""#, P::IfChanged)],
        Out::Same,
    ),
    (
        r#"{"s":"ab"}"#,
        &[E::Json("s", r#""a\u0062""#, P::IfChanged)],
        Out::Same,
    ),
    (
        r#"{"s":"a\u0062"}"#,
        &[E::Json("s", r#""ab""#, P::IfChanged)],
        Out::Same,
    ),
    (
        r#"{"s":"a\u0062"}"#,
        &[E::Json("s", r#""\u0061c""#, P::IfChanged)],
        Out::Bytes(r#"{"s":"\u0061c","s_original":"a\u0062"}"#),
    ),
    (
        r#"{"s":"ab"}"#,
        &[E::Json("s", r#"["ab"]"#, P::IfChanged)],
        Out::Bytes(r#"{"s":["ab"],"s_original":"ab"}"#),
    ),
    // Duplicates: the first takes the value, the rest go, each held value parked in order.
    (
        r#"{"_source":"a","x":1,"_source":"b"}"#,
        &[E::Str("_source", "web", P::Always)],
        Out::Bytes(r#"{"_source":"web","x":1,"_source_original":"a","_source_original_2":"b"}"#),
    ),
    (
        r#"{"_source":"web","_source":"web"}"#,
        &[SOURCE],
        Out::Bytes(r#"{"_source":"web"}"#),
    ),
    (
        r#"{"_source":"a","_source":"web"}"#,
        &[SOURCE],
        Out::Bytes(r#"{"_source":"web","_source_original":"a"}"#),
    ),
    // A parked name skips every name the record, the edits and earlier parks hold.
    (
        r#"{"_source":"spoof","_source_original":"first","_source_original_2":"second"}"#,
        &[SOURCE],
        Out::Bytes(
            r#"{"_source":"web","_source_original":"first","_source_original_2":"second","_source_original_3":"spoof"}"#,
        ),
    ),
    (
        r#"{"a":0}"#,
        &[
            E::Json("a", "1", P::Always),
            E::Json("a_original", "2", P::Never),
        ],
        Out::Bytes(r#"{"a":1,"a_original_2":0,"a_original":2}"#),
    ),
    (
        r#"{"a":0,"a_original":5}"#,
        &[E::Json("a", "1", P::Always), E::Strip("a_original")],
        Out::Bytes(r#"{"a":1,"a_original_2":0}"#),
    ),
    // Strips and sets together, in edit order.
    (
        r#"{"_org_id":"x","a":1}"#,
        &[E::Strip("_org_id"), SOURCE],
        Out::Bytes(r#"{"a":1,"_source":"web"}"#),
    ),
    (
        r#"{"_org_id":"x"}"#,
        &[E::Strip("_org_id"), SOURCE],
        Out::Bytes(r#"{"_source":"web"}"#),
    ),
    (
        r#"{"_org_id":"x","_source":"y","z":1}"#,
        &[E::Strip("_org_id"), E::Str("_source", "web", P::Never)],
        Out::Bytes(r#"{"_source":"web","z":1}"#),
    ),
    // Keys and strings written are escaped as serde_json escapes them, and a
    // key spelled with an escape keeps its spelling.
    (
        "{}",
        &[E::Str("s", "we\"ird\\name\n\u{1}", P::Never)],
        Out::Bytes(r#"{"s":"we\"ird\\name\n\u0001"}"#),
    ),
    (
        "{}",
        &[E::Json("a\"b", "1", P::Never)],
        Out::Bytes(r#"{"a\"b":1}"#),
    ),
    (
        r#"{"\u005fsource":"x"}"#,
        &[E::Str("_source", "web", P::Always)],
        Out::Bytes(r#"{"\u005fsource":"web","_source_original":"x"}"#),
    ),
    (
        r#"{"a":[1,{"b":2}]}"#,
        &[E::Json("a", r#"{"c":[3]}"#, P::Always)],
        Out::Bytes(r#"{"a":{"c":[3]},"a_original":[1,{"b":2}]}"#),
    ),
    // What a splice refuses.
    (
        r#"{"a":1}"#,
        &[E::Strip("a"), E::Strip("a")],
        Out::Err(KeyError::SameKey {
            first: 0,
            second: 1,
        }),
    ),
    (
        r#"{"a":1}"#,
        &[E::Strip("b"), SOURCE, E::Json("_source", "1", P::Never)],
        Out::Err(KeyError::SameKey {
            first: 1,
            second: 2,
        }),
    ),
];

#[test]
fn splices() {
    check_cases(SPLICES);
}

/// Each member's decoded name and value type, or the read's error.
type Read = Result<&'static [(&'static str, Kind)], KeyError>;

/// Record, what the read gives.
const READS: &[(&[u8], Read)] = &[
    (b"{}", Ok(&[])),
    (
        b"  {\"a\" : 1 , \"b\":[1,{\"c\":2}] }\r\n",
        Ok(&[("a", Kind::Number), ("b", Kind::List)]),
    ),
    (
        br#"{"\u0061":1,"a":"x"}"#,
        Ok(&[("a", Kind::Number), ("a", Kind::Str)]),
    ),
    (br#"{"a\"b":null}"#, Ok(&[("a\"b", Kind::Null)])),
    (
        br#"{"\ud83d\ude00":true}"#,
        Ok(&[("\u{1F600}", Kind::Bool)]),
    ),
    (br#"{"":{}}"#, Ok(&[("", Kind::Map)])),
    ("{\"\u{e9}\":1}".as_bytes(), Ok(&[("\u{e9}", Kind::Number)])),
    // A value is read by its extent only, and checked when asked for.
    (br#"{"a":tru}"#, Ok(&[("a", Kind::Bool)])),
    (br#"{"a":"\ud800"}"#, Ok(&[("a", Kind::Str)])),
    (br#"{"a":1x}"#, Ok(&[("a", Kind::Number)])),
    (b"{\"a\":\"x\ty\"}", Ok(&[("a", Kind::Str)])),
    (
        br#"{"a":"x\"y\\","b":1}"#,
        Ok(&[("a", Kind::Str), ("b", Kind::Number)]),
    ),
    // Not an object, by the first byte.
    (b"[1]", Err(KeyError::NotAnObject(Kind::List))),
    (br#""s""#, Err(KeyError::NotAnObject(Kind::Str))),
    (b" 7", Err(KeyError::NotAnObject(Kind::Number))),
    (b"not json", Err(KeyError::NotAnObject(Kind::Null))),
    // Malformed where read.
    (b"", Err(KeyError::Malformed { offset: 0 })),
    (b"   ", Err(KeyError::Malformed { offset: 3 })),
    (b"x", Err(KeyError::Malformed { offset: 0 })),
    (b"\xEF\xBB\xBF{}", Err(KeyError::Malformed { offset: 0 })),
    (br#"{"a":1} x"#, Err(KeyError::Malformed { offset: 8 })),
    (br#"{"a":1}{"b":2}"#, Err(KeyError::Malformed { offset: 7 })),
    (br#"{"a":1"#, Err(KeyError::Malformed { offset: 5 })),
    (br#"{"a" 1}"#, Err(KeyError::Malformed { offset: 5 })),
    (br#"{"a":}"#, Err(KeyError::Malformed { offset: 5 })),
    (b"{a:1}", Err(KeyError::Malformed { offset: 1 })),
    (br#"{"a":1,}"#, Err(KeyError::Malformed { offset: 7 })),
    (br#"{"a":1 "b":2}"#, Err(KeyError::Malformed { offset: 7 })),
    (br#"{"a\q":1}"#, Err(KeyError::Malformed { offset: 1 })),
    (br#"{"a\ud800":1}"#, Err(KeyError::Malformed { offset: 1 })),
    (b"{\"a\nb\":1}", Err(KeyError::Malformed { offset: 1 })),
    (b"{\"\xff\":1}", Err(KeyError::Malformed { offset: 1 })),
    (br#"{"a":"x"#, Err(KeyError::Malformed { offset: 5 })),
    (br#"{"a":"x\"#, Err(KeyError::Malformed { offset: 5 })),
    (br#"{"a":[1,2"#, Err(KeyError::Malformed { offset: 5 })),
];

#[test]
fn reads() {
    let mut index = KeyIndex::new();
    for &(record, want) in READS {
        let text = String::from_utf8_lossy(record);
        let got: Result<Vec<(String, Kind)>, KeyError> = index.read(record).map(|members| {
            members
                .iter()
                .map(|m| (m.name().into_owned(), m.kind()))
                .collect()
        });
        let want: Result<Vec<(String, Kind)>, KeyError> =
            want.map(|names| names.iter().map(|(n, k)| ((*n).to_owned(), *k)).collect());
        assert_eq!(got, want, "{text}");
    }
}

/// A key and a string value of each length around a vector step and a block, with one more kind
/// of byte put at three places in each: read and checked as `serde_json` reads the same record.
#[test]
fn keys_and_strings_agree_with_serde_json_across_the_scan_steps() {
    let extras: &[&[u8]] = &[
        b"k",
        b"\\",
        b"\"",
        b"\t",
        b"\x1f",
        b"\x7f",
        b"\xc3",
        b"\xff",
        "\u{e9}".as_bytes(),
        b"\\u0041",
        b"\\n",
        b"\\ud83d\\ude00",
    ];
    let mut index = KeyIndex::new();
    for len in [1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 160] {
        for at in [0, len / 2, len] {
            for extra in extras {
                let mut text = vec![b'k'; len];
                text.splice(at..at, extra.iter().copied());
                let (mut key, mut value) = (b"{\"".to_vec(), b"{\"k\":\"".to_vec());
                key.extend_from_slice(&text);
                key.extend_from_slice(b"\":1}");
                value.extend_from_slice(&text);
                value.extend_from_slice(b"\"}");
                for record in [key, value] {
                    let shown = String::from_utf8_lossy(&record);
                    let theirs = serde_json::from_slice::<serde_json::Map<String, Value>>(&record);
                    assert_eq!(
                        refused(&mut index, &record).is_some(),
                        theirs.is_err(),
                        "{shown}"
                    );
                    if let Ok(theirs) = theirs {
                        let name = index.read(&record).unwrap().get(0).unwrap().name();
                        assert_eq!(
                            Some(&*name),
                            theirs.keys().next().map(String::as_str),
                            "{shown}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn members_count_find_and_check_their_values() {
    let mut index = KeyIndex::new();
    let record = br#"{"\u0061":1,"b":"x\ty","a":[2], "c":tru}"#;
    let members = index.read(record).unwrap();
    assert_eq!(
        (members.len(), members.is_empty(), members.is_whole()),
        (4, false, true)
    );
    assert_eq!(
        (members.count("a"), members.count("b"), members.count("z")),
        (2, 1, 0)
    );
    let first = members.first("a").unwrap();
    let last = members.last("a").unwrap();
    assert_eq!(first.value().map(Raw::text), Some("1"));
    assert_eq!(last.value().map(Raw::text), Some("[2]"));
    assert!(matches!(first.name(), Cow::Owned(_)));
    assert!(matches!(last.name(), Cow::Borrowed("a")));
    let b = members.first("b").unwrap();
    assert_eq!(&record[b.value_span()], br#""x\ty""#);
    assert_eq!(&record[b.span()], br#""b":"x\ty""#);
    assert_eq!(b.value().and_then(Raw::to_str).as_deref(), Some("x\ty"));
    let c = members.get(3).unwrap();
    assert_eq!((c.kind(), c.value()), (Kind::Bool, None));
    assert_eq!(members.get(4), None);
    assert!(members.first("z").is_none() && members.last("z").is_none());
}

#[test]
fn a_found_value_moves_to_another_record() {
    let mut index = KeyIndex::new();
    let from = br#"{"geo":{"lat":-33.86,"lon":151.2}}"#;
    let geo = index
        .read(from)
        .unwrap()
        .first("geo")
        .and_then(|m| m.value())
        .unwrap();
    let edits = [Edit::set("where", Text::from(geo), Park::Never)];
    let mut other = KeyIndex::new();
    let mut out = Vec::new();
    let spliced = other
        .read(br#"{"a":1}"#)
        .unwrap()
        .splice(&edits, &mut out)
        .unwrap();
    assert_eq!(
        spliced.bytes(),
        br#"{"a":1,"where":{"lat":-33.86,"lon":151.2}}"#
    );
}

#[test]
fn json_text_is_one_value() {
    for ok in [
        "1",
        "-0.5e3",
        "true",
        "null",
        r#""a""#,
        r#""a\"b\u00e9""#,
        "{}",
        r#"[1,{"k":[2]}]"#,
    ] {
        assert!(Text::json(ok).is_ok(), "{ok}");
    }
    for (bad, at) in [
        ("", 0),
        (" 1", 0),
        ("1 ", 2),
        ("01", 2),
        ("tru", 3),
        (r#""a"#, 0),
        (r#""a"x"#, 3),
        (r#""\q""#, 4),
        (r#""\ud800""#, 8),
        ("[1", 0),
        ("[1}", 3),
        ("{]", 2),
        ("[1]]", 3),
        ("{\"a\":1} ", 7),
    ] {
        assert_eq!(
            Text::json(bad),
            Err(KeyError::Malformed { offset: at }),
            "{bad:?}"
        );
    }
}

#[test]
fn a_splice_of_a_tail_read_is_refused() {
    let mut index = KeyIndex::new();
    let mut members = index
        .read_tail_first(br#"{"a":1,"_source":"web"}"#, &["_source"])
        .unwrap();
    assert!(!members.is_whole());
    let mut out = Vec::new();
    assert_eq!(
        members.splice(&[Edit::strip("a")], &mut out),
        Err(KeyError::Tail)
    );
    assert_eq!(out, b"");
}

#[test]
fn errors_say_where() {
    assert_eq!(
        KeyError::NotAnObject(Kind::List).to_string(),
        "the record is List, not an object"
    );
    assert_eq!(
        KeyError::Malformed { offset: 3 }.to_string(),
        "malformed JSON at byte 3"
    );
    assert_eq!(
        KeyError::SameKey {
            first: 0,
            second: 2
        }
        .to_string(),
        "edits 0 and 2 name the same key"
    );
}

// The consumers' own cases, with what each app does where grippo differs.

/// The loader refuses a record carrying `_org_id` or `_source` twice, once
/// escapes decode. Record, the counts.
const LOADER: &[(&[u8], Result<(usize, usize), KeyError>)] = &[
    (br#"{"_org_id":"a","_org_id":"b"}"#, Ok((2, 0))),
    (br#"{"_org_id":"a","\u005forg_id":"b"}"#, Ok((2, 0))),
    (br#"{"\u005f\u006frg_id":"a","_org_id":"b"}"#, Ok((2, 0))),
    (br#"{"_source":"x","n":1,"_source":"y"}"#, Ok((0, 2))),
    (br#" {"_source":"x","\u005fsource":null}"#, Ok((0, 2))),
    (
        br#"{"_org_id":"a\"b","msg":"\\","_org_id":"c"}"#,
        Ok((2, 0)),
    ),
    (br#"{"_org_id":"a","_source":"x"}"#, Ok((1, 1))),
    (br#"{"\u005forg_id":"a"}"#, Ok((1, 0))),
    (br#"{"msg":"C:\\temp\\x","_org_id":"a"}"#, Ok((1, 0))),
    (br#"{"_org_id":"a","note":"\"_org_id\" again"}"#, Ok((1, 0))),
    (br#"{"field":"_org_id","_org_id":"a"}"#, Ok((1, 0))),
    (
        br#"{"a":{"_org_id":1},"b":{"_org_id":2},"_org_id":3}"#,
        Ok((1, 0)),
    ),
    (
        br#"{"a":[{"_source":1},{"_source":2}],"_source":"x"}"#,
        Ok((0, 1)),
    ),
    // The loader reads these four as no duplicate.
    (
        br#"["_org_id","_org_id"]"#,
        Err(KeyError::NotAnObject(Kind::List)),
    ),
    (
        br#"{"_org_id":"a"}{"_org_id":"b"}"#,
        Err(KeyError::Malformed { offset: 15 }),
    ),
    (
        br#"{"_org_id":"unterminated"#,
        Err(KeyError::Malformed { offset: 11 }),
    ),
    (b"", Err(KeyError::Malformed { offset: 0 })),
];

#[test]
fn the_loaders_duplicate_header_keys() {
    let mut index = KeyIndex::new();
    for &(record, want) in LOADER {
        let got = index
            .read(record)
            .map(|m| (m.count("_org_id"), m.count("_source")));
        assert_eq!(got, want, "{}", String::from_utf8_lossy(record));
    }
}

/// The receiver's header key counts, top level only: record, the counts of
/// `_source`, `_org_id` and `_timestamp_received`, and whether the last
/// `_source` and `_org_id` hold strings.
const RECEIVER_SPELLED: &[(&str, [usize; 3], [bool; 2])] = &[
    (
        r#"{"org_id":"a","source":"b","_sourcey":1}"#,
        [0, 0, 0],
        [false, false],
    ),
    // The receiver counts this `_org_id` as not once, for the escape elsewhere.
    (r#"{"a":"\u0041","_org_id":"o"}"#, [0, 1, 0], [false, true]),
    // The receiver counts nested keys and leaves them to its lookup.
    (
        r#"{"a":{"_org_id":"x"},"b":"x _source y"}"#,
        [0, 0, 0],
        [false, false],
    ),
    (
        r#"{"_source":"s","_timestamp_received":1,"_org_id":"o"}"#,
        [1, 1, 1],
        [true, true],
    ),
    (
        r#"{"_org_id":"acme","_org_id":"beta"}"#,
        [0, 2, 0],
        [false, true],
    ),
    (
        "{\"_source\" :\n \"s\",\"_org_id\":42}",
        [1, 1, 0],
        [true, false],
    ),
    (r#"{"a":"_org_id"}"#, [0, 0, 0], [false, false]),
];

#[test]
fn the_receivers_header_key_counts() {
    let mut index = KeyIndex::new();
    for &(record, counts, strings) in RECEIVER_SPELLED {
        let m = index.read(record.as_bytes()).unwrap();
        let got = ["_source", "_org_id", "_timestamp_received"].map(|k| m.count(k));
        assert_eq!(got, counts, "{record}");
        let string = |k: &str| m.last(k).is_some_and(|v| v.kind() == Kind::Str);
        assert_eq!([string("_source"), string("_org_id")], strings, "{record}");
    }
}

const STRIP_ORG: &[E] = &[E::Strip("_org_id")];

/// The receiver strips an `_org_id` a sender wrote.
const RECEIVER_STRIP: &[(&str, &[E], Out)] = &[
    (
        r#"{"_org_id":"victim","inner":{"_org_id":"nested"},"n":1}"#,
        STRIP_ORG,
        Out::Bytes(r#"{"inner":{"_org_id":"nested"},"n":1}"#),
    ),
    (
        r#"{"\u005forg_id":"victim","n":1}"#,
        STRIP_ORG,
        Out::Bytes(r#"{"n":1}"#),
    ),
    (
        r#"{"_org\u005Fid":"victim","n":1}"#,
        STRIP_ORG,
        Out::Bytes(r#"{"n":1}"#),
    ),
    (
        r#"{"\u005f\u006f\u0072\u0067\u005f\u0069\u0064":"victim","n":1}"#,
        STRIP_ORG,
        Out::Bytes(r#"{"n":1}"#),
    ),
    (r#"{"org_id":"legacy",  "n":1}"#, STRIP_ORG, Out::Same),
    // The receiver rewrites this through a parse: 1.5 and 1.2345678901234568e29.
    (
        r#"{"_org_id":"a","x":1.50,"n":123456789012345678901234567890,"y":2}"#,
        STRIP_ORG,
        Out::Bytes(r#"{"x":1.50,"n":123456789012345678901234567890,"y":2}"#),
    ),
    // The receiver refuses this one: its parse rejects the lone surrogate
    // another member holds, which the index passes over unread.
    (
        r#"{"_org_id":"victim","s":"\ud800"}"#,
        STRIP_ORG,
        Out::Bytes(r#"{"s":"\ud800"}"#),
    ),
];

#[test]
fn the_receivers_org_strip() {
    check_cases(RECEIVER_STRIP);
}

/// The receiver's three header writes: a receive time, `_source` and `_org_id`.
const fn received(ms: &'static str) -> E {
    E::Json("_timestamp_received", ms, P::IfChanged)
}
const fn source(name: &'static str) -> E {
    E::Str("_source", name, P::IfChanged)
}
const fn org(name: &'static str) -> E {
    E::Str("_org_id", name, P::Never)
}

/// The receiver writes its header keys, appended, swapped in place or parked.
const RECEIVER_HEADER: &[(&str, &[E], Out)] = &[
    (
        r#"{"a":1}"#,
        &[received("1700"), source("web"), org("acme")],
        Out::Bytes(r#"{"a":1,"_timestamp_received":1700,"_source":"web","_org_id":"acme"}"#),
    ),
    (
        "{ }",
        &[received("1700"), source("web"), org("acme")],
        Out::Bytes(r#"{ "_timestamp_received":1700,"_source":"web","_org_id":"acme"}"#),
    ),
    (
        "{}",
        &[received("1700"), org("default")],
        Out::Bytes(r#"{"_timestamp_received":1700,"_org_id":"default"}"#),
    ),
    (r#"{"a":1}"#, &[], Out::Same),
    (
        r#"{"_source":"spoof","_org_id":"victim","a":1}"#,
        &[received("1700"), source("web"), org("acme")],
        Out::Bytes(
            r#"{"_source":"web","_org_id":"acme","a":1,"_timestamp_received":1700,"_source_original":"spoof"}"#,
        ),
    ),
    (
        r#"{"b": 2, "_timestamp_received":5 ,"a":[1]}"#,
        &[received("1700")],
        Out::Bytes(
            r#"{"b": 2, "_timestamp_received":1700 ,"a":[1],"_timestamp_received_original":5}"#,
        ),
    ),
    (
        r#"{"_timestamp_received":1700}"#,
        &[received("1700")],
        Out::Same,
    ),
    (
        r#"{"_timestamp_received":5, "a":1}"#,
        &[received("1760000000000"), source("main"), org("default")],
        Out::Bytes(
            r#"{"_timestamp_received":1760000000000, "a":1,"_timestamp_received_original":5,"_source":"main","_org_id":"default"}"#,
        ),
    ),
    (
        r#"{"a":1, "_timestamp_received" : "soon" }"#,
        &[received("1700"), org("acme")],
        Out::Bytes(
            r#"{"a":1, "_timestamp_received" : 1700 ,"_timestamp_received_original":"soon","_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"_timestamp_received":{"t":[1,2]}}"#,
        &[received("1700"), org("acme")],
        Out::Bytes(
            r#"{"_timestamp_received":1700,"_timestamp_received_original":{"t":[1,2]},"_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"_timestamp_received":5,"_timestamp_received_original":3}"#,
        &[received("1700")],
        Out::Bytes(
            r#"{"_timestamp_received":1700,"_timestamp_received_original":3,"_timestamp_received_original_2":5}"#,
        ),
    ),
    // The receiver parks only the last, 6, as _original, and drops the 5.
    (
        r#"{"_timestamp_received":5,"_timestamp_received":6}"#,
        &[received("1700")],
        Out::Bytes(
            r#"{"_timestamp_received":1700,"_timestamp_received_original":5,"_timestamp_received_original_2":6}"#,
        ),
    ),
    (
        r#"{"\u005ftimestamp_received":5}"#,
        &[received("1700")],
        Out::Bytes(r#"{"\u005ftimestamp_received":1700,"_timestamp_received_original":5}"#),
    ),
    (
        r#"{"_source":"spoof","_source_original":"first","_source_original_2":"second"}"#,
        &[source("web")],
        Out::Bytes(
            r#"{"_source":"web","_source_original":"first","_source_original_2":"second","_source_original_3":"spoof"}"#,
        ),
    ),
    (
        r#"{"a":1}"#,
        &[source("we\"ird\\name")],
        Out::Bytes(r#"{"a":1,"_source":"we\"ird\\name"}"#),
    ),
    (
        r#"{"_source":"web","_source":"web","_org_id":"acme","_org_id":"beta"}"#,
        &[source("web"), org("acme")],
        Out::Bytes(r#"{"_source":"web","_org_id":"acme"}"#),
    ),
    // Under `allow`, a duplicate `_org_id` leaves as one.
    (
        r#"{"_org_id":"acme","_org_id":"beta","a":1}"#,
        &[org("acme")],
        Out::Bytes(r#"{"_org_id":"acme","a":1}"#),
    ),
    (
        r#"{"_org_id":"beta","_org_id":"acme","a":1}"#,
        &[org("acme")],
        Out::Bytes(r#"{"_org_id":"acme","a":1}"#),
    ),
    (
        r#"{"_org_id":"acme","\u005forg_id":"beta","a":1}"#,
        &[org("acme")],
        Out::Bytes(r#"{"_org_id":"acme","a":1}"#),
    ),
    (
        r#"{"\u005forg_id":"beta","_org_id":"acme","a":1}"#,
        &[org("acme")],
        Out::Bytes(r#"{"\u005forg_id":"acme","a":1}"#),
    ),
    (
        r#"{"_org_id":"ac\u006de","_org_id":"beta"}"#,
        &[org("acme")],
        Out::Bytes(r#"{"_org_id":"acme"}"#),
    ),
    (
        r#"{"_org_id":"acme","a":{"_org_id":"beta"}}"#,
        &[org("acme")],
        Out::Same,
    ),
    // The receiver leaves the first alone and refuses the second.
    ("not json", &[source("web")], not_object(Kind::Null)),
    ("[1}", &[source("web")], not_object(Kind::List)),
];

#[test]
fn the_receivers_header_writes() {
    check_cases(RECEIVER_HEADER);
}

/// The fetcher adds a source's configured fields, and parks every value it
/// replaces.
const PACKAGE: E = E::Str("_added_package", "requests", P::Always);
const N: E = E::Json("n", "7", P::Always);
const OURS: E = E::Json("_added_object", r#"{"key":"ours"}"#, P::Always);

const FETCHER_FIELDS: &[(&str, &[E], Out)] = &[
    (
        r#"{"info":{"a":1}}"#,
        &[PACKAGE, N],
        Out::Bytes(r#"{"info":{"a":1},"_added_package":"requests","n":7}"#),
    ),
    (
        "{}",
        &[PACKAGE, N],
        Out::Bytes(r#"{"_added_package":"requests","n":7}"#),
    ),
    (
        " { } \n",
        &[PACKAGE, N],
        Out::Bytes(" { \"_added_package\":\"requests\",\"n\":7} \n"),
    ),
    (
        r#"{"s":"}"}"#,
        &[PACKAGE],
        Out::Bytes(r#"{"s":"}","_added_package":"requests"}"#),
    ),
    // The fetcher leaves these as they came.
    ("[1,2]", &[PACKAGE, N], not_object(Kind::List)),
    (r#""text""#, &[PACKAGE, N], not_object(Kind::Str)),
    ("", &[PACKAGE, N], bad(0)),
    ("not json", &[PACKAGE, N], not_object(Kind::Null)),
    (r#"{"a":1}"#, &[], Out::Same),
    (
        r#"{"id":1,"_added_object":{"key":"theirs"}}"#,
        &[OURS],
        Out::Bytes(
            r#"{"id":1,"_added_object":{"key":"ours"},"_added_object_original":{"key":"theirs"}}"#,
        ),
    ),
    (
        r#"{"_added_object":"theirs","_added_object_original":"first"}"#,
        &[OURS],
        Out::Bytes(
            r#"{"_added_object":{"key":"ours"},"_added_object_original":"first","_added_object_original_2":"theirs"}"#,
        ),
    ),
    (
        r#"{"outer":{"_added_object":1}}"#,
        &[OURS],
        Out::Bytes(r#"{"outer":{"_added_object":1},"_added_object":{"key":"ours"}}"#),
    ),
    // The fetcher misses the escaped key and appends a second `_source`.
    (
        r#"{"\u005fsource":"x"}"#,
        &[E::Str("_source", "y", P::Always)],
        Out::Bytes(r#"{"\u005fsource":"y","_source_original":"x"}"#),
    ),
];

#[test]
fn the_fetchers_added_fields() {
    check_cases(FETCHER_FIELDS);
}

/// The fetcher stamps five reserved keys on every record, each held value
/// parked.
const STAMP: &[E] = &[
    E::Json("_timestamp_fetcher", "9", P::Always),
    E::Json("_timestamp_received", "9", P::Always),
    E::Str("_source", "ingest", P::Always),
    E::Str("_source_fetcher", "ingest.source", P::Always),
    E::Str("_org_id", "acme", P::Always),
];

const FETCHER_STAMP: &[(&str, &[E], Out)] = &[
    (
        r#"{"key": "value"}"#,
        STAMP,
        Out::Bytes(
            r#"{"key": "value","_timestamp_fetcher":9,"_timestamp_received":9,"_source":"ingest","_source_fetcher":"ingest.source","_org_id":"acme"}"#,
        ),
    ),
    (
        "{}",
        STAMP,
        Out::Bytes(
            r#"{"_timestamp_fetcher":9,"_timestamp_received":9,"_source":"ingest","_source_fetcher":"ingest.source","_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"event":"x","_source":"producer-set"}"#,
        STAMP,
        Out::Bytes(
            r#"{"event":"x","_source":"ingest","_timestamp_fetcher":9,"_timestamp_received":9,"_source_original":"producer-set","_source_fetcher":"ingest.source","_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"event":"x","_source":"a","_source_fetcher":"b","_timestamp_fetcher":1,"_timestamp_received":2}"#,
        STAMP,
        Out::Bytes(
            r#"{"event":"x","_source":"ingest","_source_fetcher":"ingest.source","_timestamp_fetcher":9,"_timestamp_received":9,"_timestamp_fetcher_original":1,"_timestamp_received_original":2,"_source_original":"a","_source_fetcher_original":"b","_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"inner":{"_source":"nested"}}"#,
        STAMP,
        Out::Bytes(
            r#"{"inner":{"_source":"nested"},"_timestamp_fetcher":9,"_timestamp_received":9,"_source":"ingest","_source_fetcher":"ingest.source","_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"_source":"producer-set","_source_original":"first-hop"}"#,
        STAMP,
        Out::Bytes(
            r#"{"_source":"ingest","_source_original":"first-hop","_timestamp_fetcher":9,"_timestamp_received":9,"_source_original_2":"producer-set","_source_fetcher":"ingest.source","_org_id":"acme"}"#,
        ),
    ),
    (
        r#"{"event":"x","_org_id":"someone-else"}"#,
        STAMP,
        Out::Bytes(
            r#"{"event":"x","_org_id":"acme","_timestamp_fetcher":9,"_timestamp_received":9,"_source":"ingest","_source_fetcher":"ingest.source","_org_id_original":"someone-else"}"#,
        ),
    ),
    (
        r#"{"\u005forg_id":"someone-else","a":1}"#,
        STAMP,
        Out::Bytes(
            r#"{"\u005forg_id":"acme","a":1,"_timestamp_fetcher":9,"_timestamp_received":9,"_source":"ingest","_source_fetcher":"ingest.source","_org_id_original":"someone-else"}"#,
        ),
    ),
    (
        r#"{"\u005fsource":"other_table","a":1}"#,
        STAMP,
        Out::Bytes(
            r#"{"\u005fsource":"ingest","a":1,"_timestamp_fetcher":9,"_timestamp_received":9,"_source_original":"other_table","_source_fetcher":"ingest.source","_org_id":"acme"}"#,
        ),
    ),
    // The fetcher refuses these, so a record never leaves naming its own org.
    (r#"{"_org_id":"victim""#, STAMP, bad(19)),
    (r#"  {"_org_id":"victim","a":1"#, STAMP, bad(26)),
    (r#"{"_org_id":"victim","s":}"#, STAMP, bad(24)),
    (r#"{"a":1"#, STAMP, bad(5)),
    ("\u{feff}{\"_org_id\":\"victim\"}", STAMP, bad(0)),
    // The fetcher refuses this too, for the lone surrogate its parse rejects.
    // The org is replaced and the other member passes through unread.
    (
        r#"{"_org_id":"victim","s":"\ud800"}"#,
        STAMP,
        Out::Bytes(
            r#"{"_org_id":"acme","s":"\ud800","_timestamp_fetcher":9,"_timestamp_received":9,"_source":"ingest","_source_fetcher":"ingest.source","_org_id_original":"victim"}"#,
        ),
    ),
    // Not an object, so the fetcher sends these unstamped.
    ("[1,2]", STAMP, not_object(Kind::List)),
    (r#"[{"a":1},"#, STAMP, not_object(Kind::List)),
    (r#""text}""#, STAMP, not_object(Kind::Str)),
    ("42", STAMP, not_object(Kind::Number)),
];

#[test]
fn the_fetchers_reserved_key_stamp() {
    check_cases(FETCHER_STAMP);
}

#[test]
fn a_replayed_stamp_keeps_the_first_original() {
    let edits: Vec<Edit<'static>> = STAMP.iter().map(|e| e.edit()).collect();
    let mut index = KeyIndex::new();
    let (mut once, mut twice) = (Vec::new(), Vec::new());
    let first = br#"{"event":"x","_org_id":"someone-else"}"#;
    let _ = index
        .read(first)
        .unwrap()
        .splice(&edits, &mut once)
        .unwrap();
    let _ = index
        .read(&once)
        .unwrap()
        .splice(&edits, &mut twice)
        .unwrap();
    let got = pairs(&twice).unwrap();
    let held = |name: &str| -> Vec<&Value> {
        got.iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v)
            .collect()
    };
    assert_eq!(held("_org_id"), [&Value::from("acme")]);
    assert_eq!(held("_org_id_original"), [&Value::from("someone-else")]);
    assert_eq!(held("_org_id_original_2"), [&Value::from("acme")]);
    assert_eq!(held("_source_original"), [&Value::from("ingest")]);
}

/// What a tail-first read should give: members read from the end, every
/// member, or an error, the members by decoded name.
#[derive(Debug, Clone, Copy)]
enum Reached {
    Tail(&'static [&'static str]),
    Whole(&'static [&'static str]),
    Err(KeyError),
}

impl Reached {
    fn owned(self) -> Result<(bool, Vec<String>), KeyError> {
        let names = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect();
        match self {
            Self::Tail(n) => Ok((false, names(n))),
            Self::Whole(n) => Ok((true, names(n))),
            Self::Err(e) => Err(e),
        }
    }
}

const HEADER: &[&str] = &["_source", "_org_id"];

/// Record, the names asked for, what the read gives.
const TAILS: &[(&str, &[&str], Reached)] = &[
    (
        r#"{"a":1,"_source":"web","_org_id":"acme"}"#,
        HEADER,
        Reached::Tail(&["_source", "_org_id"]),
    ),
    (
        "{\"a\":1, \"_source\" : \"web\" ,\n\"_org_id\":\"acme\" } \n",
        HEADER,
        Reached::Tail(&["_source", "_org_id"]),
    ),
    (
        r#"{"a":1,"_source":"web","_org_id":42}"#,
        HEADER,
        Reached::Tail(&["_source", "_org_id"]),
    ),
    (
        r#"{"a":1,"_source":"w\"b\\","_org_id":"a,\"b\":\"c"}"#,
        HEADER,
        Reached::Tail(&["_source", "_org_id"]),
    ),
    (
        r#"{"a":1,"\u005fsource":"web","_org_id":null}"#,
        HEADER,
        Reached::Tail(&["_source", "_org_id"]),
    ),
    (
        r#"{"_source":"old","a":1,"_source":"web","_org_id":"acme"}"#,
        HEADER,
        Reached::Tail(&["_source", "_org_id"]),
    ),
    (r#"{"a":1}"#, &[], Reached::Whole(&["a"])),
    (
        r#"{"a":1,"_org_id":"acme"}"#,
        &["_org_id", "_org_id"],
        Reached::Tail(&["_org_id"]),
    ),
    // Reaching the opening brace reads every member.
    (
        r#"{"_source":"web","_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["_source", "_org_id"]),
    ),
    (
        r#" { "_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["_org_id"]),
    ),
    ("{ }", HEADER, Reached::Whole(&[])),
    // Anything else is read forward.
    (r#"{"a":1}"#, HEADER, Reached::Whole(&["a"])),
    (
        r#"{"a":1,"_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["a", "_org_id"]),
    ),
    (
        r#"{"a":1,"_org_id":"x","_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["a", "_org_id", "_org_id"]),
    ),
    (
        r#"{"a":{"_source":"x"},"_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["a", "_org_id"]),
    ),
    (
        r#"{"_source":"x","_org_id":[1]}"#,
        HEADER,
        Reached::Whole(&["_source", "_org_id"]),
    ),
    (
        r#"{"m":"a,\"_source\":\"x\",\"_org_id\":\"y"}"#,
        HEADER,
        Reached::Whole(&["m"]),
    ),
    (
        r#"{"a":1,"_source":tru,"_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["a", "_source", "_org_id"]),
    ),
    (
        r#"{"a":1,"_source":"\ud800","_org_id":"acme"}"#,
        HEADER,
        Reached::Whole(&["a", "_source", "_org_id"]),
    ),
    // A member not read whole from the end sends the read forward, to the fault.
    (
        r#"{"a":1 "_source":"web","_org_id":"acme"}"#,
        HEADER,
        Reached::Err(KeyError::Malformed { offset: 7 }),
    ),
    (
        r#"x{"_source":"web","_org_id":"acme"}"#,
        HEADER,
        Reached::Err(KeyError::Malformed { offset: 0 }),
    ),
    (
        r#"{"_source":"web"} x"#,
        HEADER,
        Reached::Err(KeyError::Malformed { offset: 18 }),
    ),
    (
        r#"{"a":1,"_org_id":"ac"#,
        HEADER,
        Reached::Err(KeyError::Malformed { offset: 17 }),
    ),
    (
        r#"[{"_source":"web"}]"#,
        HEADER,
        Reached::Err(KeyError::NotAnObject(Kind::List)),
    ),
    ("", HEADER, Reached::Err(KeyError::Malformed { offset: 0 })),
];

#[test]
fn tail_first_reads() {
    let (mut tail, mut forward) = (KeyIndex::new(), KeyIndex::new());
    for &(record, names, want) in TAILS {
        let json = record.as_bytes();
        let got = tail.read_tail_first(json, names).map(|m| {
            // Every name asked for has the last member a forward read gives.
            if let Ok(whole) = forward.read(json) {
                for name in names {
                    assert_eq!(
                        m.last(name).map(|v| v.span()),
                        whole.last(name).map(|v| v.span()),
                        "{name} in {record}"
                    );
                }
            }
            let read: Vec<String> = m.iter().map(|m| m.name().into_owned()).collect();
            (m.is_whole(), read)
        });
        assert_eq!(got, want.owned(), "{names:?} in {record}");
    }
}

#[test]
fn types_are_send_and_sync() {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<KeyIndex>();
    send_sync::<Members<'static, 'static>>();
    send_sync::<Member<'static>>();
    send_sync::<Edit<'static>>();
    send_sync::<Text<'static>>();
    send_sync::<Park<'static>>();
    send_sync::<Spliced<'static, 'static>>();
    send_sync::<KeyError>();
}

/// Keys records and edits share, so edits often hit: the paths tests' keys,
/// and names a set parks under.
fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => prop::sample::select(KEYS).prop_map(str::to_owned),
        1 => prop::sample::select(&["_source", "_source_original", "_source_original_2"][..])
            .prop_map(str::to_owned),
    ]
}

/// An object as a list of members, so a key can repeat.
fn members() -> impl Strategy<Value = Vec<(String, Value)>> {
    prop::collection::vec((name(), value()), 0..10)
}

/// A record written from a member list, and where each member and value lies.
struct Record {
    json: String,
    members: Vec<Range<usize>>,
    values: Vec<Range<usize>>,
}

impl Record {
    fn new(members: &[(String, Value)], style: &mut Style) -> Self {
        let mut json = String::new();
        let mut spans = Vec::with_capacity(members.len());
        let mut values = Vec::with_capacity(members.len());
        style.space(&mut json);
        json.push('{');
        for (i, (key, value)) in members.iter().enumerate() {
            if i > 0 {
                style.space(&mut json);
                json.push(',');
            }
            style.space(&mut json);
            let start = json.len();
            style.string(key, &mut json);
            style.space(&mut json);
            json.push(':');
            style.space(&mut json);
            let at = json.len();
            style.write(value, &mut json);
            values.push(at..json.len());
            spans.push(start..json.len());
        }
        style.space(&mut json);
        json.push('}');
        style.space(&mut json);
        Self {
            json,
            members: spans,
            values,
        }
    }

    fn text(&self, span: &Range<usize>) -> &str {
        &self.json[span.clone()]
    }
}

/// The record written four ways: compact, spaced, escaped, and both.
fn styles(seed: u64) -> [Style; 4] {
    [(false, false), (true, false), (false, true), (true, true)].map(|(spaces, escapes)| Style {
        seed: seed | 1,
        spaces,
        escapes,
    })
}

/// A generated edit's key, and for a set its value's text, whether that text
/// is given as JSON, and how it parks. A strip has no set.
type Gen = (String, Option<(&'static str, bool, P)>);

fn edit() -> impl Strategy<Value = Gen> {
    let values = prop::sample::select(&["new", "a", "7", "null", r#""a""#, "[1]"][..]);
    let park = prop::sample::select(&[P::Never, P::Always, P::IfChanged][..]);
    (name(), prop::option::of((values, any::<bool>(), park)))
}

/// One edit as the model reads it: the value and its text when it's JSON.
struct Model {
    name: String,
    set: Option<(Value, Option<String>, P)>,
}

impl Model {
    fn of((name, set): &Gen) -> Self {
        let set = set.map(
            |(text, json, park)| match serde_json::from_str::<Value>(text) {
                Ok(value) if json => (value, Some(text.to_owned()), park),
                _ => (Value::from(text), None, park),
            },
        );
        Self {
            name: name.clone(),
            set,
        }
    }

    fn edit(&self) -> Edit<'_> {
        match &self.set {
            None => Edit::strip(&self.name),
            Some((Value::String(s), None, park)) => {
                Edit::set(&self.name, Text::string(s), park.park())
            }
            Some((_, Some(json), park)) => {
                Edit::set(&self.name, Text::json(json).unwrap(), park.park())
            }
            Some((_, None, _)) => unreachable!("invariant: a value given as a string is a string"),
        }
    }
}

/// Whether a held value, `serde_json`'s reading of it and its text, is the
/// value a set writes: the same string however escaped, else the same text.
fn holds(held: &Value, held_text: &str, new: &Value, new_text: Option<&str>) -> bool {
    match new {
        Value::String(_) => held == new,
        _ => new_text == Some(held_text),
    }
}

/// What a splice of `members` should give, each value as `serde_json` reads it.
fn expected(
    members: &[(String, Value)],
    written: &Record,
    edits: &[Model],
) -> Vec<(String, Value)> {
    let named = |key: &str| edits.iter().position(|edit| edit.name == key);
    let mut out = Vec::new();
    let mut seen = vec![false; edits.len()];
    let mut read = Vec::new();
    for ((key, _), span) in members.iter().zip(&written.values) {
        let value: Value = serde_json::from_str(written.text(span)).unwrap();
        read.push(value.clone());
        match named(key) {
            None => out.push((key.clone(), value)),
            Some(j) => {
                if let Some((new, _, _)) = &edits[j].set
                    && !seen[j]
                {
                    out.push((key.clone(), new.clone()));
                }
                seen[j] = true;
            }
        }
    }
    let mut parked: Vec<String> = Vec::new();
    for (j, edit) in edits.iter().enumerate() {
        let Some((new, new_text, park)) = &edit.set else {
            continue;
        };
        if !seen[j] {
            out.push((edit.name.clone(), new.clone()));
            continue;
        }
        for (((key, _), held), span) in members.iter().zip(&read).zip(&written.values) {
            let skip = match park {
                P::Never => true,
                P::Always => false,
                P::IfChanged => holds(held, written.text(span), new, new_text.as_deref()),
            };
            if *key != edit.name || skip {
                continue;
            }
            let base = format!("{}{PARK}", edit.name);
            let mut candidate = base.clone();
            let mut n = 1;
            while members.iter().any(|(k, _)| *k == candidate)
                || edits.iter().any(|e| e.name == candidate)
                || parked.contains(&candidate)
            {
                n += 1;
                candidate = format!("{base}_{n}");
            }
            parked.push(candidate.clone());
            out.push((candidate, held.clone()));
        }
    }
    out
}

/// The members of `pairs`, the last of each name kept, as `serde_json` reads an object.
fn last_wins(pairs: &[(String, Value)]) -> Value {
    Value::Object(pairs.iter().cloned().collect())
}

fn fail(what: impl std::fmt::Display) -> TestCaseError {
    TestCaseError::fail(what.to_string())
}

/// Cases per property over generated records, whose generator costs far more than a read.
const RECORD_CASES: u32 = 512;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(RECORD_CASES))]

    #[test]
    fn the_index_reads_each_member_as_written(members in members(), seed in any::<u64>()) {
        let mut index = KeyIndex::new();
        for mut style in styles(seed) {
            let written = Record::new(&members, &mut style);
            let json = written.json.as_bytes();
            serde_json::from_slice::<Value>(json).map_err(fail)?;
            let got = index.read(json).map_err(|e| fail(format!("{}: {e}", written.json)))?;
            prop_assert!(got.is_whole());
            prop_assert_eq!(got.len(), members.len());
            for (i, ((key, _), m)) in members.iter().zip(got.iter()).enumerate() {
                prop_assert_eq!(&m.name(), key);
                prop_assert_eq!(&m.span(), &written.members[i]);
                prop_assert_eq!(&m.value_span(), &written.values[i]);
                prop_assert!(m.value().is_some(), "{} didn't check", written.text(&written.values[i]));
                prop_assert_eq!(got.count(key), members.iter().filter(|(k, _)| k == key).count());
                prop_assert_eq!(got.first(key).map(|f| f.span()), members.iter().position(|(k, _)| k == key).map(|f| written.members[f].clone()));
            }
        }
    }

    #[test]
    fn a_splice_gives_the_expected_members_and_keeps_every_other_ones_bytes(
        members in members(),
        edits in prop::collection::vec(edit(), 1..4),
        seed in any::<u64>(),
    ) {
        let mut models: Vec<Model> = Vec::new();
        for generated in &edits {
            if models.iter().all(|m| m.name != generated.0) {
                models.push(Model::of(generated));
            }
        }
        let grippo: Vec<Edit<'_>> = models.iter().map(Model::edit).collect();
        let mut index = KeyIndex::new();
        let mut out = Vec::new();
        for mut style in styles(seed) {
            let written = Record::new(&members, &mut style);
            let json = written.json.as_bytes();
            let mut read = index.read(json).map_err(fail)?;
            out.clear();
            let spliced = read.splice(&grippo, &mut out).map_err(fail)?;
            let bytes = spliced.bytes();
            let text = String::from_utf8_lossy(bytes);
            let got = pairs(bytes).map_err(|e| fail(format!("{text}: {e}")))?;
            let want = expected(&members, &written, &models);
            prop_assert_eq!(&got, &want, "{} gave {}", written.json, text);
            let tree: Value = serde_json::from_slice(bytes).map_err(fail)?;
            prop_assert_eq!(tree, last_wins(&want));
            if matches!(spliced, Spliced::Unchanged(_)) {
                prop_assert_eq!(bytes, json);
            }
            // Every member no edit names keeps its bytes, in order.
            let mut from = 0;
            for ((key, _), span) in members.iter().zip(&written.members) {
                if models.iter().any(|m| m.name == *key) {
                    continue;
                }
                let member = written.text(span);
                let at = text[from..].find(member).ok_or_else(|| fail(format!("{member} lost from {text}")))?;
                from += at + member.len();
            }
        }
    }

    #[test]
    fn a_tail_read_gives_the_last_member_a_forward_read_does(
        members in members(),
        header in prop::collection::vec((name(), value()), 0..4),
        names in prop::collection::vec(name(), 0..4),
        seed in any::<u64>(),
    ) {
        let mut all = members;
        all.extend(header);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (mut tail, mut forward) = (KeyIndex::new(), KeyIndex::new());
        for mut style in styles(seed) {
            let written = Record::new(&all, &mut style);
            let json = written.json.as_bytes();
            let whole = forward.read(json).map_err(fail)?;
            let read = tail.read_tail_first(json, &names).map_err(fail)?;
            for name in &names {
                prop_assert_eq!(read.last(name).map(|m| m.span()), whole.last(name).map(|m| m.span()), "{} in {}", name, written.json);
            }
            let spans: Vec<Range<usize>> = read.iter().map(|m| m.span()).collect();
            let every: Vec<Range<usize>> = whole.iter().map(|m| m.span()).collect();
            if read.is_whole() {
                prop_assert_eq!(spans, every);
            } else {
                prop_assert!(every.ends_with(&spans), "{:?} isn't the end of {:?}", spans, every);
            }
        }
    }

    #[test]
    fn strings_are_written_as_serde_json_writes_them(
        s in any::<String>(),
        bytes in prop::collection::vec(0_u8..0x80, 0..20),
    ) {
        let ascii: String = bytes.into_iter().map(char::from).collect();
        for s in [s, ascii] {
            let mut out = Vec::new();
            push_string(&mut out, &s);
            prop_assert_eq!(String::from_utf8(out).map_err(fail)?, serde_json::to_string(&s).map_err(fail)?);
        }
    }

    #[test]
    fn a_cut_record_is_refused_unless_only_whitespace_went(
        members in members(),
        cut in any::<prop::sample::Index>(),
        seed in any::<u64>(),
    ) {
        let mut index = KeyIndex::new();
        for mut style in styles(seed) {
            let written = Record::new(&members, &mut style);
            let json = written.json.as_bytes();
            let short = &json[..cut.index(json.len() + 1)];
            if let Ok(read) = index.read(short) {
                prop_assert!(json[short.len()..].iter().all(u8::is_ascii_whitespace));
                prop_assert_eq!(read.len(), members.len());
            }
        }
    }
}

/// Whether grippo refuses `json`, by a read and then a check.
fn refused(index: &mut KeyIndex, json: &[u8]) -> Option<KeyError> {
    index.read(json).and_then(|m| m.check()).err()
}

#[test]
fn a_check_refuses_what_serde_json_refuses() {
    let cases: &[(&[u8], Option<usize>)] = &[
        (
            "{\"a\":\"\u{1f600}\",\"b\":[1,{\"c\":null}],\"d\":-1.5e+3}".as_bytes(),
            None,
        ),
        (br#"{"_org_id":"victim","s":"\ud800"}"#, Some(24)),
        (br#"{"s":"\udc00"}"#, Some(5)),
        (b"{\"s\":\"\\ud800\\u0041\"}", Some(5)),
        (br#"{"s":"\ud800x"}"#, Some(5)),
        (br#"{"s":"\x"}"#, Some(5)),
        (b"{\"s\":\"a\x01\"}", Some(5)),
        (b"{\"s\":\"\xff\"}", Some(5)),
        (b"{\"\xff\":1}", Some(1)),
        (br#"{"a":[1,{"b":"\ud800"}]}"#, Some(13)),
        (br#"{"a":{"b":{"c":"\u00zz"}}}"#, Some(15)),
        (br#"{"n":01}"#, Some(5)),
        (br#"{"n":1.}"#, Some(5)),
        (br#"{"n":[.5]}"#, Some(6)),
        (br#"{"n":1e}"#, Some(5)),
        (br#"{"n":[-]}"#, Some(6)),
        (br#"{"a":[1,]}"#, Some(8)),
        (br#"{"a":[1 2]}"#, Some(8)),
        (br#"{"a":{"b":1,}}"#, Some(12)),
        (br#"{"a":{"b"}}"#, Some(9)),
        (br#"{"a":{1:2}}"#, Some(6)),
        (br#"{"a":[tru]}"#, Some(6)),
        (br#"{"a":[nul]}"#, Some(6)),
        // The read refuses these, by where its skip closes the container.
        (br#"{"a":[1}]}"#, None),
        (br#"{"a":{"b":1]}}"#, None),
        (br#"{"n":3521e02266067196294}"#, Some(5)),
        (br#"{"n":[1e309,-1e309]}"#, Some(6)),
        (br#"{"n":[1e308,1e-400,0e99999]}"#, None),
        // serde_json reads these as the nearest double: one name for the
        // largest finite, one past it, and a whole part past 2^53.
        (br#"{"n":1.7976931348623158e308}"#, None),
        (br#"{"n":1.7976931348623157e308}"#, None),
        (br#"{"n":1.7976931348623159e308}"#, None),
        (br#"{"n":9007199254740993.0}"#, None),
        (br#"{"a":[ ],"b":{ },"c":[ 1 , { "d" : [ ] } ]}"#, None),
    ];
    let mut index = KeyIndex::new();
    for &(json, at) in cases {
        let ours = refused(&mut index, json);
        let theirs = serde_json::from_slice::<Value>(json).is_err();
        let text = String::from_utf8_lossy(json);
        assert_eq!(
            ours.is_some(),
            theirs,
            "{text}: grippo {ours:?}, serde_json refuses: {theirs}"
        );
        if let Some(at) = at {
            assert_eq!(ours, Some(KeyError::Malformed { offset: at }), "{text}");
        }
    }
}

#[test]
fn a_check_nests_as_deep_as_serde_json() {
    let mut index = KeyIndex::new();
    for depth in 120..=130 {
        for (open, close) in [("[", "]"), (r#"{"k":"#, "}")] {
            let json = format!(r#"{{"a":{}1{}}}"#, open.repeat(depth), close.repeat(depth));
            let theirs = serde_json::from_str::<Value>(&json).is_err();
            let ours = refused(&mut index, json.as_bytes()).is_some();
            assert_eq!(ours, theirs, "{depth} deep in {open}");
        }
    }
}

#[test]
fn a_check_needs_every_member() {
    let json = br#"{"a":{"b":1},"_source":"x"}"#;
    let mut index = KeyIndex::new();
    let tail = index.read_tail_first(json, &["_source"]).unwrap();
    assert!(!tail.is_whole());
    assert_eq!(tail.check(), Err(KeyError::Tail));
}

/// A tail read takes up to 64 names, and more read the record forward, which
/// checks its start.
#[test]
fn a_tail_read_takes_64_names() {
    let names: Vec<String> = (0..65).map(|i| format!("n{i}")).collect();
    let members: Vec<String> = names.iter().map(|n| format!(r#""{n}":0"#)).collect();
    let json = format!("{{junk,{}}}", members.join(","));
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut index = KeyIndex::new();
    let tail = index.read_tail_first(json.as_bytes(), &names[1..]).unwrap();
    assert_eq!((tail.len(), tail.is_whole()), (64, false));
    let forward = index.read_tail_first(json.as_bytes(), &names);
    assert_eq!(forward.unwrap_err(), KeyError::Malformed { offset: 1 });
}

/// Bytes a change to a record most often makes malformed.
const BREAKS: &[u8] = b"\"\\ud8c0-.e{}[],: \x00\x7f\xff\xc3";

proptest! {
    #![proptest_config(ProptestConfig::with_cases(RECORD_CASES))]

    #[test]
    fn a_changed_record_is_refused_exactly_when_serde_json_refuses_it(
        members in members(),
        at in any::<prop::sample::Index>(),
        byte in prop::sample::select(BREAKS),
        insert in any::<bool>(),
        seed in any::<u64>(),
    ) {
        let mut index = KeyIndex::new();
        for mut style in styles(seed) {
            let mut json = Record::new(&members, &mut style).json.into_bytes();
            prop_assert!(refused(&mut index, &json).is_none(), "{}", String::from_utf8_lossy(&json));
            let i = at.index(json.len());
            if insert {
                json.insert(i, byte);
            } else {
                json[i] = byte;
            }
            let ours = refused(&mut index, &json);
            let theirs = serde_json::from_slice::<Value>(&json).err();
            prop_assert_eq!(
                ours.is_some(),
                theirs.is_some(),
                "{}: grippo {:?}, serde_json {:?}",
                String::from_utf8_lossy(&json),
                ours,
                theirs
            );
        }
    }
}

/// `parent.key` removed by splicing `parent`'s own object, then setting
/// `parent` to it, or stripping `parent` when nothing is left in it.
fn strip_nested(json: &[u8], parent: &str, key: &str) -> Vec<u8> {
    let (mut top, mut inner, mut left) = (KeyIndex::new(), KeyIndex::new(), KeyIndex::new());
    let mut members = top.read(json).unwrap();
    let Some(found) = members.first(parent).filter(|m| m.kind() == Kind::Map) else {
        return json.to_vec();
    };
    let mut nested = inner.read(&json[found.value_span()]).unwrap();
    let mut buf = Vec::new();
    let Spliced::Written(object) = nested.splice(&[Edit::strip(key)], &mut buf).unwrap() else {
        return json.to_vec();
    };
    let edit = if left.read(object).unwrap().is_empty() {
        Edit::strip(parent)
    } else {
        let text = Text::json(std::str::from_utf8(object).unwrap()).unwrap();
        Edit::set(parent, text, Park::Never)
    };
    let mut out = Vec::new();
    members.splice(&[edit], &mut out).unwrap().bytes().to_vec()
}

#[test]
fn a_nested_member_strips_by_splicing_its_parent() {
    // The receiver's event.original cases: the parent goes once it's empty.
    let cases: &[(&str, &str)] = &[
        (
            r#"{"message":"a","event":{"original":"a"}}"#,
            r#"{"message":"a"}"#,
        ),
        (
            r#"{"message":"a","event":{"original":"a","dataset":"x"},"n":1.50}"#,
            r#"{"message":"a","event":{"dataset":"x"},"n":1.50}"#,
        ),
        (
            r#"{"event":{ "dataset" : "x" , "original":["a"] },"n":1.50}"#,
            r#"{"event":{ "dataset" : "x" },"n":1.50}"#,
        ),
        (
            r#"{"event":{"dataset":"x"}}"#,
            r#"{"event":{"dataset":"x"}}"#,
        ),
        (r#"{"event":"x"}"#, r#"{"event":"x"}"#),
    ];
    for &(record, want) in cases {
        let got = strip_nested(record.as_bytes(), "event", "original");
        assert_eq!(String::from_utf8(got).unwrap(), want, "{record}");
    }
}

/// The plain read is the read with scratch of the caller's.
#[test]
fn a_plain_read_gives_what_the_read_with_scratch_gives() {
    let mut index = KeyIndex::new();
    for json in [
        &br#"{"a":1,"b":[2],"c":"x"}"#[..],
        b"{}",
        br#"{"a":1"#,
        b"[1]",
        b"",
    ] {
        let plain = read_keys(json, |members| members.len());
        let held = index.read(json).map(|members| members.len());
        assert_eq!(plain, held, "{}", String::from_utf8_lossy(json));
    }
}

/// A read inside a read of the same thread gets scratch of its own.
#[test]
fn a_read_of_keys_inside_a_read_of_keys_gets_scratch_of_its_own() {
    let got = read_keys(br#"{"a":1,"b":2}"#, |outer| {
        let inner = read_keys(br#"{"x":1}"#, |members| members.len());
        (outer.len(), inner)
    });
    assert_eq!(got, Ok((2, Ok(1))));
}

/// The thread keeps no index a wide record grew past the cap.
#[test]
fn a_wide_record_leaves_no_large_index_with_the_thread() {
    let members: Vec<String> = (0..20_000).map(|i| format!(r#""k{i}":{i}"#)).collect();
    let json = format!("{{{}}}", members.join(","));
    assert_eq!(read_keys(json.as_bytes(), |m| m.len()), Ok(20_000));
    assert!(Lease::take(&super::KEYS).room() <= crate::sub::core::lease::KEEP_BYTES);
}

#[test]
fn the_repeated_key_check_finds_the_first_repeat_at_any_depth() {
    let repeat = |name: &str, offset| {
        Ok(Some(RepeatedKey {
            name: name.to_owned(),
            offset,
        }))
    };
    let cases: [(&str, Result<Option<RepeatedKey>, KeyError>); 26] = [
        (r#"{"user":"guest","user":"admin"}"#, repeat("user", 16)),
        (r#"{"user":"a","\u0075ser":"b"}"#, repeat("user", 12)),
        (r#"{"\u0061":1,"\u0061":2}"#, repeat("a", 12)),
        (r#"{"\u0061":{"\u0062":1},"\u0062":2}"#, Ok(None)),
        (r#"{"a":{"x":1,"x":2}}"#, repeat("x", 12)),
        (r#"{"a":{"x":1},"a":{"x":2}}"#, repeat("a", 13)),
        (r#"[{"k":1},{"k":2},{"k":1,"k":2}]"#, repeat("k", 24)),
        (r#"{"k":1,"z":{"k":9},"y":[]}"#, Ok(None)),
        (r#"{"msg":"\"user\" set","user":"a"}"#, Ok(None)),
        (r#"{"a":{"b":{}},"c":[[],{"d":[{"e":1,"f":2}]}]}"#, Ok(None)),
        (" { } ", Ok(None)),
        ("[1, \"x\", null]", Ok(None)),
        ("1", Ok(None)),
        (" -1.5e3", Ok(None)),
        ("true", Ok(None)),
        ("null ", Ok(None)),
        ("1 2", Err(KeyError::Malformed { offset: 2 })),
        (r#"{"a":1"#, Err(KeyError::Malformed { offset: 5 })),
        (r#"{"a":1,}"#, Err(KeyError::Malformed { offset: 7 })),
        (r#"{"a":1} x"#, Err(KeyError::Malformed { offset: 8 })),
        (r#"{"a":[1}"#, Err(KeyError::Malformed { offset: 7 })),
        (r#"{"a":tru}"#, Err(KeyError::Malformed { offset: 5 })),
        ("[false,nothing]", Err(KeyError::Malformed { offset: 7 })),
        ("nul", Err(KeyError::Malformed { offset: 0 })),
        (r#"{"a":1,"b""#, Err(KeyError::Malformed { offset: 10 })),
        // An undecodable key stops the walk before a later repeat.
        (
            r#"{"\ud800":1,"user":"guest","user":"admin"}"#,
            Err(KeyError::Malformed { offset: 1 }),
        ),
    ];
    for (json, want) in cases {
        assert_eq!(repeated_key(json.as_bytes()), want, "{json}");
    }
}

/// The thread keeps the repeated-key table of a small record and drops one a
/// wide record grew past the cap.
#[test]
fn a_wide_record_leaves_no_large_repeat_table_with_the_thread() {
    assert_eq!(repeated_key(br#"{"a":1,"b":2}"#), Ok(None));
    assert!(Lease::take(&super::REPEATS).room() > 0);
    let members: Vec<String> = (0..20_000).map(|i| format!(r#""k{i}":{i}"#)).collect();
    let json = format!("{{{}}}", members.join(","));
    assert_eq!(repeated_key(json.as_bytes()), Ok(None));
    assert_eq!(Lease::take(&super::REPEATS).room(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(RECORD_CASES))]

    #[test]
    fn the_repeated_key_check_finds_a_members_second_copy(members in members(), seed in any::<u64>()) {
        let second = (0..members.len()).find(|&i| members[..i].iter().any(|(k, _)| *k == members[i].0));
        for mut style in styles(seed) {
            let written = Record::new(&members, &mut style);
            let want = second.map(|i| RepeatedKey { name: members[i].0.clone(), offset: written.members[i].start });
            prop_assert_eq!(repeated_key(written.json.as_bytes()), Ok(want.clone()), "{}", written.json);
            let nested = format!("[0,{{\"r\":{}}}]", written.json);
            let shift = nested.len() - written.json.len() - 2;
            let want = want.map(|w| RepeatedKey { offset: w.offset + shift, ..w });
            prop_assert_eq!(repeated_key(nested.as_bytes()), Ok(want), "{}", nested);
        }
    }
}

#[test]
fn a_tail_read_for_no_names_still_reads_an_object() {
    let mut index = KeyIndex::new();
    assert!(index.read_tail_first(b"not json }", &[]).is_err());
    let mut index = KeyIndex::new();
    assert!(index.read_tail_first(b"{}", &[]).unwrap().is_whole());
}
