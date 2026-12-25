// Project:   grippo
// File:      crates/grippo/src/sub/record/record/tests.rs
// Purpose:   Tests for reading records by field path
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use crate::sub::core::Value;

use super::{Json, Kind, Line, Miss, PlainLiteral, ReadPlan, Record};
use crate::sub::record::json::Slots;

/// A path read in full: its value and its text, or the miss. Its kind and
/// its scalar read agree with the value.
fn read<'a, R: Record<'a>>(record: R, path: &str) -> Result<(Value<'a>, Cow<'a, str>), Miss> {
    let keys: Vec<&str> = path.split('/').collect();
    let at = record.find(&keys)?;
    let value = record.value(at)?;
    assert_eq!(record.kind(at), Ok(value.kind()), "{path}");
    let container = matches!(value.kind(), Kind::List | Kind::Map);
    assert_eq!(
        record.scalar(at),
        Ok((!container).then(|| value.clone())),
        "{path}"
    );
    Ok((value, record.text(at)?))
}

const fn string(s: &str) -> Value<'_> {
    Value::Str(Cow::Borrowed(s))
}

const fn list(text: &str) -> Value<'_> {
    Value::List(Cow::Borrowed(text))
}

const fn map(text: &str) -> Value<'_> {
    Value::Map(Cow::Borrowed(text))
}

#[test]
fn json_reads_each_type_and_names_each_miss() {
    let json = Json::new(
        br#" {"s":"a\"b","n":-3,"u":18446744073709551615,"d":1.50,"t":true,"z":null,
             "l":[1,2],"m":{"k":{"x":"v"}}}"#,
    );
    let cases: &[(&str, Result<(Value<'_>, &str), Miss>)] = &[
        ("s", Ok((Value::Str("a\"b".into()), "a\"b"))),
        ("n", Ok((Value::Int(-3), "-3"))),
        ("u", Ok((Value::UInt(u64::MAX), "18446744073709551615"))),
        ("d", Ok((Value::Float(1.5), "1.50"))),
        ("t", Ok((Value::Bool(true), "true"))),
        ("z", Ok((Value::Null, "null"))),
        ("l", Ok((list("[1,2]"), "[1,2]"))),
        ("m/k/x", Ok((string("v"), "v"))),
        ("m/k", Ok((map(r#"{"x":"v"}"#), r#"{"x":"v"}"#))),
        ("nope", Err(Miss::MissingRoot)),
        ("m/nope", Err(Miss::MissingField)),
        ("m/k/nope/deeper", Err(Miss::MissingField)),
        ("s/x", Err(Miss::WrongParentType)),
        ("l/0", Err(Miss::WrongParentType)),
        ("", Err(Miss::MissingRoot)),
    ];
    for (path, want) in cases {
        let got = read(json, path);
        let want = want.clone().map(|(t, text)| (t, Cow::Borrowed(text)));
        assert_eq!(got, want, "{path}");
    }
    for bytes in [&b"[1]"[..], &b""[..], &br#""x""#[..], &b"  7"[..]] {
        assert_eq!(
            Json::new(bytes).find(&["a"]),
            Err(Miss::MissingRoot),
            "{bytes:?}"
        );
    }
    for bytes in [&br#"{"bad":}"#[..], &br#"{"bad":"\x"}"#[..]] {
        assert_eq!(
            read(Json::new(bytes), "bad"),
            Err(Miss::Malformed),
            "{bytes:?}"
        );
    }
    // A root key quoted nowhere in a record with no `\u` is missing unread,
    // broken record or not. Anything else is read.
    let unread: &[(&[u8], &str, Result<(), Miss>)] = &[
        (br#"{"a":}"#, "b", Err(Miss::MissingRoot)),
        (br#"{"a":"b"}"#, "b", Err(Miss::MissingRoot)),
        (br#"{"a":"b":}"#, "b", Err(Miss::Malformed)),
        (br#"{"a":"\u0041",}"#, "b", Err(Miss::Malformed)),
        (br#"{"\u0062":1}"#, "b", Ok(())),
        (br#"{"b":1}"#, "b", Ok(())),
        (br#"{"a\/b":1}"#, "a/b", Ok(())),
        (br#"{"a\"b":1}"#, "a\"b", Ok(())),
        (br#"{"":1}"#, "", Ok(())),
        (br#"{"x":1}"#, "", Err(Miss::MissingRoot)),
    ];
    for (bytes, key, want) in unread {
        let got = Json::new(bytes).find(&[key]).map(|_| ());
        assert_eq!(got, *want, "{key} in {}", String::from_utf8_lossy(bytes));
    }
    // Form feed isn't JSON whitespace, so a record that opens with one is no object.
    let form_feed = Json::new(b"\x0c{\"b\":1}").find(&["b"]).map(|_| ());
    assert_eq!(form_feed, Err(Miss::MissingRoot));
    let m = json.find(&["m"]).expect("m is there");
    let x = json.find_below(m, &["k", "x"]).expect("below m");
    assert_eq!(json.value(x), Ok(string("v")));
    assert_eq!(json.find_below(m, &[] as &[&str]), Ok(m));
    // A list or an object is the record's own text, borrowed.
    assert!(matches!(json.value(m), Ok(Value::Map(Cow::Borrowed(_)))));
}

/// What `Json::find_all_with` gives for each of `paths` on `bytes`, by position.
fn find_all(bytes: &[u8], paths: &[&[&str]]) -> Vec<Result<String, Miss>> {
    let owned: Vec<Vec<String>> = paths
        .iter()
        .map(|keys| keys.iter().map(|k| (*k).to_owned()).collect())
        .collect();
    let keys: Vec<&[String]> = owned.iter().map(Vec::as_slice).collect();
    let plan = ReadPlan::new(&keys);
    let mut got: Vec<Option<Result<String, Miss>>> = vec![None; paths.len()];
    Json::new(bytes).find_all_with(&plan, &mut Slots::new(), |i, read| {
        assert!(got[i].is_none(), "slot {i} given twice");
        got[i] = Some(read.map(str::to_owned));
    });
    got.into_iter()
        .enumerate()
        .map(|(i, read)| read.unwrap_or_else(|| panic!("slot {i} never given")))
        .collect()
}

#[test]
fn find_all_keeps_each_slot_when_a_path_has_no_keys() {
    let record = br#"{"a":1,"b":"x"}"#;
    let none: &[&str] = &[];
    let cases: &[(&[&[&str]], &[Result<&str, Miss>])] = &[
        (&[none], &[Err(Miss::MissingRoot)]),
        (&[none, &["a"]], &[Err(Miss::MissingRoot), Ok("1")]),
        (
            &[&["a"], none, &["b"]],
            &[Ok("1"), Err(Miss::MissingRoot), Ok(r#""x""#)],
        ),
        (
            &[none, none, &["b"]],
            &[Err(Miss::MissingRoot), Err(Miss::MissingRoot), Ok(r#""x""#)],
        ),
        (
            &[none, &["z"]],
            &[Err(Miss::MissingRoot), Err(Miss::MissingRoot)],
        ),
    ];
    for (paths, want) in cases {
        let want: Vec<Result<String, Miss>> = want.iter().map(|r| r.map(str::to_owned)).collect();
        assert_eq!(find_all(record, paths), want, "{paths:?}");
        let alone: Vec<_> = paths
            .iter()
            .map(|path| find_all(record, &[*path]).remove(0))
            .collect();
        assert_eq!(alone, want, "{paths:?} one at a time");
    }
}

#[test]
fn find_all_reads_a_number_or_literal_at_the_end_of_the_input_as_malformed() {
    let one: &[&[&str]] = &[&["a"]];
    let two: &[&[&str]] = &[&["a"], &["b"]];
    let cut: &[&[u8]] = &[
        br#"{"a":12"#,
        br#"{"a":-3"#,
        br#"{"a":1.5e3"#,
        br#"{"a":true"#,
        br#"{"a":false"#,
        br#"{"a":null"#,
        br#"{"x":1,"a":12"#,
    ];
    for bytes in cut {
        let text = String::from_utf8_lossy(bytes);
        assert_eq!(find_all(bytes, one), [Err(Miss::Malformed)], "{text}");
        assert_eq!(
            find_all(bytes, two),
            [Err(Miss::Malformed), Err(Miss::MissingRoot)],
            "{text}"
        );
        assert_eq!(
            Json::new(bytes).find(&["a"]),
            Err(Miss::Malformed),
            "{text}"
        );
    }
    // A byte that ends the value, or a string that closes, is a whole read.
    let whole: &[(&[u8], &str)] = &[
        (br#"{"a":12}"#, "12"),
        (br#"{"a":12 "#, "12"),
        (br#"{"a":12,"#, "12"),
        (br#"{"a":true}"#, "true"),
        (br#"{"a":"x""#, r#""x""#),
        (br#"{"x":1,"a":12}"#, "12"),
    ];
    for (bytes, want) in whole {
        let text = String::from_utf8_lossy(bytes);
        assert_eq!(find_all(bytes, one), [Ok((*want).to_owned())], "{text}");
        assert_eq!(
            find_all(bytes, two),
            [Ok((*want).to_owned()), Err(Miss::MissingRoot)],
            "{text}"
        );
        assert_eq!(Json::new(bytes).find(&["a"]), Ok(*want), "{text}");
    }
}

/// A list's or object's text is the record's own fragment, and its value is
/// that text once it checks as JSON.
#[test]
fn a_container_is_a_value_only_once_its_text_is_json() {
    let json = Json::new(br#"{"d":[1,2],"e":{"f":[true]}}"#);
    let keys: Vec<Vec<String>> = ["d", "e"]
        .iter()
        .map(|key| vec![(*key).to_owned()])
        .collect();
    let plan = ReadPlan::new(&keys.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let mut found = Vec::new();
    json.find_all_with(&plan, &mut Slots::new(), |_, read| {
        found.push(read.unwrap());
    });
    assert_eq!(json.value(found[0]), Ok(list("[1,2]")));
    assert_eq!(json.value(found[1]), Ok(map(r#"{"f":[true]}"#)));
    // The text a reader hands over for a container with a fault in it is the
    // record's own, and it isn't a value.
    for raw in ["[1,]", r#"{"c":1,}"#] {
        assert_eq!(json.text(raw), Ok(Cow::Borrowed(raw)), "{raw}");
        assert_eq!(json.value(raw), Err(Miss::Malformed), "{raw}");
        assert_eq!(json.value_exact(raw), Err(Miss::Malformed), "{raw}");
    }
}

/// A walk that starts another walk, on the thread's own buffers, gives each
/// the nodes it would alone.
#[test]
fn a_walk_inside_a_walk_gets_buffers_of_its_own() {
    use super::Walk;

    let outer = br#"{"a":{"b":1},"c":[2,3]}"#;
    let inner = br#"{"x":{"y":[1]}}"#;
    let count = |bytes: &[u8]| {
        let mut n = 0;
        Json::new(bytes).walk(|_| n += 1).unwrap();
        n
    };
    let (n, m) = (count(outer), count(inner));
    let mut seen = 0;
    Json::new(outer).walk(|_| seen += count(inner)).unwrap();
    assert_eq!(seen, n * m);
}

/// A walk of a record of one's own builds its nodes with `Node::new`.
#[test]
fn a_node_is_built_from_what_a_walk_knows() {
    use super::Node;
    let node = Node::new(2, Some("k".into()), Kind::Str, 7_usize);
    assert_eq!(
        (node.depth, node.key.as_deref(), node.kind, node.at),
        (2, Some("k"), Kind::Str, 7)
    );
    assert!(!node.key_is_value());
    assert!(node.keyed_by_value().key_is_value());
}

#[test]
fn a_line_is_one_string_field() {
    let line = Line::new(b"link up on port 3");
    let named = Line::named(b"x", "raw");
    let cases: &[(Line<'_>, &str, Result<(Value<'_>, &str), Miss>)] = &[
        (
            line,
            "message",
            Ok((string("link up on port 3"), "link up on port 3")),
        ),
        (line, "msg", Err(Miss::MissingRoot)),
        (line, "message/x", Err(Miss::WrongParentType)),
        (line, "", Err(Miss::MissingRoot)),
        (named, "raw", Ok((string("x"), "x"))),
        (named, "message", Err(Miss::MissingRoot)),
        (Line::new(b"\xff"), "message", Err(Miss::Malformed)),
        (Line::new(b""), "message", Ok((string(""), ""))),
    ];
    for (record, path, want) in cases {
        let want = want.clone().map(|(t, text)| (t, Cow::Borrowed(text)));
        assert_eq!(read(*record, path), want, "{path}");
    }
}

#[cfg(feature = "parse")]
#[test]
fn fields_read_as_a_nested_record_by_dotted_name() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut fields = Fields::new();
    let rows: &[(&str, &[u8], Hint)] = &[
        ("host", b"fw01", Hint::Text),
        ("syslog.pri", b"134", Hint::Int),
        ("syslog.big", b"18446744073709551615", Hint::Int),
        ("syslog.ratio", b"0.5", Hint::Float),
        ("syslog.ok", b"true", Hint::Bool),
        ("syslog.odd", b"yes", Hint::Bool),
        ("syslog.port", b"n/a", Hint::Int),
        ("cef.src", b"10.0.0.1", Hint::Ip),
        ("cef.ext", br#"{"a":{"b":7},"s":"q\"x"}"#, Hint::Json),
        ("tag", b"a", Hint::Text),
        ("tag", b"b", Hint::Text),
        ("bad", b"\xff", Hint::Text),
        ("a.b.c", b"deep", Hint::Text),
        ("a.b.d", b"1", Hint::Int),
        (r#"["a.b"]"#, b"one key", Hint::Text),
        (r#"labels["app.kind"]"#, b"web", Hint::Text),
        (r#"labels["x.y"].z"#, b"2", Hint::Int),
        ("labels[0]", b"plain", Hint::Text),
        ("near", br#"{"b":{"c":"outer"},"d":1}"#, Hint::Json),
        ("near.b", br#"{"c":"inner"}"#, Hint::Json),
        ("top", b"text", Hint::Text),
        ("top.b", br#"{"c":{"d":"inner"}}"#, Hint::Json),
        ("top.b.c", b"text", Hint::Text),
    ];
    for (name, bytes, hint) in rows {
        fields.field(name, FieldValue::borrowed(bytes, *hint));
    }
    let record = &fields;
    let labels = r#"{"app.kind":"web","x.y":{"z":2}}"#;
    let cases: &[(&str, Result<(Value<'_>, &str), Miss>)] = &[
        ("a.b", Ok((string("one key"), "one key"))),
        ("labels/app.kind", Ok((string("web"), "web"))),
        ("labels/x.y/z", Ok((Value::Int(2), "2"))),
        ("labels", Ok((map(labels), labels))),
        ("labels[0]", Ok((string("plain"), "plain"))),
        ("labels/app", Err(Miss::MissingField)),
        ("labels/x/y", Err(Miss::MissingField)),
        ("a.b/c", Err(Miss::WrongParentType)),
        ("host", Ok((string("fw01"), "fw01"))),
        ("syslog/pri", Ok((Value::Int(134), "134"))),
        (
            "syslog/big",
            Ok((Value::UInt(u64::MAX), "18446744073709551615")),
        ),
        ("syslog/ratio", Ok((Value::Float(0.5), "0.5"))),
        ("syslog/ok", Ok((Value::Bool(true), "true"))),
        ("syslog/odd", Ok((string("yes"), "yes"))),
        ("syslog/port", Ok((string("n/a"), "n/a"))),
        ("cef/src", Ok((string("10.0.0.1"), "10.0.0.1"))),
        ("cef/ext/a/b", Ok((Value::Int(7), "7"))),
        ("cef/ext/s", Ok((Value::Str("q\"x".into()), "q\"x"))),
        ("cef/ext/a", Ok((map(r#"{"b":7}"#), r#"{"b":7}"#))),
        ("tag", Ok((list(r#"["a","b"]"#), r#"["a","b"]"#))),
        (
            "a",
            Ok((
                map(r#"{"b":{"c":"deep","d":1}}"#),
                r#"{"b":{"c":"deep","d":1}}"#,
            )),
        ),
        ("a/b/c", Ok((string("deep"), "deep"))),
        ("nope", Err(Miss::MissingRoot)),
        ("syslog/nope", Err(Miss::MissingField)),
        ("a/b/nope", Err(Miss::MissingField)),
        ("cef/ext/nope", Err(Miss::MissingField)),
        // The nearest JSON above, past a nearer or a further field that isn't.
        ("near/b/c", Ok((string("inner"), "inner"))),
        ("near/d", Ok((Value::Int(1), "1"))),
        ("near/b/d", Err(Miss::MissingField)),
        ("top/b/c", Ok((string("text"), "text"))),
        ("top/b/d", Err(Miss::MissingField)),
        ("top/b/c/d", Ok((string("inner"), "inner"))),
        ("host/x", Err(Miss::WrongParentType)),
        ("tag/x", Err(Miss::WrongParentType)),
        ("cef/ext/a/b/c", Err(Miss::WrongParentType)),
        ("syslog.pri", Err(Miss::MissingRoot)),
        ("bad", Err(Miss::Malformed)),
        ("", Err(Miss::MissingRoot)),
    ];
    for (path, want) in cases {
        let want = want.clone().map(|(t, text)| (t, Cow::Borrowed(text)));
        assert_eq!(read(record, path), want, "{path}");
    }
    // A key holding a dot is one key, which no name split at its dots matches.
    assert_eq!(record.find(&["a", "b.c"]), Err(Miss::MissingField));
    let a = record.find(&["a"]).expect("a is there");
    let b = record.find_below(a, &["b"]).expect("a.b is there");
    let d = record.find_below(b, &["d"]).expect("a.b.d is there");
    assert_eq!(record.value(d), Ok(Value::Int(1)));
    assert_eq!(record.find_below(b, &["nope"]), Err(Miss::MissingField));
    assert_eq!((&Fields::new()).find(&["x"]).err(), Some(Miss::MissingRoot));
}

/// Two spellings of one key, `a` and `["a"]`, are one name, so an object, a
/// list and a walk see every field written under either.
#[cfg(feature = "parse")]
#[test]
fn two_spellings_of_a_key_are_one_name() {
    use super::Walk;
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    fn build<'a>(rows: &[(&str, &'a [u8])]) -> Fields<'a> {
        let mut fields = Fields::new();
        for (name, bytes) in rows {
            fields.field(name, FieldValue::borrowed(bytes, Hint::Text));
        }
        fields
    }
    let keys = |fields: &Fields<'_>| {
        let mut seen = Vec::new();
        fields
            .walk(|n| seen.push((n.depth, n.key.map(Cow::into_owned))))
            .expect("walks");
        seen
    };
    let key = |depth, k: &str| (depth, Some(k.to_owned()));

    let object = build(&[("a.x", b"1"), (r#"["a"].y"#, b"2")]);
    let record = &object;
    let a = record.find(&["a"]).expect("a is there");
    assert_eq!(record.kind(a), Ok(Kind::Map));
    assert_eq!(record.text(a).unwrap(), r#"{"x":"1","y":"2"}"#);
    let y = record.find_below(a, &["y"]).expect("a.y is there");
    assert_eq!(record.value(y), Ok(string("2")));
    assert_eq!(keys(&object), [key(0, "a"), key(1, "x"), key(1, "y")]);

    let flipped = build(&[(r#"["a"].y"#, b"2"), ("a.x", b"1")]);
    let a = (&flipped).find(&["a"]).expect("a is there");
    assert_eq!((&flipped).text(a).unwrap(), r#"{"y":"2","x":"1"}"#);

    let list_of = build(&[("a", b"1"), (r#"["a"]"#, b"2"), ("a", b"3")]);
    let a = (&list_of).find(&["a"]).expect("a is there");
    assert_eq!((&list_of).kind(a), Ok(Kind::List));
    assert_eq!((&list_of).text(a).unwrap(), r#"["1","2","3"]"#);
    assert_eq!(keys(&list_of).len(), 4);

    // A name quoted where it needs no quotes, the one place the spellings
    // differ, doesn't split a prefix a long level searches by name.
    let rows: Vec<(String, &[u8])> = (0..100)
        .map(|i| (format!("p.k{i}"), &b"v"[..]))
        .chain([(r#"["p"].last"#.to_owned(), &b"w"[..])])
        .collect();
    let long = build(
        &rows
            .iter()
            .map(|(n, b)| (n.as_str(), *b))
            .collect::<Vec<_>>(),
    );
    let p = (&long).find(&["p"]).expect("p is there");
    let last = (&long).find_below(p, &["last"]).expect("p.last is there");
    assert_eq!((&long).value(last), Ok(string("w")));
    assert!((&long).text(p).unwrap().ends_with(r#""last":"w"}"#));
}

/// A lookup in steps reads what one lookup of the whole path reads, wherever
/// a field and fields below its name coexist.
#[cfg(feature = "parse")]
#[test]
fn a_lookup_in_steps_reads_what_one_lookup_reads() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let sets: &[&[(&str, &[u8], Hint)]] = &[
        &[("a", b"top", Hint::Text), ("a.b", b"below", Hint::Text)],
        &[
            ("a", b"top", Hint::Text),
            ("a", b"again", Hint::Text),
            ("a.b", b"below", Hint::Text),
        ],
        &[
            ("a", br#"{"b":1,"c":{"d":2}}"#, Hint::Json),
            ("a.b", b"x", Hint::Text),
        ],
        &[("a", br#"{"b":{"c":3}}"#, Hint::Json)],
        &[
            ("a.b", br#"{"c":{"d":4}}"#, Hint::Json),
            ("a.b.e", b"y", Hint::Text),
        ],
        &[
            ("a.b.c", b"deep", Hint::Text),
            ("a.b", b"mid", Hint::Text),
            ("a", b"top", Hint::Text),
        ],
        &[("a", b"top", Hint::Text), ("a.b.c", b"deep", Hint::Text)],
        &[("x", b"1", Hint::Int)],
    ];
    let names = ["a", "b", "c", "d", "e", "x"];
    let mut paths: Vec<Vec<&str>> = names.iter().map(|k| vec![*k]).collect();
    for one in names {
        for two in names {
            paths.push(vec![one, two]);
            for three in names {
                paths.push(vec![one, two, three]);
            }
        }
    }
    for rows in sets {
        let mut fields = Fields::new();
        for (name, bytes, hint) in *rows {
            fields.field(name, FieldValue::borrowed(bytes, *hint));
        }
        let record = &fields;
        for path in &paths {
            let whole = record.find(path).and_then(|at| record.text(at));
            for split in 1..path.len() {
                let stepped = record
                    .find(&path[..split])
                    .and_then(|at| record.find_below(at, &path[split..]))
                    .and_then(|at| record.text(at));
                assert_eq!(stepped, whole, "{path:?} split at {split} over {rows:?}");
            }
        }
    }
}

/// `value` and `value_exact` of the value at `path`. The exact reading's kind
/// is the source's, but for a number it keeps as its text.
fn both_readings<'a, R: Record<'a>>(
    record: R,
    path: &str,
) -> (Result<Value<'a>, Miss>, Result<Value<'a>, Miss>) {
    let keys: Vec<&str> = path.split('/').collect();
    let at = record.find(&keys).expect("the path is there");
    let exact = record.value_exact(at);
    if let Ok(exact) = &exact {
        let kept = exact.kind() == Kind::Str && record.kind(at) == Ok(Kind::Number);
        assert!(kept || record.kind(at) == Ok(exact.kind()), "{path}");
    }
    (record.value(at), exact)
}

#[test]
fn json_rounds_a_wide_integer_under_value_and_keeps_its_text_under_value_exact() {
    let json = Json::new(
        br#"{"i":-9223372036854775808,"u":18446744073709551615,"past":18446744073709551616,
            "low":-9223372036854775809,"f":1.50,"huge":1e999,"s":"18446744073709551616",
            "t":true,"z":null,"l":[1]}"#,
    );
    let wide = 18_446_744_073_709_551_616.0;
    let cases: &[(&str, Value<'_>, Value<'_>)] = &[
        ("i", Value::Int(i64::MIN), Value::Int(i64::MIN)),
        ("u", Value::UInt(u64::MAX), Value::UInt(u64::MAX)),
        ("past", Value::Float(wide), string("18446744073709551616")),
        (
            "low",
            Value::Float(-9_223_372_036_854_775_808.0),
            string("-9223372036854775809"),
        ),
        ("f", Value::Float(1.5), Value::Float(1.5)),
        (
            "s",
            string("18446744073709551616"),
            string("18446744073709551616"),
        ),
        ("t", Value::Bool(true), Value::Bool(true)),
        ("z", Value::Null, Value::Null),
        ("l", list("[1]"), list("[1]")),
    ];
    for (path, cel, exact) in cases {
        assert_eq!(
            both_readings(json, path),
            (Ok(cel.clone()), Ok(exact.clone())),
            "{path}"
        );
    }
    // A double past f64 isn't a number cel's JSON reader takes, and its text is kept.
    assert_eq!(
        both_readings(json, "huge"),
        (Err(Miss::Malformed), Ok(string("1e999")))
    );
}

#[test]
fn a_source_with_no_numbers_has_one_reading() {
    let line = Line::new(b"18446744073709551616");
    let (cel, exact) = both_readings(line, "message");
    assert_eq!(cel, Ok(string("18446744073709551616")));
    assert_eq!(cel, exact);
}

#[cfg(feature = "parse")]
#[test]
fn a_field_reads_under_its_hint_for_value_exact_and_by_spelling_for_value() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut fields = Fields::new();
    let rows: &[(&str, &[u8], Hint)] = &[
        ("past", b"18446744073709551616", Hint::Int),
        ("u", b"18446744073709551615", Hint::Int),
        ("spelled", b"1e5", Hint::Int),
        ("whole", b"3", Hint::Float),
        ("fraction", b"0.5", Hint::Float),
        ("inf", b"inf", Hint::Float),
        ("text", b"007", Hint::Text),
        ("json", b"18446744073709551616", Hint::Json),
        ("doc", br#"{"n":18446744073709551616}"#, Hint::Json),
    ];
    for (name, bytes, hint) in rows {
        fields.field(name, FieldValue::borrowed(bytes, *hint));
    }
    let record = &fields;
    let wide = 18_446_744_073_709_551_616.0;
    let cases: &[(&str, Value<'_>, Value<'_>)] = &[
        ("past", Value::Float(wide), string("18446744073709551616")),
        ("u", Value::UInt(u64::MAX), Value::UInt(u64::MAX)),
        ("spelled", Value::Float(100_000.0), string("1e5")),
        ("whole", Value::Int(3), Value::Float(3.0)),
        ("fraction", Value::Float(0.5), Value::Float(0.5)),
        ("inf", string("inf"), string("inf")),
        ("text", string("007"), string("007")),
        ("json", Value::Float(wide), string("18446744073709551616")),
        ("doc/n", Value::Float(wide), string("18446744073709551616")),
        (
            "doc",
            map(r#"{"n":18446744073709551616}"#),
            map(r#"{"n":18446744073709551616}"#),
        ),
    ];
    for (path, cel, exact) in cases {
        assert_eq!(
            both_readings(record, path),
            (Ok(cel.clone()), Ok(exact.clone())),
            "{path}"
        );
    }
}

#[cfg(feature = "parse")]
#[test]
fn an_objects_text_keeps_every_digit_of_an_int_field() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let rows: &[(&[u8], Hint, &str)] = &[
        (b"18446744073709551615", Hint::Int, "18446744073709551615"),
        (b"18446744073709551616", Hint::Int, "18446744073709551616"),
        (
            b"+000018446744073709551617",
            Hint::Int,
            "18446744073709551617",
        ),
        (b"-9223372036854775808", Hint::Int, "-9223372036854775808"),
        (b"-9223372036854775809", Hint::Int, "-9223372036854775809"),
        (b"-0", Hint::Int, "0"),
        (b"007", Hint::Int, "7"),
        (
            b"99999999999999999999999999999999999999999",
            Hint::Int,
            "99999999999999999999999999999999999999999",
        ),
        // A float field is a float, and a wide integer isn't one.
        (
            b"18446744073709551616",
            Hint::Float,
            "1.8446744073709552e+19",
        ),
        (b"1.50", Hint::Float, "1.5"),
    ];
    for (bytes, hint, want) in rows {
        let mut fields = Fields::new();
        fields.field("a.b", FieldValue::borrowed(bytes, *hint));
        let record = &fields;
        let at = record.find(&["a"]).expect("a is there");
        assert_eq!(
            record.text(at).as_deref(),
            Ok(format!(r#"{{"b":{want}}}"#).as_str()),
            "{}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[cfg(feature = "parse")]
#[test]
fn a_name_is_read_before_longer_names_below_it() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut fields = Fields::new();
    fields.field("a.b", FieldValue::borrowed(b"below", Hint::Text));
    fields.field("a", FieldValue::borrowed(b"top", Hint::Text));
    let record = &fields;
    assert_eq!(read(record, "a").map(|(t, _)| t), Ok(string("top")));
    assert_eq!(read(record, "a/b").map(|(t, _)| t), Ok(string("below")));
}

/// Every node a walk gives: depth, key, kind and the value's text, or the miss.
fn walked<'a, R: super::Walk<'a>>(
    record: R,
) -> Result<Vec<(usize, Option<String>, super::Kind, String)>, Miss> {
    let mut nodes = Vec::new();
    record.walk(|n| nodes.push(n))?;
    nodes
        .into_iter()
        .map(|n| {
            let text = String::from_utf8_lossy(&record.bytes(n.at)?).into_owned();
            Ok((n.depth, n.key.map(Cow::into_owned), n.kind, text))
        })
        .collect()
}

#[test]
fn a_json_walk_gives_every_value_in_document_order() {
    use super::Kind::{Bool, List, Map, Null, Number, Str};

    let node = |depth, key: Option<&str>, kind, text: &str| {
        (depth, key.map(str::to_owned), kind, text.to_owned())
    };
    let cases: &[(&[u8], Vec<_>)] = &[
        (
            br#" {"a":-1.5e3,"b":{"c":"x\"y","d":[true,null]},"e":[],"fg":{}} "#,
            vec![
                node(0, Some("a"), Number, "-1.5e3"),
                node(0, Some("b"), Map, r#"{"c":"x\"y","d":[true,null]}"#),
                node(1, Some("c"), Str, "x\"y"),
                node(1, Some("d"), List, "[true,null]"),
                node(2, None, Bool, "true"),
                node(2, None, Null, "null"),
                node(0, Some("e"), List, "[]"),
                node(0, Some("fg"), Map, "{}"),
            ],
        ),
        (
            br#"[1, {"k" : 0}]"#,
            vec![
                node(0, None, List, r#"[1, {"k" : 0}]"#),
                node(1, None, Number, "1"),
                node(1, None, Map, r#"{"k" : 0}"#),
                node(2, Some("k"), Number, "0"),
            ],
        ),
        (b"\t7\n", vec![node(0, None, Number, "7")]),
        (br#""s""#, vec![node(0, None, Str, "s")]),
        (b"{}", vec![]),
    ];
    for (bytes, want) in cases {
        assert_eq!(walked(Json::new(bytes)).as_ref(), Ok(want), "{bytes:?}");
    }
    let malformed: &[&[u8]] = &[
        b"",
        b"   ",
        br#"{"a":}"#,
        br#"{"a":1,}"#,
        b"[1,]",
        b"[,1]",
        b"[1 2]",
        br#"{"a" 1}"#,
        b"{1:2}",
        br#"{"a":1}}"#,
        br#"{"a":1} x"#,
        b"[",
        b"01",
        b"1.",
        b"1e",
        b"-",
        b"+1",
        b"tru",
        b"nul",
        br#""\x""#,
        br#""\u12""#,
        b"\"tab\there\"",
        br#""open"#,
        b"\xff",
        br#"{"\q":1}"#,
    ];
    for bytes in malformed {
        let mut calls = 0;
        let got = super::Walk::walk(Json::new(bytes), |_| calls += 1);
        assert_eq!((got, calls), (Err(Miss::Malformed), 0), "{bytes:?}");
    }
}

/// Every node a walk gives with its raw text, from two passes and from one,
/// each list's and object's text set as it closes.
type RawNodes<'a> = Vec<(usize, Option<String>, super::Kind, &'a str)>;

fn walked_raw(bytes: &[u8]) -> (Result<RawNodes<'_>, Miss>, Result<RawNodes<'_>, Miss>) {
    use super::Kind::{List, Map};
    use super::Walked;

    let mut two = Vec::new();
    let two_got = super::Walk::walk(Json::new(bytes), |n| {
        two.push((n.depth, n.key.map(Cow::into_owned), n.kind, n.at));
    });
    let (mut one, mut open) = (Vec::new(), Vec::new());
    let one_got =
        Json::new(bytes).walk_once_in(&mut super::WalkBufs::default(), |step| match step {
            Walked::Value(n) => {
                if let List | Map = n.kind {
                    open.push(one.len());
                }
                one.push((n.depth, n.key.map(Cow::into_owned), n.kind, n.at));
            }
            Walked::Closed(at) => {
                if let Some(i) = open.pop() {
                    one[i].3 = at;
                }
            }
        });
    (two_got.map(|()| two), one_got.map(|()| one))
}

/// One pass gives what two do: the same nodes and texts, the same miss.
#[test]
fn a_json_walk_in_one_pass_matches_two() {
    let rows: &[&[u8]] = &[
        br#" {"a":-1.5e3,"b":{"c":"x\"y","d":[true,null]},"e":[],"fg":{}} "#,
        br#"[1, {"k" : 0}, [[], [{}]]]"#,
        br#"{"k\u00e9y":"a\nb","long":"0123456789abcdef0123456789","n":{"m":{"o":[1]}}}"#,
        b"\t7\n",
        br#""s""#,
        b"{}",
        b"[]",
        b"",
        br#"{"a":1,}"#,
        br#"{"a":[1,{"b":"\q"}]}"#,
        br#"{"a":"open"#,
        b"\"tab\there\"",
        br#"{"a":1}}"#,
        b"[1 2]",
        b"\xff",
    ];
    for bytes in rows {
        let (two, one) = walked_raw(bytes);
        assert_eq!(one, two, "{:?}", String::from_utf8_lossy(bytes));
    }
}

#[test]
fn a_json_record_is_rebuilt_with_strings_spliced_in() {
    let bytes = br#"{"a": 1, "b": {"c": [2, "x"]}, "d": "\u00e9"}"#;
    let json = Json::new(bytes);
    let mut ats = Vec::new();
    super::Walk::walk(json, |n| ats.push(n.at)).expect("walks");
    let mut out = Vec::new();
    // The number, the list as a whole, and the escaped string.
    let edits = [(ats[0], &b"T\"1"[..]), (ats[2], b"L"), (ats[5], b"\xffd")];
    json.splice_strings(&edits, &mut out).expect("splices");
    let want = r#"{"a": "T\"1", "b": {"c": "L"}, "d": "?d"}"#.replace('?', "\u{fffd}");
    assert_eq!(String::from_utf8(out).expect("utf-8"), want);
    let mut out = b"kept".to_vec();
    let backwards = [(ats[5], &b""[..]), (ats[0], b"")];
    assert_eq!(
        json.splice_strings(&backwards, &mut out),
        Err(Miss::Malformed)
    );
    let foreign = [("elsewhere", &b""[..])];
    assert_eq!(
        json.splice_strings(&foreign, &mut out),
        Err(Miss::Malformed)
    );
    assert_eq!(out, b"kept");
}

#[test]
fn a_line_walks_as_its_one_field() {
    use super::Kind::Str;

    let want = vec![(0, Some("raw".to_owned()), Str, "\u{fffd}x".to_owned())];
    assert_eq!(walked(Line::named(b"\xffx", "raw")), Ok(want));
}

#[cfg(feature = "parse")]
#[test]
fn a_fields_walk_reaches_every_field() {
    use super::Kind::{List, Map, Number, Str};
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut fields = Fields::new();
    let rows: &[(&str, &[u8], Hint)] = &[
        ("host", b"fw01", Hint::Text),
        ("syslog.pri", b"134", Hint::Int),
        ("tag", b"a", Hint::Text),
        ("tag", b"b", Hint::Text),
        ("cef.ext", br#" {"a":{"b":7}} "#, Hint::Json),
        ("a.b", b"below", Hint::Text),
        ("a", b"top", Hint::Text),
        ("j", b"{", Hint::Json),
        ("port", b"n/a", Hint::Int),
        ("x..y", b"z", Hint::Text),
        (r#"k["p.q"]"#, b"v", Hint::Text),
        ("bad", b"\xff", Hint::Text),
    ];
    for (name, bytes, hint) in rows {
        fields.field(name, FieldValue::borrowed(bytes, *hint));
    }
    let node =
        |depth, key: &str, kind, text: &str| (depth, Some(key.to_owned()), kind, text.to_owned());
    let item = |text: &str| (1, None, Str, text.to_owned());
    let want = vec![
        node(0, "host", Str, "fw01"),
        node(0, "syslog", Map, r#"{"pri":134}"#),
        node(1, "pri", Number, "134"),
        node(0, "tag", List, r#"["a","b"]"#),
        item("a"),
        item("b"),
        // An object holds a JSON member as the walk reads it, less its padding.
        node(0, "cef", Map, r#"{"ext":{"a":{"b":7}}}"#),
        node(1, "ext", Map, r#"{"a":{"b":7}}"#),
        node(2, "a", Map, r#"{"b":7}"#),
        node(3, "b", Number, "7"),
        // A name that is a path, then the longer names below it.
        node(0, "a", Str, "top"),
        node(0, "a", Map, r#"{"b":"below"}"#),
        node(1, "b", Str, "below"),
        // JSON that doesn't parse is its text.
        node(0, "j", Str, "{"),
        node(0, "port", Str, "n/a"),
        node(0, "x", Map, r#"{"":{"y":"z"}}"#),
        node(1, "", Map, r#"{"y":"z"}"#),
        node(2, "y", Str, "z"),
        // A quoted key is one key.
        node(0, "k", Map, r#"{"p.q":"v"}"#),
        node(1, "p.q", Str, "v"),
        // A field's bytes as they are.
        node(0, "bad", Str, "\u{fffd}"),
    ];
    assert_eq!(walked(&fields), Ok(want));
    // The `j` field read as its text, so the fields didn't read whole.
    assert!(!super::Walk::read_whole(&fields));
    fields.set(7, b"{}", Hint::Json);
    assert!(super::Walk::read_whole(&fields));

    let mut deep = Fields::new();
    deep.field(&"a.".repeat(65), FieldValue::borrowed(b"x", Hint::Text));
    assert_eq!(walked(&deep), Err(Miss::Malformed));
}

/// `Json::is_valid` against the parser the cel path falls back on, over numbers
/// at the edges of what a double holds, in a field nothing reads.
#[test]
fn a_whole_record_check_refuses_the_numbers_serde_json_refuses() {
    let numbers = [
        "0",
        "-0",
        "1.5",
        "1e308",
        "1.7976931348623157e308",
        "-1.7976931348623157e308",
        "1e309",
        "1e999",
        "-1e999",
        "1E+400",
        "0.0e-999",
        "1e-999",
        "4.9e-324",
        "123456789012345678901234567890",
        &"9".repeat(308),
        &"9".repeat(309),
        &format!("-{}", "9".repeat(400)),
        &format!("0.{}", "0".repeat(400)),
    ];
    for number in numbers {
        for shape in [
            format!(r#"{{"a":1,"z":{number}}}"#),
            format!(r#"{{"z":[{number}],"a":1}}"#),
            format!("[{number}]"),
            format!(r#"{{"z":{{"y":{number}}}}}"#),
        ] {
            let want = serde_json::from_str::<serde_json::Value>(&shape).is_ok();
            assert_eq!(
                Json::is_valid(shape.as_bytes()),
                want,
                "{shape}: serde_json says {want}"
            );
        }
    }
}

/// `Json::is_valid` against `serde_json` over containers nested at and past its
/// recursion limit, arrays and objects, alone and holding a value.
#[test]
fn a_whole_record_check_refuses_the_nesting_serde_json_refuses() {
    let nested = |depth: usize, object: bool| {
        let (open, close) = if object { ("{\"k\":", "}") } else { ("[", "]") };
        format!("{}1{}", open.repeat(depth), close.repeat(depth))
    };
    for depth in [1, 2, 100, 125, 126, 127, 128, 129, 130, 200] {
        for object in [false, true] {
            let text = nested(depth, object);
            let want = serde_json::from_str::<serde_json::Value>(&text).is_ok();
            assert_eq!(
                Json::is_valid(text.as_bytes()),
                want,
                "{} deep {depth}: serde_json says {want}",
                if object { "objects" } else { "arrays" }
            );
            let beside = format!(r#"{{"a":{text},"z":1}}"#);
            let want = serde_json::from_str::<serde_json::Value>(&beside).is_ok();
            assert_eq!(
                Json::is_valid(beside.as_bytes()),
                want,
                "beside {depth} {object}"
            );
        }
    }
}

/// The set of `paths`, in order, with the duplicates a builder folds left in.
pub(super) fn reads_of(paths: &[&[&str]]) -> super::Reads {
    let mut builder = super::Reads::builder();
    for path in paths {
        builder.path(path);
    }
    builder.build()
}

/// Every path of `reads` through `find_all` against `find` one at a time: each
/// slot is given once, with the same answer.
fn find_all_agrees<'a, R: Record<'a>>(record: R, reads: &super::Reads, what: &str)
where
    R::At: PartialEq + std::fmt::Debug,
{
    let differ = find_all_differs(record, reads, what);
    assert!(differ.is_empty(), "{differ:#?}");
}

/// Whether `find_all` giving `got` where `find` gives `want` is a difference
/// a record has that `find` and `find_all` still share: none.
pub(super) const fn into_a_cut_value<At>(
    _got: &Result<At, Miss>,
    _want: &Result<At, Miss>,
) -> bool {
    false
}

/// Each slot where `find_all` and `find` differ, as a line saying so.
fn find_all_differs<'a, R: Record<'a>>(record: R, reads: &super::Reads, what: &str) -> Vec<String>
where
    R::At: PartialEq + std::fmt::Debug,
{
    find_all_differs_but(record, reads, what, |_, _| false)
}

/// As [`find_all_differs`], less the pairs `excuse` accepts.
fn find_all_differs_but<'a, R: Record<'a>>(
    record: R,
    reads: &super::Reads,
    what: &str,
    excuse: impl Fn(&Result<R::At, Miss>, &Result<R::At, Miss>) -> bool,
) -> Vec<String>
where
    R::At: PartialEq + std::fmt::Debug,
{
    let mut got: Vec<Option<Result<R::At, Miss>>> = (0..reads.len()).map(|_| None).collect();
    record.find_all(reads, |i, found| {
        assert!(got[i].is_none(), "{what}: slot {i} given twice");
        got[i] = Some(found);
    });
    let mut differ = Vec::new();
    for (i, path) in reads.paths().enumerate() {
        let want = record.find(path);
        let found = got[i].as_ref().expect("every slot is given");
        if *found != want && !excuse(found, &want) {
            differ.push(format!(
                "{what}: slot {i} {path:?}: find_all {found:?}, find {want:?}"
            ));
        }
    }
    differ
}

/// The paths the record cases below ask for: present, nested, absent, under a
/// scalar, under a list, an escaped key, and one repeated.
pub(super) const PATHS: &[&[&str]] = &[
    &["a"],
    &["b", "c"],
    &["b", "d", "e"],
    &["z"],
    &["a", "x"],
    &["l", "0"],
    &["k\"ey"],
    &["u"],
    &["b", "c"],
    &["s"],
];

pub(super) const RECORDS: &[&[u8]] = &[
    br#"{"a":1,"b":{"c":"x","d":{"e":null}},"l":[1,2],"k\"ey":true,"s":"tail"}"#,
    br#"{"b":{"c":"x"},"a":1}"#,
    b"{\"s\":\"caf\xc3\xa9\",\"u\":\"a\",\"a\":1.5e3}",
    br#"{"a":1,"a":2}"#,
    br#"  {"a" : 1 , "b" : {"d" : {"e" : [ ]}}}  "#,
    br"[1,2,3]",
    br#""text""#,
    b"",
    b"{",
    br#"{"b":{"c":12"#,
    br#"{"a":tru"#,
];

/// Records broken inside a value that most paths here don't read: an escape
/// that isn't JSON's, and bytes that aren't UTF-8.
const BROKEN_INSIDE: &[&[u8]] = &[
    br#"{"a":"\xff"}"#,
    b"{\"a\":\"\xc3\xa9\xff\"}",
    br#"{"x":"\q","a":1}"#,
];

/// A record broken inside a value `find` reads and `find_all` passes over, or
/// the other way, can give a different answer from each: the invalid escape is
/// `find`'s `Malformed` and a cut-off UTF-8 byte is `find_all`'s. Each slot is
/// still given once.
#[test]
fn find_all_gives_each_slot_once_on_a_record_broken_inside_a_value() {
    let reads = reads_of(PATHS);
    for bytes in BROKEN_INSIDE {
        let mut seen = vec![0; reads.len()];
        Record::find_all(Json::new(bytes), &reads, |i, _| seen[i] += 1);
        assert!(seen.iter().all(|&n| n == 1), "{bytes:?}: {seen:?}");
    }
}

#[test]
fn find_all_gives_each_path_what_find_gives_on_json() {
    let reads = reads_of(PATHS);
    assert_eq!(reads.len(), PATHS.len() - 1, "a repeated path is one slot");
    for bytes in RECORDS {
        let text = String::from_utf8_lossy(bytes);
        let differ = find_all_differs_but(Json::new(bytes), &reads, &text, into_a_cut_value);
        assert!(differ.is_empty(), "{differ:#?}");
    }
    // The first record cut at every byte, and with each prefix padded.
    let whole = RECORDS[0];
    let mut differ = Vec::new();
    for end in 0..=whole.len() {
        let text = String::from_utf8_lossy(&whole[..end]);
        differ.extend(find_all_differs_but(
            Json::new(&whole[..end]),
            &reads,
            &text,
            into_a_cut_value,
        ));
    }
    assert!(differ.is_empty(), "{differ:#?}");
    for path in PATHS {
        let alone = reads_of(&[*path]);
        for bytes in RECORDS {
            let what = String::from_utf8_lossy(bytes);
            let differ = find_all_differs_but(Json::new(bytes), &alone, &what, into_a_cut_value);
            assert!(differ.is_empty(), "{differ:#?}");
        }
    }
    find_all_agrees(Json::new(RECORDS[0]), &reads_of(&[]), "no paths");
}

/// A set of any number of root keys reads as `find` reads each, whatever the
/// order of its paths: a record cut short or not UTF-8 answers the same for the
/// 129th root as for the first.
#[test]
fn find_all_rules_out_every_root_whatever_their_number() {
    let records: [&[u8]; 8] = [
        b"{",
        b"{\"r0\":1",
        b"{\"r128\":1",
        b"{\"\xff\":1}",
        b"{\"r5\":1,\"r200\":\"x\"}",
        b"{\"r130\":{\"x\":2}",
        b"{\"r129\":\"\xff\"}",
        br"[1]",
    ];
    for count in [1, 127, 128, 129, 130, 200] {
        let names: Vec<String> = (0..count).map(|i| format!("r{i}")).collect();
        let mut paths: Vec<Vec<&str>> = names
            .iter()
            .flat_map(|name| [vec![name.as_str()], vec![name.as_str(), "x"]])
            .collect();
        for reversed in [false, true] {
            if reversed {
                paths.reverse();
            }
            let refs: Vec<&[&str]> = paths.iter().map(Vec::as_slice).collect();
            let reads = reads_of(&refs);
            for bytes in records {
                let what = format!("{count} roots, reversed {reversed}, {bytes:?}");
                find_all_agrees(Json::new(bytes), &reads, &what);
            }
        }
    }
}

#[test]
fn find_all_gives_each_path_what_find_gives_on_a_line() {
    let reads = reads_of(&[&["message"], &["message", "x"], &["other"], &[]]);
    for bytes in [&b"link up"[..], b"", b"\xff"] {
        find_all_agrees(Line::new(bytes), &reads, "line");
    }
}

#[cfg(feature = "parse")]
#[test]
fn find_all_gives_each_path_what_find_gives_on_fields() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut fields = Fields::new();
    for (name, bytes, hint) in [
        ("a", &b"1"[..], Hint::Int),
        ("b.c", b"x", Hint::Text),
        ("b.d.e", b"y", Hint::Text),
        ("l", b"p", Hint::Text),
        ("l", b"q", Hint::Text),
        ("j", br#"{"k":[1]}"#, Hint::Json),
    ] {
        fields.field(name, FieldValue::borrowed(bytes, hint));
    }
    let reads = reads_of(&[
        &["a"],
        &["b"],
        &["b", "c"],
        &["b", "d"],
        &["l"],
        &["j", "k"],
        &["j", "k", "0"],
        &["z"],
    ]);
    find_all_agrees(&fields, &reads, "fields");
}

#[cfg(feature = "xml")]
#[test]
fn find_all_gives_each_path_what_find_gives_on_xml() {
    use super::Xml;

    let reads = reads_of(&[
        &["Event"],
        &["Event", "Data"],
        &["Event", "Data[1]"],
        &["Event", "Data", "@Name"],
        &["Event", "Missing"],
        &["Other"],
        &["Event", "System", "ID"],
        &["Event", r#"Data[@Name="a"]"#],
        &["Event", "Data", "x"],
        &["Event", "@v"],
    ]);
    // A read of many paths walks into an element that `find` passes over,
    // so it reads each tag there as `find`'s pass does or leaves it to `find`.
    for bytes in [
        &br#"<Event><Data Name="a">x</Data><Data>y</Data></Event>"#[..],
        b"<Event><Data",
        b"",
        br#"<Event><System><"C/><ID>1</ID></System><Data>2</Data></Event>"#,
        br#"<Event v="1"><x>1</y><Data>2</Data></Event>"#,
        br"<Event><System><ID>1</ID><x></System><Data>2</Data></Event>",
        br#"<Event><Data Name="a" b=>x</Data></Event>"#,
        br"<Event><Data>a &bogus; b</Data></Event>",
    ] {
        find_all_agrees(Xml::new(bytes), &reads, &String::from_utf8_lossy(bytes));
    }
}

/// The set of `paths` with the slot of each, a repeated path sharing one.
pub(super) fn reads_and_slots(paths: &[&[&str]]) -> (super::Reads, Vec<super::Slot>) {
    let mut builder = super::Reads::builder();
    let slots = paths.iter().map(|path| builder.path(path)).collect();
    (builder.build(), slots)
}

/// What a stage over `json` answers for each of `slots`, with a frame of
/// `frame_len` slots.
fn staged<'a>(
    reads: &super::Reads,
    slots: &[super::Slot],
    json: Json<'a>,
    frame_len: usize,
) -> Vec<Result<&'a str, Miss>> {
    let mut frame = vec![Some(Err(Miss::Malformed)); frame_len];
    let mut stage = reads.stage(json, &mut frame);
    // Last slot first, so a slot is asked for before and after the others.
    let mut got: Vec<_> = slots.iter().rev().map(|&slot| stage.at(slot)).collect();
    got.reverse();
    for (&slot, first) in slots.iter().zip(&got) {
        assert_eq!(&stage.at(slot), first, "a slot asked for twice");
    }
    got
}

/// A stage gives each slot what `find_all` gives its path, whatever the room in
/// its frame, on records whole, cut short or broken inside.
#[test]
fn a_stage_answers_each_slot_as_find_all_does_whatever_its_frame() {
    let (reads, slots) = reads_and_slots(PATHS);
    assert_eq!(slots[1], slots[8], "one path, one slot");
    let whole = RECORDS[0];
    let cuts: Vec<&[u8]> = (0..=whole.len()).map(|end| &whole[..end]).collect();
    for bytes in RECORDS.iter().chain(BROKEN_INSIDE).chain(&cuts) {
        let json = Json::new(bytes);
        let text = String::from_utf8_lossy(bytes);
        let mut all = vec![None; reads.len()];
        Record::find_all(json, &reads, |i, found| all[i] = Some(found));
        let want: Vec<_> = slots
            .iter()
            .map(|slot| all[slot.index()].expect("every slot is given"))
            .collect();
        for frame_len in [0, 1, 3, reads.len(), reads.len() + 4] {
            let got = staged(&reads, &slots, json, frame_len);
            assert_eq!(got, want, "{text}: a frame of {frame_len}");
        }
    }
}

/// What a [`Spy`] record was asked for.
#[derive(Debug, Default)]
struct Asked {
    /// Calls to `find_all` that read the set together.
    passes: Cell<usize>,
    /// Paths such a read gave an answer for.
    answers: Cell<usize>,
    /// Calls to `find`.
    finds: Cell<usize>,
    /// Reads of each path, a `find` or an answer from a read of the set.
    each: RefCell<HashMap<Vec<String>, usize>>,
}

impl Asked {
    /// Notes a read of `path`.
    fn read<K: AsRef<str>>(&self, path: &[K]) {
        let key: Vec<String> = path.iter().map(|k| k.as_ref().to_owned()).collect();
        *self.each.borrow_mut().entry(key).or_default() += 1;
    }

    /// Notes a `find` of `path`.
    fn count<K: AsRef<str>>(&self, path: &[K]) {
        self.finds.set(self.finds.get() + 1);
        self.read(path);
    }

    /// Notes the answer a read of the set gave for path `i` of `reads`.
    fn answer(&self, reads: &super::Reads, i: usize) {
        self.answers.set(self.answers.get() + 1);
        if let Some(path) = reads.paths().nth(i) {
            self.read(path);
        }
    }
}

/// A record that counts what a stage asks of it. A stage over it reads a set
/// of `EAGER` paths or more whole with its first ask, and reads it together
/// with `find_all` only where `ONE` is set: else `find_all` finds each path.
#[derive(Debug, Clone, Copy)]
struct Spy<'c, R, const EAGER: usize, const ONE: bool> {
    record: R,
    asked: &'c Asked,
}

/// A source that reads the whole set with its first ask.
type Eager<'c, R> = Spy<'c, R, 1, true>;

/// A source that finds each path asked for, as raw JSON does.
type OnDemand<'c, R> = Spy<'c, R, { usize::MAX }, true>;

impl<'a, R: Record<'a>, const EAGER: usize, const ONE: bool> Record<'a> for Spy<'_, R, EAGER, ONE> {
    type At = R::At;
    const EAGER_MIN: usize = EAGER;
    const ONE_PASS: bool = ONE;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<R::At, Miss> {
        self.asked.count(path);
        self.record.find(path)
    }

    fn find_in(self, reads: &super::Reads, i: usize) -> Result<R::At, Miss> {
        if let Some(path) = reads.path_at(i) {
            self.asked.count(path);
        }
        self.record.find_in(reads, i)
    }

    fn find_all<F: FnMut(usize, Result<R::At, Miss>)>(self, reads: &super::Reads, mut out: F) {
        if ONE {
            self.asked.passes.set(self.asked.passes.get() + 1);
            Record::find_all(self.record, reads, |i, found| {
                self.asked.answer(reads, i);
                out(i, found);
            });
        } else {
            for (i, path) in reads.paths().enumerate() {
                out(i, self.find(path));
            }
        }
    }

    fn find_some<F: FnMut(usize, Result<R::At, Miss>)>(
        self,
        reads: &super::Reads,
        wanted: &super::Wanted,
        mut out: F,
    ) -> bool {
        if ONE {
            self.asked.passes.set(self.asked.passes.get() + 1);
            let mut given = vec![false; reads.len()];
            let skipped = Record::find_some(self.record, reads, wanted, |i, found| {
                assert!(wanted.has(i), "path {i} was not wanted");
                given[i] = true;
                self.asked.answer(reads, i);
                out(i, found);
            });
            // A path the source skipped as missing counts as answered.
            if skipped {
                for i in (0..reads.len()).filter(|&i| wanted.has(i) && !given[i]) {
                    self.asked.answer(reads, i);
                    out(i, Err(Miss::MissingRoot));
                }
            }
        } else if wanted.is_all() {
            self.find_all(reads, out);
        } else {
            for (i, path) in reads.paths().enumerate().filter(|&(i, _)| wanted.has(i)) {
                out(i, self.find(path));
            }
        }
        false
    }

    fn find_below<K: AsRef<str>>(self, at: R::At, path: &[K]) -> Result<R::At, Miss> {
        self.record.find_below(at, path)
    }

    fn kind(self, at: R::At) -> Result<Kind, Miss> {
        self.record.kind(at)
    }

    fn value(self, at: R::At) -> Result<Value<'a>, Miss> {
        self.record.value(at)
    }

    fn value_exact(self, at: R::At) -> Result<Value<'a>, Miss> {
        self.record.value_exact(at)
    }

    fn text(self, at: R::At) -> Result<Cow<'a, str>, Miss> {
        self.record.text(at)
    }
}

/// A stage over a source that reads the whole set with its first ask runs
/// `find_all` once for a record and then finds each slot past its frame with
/// `find`, so the work is linear in the paths whatever the frame: empty, short
/// or whole, over roots the record holds and roots it doesn't.
#[test]
fn a_stage_runs_find_all_once_whatever_its_frame() {
    const PATHS: usize = 24;
    let names: Vec<String> = (0..PATHS).map(|i| format!("k{i}")).collect();
    let mut builder = super::Reads::builder();
    let slots: Vec<_> = names.iter().map(|name| builder.path(&[name])).collect();
    let reads = builder.build();
    let records: [&[u8]; 3] = [
        br#"{"k0":1,"k5":"x","k23":{"a":[1]}}"#,
        br#"{"z":1}"#,
        br#"{"k0":1,"k5":"#,
    ];
    for bytes in records {
        let json = Json::new(bytes);
        let want: Vec<_> = names.iter().map(|name| json.find(&[name])).collect();
        for frame_len in [0, 1, PATHS / 2, PATHS - 1, PATHS, PATHS + 4] {
            let asked = Asked::default();
            let mut frame = vec![None; frame_len];
            let mut stage = reads.stage(
                Eager {
                    record: json,
                    asked: &asked,
                },
                &mut frame,
            );
            let got: Vec<_> = slots.iter().map(|&slot| stage.at(slot)).collect();
            let text = String::from_utf8_lossy(bytes);
            assert_eq!(got, want, "{text}: a frame of {frame_len}");
            assert_eq!(asked.passes.get(), 1, "{text}: a frame of {frame_len}");
            // The pass is for the slots the frame holds no answer for, and the
            // first ask when there is no room for it.
            let read = frame_len.clamp(1, PATHS);
            assert_eq!(asked.answers.get(), read, "{text}: a frame of {frame_len}");
            // The first ask is answered by the pass, and each slot past the
            // frame after it is found once.
            let past = PATHS - frame_len.min(PATHS);
            assert_eq!(
                asked.finds.get(),
                past.saturating_sub(usize::from(frame_len == 0)),
                "{text}: a frame of {frame_len}"
            );
            // A second round finds the slots past the frame again and reads
            // nothing else.
            let again: Vec<_> = slots.iter().map(|&slot| stage.at(slot)).collect();
            assert_eq!(again, want, "{text}: a frame of {frame_len}, asked again");
            assert_eq!(asked.passes.get(), 1, "{text}: asked again");
            assert_eq!(asked.answers.get(), read, "{text}: asked again");
        }
    }
}

/// A stage asked for one slot of a large set pays for one path from a source
/// that finds each path asked for, whatever its frame, raw JSON among them, and
/// for the whole set from a source that reads it all at once.
#[test]
fn a_stage_asked_for_one_slot_of_a_large_set_pays_for_one_path() {
    const PATHS: usize = 512;
    let names: Vec<String> = (0..PATHS).map(|i| format!("k{i}")).collect();
    let mut builder = super::Reads::builder();
    let slots: Vec<_> = names.iter().map(|name| builder.path(&[name])).collect();
    let reads = builder.build();
    let json = Json::new(br#"{"k0":1,"k7":"x","k300":{"a":[1]}}"#);
    for frame_len in [0, 1, 8, PATHS] {
        for slot in [0, 7, 300, 511] {
            let want = json.find(&[&names[slot]]);
            let past = usize::from(slot >= frame_len);
            let what = format!("slot {slot}, a frame of {frame_len}");

            // Asked twice, a slot past the frame is found twice.
            let asked = Asked::default();
            let mut frame = vec![None; frame_len];
            let mut stage = reads.stage(
                OnDemand {
                    record: json,
                    asked: &asked,
                },
                &mut frame,
            );
            assert_eq!(stage.at(slots[slot]), want, "{what}");
            assert_eq!(stage.at(slots[slot]), want, "{what}, again");
            assert_eq!(asked.finds.get(), 1 + past, "{what}");
            assert_eq!((asked.passes.get(), asked.answers.get()), (0, 0), "{what}");

            let asked = Asked::default();
            let mut frame = vec![None; frame_len];
            let mut stage = reads.stage(
                Eager {
                    record: json,
                    asked: &asked,
                },
                &mut frame,
            );
            assert_eq!(stage.at(slots[slot]), want, "{what}");
            assert_eq!(stage.at(slots[slot]), want, "{what}, again");
            assert_eq!(asked.finds.get(), past, "{what}");
            // The pass reads the slots the frame holds no answer for, and the
            // one asked where the frame has no room for it.
            assert_eq!(
                (asked.passes.get(), asked.answers.get()),
                (1, frame_len.min(PATHS) + past),
                "{what}"
            );

            // Raw JSON keeps the one slot it was asked for and no other.
            let mut frame = vec![None; frame_len];
            assert_eq!(
                reads.stage(json, &mut frame).at(slots[slot]),
                want,
                "{what}"
            );
            assert_eq!(
                frame.iter().filter(|found| found.is_some()).count(),
                usize::from(slot < frame_len),
                "{what}"
            );
        }
    }
}

/// `fill` reads the slots the frame has room for in one pass, however often it
/// is called and whatever the source, and each is then answered from the frame
/// with no `find`. With no room in the frame it reads nothing. A slot past the
/// frame is found when it is asked for.
#[test]
fn fill_reads_the_set_once_and_the_asks_come_from_the_frame() {
    const PATHS: usize = 24;
    let names: Vec<String> = (0..PATHS).map(|i| format!("k{i}")).collect();
    let mut builder = super::Reads::builder();
    let slots: Vec<_> = names.iter().map(|name| builder.path(&[name])).collect();
    let reads = builder.build();
    let records: [&[u8]; 3] = [
        br#"{"k0":1,"k5":"x","k23":{"a":[1]}}"#,
        br#"{"z":1}"#,
        br#"{"k0":1,"k5":"#,
    ];
    for bytes in records {
        let json = Json::new(bytes);
        let want: Vec<_> = names.iter().map(|name| json.find(&[name])).collect();
        let text = String::from_utf8_lossy(bytes);
        for frame_len in [0, 8, PATHS, PATHS + 4] {
            let past = PATHS - frame_len.min(PATHS);

            // A source that finds each path asked for, and one that reads the
            // set whole: the same count of passes, answers and finds.
            for eager in [false, true] {
                let asked = Asked::default();
                let mut frame = vec![None; frame_len];
                let got: Vec<_> = if eager {
                    let mut stage = reads.stage(
                        Eager {
                            record: json,
                            asked: &asked,
                        },
                        &mut frame,
                    );
                    stage.fill();
                    stage.fill();
                    slots.iter().map(|&slot| stage.at(slot)).collect()
                } else {
                    let mut stage = reads.stage(
                        OnDemand {
                            record: json,
                            asked: &asked,
                        },
                        &mut frame,
                    );
                    stage.fill();
                    stage.fill();
                    slots.iter().map(|&slot| stage.at(slot)).collect()
                };
                let what = format!("{text}: a frame of {frame_len}, eager {eager}");
                assert_eq!(got, want, "{what}");
                // With no room in the frame there is no slot to read.
                assert_eq!(asked.passes.get(), usize::from(frame_len > 0), "{what}");
                assert_eq!(asked.answers.get(), frame_len.min(PATHS), "{what}");
                assert_eq!(asked.finds.get(), past, "{what}");
            }

            // Raw JSON keeps every answer the frame has room for.
            let mut frame = vec![None; frame_len];
            let mut stage = reads.stage(json, &mut frame);
            stage.fill();
            let got: Vec<_> = slots.iter().map(|&slot| stage.at(slot)).collect();
            assert_eq!(got, want, "{text}: a frame of {frame_len}");
            assert_eq!(
                frame.iter().filter(|found| found.is_some()).count(),
                frame_len.min(PATHS),
                "{text}: a frame of {frame_len}"
            );
        }
    }
}

/// `is_plain_str` says `Some(true)` only where the string's text is the literal,
/// and `Some(false)` only where it holds no escape and no raw control byte. A
/// JSON string holding an escape spells other text than its bytes: the encoded
/// `"\u00e9"` isn't the six characters `\u00e9`, and no literal holding a `\`,
/// a `"` or a byte below 0x20 is plain.
#[test]
fn is_plain_str_never_takes_an_escape_for_its_spelling() {
    let json = Json::new(b"");
    for (at, plain, want) in [
        (r#""abc""#, "abc", Some(true)),
        ("\"\u{e9}\"", "\u{e9}", Some(true)),
        (r#""""#, "", Some(true)),
        (r#""abc""#, "abd", Some(false)),
        (r#""abc""#, "ab", Some(false)),
        (r#""""#, "a", Some(false)),
        (r#""\u00e9""#, "\u{e9}", None),
        (r#""a\\b""#, "ab", None),
        ("\"a\x01b\"", "ab", None),
        ("\"a\tb\"", "a", None),
        ("\"abcdefgh\x1f\"", "abcdefgh", None),
        ("\"a\x7fb\"", "a\x7fb", Some(true)),
        ("123", "123", None),
        ("null", "null", None),
        (r#"{"a":"abc"}"#, "abc", None),
    ] {
        let lit = PlainLiteral::new(plain).expect("plain");
        assert_eq!(json.is_plain_str(at, &lit), want, "{at} against {plain}");
    }
    for spelt in [
        r"\u00e9", r"a\nb", r#"a\"b"#, r"a\b", "\"", "a\tb", "\x01", "a\nb",
    ] {
        assert_eq!(PlainLiteral::new(spelt), None, "{spelt:?}");
    }
}

/// `plain_str` gives a string's text only where it holds no escape and no raw
/// control byte, and is the text `text` decodes.
#[test]
fn plain_str_is_the_text_of_a_string_with_no_escape() {
    let json = Json::new(b"");
    for (at, want) in [
        (r#""abc""#, Some("abc")),
        (r#""""#, Some("")),
        ("\"\u{e9}t\u{e9}\"", Some("\u{e9}t\u{e9}")),
        (r#""a\nb""#, None),
        (r#""abcdefgh\tA""#, None),
        ("\"a\x01\"", None),
        ("\"a\tb\"", None),
        ("\"abcdefgh\x1f\"", None),
        ("\"a\x7f\"", Some("a\x7f")),
        ("123", None),
        ("true", None),
        ("[\"a\"]", None),
    ] {
        assert_eq!(json.plain_str(at), want, "{at}");
        if let Some(s) = want {
            assert_eq!(json.text(at).as_deref(), Ok(s), "{at}");
        }
    }
}

/// `fill` over a source that finds one path at a time asks only for the slots
/// the frame holds no answer for: a slot resolved before it, a miss included,
/// isn't found again.
#[test]
fn fill_finds_only_the_slots_with_no_answer() {
    let (reads, slots) = reads_and_slots(&[&["a"], &["z"], &["b", "c"], &["b", "y"]]);
    let json = Json::new(br#"{"a":1,"b":{"c":2}}"#);
    let asked = Asked::default();
    let mut frame = [None; 4];
    let mut stage = reads.stage(
        Spy::<_, { usize::MAX }, false> {
            record: json,
            asked: &asked,
        },
        &mut frame,
    );
    assert_eq!(stage.at(slots[0]), Ok("1"));
    assert_eq!(stage.at(slots[1]), Err(Miss::MissingRoot));
    assert_eq!(asked.finds.get(), 2);
    stage.fill();
    assert_eq!(asked.finds.get(), 4, "two slots had no answer");
    stage.fill();
    let got: Vec<_> = slots.iter().map(|&slot| stage.at(slot)).collect();
    assert_eq!(
        got,
        [
            Ok("1"),
            Err(Miss::MissingRoot),
            Ok("2"),
            Err(Miss::MissingField)
        ]
    );
    assert_eq!(asked.finds.get(), 4, "nothing is found twice");
    assert!(asked.each.borrow().values().all(|&n| n == 1));
}

/// `fill` over a source that reads the set together gives the read only the
/// slots the frame holds no answer for, and makes none where it holds them all.
#[test]
fn fill_reads_only_the_slots_with_no_answer_from_a_one_pass_source() {
    let (reads, slots) = reads_and_slots(&[&["a"], &["z"], &["b", "c"], &["b", "y"]]);
    let json = Json::new(br#"{"a":1,"b":{"c":2}}"#);
    let asked = Asked::default();
    let mut frame = [None; 4];
    let mut stage = reads.stage(
        OnDemand {
            record: json,
            asked: &asked,
        },
        &mut frame,
    );
    assert_eq!(stage.at(slots[1]), Err(Miss::MissingRoot));
    assert_eq!(stage.at(slots[2]), Ok("2"));
    stage.fill();
    assert_eq!((asked.passes.get(), asked.answers.get()), (1, 2));
    stage.fill();
    let got: Vec<_> = slots.iter().map(|&slot| stage.at(slot)).collect();
    assert_eq!(
        got,
        [
            Ok("1"),
            Err(Miss::MissingRoot),
            Ok("2"),
            Err(Miss::MissingField)
        ]
    );
    assert_eq!((asked.passes.get(), asked.answers.get()), (1, 2));
    assert!(asked.each.borrow().values().all(|&n| n == 1));

    let asked = Asked::default();
    let mut frame = [None; 4];
    let mut stage = reads.stage(
        OnDemand {
            record: json,
            asked: &asked,
        },
        &mut frame,
    );
    for slot in &slots {
        let _ = stage.at(*slot);
    }
    stage.fill();
    assert_eq!((asked.passes.get(), asked.answers.get()), (0, 0));
}

/// Stages driven by random asks and fills.
mod stage_props {
    use std::fmt::Debug;

    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::{Asked, Miss, Record, Spy, reads_and_slots};

    /// How many paths each set holds.
    const WIDTH: usize = 7;

    /// One step of a stage: ask for a slot, ask for it through the set's plan
    /// alone, or fill.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        At(usize),
        Alone(usize),
        Fill,
    }

    fn steps() -> impl Strategy<Value = Vec<Step>> {
        vec(
            prop_oneof![
                (0..WIDTH).prop_map(Step::At),
                (0..WIDTH).prop_map(Step::Alone),
                Just(Step::Fill)
            ],
            1..40,
        )
    }

    /// A frame with none, some or every slot of room, and some to spare.
    fn frame_len() -> impl Strategy<Value = usize> {
        prop::sample::select(vec![0, 1, 3, WIDTH, WIDTH + 2])
    }

    /// Runs `steps` through a stage of `spy` over `paths`, and holds it to
    /// what `plain.find` gives for each: every answer is `find`'s and the same
    /// each time, no path the frame holds is read twice, by a `find` or a read
    /// of the set, and the read of the set is made once. A slot past the frame
    /// is read no more than it is asked for.
    fn hold_to_find<'a, R, S>(
        plain: R,
        spy: S,
        asked: &Asked,
        paths: &[&[&str]],
        frame_len: usize,
        steps: &[Step],
    ) -> Result<(), TestCaseError>
    where
        R: Record<'a>,
        S: Record<'a, At = R::At>,
        R::At: PartialEq + Debug,
    {
        let (reads, slots) = reads_and_slots(paths);
        let want: Vec<_> = paths.iter().map(|path| plain.find(path)).collect();
        let mut frame = vec![None; frame_len];
        let mut stage = reads.stage(spy, &mut frame);
        let mut asks = [0_usize; WIDTH];
        let mut seen: Vec<Option<Result<R::At, Miss>>> = vec![None; WIDTH];
        for step in steps {
            match *step {
                Step::At(i) | Step::Alone(i) => {
                    let got = if matches!(step, Step::At(_)) {
                        stage.at(slots[i])
                    } else {
                        stage.at_alone(slots[i])
                    };
                    prop_assert_eq!(&got, &want[i], "slot {} in {:?}", i, steps);
                    if let Some(before) = &seen[i] {
                        prop_assert_eq!(before, &got, "slot {} changed in {:?}", i, steps);
                    }
                    seen[i] = Some(got);
                    asks[i] += 1;
                }
                Step::Fill => stage.fill(),
            }
        }
        prop_assert!(asked.passes.get() <= 1, "passes in {steps:?}");
        for (i, path) in paths.iter().enumerate() {
            let key: Vec<String> = path.iter().map(|k| (*k).to_owned()).collect();
            let finds = asked.each.borrow().get(&key).copied().unwrap_or(0);
            if i < frame_len {
                prop_assert!(finds <= 1, "{path:?} found {finds} times in {steps:?}");
            } else {
                prop_assert!(
                    finds <= asks[i],
                    "{path:?} found {finds} times in {steps:?}"
                );
            }
        }
        Ok(())
    }

    const JSON_PATHS: [&[&str]; WIDTH] = [
        &["a"],
        &["b", "c"],
        &["d"],
        &["z"],
        &["b", "y"],
        &["a", "x"],
        &["e"],
    ];
    const JSON: &[u8] = br#"{"a":1,"b":{"c":2},"d":"x","e":[1,2]}"#;

    proptest! {
        /// Raw JSON as it is, as a source that reads the whole set with its
        /// first ask, and as two with no one-pass read, one asking for an eager
        /// read all the same.
        #[test]
        fn a_stage_over_json_keeps_what_it_resolved(steps in steps(), frame_len in frame_len()) {
            let json = super::Json::new(JSON);
            let asked = Asked::default();
            hold_to_find(
                json,
                super::OnDemand { record: json, asked: &asked },
                &asked,
                &JSON_PATHS,
                frame_len,
                &steps,
            )?;
            let asked = Asked::default();
            hold_to_find(
                json,
                super::Eager { record: json, asked: &asked },
                &asked,
                &JSON_PATHS,
                frame_len,
                &steps,
            )?;
            let asked = Asked::default();
            hold_to_find(
                json,
                Spy::<_, { usize::MAX }, false> { record: json, asked: &asked },
                &asked,
                &JSON_PATHS,
                frame_len,
                &steps,
            )?;
            let asked = Asked::default();
            hold_to_find(
                json,
                Spy::<_, 1, false> { record: json, asked: &asked },
                &asked,
                &JSON_PATHS,
                frame_len,
                &steps,
            )?;
        }
    }

    #[cfg(feature = "xml")]
    proptest! {
        /// XML as it is, which reads the set in one walk on a fill, and as a
        /// source that reads the whole set with its first ask.
        #[test]
        fn a_stage_over_xml_keeps_what_it_resolved(steps in steps(), frame_len in frame_len()) {
            let xml = super::super::Xml::new(
                br#"<Event><Data Name="a">x</Data><Data>y</Data></Event>"#,
            );
            let paths: [&[&str]; WIDTH] = [
                &["Event"],
                &["Event", "Data"],
                &["Event", "Data[1]"],
                &["Event", "Data", "@Name"],
                &["Event", "Missing"],
                &["Other"],
                &["Event", "Data", "@Missing"],
            ];
            let asked = Asked::default();
            hold_to_find(
                xml,
                super::OnDemand { record: xml, asked: &asked },
                &asked,
                &paths,
                frame_len,
                &steps,
            )?;
            let asked = Asked::default();
            hold_to_find(
                xml,
                super::Eager { record: xml, asked: &asked },
                &asked,
                &paths,
                frame_len,
                &steps,
            )?;
        }
    }

    #[cfg(feature = "parse")]
    proptest! {
        /// Parsed fields, which read the set together.
        #[test]
        fn a_stage_over_fields_keeps_what_it_resolved(steps in steps(), frame_len in frame_len()) {
            use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

            let mut fields = Fields::new();
            for (name, bytes, hint) in [
                ("a", &b"1"[..], Hint::Int),
                ("b.c", b"x", Hint::Text),
                ("b.d.e", b"y", Hint::Text),
                ("l", b"p", Hint::Text),
                ("l", b"q", Hint::Text),
                ("j", br#"{"k":[1]}"#, Hint::Json),
            ] {
                fields.field(name, FieldValue::borrowed(bytes, hint));
            }
            let asked = Asked::default();
            hold_to_find(
                &fields,
                Spy::<_, { usize::MAX }, true> { record: &fields, asked: &asked },
                &asked,
                &[
                    &["a"],
                    &["b"],
                    &["b", "c"],
                    &["b", "d"],
                    &["l"],
                    &["j", "k"],
                    &["z"],
                ],
                frame_len,
                &steps,
            )?;
        }
    }
}

/// A stage over a whole record gives what `find` gives, and the record's own
/// scalar read of it.
#[test]
fn a_stage_reads_each_slot_as_find_does_on_a_whole_record() {
    let (reads, slots) = reads_and_slots(PATHS);
    for bytes in RECORDS {
        let json = Json::new(bytes);
        let text = String::from_utf8_lossy(bytes);
        let mut frame = vec![None; reads.len()];
        let mut stage = reads.stage(json, &mut frame);
        for (path, &slot) in PATHS.iter().zip(&slots) {
            let want = json.find(path);
            let got = stage.at(slot);
            assert!(
                got == want || into_a_cut_value(&got, &want),
                "{text}: {path:?}: stage {got:?}, find {want:?}"
            );
            if got == want {
                let scalar = want.and_then(|at| json.scalar(at));
                assert_eq!(stage.scalar(slot), scalar, "{text}: scalar {path:?}");
            }
        }
        assert_eq!(stage.record().find(&["a"]), json.find(&["a"]));
    }
}

/// A slot read alone gives what `find` gives, whatever else was asked of the
/// stage and whatever room its frame has, on a record whole or cut at every
/// byte, and `at` gives the same after it.
#[test]
fn a_stage_reads_a_slot_alone_as_find_does() {
    let (reads, slots) = reads_and_slots(PATHS);
    let whole = RECORDS[0];
    let cuts: Vec<&[u8]> = (0..=whole.len()).map(|end| &whole[..end]).collect();
    for bytes in RECORDS.iter().chain(&cuts) {
        let json = Json::new(bytes);
        let text = String::from_utf8_lossy(bytes);
        for frame_len in [0, 3, reads.len()] {
            let mut frame = vec![None; frame_len];
            let mut stage = reads.stage(json, &mut frame);
            assert!(std::ptr::eq(stage.reads(), &raw const reads));
            for (path, &slot) in PATHS.iter().zip(&slots).rev() {
                let want = json.find(path);
                assert_eq!(
                    stage.at_alone(slot),
                    want,
                    "{text}: {path:?} in {frame_len}"
                );
                assert_eq!(stage.at_alone(slot), want, "{text}: {path:?} again");
            }
        }
        let mut frame = vec![None; reads.len()];
        let mut stage = reads.stage(json, &mut frame);
        let first = stage.at_alone(slots[1]);
        assert_eq!(stage.at(slots[1]), first, "{text}: kept for at");
    }
    // A slot of another set finds nothing.
    let (_, foreign) = reads_and_slots(PATHS);
    let mut frame = [None; 2];
    let mut stage = reads.stage(Json::new(RECORDS[0]), &mut frame);
    assert_eq!(stage.at_alone(foreign[0]), Err(Miss::MissingRoot));
}

/// A source whose three ways of finding a path give three answers, to show which
/// wrote what a stage keeps.
#[derive(Clone, Copy)]
struct Split;

impl<'a> Record<'a> for Split {
    type At = u8;

    const ONE_PASS: bool = true;
    const EAGER_MIN: usize = 1;

    fn find<K: AsRef<str>>(self, _: &[K]) -> Result<u8, Miss> {
        Ok(1)
    }

    fn find_in(self, _: &super::Reads, _: usize) -> Result<u8, Miss> {
        Ok(2)
    }

    fn find_all<F: FnMut(usize, Result<u8, Miss>)>(self, reads: &super::Reads, mut out: F) {
        (0..reads.len()).for_each(|i| out(i, Ok(3)));
    }

    fn find_some<F: FnMut(usize, Result<u8, Miss>)>(
        self,
        reads: &super::Reads,
        wanted: &super::Wanted,
        mut out: F,
    ) -> bool {
        (0..reads.len())
            .filter(|&i| wanted.has(i))
            .for_each(|i| out(i, Ok(3)));
        false
    }

    fn find_below<K: AsRef<str>>(self, _: u8, _: &[K]) -> Result<u8, Miss> {
        Err(Miss::Malformed)
    }

    fn kind(self, _: u8) -> Result<Kind, Miss> {
        Err(Miss::Malformed)
    }

    fn value(self, _: u8) -> Result<Value<'a>, Miss> {
        Err(Miss::Malformed)
    }

    fn value_exact(self, _: u8) -> Result<Value<'a>, Miss> {
        Err(Miss::Malformed)
    }

    fn text(self, _: u8) -> Result<Cow<'a, str>, Miss> {
        Err(Miss::Malformed)
    }
}

/// A slot read alone keeps its answer when a later `at` reads the whole set.
#[test]
fn a_slot_read_alone_keeps_its_answer_when_the_set_is_read_whole() {
    let (reads, slots) = reads_and_slots(&[&["a"], &["b"], &["c"]]);
    let mut frame = [None; 3];
    let mut stage = reads.stage(Split, &mut frame);
    assert_eq!(stage.at_alone(slots[0]), Ok(2));
    assert_eq!(stage.at(slots[1]), Ok(3));
    assert_eq!(stage.at(slots[0]), Ok(2));
    assert_eq!(stage.at(slots[2]), Ok(3));
    assert_eq!(frame, [Some(Ok(2)), Some(Ok(3)), Some(Ok(3))]);
}

/// A source with no compiled form of the set reads a slot alone through `find`.
#[cfg(feature = "parse")]
#[test]
fn a_slot_of_fields_reads_alone_as_find_does() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut fields = Fields::new();
    for (name, bytes) in [("a", &b"1"[..]), ("b.c", b"x"), ("l", b"p"), ("l", b"q")] {
        fields.field(name, FieldValue::borrowed(bytes, Hint::Text));
    }
    let paths: &[&[&str]] = &[&["a"], &["b"], &["b", "c"], &["l"], &["z"]];
    let (reads, slots) = reads_and_slots(paths);
    let mut frame = [None; 5];
    let mut stage = reads.stage(&fields, &mut frame);
    for (path, &slot) in paths.iter().zip(&slots) {
        assert_eq!(stage.at_alone(slot), (&fields).find(path), "{path:?}");
    }
}

/// A slot reads in the set that made it and nowhere else, whatever its place.
#[test]
fn a_slot_of_another_set_finds_nothing() {
    let (one, one_slots) = reads_and_slots(&[&["a"], &["b"], &["c"]]);
    let (two, two_slots) = reads_and_slots(&[&["b"], &["a"], &["c"]]);
    let (same, same_slots) = reads_and_slots(&[&["a"], &["b"], &["c"]]);
    assert_eq!(one_slots[0].index(), two_slots[1].index() - 1, "overlap");
    assert_eq!(one.path(one_slots[0]), Some(&["a".to_owned()][..]));
    assert_eq!(two.path(one_slots[0]), None);
    assert_eq!(same.path(one_slots[0]), None, "the same paths, another set");
    assert_eq!(same.path(same_slots[0]), Some(&["a".to_owned()][..]));

    let json = Json::new(br#"{"a":1,"b":2,"c":3}"#);
    let mut frame = [None; 3];
    let mut stage = two.stage(json, &mut frame);
    // The frame holds `two`'s slot 0, which is `b`, before the foreign ask.
    assert_eq!(stage.at(two_slots[0]), Ok("2"));
    for foreign in one_slots {
        assert_eq!(stage.at(foreign), Err(Miss::MissingRoot));
        assert_eq!(stage.scalar(foreign), Err(Miss::MissingRoot));
    }
    assert_eq!(stage.at(two_slots[1]), Ok("1"));
}

/// A `Json` gives `find_all` to the record trait, not to the reader of a
/// compiled plan.
#[test]
fn a_json_calls_find_all_through_the_record_trait() {
    let reads = reads_of(&[&["a"], &["b", "c"], &["z"]]);
    let json = Json::new(br#"{"a":1,"b":{"c":"x"}}"#);
    let mut got = vec![None; 3];
    json.find_all(&reads, |i, found| got[i] = Some(found));
    assert_eq!(
        got,
        [
            Some(Ok("1")),
            Some(Ok(r#""x""#)),
            Some(Err(Miss::MissingRoot))
        ]
    );
}

/// A stage finds the path asked for, and reads the whole set with its first ask
/// only for a source that sets `EAGER_MIN`.
#[cfg(feature = "parse")]
#[test]
fn a_stage_reads_on_demand_unless_its_source_reads_all_at_once() {
    use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

    let mut builder = super::Reads::builder();
    builder.path(&["a"]);
    let b = builder.path(&["b"]);
    builder.path(&["c"]);
    let reads = builder.build();

    let mut frame = [None; 3];
    let json = Json::new(br#"{"a":1,"b":2,"c":3}"#);
    reads.stage(json, &mut frame).at(b).expect("b");
    assert_eq!(
        frame.iter().map(Option::is_some).collect::<Vec<_>>(),
        [false, true, false],
        "json finds the path asked for"
    );

    let asked = Asked::default();
    let mut frame = [None; 3];
    reads
        .stage(
            Eager {
                record: json,
                asked: &asked,
            },
            &mut frame,
        )
        .at(b)
        .expect("b");
    assert!(
        frame.iter().all(Option::is_some),
        "an eager source fills the frame: {frame:?}"
    );

    let mut fields = Fields::new();
    for name in ["a", "b", "c"] {
        fields.field(name, FieldValue::borrowed(b"v", Hint::Text));
    }
    let mut frame = [None; 3];
    reads.stage(&fields, &mut frame).at(b).expect("b");
    assert_eq!(
        frame.iter().map(Option::is_some).collect::<Vec<_>>(),
        [false, true, false],
        "fields find the path asked for"
    );
}
