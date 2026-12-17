// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/stream_tests.rs
// Purpose:   Tests that hold the one-pass JSON writer to the tree writer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The one-pass writer held to the tree writer: the same bytes wherever it writes, and a reason
//! wherever it gives up, over names built to reach each rule and every record the corpus parses.

use proptest::prelude::*;
use proptest::strategy::ValueTree;

use super::stream::{self, Why};
use crate::sub::record::number::{Number, NumberReading};
use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};

const READINGS: [NumberReading; 2] = [NumberReading::Exact, NumberReading::Cel];

/// What the tree writer writes for `fields`.
fn tree(fields: &Fields<'_>, reading: NumberReading) -> Option<String> {
    let mut out = String::new();
    fields.write_tree(reading, &mut out).ok().map(|()| out)
}

/// The one-pass writer's answer under both readings, held to the tree's. Where it writes, the bytes
/// are the tree's after the text already in `out`. Where it gives up, `out` is as it was.
fn held(fields: &Fields<'_>) -> Result<(), Why> {
    let mut gave_up = None;
    for reading in READINGS {
        let mut out = String::from("before:");
        match stream::write(fields, reading, &mut out) {
            Ok(()) => {
                let want = tree(fields, reading);
                assert_eq!(
                    Some(out.strip_prefix("before:").unwrap_or_default()),
                    want.as_deref(),
                    "{reading:?} over {:?}",
                    rows(fields)
                );
            }
            Err(why) => {
                assert_eq!(out, "before:", "{why:?} left text in out");
                gave_up.get_or_insert(why);
            }
        }
    }
    gave_up.map_or(Ok(()), Err)
}

/// The names and values of `fields`, to say what a failure was over.
fn rows(fields: &Fields<'_>) -> Vec<(String, String)> {
    (0..fields.len())
        .map(|i| {
            (
                fields.name_at(i).unwrap_or_default().to_owned(),
                String::from_utf8_lossy(fields.bytes_at(i).unwrap_or_default()).into_owned(),
            )
        })
        .collect()
}

fn put(fields: &mut Fields<'static>, name: &str, bytes: &str, hint: Hint) {
    fields.field(name, FieldValue::owned(bytes.as_bytes().to_vec(), hint));
}

/// Marks another element of `name` before the next field, as the XML parser does.
fn again(fields: &mut Fields<'_>, name: &str) {
    fields.push_prefix(name);
    fields.repeat();
    fields.pop_prefix();
}

/// A record of text fields, each name after the marks that start before it.
fn record(items: &[(&[&str], &str)]) -> Fields<'static> {
    let mut fields = Fields::new();
    for (marks, name) in items {
        for mark in *marks {
            again(&mut fields, mark);
        }
        put(&mut fields, name, "v", Hint::Text);
    }
    fields
}

type Items = &'static [(&'static [&'static str], &'static str)];

/// A record of names and marks, and why the one-pass writer gives up on it, `None` where it writes.
struct Case {
    name: &'static str,
    items: Items,
    why: Option<Why>,
}

const fn case(name: &'static str, items: Items, why: Option<Why>) -> Case {
    Case { name, items, why }
}

/// Records the one-pass writer writes.
fn written() -> Vec<Case> {
    vec![
        case("nothing", &[], None),
        case("one value", &[(&[], "a")], None),
        case("flat keys", &[(&[], "a"), (&[], "b"), (&[], "c")], None),
        case(
            "nested keys",
            &[(&[], "a.b"), (&[], "a.c"), (&[], "d")],
            None,
        ),
        case("an empty key", &[(&[], ""), (&[], "x.")], None),
        case("a key with a leading dot", &[(&[], ".y")], None),
        case(
            "a quoted key",
            &[
                (&[], r#"["a.b"]"#),
                (&[], r#"c["d.e"]"#),
                (&[], r#"c["f"].g"#),
            ],
            None,
        ),
        case(
            "two quoted keys together",
            &[(&[], r#"["a.b"]["c.d"]"#), (&[], r#"["a.b"]["e"]"#)],
            None,
        ),
        case(
            "a value three times is a list",
            &[(&[], "a"), (&[], "a"), (&[], "a")],
            None,
        ),
        case(
            "a list, then another key, then a list",
            &[(&[], "a"), (&[], "a"), (&[], "b"), (&[], "b")],
            None,
        ),
        case(
            "a key spelled quoted and plain",
            &[(&[], r#"a["b"]"#), (&[], "a.b")],
            None,
        ),
        case(
            "a value, then names below it",
            &[(&[], "a"), (&[], "a.b")],
            None,
        ),
        case(
            "names below a value, then the value",
            &[(&[], "a.b"), (&[], "a")],
            None,
        ),
        case(
            "the value between names below it",
            &[(&[], "a.b"), (&[], "a"), (&[], "a.c")],
            None,
        ),
        case(
            "a repeat of a leaf",
            &[(&[], "a.b"), (&["a.b"], "a.b"), (&["a.b"], "a.b")],
            None,
        ),
        case(
            "a repeat of an object",
            &[(&[], "a.b.c"), (&["a.b"], "a.b.c"), (&["a.b"], "a.b.d")],
            None,
        ),
        case(
            "a repeat of the root key",
            &[(&[], "a.b"), (&["a"], "a.b"), (&["a"], "a.c")],
            None,
        ),
        case(
            "a repeat before anything is written",
            &[(&["a"], "a.b"), (&[], "a.c")],
            None,
        ),
        case(
            "a repeat after a list of values",
            &[(&[], "a.b"), (&[], "a.b"), (&["a"], "a.b")],
            None,
        ),
        case(
            "a repeat no field in its element follows",
            &[(&[], "a.b"), (&["a.b"], "c")],
            None,
        ),
    ]
}

/// Records it leaves to the tree writer, each for a reason.
fn left() -> Vec<Case> {
    use Why::{Mark, Name, Reopen, Revisit, Text};
    vec![
        case(
            "a key written again after another",
            &[(&[], "a"), (&[], "b"), (&[], "a")],
            Some(Revisit),
        ),
        case(
            "an object closed and opened again",
            &[(&[], "a.b"), (&[], "c"), (&[], "a.d")],
            Some(Revisit),
        ),
        case(
            "an object closed and at once opened again by its other spelling",
            &[(&[], "a.b"), (&[], r#"["a"].c"#)],
            Some(Reopen),
        ),
        case(
            "a value with names below it, then an element's value",
            &[
                (&[], "a.b"),
                (&[], "a.b.c"),
                (&["a.b"], "a.b"),
                (&[], "a.b.c"),
            ],
            Some(Text),
        ),
        case(
            "the value of a name with names below it, twice",
            &[(&[], "a.b"), (&[], "a"), (&[], "a")],
            Some(Text),
        ),
        case(
            "a #text key beside a value",
            &[(&[], "a"), (&[], "a.#text")],
            Some(Text),
        ),
        case(
            "a #text key, then the value",
            &[(&[], "a.#text"), (&[], "a")],
            Some(Text),
        ),
        case(
            "a list of values with names below it",
            &[(&[], "a"), (&[], "a"), (&[], "a.b")],
            Some(Text),
        ),
        case(
            "a bracket that is no quoted key",
            &[(&[], "a[0]")],
            Some(Name),
        ),
        case(
            "a name that starts with a bracket",
            &[(&[], "[0].a")],
            Some(Name),
        ),
        case(
            "a quoted key with an escape",
            &[(&[], r#"["a\"b"]"#)],
            Some(Name),
        ),
        case(
            "a quoted key that isn't closed",
            &[(&[], r#"["ab"#)],
            Some(Name),
        ),
        case(
            "a quoted key followed by text",
            &[(&[], r#"["ab"]x"#)],
            Some(Name),
        ),
        case(
            "an element after a list of values",
            &[(&[], "a"), (&[], "a"), (&["a"], "a")],
            Some(Mark),
        ),
        case(
            "two values after an element",
            &[(&[], "a"), (&["a"], "a"), (&[], "a")],
            Some(Mark),
        ),
        case(
            "a repeat of a name that isn't the previous one",
            &[(&[], "a.b"), (&[], "c"), (&["a"], "a.b")],
            Some(Mark),
        ),
        case(
            "two repeats before one field",
            &[(&[], "a.b.c"), (&["a", "a.b"], "a.b.c")],
            Some(Mark),
        ),
    ]
}

fn cases() -> Vec<Case> {
    let mut all = written();
    all.extend(left());
    all
}

#[test]
fn each_rule_has_a_case_that_reaches_it() {
    for case in cases() {
        let got = held(&record(case.items));
        assert_eq!(got.err(), case.why, "{}", case.name);
    }
}

/// A key `n` deep, `a.a.a...`, with a value at the end.
fn deep(n: usize) -> Fields<'static> {
    let mut fields = Fields::new();
    put(&mut fields, &vec!["a"; n].join("."), "v", Hint::Text);
    fields
}

#[test]
fn nesting_the_writer_can_count_is_written_and_the_rest_is_the_trees() {
    for n in [1, 2, 20, 28, 29, 30, 31, 32, 33, 40, 63, 64, 65, 66, 70] {
        let got = held(&deep(n));
        if n <= 31 {
            assert_eq!(got, Ok(()), "{n} deep");
        } else {
            assert_eq!(got, Err(Why::Deep), "{n} deep");
        }
    }
    // Past 64 the tree writer's error is the answer, and a write leaves `out` as it was.
    let mut out = String::from("x");
    assert!(deep(70).write_json(NumberReading::Exact, &mut out).is_err());
    assert_eq!(out, "x");
}

/// Values of each hint, native numbers and JSON text, in one record.
fn typed() -> Fields<'static> {
    let mut fields = Fields::new();
    for (name, bytes, hint) in [
        ("text", "plain", Hint::Text),
        ("quoted", "say \"hi\"\\ \n\t\u{1}\u{8}\u{c}", Hint::Text),
        ("accents", "caf\u{e9} \u{1f600}", Hint::Text),
        ("ip", "10.0.0.1", Hint::Ip),
        ("time", "2026-01-01T00:00:00Z", Hint::Timestamp),
        ("int", "42", Hint::Int),
        ("negative", "-7", Hint::Int),
        ("zero", "0", Hint::Int),
        ("minus zero", "-0", Hint::Int),
        ("leading zero", "007", Hint::Int),
        ("plus", "+5", Hint::Int),
        ("long", "123456789012345678", Hint::Int),
        ("longer", "1234567890123456789", Hint::Int),
        ("past u64", "123456789012345678901234567890", Hint::Int),
        ("not int", "abc", Hint::Int),
        ("empty int", "", Hint::Int),
        ("float", "1.5", Hint::Float),
        ("exponent", "1e3", Hint::Float),
        ("float int", "100000000000000000000", Hint::Float),
        ("float minus zero", "-0.0", Hint::Float),
        ("not float", "NaN", Hint::Float),
        ("dot", ".5", Hint::Float),
        ("true", "true", Hint::Bool),
        ("false", "false", Hint::Bool),
        ("not bool", "yes", Hint::Bool),
        ("json list", " [1, 2] ", Hint::Json),
        ("json string", "\"x\"", Hint::Json),
        ("json object", "{\"k\":null}", Hint::Json),
    ] {
        put(&mut fields, name, bytes, hint);
    }
    fields.number("native int", Number::Int(-9));
    fields.number("native uint", Number::UInt(u64::MAX));
    fields.number("native float", Number::Float(2.5));
    fields.number("native nan", Number::Float(f64::NAN));
    fields.number("native inf", Number::Float(f64::INFINITY));
    fields
}

#[test]
fn each_kind_of_value_is_written_as_the_tree_writes_it() {
    assert_eq!(held(&typed()), Ok(()));
}

#[test]
fn a_value_that_isnt_utf8_or_isnt_json_is_the_trees_error() {
    for (bytes, hint) in [
        (&b"ok \xff bad"[..], Hint::Text),
        (b"\xc3", Hint::Text),
        (b"[1,", Hint::Json),
        (b"\xff", Hint::Json),
        (b"\xff", Hint::Int),
    ] {
        let mut fields = Fields::new();
        fields.field("a", FieldValue::owned(b"before".to_vec(), Hint::Text));
        fields.field("b", FieldValue::owned(bytes.to_vec(), hint));
        assert_eq!(held(&fields), Err(Why::Value), "{bytes:?} {hint:?}");
        let mut out = String::new();
        assert!(fields.write_json(NumberReading::Exact, &mut out).is_err());
        assert!(out.is_empty(), "{out}");
    }
}

/// Names that reach each rule, and marks that can come before one.
const NAMES: [&str; 10] = [
    "a",
    "a.b",
    "a.b.c",
    "a.c",
    "b",
    r#"a["x.y"]"#,
    "a.#text",
    r#"["a.b"]"#,
    "c.d",
    "",
];
const MARKS: [&str; 7] = ["", "a", "a.b", "a.b.c", "b", "c", "a.c"];

/// Every record of up to three fields over the rule names, with every mark that could come before
/// each.
#[test]
fn every_short_record_over_the_rule_names() {
    let picks = NAMES.len() * MARKS.len();
    let (mut wrote, mut total) = (0, 0);
    for n in 0..=3_u32 {
        for code in 0..picks.pow(n) {
            let mut fields = Fields::new();
            let mut rest = code;
            for _ in 0..n {
                let pick = rest % picks;
                rest /= picks;
                let (name, mark) = (NAMES[pick % NAMES.len()], MARKS[pick / NAMES.len()]);
                if !mark.is_empty() {
                    again(&mut fields, mark);
                }
                put(&mut fields, name, "v", Hint::Text);
            }
            total += 1;
            wrote += usize::from(held(&fields).is_ok());
        }
    }
    eprintln!("{wrote} of {total} short records written in one pass");
    assert!(wrote * 10 > total, "{wrote} of {total}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn any_record_over_the_rule_names(
        items in proptest::collection::vec((0..NAMES.len(), 0..MARKS.len(), 0..4_u8), 0..14),
    ) {
        let mut fields = Fields::new();
        for (name, mark, kind) in items {
            if !MARKS[mark].is_empty() {
                again(&mut fields, MARKS[mark]);
            }
            match kind {
                0 => fields.number(NAMES[name], Number::Int(3)),
                1 => put(&mut fields, NAMES[name], "7", Hint::Int),
                _ => put(&mut fields, NAMES[name], "v", Hint::Text),
            }
        }
        let _ = held(&fields);
    }
}

/// A record shaped as a tree of elements, written in document order and so grouped: each name
/// holds a value or elements, and a name next to itself again is a second value or element.
#[derive(Debug, Clone)]
enum Node {
    Value(u8),
    Element(Vec<(u8, Self)>),
}

fn node() -> impl Strategy<Value = Node> {
    let leaf = (0..4_u8).prop_map(Node::Value);
    leaf.prop_recursive(4, 24, 4, |inner| {
        proptest::collection::vec((0..4_u8, inner), 0..4).prop_map(Node::Element)
    })
}

/// Writes `children` under `prefix`, a name next to itself again as a repeat.
fn emit(fields: &mut Fields<'static>, prefix: &str, children: &[(u8, Node)]) {
    let mut previous: Option<u8> = None;
    for (key, child) in children {
        let letter = char::from(b'a' + key);
        let name = if prefix.is_empty() {
            letter.to_string()
        } else {
            format!("{prefix}.{letter}")
        };
        if previous == Some(*key) {
            again(fields, &name);
        }
        previous = Some(*key);
        match child {
            Node::Value(0) => put(fields, &name, "v", Hint::Text),
            Node::Value(1) => put(fields, &name, "12", Hint::Int),
            Node::Value(2) => put(fields, &name, "true", Hint::Bool),
            Node::Value(_) => put(fields, &name, "a \"b\"", Hint::Text),
            Node::Element(inner) => emit(fields, &name, inner),
        }
    }
}

fn document() -> impl Strategy<Value = Vec<(u8, Node)>> {
    proptest::collection::vec((0..4_u8, node()), 0..5)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    #[test]
    fn records_written_in_document_order(children in document()) {
        let mut fields = Fields::new();
        emit(&mut fields, "", &children);
        let _ = held(&fields);
    }
}

#[test]
fn records_in_document_order_are_mostly_written_in_one_pass() {
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let (mut wrote, mut total) = (0, 0);
    for _ in 0..500 {
        let children = document().new_tree(&mut runner).unwrap().current();
        let mut fields = Fields::new();
        emit(&mut fields, "", &children);
        total += 1;
        wrote += usize::from(held(&fields).is_ok());
    }
    eprintln!("{wrote} of {total} document-order records written in one pass");
    assert!(wrote * 10 > total * 3, "{wrote} of {total}");
}

#[test]
fn the_scratch_is_kept_between_writes() {
    let fields = typed();
    let mut out = String::new();
    assert!(stream::write(&fields, NumberReading::Exact, &mut out).is_ok());
    let room = stream::spare_room();
    for _ in 0..3 {
        out.clear();
        assert!(stream::write(&fields, NumberReading::Exact, &mut out).is_ok());
    }
    assert!(room > 0);
    assert_eq!(stream::spare_room(), room);
}

#[cfg(all(
    feature = "format-kv",
    feature = "format-ndjson",
    feature = "format-xml"
))]
mod corpus {
    use std::collections::BTreeMap;

    use grippo_testkit::corpus;

    use super::held;
    use crate::sub::formats::format::register_stock;
    use crate::sub::plan::plan::ParsePlan;
    use crate::sub::record::parse::{FieldBuffers, Parsers};

    /// The corpus tags whose records a stock parser reads into fields.
    const TAGS: &[&str] = &[
        "syslog",
        "cef",
        "leef",
        "kv",
        "logfmt",
        "mixed",
        "access",
        "text",
        "cri",
        "ndjson",
        "json",
        "csv",
        "tsv",
        "prometheus",
        "naughty",
        "cloud-alb",
        "cloud-s3",
        "cloud-vpc",
        "w3c",
    ];

    /// Every record a chain reads, whole and cut in half, written both ways: how many the
    /// one-pass writer wrote, and how many it left to the tree for each reason.
    fn over(chain: &str, tags: &[&str]) -> (usize, BTreeMap<String, usize>) {
        let mut registry = Parsers::new();
        register_stock(&mut registry).unwrap();
        let plan = ParsePlan::from_chain(chain, &registry).unwrap();
        let mut spare = FieldBuffers::new();
        let mut gave_up = BTreeMap::new();
        let mut wrote = 0;
        corpus::for_each_record_of(tags, |r| {
            for input in [r.bytes, &r.bytes[..r.bytes.len() / 2]] {
                let mut fields = std::mem::take(&mut spare).open(input);
                plan.parse(input, &mut fields);
                match held(&fields) {
                    Ok(()) => wrote += 1,
                    Err(why) => *gave_up.entry(format!("{why:?}")).or_insert(0) += 1,
                }
                spare = fields.close();
            }
        });
        (wrote, gave_up)
    }

    #[test]
    fn every_record_a_stock_chain_reads_is_written_as_the_tree_writes_it() {
        let mut total = 0;
        for (chain, tags) in [
            ("auto*", TAGS),
            ("kv", &["kv", "syslog", "mixed", "logfmt"][..]),
            ("ndjson", &["json", "ndjson"][..]),
            ("xml", &["xml", "xml-lines"][..]),
        ] {
            let (wrote, gave_up) = over(chain, tags);
            eprintln!("{chain}: {wrote} written in one pass, left to the tree {gave_up:?}");
            total += wrote;
        }
        assert!(total > 2_000, "{total}");
    }
}
