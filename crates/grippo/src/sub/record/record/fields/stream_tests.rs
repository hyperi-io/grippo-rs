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

use super::json_tests::{again, put};
use super::stream::{self, Why};
use crate::sub::record::number::{Number, NumberReading};
use crate::sub::record::parse::{FieldBuffers, FieldSink, FieldValue, Fields, Hint};
use crate::sub::record::record::name_lists::Known;

/// Each reading at least twice, so a record is written before its names are known, as they are
/// kept and from what was kept.
const READINGS: [NumberReading; 5] = [
    NumberReading::Cel,
    NumberReading::Exact,
    NumberReading::Cel,
    NumberReading::Exact,
    NumberReading::Cel,
];

/// What the tree writer writes for `fields`.
fn tree(fields: &Fields<'_>, reading: NumberReading) -> Option<String> {
    let mut out = String::new();
    fields.write_tree(reading, &mut out).ok().map(|()| out)
}

/// The one-pass writer's answer under both readings, held to the tree's. Where it writes, the bytes
/// are the tree's after the text already in `out`. Where it gives up, `out` is as it was.
fn held(fields: &Fields<'_>) -> Result<(), Why> {
    let mut gave_up = None;
    let fields = &fields.reused();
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
            "a quoted key after a name through an empty key",
            &[(&[], "a..x"), (&[], r#"a.["x"]"#)],
            None,
        ),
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
    // A JSON value's own nesting counts on top of its name's.
    let mut refused = 0;
    for inside in 60..130 {
        let mut fields = Fields::new();
        let value = format!("{}{}", "[".repeat(inside), "]".repeat(inside));
        put(
            &mut fields,
            &vec!["a"; 20].join("."),
            format!("[{value}]"),
            Hint::Json,
        );
        put(&mut fields, "b", "v", Hint::Text);
        refused += usize::from(held(&fields).is_err());
    }
    assert!((24..60).contains(&refused), "{refused}");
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

/// The lists of names a run of records picks from. The first four hold the same names in other
/// orders or differ by one letter, so their lengths are the same, and the next two the same text
/// cut in other places.
const LISTS: [Items; 14] = [
    &[(&[], "k.aa"), (&[], "k.bb"), (&[], "k.cc"), (&[], "k.dd")],
    &[(&[], "k.aa"), (&[], "k.bb"), (&[], "k.dd"), (&[], "k.cc")],
    &[(&[], "k.aa"), (&[], "k.bb"), (&[], "k.cc"), (&[], "k.de")],
    &[(&[], "k.aa"), (&[], "k.bb"), (&[], "k.cc"), (&[], "kkdd")],
    &[(&[], "ab"), (&[], "c"), (&[], "d"), (&[], "e")],
    &[(&[], "a"), (&[], "bc"), (&[], "d"), (&[], "e")],
    &[(&[], "a"), (&[], "a"), (&[], "b"), (&[], "a.c")],
    &[(&[], "a"), (&[], "a.b"), (&[], "a.b"), (&[], r#"["q.r"]"#)],
    &[(&[], "a.b"), (&["a"], "a.b"), (&["a"], "a.c"), (&[], "d")],
    &[(&[], "a.b"), (&[], "a.b"), (&["a"], "a.c"), (&[], "d")],
    &[(&[], "a.b"), (&[], "a.b"), (&[], "a.c"), (&[], "d")],
    &[(&[], r#"["x\"y"]"#), (&[], "z")],
    &[(&[], "a"), (&[], "a.b"), (&[], "c"), (&[], "a.b")],
    &[(&[], "caf\u{e9}.x"), (&[], "caf\u{e9}.y")],
];

/// Puts record `list` of [`LISTS`] in `fields`, a value of kind `kinds[i]` under each name.
fn listed(fields: &mut Fields<'_>, list: usize, kinds: &[u8]) {
    for ((marks, name), kind) in LISTS[list].iter().zip(kinds.iter().cycle()) {
        for mark in *marks {
            again(fields, mark);
        }
        let (bytes, hint): (&[u8], _) = match kind {
            0 => (b"text \"quoted\"", Hint::Text),
            1 => (b"12", Hint::Int),
            2 => (b"not a number", Hint::Int),
            3 => (b"[1,{\"a\":[2]}]", Hint::Json),
            4 => (b"[1,", Hint::Json),
            5 => (b"\xff", Hint::Text),
            _ => (b"", Hint::Text),
        };
        fields.field_copy(name, bytes, hint);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1500))]

    /// A run of records through one set of buffers, each written as a record alone is.
    #[test]
    fn a_kept_list_writes_each_record_as_the_tree_does(
        run in proptest::collection::vec(
            (0..LISTS.len(), proptest::collection::vec(0..7_u8, 1..5)),
            1..60,
        ),
    ) {
        let mut spare = FieldBuffers::new();
        for (list, kinds) in run {
            let mut fields = std::mem::take(&mut spare).open(b"");
            listed(&mut fields, list, &kinds);
            let mut out = String::from("x");
            let got = fields.write_json(NumberReading::Exact, &mut out).ok();
            let want = tree(&fields, NumberReading::Exact);
            prop_assert_eq!(&out[1..], want.as_deref().unwrap_or_default());
            prop_assert_eq!(got.is_some(), want.is_some());
            spare = fields.close();
        }
    }
}

/// The names are kept from the first value that can be written, a shallow one, so the depth each
/// value sits at has to be kept too.
#[test]
fn a_value_too_deep_for_its_name_is_refused_from_a_kept_list() {
    let (mut spare, mut refused) = (FieldBuffers::new(), 0);
    for (i, inside) in [130, 130, 130, 1].into_iter().chain(60..130).enumerate() {
        let mut fields = std::mem::take(&mut spare).open(b"");
        let value = format!("{}{}", "[".repeat(inside), "]".repeat(inside));
        fields.field_copy(&["a"; 20].join("."), value.as_bytes(), Hint::Json);
        assert_eq!(kept(&fields), i > 3, "{inside}");
        let mut out = String::new();
        let wrote = stream::write(&fields, NumberReading::Exact, &mut out).is_ok();
        // The one-pass writer counts a name's keys twice, so it may refuse what the tree takes.
        if wrote {
            assert_eq!(Some(out), tree(&fields, NumberReading::Exact), "{inside}");
        }
        refused += usize::from(!wrote);
        spare = fields.close();
    }
    assert!((24..60).contains(&refused), "{refused}");
}

/// Whether the buffers' kept lists know the names of `fields`.
fn kept(fields: &Fields<'_>) -> bool {
    let (names, lists) = fields.name_list();
    lists.with(|lists| lists.is_some_and(|lists| matches!(lists.look(names), Known::Kept(_))))
}

/// Whether the buffers' kept lists know the names of record `list`, after a write of it.
fn known(spare: &mut FieldBuffers, list: usize) -> bool {
    let mut fields = std::mem::take(spare).open(b"");
    listed(&mut fields, list, &[0]);
    let mut out = String::new();
    let _ = fields.write_json(NumberReading::Exact, &mut out);
    let known = kept(&fields);
    *spare = fields.close();
    known
}

/// Sources that take turns, their lists of one length, are all kept.
#[test]
fn lists_of_one_length_are_kept_side_by_side() {
    let mut spare = FieldBuffers::new();
    for round in 0..5 {
        for names in [["host", "user"], ["addr", "port"], ["host", "port"]] {
            let mut fields = std::mem::take(&mut spare).open(b"");
            for name in names {
                fields.field_copy(name, b"v", Hint::Text);
            }
            assert!(kept(&fields) || round < 4, "{names:?}");
            let _ = fields.write_json(NumberReading::Exact, &mut String::new());
            spare = fields.close();
        }
    }
}

/// The room a record's list of names keeps after some writes of it, `None` where it isn't kept.
fn kept_room(fields: &Fields<'_>) -> Option<usize> {
    let (names, lists) = fields.name_list();
    for _ in 0..3 {
        let _ = fields.write_json(NumberReading::Exact, &mut String::new());
    }
    lists.with(|lists| match lists?.look(names) {
        Known::Kept(written) => Some(written.text.capacity()),
        _ => None,
    })
}

#[test]
fn a_kept_list_has_no_room_for_values_and_long_marks_arent_kept() {
    let mut fields = Fields::new();
    put(&mut fields, "a", "v".repeat(10_000_000), Hint::Text);
    let room = kept_room(&fields.reused()).unwrap();
    assert!(room < 100, "{room}");
    // Marks whose elements hold no field leave their names behind.
    let mut fields = Fields::new();
    for _ in 0..200 {
        again(&mut fields, &"n".repeat(1000));
    }
    put(&mut fields, "a", "v", Hint::Text);
    assert_eq!(kept_room(&fields.reused()), None);
}

#[test]
fn the_buffers_debug_shows_no_name_of_a_record_before() {
    let mut fields = Fields::new();
    fields.field_copy("someones_name", b"v", Hint::Text);
    let fields = fields.reused();
    assert!(kept_room(&fields).is_some());
    let shown = format!("{:?}", fields.close());
    assert!(!shown.contains("someones_name"), "{shown}");
}

/// A value that becomes the `#text` of an element that then repeats sits in three containers.
#[test]
fn a_json_value_that_becomes_text_in_a_list_counts_both_levels() {
    let mut wrote = 0;
    for inside in 120..=127 {
        let mut fields = Fields::new();
        let value = format!("{}{}", "[".repeat(inside), "]".repeat(inside));
        put(&mut fields, "a", value.as_str(), Hint::Json);
        put(&mut fields, "a.b", "v", Hint::Text);
        again(&mut fields, "a");
        put(&mut fields, "a.b", "w", Hint::Text);
        let _ = held(&fields);
        let mut out = String::new();
        if fields.write_json(NumberReading::Exact, &mut out).is_ok() {
            wrote += 1;
            let read = serde_json::from_str::<serde_json::Value>(&out);
            assert!(read.is_ok(), "{inside}: {read:?}");
        }
    }
    assert_eq!(wrote, 5);
}

#[test]
fn a_list_seen_again_is_kept_and_looked_for_less_after_a_run_of_misses() {
    let mut spare = FieldBuffers::new();
    let seen = [(); 4].map(|()| known(&mut spare, 0));
    assert_eq!(seen, [false, false, false, true]);
    let mut fields = std::mem::take(&mut spare).open(b"");
    for i in 0..200 {
        fields.clear();
        fields.field_copy(&"n".repeat(i + 1), b"v", Hint::Text);
        let _ = fields.write_json(NumberReading::Exact, &mut String::new());
    }
    spare = fields.close();
    let writes = (1..200).find(|_| known(&mut spare, 0)).unwrap();
    assert!((2..=128).contains(&writes), "{writes}");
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
