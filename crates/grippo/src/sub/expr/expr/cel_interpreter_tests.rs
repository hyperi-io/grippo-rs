// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/oracle_tests.rs
// Purpose:   Tests that hold lowered programs to cel's interpreter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The lowered program against cel's interpreter, with the context one
//! variable per root field present, its JSON value converted by grippo's
//! number rule: int first, then uint, then double.

use std::borrow::Cow;
use std::collections::HashMap;

use proptest::prelude::*;
use serde_json::{Map, Number, Value as Json, json};

use super::{Options, Outcome, Program, ProgramSet, Value, ValueProgram};
use crate::sub::expr::record::{Kind, Miss, Record};

fn json_to_cel(json: &Json) -> cel::Value {
    match json {
        Json::Null => cel::Value::Null,
        Json::Bool(b) => cel::Value::Bool(*b),
        Json::Number(n) => n.as_i64().map_or_else(
            || {
                n.as_u64().map_or_else(
                    || cel::Value::Float(n.as_f64().unwrap_or(0.0)),
                    cel::Value::UInt,
                )
            },
            cel::Value::Int,
        ),
        Json::String(s) => cel::Value::String(s.clone().into()),
        Json::Array(a) => cel::Value::List(a.iter().map(json_to_cel).collect::<Vec<_>>().into()),
        Json::Object(o) => {
            let map: HashMap<cel::objects::Key, cel::Value> = o
                .iter()
                .map(|(k, v)| (k.clone().into(), json_to_cel(v)))
                .collect();
            cel::Value::Map(map.into())
        }
    }
}

/// Raw JSON read one path at a time through [`Json`]'s lookups, with no
/// one-pass read, as the reference the one-pass read must agree with.
#[derive(Debug, Clone, Copy)]
struct Lazy<'a>(crate::sub::expr::record::Json<'a>);

impl<'a> Record<'a> for Lazy<'a> {
    type At = &'a str;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        self.0.find(path)
    }

    fn find_below<K: AsRef<str>>(self, at: &'a str, path: &[K]) -> Result<&'a str, Miss> {
        self.0.find_below(at, path)
    }

    fn kind(self, at: &'a str) -> Result<Kind, Miss> {
        self.0.kind(at)
    }

    fn value(self, at: &'a str) -> Result<Value<'a>, Miss> {
        self.0.value(at)
    }

    fn value_exact(self, at: &'a str) -> Result<Value<'a>, Miss> {
        self.0.value_exact(at)
    }

    fn text(self, at: &'a str) -> Result<Cow<'a, str>, Miss> {
        self.0.text(at)
    }
}

/// cel's result: true, false, or `None` for an error.
fn cel_says(text: &str, record: &Json) -> Option<bool> {
    let program = cel::Program::compile(text).unwrap_or_else(|e| panic!("cel rejects {text}: {e}"));
    let mut ctx = cel::Context::default();
    if let Json::Object(roots) = record {
        for (k, v) in roots {
            ctx.add_variable_from_value(k.clone(), json_to_cel(v));
        }
    }
    match program.execute(&ctx) {
        Ok(cel::Value::Bool(b)) => Some(b),
        Ok(other) => panic!("{text} gave {other:?}, not a bool"),
        Err(_) => None,
    }
}

fn agree(text: &str, record: &Json) -> Result<(), TestCaseError> {
    agree_with(text, record, &Options::default().with_allow_regex(true))
}

fn agree_with(text: &str, record: &Json, options: &Options) -> Result<(), TestCaseError> {
    let program = Program::compile_with(text, options)
        .map_err(|r| TestCaseError::fail(format!("{text}: {r}")))?;
    let bytes = serde_json::to_vec(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let ours = match program.eval(&bytes) {
        Outcome::True => Some(true),
        Outcome::False => Some(false),
        Outcome::Error(_) => None,
    };
    prop_assert_eq!(ours, cel_says(text, record), "{} on {}", text, record);
    prop_assert_eq!(
        program.eval_record(Lazy(crate::sub::expr::record::Json::new(&bytes))),
        program.eval(&bytes),
        "{} read by sonic-rs lookups on {}",
        text,
        record
    );
    let pretty =
        serde_json::to_vec_pretty(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert_eq!(
        program.eval(&pretty),
        program.eval(&bytes),
        "{} on pretty {}",
        text,
        record
    );
    #[cfg(feature = "expr-cel")]
    engines_agree(text, &bytes, options)?;
    Ok(())
}

/// Text the lowering compiles gives the same outcome, the same error
/// included, run whole on cel's fallback.
#[cfg(feature = "expr-cel")]
fn engines_agree(text: &str, bytes: &[u8], options: &Options) -> Result<(), TestCaseError> {
    let (lowered, cel) = both_engines(text, options)?;
    same_on_both(text, (&lowered, &cel), bytes, options)
}

/// `text` lowered, and run whole on cel's fallback.
#[cfg(feature = "expr-cel")]
fn both_engines(text: &str, options: &Options) -> Result<(Program, Program), TestCaseError> {
    let lowered = Program::compile_with(text, options)
        .map_err(|r| TestCaseError::fail(format!("{text}: {r}")))?;
    let cel = Program::compile_cel(text, options)
        .map_err(|r| TestCaseError::fail(format!("cel: {text}: {r}")))?;
    Ok((lowered, cel))
}

#[cfg(feature = "expr-cel")]
fn same_on_both(
    text: &str,
    (lowered, cel): (&Program, &Program),
    bytes: &[u8],
    options: &Options,
) -> Result<(), TestCaseError> {
    let on = String::from_utf8_lossy(bytes);
    let want = lowered.eval(bytes);
    prop_assert_eq!(
        cel.eval(bytes),
        want,
        "{} on {} under {:?}",
        text,
        on,
        options
    );
    prop_assert_eq!(
        cel.eval_record(Lazy(crate::sub::expr::record::Json::new(bytes))),
        lowered.eval_record(Lazy(crate::sub::expr::record::Json::new(bytes))),
        "{} read by lookups on {} under {:?}",
        text,
        on,
        options
    );
    Ok(())
}

const PATHS: &[&str] = &["a", "b", "a.x", "a.y", "b.x", "c.x.y"];

fn path() -> impl Strategy<Value = &'static str> {
    prop::sample::select(PATHS)
}

/// A literal as CEL text.
fn literal() -> impl Strategy<Value = &'static str> {
    prop::sample::select(
        &[
            r#""""#,
            r#""q""#,
            r#""query""#,
            r#""answer""#,
            r#""Qé""#,
            r#""a\nb""#,
            r"'q'",
            r#"r"q""#,
            "0",
            "1",
            "-1",
            "5158",
            "9223372036854775807",
            "1u",
            "18446744073709551615u",
            "1.0",
            "-0.0",
            "0.5",
            "5158.0",
            "9007199254740992.0",
            "1e3",
            "true",
            "false",
            "null",
        ][..],
    )
}

fn ordered_literal() -> impl Strategy<Value = &'static str> {
    literal().prop_filter("no ordering on bool or null", |l| {
        !matches!(*l, "true" | "false" | "null")
    })
}

fn string_arg() -> impl Strategy<Value = &'static str> {
    prop::sample::select(
        &[
            r#""""#, r#""q""#, r#""que""#, r#""ery""#, r#""é""#, r#""x""#, r#""\n""#,
        ][..],
    )
}

fn leaf() -> impl Strategy<Value = String> {
    prop_oneof![
        (path(), prop::sample::select(&["x", "y"][..])).prop_map(|(p, k)| format!("has({p}.{k})")),
        (path(), prop::sample::select(&["==", "!="][..]), literal())
            .prop_map(|(p, op, l)| format!("{p} {op} {l}")),
        (
            path(),
            prop::sample::select(&["<", "<=", ">", ">="][..]),
            ordered_literal()
        )
            .prop_map(|(p, op, l)| format!("{p} {op} {l}")),
        (literal(), path()).prop_map(|(l, p)| format!("{l} == {p}")),
        (
            path(),
            prop::sample::select(&["startsWith", "endsWith", "contains"][..]),
            string_arg()
        )
            .prop_map(|(p, m, s)| format!("{p}.{m}({s})")),
        (path(), literal(), literal()).prop_map(|(p, l1, l2)| format!("{p} in [{l1}, {l2}]")),
        (path(), pattern()).prop_map(|(p, re)| format!("{p}.matches({re})")),
        (path(), pattern()).prop_map(|(p, re)| format!("matches({p}, {re})")),
        (
            prop::sample::select(&["size({})", "{}.size()", "int({})"][..]),
            path(),
            prop::sample::select(&["==", "!=", "<", "<=", ">", ">="][..]),
            count_literal(),
        )
            .prop_map(|(f, p, op, l)| format!("{} {op} {l}", f.replace("{}", p))),
    ]
}

/// A literal to compare a `size()` or `int()` with.
fn count_literal() -> impl Strategy<Value = &'static str> {
    prop::sample::select(
        &[
            "0", "1", "2", "3", "-2", "42", "-7", "5158", "1u", "2.0", "2.5", r#""q""#,
        ][..],
    )
}

/// A regex as a CEL string literal.
fn pattern() -> impl Strategy<Value = &'static str> {
    prop::sample::select(
        &[
            r#""""#,
            r#""q""#,
            r#""^q""#,
            r#""y$""#,
            r#""^qu.*y$""#,
            r#""(?i)QUERY""#,
            r#""\\d+""#,
            r#""é""#,
            r#"".""#,
            r#""an|qu""#,
            r#""^$""#,
            r#""^a\nb$""#,
            r#""[a-z]{5}""#,
        ][..],
    )
}

fn expr() -> impl Strategy<Value = String> {
    leaf().prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} && {b})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} || {b})")),
            inner.prop_map(|a| format!("!({a})")),
        ]
    })
}

fn scalar() -> impl Strategy<Value = Json> {
    prop_oneof![
        prop::sample::select(
            &[
                "",
                "q",
                "query",
                "answer",
                "Q\u{e9}",
                "a\nb",
                "xqueryx",
                "é",
                "\u{1f600}",
                "e\u{301}",
                "42",
                "-7",
                "+3",
                " 1",
                "1.5",
                "9223372036854775808"
            ][..]
        )
        .prop_map(|s| Json::String(s.to_owned())),
        prop::sample::select(&[0_i64, 1, -1, 5158, i64::MAX, i64::MIN, 3][..])
            .prop_map(|n| json!(n)),
        prop::sample::select(&[9_223_372_036_854_775_808_u64, u64::MAX][..]).prop_map(|n| json!(n)),
        prop::sample::select(
            &[
                1.0_f64,
                -0.0,
                0.5,
                5158.0,
                9_007_199_254_740_992.0,
                1e3,
                -2.5,
                42.9,
                1e19,
                9_223_372_036_854_775_808.0,
                -9_223_372_036_854_775_808.0,
            ][..]
        )
        .prop_map(|f| Number::from_f64(f).map_or(Json::Null, Json::Number)),
        any::<bool>().prop_map(Json::Bool),
        Just(Json::Null),
        prop::collection::vec(prop::sample::select(&["q", "x", "query"][..]), 0..3)
            .prop_map(|v| json!(v)),
    ]
}

fn object(depth: u32) -> BoxedStrategy<Json> {
    let value = if depth == 0 {
        scalar().boxed()
    } else {
        prop_oneof![3 => scalar(), 2 => object(depth - 1)].boxed()
    };
    prop::collection::vec((prop::sample::select(&["x", "y", "q"][..]), value), 0..3)
        .prop_map(|kvs| {
            Json::Object(
                kvs.into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect::<Map<_, _>>(),
            )
        })
        .boxed()
}

fn record() -> impl Strategy<Value = Json> {
    let root = prop_oneof![2 => scalar(), 3 => object(2)];
    prop::collection::vec((prop::sample::select(&["a", "b", "c"][..]), root), 0..4).prop_map(
        |kvs| {
            Json::Object(
                kvs.into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect::<Map<_, _>>(),
            )
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn a_lowered_program_gives_what_cel_gives(text in expr(), rec in record()) {
        agree(&text, &rec)?;
    }
}

/// An expression of [`leaf`]s and `has()` of a bare root name.
#[cfg(feature = "expr-cel")]
fn presence_expr() -> impl Strategy<Value = String> {
    let bare = prop::sample::select(&["a", "b", "c"][..]).prop_map(|r| format!("has({r})"));
    prop_oneof![4 => leaf(), 1 => bare].prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} && {b})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} || {b})")),
            inner.prop_map(|a| format!("!({a})")),
        ]
    })
}

/// A [`record`] with root keys holding a dot that [`PATHS`] spell.
#[cfg(feature = "expr-cel")]
fn dotted_record() -> impl Strategy<Value = Json> {
    let dotted = prop::sample::select(&["a.x", "a.y", "b.x", "c.x", "c.x.y"][..]);
    let value = prop_oneof![2 => scalar(), 1 => object(1)];
    (record(), prop::collection::vec((dotted, value), 0..3)).prop_map(|(mut record, keys)| {
        if let Json::Object(map) = &mut record {
            for (k, v) in keys {
                map.insert(k.to_owned(), v);
            }
        }
        record
    })
}

/// Every mix of the options that change what a field read means.
#[cfg(feature = "expr-cel")]
fn every_option() -> impl Iterator<Item = Options> {
    (0..8).map(|bits| Options {
        allow_regex: true,
        root_presence: bits & 1 != 0,
        missing_parent_false: bits & 2 != 0,
        dotted_root_keys: bits & 4 != 0,
        ..Options::default()
    })
}

#[cfg(feature = "expr-cel")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn every_option_means_the_same_on_both_engines(
        text in presence_expr(),
        rec in dotted_record(),
        bits in 0..8_usize,
    ) {
        let options = every_option().nth(bits).expect("eight mixes");
        // `has()` of a bare name lowers only under `root_presence`, as cel refuses it.
        if Program::compile_with(&text, &options).is_ok() {
            let bytes = serde_json::to_vec(&rec).map_err(|e| TestCaseError::fail(e.to_string()))?;
            engines_agree(&text, &bytes, &options)?;
        }
    }
}

/// The pilot's headline filters and tables of edge cases, each against cel.
#[test]
fn named_cases_agree_with_cel() {
    let dns = r#"event.network.direction == "outbound" && event.dns.type == "query""#;
    let either = r#"event.dns.type == "query" || event.dns.type == "answer""#;
    let neither = r#"!(event.network.direction == "outbound" && event.dns.type == "answer")"#;
    let records = [
        json!({}),
        json!({"event": {}}),
        json!({"event": {"network": {"direction": "outbound"}, "dns": {"type": "query"}}}),
        json!({"event": {"network": {"direction": "inbound"}, "dns": {"type": "answer"}}}),
        json!({"event": {"dns": {"type": "answer"}}}),
        json!({"event": null}),
        json!({"event": 3}),
        json!({"event": {"dns": {"type": 7}}}),
        json!({"f": 123}),
        json!({"f": "123"}),
        json!({"f": null}),
        json!({"f": 9_007_199_254_740_993_u64}),
        json!({"f": "a\u{0061}"}),
        json!({"f": "a\u{e9}a"}),
        json!({"a": {}}),
        json!({"a": {"b": null}}),
        json!({"a": []}),
        json!({"a": ["x", "q"]}),
        json!({"a": {"x": 1}}),
    ];
    // A list of 16 strings or more is hashed: it reads as the short one does.
    let words: Vec<String> = (0..20).map(|i| format!("\"w{i}\"")).collect();
    let long_in = format!(r#"f in [{}, "123", 7, null]"#, words.join(", "));
    let long_in_other = format!(r#"a.x in [{}, "q", 1, 2.5]"#, words.join(", "));
    let exprs = [
        long_in.as_str(),
        long_in_other.as_str(),
        dns,
        either,
        neither,
        r#"f == "123""#,
        r#"f != "123""#,
        r#"!(f == "x")"#,
        r#"!f.startsWith("1")"#,
        r#"f.contains("2")"#,
        "f == 9007199254740992.0",
        "f > 3",
        "f >= 1u",
        r#"f == "aa""#,
        "has(a.b)",
        "!has(a.b)",
        r#"a.contains("x")"#,
        r#"a.contains("q") || f == null"#,
        r#"f in ["123", 123]"#,
        "true && f == 1",
        r#"matches(f, "^1")"#,
        r#"!matches(f, "^1") || matches(a.x, "2$")"#,
        // The one match in "a\u{e9}a" is between the two bytes of its middle character.
        r#"matches(f, "(?-u:\\B)")"#,
        r#"f.matches("(?-u:\\B)")"#,
    ];
    for text in exprs {
        for rec in &records {
            if let Err(e) = agree(text, rec) {
                panic!("{e}");
            }
        }
    }
}

/// `size()` and `int()` at their edges, each against cel and its error kind.
#[test]
fn size_and_int_edges_agree_with_cel() {
    use super::EvalError;

    let error = Outcome::Error;
    let cases: &[(&str, Json, Outcome)] = &[
        ("size(s) == 2", json!({"s": "\u{e9}\u{e9}"}), Outcome::True),
        ("size(s) == 4", json!({"s": "\u{e9}\u{e9}"}), Outcome::False),
        ("s.size() == 1", json!({"s": "\u{1f600}"}), Outcome::True),
        ("s.size() == 4", json!({"s": "\u{1f600}"}), Outcome::False),
        ("size(s) == 2", json!({"s": "e\u{301}"}), Outcome::True),
        (
            "size(s) == 2",
            json!({"s": "\u{1f600}\u{10ffff}"}),
            Outcome::True,
        ),
        ("size(s) == 2", json!({"s": "a\u{0}"}), Outcome::True),
        ("size(s) == 0", json!({"s": ""}), Outcome::True),
        ("size(l) == 0", json!({"l": []}), Outcome::True),
        ("size(m) == 0", json!({"m": {}}), Outcome::True),
        (
            "size(l) == 3",
            json!({"l": [1, [2, 3], {"a": 4}]}),
            Outcome::True,
        ),
        (
            "size(m.n) > 1",
            json!({"m": {"n": {"a": 1, "b": [], "c": null}}}),
            Outcome::True,
        ),
        ("size(s) == 0", json!({}), error(EvalError::MissingRoot)),
        (
            "size(m.s) == 0",
            json!({"m": {}}),
            error(EvalError::MissingField),
        ),
        (
            "size(n) == 0",
            json!({"n": null}),
            error(EvalError::TypeMismatch),
        ),
        (
            "size(n) == 1",
            json!({"n": 7}),
            error(EvalError::TypeMismatch),
        ),
        ("int(s) == 42", json!({"s": "42"}), Outcome::True),
        ("int(s) == 3", json!({"s": "+3"}), Outcome::True),
        (
            "int(s) == 0",
            json!({"s": ""}),
            error(EvalError::Conversion),
        ),
        (
            "int(s) == 1",
            json!({"s": " 1"}),
            error(EvalError::Conversion),
        ),
        (
            "int(s) == 1",
            json!({"s": "1.5"}),
            error(EvalError::Conversion),
        ),
        (
            "int(s) > 0",
            json!({"s": "abc"}),
            error(EvalError::Conversion),
        ),
        (
            "int(s) > 0",
            json!({"s": "9223372036854775808"}),
            error(EvalError::Conversion),
        ),
        ("int(d) == 2", json!({"d": 2.9}), Outcome::True),
        ("int(d) == -2", json!({"d": -2.9}), Outcome::True),
        ("int(d) > 0", json!({"d": 1e19}), error(EvalError::Overflow)),
        (
            "int(d) > 0",
            json!({"d": 9_223_372_036_854_775_808.0}),
            error(EvalError::Overflow),
        ),
        (
            "int(d) < 0",
            json!({"d": -9_223_372_036_854_775_808.0}),
            error(EvalError::Overflow),
        ),
        (
            "int(u) > 0",
            json!({"u": u64::MAX}),
            error(EvalError::Overflow),
        ),
        ("int(i) == -1", json!({"i": -1}), Outcome::True),
        (
            "int(b) == 1",
            json!({"b": true}),
            error(EvalError::TypeMismatch),
        ),
        (
            "int(l) == 1",
            json!({"l": [1]}),
            error(EvalError::TypeMismatch),
        ),
        ("int(x) == 1", json!({}), error(EvalError::MissingRoot)),
        (r#"int(s) == "42""#, json!({"s": "42"}), Outcome::False),
        ("int(s) == 42u", json!({"s": "42"}), Outcome::True),
        ("size(s) > 1.5", json!({"s": "ab"}), Outcome::True),
        (
            "s == 1 || int(s) == 1",
            json!({"s": "x"}),
            error(EvalError::Conversion),
        ),
        (
            "size(s) == 1 || int(s) == 1",
            json!({"s": "x"}),
            Outcome::True,
        ),
    ];
    for (text, record, want) in cases {
        let program = Program::compile(text).expect(text);
        let bytes = serde_json::to_vec(record).expect("serialises");
        assert_eq!(program.eval(&bytes), *want, "{text} on {record}");
        assert_eq!(
            cel_says(text, record),
            want_cel(*want),
            "cel: {text} on {record}"
        );
        if let Err(e) = agree(text, record) {
            panic!("{e}");
        }
    }
}

/// `int()` of text: the digits it sums in line, the sign it reads and the text it
/// refuses, each against cel.
#[test]
fn int_of_text_agrees_with_cel() {
    use super::EvalError;

    let read: &[(&str, &str)] = &[
        ("-7", "int(s) == -7"),
        ("007", "int(s) == 7"),
        ("-0", "int(s) == 0"),
        ("999999999999999999", "int(s) == 999999999999999999"),
        ("-999999999999999999", "int(s) == -999999999999999999"),
        ("9223372036854775807", "int(s) == 9223372036854775807"),
        ("-9223372036854775808", "int(s) < 0"),
        ("1234567", "int(s) == 1234567"),
        ("12345678", "int(s) == 12345678"),
        ("123456789", "int(s) == 123456789"),
        ("1234567890123456", "int(s) == 1234567890123456"),
        ("-12345678901234567", "int(s) == -12345678901234567"),
        ("00000000", "int(s) == 0"),
        ("99999999", "int(s) == 99999999"),
    ];
    let refused = [
        "+",
        "-",
        "12a",
        "1_0",
        "\u{663}",
        "--1",
        "1234567:",
        "/2345678",
        "12345678a",
        "1234567890123456/",
        "1234567\u{e9}",
        "\u{e9}2345678",
    ];
    let cases = read
        .iter()
        .map(|&(s, text)| (text, s, Outcome::True))
        .chain(refused.map(|s| ("int(s) > 0", s, Outcome::Error(EvalError::Conversion))));
    for (text, s, want) in cases {
        let record = json!({ "s": s });
        let program = Program::compile(text).expect(text);
        let bytes = serde_json::to_vec(&record).expect("serialises");
        assert_eq!(program.eval(&bytes), want, "{text} on {record}");
        assert_eq!(
            cel_says(text, &record),
            want_cel(want),
            "cel: {text} on {record}"
        );
        if let Err(e) = agree(text, &record) {
            panic!("{e}");
        }
    }
}

/// cel's value, or `None` for an error.
fn cel_value(text: &str, record: &Json) -> Option<cel::Value> {
    let program = cel::Program::compile(text).unwrap_or_else(|e| panic!("cel rejects {text}: {e}"));
    let mut ctx = cel::Context::default();
    if let Json::Object(roots) = record {
        for (k, v) in roots {
            ctx.add_variable_from_value(k.clone(), json_to_cel(v));
        }
    }
    program.execute(&ctx).ok()
}

fn as_cel(v: &Value<'_>) -> cel::Value {
    match v {
        Value::Str(s) => cel::Value::String(s.to_string().into()),
        Value::Int(n) => cel::Value::Int(*n),
        Value::UInt(n) => cel::Value::UInt(*n),
        Value::Float(n) => cel::Value::Float(*n),
        Value::Bool(b) => cel::Value::Bool(*b),
        Value::Null => cel::Value::Null,
        Value::List(text) | Value::Map(text) => {
            let json: Json = serde_json::from_str(text).unwrap_or_else(|e| panic!("{v:?}: {e}"));
            let list = matches!(v, Value::List(_));
            assert!(
                if list {
                    json.is_array()
                } else {
                    json.is_object()
                },
                "{v:?}"
            );
            json_to_cel(&json)
        }
    }
}

fn agree_value(text: &str, record: &Json) -> Result<(), TestCaseError> {
    agree_value_with(text, record, &Options::default().with_allow_regex(true))
}

fn agree_value_with(text: &str, record: &Json, options: &Options) -> Result<(), TestCaseError> {
    let program = ValueProgram::compile_with(text, options)
        .map_err(|r| TestCaseError::fail(format!("{text}: {r}")))?;
    let bytes = serde_json::to_vec(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let ours = program.eval(&bytes).map(|v| as_cel(&v));
    let lazy = program
        .eval_record(Lazy(crate::sub::expr::record::Json::new(&bytes)))
        .map(|v| as_cel(&v));
    prop_assert_eq!(
        &lazy,
        &ours,
        "{} read by sonic-rs lookups on {}",
        text,
        record
    );
    #[cfg(feature = "expr-cel")]
    {
        let cel = ValueProgram::compile_cel(text, options)
            .map_err(|r| TestCaseError::fail(format!("cel: {text}: {r}")))?;
        let lowered = program.eval(&bytes).map(|v| as_cel(&v));
        let fallback = cel.eval(&bytes).map(|v| as_cel(&v));
        prop_assert_eq!(
            lowered,
            fallback,
            "{} on {}: lowered, then cel's fallback",
            text,
            record
        );
    }
    prop_assert_eq!(ours.ok(), cel_value(text, record), "{} on {}", text, record);
    Ok(())
}

fn value_atom() -> impl Strategy<Value = String> {
    prop_oneof![
        path().prop_map(str::to_owned),
        literal().prop_map(str::to_owned)
    ]
}

fn value_expr() -> impl Strategy<Value = String> {
    prop_oneof![
        value_atom(),
        (value_atom(), value_atom()).prop_map(|(a, b)| format!("{a} + {b}")),
        (expr(), value_atom(), value_atom()).prop_map(|(c, a, b)| format!("{c} ? {a} : {b}")),
        (expr(), value_atom(), expr(), value_atom(), value_atom())
            .prop_map(|(c1, a, c2, b, d)| format!("{c1} ? {a} : {c2} ? {b} : {d}")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn a_lowered_value_gives_what_cel_gives(text in value_expr(), rec in record()) {
        agree_value(&text, &rec)?;
    }
}

/// The loader's computed columns, each against cel.
#[test]
fn computed_columns_agree_with_cel() {
    let exprs = [
        r#"risk_score > 80 ? "high" : risk_score > 40 ? "medium" : "low""#,
        r#"src_ip.startsWith("10.") || src_ip.startsWith("192.168.")"#,
        "bytes_in + bytes_out",
        r#"value + "_enriched""#,
        r#"risk_score > 90 ? "critical" : "ok""#,
    ];
    let records = [
        json!({}),
        json!({"risk_score": 95, "src_ip": "10.0.0.1", "bytes_in": 10, "bytes_out": 20, "value": "v"}),
        json!({"risk_score": 50.5, "src_ip": "8.8.8.8", "bytes_in": 10, "bytes_out": 2.5, "value": 3}),
        json!({"risk_score": "high", "bytes_in": i64::MAX, "bytes_out": 1}),
        json!({"bytes_in": [1], "bytes_out": [2, 3]}),
        json!({"bytes_in": [1], "bytes_out": {"k": 1}}),
        json!({"bytes_in": {"k": 1}, "bytes_out": [1]}),
        json!({"bytes_in": {"k": 1}, "bytes_out": {"j": 1}}),
    ];
    for text in exprs {
        for rec in &records {
            if let Err(e) = agree_value(text, rec) {
                panic!("{e}");
            }
        }
    }
}

/// A set's matches are exactly the filters that are true alone, and its
/// outcomes are what each filter gives alone.
fn agree_set(texts: &[String], record: &Json) -> Result<(), TestCaseError> {
    let options = Options::default().with_allow_regex(true);
    let set =
        ProgramSet::compile(texts, &options).map_err(|r| TestCaseError::fail(r.to_string()))?;
    prop_assert!(set.refused().is_empty(), "{:?}", set.refused());
    let bytes = serde_json::to_vec(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let each: Vec<Option<Outcome>> = texts
        .iter()
        .map(|t| {
            Program::compile_with(t, &options)
                .ok()
                .map(|p| p.eval(&bytes))
        })
        .collect();
    let alone: Vec<usize> = (0..texts.len())
        .filter(|&i| each[i] == Some(Outcome::True))
        .collect();
    let (mut got, mut lazy) = (Vec::new(), Vec::new());
    set.matching(&bytes, &mut got);
    set.matching_record(Lazy(crate::sub::expr::record::Json::new(&bytes)), &mut lazy);
    let (mut outcomes, mut lazy_outcomes) = (Vec::new(), Vec::new());
    set.outcomes(&bytes, &mut outcomes);
    set.outcomes_record(
        Lazy(crate::sub::expr::record::Json::new(&bytes)),
        &mut lazy_outcomes,
    );
    prop_assert_eq!(&outcomes, &each, "outcomes of {:?} on {}", texts, record);
    prop_assert_eq!(
        &lazy_outcomes,
        &each,
        "outcomes of {:?} read by sonic-rs lookups on {}",
        texts,
        record
    );
    prop_assert_eq!(
        &got,
        &lazy,
        "{:?} read by sonic-rs lookups on {}",
        texts,
        record
    );
    prop_assert_eq!(
        set.first(&bytes),
        alone.first().copied(),
        "first of {:?}",
        texts
    );
    prop_assert_eq!(
        set.first_record(Lazy(crate::sub::expr::record::Json::new(&bytes))),
        alone.first().copied(),
        "first of {:?} by lookups",
        texts
    );
    prop_assert_eq!(got, alone, "{:?} on {}", texts, record);
    Ok(())
}

fn equals() -> impl Strategy<Value = String> {
    (
        path(),
        prop::sample::select(&[r#""q""#, r#""query""#, r#""answer""#, r#""""#][..]),
    )
        .prop_map(|(p, l)| format!("{p} == {l}"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn a_set_matches_what_each_filter_matches_alone(
        texts in prop::collection::vec(prop_oneof![3 => equals(), 1 => expr()], 1..30),
        rec in record(),
    ) {
        agree_set(&texts, &rec)?;
    }
}

#[cfg(feature = "parse")]
/// The record's fields as a parser writes them: one dotted name per scalar,
/// an array, null or empty object as its JSON text.
fn flatten(record: &Json) -> crate::sub::expr::parse::Fields<'static> {
    use crate::sub::expr::parse::{FieldSink, FieldValue, Fields, Hint};

    fn put(name: &str, value: &Json, out: &mut Fields<'static>) {
        let (bytes, hint) = match value {
            Json::Object(map) if !map.is_empty() => {
                for (k, v) in map {
                    put(&format!("{name}.{k}"), v, out);
                }
                return;
            }
            Json::String(s) => (s.clone().into_bytes(), Hint::Text),
            Json::Number(n) if n.is_f64() => (n.to_string().into_bytes(), Hint::Float),
            Json::Number(n) => (n.to_string().into_bytes(), Hint::Int),
            Json::Bool(b) => (b.to_string().into_bytes(), Hint::Bool),
            other => (other.to_string().into_bytes(), Hint::Json),
        };
        out.field(name, FieldValue::owned(bytes, hint));
    }
    let mut out = Fields::new();
    if let Json::Object(map) = record {
        for (k, v) in map {
            put(k, v, &mut out);
        }
    }
    out
}

#[cfg(feature = "parse")]
/// Every filter, value and set gives the same answer, errors included, over
/// the record's JSON and over its fields as a parser writes them.
fn agree_on_fields(text: &str, value: &str, record: &Json) -> Result<(), TestCaseError> {
    let options = Options::default().with_allow_regex(true);
    let bytes = serde_json::to_vec(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let fields = flatten(record);
    let program = Program::compile_with(text, &options)
        .map_err(|r| TestCaseError::fail(format!("{text}: {r}")))?;
    prop_assert_eq!(
        program.eval_record(&fields),
        program.eval(&bytes),
        "{} on {:?}",
        text,
        fields
    );
    let set =
        ProgramSet::compile(&[text], &options).map_err(|r| TestCaseError::fail(r.to_string()))?;
    let (mut ours, mut theirs) = (Vec::new(), Vec::new());
    set.matching_record(&fields, &mut ours);
    set.matching(&bytes, &mut theirs);
    prop_assert_eq!(ours, theirs, "set of {} on {:?}", text, fields);
    let program = ValueProgram::compile_with(value, &options)
        .map_err(|r| TestCaseError::fail(format!("{value}: {r}")))?;
    let ours = program.eval_record(&fields).map(|v| as_cel(&v));
    let theirs = program.eval(&bytes).map(|v| as_cel(&v));
    prop_assert_eq!(ours, theirs, "{} on {:?}", value, fields);
    Ok(())
}

#[cfg(feature = "parse")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn fields_give_what_their_json_gives(
        text in expr(),
        value in value_expr(),
        rec in record(),
    ) {
        agree_on_fields(&text, &value, &rec)?;
    }
}

#[cfg(feature = "parse")]
/// The JSON record a parser chain's fields stand for, built by splitting each
/// name at its dots: a name written twice is an array.
fn nest(fields: &crate::sub::expr::parse::Fields<'_>) -> Json {
    use crate::sub::expr::parse::Hint;

    let mut root = Map::new();
    for (name, value) in fields.iter() {
        let text = String::from_utf8(value.bytes.to_vec()).unwrap_or_default();
        let leaf = match value.hint {
            Hint::Json => serde_json::from_str(&text).unwrap_or(Json::Null),
            Hint::Int | Hint::Float => serde_json::from_str::<Number>(&text)
                .map_or_else(|_| Json::String(text.clone()), Json::Number),
            Hint::Bool if text == "true" || text == "false" => Json::Bool(text == "true"),
            _ => Json::String(text),
        };
        let keys: Vec<&str> = name.split('.').collect();
        let Some((last, parents)) = keys.split_last() else {
            continue;
        };
        let mut at = &mut root;
        for key in parents {
            let next = at
                .entry((*key).to_owned())
                .or_insert_with(|| Json::Object(Map::new()));
            let Json::Object(map) = next else {
                panic!("{name} runs below a value");
            };
            at = map;
        }
        match at.get_mut(*last) {
            Some(Json::Array(items)) => items.push(leaf),
            Some(first) => *first = Json::Array(vec![first.take(), leaf]),
            None => {
                at.insert((*last).to_owned(), leaf);
            }
        }
    }
    Json::Object(root)
}

#[cfg(all(feature = "format-cef", feature = "format-syslog"))]
/// Filters over the fields of a `syslog > cef` chain give what they give over
/// the equal JSON record, errors included, and what cel gives there.
#[test]
fn a_syslog_cef_chain_reads_as_its_json_record() {
    use crate::sub::expr::format;
    use crate::sub::expr::parse::{Fields, ParsePlan, Parsers};

    use super::EvalError;

    let mut registry = Parsers::new();
    format::register_stock(&mut registry).expect("stock parsers register");
    let plan = ParsePlan::from_chain("syslog > cef", &registry).expect("the chain compiles");
    let line =
        b"<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=bob";
    let mut fields = Fields::new();
    plan.parse(line, &mut fields);
    let record = nest(&fields);
    assert_eq!(record["cef"]["src"], json!("10.0.0.1"), "{record}");
    assert_eq!(record["severity"], json!(6), "{record}");
    let bytes = serde_json::to_vec(&record).expect("serialises");
    let error = Outcome::Error;
    let cases: &[(&str, Outcome)] = &[
        (r#"cef.name == "login ok""#, Outcome::True),
        (
            r#"cef.src.startsWith("10.") && hostname == "fw01""#,
            Outcome::True,
        ),
        (r#"cef.suser in ["alice", "bob"]"#, Outcome::True),
        (
            r#"cef.device_vendor == "Acme" || cef.dst == "x""#,
            Outcome::True,
        ),
        (r#"cef.src.matches("^10\\.0\\.")"#, Outcome::True),
        ("severity == 6 && pri > 100", Outcome::True),
        (r#"cef.severity == "5""#, Outcome::True),
        ("cef.severity == 5", Outcome::False),
        (r#"cef == "x""#, Outcome::False),
        ("has(cef.suser) && !has(cef.dst)", Outcome::True),
        ("has(cef.dst)", Outcome::False),
        ("cef.severity > 3", error(EvalError::TypeMismatch)),
        (r#"cef.contains("x")"#, error(EvalError::TypeMismatch)),
        ("has(cef.name.x)", error(EvalError::TypeMismatch)),
        (r#"cef.dst == "x""#, error(EvalError::MissingField)),
        ("cef.name.x == 1", error(EvalError::MissingField)),
        (r#"leef.src == "x""#, error(EvalError::MissingRoot)),
        (r#"!has(cef.dst) || cef.dst == "x""#, Outcome::True),
    ];
    let options = Options::default().with_allow_regex(true);
    for &(text, want) in cases {
        let program = Program::compile_with(text, &options).expect(text);
        assert_eq!(program.eval_record(&fields), want, "{text} on {record}");
        assert_eq!(program.eval(&bytes), want, "{text} on the JSON {record}");
        assert_eq!(
            cel_says(text, &record),
            want_cel(want),
            "cel: {text} on {record}"
        );
    }
    let presence = Options {
        root_presence: true,
        ..Options::default()
    };
    for (text, want) in [("has(cef)", true), ("has(leef)", false)] {
        let program = Program::compile_with(text, &presence).expect(text);
        assert_eq!(program.matches_record(&fields), want, "{text}");
        assert_eq!(program.matches(&bytes), want, "{text} on the JSON");
    }
    let texts: Vec<&str> = cases.iter().map(|(t, _)| *t).collect();
    let set = ProgramSet::compile(&texts, &options).expect("the set compiles");
    let (mut ours, mut theirs) = (Vec::new(), Vec::new());
    set.matching_record(&fields, &mut ours);
    set.matching(&bytes, &mut theirs);
    assert_eq!(ours, theirs);
    for value in [
        r#"cef.src + ":" + cef.suser"#,
        r#"severity > 3 ? "high" : "low""#,
        "cef",
        "pri + facility",
    ] {
        let program = ValueProgram::compile(value).expect(value);
        let ours = program.eval_record(&fields).map(|v| as_cel(&v));
        assert_eq!(ours, program.eval(&bytes).map(|v| as_cel(&v)), "{value}");
        assert_eq!(ours.ok(), cel_value(value, &record), "cel: {value}");
    }
}

/// A raw line reads as the record `{"message": line}`, and a field it lacks
/// is cel's error for that record.
#[test]
fn a_raw_line_reads_as_its_message_field() {
    use crate::sub::expr::record::Line;

    use super::EvalError;

    let line = "login denied for bob from 10.0.0.1";
    let record = json!({ "message": line });
    let bytes = serde_json::to_vec(&record).expect("serialises");
    let error = Outcome::Error;
    let cases: &[(&str, Outcome)] = &[
        (r#"message.contains("denied")"#, Outcome::True),
        (
            r#"message.startsWith("login") && !message.endsWith("x")"#,
            Outcome::True,
        ),
        (r#"message.matches("from [0-9.]+$")"#, Outcome::True),
        (r#"message == "login""#, Outcome::False),
        ("message > 3", error(EvalError::TypeMismatch)),
        ("has(message.x)", error(EvalError::TypeMismatch)),
        (r#"msg.contains("denied")"#, error(EvalError::MissingRoot)),
        (r#"message.x == "y""#, error(EvalError::MissingField)),
        (r#"msg == "x" || message.contains("bob")"#, Outcome::True),
    ];
    let options = Options::default().with_allow_regex(true);
    for &(text, want) in cases {
        let program = Program::compile_with(text, &options).expect(text);
        assert_eq!(
            program.eval_record(Line::new(line.as_bytes())),
            want,
            "{text}"
        );
        assert_eq!(program.eval(&bytes), want, "{text} on the JSON");
        assert_eq!(cel_says(text, &record), want_cel(want), "cel: {text}");
        let renamed = Program::compile_with(&text.replace("message", "raw"), &options).expect(text);
        assert_eq!(
            renamed.eval_record(Line::named(line.as_bytes(), "raw")),
            want,
            "{text} on a line named raw"
        );
    }
    let presence = Options {
        root_presence: true,
        ..Options::default()
    };
    for (text, want) in [("has(message)", true), ("has(msg)", false)] {
        let program = Program::compile_with(text, &presence).expect(text);
        assert_eq!(
            program.matches_record(Line::new(line.as_bytes())),
            want,
            "{text}"
        );
        assert_eq!(program.matches(&bytes), want, "{text} on the JSON");
    }
    let bad = Line::new(b"bad \xff byte");
    let program = Program::compile(r#"message.contains("bad")"#).expect("compiles");
    assert_eq!(program.eval_record(bad), error(EvalError::Malformed));
    let value = ValueProgram::compile(r#"message + "!""#).expect("compiles");
    assert_eq!(
        value.eval_record(Line::new(b"up")),
        Ok(Value::Str("up!".into()))
    );
}

/// cel's answer for an outcome: `None` for any error.
const fn want_cel(outcome: Outcome) -> Option<bool> {
    match outcome {
        Outcome::True => Some(true),
        Outcome::False => Some(false),
        Outcome::Error(_) => None,
    }
}

/// Text nested to every depth cel takes compiles on a 1 MiB thread, as a
/// Windows main thread is, and shallow text on a 192 KiB one, with and
/// without the fallback. Malformed text has
/// one class either way, refused text is cel's to class, and past
/// [`super::fallback::MAX_BRACKETS`] brackets deep both are `Limit`. The
/// shapes: four the lowering refuses, one more with a literal of more `(`
/// than cel takes, a syntax error, unclosed brackets, which 0.4.0's debug
/// builds overflowed from 6 deep on cel's parser, and malformed operator and
/// member chains with no brackets, which cel's parser recurses through too.
/// At the test profile's opt-level 1 this and the chain test below overflow
/// when `on_stack` stops growing the stack, so neither takes a `by_hand_` name.
#[cfg(feature = "expr-cel")]
#[test]
fn deep_text_compiles_on_a_small_stack() {
    use crate::sub::core::ErrorClass;

    use super::Fallback;
    use super::fallback::MAX_BRACKETS;

    let literal = format!(" == 2 || a == '{}'", "(".repeat(MAX_BRACKETS + 1));
    let shapes: [(&str, &str, &str, &str); 9] = [
        ("(", ")", "a + 1", " == 2"),
        ("(", ")", "a + 1", &literal),
        ("[", "]", "a + 1", " == []"),
        ("f(", ")", "a", " == 1"),
        ("{1: ", "}", "a + 1", " == {}"),
        ("(", ")", "a + 1 b", " == 2"),
        ("(", "", "a ==", ""),
        ("1 + ", "", "a b", " == 2"),
        ("", ".b", "a", " c == 2"),
    ];
    let mut wrong = Vec::new();
    for ((open, close, core, tail), (stack, deepest)) in shapes.into_iter().flat_map(|shape| {
        [
            (shape, (1 << 20, MAX_BRACKETS + 1)),
            (shape, (192 << 10, 8)),
        ]
    }) {
        for depth in 1..=deepest {
            let text = format!("{}{core}{}{tail}", open.repeat(depth), close.repeat(depth));
            let classes = std::thread::Builder::new()
                .stack_size(stack)
                .spawn({
                    let text = text.clone();
                    move || {
                        let refuse = Options::default();
                        let cel = Options::default().with_fallback(Fallback::Cel);
                        [
                            Program::compile_with(&text, &refuse)
                                .err()
                                .map(|r| r.class()),
                            Program::compile_with(&text, &cel).err().map(|r| r.class()),
                            ValueProgram::compile_with(&text, &refuse)
                                .err()
                                .map(|r| r.class()),
                        ]
                    }
                })
                .unwrap()
                .join()
                .unwrap();
            let [refused, cel, _] = classes;
            let nested = open.contains(['(', '[', '{']);
            let right = if nested && depth > MAX_BRACKETS {
                refused == Some(ErrorClass::Limit) && cel == refused
            } else {
                refused == Some(ErrorClass::Refused) || (refused.is_some() && cel == refused)
            };
            if !right {
                wrong.push(format!("{stack} {depth} {text:?}: {classes:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Bracket-free chains far past cel's depth compile on a 64 KiB thread: cel's
/// parser caps operand and ternary depth at 96 and runs `!` and `-` flat, and
/// each `?` sizes the parser's stack as a bracket does. Without `on_stack` the
/// chains overflow below 128 KiB at opt-level 1.
#[cfg(feature = "expr-cel")]
#[test]
fn long_chains_compile_on_a_small_stack() {
    use crate::sub::core::ErrorClass;

    use super::Fallback;

    let limit = Some(ErrorClass::Limit);
    let malformed = Some(ErrorClass::Malformed);
    // Each chain stays under the 100,000 code points a text may hold.
    let shapes = [
        (vec!["a"; 45_000].join("+"), limit, limit),
        (format!("{}a", "!".repeat(90_000)), None, malformed),
        (format!("{}a", "-".repeat(90_000)), None, malformed),
        (format!("a{}", ".b".repeat(45_000)), limit, limit),
        (format!("{}b", "a ? b : ".repeat(10_000)), limit, limit),
    ];
    let mut wrong = Vec::new();
    for (chain, plain, with_tail) in shapes {
        for (text, want) in [(chain.clone(), plain), (format!("{chain} x"), with_tail)] {
            let got = std::thread::Builder::new()
                .stack_size(64 << 10)
                .spawn(move || {
                    let cel = Options::default().with_fallback(Fallback::Cel);
                    [
                        Program::compile_with(&text, &Options::default())
                            .err()
                            .map(|r| r.class()),
                        Program::compile_with(&text, &cel).err().map(|r| r.class()),
                    ]
                })
                .unwrap()
                .join()
                .unwrap();
            // A refusal reads as cel's class wherever cel's parser rejects the text.
            if got != [want.or(Some(ErrorClass::Refused)), want] {
                wrong.push(format!("{:?}: {got:?}", &chain[..12]));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A ternary sizes the parser's stack while its else arm is open: nested ones
/// add up, siblings in a list or call don't.
#[cfg(feature = "expr-cel")]
#[test]
fn only_open_ternaries_add_levels() {
    use super::fallback::{Nesting, nesting};
    use super::lex;

    let siblings = format!("[{}]", vec!["a ? b : c"; 200].join(", "));
    let nested = format!("{}b", "a ? b : ".repeat(200));
    let wrapped = "f((a ? b : c), a ? b : c) ? d : e";
    for (text, want) in [
        (
            siblings.as_str(),
            Nesting {
                brackets: 1,
                levels: 2,
            },
        ),
        (
            nested.as_str(),
            Nesting {
                brackets: 0,
                levels: 200,
            },
        ),
        (
            wrapped,
            Nesting {
                brackets: 2,
                levels: 3,
            },
        ),
        (
            "'a ? b : c'",
            Nesting {
                brackets: 0,
                levels: 0,
            },
        ),
    ] {
        assert_eq!(nesting(&lex::lex(text)), want, "{text:?}");
    }
}

/// Whether cel's own parser, at its recursion limit of [`MAX_CHAIN`], refuses
/// `text` for nesting too deep.
#[cfg(feature = "expr-cel")]
fn cel_refuses_for_depth(text: &str) -> bool {
    use super::fallback::MAX_CHAIN;

    // The setter counts one level past the figure it's given.
    let limit = u16::try_from(MAX_CHAIN - 1).expect("MAX_CHAIN fits a u16");
    cel::parser::Parser::new()
        .max_recursion_depth(limit)
        .parse(text)
        .is_err_and(|e| e.errors.iter().any(super::program::past_depth))
}

/// The chain count is a lower bound on the levels cel's parser nests: every
/// text it flags is one cel refuses, and every text it leaves alone is one
/// cel takes, a chain of exactly [`MAX_CHAIN`] and chains summing to more
/// than it that are each under it included. A run of operators of one kind
/// counts, and a looser operator, a bracket, a comma, `?` or `:` ends the
/// tighter runs.
#[cfg(feature = "expr-cel")]
#[test]
#[allow(clippy::too_many_lines, reason = "one table, a row a shape")]
fn the_chain_count_never_passes_the_depth_cel_nests() {
    use super::fallback::{MAX_CHAIN, chained_past_limit};
    use super::lex;

    let over = MAX_CHAIN + 1;
    let under = MAX_CHAIN - 50;
    let run = |join: &str, n: usize| vec!["a"; n + 1].join(join);
    let long_sum = run(" + ", over);
    let rows: Vec<(&str, String, bool)> = vec![
        ("selects", format!("a{}", ".b".repeat(over)), true),
        ("indexes", format!("a{}", "[0]".repeat(over)), true),
        ("method calls", format!("a{}", ".f()".repeat(over)), true),
        ("sums", long_sum.clone(), true),
        ("differences", run(" - ", over), true),
        ("products", run(" * ", over), true),
        ("quotients", run(" / ", over), true),
        ("remainders", run(" % ", over), true),
        ("comparisons", run(" == ", over), true),
        ("in tests", run(" in ", over), true),
        (
            "products inside a sum",
            vec!["a * a"; over + 1].join(" + "),
            true,
        ),
        ("a chain in a call", format!("f({long_sum})"), true),
        ("a chain in an index", format!("a[{long_sum}]"), true),
        ("a chain in a list", format!("[1, {long_sum}]"), true),
        ("a chain in a map", format!("{{1: {long_sum}}}"), true),
        (
            "a chain after a ternary",
            format!("a ? b : {long_sum}"),
            true,
        ),
        (
            "a chain behind a group",
            format!("(a).b{}", ".b".repeat(over)),
            true,
        ),
        (
            "sums joined by ||",
            vec![run(" + ", under); 4].join(" || "),
            false,
        ),
        (
            "sums joined by &&",
            vec![run(" + ", under); 4].join(" && "),
            false,
        ),
        (
            "selects joined by ||",
            vec![format!("a{}", ".b".repeat(under)); 4].join(" || "),
            false,
        ),
        (
            "two groups of sums",
            format!("({}) + ({})", run(" + ", under), run(" + ", under)),
            false,
        ),
        (
            "a sum either side of a comparison",
            format!("{} == {}", run(" + ", under), run(" + ", under)),
            false,
        ),
        (
            "two arms of a ternary",
            format!("a ? {} : {}", run(" + ", under), run(" + ", under)),
            false,
        ),
        (
            "two arguments",
            format!("f({}, {})", run(" + ", under), run(" + ", under)),
            false,
        ),
        (
            "two map values",
            format!("{{1: {}, 2: {}}}", run(" + ", under), run(" + ", under)),
            false,
        ),
        (
            "two indexes of sums",
            format!("a[{}][{}]", run(" + ", under), run(" + ", under)),
            false,
        ),
        (
            "products either side of a sum",
            format!("{} + {}", run(" * ", under), run(" * ", under)),
            false,
        ),
        (
            "a qualified message name",
            format!("a{}{{}}", ".b".repeat(over)),
            false,
        ),
        (
            "a qualified message name with a leading dot",
            format!(".a{}{{}}", ".b".repeat(over)),
            false,
        ),
        (
            "a qualified message name and fields",
            format!("a{}{{b: 1, c: 2}}", ".b".repeat(over)),
            false,
        ),
        (
            "a qualified message name in a sum",
            format!("1 + a{}{{}} + 2", ".b".repeat(over)),
            false,
        ),
        (
            "selects after a message at the bound",
            format!("a.b{{}}{}", ".c".repeat(MAX_CHAIN)),
            false,
        ),
        (
            "selects after a message",
            format!("a.b{{}}{}", ".c".repeat(over)),
            true,
        ),
        ("optional selects", format!("a{}", ".?b".repeat(over)), true),
        (
            "optional selects at the bound",
            format!("a{}", ".?b".repeat(MAX_CHAIN)),
            false,
        ),
        (
            "optional indexes",
            format!("a{}", "[?0]".repeat(over)),
            true,
        ),
        (
            "optional indexes at the bound",
            format!("a{}", "[?0]".repeat(MAX_CHAIN)),
            false,
        ),
        (
            "selects and optional selects",
            format!("a{}", ".b.?c".repeat(over / 2 + 1)),
            true,
        ),
        (
            "selects at the bound",
            format!("a{}", ".b".repeat(MAX_CHAIN)),
            false,
        ),
        (
            "indexes at the bound",
            format!("a{}", "[0]".repeat(MAX_CHAIN)),
            false,
        ),
        (
            "method calls at the bound",
            format!("a{}", ".f()".repeat(MAX_CHAIN)),
            false,
        ),
        ("sums at the bound", run(" + ", MAX_CHAIN), false),
        ("products at the bound", run(" * ", MAX_CHAIN), false),
        ("comparisons at the bound", run(" == ", MAX_CHAIN), false),
        ("in tests at the bound", run(" in ", MAX_CHAIN), false),
        (
            "a run of minuses",
            format!("{}a", "-".repeat(10 * over)),
            false,
        ),
        (
            "a run of nots",
            format!("{}a", "!".repeat(10 * over)),
            false,
        ),
    ];
    let mut wrong = Vec::new();
    for (name, text, flagged) in &rows {
        let lexed = lex::lex(text);
        if lexed.tokens.len() <= MAX_CHAIN && !flagged {
            // The count stops at the token count, so this row proves nothing.
            wrong.push(format!("{name}: {} tokens", lexed.tokens.len()));
        }
        let got = chained_past_limit(&lexed);
        let cel = cel_refuses_for_depth(text);
        if got != *flagged || (*flagged && !cel) || (!flagged && cel) {
            wrong.push(format!(
                "{name}: flagged {got}, want {flagged}, cel refuses {cel}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A chain of [`MAX_CHAIN`] operators reaches cel, and one more is refused
/// before cel's parser builds its tree: the same `Limit`, with the same reason
/// and span, with and without the fallback.
#[cfg(feature = "expr-cel")]
#[test]
fn a_chain_past_the_bound_is_refused_before_cel_parses_it() {
    use crate::sub::core::ErrorClass;

    use super::Fallback;
    use super::fallback::MAX_CHAIN;
    use super::parse::TOO_CHAINED;

    let shapes: [(&str, fn(usize) -> String); 4] = [
        ("sums", |n| vec!["a"; n + 1].join(" + ")),
        ("products", |n| vec!["a"; n + 1].join(" * ")),
        ("method calls", |n| format!("a{}", ".f()".repeat(n))),
        ("comparisons", |n| vec!["a"; n + 1].join(" == ")),
    ];
    let mut wrong = Vec::new();
    for (name, shape) in shapes {
        for (n, refused_here) in [(MAX_CHAIN, false), (MAX_CHAIN + 1, true)] {
            let text = shape(n);
            for fallback in [Fallback::Refuse, Fallback::Cel] {
                let options = Options::default().with_fallback(fallback);
                let got = Program::compile_with(&text, &options);
                let right = match (&got, refused_here) {
                    (Ok(_), false) => fallback == Fallback::Cel,
                    (Err(refused), false) => refused.class() == ErrorClass::Refused,
                    (Err(refused), true) => {
                        refused.class() == ErrorClass::Limit
                            && refused.why() == TOO_CHAINED
                            && refused.span() == (0..text.len())
                    }
                    (Ok(_), true) => false,
                };
                if !right {
                    wrong.push(format!("{name} of {n} {fallback:?}: {:?}", got.err()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `||`, `&&` and `==` chains of 10,000 terms compile and run on a 1 MiB
/// thread, with and without the fallback: cel builds `||` and `&&` as a
/// balanced tree and caps `==` at 96 operands. The tree stays shallow, so
/// these compile without `on_stack` too: the guard tests are the two above.
#[cfg(feature = "expr-cel")]
#[test]
fn long_logic_chains_run_on_a_small_stack() {
    use super::Fallback;

    let or = vec!["a"; 10_000].join(" || ");
    let and = vec!["a"; 10_000].join(" && ");
    let eq = vec!["a"; 10_000].join(" == ");
    let rows = [
        (or.clone(), br#"{"a": false}"#.as_slice(), Some(false)),
        (or, br#"{"a": true}"#.as_slice(), Some(true)),
        (and.clone(), br#"{"a": true}"#.as_slice(), Some(true)),
        (and, br#"{"a": false}"#.as_slice(), Some(false)),
        (eq, br#"{"a": true}"#.as_slice(), None),
    ];
    let mut wrong = Vec::new();
    for (text, record, want) in rows {
        let got = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn({
                let text = text.clone();
                move || {
                    let cel = Options::default().with_fallback(Fallback::Cel);
                    [Options::default(), cel].map(|options| {
                        Program::compile_with(&text, &options)
                            .ok()
                            .map(|p| want_cel(p.eval(record)))
                    })
                }
            })
            .unwrap()
            .join()
            .unwrap();
        // Each `||` and `&&` chain compiles and answers `want` wherever it
        // compiles, and cel refuses the `==` chain past its operand cap.
        let right = match want {
            Some(_) => got.iter().any(Option::is_some) && got.iter().flatten().all(|g| *g == want),
            None => got[1].is_none(),
        };
        if !right {
            wrong.push(format!(
                "{:?} {}: {got:?}",
                &text[..9],
                String::from_utf8_lossy(record)
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `text` without the backticks around its quoted names. One inside a string stays.
fn unquoted(text: &str) -> String {
    use super::lex::{self, Tok};

    let mut plain = text.to_owned();
    let tokens = lex::lex(text).tokens;
    let quoted = tokens.iter().filter(|t| matches!(t.tok, Tok::Quoted(_)));
    for token in quoted.rev() {
        plain.remove(token.span.end - 1);
        plain.remove(token.span.start);
    }
    plain
}

#[test]
fn only_a_quoted_name_loses_its_backticks() {
    assert_eq!(
        unquoted(r#"`a-b` == size("`") && x.`c` == '`d`'"#),
        r#"a-b == size("`") && x.c == '`d`'"#
    );
}

/// Every single-line expression of the CEL conformance suite that grippo
/// compiles gives cel's answer on an empty record, wherever cel's answer is
/// a bool or an error. Counted per file, a hit when grippo compiled it.
#[test]
fn conformance_expressions_agree_with_cel() {
    use crate::sub::expr::shared_tests::corpus::{Join, Tally, for_each_record};
    let mut tally = Tally::default();
    for_each_record("cel", |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        let Some(ours) = tally.caught("cel", r, || {
            Program::compile_with(text, &Options::default().with_allow_regex(true))
                .ok()
                .map(|p| want_cel(p.eval(b"{}")))
        }) else {
            return;
        };
        tally.count("cel", r, ours.is_some());
        let Some(ours) = ours else { return };
        // cel's own panic is cel's bug, not a finding against grippo. cel-rust
        // has no backticks, and each name these lines quote is a plain path too.
        let plain = unquoted(text);
        let theirs = std::panic::catch_unwind(|| {
            let program = cel::Program::compile(&plain).map_err(|e| e.to_string())?;
            match program.execute(&cel::Context::default()) {
                Ok(cel::Value::Bool(b)) => Ok(Some(b)),
                Ok(other) => Err(format!("{other:?}")),
                Err(_) => Ok(None),
            }
        });
        if let Ok(theirs) = theirs
            && theirs != Ok(ours)
        {
            tally.problem("cel", r, &format!("ours {ours:?}, cel {theirs:?}"));
        }
    });
    let list = Join {
        open: b"[",
        sep: b", ",
        close: b"]",
    };
    tally.scales_longest("cel", list, |input| {
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = Program::compile_with(text, &Options::default().with_allow_regex(true))
                .map(|p| p.eval(b"{}"));
        }
    });
    tally.finish("cel");
}

/// `size()` over every line of the naughty-strings list, as a field's value,
/// gives cel's count of code points, whatever the line holds.
#[test]
fn naughty_strings_count_code_points_as_cel_does() {
    use crate::sub::expr::shared_tests::corpus::{Tally, for_each_record};
    let mut tally = Tally::default();
    let ran = for_each_record("naughty", |r| {
        let Ok(line) = std::str::from_utf8(r.bytes) else {
            return;
        };
        let record = json!({ "s": line });
        let bytes = serde_json::to_vec(&record).expect("serialises");
        let texts = [
            format!("size(s) == {}", line.chars().count()),
            format!("s.size() == {}", line.len()),
            format!("size(s) > {}", line.chars().count().saturating_sub(1)),
            "size(s) < 2".to_owned(),
            r#"s.contains("é")"#.to_owned(),
        ];
        let differ = tally.caught("naughty size", r, || {
            let mut differ = Vec::new();
            for text in &texts {
                let ours = want_cel(Program::compile(text).expect(text).eval(&bytes));
                let theirs = cel_says(text, &record);
                if ours != theirs {
                    differ.push(format!("{text}: ours {ours:?}, cel {theirs:?}"));
                }
            }
            differ
        });
        for detail in differ.into_iter().flatten() {
            tally.problem("naughty size", r, &detail);
        }
    });
    assert!(ran > 100, "{ran} naughty strings ran");
    tally.finish("naughty size");
}

/// A record holding one double, `v`, as a [`Record`] of the caller's own can
/// return it. No built-in reader gives a NaN: text `nan` stays a string.
#[derive(Debug, Clone, Copy)]
struct OneDouble(f64);

impl<'a> Record<'a> for OneDouble {
    type At = ();

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<(), Miss> {
        match path {
            [] => Err(Miss::MissingRoot),
            [k] if k.as_ref() == "v" => Ok(()),
            _ => Err(Miss::MissingField),
        }
    }

    fn find_below<K: AsRef<str>>(self, (): (), path: &[K]) -> Result<(), Miss> {
        if path.is_empty() {
            Ok(())
        } else {
            Err(Miss::WrongParentType)
        }
    }

    fn kind(self, (): ()) -> Result<Kind, Miss> {
        Ok(Kind::Number)
    }

    fn value(self, (): ()) -> Result<Value<'a>, Miss> {
        Ok(Value::Float(self.0))
    }

    fn value_exact(self, (): ()) -> Result<Value<'a>, Miss> {
        self.value(())
    }

    fn text(self, (): ()) -> Result<Cow<'a, str>, Miss> {
        Ok(Cow::Owned(self.0.to_string()))
    }
}

/// A NaN orders false against any number, as cel gives.
#[test]
fn a_nan_orders_false_as_cel_does() {
    for value in [f64::NAN, -f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1.5] {
        let mut ctx = cel::Context::default();
        ctx.add_variable_from_value("v", cel::Value::Float(value));
        for op in ["<", "<=", ">", ">=", "==", "!="] {
            for lit in ["1", "1u", "1.5", "-1", "0.0", r#""a""#] {
                for expr in [format!("v {op} {lit}"), format!("{lit} {op} v")] {
                    let ours = Program::compile(&expr)
                        .expect(&expr)
                        .eval_record(OneDouble(value));
                    let theirs = match cel::Program::compile(&expr).expect(&expr).execute(&ctx) {
                        Ok(cel::Value::Bool(b)) => Some(b),
                        Ok(other) => panic!("{expr} gave {other:?}"),
                        Err(_) => None,
                    };
                    assert_eq!(want_cel(ours), theirs, "{expr} with v {value}");
                    #[cfg(feature = "expr-cel")]
                    assert_eq!(
                        Program::compile_cel(&expr, &Options::default())
                            .expect(&expr)
                            .eval_record(OneDouble(value)),
                        ours,
                        "{expr} with v {value} on cel's fallback"
                    );
                }
            }
        }
    }
}

/// `+` of a list and a map is an error, as cel gives. cel 0.14 appended the
/// map's keys.
#[test]
fn a_list_plus_a_map_is_an_error_as_cel_gives() {
    let record = json!({"a": [1], "b": {"k": 1}});
    for text in ["a + b", "b + a", "a + a", "b + b"] {
        if let Err(e) = agree_value(text, &record) {
            panic!("{e}");
        }
    }
    let bytes = br#"{"a":[1],"b":{"k":1}}"#;
    let program = ValueProgram::compile("a + b").expect("compiles");
    assert_eq!(program.eval(bytes), Err(super::EvalError::TypeMismatch));
}

/// A sum of arrays is compact where the arrays hold spaces.
#[test]
fn a_sum_of_spaced_arrays_is_one_compact_array() {
    let bytes = br#"{"a":[ 1 ],"b":[2 ],"c":[ 3]}"#;
    for (text, want) in [("a + b", "[1,2]"), ("a + b + c", "[1,2,3]")] {
        let program = ValueProgram::compile(text).expect(text);
        let want = Ok(super::Value::List(want.into()));
        assert_eq!(program.eval(bytes), want, "{text}");
    }
}

/// A chain of operators nests one level each, and cel compiles no more than 96
/// levels. Each shape gives cel's answer on both sides of that limit.
#[test]
fn operator_nesting_compiles_as_cel_compiles() {
    fn chain(term: &str, operators: usize) -> String {
        format!("{term}{}", format!(" + {term}").repeat(operators))
    }
    type Shape = Box<dyn Fn(usize) -> String>;
    let shapes: Vec<(&str, Shape)> = vec![
        ("a chain", Box::new(|n| chain("a", n))),
        ("a chain of paths", Box::new(|n| chain("a.b.c", n))),
        (
            "a chain in parentheses",
            Box::new(|n| format!("({}) + a", chain("a", n))),
        ),
        (
            "a chain as a term",
            Box::new(|n| format!("a + ({})", chain("a", n))),
        ),
        (
            "a chain in a ternary",
            Box::new(|n| format!("a == 1 ? {} : 1", chain("a", n))),
        ),
        (
            "a chain after a ternary",
            Box::new(|n| format!("a == 1 ? 1 : {}", chain("a", n))),
        ),
    ];
    for (name, shape) in &shapes {
        for n in 88..=100 {
            let text = shape(n);
            let ours = ValueProgram::compile(&text);
            let theirs = cel::Program::compile(&text);
            assert_eq!(
                ours.is_ok(),
                theirs.is_ok(),
                "{name} of {n} operators: {text}"
            );
        }
    }
    let refused = ValueProgram::compile(&chain("a", 97)).expect_err("97 operators");
    assert_eq!(refused.why(), "operators nested deeper than cel compiles");
}

/// cel reads `a.x` as the root variable named `a.x` before the field `x` of
/// `a`, so a record keyed `a.x` answers it, under `Options::dotted_root_keys`.
#[test]
fn a_root_key_holding_a_dot_reads_as_a_qualified_name() {
    use super::EvalError;

    let a = [
        None,
        Some(json!({})),
        Some(json!({"x": 2})),
        Some(json!({"x": {"y": 2}})),
        Some(json!(5)),
    ];
    let ax = [None, Some(json!(1)), Some(json!({"y": 3})), Some(json!({}))];
    let axy = [None, Some(json!(1))];
    let tests = [
        "a.x == 1",
        "a.x == 2",
        "a.x.y == 1",
        "a.x.y == 2",
        "a.x.y == 3",
        "has(a.x)",
        "has(a.x.y)",
        "size(a.x) == 1",
        r#"a["x"] == 1"#,
        r#"a["x"].y == 2"#,
        r#"a.x["y"] == 3"#,
    ];
    let values = ["a.x", "a.x.y", r#"a.x["y"]"#];
    let mut options = Options::default().with_allow_regex(true);
    options.dotted_root_keys = true;
    let mut rows = 0;
    for a in &a {
        for ax in &ax {
            for axy in &axy {
                let mut record = Map::new();
                for (key, value) in [("a", a), ("a.x", ax), ("a.x.y", axy)] {
                    if let Some(v) = value {
                        record.insert(key.to_owned(), v.clone());
                    }
                }
                let record = Json::Object(record);
                for text in tests {
                    if let Err(e) = agree_with(text, &record, &options) {
                        panic!("{e}");
                    }
                    reads_suffice(text, &record, &options);
                    rows += 1;
                }
                for text in values {
                    if let Err(e) = agree_value_with(text, &record, &options) {
                        panic!("{e}");
                    }
                    assert!(value_reads_suffice(text, &record, &options) > 0, "{text}");
                    rows += 1;
                }
            }
        }
    }
    assert_eq!(rows, 560);
    let both = br#"{"a.x": 1, "a": {"x": 2}}"#;
    assert!(Program::compile("a.x == 2").expect("lowers").matches(both));

    // A root key that's there and malformed is what `a.x` reads, never the field behind it.
    let malformed = Outcome::Error(EvalError::Malformed);
    let record = br#"{"a": {"x": {"y": 1}}, "a.x": tru}"#;
    for (text, want) in [
        ("a.x.y == 1", malformed),
        ("a.x == 1 || a.x.y == 1", malformed),
        ("a.x == 1", malformed),
        ("has(a.x.y)", malformed),
        ("has(a.x)", Outcome::True),
        (r#"a["x"].y == 1"#, Outcome::True),
    ] {
        let mut builder = crate::sub::expr::record::Reads::builder();
        let staged = Program::compile_in(text, &options, &mut builder).expect(text);
        let reads = builder.build();
        let mut frame = vec![None; reads.len()];
        let mut stage = reads.stage(crate::sub::expr::record::Json::new(record), &mut frame);
        assert_eq!(staged.eval_in(&mut stage), want, "{text} staged");
        let lowered = Program::compile_with(text, &options).expect(text);
        assert_eq!(lowered.eval(record), want, "{text}");
        #[cfg(feature = "expr-cel")]
        {
            let cel = Program::compile_cel(text, &options).expect(text);
            assert_eq!(cel.eval(record), want, "{text} on cel");
        }
    }
}

/// Nested forms at every depth to 120 compile where cel's compile, and fail
/// where cel's fail. cel's parser needs more than the default test stack.
#[test]
fn nesting_compiles_where_cel_does() {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(nesting_against_cel)
        .unwrap()
        .join()
        .unwrap();
}

fn nesting_against_cel() {
    type Form = fn(usize) -> String;
    let forms: [(&str, Form); 10] = [
        ("parens round a field", |n| {
            format!("{}a{}", "(".repeat(n), ")".repeat(n))
        }),
        ("parens round a test", |n| {
            format!("{}a == 1{}", "(".repeat(n), ")".repeat(n))
        }),
        ("parens round a sum", |n| {
            format!("{}a + 1{}", "(".repeat(n), ")".repeat(n))
        }),
        ("nots", |n| format!("{}true", "!".repeat(n))),
        ("nots in parens", |n| {
            format!("{}a == 1{}", "!(".repeat(n), ")".repeat(n))
        }),
        ("nots then parens", |n| {
            format!("{}{}a == 1{}", "!".repeat(n), "(".repeat(n), ")".repeat(n))
        }),
        ("else chain", |n| format!("{}0", "a == 1 ? 1 : ".repeat(n))),
        ("then chain", |n| {
            format!("{}1{}", "a == 1 ? ".repeat(n), " : 0".repeat(n))
        }),
        ("then in parens", |n| {
            format!("{}1{}", "a == 1 ? (".repeat(n), "): 0".repeat(n))
        }),
        ("else in parens", |n| {
            format!("{}0{}", "a == 1 ? 1 : (".repeat(n), ")".repeat(n))
        }),
    ];
    let mut wrong = Vec::new();
    for (name, form) in forms {
        let mut from = None;
        for n in 1..=121 {
            let text = form(n);
            let theirs = cel::Program::compile(&text).is_ok();
            let ours = ValueProgram::compile(&text).is_ok();
            match (ours == theirs, from) {
                (false, None) => from = Some((n, ours, theirs)),
                (true, Some((a, ours, theirs))) => {
                    wrong.push(format!(
                        "{name} at {a}..{}: ours {ours}, cel {theirs}",
                        n - 1
                    ));
                    from = None;
                }
                _ => {}
            }
        }
        if let Some((a, ours, theirs)) = from {
            wrong.push(format!("{name} from {a}: ours {ours}, cel {theirs}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let nots = format!("{}true", "!".repeat(30_000));
    assert!(
        cel::Program::compile(&nots).is_ok(),
        "cel reads any run of `!`s"
    );
}

/// Nesting far past any cel limit, under 100,000 code points, is refused,
/// not a stack overflow, and `names` reads it.
#[test]
fn deep_nesting_is_refused() {
    for text in [
        format!("{}a{}", "(".repeat(30_000), ")".repeat(30_000)),
        format!("{}0", "a == 1 ? 1 : ".repeat(7_000)),
        format!("{}1{}", "a == 1 ? (".repeat(7_000), "): 0".repeat(7_000)),
        format!("{}a == 1{}", "!(".repeat(30_000), ")".repeat(30_000)),
    ] {
        assert!(ValueProgram::compile(&text).is_err());
        assert!(Program::compile(&text).is_err());
        assert!(super::names(&text).is_ok_and(|n| n.fields.len() == 1));
    }
    let nots = format!("{}true", "!".repeat(30_000));
    assert!(Program::compile(&nots).is_ok());
}

/// A form the lowering refuses, as CEL text over [`PATHS`]: two fields
/// compared, macros, arithmetic, conversions, indexes and literals of lists
/// and maps.
#[cfg(feature = "expr-cel")]
fn refused_leaf() -> impl Strategy<Value = String> {
    let ops = prop::sample::select(&["==", "!=", "<", ">="][..]);
    let macros = prop::sample::select(
        &[
            "$p.exists(t, t == $l)",
            "$p.all(t, t != $l)",
            "$p.exists_one(t, t == $l)",
            "size($p.filter(t, t == $l)) == 1",
            "$p.map(t, t == $l).exists(t, t)",
            "$l in $p",
            "$p + 1 > 2",
            r#"$p + "x" == "qx""#,
            "size($p) + 1 == 2",
            "$p == 1 ? true : $p == $l",
            "uint($p) > 0u",
            "double($p) > 0.5",
            "string($p) == $l",
            r#"type($p) == type("")"#,
            "[$p][0] == $l",
            r#"{"k": $p}.k == $l"#,
            r#"matches($p + "x", "q")"#,
            "has($p) || $p == $l",
        ][..],
    );
    prop_oneof![
        (path(), ops, path()).prop_map(|(a, op, b)| format!("{a} {op} {b}")),
        (macros, path(), literal()).prop_map(|(m, p, l)| m.replace("$p", p).replace("$l", l)),
    ]
}

/// Lowered leaves and refused ones joined, so cel runs the whole text.
#[cfg(feature = "expr-cel")]
fn mixed_expr() -> impl Strategy<Value = String> {
    prop_oneof![2 => refused_leaf(), 1 => leaf()].prop_recursive(2, 8, 3, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} && {b})")),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("({a} || {b})")),
            inner.prop_map(|a| format!("!({a})")),
        ]
    })
}

/// The fallback's answer on `record`, read every way grippo reads one, is
/// cel's on a context holding every root field.
#[cfg(all(feature = "expr-cel", feature = "parse"))]
fn fallback_agrees(text: &str, record: &Json) -> Result<(), TestCaseError> {
    use super::Engine;

    let mut options = Options::default().with_allow_regex(true);
    options.fallback = super::Fallback::Cel;
    let theirs = cel::Program::compile(text)
        .ok()
        .map(|_| cel_says(text, record));
    let Some(theirs) = theirs else {
        prop_assert!(Program::compile_with(text, &options).is_err(), "{}", text);
        return Ok(());
    };
    let program = Program::compile_with(text, &options)
        .map_err(|r| TestCaseError::fail(format!("{text}: {r}")))?;
    let bytes = serde_json::to_vec(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let ours = program.eval(&bytes);
    prop_assert_eq!(want_cel(ours), theirs, "{} on {}", text, record);
    if program.engine() == Engine::Cel {
        prop_assert_eq!(
            program.eval_record(Lazy(crate::sub::expr::record::Json::new(&bytes))),
            ours,
            "{} read by lookups on {}",
            text,
            record
        );
        let pretty =
            serde_json::to_vec_pretty(record).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(program.eval(&pretty), ours, "{} on pretty {}", text, record);
        prop_assert_eq!(
            program.eval_record(&flatten(record)),
            ours,
            "{} on the fields of {}",
            text,
            record
        );
    }
    Ok(())
}

#[cfg(all(feature = "expr-cel", feature = "parse"))]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn a_refused_form_runs_on_cel_as_cel_gives(text in mixed_expr(), rec in record()) {
        fallback_agrees(&text, &rec)?;
    }
}

/// The refused forms scalo's interpreter runs today, each against cel on the
/// named records, and which engine runs each.
#[cfg(all(feature = "expr-cel", feature = "parse"))]
#[test]
fn named_refused_forms_agree_with_cel() {
    use super::{Engine, EvalError};

    let records = [
        json!({}),
        json!({"tags": ["q", "x"], "a": 3, "b": 4}),
        json!({"tags": [], "a": "3", "b": 3}),
        json!({"tags": "q", "a": {"x": 1}, "b": {"x": 1}}),
        json!({"event": {"dns": {"type": "query", "answers": [{"ip": "10.0.0.1"}, {"ip": "8.8.8.8"}]}}}),
        json!({"event": {"dns": {"type": 7}}, "a": 1, "b": 1.0}),
        json!({"bytes_in": 10, "bytes_out": 20, "limit": 25}),
        json!({"optional": {"of": 2}, "a": 1}),
        json!({"optional": 3}),
        json!({"flag": true, "tags": ["q"]}),
        json!({"flag": false, "tags": ["q", "x", "y"]}),
        json!({"flag": 1}),
    ];
    // The namespaced functions cel 0.16.1's standard library registers. A
    // call of one keeps its namespace's name, whatever field shares it.
    let stdlib = cel::Env::stdlib();
    for name in ["optional.none", "optional.of", "optional.ofNonZeroValue"] {
        let global = stdlib
            .function(name)
            .is_some_and(|f| f.overloads().any(|o| !o.is_member_function()));
        assert!(global, "{name} is a function");
    }
    let texts = [
        "optional.of(1).hasValue()",
        "optional.none().hasValue()",
        "optional.ofNonZeroValue(0).hasValue()",
        "optional.of(a).value() == 1",
        "optional == 3 && optional.of(1).hasValue()",
        r#"tags.exists(t, t == "q")"#,
        r#"tags.all(t, t.startsWith("q"))"#,
        r#"size(tags.filter(t, t == "x")) > 0"#,
        "a == b",
        "a < b",
        "a.x == b.x",
        "bytes_in + bytes_out > limit",
        "bytes_in * 2 >= limit",
        r#"event.dns.answers.exists(a, a.ip.startsWith("10."))"#,
        r#"event.dns.type == "query" && event.dns.answers.all(a, has(a.ip))"#,
        r#"event.dns.answers.map(a, a.ip)[0] == "10.0.0.1""#,
        r#"has(event.dns) ? event.dns.type == "query" : false"#,
        "tags[0] == \"q\"",
        "1 / (a - a) == 0",
        "undefined_fn(a)",
        // `!` binds tighter than a comparison, `in` and a call's comparison.
        "!flag == 1",
        "!flag == true",
        "!!flag == true",
        "!size(tags) > 1",
        "!tags.size() > 1",
        "!flag in [true, false]",
    ];
    let mut options = Options::default().with_allow_regex(true);
    options.fallback = super::Fallback::Cel;
    for text in texts {
        assert!(Program::compile(text).is_err(), "{text} lowers");
        let program = Program::compile_with(text, &options).expect(text);
        assert_eq!(program.engine(), Engine::Cel, "{text}");
        assert!(program.to_string().starts_with("cel("), "{program}");
        for record in &records {
            if let Err(e) = fallback_agrees(text, record) {
                panic!("{e}");
            }
        }
    }
    let lowered = Program::compile_with(r#"a == "x""#, &options).expect("lowers");
    assert_eq!(lowered.engine(), Engine::Lowered);
    let error = |text: &str, json: &[u8]| {
        Program::compile_with(text, &options)
            .expect(text)
            .eval(json)
    };
    let cases: &[(&str, &[u8], Outcome)] = &[
        (
            "a == b",
            br#"{"b":1}"#,
            Outcome::Error(EvalError::MissingRoot),
        ),
        (
            "a.x == b",
            br#"{"a":{},"b":1}"#,
            Outcome::Error(EvalError::MissingField),
        ),
        (
            "a.x == b",
            br#"{"a":5,"b":1}"#,
            Outcome::Error(EvalError::MissingField),
        ),
        (
            "a + 1 == b",
            br#"{"a":"s","b":1}"#,
            Outcome::Error(EvalError::TypeMismatch),
        ),
        (
            "a + 1 == b",
            br#"{"a":9223372036854775807,"b":1}"#,
            Outcome::Error(EvalError::Overflow),
        ),
        (
            "int(a) + 1 == b",
            br#"{"a":"x","b":1}"#,
            Outcome::Error(EvalError::Conversion),
        ),
        (
            "1 / (a - a) == b",
            br#"{"a":1,"b":1}"#,
            Outcome::Error(EvalError::OutOfRange),
        ),
        (
            "undefined_fn(a)",
            br#"{"a":1}"#,
            Outcome::Error(EvalError::Undeclared),
        ),
        (
            "a + b",
            br#"{"a":1,"b":1}"#,
            Outcome::Error(EvalError::TypeMismatch),
        ),
        (
            "a == b",
            br#"{"a":1,"b":"#,
            Outcome::Error(EvalError::Malformed),
        ),
        ("optional.of(1).hasValue()", b"{}", Outcome::True),
        (
            "optional.of(1).hasValue()",
            br#"{"optional":{"of":2}}"#,
            Outcome::True,
        ),
        (
            "optional.none().hasValue()",
            br#"{"optional":3}"#,
            Outcome::False,
        ),
        ("optional.of(a).value() == 1", br#"{"a":1}"#, Outcome::True),
        (
            "optional.of(a).value() == 1",
            b"{}",
            Outcome::Error(EvalError::MissingRoot),
        ),
    ];
    for &(text, json, want) in cases {
        assert_eq!(
            error(text, json),
            want,
            "{text} on {}",
            String::from_utf8_lossy(json)
        );
    }
}

/// Text cel can't parse is refused with cel's message and the character
/// its parser stopped at, with or without the fallback and from a value or
/// a set too, and `matches()` still needs `allow_regex` on the fallback.
#[cfg(feature = "expr-cel")]
#[test]
#[allow(clippy::too_many_lines, reason = "one table")]
fn the_fallback_refuses_what_cel_refuses() {
    let mut options = Options {
        fallback: super::Fallback::Cel,
        ..Options::default()
    };
    // The span is in bytes past a two-byte character, in plain or rewritten text.
    let syntax = "Syntax error";
    let (cel, refuse) = (super::Fallback::Cel, super::Fallback::Refuse);
    for (fallback, presence, text, at, why) in [
        (cel, false, "severity == && x", 12..13, syntax),
        (refuse, false, r#"severity == "x"#, 12..13, syntax),
        (cel, false, r#""é" == && x"#, 8..9, syntax),
        (refuse, false, r#""é" == "x"#, 8..9, syntax),
        (
            cel,
            false,
            r#""é" == x && has(y)"#,
            17..18,
            "invalid argument to has() macro",
        ),
        (
            cel,
            false,
            r#""é" == x && a.?b == 1"#,
            14..15,
            "unsupported syntax '.?'",
        ),
        (
            cel,
            false,
            r#""é" == x && while == 1"#,
            13..14,
            "reserved identifier: while",
        ),
        (
            cel,
            false,
            r#""é" == x && y == 99999999999999999999"#,
            18..19,
            "invalid int literal",
        ),
        (cel, true, "has(// é\nx) && == y", 16..17, syntax),
        // A macro's error and a token's in one text, either way round.
        (
            cel,
            false,
            r#""é" == x && has(y) && while == 1"#,
            17..18,
            "invalid argument to has() macro",
        ),
        (
            cel,
            false,
            r#""é" == x && while == 1 && has(y)"#,
            13..14,
            "reserved identifier: while",
        ),
    ] {
        let options = Options {
            fallback,
            root_presence: presence,
            ..Options::default()
        };
        let refusals = [
            Program::compile_with(text, &options).expect_err(text),
            super::ValueProgram::compile_with(text, &options).expect_err(text),
            ProgramSet::compile(&[text], &options)
                .expect("a set")
                .refused()[0]
                .1
                .clone(),
        ];
        for refused in refusals {
            assert!(refused.why().starts_with(why), "{text}: {}", refused.why());
            assert_eq!(refused.span(), at, "{text}: {}", refused.why());
            assert_eq!(
                refused.class(),
                crate::sub::core::ErrorClass::Malformed,
                "{text}"
            );
        }
    }
    let refused = Program::compile_with("tags.exists(t, t ==", &options).expect_err("cel refuses");
    assert!(
        refused.why().starts_with("Syntax error"),
        "{}",
        refused.why()
    );
    assert_eq!(refused.span(), 19..19);
    let refused =
        Program::compile_with(r#"tags.exists(t, t.matches("q"))"#, &options).expect_err("no regex");
    assert_eq!(
        refused.why(),
        "matches(), which runs only with Options::allow_regex"
    );
    assert_eq!(refused.span(), 17..24);
    // A leading dot calls `matches` too, so it needs `allow_regex` as well.
    for text in [
        r#"matches(x, "^a")"#,
        r#".matches(x, "^a")"#,
        r#"(x).matches("^a")"#,
    ] {
        let refused = Program::compile_with(text, &options).expect_err(text);
        assert_eq!(
            refused.class(),
            crate::sub::core::ErrorClass::Refused,
            "{text}"
        );
        let mut regex = options.clone();
        regex.allow_regex = true;
        let program = Program::compile_with(text, &regex).expect(text);
        assert_eq!(program.eval(br#"{"x":"ab"}"#), Outcome::True, "{text}");
    }
    options.allow_regex = true;
    assert!(Program::compile_with(r#"tags.exists(t, t.matches("q"))"#, &options).is_ok());
    let refused = Program::compile_with("has(x)", &options).expect_err("cel refuses has(x)");
    assert_eq!(refused.why(), "invalid argument to has() macro");
    // Under `root_presence` a bare `has()` runs, but not of a comprehension's variable.
    options.root_presence = true;
    let text = "has(x) && [1].exists(v, v == 1)";
    let program = Program::compile_with(text, &options).expect(text);
    assert_eq!(program.eval(br#"{"x":null}"#), Outcome::True);
    assert_eq!(program.eval(br#"{"y":1}"#), Outcome::False);
    let refused =
        Program::compile_with("[1].exists(x, has(x))", &options).expect_err("x is the variable");
    assert_eq!(refused.why(), "text cel doesn't compile");
    assert_eq!(refused.span(), 14..20);
    // A bare `has()` stands only where cel reads an expression: never as a
    // name a macro binds, a function called or a field selected.
    let misplaced = [
        "[1].exists(has(x), true)",
        "[1].all(has(x), true)",
        "[1].exists_one(has(x), true)",
        "[1].map(has(x), 1) == [1]",
        "[1].filter(has(x), true) == [1]",
        "[1].map(has(x), true, 1) == [1]",
        "has(x)(1)",
    ];
    let ran: Vec<&str> = misplaced
        .into_iter()
        .filter(|text| Program::compile_with(text, &options).is_ok())
        .collect();
    assert!(ran.is_empty(), "compiled: {ran:?}");
    for text in misplaced {
        assert!(cel::Program::compile(text).is_err(), "cel compiles {text}");
    }
    // A backtick-quoted name is a field, never a function: a quoted `has`
    // stays refused on the fallback.
    let quoted = [
        "`has`(x)",
        "`has`(`x`)",
        "`has`(x) && [1].exists(v, v == 1)",
        "`has` (x) || [1].exists(v, v == 1)",
    ];
    let ran: Vec<&str> = quoted
        .into_iter()
        .filter(|text| Program::compile_cel(text, &options).is_ok())
        .collect();
    assert!(ran.is_empty(), "compiled: {ran:?}");
    for text in quoted {
        assert!(cel::Program::compile(text).is_err(), "cel compiles {text}");
    }
    let program = Program::compile_with("[1].exists(v, has(x))", &options).expect("presence");
    assert_eq!(program.eval(br#"{"x":1}"#), Outcome::True);
    assert_eq!(program.eval(br#"{"y":1}"#), Outcome::False);
    // cel reads a longer text, and its error past `has(x)` still points where
    // it would in the caller's.
    let refused = Program::compile_with("has(x)\n || 1 +", &options).expect_err("ends early");
    let plain = Program::compile_with("abcdef\n || 1 +", &options).expect_err("ends early");
    assert_eq!(refused.span(), plain.span());
}

/// On the corpus's JSON records, the fallback reads timestamps and
/// durations, both forms of a two-variable comprehension, and a type name a
/// `type()` is compared with, as cel does: each record's timestamp fields by
/// their year, each object field's members by key and value, and each root
/// field by its type.
#[cfg(feature = "expr-cel")]
#[test]
fn the_fallback_runs_time_two_variable_and_type_forms() {
    let options = Options {
        fallback: super::Fallback::Cel,
        root_presence: true,
        ..Options::default()
    };
    let int = |text: &str, json: &[u8]| match ValueProgram::compile_with(text, &options)
        .unwrap_or_else(|e| panic!("{text}: {e}"))
        .eval(json)
    {
        Ok(Value::Int(n)) => Ok(n),
        other => Err(format!("{other:?}")),
    };
    let holds = |text: &str, json: &[u8]| {
        Program::compile_with(text, &options)
            .unwrap_or_else(|e| panic!("{text}: {e}"))
            .eval(json)
    };
    assert_eq!(
        holds(r#"duration("1h") > duration("30m")"#, b"{}"),
        Outcome::True
    );
    assert_eq!(holds("{'a': 1}.all(k, v, v > 0)", b"{}"), Outcome::True);
    assert_eq!(holds("type(1) == int", b"{}"), Outcome::True);
    // A qualified type cel registers is a type too, and no field.
    let wkt = "type(duration('1s')) == google.protobuf.Duration \
               && type(timestamp('2009-02-13T23:31:30Z')) != google.protobuf.Duration \
               && type(timestamp('2009-02-13T23:31:30Z')) in [google.protobuf.Timestamp]";
    assert_eq!(holds(wkt, b"{}"), Outcome::True);
    assert_eq!(super::names(wkt).expect("names").fields, []);
    // Unused, and any segment in backticks, it's a field.
    let record = br#"{"google":{"protobuf":{"Duration":1}}}"#;
    for (text, path) in [
        (
            "google.protobuf.Duration == 1 && type(1) == int",
            "google.protobuf.Duration",
        ),
        (
            "type(1) != google.protobuf.`Duration`",
            "google.protobuf.Duration",
        ),
        (
            "type(1) != google.`protobuf`.Duration",
            "google.protobuf.Duration",
        ),
        (
            "type(1) != `google`.protobuf.Duration",
            "google.protobuf.Duration",
        ),
        // Comments and white space in each gap of the chain.
        (
            "type(1) != google.protobuf.// c\n`Duration`",
            "google.protobuf.Duration",
        ),
        (
            "type(1) != google.// c\n`protobuf`.Duration",
            "google.protobuf.Duration",
        ),
        (
            "type(1) != google // c\n . \t `protobuf` // d\n\n.\n`Duration`",
            "google.protobuf.Duration",
        ),
    ] {
        let fields: Vec<String> = super::names(text)
            .expect("names")
            .fields
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(fields, [path], "{text}");
        assert_eq!(holds(text, record), Outcome::True, "{text}");
        assert_eq!(
            holds(text, b"{}"),
            Outcome::Error(super::EvalError::MissingRoot),
            "{text}"
        );
    }
    let (mut years, mut maps, mut types) = (0, 0, 0);
    for (file, records) in corpus_json(5) {
        for json in &records {
            let Ok(Json::Object(map)) = serde_json::from_slice::<Json>(json) else {
                continue;
            };
            for (key, field) in &map {
                let named = key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !super::parse::reserved(key);
                if !named {
                    continue;
                }
                let at = format!("{file}: {key}");
                if let Json::String(s) = field
                    && chrono_like(s)
                {
                    let year: i64 = s[..4].parse().expect("four digits");
                    let got = int(&format!("timestamp({key}).getFullYear()"), json);
                    assert_eq!(got, Ok(year), "{at} = {s}");
                    years += 1;
                }
                if let Json::Object(members) = field {
                    let all = format!("{key}.all(k, v, k in {key})");
                    assert_eq!(holds(&all, json), Outcome::True, "{at}");
                    let one = format!("{key}.exists(k, v, v == {key}[k])");
                    let want = if members.is_empty() {
                        Outcome::False
                    } else {
                        Outcome::True
                    };
                    assert_eq!(holds(&one, json), want, "{at}");
                    maps += 1;
                }
                let kind = match field {
                    Json::String(_) => "string",
                    Json::Bool(_) => "bool",
                    Json::Object(_) => "map",
                    Json::Array(_) => "list",
                    _ => continue,
                };
                let text = format!("type({key}) == {kind} && type({key}) in [{kind}, null_type]");
                assert_eq!(holds(&text, json), Outcome::True, "{at}");
                types += 1;
            }
        }
    }
    assert!(
        years > 20 && maps > 20 && types > 100,
        "{years} {maps} {types}"
    );
}

/// Whether `s` starts as RFC 3339 does, `2026-01-02T03:04:05`, and ends
/// with `Z` or an offset.
#[cfg(feature = "expr-cel")]
fn chrono_like(s: &str) -> bool {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    b.len() >= 20
        && !s.contains(char::is_whitespace)
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && (s.ends_with('Z') || s[19..].contains(['+', '-']))
}

/// A field whose value doesn't read is an error only where cel uses it, as
/// it is lowered: an operand `||` or `&&` absorbs, or a branch that never
/// runs, takes nothing from it.
#[cfg(feature = "expr-cel")]
#[test]
fn a_field_that_doesnt_read_fails_only_where_cel_uses_it() {
    use super::{Engine, EvalError};
    use crate::sub::expr::record::Json as Raw;

    let options = Options {
        root_presence: true,
        missing_parent_false: true,
        fallback: super::Fallback::Cel,
        ..Options::default()
    };
    let malformed = EvalError::Malformed;
    let rows: &[(&str, &[u8], Outcome)] = &[
        ("g == 2 || f == 1", br#"{"g":2,"f":tru}"#, Outcome::True),
        (
            "g == 2 ? true : f == 1",
            br#"{"g":2,"f":tru}"#,
            Outcome::True,
        ),
        (
            "f + 1 == 2",
            br#"{"g":2,"f":tru}"#,
            Outcome::Error(malformed),
        ),
        (
            "f == 1 || g == 2",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::True,
        ),
        (
            "g == 2 || f == 1",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::True,
        ),
        (
            "f == 1 && g == 3",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::False,
        ),
        (
            "f == 1 && g == 2",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::Error(malformed),
        ),
        (
            "has(f.x) || g == 2",
            br#"{"g":2,"f":{"x":tru}}"#,
            Outcome::True,
        ),
        (
            "has(f.x)",
            br#"{"g":2,"f":{"x":tru}}"#,
            Outcome::Error(malformed),
        ),
        // Refused forms, which cel runs whole.
        (
            "g == 2 ? true : f == 1",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::True,
        ),
        (
            "g == 3 ? true : f == 1",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::Error(malformed),
        ),
        (
            r#"t.exists(v, v == "q") || f == 1"#,
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::True,
        ),
        (
            r#"t.exists(v, v == "x") && f == 1"#,
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::False,
        ),
        (
            "f + 1 == 2 || g == 2",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::True,
        ),
        (
            "f + 1 == 2",
            br#"{"g":2,"t":["q"],"f":tru}"#,
            Outcome::Error(malformed),
        ),
        (
            "g == 2 || f.y + 1 == 2",
            br#"{"g":2,"f":{"y":"x\q"}}"#,
            Outcome::True,
        ),
        (
            "has(f.x) && t.all(v, v != f.x)",
            br#"{"g":2,"t":["q"],"f":{"y":1}}"#,
            Outcome::False,
        ),
    ];
    for &(text, json, want) in rows {
        let program = Program::compile_with(text, &options).expect(text);
        let on = String::from_utf8_lossy(json);
        assert_eq!(program.eval(json), want, "{text} on {on}");
        assert_eq!(
            program.eval_record(Lazy(Raw::new(json))),
            want,
            "{text} by lookups on {on}"
        );
        if program.engine() == Engine::Lowered {
            let cel = Program::compile_cel(text, &options).expect(text);
            assert_eq!(cel.eval(json), want, "{text} on cel's fallback on {on}");
            assert_eq!(
                cel.eval_record(Lazy(Raw::new(json))),
                want,
                "{text} on cel's fallback by lookups on {on}"
            );
        }
    }
}

/// Fields named as cel names a type, and containers holding values the
/// record's reader reads or refuses, give the same answer on both engines
/// under every option. A container whose JSON the reader takes and cel
/// can't is the one difference: lowered reads only its type and length,
/// and the fallback, which reads it whole, gives `Malformed`.
#[cfg(feature = "expr-cel")]
#[test]
fn awkward_fields_mean_the_same_on_both_engines() {
    use super::EvalError;
    use crate::sub::expr::record::Json as Raw;

    let mut rows: Vec<(String, String)> = Vec::new();
    let stdlib = cel::Env::stdlib();
    for name in [
        "bool",
        "bytes",
        "double",
        "int",
        "list",
        "map",
        "null_type",
        "optional_type",
        "string",
        "type",
        "uint",
    ] {
        assert!(stdlib.types().find_type(name).is_some(), "{name} is a type");
        for text in [
            format!("{name} != 1"),
            format!(r#"{name} == "x""#),
            format!("size({name}) > 0"),
            format!(r#"{name}.startsWith("x")"#),
            format!("has({name}) || {name} == 1"),
        ] {
            for json in [
                "{}".to_owned(),
                format!(r#"{{"{name}":"x"}}"#),
                format!(r#"{{"{name}":tru}}"#),
            ] {
                rows.push((text.clone(), json));
            }
        }
    }
    for name in ["google.protobuf.Duration", "google.protobuf.Timestamp"] {
        if stdlib.types().find_type(name).is_none() {
            continue;
        }
        let last = name.rsplit('.').next().unwrap_or(name);
        for json in [
            "{}".to_owned(),
            format!(r#"{{"google":{{"protobuf":{{"{last}":1}}}}}}"#),
            format!(r#"{{"{name}":1}}"#),
        ] {
            rows.push((format!("{name} != 1"), json));
        }
    }
    // A number past f64, a lone surrogate and nesting past serde_json's 128
    // levels: JSON the reader takes and cel can't.
    let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(200), "]".repeat(200));
    let unreadable = [
        r#"{"a":[1e999]}"#,
        r#"{"a":[-1e999]}"#,
        r#"{"a":{"b":1e999}}"#,
        r#"{"a":[[1e999]]}"#,
        r#"{"a":{"b":[1e999]}}"#,
        r#"{"a":["\ud800"]}"#,
        &deep,
    ];
    for json in unreadable.iter().copied().chain([
        r#"{"a":[18446744073709551616]}"#,
        r#"{"a":[tru]}"#,
        r#"{"a":{"b":tru}}"#,
        r#"{"a":["x\q"]}"#,
    ]) {
        for text in [
            "a != 1",
            "a == 1",
            "size(a) == 1",
            "has(a.b)",
            "a.b == 1",
            "a in [1, 2]",
            r#"a.startsWith("x")"#,
        ] {
            rows.push((text.to_owned(), json.to_owned()));
        }
    }
    let (mut wrong, mut known): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut ran = 0;
    for (text, json) in &rows {
        for options in every_option() {
            if Program::compile_with(text, &options).is_err() {
                continue;
            }
            let (lowered, cel) = both_engines(text, &options).unwrap_or_else(|e| panic!("{e}"));
            let bytes = json.as_bytes();
            let lazy = Lazy(Raw::new(bytes));
            let pairs = [
                (lowered.eval(bytes), cel.eval(bytes)),
                (lowered.eval_record(lazy), cel.eval_record(lazy)),
            ];
            for (want, got) in pairs {
                ran += 1;
                if want == got {
                    continue;
                }
                let row = format!("{text} on {json}: lowered {want:?}, fallback {got:?}");
                let whole = got == Outcome::Error(EvalError::Malformed)
                    && unreadable.contains(&json.as_str());
                let list = if whole { &mut known } else { &mut wrong };
                if !list.contains(&row) {
                    list.push(row);
                }
            }
        }
    }
    assert!(ran > 1_000, "{ran} runs");
    assert!(
        wrong.is_empty(),
        "{} rows differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(known.len(), 36, "{}", known.join("\n"));
}

/// Each string test reads a string with no escape as its bytes, and gives
/// what cel gives on strings with and without escapes, on strings spelling
/// the literal with an escape, and on values that aren't strings.
#[cfg(feature = "expr-cel")]
#[test]
fn string_tests_mean_the_same_with_and_without_escapes() {
    let values = [
        r#""abc""#,
        r#""ab""#,
        r#""""#,
        r#""\u0061bc""#,
        r#""ab\u0063""#,
        r#""ab\nc""#,
        r#""abc\\""#,
        r#""x\"abc""#,
        r#""\u00e9t\u00e9""#,
        "\"\u{e9}t\u{e9}\"",
        "1",
        "true",
        "null",
        "[\"abc\"]",
        r#"{"abc":1}"#,
        r#""a\qc""#,
    ];
    let tests = [
        r#"a == "abc""#,
        r#"a != "abc""#,
        "a == \"\u{e9}t\u{e9}\"",
        r#"a == "a\"c""#,
        r#"a.startsWith("ab")"#,
        r#"a.endsWith("bc")"#,
        r#"a.contains("b")"#,
        r#"a.contains("bc")"#,
        r#"a.matches("^a.c$")"#,
        r#"a in ["x", "abc"]"#,
        r#"a in ["x", 1]"#,
        r#"a.b == "abc""#,
    ];
    let mut ran = 0;
    for value in values {
        for json in [
            format!(r#"{{"a":{value}}}"#),
            format!(r#"{{"x":1,"a":{{"b":{value}}}}}"#),
        ] {
            for text in tests {
                for options in every_option() {
                    if Program::compile_with(text, &options).is_err() {
                        continue;
                    }
                    let (lowered, cel) =
                        both_engines(text, &options).unwrap_or_else(|e| panic!("{e}"));
                    let bytes = json.as_bytes();
                    assert_eq!(lowered.eval(bytes), cel.eval(bytes), "{text} on {json}");
                    ran += 1;
                }
            }
        }
    }
    assert!(ran > 1_000, "{ran} runs");
}

/// Records with and without each field the rules read, and each parent of
/// one absent, null or a scalar.
#[cfg(feature = "expr-cel")]
fn classifier_records() -> Vec<Json> {
    vec![
        json!({}),
        json!({"metadata": {}}),
        json!({"metadata": null}),
        json!({"metadata": 5}),
        json!({"metadata": {"source": "x", "host": "db-1"}}),
        json!({
            "_table": "t", "_internal": true, "source": "internal", "severity": 5,
            "host": "prod-1", "message": "an error", "tags": ["hot", "prod-a"], "count": 10,
            "path": "C:\\temp", "msg": "a\"b", "field": "value with == in it",
            "user": {"role": "admin"}, "admin_role": "admin", "items": [{"size": 1}],
            "created_at": "2026-02-01T00:00:00Z"
        }),
        json!({
            "source": "external", "severity": "high", "tags": [], "count": 1,
            "items": [{"size": 0}], "host": 7, "user": "x", "_internal": null
        }),
    ]
}

/// The JSON records of the corpus, up to `per_file` from each file.
#[cfg(feature = "expr-cel")]
fn corpus_json(per_file: usize) -> Vec<(String, Vec<Vec<u8>>)> {
    use crate::sub::expr::shared_tests::corpus::for_each_record_of;

    let mut files: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
    for_each_record_of(&["json", "ndjson", "json-suite"], |r| {
        if files.last().is_none_or(|(file, _)| file != r.file) {
            files.push((r.file.to_owned(), Vec::new()));
        }
        if let Some((_, records)) = files.last_mut()
            && records.len() < per_file
        {
            records.push(r.bytes.to_vec());
        }
    });
    files
}

/// cel's `&&` or `||` of two outcomes: a deciding operand wins over an
/// error, and of two errors the right one.
#[cfg(feature = "expr-cel")]
fn join(and: bool, left: Outcome, right: Outcome) -> Outcome {
    let decides = if and { Outcome::False } else { Outcome::True };
    match (left, right) {
        (l, r) if l == decides || r == decides => decides,
        (_, error @ Outcome::Error(_)) | (error @ Outcome::Error(_), _) => error,
        _ => {
            if and {
                Outcome::True
            } else {
                Outcome::False
            }
        }
    }
}

/// scalo-py's classifier rules, under its options, mean the same on both
/// engines, and joined with a refused form on cel's fallback they give what
/// each half gives alone.
#[cfg(feature = "expr-cel")]
#[test]
fn scalo_py_rules_mean_the_same_on_both_engines() {
    let path = crate::sub::expr::shared_tests::repo()
        .join("grippo-py/tests/fixtures/cel_classifier_parity.json");
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let fixture: Json = serde_json::from_str(&body).expect("the fixture parses");
    let cases = fixture["cases"].as_array().expect("cases");
    let options = Options {
        root_presence: true,
        missing_parent_false: true,
        ..Options::default()
    };
    let mut records: Vec<Vec<u8>> = classifier_records()
        .iter()
        .map(|r| serde_json::to_vec(r).expect("serialises"))
        .collect();
    records.extend(corpus_json(20).into_iter().flat_map(|(_, r)| r));
    let (mut lowered, mut refused) = (Vec::new(), Vec::new());
    for case in cases {
        let rule = case["expression"].as_str().expect("an expression");
        let tier = case["tier"].as_u64().expect("a tier");
        if let Ok(program) = Program::compile_with(rule, &options) {
            assert_eq!(tier, 1, "{rule} lowers");
            let cel = Program::compile_cel(rule, &options).expect(rule);
            for json in &records {
                let on = String::from_utf8_lossy(json);
                assert_eq!(cel.eval(json), program.eval(json), "{rule} on {on}");
            }
            lowered.push((rule, program));
        } else {
            assert_ne!(tier, 1, "{rule} doesn't lower");
            if let Ok(cel) = Program::compile_cel(rule, &options) {
                refused.push((rule, cel));
            }
        }
    }
    assert_eq!(lowered.len(), 18);
    assert_eq!(refused.len(), 6, "the rules cel runs, all but matches()");
    let fallback = Options {
        fallback: super::Fallback::Cel,
        ..options
    };
    let mut joined = 0;
    for (left, lowered) in lowered.iter().filter(|(r, _)| r.contains("has(")) {
        for (right, cel) in &refused {
            for and in [true, false] {
                let text = format!("({left}) {} ({right})", if and { "&&" } else { "||" });
                let program = Program::compile_with(&text, &fallback).expect(&text);
                for json in &records {
                    let want = join(and, lowered.eval(json), cel.eval(json));
                    let on = String::from_utf8_lossy(json);
                    assert_eq!(program.eval(json), want, "{text} on {on}");
                }
                joined += 1;
            }
        }
    }
    assert_eq!(joined, 60);
}

/// Filters on each corpus file's own fields mean the same on both engines,
/// under every mix of options, over that file's JSON records.
#[cfg(feature = "expr-cel")]
#[test]
fn corpus_records_mean_the_same_on_both_engines_under_every_option() {
    let mut ran = 0;
    for (file, records) in corpus_json(20) {
        let texts = texts_on_fields(&records);
        for options in every_option() {
            for text in &texts {
                if Program::compile_with(text, &options).is_err() {
                    continue;
                }
                let (lowered, cel) = both_engines(text, &options).unwrap_or_else(|e| panic!("{e}"));
                for json in &records {
                    if let Err(e) = same_on_both(text, (&lowered, &cel), json, &options) {
                        panic!("{file}: {e}");
                    }
                    ran += 1;
                }
            }
        }
    }
    assert!(ran > 10_000, "{ran} runs");
}

/// Filters on the fields of the first record that's a JSON object: a root
/// field, one below it, and names no record has.
#[cfg(feature = "expr-cel")]
fn texts_on_fields(records: &[Vec<u8>]) -> Vec<String> {
    let ident = |k: &&String| {
        let mut chars = k.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !super::parse::reserved(k)
    };
    let object = records
        .iter()
        .filter_map(|r| serde_json::from_slice::<Json>(r).ok())
        .find_map(|r| match r {
            Json::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();
    let root = object
        .keys()
        .find(ident)
        .cloned()
        .unwrap_or_else(|| "a".to_owned());
    let below = match object.get(&root) {
        Some(Json::Object(map)) => map.keys().next().cloned(),
        _ => None,
    }
    .unwrap_or_else(|| "b".to_owned());
    let key = serde_json::to_string(&below).expect("a key serialises");
    let field = format!("{root}[{key}]");
    [
        format!("has({root})"),
        format!("has({root}.zz) || has({field})"),
        format!("has(nope.{root})"),
        format!(r#"{root} == "x" || {field} != 1"#),
        format!("size({root}) > 0 && !has(nope)"),
        format!(r#"{field}.startsWith("a")"#),
        format!("{root}.zz == null || {field} == null"),
        format!("nope == 1 || has({root})"),
    ]
    .into()
}

/// A value expression the lowering refuses gives cel's value, a list or map
/// as compact JSON with sorted keys.
#[cfg(feature = "expr-cel")]
#[test]
fn a_refused_value_gives_cels_value() {
    use crate::sub::core::{Classify, ErrorClass};

    use super::Engine;

    let options = Options {
        fallback: super::Fallback::Cel,
        ..Options::default()
    };
    let record = json!({"a": 2, "b": 3, "tags": ["q", "x"], "m": {"z": 1, "y": [true]}});
    let bytes = serde_json::to_vec(&record).expect("serialises");
    let rows: &[(&str, Value<'_>)] = &[
        ("a * b", Value::Int(6)),
        ("double(a) / 4.0", Value::Float(0.5)),
        (
            r#"tags.map(t, t + "!")"#,
            Value::List(r#"["q!","x!"]"#.into()),
        ),
        (
            r#"{"z": m.z, "y": m.y}"#,
            Value::Map(r#"{"y":[true],"z":1}"#.into()),
        ),
        (r#"{"b": b, "a": a}"#, Value::Map(r#"{"a":2,"b":3}"#.into())),
        (r#"tags.exists(t, t == "q")"#, Value::Bool(true)),
        ("uint(a)", Value::UInt(2)),
        (r#"string(a) + "x""#, Value::Str("2x".into())),
    ];
    for (text, want) in rows {
        assert!(ValueProgram::compile(text).is_err(), "{text} lowers");
        let program = ValueProgram::compile_with(text, &options).expect(text);
        assert_eq!(program.engine(), Engine::Cel);
        assert_eq!(program.eval(&bytes).as_ref(), Ok(want), "{text}");
        assert_eq!(
            program.eval(&bytes).ok().map(|v| as_cel(&v)),
            cel_value(text, &record),
            "cel: {text}"
        );
    }
    assert_eq!(
        ValueProgram::compile_with("b'x'", &options)
            .expect("compiles")
            .eval(&bytes),
        Err(super::EvalError::TypeMismatch)
    );
    // Non-string map keys become JSON keys, and two that become one key are an error.
    let keyed =
        ValueProgram::compile_with(r#"{1: "a", "2": "b", true: "c"}"#, &options).expect("compiles");
    assert_eq!(
        keyed.eval(&bytes),
        Ok(Value::Map(r#"{"1":"a","2":"b","true":"c"}"#.into()))
    );
    for text in [
        r#"{1: "a", "1": "b"}"#,
        r#"{true: 1, "true": 2}"#,
        r#"{1: "a", 1u: "b"}"#,
    ] {
        let program = ValueProgram::compile_with(text, &options).expect(text);
        let error = program.eval(&bytes).expect_err(text);
        assert_eq!(error, super::EvalError::DuplicateKey, "{text}");
        assert_eq!(error.class(), ErrorClass::Refused, "{text}");
    }
}

/// A set runs the rows the lowering refuses on cel, in position order with
/// the rest, and lists only what cel can't compile. It does so behind filters
/// that fill every field path a set holds, too.
#[cfg(feature = "expr-cel")]
#[test]
fn a_set_runs_refused_rows_on_cel() {
    use super::Engine;

    let options = Options {
        fallback: super::Fallback::Cel,
        ..Options::default()
    };
    let rows = [
        r#"tags.exists(t, t == "q")"#,
        r#"host == "h1""#,
        "a < b",
        "a ==",
        r#"host.startsWith("h")"#,
    ];
    let full: Vec<String> = (0..super::MAX_SET_FIELDS)
        .map(|i| match i {
            0 => r#"host == "v""#.to_owned(),
            _ => format!(r#"f{i} == "v""#),
        })
        .collect();
    for lead in [&[][..], &full[..]] {
        let at = lead.len();
        let texts: Vec<&str> = lead.iter().map(String::as_str).chain(rows).collect();
        let set = ProgramSet::compile(&texts, &options).expect("compiles");
        assert_eq!(set.engine(), Engine::Cel, "behind {at}");
        let lowered = ProgramSet::compile(lead, &options).expect("compiles");
        assert_eq!(lowered.engine(), Engine::Lowered, "{at} that lower");
        assert_eq!(
            set.refused().iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            [at + 3]
        );
        let mut out = Vec::new();
        set.matching(br#"{"tags":["q"],"host":"h1","a":1,"b":2}"#, &mut out);
        assert_eq!(out, [at, at + 1, at + 2, at + 4], "behind {at}");
        set.matching(br#"{"tags":[],"host":"x","a":3,"b":2}"#, &mut out);
        assert!(out.is_empty(), "{out:?}");
        let firsts: [(&[u8], Option<usize>); 4] = [
            (br#"{"tags":["q"],"host":"h1","a":1,"b":2}"#, Some(at)),
            (br#"{"tags":[],"host":"h1","a":1,"b":2}"#, Some(at + 1)),
            (br#"{"tags":[],"host":"x","a":1,"b":2}"#, Some(at + 2)),
            (br#"{"tags":[],"host":"x","a":3,"b":2}"#, None),
        ];
        for (json, want) in firsts {
            set.matching(json, &mut out);
            assert_eq!(out.first().copied(), want, "behind {at}");
            assert_eq!(set.first(json), want, "behind {at}");
        }
    }
}

/// Raw JSON that lists every path a read asks for, to show how far a run read.
#[cfg(feature = "expr-cel")]
#[derive(Debug, Clone, Copy)]
struct Asked<'a, 'c>(
    crate::sub::expr::record::Json<'a>,
    &'c std::cell::RefCell<Vec<String>>,
);

#[cfg(feature = "expr-cel")]
impl<'a> Record<'a> for Asked<'a, '_> {
    type At = &'a str;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        let keys: Vec<&str> = path.iter().map(AsRef::as_ref).collect();
        self.1.borrow_mut().push(keys.join("."));
        self.0.find(path)
    }

    fn find_below<K: AsRef<str>>(self, at: &'a str, path: &[K]) -> Result<&'a str, Miss> {
        self.0.find_below(at, path)
    }

    fn kind(self, at: &'a str) -> Result<Kind, Miss> {
        self.0.kind(at)
    }

    fn value(self, at: &'a str) -> Result<Value<'a>, Miss> {
        self.0.value(at)
    }

    fn value_exact(self, at: &'a str) -> Result<Value<'a>, Miss> {
        self.0.value_exact(at)
    }

    fn text(self, at: &'a str) -> Result<Cow<'a, str>, Miss> {
        self.0.text(at)
    }
}

/// Routing rows on a file's own string fields, one per record and root key,
/// last record first, so the row a record hits moves through the set. Each
/// key is an identifier, and each literal is JSON-quoted, as CEL reads one.
#[cfg(feature = "expr-cel")]
fn routing_rows(records: &[Vec<u8>]) -> Vec<String> {
    let mut rows = Vec::new();
    for record in records.iter().rev() {
        let Ok(Json::Object(map)) = serde_json::from_slice::<Json>(record) else {
            continue;
        };
        for (key, value) in &map {
            let ident = key
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !super::parse::reserved(key);
            if let (true, Json::String(s)) = (ident, value) {
                let literal = serde_json::to_string(s).expect("a string serialises");
                rows.push(format!("{key} == {literal}"));
            }
        }
    }
    rows
}

/// A set's first match is the first `matching` lists, on every JSON record of
/// the corpus and on each one cut at every byte. The sets are a routing
/// catalogue that misses, rows on each file's own values so most records hit at
/// a row that varies, and those rows among other filters and rows cel runs.
/// Its `outcomes` are true where `matching` lists a filter, and in the last
/// set each filter's outcome alone.
#[cfg(feature = "expr-cel")]
#[test]
fn a_sets_first_is_the_first_it_matches_on_the_corpus() {
    let options = Options {
        root_presence: true,
        fallback: super::Fallback::Cel,
        ..Options::default()
    };
    let catalogue: Vec<String> = (0..849)
        .map(|i| format!(r#"data_stream.dataset == "integration_{i}.events""#))
        .chain((0..137).map(|i| format!(r#"_source == "source_{i}""#)))
        .collect();
    let refused = [r#"tags.exists(t, t == "q")"#, "a < b"];
    let (mut checked, mut hit, mut alone_errors) = (0, 0, 0);
    let (mut out, mut outcomes) = (Vec::new(), Vec::new());
    for (file, records) in corpus_json(20) {
        let routing = routing_rows(&records);
        // The other filters and the cel rows a third and two thirds in.
        let mut mixed = routing.clone();
        for at in [2 * routing.len() / 3, routing.len() / 3] {
            let others = texts_on_fields(&records).into_iter();
            let others = others.chain(refused.iter().map(|r| (*r).to_owned()));
            mixed.splice(at..at, others);
        }
        for (texts, cut_first, exact) in [
            (&catalogue, true, false),
            (&routing, true, false),
            (&mixed, false, true),
        ] {
            let Ok(set) = ProgramSet::compile(texts, &options) else {
                continue;
            };
            let alone: Vec<Option<Program>> = if exact {
                texts
                    .iter()
                    .map(|t| Program::compile_with(t, &options).ok())
                    .collect()
            } else {
                Vec::new()
            };
            for (n, json) in records.iter().enumerate() {
                // A file's first record cut at 256 places spread over it, the
                // rest whole.
                let step = if n == 0 && cut_first {
                    json.len().div_ceil(256).max(1)
                } else {
                    json.len() + 1
                };
                for cut in (0..=json.len()).rev().step_by(step) {
                    let bytes = &json[..cut];
                    set.matching(bytes, &mut out);
                    let want = out.first().copied();
                    let on = String::from_utf8_lossy(bytes);
                    assert_eq!(set.first(bytes), want, "{file}: {on}");
                    set.outcomes(bytes, &mut outcomes);
                    let trues: Vec<usize> = (0..outcomes.len())
                        .filter(|&i| outcomes[i] == Some(Outcome::True))
                        .collect();
                    assert_eq!(trues, out, "{file} outcomes: {on}");
                    if exact {
                        let each: Vec<Option<Outcome>> = alone
                            .iter()
                            .map(|p| p.as_ref().map(|p| p.eval(bytes)))
                            .collect();
                        assert_eq!(outcomes, each, "{file} alone: {on}");
                        alone_errors += outcomes
                            .iter()
                            .filter(|o| matches!(o, Some(Outcome::Error(_))))
                            .count();
                    }
                    // Lookups alone don't see a record cut short, so they
                    // answer against their own `matching`.
                    let lazy = Lazy(crate::sub::expr::record::Json::new(bytes));
                    set.matching_record(lazy, &mut out);
                    let first = set.first_record(lazy);
                    assert_eq!(first, out.first().copied(), "{file} by lookups: {on}");
                    checked += 1;
                    hit += usize::from(want.is_some()) + usize::from(first.is_some());
                }
            }
        }
    }
    assert!(checked > 10_000, "{checked} records read");
    assert!(hit > 1_000, "{hit} of {checked} hit");
    assert!(alone_errors > 1_000, "{alone_errors} errors alone");
}

/// A set's first match is the first `matching` lists where raw JSON reads the
/// set's paths in one pass: 8 fields or more on a record of 1 to 4 KB. Each
/// record is read whole, cut at 64 places and with one byte changed at 64.
#[cfg(feature = "expr-cel")]
#[test]
fn a_sets_first_is_its_first_match_where_one_pass_reads_it() {
    const CHANGES: &[u8] = b"\\\"\xff,}{:x \x01]";
    let options = Options::default().with_root_presence(true);
    let (mut sets, mut checked, mut hit) = (0, 0, 0);
    for (file, records) in corpus_json(20) {
        for json in records.iter().filter(|r| (1024..4096).contains(&r.len())) {
            let mut rows = routing_rows(std::slice::from_ref(json));
            let fields: std::collections::BTreeSet<String> = rows
                .iter()
                .filter_map(|r| r.split(" == ").next().map(str::to_owned))
                .collect();
            if fields.len() < 8 {
                continue;
            }
            // Rows that miss ahead of the hits, and a filter on each field.
            let misses: Vec<String> = fields.iter().map(|f| format!(r#"{f} == "~""#)).collect();
            rows.splice(0..0, misses);
            let presence: Vec<String> = fields.iter().map(|f| format!("has({f})")).collect();
            for texts in [rows.clone(), [presence, rows].concat()] {
                let Ok(set) = ProgramSet::compile(&texts, &options) else {
                    continue;
                };
                sets += 1;
                let step = json.len().div_ceil(64);
                let mut bytes: Vec<Vec<u8>> = (0..=json.len())
                    .rev()
                    .step_by(step)
                    .map(|c| json[..c].to_vec())
                    .collect();
                for (n, at) in (0..json.len()).step_by(step).enumerate() {
                    let mut one = json.clone();
                    one[at] = CHANGES[n % CHANGES.len()];
                    bytes.push(one);
                }
                for record in &bytes {
                    for (want, got) in firsts(&set, &texts, &options, record) {
                        assert_eq!(got, want, "{file}: {}", String::from_utf8_lossy(record));
                        hit += usize::from(!got.is_empty());
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(sets > 10, "{sets} sets of 8 fields or more");
    assert!(checked > 1_000, "{checked} records read");
    assert!(hit > 100, "{hit} of {checked} hit");
}

/// The JSON records of the corpus, three a file, loaded once.
#[cfg(feature = "expr-cel")]
fn corpus_pool() -> &'static [Vec<u8>] {
    static POOL: std::sync::OnceLock<Vec<Vec<u8>>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| corpus_json(3).into_iter().flat_map(|(_, r)| r).collect())
}

/// What a set of `texts` lists for `record` through a stage, which reads every
/// slot before any filter runs: the reference for `matching` and `first`.
#[cfg(feature = "expr-cel")]
fn staged_matching<'a, R: Record<'a>>(
    texts: &[String],
    options: &Options,
    record: R,
) -> Vec<usize> {
    use crate::sub::expr::record::{Found, Reads};

    let mut builder = Reads::builder();
    let set = ProgramSet::compile_in(texts, options, &mut builder).expect("the texts lower");
    let reads = builder.build();
    let mut frame: Vec<Found<R::At>> = vec![None; reads.len()];
    let mut stage = reads.stage(record, &mut frame);
    let mut out = Vec::new();
    set.matching_in(&mut stage, &mut out);
    out
}

/// What `set`, compiled from `texts`, lists and what `first` gives on `json`,
/// each beside what a stage of the set lists: as raw JSON and read one path
/// at a time.
#[cfg(feature = "expr-cel")]
fn firsts(
    set: &ProgramSet,
    texts: &[String],
    options: &Options,
    json: &[u8],
) -> [(Vec<usize>, Vec<usize>); 4] {
    let raw =
        crate::sub::expr::record::Json::new(crate::sub::expr::record::Json::without_bom(json));
    let lazy = Lazy(raw);
    let (mut matching, mut lazy_matching) = (Vec::new(), Vec::new());
    set.matching(json, &mut matching);
    set.matching_record(lazy, &mut lazy_matching);
    let staged = staged_matching(texts, options, raw);
    let staged_lazy = staged_matching(texts, options, lazy);
    let head = |list: &[usize]| -> Vec<usize> { list.first().copied().into_iter().collect() };
    [
        (head(&staged), set.first(json).into_iter().collect()),
        (
            head(&staged_lazy),
            set.first_record(lazy).into_iter().collect(),
        ),
        (staged, matching),
        (staged_lazy, lazy_matching),
    ]
}

/// `matching` asks the `==` row before `has()` and `first` asks it after, and a
/// broken record read a path at a time gives both one answer.
#[cfg(feature = "expr-cel")]
#[test]
fn has_reads_alike_before_and_after_another_filter() {
    let texts = [r#"!(a == "" || has(a.x))"#, r#"a.x == "q""#].map(str::to_owned);
    let json = b"{\"a\":{},\xa2b\":1}";
    for options in every_option() {
        let set = ProgramSet::compile(&texts, &options).expect("the texts lower");
        for (want, got) in firsts(&set, &texts, &options, json) {
            assert_eq!(got, want, "{options:?}");
        }
    }
}

#[cfg(feature = "expr-cel")]
mod first_props {
    use proptest::prelude::*;

    use super::{
        Outcome, Program, ProgramSet, corpus_pool, dotted_record, equals, every_option, firsts,
        presence_expr,
    };

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// `first` gives what `matching` lists first for random filter sets
        /// under every option, on generated records with dotted root keys and on
        /// corpus records, each cut short or with a byte changed, with and without
        /// 64 root-key probes ahead to use up the probe budget. `matches`, which
        /// stops early, holds where `eval` is true for each filter and for all of
        /// them joined by `&&` and by `||`.
        #[test]
        fn a_sets_first_is_its_first_match_on_mutated_records(
            texts in prop::collection::vec(prop_oneof![3 => equals(), 2 => presence_expr()], 1..20),
            pad in any::<bool>(),
            rec in dotted_record(),
            pick in any::<Option<prop::sample::Index>>(),
            cut in any::<Option<prop::sample::Index>>(),
            flip in any::<Option<(prop::sample::Index, u8)>>(),
            bits in 0..8_usize,
        ) {
            let options = every_option().nth(bits).expect("eight mixes");
            let mut all: Vec<String> = if pad {
                (0..64).map(|i| format!("has(p{i})")).collect()
            } else {
                Vec::new()
            };
            let joined = [" && ", " || "].map(|op| texts.join(op));
            all.extend(texts);
            let set = ProgramSet::compile(&all, &options);
            prop_assume!(set.is_ok());
            let set = set.map_err(|e| TestCaseError::fail(e.to_string()))?;
            let mut json = match pick {
                Some(i) => corpus_pool()[i.index(corpus_pool().len())].clone(),
                None => serde_json::to_vec(&rec).map_err(|e| TestCaseError::fail(e.to_string()))?,
            };
            if let Some(at) = cut {
                json.truncate(at.index(json.len() + 1));
            }
            if let Some((at, bits)) = flip
                && !json.is_empty()
            {
                let at = at.index(json.len());
                json[at] ^= bits;
            }
            for (want, got) in firsts(&set, &all, &options, &json) {
                prop_assert_eq!(got, want, "{:?} on {}", all, String::from_utf8_lossy(&json));
            }
            for text in all.iter().chain(&joined) {
                if let Ok(p) = Program::compile_with(text, &options) {
                    let on = String::from_utf8_lossy(&json);
                    prop_assert_eq!(p.matches(&json), p.eval(&json) == Outcome::True, "{} on {}", text, on);
                }
            }
            let alone: Vec<Option<Outcome>> = all
                .iter()
                .map(|t| Program::compile_with(t, &options).ok().map(|p| p.eval(&json)))
                .collect();
            let mut outcomes = Vec::new();
            set.outcomes(&json, &mut outcomes);
            prop_assert_eq!(&outcomes, &alone, "{:?} on {}", all, String::from_utf8_lossy(&json));
            // Where the shared read holds, so does its list of what is true.
            if serde_json::from_slice::<serde_json::Value>(&json).is_ok() {
                let mut matching = Vec::new();
                set.matching(&json, &mut matching);
                let trues: Vec<usize> = (0..outcomes.len())
                    .filter(|&i| outcomes[i] == Some(Outcome::True))
                    .collect();
                prop_assert_eq!(trues, matching, "{:?} on {}", all, String::from_utf8_lossy(&json));
            }
        }
    }
}

/// What each of `texts` matches alone on `json` under `options`, and what a
/// set of them lists through `matching`, a stage and `first`.
#[cfg(feature = "expr-cel")]
fn set_against_each_alone(
    texts: &[String],
    options: &Options,
    json: &[u8],
) -> (Vec<usize>, [Vec<usize>; 3]) {
    use crate::sub::expr::record::{Found, Reads};

    let alone: Vec<usize> = texts
        .iter()
        .enumerate()
        .filter(|(_, t)| Program::compile_with(t, options).is_ok_and(|p| p.matches(json)))
        .map(|(i, _)| i)
        .collect();
    let set = ProgramSet::compile(texts, options).expect("the texts lower");
    let mut matching = Vec::new();
    set.matching(json, &mut matching);
    let mut builder = Reads::builder();
    let staged_set = ProgramSet::compile_in(texts, options, &mut builder).expect("lowers");
    let reads = builder.build();
    let mut frame: Vec<Found<&str>> = vec![None; reads.len()];
    let mut stage = reads.stage(crate::sub::expr::record::Json::new(json), &mut frame);
    let mut staged = Vec::new();
    staged_set.matching_in(&mut stage, &mut staged);
    let first: Vec<usize> = set.first(json).into_iter().collect();
    (alone, [matching, staged, first])
}

/// `a.b` read as a root key first and `a["b"]` are two slots of one key path,
/// and a set of both lists each filter that holds, in either order.
#[cfg(feature = "expr-cel")]
#[test]
fn a_dotted_path_and_its_bracketed_form_index_apart() {
    let options = Options::default().with_dotted_root_keys(true);
    let json = br#"{"a.b":"root","a":{"b":"nested"}}"#;
    for texts in [
        [r#"a.b == "root""#, r#"a["b"] == "nested""#],
        [r#"a["b"] == "nested""#, r#"a.b == "root""#],
    ] {
        let texts: Vec<String> = texts.iter().map(|t| (*t).to_owned()).collect();
        let (alone, [matching, staged, first]) = set_against_each_alone(&texts, &options, json);
        assert_eq!(alone, [0, 1], "{texts:?}");
        assert_eq!(matching, alone, "matching {texts:?}");
        assert_eq!(staged, alone, "staged {texts:?}");
        assert_eq!(first, [0], "first {texts:?}");
    }
}

#[cfg(feature = "expr-cel")]
mod dotted_set_props {
    use proptest::prelude::*;

    use super::{Json, Options, corpus_pool, set_against_each_alone};

    /// Filters on one key path in its dotted, bracketed and nested forms, and
    /// on fields nothing else reads.
    const TEXTS: [&str; 10] = [
        r#"a.b == "root""#,
        r#"a.b == "nested""#,
        r#"a["b"] == "root""#,
        r#"a["b"] == "nested""#,
        r#"a.b.c == "deep""#,
        r#"a["b"].c == "deep""#,
        r#"a.c == "x""#,
        r#"x == "y""#,
        r#"a["b"] != "root""#,
        "has(a.b)",
    ];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// A set of the forms in any order, over corpus records with dotted
        /// root keys put in, lists what each filter matches alone through
        /// `matching` and a stage, and `first` gives its first.
        #[test]
        fn a_set_of_one_paths_forms_matches_each_alone(
            picks in prop::collection::vec(0..TEXTS.len(), 1..8),
            pick in any::<prop::sample::Index>(),
            root in prop::sample::select(&["root", "nested", "deep"][..]),
            nested in prop_oneof![
                Just(Json::from("root")),
                Just(Json::from("nested")),
                Just(serde_json::json!({"c": "deep"})),
            ],
            dotted in any::<bool>(),
            bits in 0..4_usize,
        ) {
            let options = Options::default()
                .with_dotted_root_keys(true)
                .with_root_presence(bits & 1 != 0)
                .with_missing_parent_false(bits & 2 != 0);
            let texts: Vec<String> = picks.iter().map(|&i| TEXTS[i].to_owned()).collect();
            let base = &corpus_pool()[pick.index(corpus_pool().len())];
            let mut record = match serde_json::from_slice::<Json>(base) {
                Ok(Json::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
            if dotted {
                record.insert("a.b".to_owned(), Json::from(root));
            }
            record.insert("a".to_owned(), serde_json::json!({"b": nested, "c": "x"}));
            record.insert("x".to_owned(), Json::from("y"));
            let json = serde_json::to_vec(&record).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let (alone, [matching, staged, first]) = set_against_each_alone(&texts, &options, &json);
            prop_assert_eq!(&matching, &alone, "matching {:?}", texts);
            prop_assert_eq!(&staged, &alone, "staged {:?}", texts);
            prop_assert_eq!(first.first(), alone.first(), "first {:?}", texts);
        }
    }
}

/// `first` reads a field as `matching` does where reading it alone would
/// differ: a root key holding a dot once the probe budget is spent, and a
/// field whose parent other filters read too, in a record cut short.
#[cfg(feature = "expr-cel")]
#[test]
fn a_sets_first_reads_fields_as_matching_does() {
    let both = Options {
        root_presence: true,
        dotted_root_keys: true,
        ..Options::default()
    };
    let mut probes: Vec<String> = (0..64).map(|i| format!("has(p{i})")).collect();
    probes.extend([r#"a.b == "miss""#.to_owned(), r#"a.b == "hit""#.to_owned()]);
    let shared = [r#"a.b == "hit""#, r#"a.c == "x""#, "true"].map(str::to_owned);
    let cases: [(&[String], &Options, &[u8]); 1] =
        [(&probes, &both, br#"{"a.b":"hit","a":{"b":"miss"}}"#)];
    for (texts, options, json) in cases {
        let set = ProgramSet::compile(texts, options).expect("compiles");
        for (want, got) in firsts(&set, texts, options, json) {
            assert_eq!(got, want, "{}", String::from_utf8_lossy(json));
        }
        // The root key `a.b` outranks the field `b` of `a` past the probes.
        let mut out = Vec::new();
        set.matching(json, &mut out);
        assert_eq!(out, [65], "{}", String::from_utf8_lossy(json));
    }
    let plain = Options::default();
    let set = ProgramSet::compile(&shared, &plain).expect("compiles");
    for json in [
        &br#"{"a":{"b":"hit","c":{}"#[..],
        br#"{"a":{"b":"hit","c":{}}}"#,
    ] {
        for (want, got) in firsts(&set, &shared, &plain, json) {
            assert_eq!(got, want, "{}", String::from_utf8_lossy(json));
        }
    }
    // A comma missing after a value: a lookup of `a` alone finds `true`.
    let texts = [r#"(!("" == a) || b in ["", ""])"#.to_owned()];
    let set = ProgramSet::compile(&texts, &plain).expect("compiles");
    let json = br#"{"a":true"b":{"x":-2.5},"c":["query"]}"#;
    for (want, got) in firsts(&set, &texts, &plain, json) {
        assert_eq!(got, want, "{}", String::from_utf8_lossy(json));
    }
}

/// A set of keyed `==` rows lists what a stage of it lists, and `first` its
/// first, on a repeated key, a key written with a `\u` escape beside the plain
/// key, a nested field with its parent present, of another kind or absent, and
/// a missing field.
#[cfg(feature = "expr-cel")]
#[test]
fn a_keyed_set_reads_each_field_as_a_stage_does() {
    let texts = [r#"a == "1""#, r#"a == "2""#, r#"b.c == "x""#, r#"m == "q""#].map(str::to_owned);
    let options = Options::default();
    let set = ProgramSet::compile(&texts, &options).expect("compiles");
    // The same rows with a filter no index answers, which reads through the frame.
    let mut framed = texts.to_vec();
    framed.push("zz == 1".to_owned());
    let residual = ProgramSet::compile(&framed, &options).expect("compiles");
    assert!(set.reads_plain() && !residual.reads_plain());
    // A key's letter as a JSON `\u` escape, byte 92 being the backslash.
    let esc = |c: char| format!("{}u{:04x}", char::from(92), u32::from(c));
    let (a, b, c) = (esc('a'), esc('b'), esc('c'));
    // Each record, and what a stage lists for it where one answer is right.
    let cases: [(String, Option<&[usize]>); 14] = [
        (r#"{"a":"1"}"#.to_owned(), Some(&[0])),
        (format!(r#"{{"{a}":"1"}}"#), Some(&[0])),
        (r#"{"a":"2","m":"q"}"#.to_owned(), Some(&[1, 3])),
        (r#"{"a":"1","a":"2"}"#.to_owned(), None),
        (format!(r#"{{"{a}":"1","a":"2"}}"#), None),
        (format!(r#"{{"a":"2","{a}":"1"}}"#), None),
        (r#"{"b":{"c":"x"}}"#.to_owned(), Some(&[2])),
        (format!(r#"{{"{b}":{{"c":"x"}}}}"#), Some(&[2])),
        (format!(r#"{{"b":{{"{c}":"x"}}}}"#), Some(&[2])),
        (r#"{"b":{"c":"x"},"b":{"d":1}}"#.to_owned(), None),
        (r#"{"b":1,"c":"x"}"#.to_owned(), Some(&[])),
        (r#"{"c":"x","m":"q"}"#.to_owned(), Some(&[3])),
        (r#"{"x":{"b":{"c":"x"}}}"#.to_owned(), Some(&[])),
        ("{}".to_owned(), Some(&[])),
    ];
    for (json, want) in cases {
        let json = json.as_bytes();
        let what = String::from_utf8_lossy(json);
        if let Some(want) = want {
            let staged =
                staged_matching(&texts, &options, crate::sub::expr::record::Json::new(json));
            assert_eq!(staged, want, "staged {what}");
        }
        for (want, got) in firsts(&set, &texts, &options, json) {
            assert_eq!(got, want, "{what}");
        }
        let (mut plain, mut framed) = (Vec::new(), Vec::new());
        set.matching(json, &mut plain);
        residual.matching(json, &mut framed);
        assert_eq!(plain, framed, "matching {what}");
        assert_eq!(set.first(json), residual.first(json), "first {what}");
    }
}

/// `==` and `!=` against a string give cel's answer on JSON records of the
/// corpus, for each root string field's own value, that value with a byte
/// added, and values whose literal needs an escape, alone and inside a tree.
#[cfg(feature = "expr-cel")]
#[test]
fn string_equality_gives_cels_answer_on_the_corpus() {
    let options = Options::default();
    let mut ran = 0;
    for (file, records) in corpus_json(6) {
        for json in &records {
            for row in routing_rows(std::slice::from_ref(json)) {
                let longer = format!("{}x\"", &row[..row.len() - 1]);
                let unequal = row.replacen(" == ", " != ", 1);
                let joined = format!("{unequal} || has(nope.x)");
                for text in [&row, &longer, &unequal, &joined] {
                    let (lowered, cel) =
                        both_engines(text, &options).unwrap_or_else(|e| panic!("{e}"));
                    if let Err(e) = same_on_both(text, (&lowered, &cel), json, &options) {
                        panic!("{file}: {e}");
                    }
                    ran += 1;
                }
            }
        }
    }
    assert!(ran > 1_000, "{ran} runs");
}

/// `first` reads no field whose first row comes after the row it gives, so
/// with the hit field's rows moved to the front it reads that field alone.
#[cfg(feature = "expr-cel")]
#[test]
fn a_sets_first_reads_only_as_far_as_its_match() {
    let field_of = |row: &str| row.split(" == ").next().unwrap_or_default().to_owned();
    let mut runs = 0;
    let mut out = Vec::new();
    for (file, records) in corpus_json(20) {
        let routing = routing_rows(&records);
        let Ok(set) = ProgramSet::compile(&routing, &Options::default()) else {
            continue;
        };
        for json in &records {
            set.matching(json, &mut out);
            let Some(&row) = out.first() else {
                continue;
            };
            let field = field_of(&routing[row]);
            // A field's rows gather into one index, so the hit field's rows
            // move together: to the front, the middle and the end.
            let (mine, others): (Vec<String>, Vec<String>) =
                routing.iter().cloned().partition(|r| field_of(r) == field);
            for at in [0, others.len() / 2, others.len()] {
                let mut texts = others.clone();
                texts.splice(at..at, mine.iter().cloned());
                let set = ProgramSet::compile(&texts, &Options::default()).expect("lowers");
                let asked = std::cell::RefCell::new(Vec::new());
                let got =
                    set.first_record(Asked(crate::sub::expr::record::Json::new(json), &asked));
                set.matching(json, &mut out);
                assert_eq!(got, out.first().copied(), "{file}");
                let hit = got.expect("the moved rows still hit");
                for path in asked.borrow().iter() {
                    let first_row = texts.iter().position(|r| field_of(r) == *path);
                    assert!(
                        first_row.is_some_and(|f| f <= hit),
                        "{file}: read {path} past row {hit}"
                    );
                }
                if at == 0 {
                    assert_eq!(*asked.borrow(), std::slice::from_ref(&field), "{file}");
                }
                runs += 1;
            }
        }
    }
    assert!(runs > 100, "{runs} runs");
}

/// (text, needs `root_presence`, outcomes, outcomes under
/// `missing_parent_false`). `None` is a refusal on both engines.
#[cfg(feature = "expr-cel")]
type Row = (
    &'static str,
    bool,
    Option<[Outcome; 4]>,
    Option<[Outcome; 4]>,
);

/// Each row on `records` under every option mix: lowered, run whole on cel's
/// fallback, and through `compile_with` with the fallback on, over raw JSON
/// and lookups. A lowering that refuses a row cel runs is skipped.
#[cfg(feature = "expr-cel")]
fn rows_on_both_engines(records: &[&[u8]; 4], rows: &[Row]) -> Vec<String> {
    use crate::sub::expr::record::Json as Raw;

    let fallback = |options: &Options| Options {
        fallback: super::Fallback::Cel,
        ..options.clone()
    };
    let outcomes = |p: &Program| {
        let raw: Vec<Outcome> = records.iter().map(|r| p.eval(r)).collect();
        let lazy: Vec<Outcome> = records
            .iter()
            .map(|r| p.eval_record(Lazy(Raw::new(r))))
            .collect();
        (raw == lazy).then_some(raw)
    };
    let mut wrong = Vec::new();
    for &(text, presence, plain, missing_parent) in rows {
        for options in every_option() {
            let want = match (presence && !options.root_presence, missing_parent) {
                (true, _) => None,
                (false, Some(m)) if options.missing_parent_false => Some(m),
                (false, _) => plain,
            };
            let want = want.map(|w| w.to_vec());
            let mut check = |engine: &str, got: Result<Program, super::RefusalError>| {
                let got = got.map(|p| outcomes(&p)).map_err(|r| r.class());
                let ok = match (&got, &want) {
                    (Ok(o), Some(w)) => o.as_ref() == Some(w),
                    (Err(_), None) => true,
                    _ => false,
                };
                if !ok {
                    wrong.push(format!(
                        "{text} {engine} {options:?}: {got:?}, want {want:?}"
                    ));
                }
            };
            check(
                "with the fallback",
                Program::compile_with(text, &fallback(&options)),
            );
            check("on cel's fallback", Program::compile_cel(text, &options));
            match Program::compile_with(text, &options) {
                Ok(p) => check("lowered", Ok(p)),
                Err(r) if r.class() == crate::sub::core::ErrorClass::Refused => {}
                Err(r) => check("lowered", Err(r)),
            }
        }
    }
    wrong
}

/// A backtick-quoted name is a field wherever a plain name is one, and
/// nowhere else, on both engines under every option mix. Its text is the
/// field's name as written, dots included, while an unquoted leading dot is
/// cel's absolute name. `type` is the record's field on both engines, and
/// `type(a) == type("")` is the type check.
#[cfg(feature = "expr-cel")]
#[test]
fn quoted_and_type_names_read_fields_on_both_engines() {
    use super::EvalError::{MissingField, MissingRoot, TypeMismatch};

    let records: [&[u8]; 4] = [
        br#"{"request-id":1,"a":{"b-c":1}}"#,
        br#"{"request-id":{"b":1},"a":"x"}"#,
        br#"{"type":"login","a":"x"}"#,
        b"{}",
    ];
    let (t, f) = (Outcome::True, Outcome::False);
    let (root, field, mismatch) = (
        Outcome::Error(MissingRoot),
        Outcome::Error(MissingField),
        Outcome::Error(TypeMismatch),
    );
    let rows: &[Row] = &[
        ("`request-id` == 1", false, Some([t, f, root, root]), None),
        (
            "`request-id`.b == 1",
            false,
            Some([field, t, root, root]),
            None,
        ),
        ("a.`b-c` == 1", false, Some([t, field, field, root]), None),
        ("has(`request-id`)", true, Some([t, t, f, f]), None),
        (
            "has(a.`b-c`)",
            false,
            Some([t, mismatch, mismatch, root]),
            Some([t, mismatch, mismatch, f]),
        ),
        (
            "has(`request-id`.b)",
            false,
            Some([mismatch, t, root, root]),
            Some([mismatch, t, f, f]),
        ),
        (
            "`request-id` == 1 || [1].exists(v, v == 1)",
            false,
            Some([t; 4]),
            None,
        ),
        ("`a` == 1", false, Some([f, f, f, root]), None),
        ("a.`b` == 1", false, Some([field, field, field, root]), None),
        ("`a`.b == 1", false, Some([field, field, field, root]), None),
        (
            "has(a.`b`)",
            false,
            Some([f, mismatch, mismatch, root]),
            Some([f, mismatch, mismatch, f]),
        ),
        (
            "has(`a`.b)",
            false,
            Some([f, mismatch, mismatch, root]),
            Some([f, mismatch, mismatch, f]),
        ),
        (
            "a.`b`.startsWith(\"x\")",
            false,
            Some([field, field, field, root]),
            None,
        ),
        ("has(`a`)", true, Some([t, t, t, f]), None),
        (
            "has(`a`) || [1].exists(v, v == 1)",
            true,
            Some([t; 4]),
            None,
        ),
        // A quoted name where a function, method or macro's variable goes.
        ("`size`(a) == 1", false, None, None),
        ("`has`(a.b)", false, None, None),
        ("`has`(a)", false, None, None),
        ("a.`startsWith`(\"x\")", false, None, None),
        ("[1].exists(`x`, true)", false, None, None),
        (
            "type == \"login\"",
            false,
            Some([root, root, t, root]),
            None,
        ),
        ("type(a) == type(\"\")", false, Some([f, t, t, root]), None),
        // A type name a `type()` is compared with is cel's type, not a field.
        ("type(a) == string", false, Some([f, t, t, root]), None),
        ("type(a) in [map, int]", false, Some([t, f, f, root]), None),
    ];
    let mut wrong = rows_on_both_engines(&records, rows);
    // Dots in a quoted name are the name's, at the root and below it.
    let dotted: [&[u8]; 4] = [
        br#"{".a":1,"a":2,"a.":3,"a.b":4,"x":{".a":1,"a":2,"a.":3,"a.b":4}}"#,
        br#"{"a":{"b":4},"x":{"a":{"b":4}}}"#,
        br#"{"a":"s","x":"s"}"#,
        b"{}",
    ];
    let rows: &[Row] = &[
        ("`.a` == 1", false, Some([t, root, root, root]), None),
        ("`a.` == 3", false, Some([t, root, root, root]), None),
        ("`a.b` == 4", false, Some([t, root, root, root]), None),
        ("`.a`.b == 1", false, Some([field, root, root, root]), None),
        ("x.`.a` == 1", false, Some([t, field, field, root]), None),
        ("x.`a.` == 3", false, Some([t, field, field, root]), None),
        ("x.`a.b` == 4", false, Some([t, field, field, root]), None),
        ("has(`.a`)", true, Some([t, f, f, f]), None),
        (
            "has(`.a`.b)",
            false,
            Some([mismatch, root, root, root]),
            Some([mismatch, f, f, f]),
        ),
        (
            "has(x.`.a`)",
            false,
            Some([t, f, mismatch, root]),
            Some([t, f, mismatch, f]),
        ),
        // cel's absolute names, which the lowering refuses.
        (".a == 2", false, Some([t, f, f, root]), None),
        (".x.a == 2", false, Some([t, f, field, root]), None),
    ];
    wrong.extend(rows_on_both_engines(&dotted, rows));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A label in a message literal, `` pkg.Msg{`a-b`: 1} `` or `pkg.Msg{a: 1}`,
/// is no root name, so both engines compile what cel's parser takes and read
/// only the fields the values name, and `names()` lists the same fields. A
/// quoted key of a map is still a root name, after an `in` too.
#[cfg(feature = "expr-cel")]
#[test]
fn a_quoted_message_field_label_is_no_root_name() {
    use crate::sub::expr::path::Path;

    let long = format!("a{}", ".b".repeat(100));
    let qualified = format!("{long}{{`a-b`: 1}}");
    let rows: &[(&str, &[&str], bool)] = &[
        ("pkg.Msg{a: 1}", &[], true),
        ("pkg.Msg{a: b, c: d}", &["b", "d"], true),
        ("pkg.Msg{`a-b`: 1}", &[], true),
        (".pkg.Msg{`a-b`: 1}", &[], true),
        (&qualified, &[], true),
        ("pkg.Msg{a: 1, `b-c`: 2}", &[], true),
        ("pkg.Msg{a: x ? 1 : 2, `b-c`: 3}", &["x"], true),
        ("pkg.Msg{`a-b`: pkg.Msg{`c-d`: x}}", &["x"], true),
        ("pkg.Msg{`a-b`: `c-d`}", &["c-d"], false),
        ("[pkg.Msg{`a-b`: 1}, `c-d`]", &["c-d"], false),
        ("pkg.Msg{`a-b`: {`c-d`: 1}}", &["c-d"], false),
        ("x in {`c-d`: 1}", &["x", "c-d"], false),
    ];
    let mut wrong = Vec::new();
    for &(text, reads, cel_takes_it) in rows {
        let takes = cel::parser::Parser::new()
            .enable_ident_escape_syntax(true)
            .parse(text)
            .is_ok();
        if takes != cel_takes_it {
            wrong.push(format!("{text}: cel's parser takes it {takes}"));
        }
        let listed = super::names::names(text).map(|n| n.fields);
        let wanted: Vec<Path> = reads
            .iter()
            .map(|r| Path::from_keys([*r]).expect("a valid key"))
            .collect();
        if listed.as_ref().ok() != Some(&wanted) {
            wrong.push(format!("{text}: names() lists {listed:?}, want {wanted:?}"));
        }
        let options = Options::default();
        let with_fallback = Options {
            fallback: super::Fallback::Cel,
            ..Options::default()
        };
        for (engine, got) in [
            ("on cel's fallback", Program::compile_cel(text, &options)),
            (
                "with the fallback",
                Program::compile_with(text, &with_fallback),
            ),
        ] {
            match got {
                Ok(p) => {
                    let read: Vec<Vec<&str>> = p
                        .reads()
                        .map(|path| path.iter().map(String::as_str).collect())
                        .collect();
                    if read != reads.iter().map(|r| vec![*r]).collect::<Vec<_>>() {
                        wrong.push(format!("{text} {engine}: reads {read:?}, want {reads:?}"));
                    }
                }
                Err(refused) => wrong.push(format!("{text} {engine}: {refused:?}")),
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A CRLF or a lone CR in a triple-quoted literal is LF on both engines
/// under every option mix, in a key, a compared string, a raw string and
/// bytes, as cel reads it.
#[cfg(feature = "expr-cel")]
#[test]
fn literal_line_breaks_read_as_cel_reads_them() {
    use super::EvalError::{MissingField, MissingRoot};

    let records: [&[u8]; 4] = [
        br#"{"x":{"a\nb":1,"a\r\nb":2,"a\rb":3,"a\nb\t":4},"y":"a\nb"}"#,
        br#"{"x":{"a\r\nb":2,"a\rb":3},"y":"a\r\nb"}"#,
        br#"{"y":"a\rb"}"#,
        b"{}",
    ];
    let (t, f) = (Outcome::True, Outcome::False);
    let (root, field) = (Outcome::Error(MissingRoot), Outcome::Error(MissingField));
    let key = Some([t, field, root, root]);
    let rows: &[Row] = &[
        ("x[\"\"\"a\r\nb\"\"\"] == 1", false, key, None),
        ("x['''a\rb'''] == 1", false, key, None),
        ("x[\"\"\"a\nb\"\"\"] == 1", false, key, None),
        ("x[r\"\"\"a\r\nb\"\"\"] == 1", false, key, None),
        ("x[R'''a\rb'''] == 1", false, key, None),
        ("x[\"\"\"a\r\nb\\t\"\"\"] == 4", false, key, None),
        (
            "y == \"\"\"a\r\nb\"\"\"",
            false,
            Some([t, f, f, root]),
            None,
        ),
        ("y == r'''a\rb'''", false, Some([t, f, f, root]), None),
        (
            "y.startsWith('''a\r''')",
            false,
            Some([t, f, f, root]),
            None,
        ),
        ("y in ['''a\r\nb''']", false, Some([t, f, f, root]), None),
        ("b\"\"\"a\r\nb\"\"\" == b'a\\nb'", false, Some([t; 4]), None),
        ("br'''a\rb''' == b'a\\nb'", false, Some([t; 4]), None),
    ];
    let wrong = rows_on_both_engines(&records, rows);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[cfg(feature = "expr-cel")]
mod fallback_props {
    use proptest::prelude::*;

    use super::super::fallback;
    use super::super::lex;
    use super::{Options, Outcome, Program};

    /// Chains of types, fields and backticked segments, compared with `type()`.
    const CHAINS: [&str; 5] = [
        "type(1) != google.protobuf.`Duration`",
        "type(1) != google.`protobuf`.Duration",
        "type(duration('1s')) == google.protobuf.Duration && x == 1",
        "type(1) == int && google.protobuf.Duration == 1",
        "type(1) in [int, google.protobuf.`Timestamp`]",
    ];

    const GAPS: [&str; 5] = [" ", "\n", "\t", "// c\n", " // é\n  "];

    /// Each piece is one error cel's parser reports, from its grammar, its
    /// tokens or a macro.
    const ERRORS: [&str; 5] = [
        "has(y)",
        "while == 1",
        "a.?b == 1",
        "y == 99999999999999999999",
        "z == == 1",
    ];

    fn options() -> Options {
        Options {
            fallback: super::super::Fallback::Cel,
            ..Options::default()
        }
    }

    /// What `text` reads, and its outcome on a record that holds the chains'
    /// field and one that's empty.
    fn read(text: &str) -> (Vec<String>, Outcome, Outcome) {
        let fields = super::super::names(text)
            .map_or_default(|n| n.fields.iter().map(ToString::to_string).collect());
        let program = Program::compile_with(text, &options());
        let on = |json: &[u8]| {
            program
                .as_ref()
                .map_or(Outcome::Error(super::super::EvalError::Other), |p| {
                    p.eval(json)
                })
        };
        let record = br#"{"google":{"protobuf":{"Duration":1,"Timestamp":1}},"x":1}"#;
        (fields, on(record), on(b"{}"))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// A comment or white space between any two tokens changes neither
        /// what a chain reads nor what it gives.
        #[test]
        fn a_comment_or_space_between_tokens_changes_nothing(
            pick in 0..CHAINS.len(),
            gaps in prop::collection::vec((any::<prop::sample::Index>(), 0..GAPS.len()), 1..5),
        ) {
            let text = CHAINS[pick];
            let tokens = lex::lex(text).tokens;
            let mut at: Vec<(usize, &str)> = gaps
                .iter()
                .map(|(i, g)| (tokens[i.index(tokens.len())].span.start, GAPS[*g]))
                .collect();
            at.sort_by_key(|&(start, _)| std::cmp::Reverse(start));
            let mut spaced = text.to_owned();
            for (start, gap) in at {
                spaced.insert_str(start, gap);
            }
            prop_assert_eq!(read(&spaced), read(text), "{:?}", spaced);
        }

        /// A refusal's span is where cel's parser put its first error, and its
        /// first line is that error's message, whatever mix of grammar, token
        /// and macro errors the text holds and in any order. A two-byte
        /// character ahead of them moves the span one byte.
        #[test]
        fn a_refusals_span_is_its_first_errors(
            order in Just(ERRORS.to_vec()).prop_shuffle(),
            take in 1..=ERRORS.len(),
        ) {
            let body = order[..take].join(" && ");
            let plain = format!(r#""e" == x && {body}"#);
            let wide = format!(r#""é" == x && {body}"#);
            let errors = fallback::parse(&plain).expect_err("an error piece");
            let first = errors.errors.first().expect("an error");
            let (Ok(line), Ok(column)) = (usize::try_from(first.pos.0), usize::try_from(first.pos.1))
            else {
                return Err(TestCaseError::fail("a position"));
            };
            prop_assert_eq!(line, 1);
            let at = column - 1;
            for (text, shift) in [(&plain, 0), (&wide, 1)] {
                let refused = Program::compile_with(text, &options()).expect_err("refused");
                prop_assert_eq!(refused.why().lines().next(), Some(first.msg.as_str()), "{}", text);
                prop_assert_eq!(refused.span().start, at + shift, "{}", text);
            }
        }
    }
}

/// Programs, a value program and a set compiled into one shared set of paths
/// give, through one stage a record, what each gives on the record alone, on
/// raw JSON and on JSON read one path at a time, each record whole and cut.
/// A stage of another set reads the record as the program would alone.
#[cfg(feature = "expr-cel")]
#[test]
fn consumers_on_one_stage_give_what_each_gives_alone() {
    use crate::sub::expr::record::{Found, Json as Raw, Reads};

    let options = Options {
        root_presence: true,
        fallback: super::Fallback::Cel,
        ..Options::default()
    };
    let mut checked = 0;
    for (file, records) in corpus_json(5) {
        let texts = texts_on_fields(&records);
        let routing = routing_rows(&records);
        let mut builder = Reads::builder();
        let programs: Vec<Program> = texts
            .iter()
            .chain(&routing)
            .filter_map(|t| Program::compile_in(t, &options, &mut builder).ok())
            .collect();
        let Ok(set) = ProgramSet::compile_in(&routing, &options, &mut builder) else {
            continue;
        };
        // `texts_on_fields` opens with `has(root)`, so its root is a field.
        let root = texts[0].trim_start_matches("has(").trim_end_matches(')');
        let value = ValueProgram::compile_in(root, &options, &mut builder).ok();
        let reads = builder.build();
        let other = Reads::builder().build();
        let (mut alone, mut shared) = (Vec::new(), Vec::new());
        for json in &records {
            let step = json.len().div_ceil(16).max(1);
            for cut in (0..=json.len()).rev().step_by(step) {
                let bytes = &json[..cut];
                let on = String::from_utf8_lossy(bytes);
                let record = Raw::new(bytes);
                let mut frame: Vec<Found<&str>> = vec![None; reads.len()];
                let mut stage = reads.stage(record, &mut frame);
                for p in &programs {
                    let want = p.eval_record(record);
                    assert_eq!(p.eval_in(&mut stage), want, "{file}: {p} on {on}");
                }
                set.matching_in(&mut stage, &mut shared);
                set.matching_record(record, &mut alone);
                assert_eq!(shared, alone, "{file}: set on {on}");
                if let Some(v) = &value {
                    let want = v.eval_record(record);
                    assert_eq!(v.eval_in(&mut stage), want, "{file}: {root} on {on}");
                }
                let mut none: [Found<&str>; 0] = [];
                let mut elsewhere = other.stage(record, &mut none);
                for p in &programs {
                    let want = p.eval_record(record);
                    assert_eq!(p.eval_in(&mut elsewhere), want, "{file}: {p} elsewhere");
                }
                let lazy = Lazy(record);
                let mut frame: Vec<Found<&str>> = vec![None; reads.len()];
                let mut stage = reads.stage(lazy, &mut frame);
                for p in &programs {
                    let want = p.eval_record(lazy);
                    assert_eq!(
                        p.eval_in(&mut stage),
                        want,
                        "{file}: {p} by lookups on {on}"
                    );
                }
                set.matching_in(&mut stage, &mut shared);
                set.matching_record(lazy, &mut alone);
                assert_eq!(shared, alone, "{file}: set by lookups on {on}");
                checked += 1;
            }
        }
    }
    assert!(checked > 1_000, "{checked} records");
}

/// A set of `==` rows on 7 fields makes one read of a source that reads a set
/// in one pass, on corpus records holding none of the fields and all of them.
#[cfg(feature = "expr-cel")]
#[test]
fn a_keyed_set_reads_a_one_pass_source_once() {
    let texts: Vec<String> = (0..7).map(|k| format!(r#"grippo_f{k} == "v""#)).collect();
    let set = ProgramSet::compile(&texts, &Options::default()).expect("lowers");
    let mut wrong = Vec::new();
    for (i, base) in corpus_pool().iter().take(16).enumerate() {
        for put in [false, true] {
            let mut record = match serde_json::from_slice::<Json>(base) {
                Ok(Json::Object(map)) => map,
                _ => Map::new(),
            };
            if put {
                for k in 0..texts.len() {
                    record.insert(format!("grippo_f{k}"), json!("w"));
                }
            }
            let json = serde_json::to_vec(&Json::Object(record)).expect("serialises");
            let reads = std::cell::Cell::new(0);
            let record = Passes(crate::sub::expr::record::Json::new(&json), &reads);
            let first = set.first_record(record);
            let first_reads = reads.replace(0);
            let mut out = Vec::new();
            set.matching_record(record, &mut out);
            if [first_reads, reads.get()] != [1, 1] || first.is_some() || !out.is_empty() {
                wrong.push(format!(
                    "record {i}, fields put {put}: first, matching {:?}",
                    [first_reads, reads.get()]
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "reads:\n{}", wrong.join("\n"));
}

/// Raw JSON that counts its reads: each one-pass read and each lone lookup.
#[cfg(feature = "expr-cel")]
#[derive(Debug, Clone, Copy)]
struct Passes<'a, 'c>(
    crate::sub::expr::record::Json<'a>,
    &'c std::cell::Cell<usize>,
);

#[cfg(feature = "expr-cel")]
impl<'a> Record<'a> for Passes<'a, '_> {
    type At = &'a str;

    const EAGER_MIN: usize = 1;
    const ONE_PASS: bool = true;

    fn find_all<F: FnMut(usize, Result<&'a str, Miss>)>(
        self,
        reads: &crate::sub::expr::record::Reads,
        out: F,
    ) {
        self.1.set(self.1.get() + 1);
        self.0.find_all(reads, out);
    }

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<&'a str, Miss> {
        self.1.set(self.1.get() + 1);
        self.0.find(path)
    }

    fn find_below<K: AsRef<str>>(self, at: &'a str, path: &[K]) -> Result<&'a str, Miss> {
        self.0.find_below(at, path)
    }

    fn kind(self, at: &'a str) -> Result<Kind, Miss> {
        self.0.kind(at)
    }

    fn value(self, at: &'a str) -> Result<Value<'a>, Miss> {
        self.0.value(at)
    }

    fn value_exact(self, at: &'a str) -> Result<Value<'a>, Miss> {
        self.0.value_exact(at)
    }

    fn text(self, at: &'a str) -> Result<Cow<'a, str>, Miss> {
        self.0.text(at)
    }
}

/// A root key a program both probes and reads is read once, in the one pass,
/// on the corpus's JSON records, and gives what it gives read a path at a time.
#[cfg(feature = "expr-cel")]
#[test]
fn a_root_key_probed_and_read_is_read_once() {
    let options = Options::default().with_root_presence(true);
    let mut checked = 0;
    for (file, records) in corpus_json(5) {
        for json in &records {
            let Ok(Json::Object(map)) = serde_json::from_slice::<Json>(json) else {
                continue;
            };
            let Some((key, Json::String(value))) = map.iter().find(|(k, v)| {
                v.is_string()
                    && k.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !super::parse::reserved(k)
            }) else {
                continue;
            };
            let literal = serde_json::to_string(value).expect("a string serialises");
            let text = format!("has({key}) && {key} == {literal}");
            let program = Program::compile_with(&text, &options).expect("lowers");
            let passes = std::cell::Cell::new(0);
            let record = Passes(crate::sub::expr::record::Json::new(json), &passes);
            let asked = std::cell::RefCell::new(Vec::new());
            let lazy = Asked(crate::sub::expr::record::Json::new(json), &asked);
            assert_eq!(
                program.eval_record(record),
                program.eval_record(lazy),
                "{file}: {text}"
            );
            assert_eq!(passes.get(), 1, "{file}: {text}");
            checked += 1;
        }
    }
    assert!(checked > 20, "{checked} records");
}

/// `record::LiteralRowSet` and a `ProgramSet` of the same `field == "value"`
/// rows match the same rows, on the corpus's Sysmon events as XML and on its
/// JSON records' fields as a parser writes them. The rows are each record's
/// own values, those of the records before it and after it, so most rows miss.
#[cfg(all(feature = "expr-cel", feature = "parse", feature = "xml"))]
#[test]
fn literal_rows_match_what_a_set_of_the_same_rows_matches() {
    use crate::sub::expr::json::Compare;
    use crate::sub::expr::path::Path;
    use crate::sub::expr::record::{LiteralRowSet, Xml};

    let check = |rows: &[(Vec<String>, String)],
                 records: &mut dyn FnMut(&LiteralRowSet, &ProgramSet)| {
        let texts: Vec<String> = rows
            .iter()
            .map(|(keys, value)| {
                let literal = serde_json::to_string(value).expect("a string serialises");
                format!("{} == {literal}", keys.join("."))
            })
            .collect();
        let set = ProgramSet::compile(&texts, &Options::default()).expect("rows lower");
        let literal = LiteralRowSet::new(rows.iter().filter_map(|(keys, value)| {
            let path = Path::from_keys(keys.iter().cloned()).ok()?;
            Some((path, value.clone(), Compare::Str))
        }));
        records(&literal, &set);
    };
    let (mut ours, mut theirs, mut hits) = (Vec::new(), Vec::new(), 0);
    let mut events: Vec<Vec<u8>> = Vec::new();
    crate::sub::expr::shared_tests::corpus::for_each_record("xml-lines", |r| {
        if r.bytes.starts_with(b"<Event") && events.len() < 64 {
            events.push(r.bytes.to_vec());
        }
    });
    let fields = ["EventID", "Computer", "Channel"];
    let mut rows = Vec::new();
    for event in &events {
        for field in fields {
            let keys = vec!["Event".to_owned(), "System".to_owned(), field.to_owned()];
            let xml = Xml::new(event);
            if let Ok(at) = xml.find(&keys)
                && let Ok(text) = xml.text(at)
            {
                rows.push((keys, text.into_owned()));
            }
        }
    }
    check(&rows, &mut |literal, set| {
        for event in &events {
            let xml = Xml::new(event);
            literal.matching_record(xml, &mut ours);
            set.matching_record(xml, &mut theirs);
            assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(event));
            assert_eq!(literal.first_record(xml), theirs.first().copied());
            hits += usize::from(!ours.is_empty());
        }
    });
    for (file, records) in corpus_json(3) {
        let parsed: Vec<Json> = records
            .iter()
            .filter_map(|r| serde_json::from_slice(r).ok())
            .collect();
        let mut rows = Vec::new();
        // A set reads at most MAX_SET_FIELDS paths: the file's first keys.
        let mut keys = std::collections::HashSet::new();
        for record in &parsed {
            if let Json::Object(map) = record {
                for (key, value) in map {
                    let ident = key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !super::parse::reserved(key);
                    let room = keys.contains(key) || keys.len() < super::MAX_SET_FIELDS;
                    if let (true, true, Json::String(s)) = (ident, room, value) {
                        keys.insert(key.clone());
                        rows.push((vec![key.clone()], s.clone()));
                    }
                }
            }
        }
        if rows.is_empty() || rows.len() > 500 {
            continue;
        }
        check(&rows, &mut |literal, set| {
            for record in &parsed {
                let fields = flatten(record);
                literal.matching_record(&fields, &mut ours);
                set.matching_record(&fields, &mut theirs);
                assert_eq!(ours, theirs, "{file}");
                assert_eq!(
                    literal.first_record(&fields),
                    theirs.first().copied(),
                    "{file}"
                );
                hits += usize::from(!ours.is_empty());
            }
        });
    }
    assert!(hits > 50, "{hits} records hit");
}

/// Three consumers compiled into one set read a record in one pass through
/// their stage.
#[cfg(feature = "expr-cel")]
#[test]
fn consumers_on_one_stage_read_a_record_once() {
    use crate::sub::expr::record::{Found, Reads};

    let mut checked = 0;
    for (file, records) in corpus_json(5) {
        let routing = routing_rows(&records);
        let (Some(row), Some(other)) = (routing.first(), routing.last()) else {
            continue;
        };
        let field = row.split(" == ").next().unwrap_or_default();
        let options = Options::default();
        let mut builder = Reads::builder();
        let one = Program::compile_in(row, &options, &mut builder).expect("a row lowers");
        let two = Program::compile_in(
            &format!("{field} != \"\" && {other}"),
            &options,
            &mut builder,
        )
        .expect("lowers");
        let set = ProgramSet::compile_in(&routing[..routing.len().min(8)], &options, &mut builder)
            .expect("lowers");
        let reads = builder.build();
        let mut out = Vec::new();
        for json in &records {
            let passes = std::cell::Cell::new(0);
            let record = Passes(crate::sub::expr::record::Json::new(json), &passes);
            let mut frame: Vec<Found<&str>> = vec![None; reads.len()];
            let mut stage = reads.stage(record, &mut frame);
            let _ = (one.eval_in(&mut stage), two.eval_in(&mut stage));
            set.matching_in(&mut stage, &mut out);
            assert_eq!(passes.get(), 1, "{file}: through the stage");
            checked += 1;
        }
    }
    assert!(checked > 20, "{checked} records");
}

/// A record that counts its raw reads, each under a key of its kind and then
/// its path: [`ALONE`] for a path found on its own, [`IN_PASS`] for a path a
/// one-pass read answers, and [`PASS`] for each one-pass read.
#[cfg(feature = "expr-cel")]
#[derive(Debug, Clone, Copy)]
struct Counted<'c, R>(R, &'c std::cell::RefCell<HashMap<Vec<String>, usize>>);

/// A path [`Counted`] found on its own, with `find` or `find_in`.
#[cfg(feature = "expr-cel")]
const ALONE: &str = "alone";
/// A path a one-pass read of [`Counted`] answered.
#[cfg(feature = "expr-cel")]
const IN_PASS: &str = "in pass";
/// One one-pass read of [`Counted`].
#[cfg(feature = "expr-cel")]
const PASS: &str = "pass";

#[cfg(feature = "expr-cel")]
impl<R> Counted<'_, R> {
    fn count<K: AsRef<str>>(&self, kind: &str, path: &[K]) {
        let keys = std::iter::once(kind.to_owned())
            .chain(path.iter().map(|k| k.as_ref().to_owned()))
            .collect();
        *self.1.borrow_mut().entry(keys).or_default() += 1;
    }
}

#[cfg(feature = "expr-cel")]
impl<'a, R: Record<'a>> Record<'a> for Counted<'_, R> {
    type At = R::At;

    const EAGER_MIN: usize = R::EAGER_MIN;
    const ONE_PASS: bool = R::ONE_PASS;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<R::At, Miss> {
        self.count(ALONE, path);
        self.0.find(path)
    }

    fn find_in(self, reads: &crate::sub::expr::record::Reads, i: usize) -> Result<R::At, Miss> {
        if let Some(path) = reads.paths().nth(i) {
            self.count(ALONE, path);
        }
        self.0.find_in(reads, i)
    }

    fn find_below<K: AsRef<str>>(self, at: R::At, path: &[K]) -> Result<R::At, Miss> {
        self.0.find_below(at, path)
    }

    fn find_all<F: FnMut(usize, Result<R::At, Miss>)>(
        self,
        reads: &crate::sub::expr::record::Reads,
        mut out: F,
    ) {
        self.count::<&str>(PASS, &[]);
        let paths: Vec<&[String]> = reads.paths().collect();
        self.0.find_all(reads, |i, found| {
            self.count(IN_PASS, paths[i]);
            out(i, found);
        });
    }

    fn find_some<F: FnMut(usize, Result<R::At, Miss>)>(
        self,
        reads: &crate::sub::expr::record::Reads,
        wanted: &crate::sub::expr::record::Wanted,
        mut out: F,
    ) -> bool {
        self.count::<&str>(PASS, &[]);
        let paths: Vec<&[String]> = reads.paths().collect();
        self.0.find_some(reads, wanted, |i, found| {
            self.count(IN_PASS, paths[i]);
            out(i, found);
        })
    }

    fn kind(self, at: R::At) -> Result<Kind, Miss> {
        self.0.kind(at)
    }

    fn value(self, at: R::At) -> Result<Value<'a>, Miss> {
        self.0.value(at)
    }

    fn value_exact(self, at: R::At) -> Result<Value<'a>, Miss> {
        self.0.value_exact(at)
    }

    fn scalar(self, at: R::At) -> Result<Option<Value<'a>>, Miss> {
        self.0.scalar(at)
    }

    fn is_plain_str(
        self,
        at: R::At,
        plain: &crate::sub::expr::record::PlainLiteral,
    ) -> Option<bool> {
        self.0.is_plain_str(at, plain)
    }

    fn plain_str(self, at: R::At) -> Option<&'a str> {
        self.0.plain_str(at)
    }

    fn text(self, at: R::At) -> Result<Cow<'a, str>, Miss> {
        self.0.text(at)
    }

    fn raw_json(self) -> Option<(&'a [u8], fn(&'a str) -> R::At)> {
        self.0.raw_json()
    }
}

/// Two programs and a set compiled into one shared set each give through one
/// stage what they give alone, on dotted, bracketed, nested and unrelated
/// fields. Returns how many distinct paths the record read from its root, and
/// those it read more than once.
#[cfg(feature = "expr-cel")]
fn read_once<'a, R: Record<'a>>(
    texts: &[&str; 2],
    rows: &[&str],
    record: R,
    what: &str,
) -> (usize, Vec<(Vec<String>, usize)>) {
    use crate::sub::expr::record::{Found, Reads};

    let options = Options::default()
        .with_dotted_root_keys(true)
        .with_root_presence(true);
    let mut builder = Reads::builder();
    let programs: Vec<Program> = texts
        .iter()
        .map(|t| Program::compile_in(t, &options, &mut builder).expect("lowers"))
        .collect();
    let set = ProgramSet::compile_in(rows, &options, &mut builder).expect("lowers");
    let reads = builder.build();
    let counts = std::cell::RefCell::new(HashMap::new());
    let mut frame: Vec<Found<R::At>> = vec![None; reads.len()];
    let mut stage = reads.stage(Counted(record, &counts), &mut frame);
    for p in &programs {
        assert_eq!(p.eval_in(&mut stage), p.eval_record(record), "{what}: {p}");
    }
    let (mut shared, mut alone) = (Vec::new(), Vec::new());
    set.matching_in(&mut stage, &mut shared);
    set.matching_record(record, &mut alone);
    assert_eq!(shared, alone, "{what}: the set");
    let counts = counts.borrow();
    (counts.len(), read_twice(&counts))
}

/// Each read [`Counted`] made more than once: a key counted twice, and a path
/// found alone that a one-pass read answered as well.
#[cfg(feature = "expr-cel")]
fn read_twice(counts: &HashMap<Vec<String>, usize>) -> Vec<(Vec<String>, usize)> {
    let mut twice: Vec<_> = counts
        .iter()
        .filter(|&(_, &n)| n > 1)
        .map(|(k, &n)| (k.clone(), n))
        .collect();
    for key in counts.keys() {
        if let Some((kind, path)) = key.split_first()
            && kind == ALONE
        {
            let in_pass: Vec<String> = std::iter::once(IN_PASS.to_owned())
                .chain(path.iter().cloned())
                .collect();
            if counts.contains_key(&in_pass) {
                twice.push((
                    std::iter::once("alone and in pass".to_owned())
                        .chain(path.iter().cloned())
                        .collect(),
                    2,
                ));
            }
        }
    }
    twice.sort();
    twice
}

/// Each path is read from the record's root once through a stage shared by
/// two programs and a set: on corpus records as raw JSON and as a parser's
/// fields, with and without a root key holding a dot that outranks a nested
/// field and with a dotted path past the probe limit, and on the corpus's
/// Sysmon events as XML.
#[cfg(all(feature = "expr-cel", feature = "parse", feature = "xml"))]
#[test]
fn programs_on_one_stage_read_each_path_once() {
    use crate::sub::expr::record::Xml;

    let texts = [
        r#"a.b.c == "dotted" && x == "y" && a.c == "x""#,
        r#"x == "y" && (a["b"]["c"] == "deep" || a["c"] == "x")"#,
    ];
    let rows = [r#"x == "y""#, r#"a["c"] == "x""#, r#"a["b"]["c"] == "z""#];
    // Sixteen root probes take every probe a program has, so the dotted path
    // after them has none.
    let has: Vec<String> = (0..16).map(|k| format!("has(k{k})")).collect();
    let probed_out = format!(r#"{} || a.b.c == "dotted""#, has.join(" || "));
    let probe_texts = [
        probed_out.as_str(),
        r#"a.b.c == "dotted" && x == "y" || has(k3)"#,
    ];
    let probe_rows = [r#"x == "y""#];
    let mut reads = 0;
    let mut twice: Vec<String> = Vec::new();
    let mut tally = |what: String, (n, more): (usize, Vec<(Vec<String>, usize)>)| {
        reads += n;
        if !more.is_empty() {
            twice.push(format!("{what}: {more:?}"));
        }
    };
    for (i, base) in corpus_pool().iter().take(16).enumerate() {
        for dotted in [false, true] {
            let mut record = match serde_json::from_slice::<Json>(base) {
                Ok(Json::Object(map)) => map,
                _ => Map::new(),
            };
            if dotted {
                record.insert("a.b".to_owned(), json!({"c": "dotted"}));
            }
            record.insert("a".to_owned(), json!({"b": {"c": "deep"}, "c": "x"}));
            record.insert("x".to_owned(), json!("y"));
            let record = Json::Object(record);
            let json = serde_json::to_vec(&record).expect("serialises");
            let what = format!("json record {i}, dotted {dotted}");
            let json = crate::sub::expr::record::Json::new(&json);
            tally(what.clone(), read_once(&texts, &rows, json, &what));
            let what = format!("fields record {i}, dotted {dotted}");
            tally(
                what.clone(),
                read_once(&texts, &rows, &flatten(&record), &what),
            );
            let what = format!("json record {i}, dotted {dotted}, no probe left");
            tally(
                what.clone(),
                read_once(&probe_texts, &probe_rows, json, &what),
            );
            let what = format!("fields record {i}, dotted {dotted}, no probe left");
            tally(
                what.clone(),
                read_once(&probe_texts, &probe_rows, &flatten(&record), &what),
            );
        }
    }
    let mut events: Vec<Vec<u8>> = Vec::new();
    crate::sub::expr::shared_tests::corpus::for_each_record("xml-lines", |r| {
        if r.bytes.starts_with(b"<Event") && events.len() < 16 {
            events.push(r.bytes.to_vec());
        }
    });
    let texts = [
        r#"Event.System.EventID != "" && Event.System.Computer != "" && Event["System"]["Level"] != """#,
        r#"Event["System"]["EventID"] != "" && Event["System"]["Channel"] != """#,
    ];
    let rows = [
        r#"Event["System"]["Channel"] == "x""#,
        r#"Event.System.Computer == "y""#,
    ];
    for (i, event) in events.iter().enumerate() {
        let what = format!("xml event {i}");
        tally(
            what.clone(),
            read_once(&texts, &rows, Xml::new(event), &what),
        );
    }
    assert!(
        twice.is_empty(),
        "read more than once:\n{}",
        twice.join("\n")
    );
    assert!(events.len() > 8, "{} events", events.len());
    assert!(reads > 200, "{reads} reads");
}

/// The raw reads `LiteralRowSet` and two programs on one stage make, with the
/// rows read first when `rows_first`, each as its kind and path, once each
/// consumer gives what it gives alone.
#[cfg(feature = "expr-cel")]
fn reads_in_order<'a, R: Record<'a>>(
    record: R,
    rows_first: bool,
    what: &str,
) -> std::collections::BTreeMap<String, usize> {
    use crate::sub::expr::json::Compare;
    use crate::sub::expr::path::Path;
    use crate::sub::expr::record::{Found, LiteralRowSet, Reads};

    let options = Options::default();
    let mut builder = Reads::builder();
    let rows = LiteralRowSet::new_in(
        [(["x"].as_slice(), "y"), (["a", "c"].as_slice(), "x")].map(|(keys, value)| {
            let path = Path::from_keys(keys.iter().map(|k| (*k).to_owned())).expect("a path");
            (path, value, Compare::Str)
        }),
        &mut builder,
    );
    let programs: Vec<Program> = [r#"x == "y" && a.b.c == "deep""#, r#"a.c == "x""#]
        .iter()
        .map(|t| Program::compile_in(t, &options, &mut builder).expect("lowers"))
        .collect();
    let reads = builder.build();
    let counts = std::cell::RefCell::new(HashMap::new());
    let mut frame: Vec<Found<R::At>> = vec![None; reads.len()];
    let mut stage = reads.stage(Counted(record, &counts), &mut frame);
    let (mut shared, mut alone) = (Vec::new(), Vec::new());
    rows.matching_record(record, &mut alone);
    if rows_first {
        rows.matching_in(&mut stage, &mut shared);
    }
    for p in &programs {
        assert_eq!(p.eval_in(&mut stage), p.eval_record(record), "{what}: {p}");
    }
    if !rows_first {
        rows.matching_in(&mut stage, &mut shared);
    }
    assert_eq!(shared, alone, "{what}: the rows");
    let counts = counts.borrow();
    counts
        .iter()
        .map(|(key, &n)| match key.split_first() {
            Some((kind, path)) if !path.is_empty() => (format!("{kind} {}", path.join(".")), n),
            _ => (key.join(" "), n),
        })
        .collect()
}

/// The calls a [`Counted`] record took: each path found alone and each pass.
#[cfg(feature = "expr-cel")]
fn calls(counts: &std::collections::BTreeMap<String, usize>) -> usize {
    counts
        .iter()
        .filter(|(key, _)| key.starts_with(ALONE) || key.as_str() == PASS)
        .map(|(_, &n)| n)
        .sum()
}

/// `LiteralRowSet` and two programs on one stage make each raw read once
/// whichever reads first. On raw JSON one pass reads all three paths, in one
/// call to the record. A parser's fields are found a path at a time in either
/// order, one call each. On corpus records with the fields put in.
#[cfg(all(feature = "expr-cel", feature = "parse"))]
#[test]
fn rows_and_programs_read_once_in_either_order() {
    let expected = |pairs: &[(&str, usize)]| -> std::collections::BTreeMap<String, usize> {
        pairs.iter().map(|&(k, n)| (k.to_owned(), n)).collect()
    };
    let json_either = expected(&[
        ("pass", 1),
        ("in pass x", 1),
        ("in pass a.c", 1),
        ("in pass a.b.c", 1),
    ]);
    let fields_either = expected(&[("alone x", 1), ("alone a.c", 1), ("alone a.b.c", 1)]);
    let mut wrong = Vec::new();
    for (i, base) in corpus_pool().iter().take(16).enumerate() {
        let mut record = match serde_json::from_slice::<Json>(base) {
            Ok(Json::Object(map)) => map,
            _ => Map::new(),
        };
        record.insert("a".to_owned(), json!({"b": {"c": "deep"}, "c": "x"}));
        record.insert("x".to_owned(), json!("y"));
        let record = Json::Object(record);
        let json = serde_json::to_vec(&record).expect("serialises");
        let fields = flatten(&record);
        for rows_first in [true, false] {
            let what = format!("record {i}, rows first {rows_first}");
            let raw = reads_in_order(
                crate::sub::expr::record::Json::new(&json),
                rows_first,
                &what,
            );
            if raw != json_either || calls(&raw) != 1 {
                wrong.push(format!("json {what}: {raw:?}"));
            }
            let parsed = reads_in_order(&fields, rows_first, &what);
            if parsed != fields_either || calls(&parsed) != 3 {
                wrong.push(format!("fields {what}: {parsed:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "reads:\n{}", wrong.join("\n"));
}

/// The calls `first` then `matching` of `set` each make to a [`Counted`]
/// record, as the reference count.
#[cfg(feature = "expr-cel")]
fn set_calls<'a, R: Record<'a>>(set: &ProgramSet, record: R) -> [usize; 2] {
    let counts = std::cell::RefCell::new(HashMap::new());
    let counted = Counted(record, &counts);
    let total = |counts: &std::cell::RefCell<HashMap<Vec<String>, usize>>| -> usize {
        let n = counts
            .borrow()
            .iter()
            .filter(|(key, _)| key[0] == ALONE || key[0] == PASS)
            .map(|(_, &n)| n)
            .sum();
        counts.borrow_mut().clear();
        n
    };
    let first = set.first_record(counted);
    let first_calls = total(&counts);
    let mut out = Vec::new();
    set.matching_record(counted, &mut out);
    let matching_calls = total(&counts);
    assert_eq!(first, out.first().copied(), "first and matching agree");
    [first_calls, matching_calls]
}

/// The calls `read` makes to a [`Counted`] `record`: each path found alone and
/// each pass.
#[cfg(feature = "expr-cel")]
fn calls_on<'a, R: Record<'a>>(record: R, read: impl FnOnce(Counted<'_, R>)) -> usize {
    let counts = std::cell::RefCell::new(HashMap::new());
    read(Counted(record, &counts));
    counts
        .borrow()
        .iter()
        .filter(|(key, _)| key[0] == ALONE || key[0] == PASS)
        .map(|(_, &n)| n)
        .sum()
}

/// A set's `first` and `matching` make no more calls to raw JSON than a stage
/// of the set, which reads every path before any filter runs: on many
/// distinct root keys `has()` finds absent, on keyed `==` filters over many
/// fields absent and present, and on a set narrow enough to be all keyed
/// rows. On corpus records, each also with a `\u` escape put in.
#[cfg(feature = "expr-cel")]
#[test]
fn a_sets_reads_are_no_more_than_a_stages() {
    let options = Options::default().with_root_presence(true);
    let has =
        |n: usize| -> Vec<String> { (0..n).map(|k| format!("has(grippo_absent_{k})")).collect() };
    let keyed =
        |n: usize| -> Vec<String> { (0..n).map(|k| format!(r#"grippo_f{k} == "v""#)).collect() };
    // Each case's texts, and whether its keyed fields are put in the record.
    let cases = [
        ("8 has absent", has(8), false),
        ("16 has absent", has(16), false),
        ("64 has absent", has(64), false),
        ("64 keyed absent", keyed(64), false),
        ("64 keyed present", keyed(64), true),
        ("4 keyed present", keyed(4), true),
    ];
    // A `\u` escape in a value, byte 92 being the backslash.
    let escaped = format!("{}u0041", char::from(92));
    let mut table = Vec::new();
    let mut wrong = Vec::new();
    for (name, texts, put) in &cases {
        let set = ProgramSet::compile(texts, &options).expect("lowers");
        let mut most = [0; 3];
        for (i, base) in corpus_pool().iter().take(16).enumerate() {
            for escape in [false, true] {
                let mut record = match serde_json::from_slice::<Json>(base) {
                    Ok(Json::Object(map)) => map,
                    _ => Map::new(),
                };
                if *put {
                    for k in 0..texts.len() {
                        record.insert(format!("grippo_f{k}"), json!("w"));
                    }
                }
                let mut json = serde_json::to_vec(&Json::Object(record)).expect("serialises");
                if escape && json.last() == Some(&b'}') {
                    json.pop();
                    let comma = if json.len() > 1 { "," } else { "" };
                    json.extend(format!(r#"{comma}"grippo_esc":"{escaped}"}}"#).bytes());
                }
                let raw = crate::sub::expr::record::Json::new(&json);
                let staged = calls_on(raw, |r| {
                    staged_matching(texts, &options, r);
                });
                let first = calls_on(raw, |r| {
                    let _ = set.first_record(r);
                });
                let matching = calls_on(raw, |r| set.matching_record(r, &mut Vec::new()));
                for (at, n) in [staged, first, matching].into_iter().enumerate() {
                    most[at] = most[at].max(n);
                }
                if first > staged || matching > staged {
                    wrong.push(format!(
                        "{name}, record {i}, escape {escape}: stage {staged}, first {first}, matching {matching}"
                    ));
                }
            }
        }
        table.push(format!(
            "{name}: most calls a record, stage {}, first {}, matching {}",
            most[0], most[1], most[2]
        ));
    }
    eprintln!("{}", table.join("\n"));
    assert!(
        wrong.is_empty(),
        "more calls than a stage:\n{}",
        wrong.join("\n")
    );
}

/// Many `has()` filters of one root key read it once a record, absent or
/// present, alone or sharing its path with an `==` filter in either order:
/// one pass on raw JSON, one call a path on a parser's fields. On corpus
/// records.
#[cfg(all(feature = "expr-cel", feature = "parse"))]
#[test]
fn root_presence_filters_read_each_key_once() {
    let options = Options::default().with_root_presence(true);
    let many = |text: &str| vec![text.to_owned(); 64];
    let mut keyed = vec![r#"x == "no""#.to_owned()];
    keyed.extend(many("!has(x)"));
    let distinct: Vec<String> = (0..8).map(|k| format!("has(grippo_absent_{k})")).collect();
    let pair = |a: &str, b: &str| vec![a.to_owned(), b.to_owned()];
    let cases = [
        ("absent", many("has(grippo_absent)"), 1),
        ("present", many("!has(x)"), 1),
        ("distinct absent", distinct, 8),
        ("member absent", many("has(x.grippo_absent)"), 1),
        ("member of an absent root", many("has(grippo_absent.y)"), 1),
        ("keyed", keyed, 1),
        ("has then ==, present", pair("!has(x)", r#"x == "no""#), 1),
        ("== then has, present", pair(r#"x == "no""#, "!has(x)"), 1),
        (
            "has then ==, absent",
            pair("has(grippo_absent)", r#"grippo_absent == "no""#),
            1,
        ),
        (
            "== then has, absent",
            pair(r#"grippo_absent == "no""#, "has(grippo_absent)"),
            1,
        ),
    ];
    let mut wrong = Vec::new();
    for (i, base) in corpus_pool().iter().take(16).enumerate() {
        let mut record = match serde_json::from_slice::<Json>(base) {
            Ok(Json::Object(map)) => map,
            _ => Map::new(),
        };
        record.insert("x".to_owned(), json!("y"));
        let record = Json::Object(record);
        let json = serde_json::to_vec(&record).expect("serialises");
        let fields = flatten(&record);
        for (name, texts, paths) in &cases {
            let set = ProgramSet::compile(texts, &options).expect("lowers");
            let raw = set_calls(&set, crate::sub::expr::record::Json::new(&json));
            if raw != [1, 1] {
                wrong.push(format!("json record {i}, {name}: first, matching {raw:?}"));
            }
            let parsed = set_calls(&set, &fields);
            if parsed != [*paths, *paths] {
                wrong.push(format!(
                    "fields record {i}, {name}: first, matching {parsed:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "calls:\n{}", wrong.join("\n"));
}

/// The paths a program reads, joined by dots.
fn read_paths(reads: impl Iterator<Item = impl AsRef<[String]>>) -> Vec<String> {
    reads.map(|p| p.as_ref().join(".")).collect()
}

/// `record` holding only the values at `paths`, a path's value copied whole
/// where the path ends or reaches a value that isn't an object.
fn projected(record: &Json, paths: &[&[String]]) -> Json {
    fn copy(src: &Json, dst: &mut Map<String, Json>, keys: &[String]) {
        let Some((key, rest)) = keys.split_first() else {
            return;
        };
        let Some(value) = src.as_object().and_then(|o| o.get(key)) else {
            return;
        };
        if rest.is_empty() || !value.is_object() {
            dst.insert(key.clone(), value.clone());
        } else if let Some(child) = dst
            .entry(key.clone())
            .or_insert_with(|| Json::Object(Map::new()))
            .as_object_mut()
        {
            copy(value, child, rest);
        }
    }
    let mut out = Map::new();
    for path in paths {
        copy(record, &mut out, path);
    }
    Json::Object(out)
}

/// `text` gives the same outcome on `record` cut down to the paths it
/// reads, on each engine, so a caller can fetch only those.
fn reads_suffice(text: &str, record: &Json, options: &Options) {
    let full = serde_json::to_vec(record).expect("a record serialises");
    #[cfg_attr(not(feature = "expr-cel"), allow(unused_mut))]
    let mut programs = vec![Program::compile_with(text, options).expect(text)];
    #[cfg(feature = "expr-cel")]
    programs.push(Program::compile_cel(text, options).expect(text));
    for program in &programs {
        let paths: Vec<&[String]> = program.reads().collect();
        let cut = serde_json::to_vec(&projected(record, &paths)).expect("serialises");
        assert_eq!(
            program.eval(&cut),
            program.eval(&full),
            "{text} on {record} cut to {paths:?} on {:?}",
            program.engine()
        );
    }
    value_reads_suffice(text, record, options);
}

/// [`reads_suffice`] for each `ValueProgram` `text` compiles to, and how
/// many did: a bare field such as `a.x` compiles only as a value.
fn value_reads_suffice(text: &str, record: &Json, options: &Options) -> usize {
    let full = serde_json::to_vec(record).expect("a record serialises");
    #[cfg_attr(not(feature = "expr-cel"), allow(unused_mut))]
    let mut values = Vec::new();
    if let Ok(v) = ValueProgram::compile_with(text, options) {
        values.push(v);
    }
    #[cfg(feature = "expr-cel")]
    if let Ok(v) = ValueProgram::compile_cel(text, options) {
        values.push(v);
    }
    for program in &values {
        let paths: Vec<&[String]> = program.reads().collect();
        let cut = serde_json::to_vec(&projected(record, &paths)).expect("serialises");
        assert_eq!(
            program.eval(&cut).map(|v| as_cel(&v)),
            program.eval(&full).map(|v| as_cel(&v)),
            "value {text} on {record} cut to {paths:?} on {:?}",
            program.engine()
        );
    }
    values.len()
}

/// Options the scalo-py classifier compiles its rules with, cel behind them.
#[cfg(feature = "expr-cel")]
fn classifier_options() -> Options {
    Options {
        root_presence: true,
        missing_parent_false: true,
        fallback: super::Fallback::Cel,
        ..Options::default()
    }
    .with_allow_regex(true)
}

/// Each scalo-py rule reads the fields the fixture lists for it, in that
/// order, whichever engine runs it. A lowered rule's fields are the names it
/// writes, each once.
#[cfg(feature = "expr-cel")]
#[test]
fn reads_lists_the_fields_each_classifier_rule_reads() {
    let path = crate::sub::expr::shared_tests::repo()
        .join("grippo-py/tests/fixtures/cel_classifier_parity.json");
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let fixture: Json = serde_json::from_str(&body).expect("the fixture parses");
    let lowered: HashMap<&str, &[&str]> = HashMap::from([
        ("has(_table)", &["_table"][..]),
        ("has(metadata.source)", &["metadata.source"]),
        ("  has( _internal )  ", &["_internal"]),
        ("!has(_internal)", &["_internal"]),
        ("! has(  _table  )", &["_table"]),
        ("source == \"internal\"", &["source"]),
        ("source != \"external\"", &["source"]),
        ("host.startsWith(\"prod-\")", &["host"]),
        ("host.endsWith(\".internal\")", &["host"]),
        ("message.contains(\"error\")", &["message"]),
        ("metadata.host.startsWith(\"db-\")", &["metadata.host"]),
        ("path == \"C:\\\\temp\"", &["path"]),
        ("msg == \"a\\\"b\"", &["msg"]),
        ("severity > 3", &["severity"]),
        (
            "severity > 3 && source != \"internal\"",
            &["severity", "source"],
        ),
        ("size(tags) > 0", &["tags"]),
        ("count >= 10 || count <= 1", &["count"]),
        ("field == \"value with == in it\"", &["field"]),
    ]);
    let options = classifier_options();
    let (mut seen, mut cel) = (0, 0);
    for case in fixture["cases"].as_array().expect("cases") {
        let rule = case["expression"].as_str().expect("an expression");
        let program = Program::compile_with(rule, &options).expect(rule);
        let want: Vec<String> = case["fields"].as_array().map_or_else(
            || {
                let want = lowered.get(rule).unwrap_or_else(|| panic!("{rule} listed"));
                want.iter().map(|&f| f.to_owned()).collect()
            },
            |fields| {
                fields
                    .iter()
                    .map(|f| f.as_str().expect("a field").to_owned())
                    .collect()
            },
        );
        assert_eq!(read_paths(program.reads()), want, "{rule}");
        seen += 1;
        cel += usize::from(program.engine() == super::Engine::Cel);
    }
    assert_eq!(seen, 25);
    assert!(
        cel > 0 && cel < seen,
        "both engines: {cel} of {seen} on cel"
    );
}

/// Edges no classifier rule covers: a path read and tested once listed
/// once, a nested `has()` by its whole path, a computed index ending the
/// path before it, a comprehension's own name left out, and a value
/// expression on either engine.
#[cfg(feature = "expr-cel")]
#[test]
fn reads_lists_each_path_once_and_stops_at_a_computed_index() {
    let options = classifier_options();
    let rows: [(&str, &[&[&str]]); 9] = [
        ("has(a) && a == 1", &[&["a"]]),
        (
            "a.b == 1 && has(a.b.c) && a.b != 2",
            &[&["a", "b"], &["a", "b", "c"]],
        ),
        ("has(a.b.c)", &[&["a", "b", "c"]]),
        ("m[\"k.x\"].v == 1", &[&["m", "k.x", "v"]]),
        ("a[x] == 1", &[&["a"], &["x"]]),
        ("l[0] == 1", &[&["l"]]),
        ("m[string(y)] == \"v\"", &[&["m"], &["y"]]),
        ("items.exists(i, i.v == w)", &[&["items"], &["w"]]),
        (
            "has(a.b) || a.b.c == w",
            &[&["a", "b"], &["a", "b", "c"], &["w"]],
        ),
    ];
    for (text, want) in rows {
        let program = Program::compile_with(text, &options).expect(text);
        let got: Vec<&[String]> = program.reads().collect();
        let want: Vec<Vec<String>> = want
            .iter()
            .map(|p| p.iter().map(|&k| k.to_owned()).collect())
            .collect();
        assert_eq!(got, want, "{text} on {:?}", program.engine());
        let again = Program::compile_with(text, &options).expect(text);
        assert!(again.reads().eq(program.reads()), "{text} twice");
    }
    let mut dotted = classifier_options();
    dotted.dotted_root_keys = true;
    let rows: [(&str, &[&[&str]]); 5] = [
        ("has(a.b)", &[&["a", "b"]]),
        ("has(a.b) && a.b == 1", &[&["a", "b"], &["a.b"]]),
        ("a.b == 1", &[&["a.b"], &["a", "b"]]),
        ("a.b.c == 1", &[&["a.b.c"], &["a.b"], &["a", "b", "c"]]),
        (
            "has(a.b.c) && a[\"b\"] == 1",
            &[&["a.b"], &["a", "b", "c"], &["a", "b"]],
        ),
    ];
    for (text, want) in rows {
        let program = Program::compile_with(text, &dotted).expect(text);
        let got: Vec<&[String]> = program.reads().collect();
        let want: Vec<Vec<String>> = want
            .iter()
            .map(|p| p.iter().map(|&k| k.to_owned()).collect())
            .collect();
        assert_eq!(got, want, "dotted {text} on {:?}", program.engine());
    }
    for (text, want) in [
        ("a.b == 1 ? c : d", &["a.b", "c", "d"][..]),
        ("size(a.filter(x, x > k))", &["a", "k"]),
    ] {
        let program = ValueProgram::compile_with(text, &options).expect(text);
        assert_eq!(
            read_paths(program.reads()),
            want,
            "{text} on {:?}",
            program.engine()
        );
    }
}

/// Over every conformance expression grippo compiles, each path is listed
/// once, and a second compile lists the same paths in the same order.
#[test]
fn conformance_reads_have_no_duplicates_and_keep_their_order() {
    // The cel fallback's parser needs more than the default test stack.
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(conformance_reads_against_the_corpus)
        .unwrap()
        .join()
        .unwrap();
}

fn conformance_reads_against_the_corpus() {
    use crate::sub::expr::shared_tests::corpus::for_each_record;
    let options = Options {
        fallback: super::Fallback::Cel,
        ..Options::default()
    }
    .with_allow_regex(true);
    let mut compiled = 0;
    for_each_record("cel", |r| {
        let Ok(text) = std::str::from_utf8(r.bytes) else {
            return;
        };
        let Ok(program) = Program::compile_with(text, &options) else {
            return;
        };
        compiled += 1;
        let paths: Vec<&[String]> = program.reads().collect();
        for (i, p) in paths.iter().enumerate() {
            assert!(!paths[..i].contains(p), "{text}: {p:?} twice");
        }
        let again = Program::compile_with(text, &options).expect(text);
        assert!(again.reads().eq(program.reads()), "{text}: order changed");
    });
    assert!(compiled > 0, "the conformance corpus compiled nothing");
}

/// `check` and `names` refuse text over 100,000 code points before either
/// parser reads it, counting code points, not bytes. A `!` or `-` run far past
/// cel's depth reads on a 1 MiB thread, since cel's parser folds it.
#[cfg(feature = "expr-cel")]
#[test]
fn check_and_names_refuse_long_text_and_read_deep_runs() {
    use crate::sub::core::ErrorClass;

    use super::parse::TOO_LONG;

    // `a == '...'` holds 7 code points besides the literal.
    let literal = |n: usize| format!("a == '{}'", "\u{e9}".repeat(n - 7));
    let rows = [
        (literal(100_001), true),
        (literal(100_000), false),
        (format!("{}a", "!".repeat(90_000)), false),
        (format!("{}a == 1", "-".repeat(90_000)), false),
    ];
    for (text, long) in rows {
        let (diags, listed) = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn({
                let text = text.clone();
                move || {
                    let diags = super::check(&text, &Options::default())
                        .err()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|d| d.msg)
                        .collect::<Vec<String>>();
                    (
                        diags,
                        super::names(&text).map(|_| ()).map_err(|e| e.class()),
                    )
                }
            })
            .unwrap()
            .join()
            .unwrap();
        let head = &text[..12];
        assert_eq!(diags == [TOO_LONG], long, "{head}: {diags:?}");
        let want = if long { Err(ErrorClass::Limit) } else { Ok(()) };
        assert_eq!(listed, want, "{head}");
    }
}

/// Text with more `has()` tests of a root or backtick-quoted names than three
/// bytes can number compiles, checks and lists its fields, on either engine.
#[cfg(feature = "expr-cel")]
#[test]
fn any_number_of_root_tests_and_quoted_names_run() {
    use super::Fallback;

    let options = Options::default()
        .with_root_presence(true)
        .with_fallback(Fallback::Cel);
    let ors = |n: usize, term: &dyn Fn(usize) -> String| {
        (0..n).map(term).collect::<Vec<String>>().join(" || ")
    };
    for (text, fields) in [
        (ors(1_297, &|_| "has(a)".to_owned()), 1),
        (ors(1_297, &|_| "`a` == 2".to_owned()), 1),
        (
            format!("({}) && 1 + a == 2", ors(1_297, &|i| format!("has(f{i})"))),
            1_298,
        ),
        (
            format!(
                "({}) && 1 + a == 2",
                ors(1_297, &|i| format!("`f{i}` == 1"))
            ),
            1_298,
        ),
    ] {
        let head = &text[..24];
        super::check(&text, &options).unwrap_or_else(|e| panic!("{head}: {e:?}"));
        let program =
            Program::compile_with(&text, &options).unwrap_or_else(|e| panic!("{head}: {e}"));
        assert_eq!(program.reads().len(), fields, "{head}");
        assert_eq!(
            super::names(&text).expect(head).fields.len(),
            fields,
            "{head}"
        );
        let last = br#"{"f1296":1,"a":1}"#;
        let want = if text.starts_with('`') {
            Outcome::False
        } else {
            Outcome::True
        };
        assert_eq!(program.eval(last), want, "{head}");
    }
}

/// Writing a quoted name as a variable makes text longer. Past cel's length
/// limit on the caller's text it keeps the environment's macros.
#[cfg(feature = "expr-cel")]
#[test]
fn a_rewrite_past_the_length_limit_still_reads_every_macro() {
    use super::Fallback;

    let options = Options::default().with_fallback(Fallback::Cel);
    let text = format!(r#"`a` == "{}" || m.all(k, v, v > 0)"#, "x".repeat(99_965));
    assert_eq!(text.len(), 99_996);
    let program = Program::compile_with(&text, &options).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(program.eval(br#"{"a":"no","m":{"x":1}}"#), Outcome::True);
    let checked = super::check(&text, &options).expect("checks");
    assert_eq!(checked.max_comprehension_depth, 1);
}

/// A name written as a variable stays a word of its own beside `in`, and what cel
/// says of the text around it is placed in the text as written.
#[cfg(feature = "expr-cel")]
#[test]
fn a_quoted_name_joins_no_word_beside_it() {
    use super::Fallback;

    let options = Options::default()
        .with_root_presence(true)
        .with_fallback(Fallback::Cel);
    let record = br#"{"x":1,"xs":[1],"_0000000000":7}"#;
    for (text, nodes, want) in [
        ("1 in`xs`", 3, Outcome::True),
        ("`x`in[1]", 4, Outcome::True),
        ("has(x)in[true]", 4, Outcome::True),
        ("`x` + _0000000000 == 8", 5, Outcome::True),
    ] {
        let got = super::check(text, &options).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        assert_eq!(got.nodes, nodes, "{text}");
        for program in [
            Program::compile_with(text, &options),
            Program::compile_cel(text, &options),
        ] {
            assert_eq!(program.expect(text).eval(record), want, "{text}");
        }
    }
    for (text, at) in [
        ("`a-b` == 1 && && x", "&&"),
        ("`a-b` == 1 && `c` # x", "#"),
        ("has(\n a ) + `b` c", "c"),
    ] {
        let refusal = Program::compile_with(text, &options).expect_err(text);
        assert_eq!(&text[refusal.span()], &at[..1], "{text}: {refusal}");
        assert_eq!(refusal.span().start, text.rfind(at).expect(at), "{text}");
    }
    let text = "`a-b` == has(c) || `d`.f(g(`e`))";
    let names = super::names(text).expect(text);
    let calls: Vec<(&str, &str)> = names
        .calls
        .iter()
        .map(|c| (c.name, &text[c.span.clone()]))
        .collect();
    assert_eq!(calls, [("has", "has"), ("f", "f"), ("g", "g")]);
}

/// A JSON list in a field read through an `ndjson` layer answers as cel
/// answers the record with the list in place: `size(doc)` counts its items,
/// and string tests on it are type errors, not tests of its text.
#[cfg(feature = "parse")]
#[test]
fn a_json_list_in_a_layer_answers_as_the_list_in_place() {
    use crate::parse::Parsers;
    use crate::record::{LayerCache, LayerPlan};

    let list = json!([{"name": "a", "value": "x"}, {"name": "b", "value": "y"}]);
    let text = list.to_string();
    let flat = json!({"id": 7, "doc": list});
    let record = json!({"id": 7, "doc": text}).to_string();
    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &Parsers::new()).unwrap();
    let cache = LayerCache::new();
    let layered = layers.open(record.as_bytes(), &cache).unwrap();
    let doc = layered.find(&["doc"]).unwrap();
    assert_eq!(layered.kind(doc), Ok(Kind::List));
    assert_eq!(layered.text(doc).as_deref(), Ok(text.as_str()));
    let flat_bytes = flat.to_string().into_bytes();
    for expr in [
        "size(doc) == 2".to_owned(),
        format!("size(doc) == {}", text.chars().count()),
        format!("doc == {}", serde_json::to_string(&text).unwrap()),
        r#"doc.startsWith("[")"#.to_owned(),
        "id == 7 && size(doc) > 1".to_owned(),
    ] {
        let program = Program::compile(&expr).unwrap();
        let ours = match program.eval_record(layered) {
            Outcome::True => Some(true),
            Outcome::False => Some(false),
            Outcome::Error(_) => None,
        };
        assert_eq!(ours, cel_says(&expr, &flat), "{expr}");
        assert_eq!(
            program.eval_record(layered),
            program.eval(&flat_bytes),
            "{expr}"
        );
    }
}
