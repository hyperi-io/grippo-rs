// Project:   grippo
// File:      crates/grippo/src/sub/core/value/tests.rs
// Purpose:   Tests for the one value type's kinds and accessors
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::borrow::Cow;

use super::{Kind, Value};
use crate::sub::core::number::{Number, NumberReading};

/// Each accessor's answer for one value.
#[derive(Debug, PartialEq)]
struct Read<'v> {
    kind: Kind,
    bool: Option<bool>,
    i64: Option<i64>,
    u64: Option<u64>,
    f64: Option<f64>,
    str: Option<&'v str>,
    null: bool,
}

fn read<'v>(v: &'v Value<'_>) -> Read<'v> {
    Read {
        kind: v.kind(),
        bool: v.as_bool(),
        i64: v.as_i64(),
        u64: v.as_u64(),
        f64: v.as_f64(),
        str: v.as_str(),
        null: v.is_null(),
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one row per variant and edge, read as a table"
)]
fn each_accessor_answers_only_for_its_kind() {
    let none = |kind| Read {
        kind,
        bool: None,
        i64: None,
        u64: None,
        f64: None,
        str: None,
        null: false,
    };
    let cases: Vec<(Value<'_>, Read<'_>)> = vec![
        (
            Value::Null,
            Read {
                null: true,
                ..none(Kind::Null)
            },
        ),
        (
            Value::Bool(false),
            Read {
                bool: Some(false),
                ..none(Kind::Bool)
            },
        ),
        (
            Value::Int(-3),
            Read {
                i64: Some(-3),
                f64: Some(-3.0),
                ..none(Kind::Number)
            },
        ),
        (
            Value::Int(5),
            Read {
                i64: Some(5),
                u64: Some(5),
                f64: Some(5.0),
                ..none(Kind::Number)
            },
        ),
        (
            Value::UInt(u64::MAX),
            Read {
                u64: Some(u64::MAX),
                f64: Some(18_446_744_073_709_551_615.0),
                ..none(Kind::Number)
            },
        ),
        (
            Value::UInt(9),
            Read {
                i64: Some(9),
                u64: Some(9),
                f64: Some(9.0),
                ..none(Kind::Number)
            },
        ),
        (
            Value::Float(1.5),
            Read {
                f64: Some(1.5),
                ..none(Kind::Number)
            },
        ),
        (
            Value::Float(f64::INFINITY),
            Read {
                f64: Some(f64::INFINITY),
                ..none(Kind::Number)
            },
        ),
        (
            Value::from("7"),
            Read {
                str: Some("7"),
                ..none(Kind::Str)
            },
        ),
        (Value::List("[1]".into()), none(Kind::List)),
        (Value::Map(r#"{"a":"b"}"#.into()), none(Kind::Map)),
    ];
    for (value, want) in &cases {
        assert_eq!(&read(value), want, "{value:?}");
    }
}

#[test]
fn a_value_kept_past_its_source_equals_the_borrowed_one() {
    let json = r#"{"user":"bob"}"#;
    let owned: Vec<Value<'static>> = {
        let text = String::from(json);
        [
            Value::from(text.as_str()),
            Value::List(Cow::Borrowed(&text)),
            Value::Map(Cow::Borrowed(&text)),
            Value::from(true),
            Value::UInt(1),
            Value::Null,
        ]
        .into_iter()
        .map(Value::into_owned)
        .collect()
    };
    let want = [
        Value::from(json),
        Value::List(json.into()),
        Value::Map(json.into()),
        Value::Bool(true),
        Value::UInt(1),
        Value::Null,
    ];
    assert_eq!(owned, want);
}

#[test]
fn a_number_is_the_value_of_its_kind() {
    assert_eq!(Value::from(Number::Int(-2)), Value::Int(-2));
    assert_eq!(Value::from(Number::UInt(1 << 63)), Value::UInt(1 << 63));
    assert_eq!(Value::from(Number::Float(0.25)), Value::Float(0.25));
}

#[test]
fn a_u64_is_an_int_where_it_fits_i64() {
    assert_eq!(Value::from(7_u64), Value::from(7_i64));
    assert_eq!(Value::from(i64::MAX as u64), Value::Int(i64::MAX));
    assert_eq!(Value::from(i64::MAX as u64 + 1), Value::UInt(1 << 63));
    assert_eq!(Value::from(u64::MAX), Value::UInt(u64::MAX));
}

#[test]
fn the_exact_reading_keeps_a_number_past_every_range_as_its_text() {
    let wide = "9".repeat(400);
    // Text, then what Exact gives, then what Cel gives.
    let cases: &[(&str, Option<Value<'_>>, Option<Value<'_>>)] = &[
        ("42", Some(Value::Int(42)), Some(Value::Int(42))),
        (
            "18446744073709551615",
            Some(Value::UInt(u64::MAX)),
            Some(Value::UInt(u64::MAX)),
        ),
        (
            "18446744073709551616",
            Some(Value::from("18446744073709551616")),
            Some(Value::Float(18_446_744_073_709_551_616.0)),
        ),
        (
            "-9223372036854775809",
            Some(Value::from("-9223372036854775809")),
            Some(Value::Float(-9_223_372_036_854_775_808.0)),
        ),
        ("1e309", Some(Value::from("1e309")), None),
        ("-1e309", Some(Value::from("-1e309")), None),
        (&wide, Some(Value::from(wide.as_str())), None),
        ("1.5", Some(Value::Float(1.5)), Some(Value::Float(1.5))),
        ("-0", Some(Value::Int(0)), Some(Value::Float(-0.0))),
        ("", None, None),
        ("1e", None, None),
        ("inf", None, None),
        ("NaN", None, None),
        ("0x10", None, None),
        (" 1", None, None),
    ];
    for (text, exact, cel) in cases {
        assert_eq!(&NumberReading::Exact.value(text), exact, "Exact {text}");
        assert_eq!(&NumberReading::Cel.value(text), cel, "Cel {text}");
        // Where `read` has a number, `value` is that number.
        for reading in [NumberReading::Exact, NumberReading::Cel] {
            if let Some(n) = reading.read(text) {
                assert_eq!(
                    reading.value(text),
                    Some(Value::from(n)),
                    "{reading:?} {text}"
                );
            }
        }
    }
}
