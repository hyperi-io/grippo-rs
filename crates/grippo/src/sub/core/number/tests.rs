// Project:   grippo
// File:      crates/grippo/src/sub/core/number/tests.rs
// Purpose:   Tests for reading a number's text under each reading
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use proptest::prelude::*;

use super::{Number, NumberReading};

/// A reading as its kind and value bits, so `-0.0` isn't taken for `0.0`.
fn bits(number: Option<Number>) -> Option<(char, u64)> {
    Some(match number? {
        Number::Int(n) => ('i', n.cast_unsigned()),
        Number::UInt(n) => ('u', n),
        Number::Float(n) => ('f', n.to_bits()),
    })
}

fn same(a: Option<Number>, b: Option<Number>) -> bool {
    bits(a) == bits(b)
}

/// The whole of what JSON's grammar takes from an offset, or nothing: a point or an exponent with
/// no digit after it leaves no shorter number behind.
#[test]
fn a_json_number_ends_where_its_grammar_does() {
    use super::{is_json_number, number_end};
    let cases: [(&[u8], usize, Option<usize>); 22] = [
        (b"0", 0, Some(1)),
        (b"-0", 0, Some(2)),
        (b"-12.50e+3,", 0, Some(9)),
        (b"1E-05", 0, Some(5)),
        (b"[7]", 1, Some(2)),
        (b"012", 0, Some(1)),
        (b"-01", 0, Some(2)),
        (b"1.2.3", 0, Some(3)),
        (b"1e5e5", 0, Some(3)),
        (b"1 ", 0, Some(1)),
        (b"", 0, None),
        (b"1", 1, None),
        (b"1", 9, None),
        (b"-", 0, None),
        (b"+1", 0, None),
        (b".5", 0, None),
        (b"1.", 0, None),
        (b"1.e5", 0, None),
        (b"0e", 0, None),
        (b"1e+", 0, None),
        (b"--1", 0, None),
        (b"NaN", 0, None),
    ];
    for (text, at, end) in cases {
        let shown = text.escape_ascii();
        assert_eq!(number_end(text, at), end, "{shown} from {at}");
        if at == 0 {
            assert_eq!(is_json_number(text), end == Some(text.len()), "{shown}");
        }
    }
}

/// A decimal reads as the nearest double, and as `serde_json` reads it: the
/// cel path hands a record's numbers to `serde_json`, so a different rounding
/// there is a different comparison. A number it rejects as out of range has no
/// reading.
#[test]
fn a_decimal_reads_as_serde_json_reads_it() {
    let texts = [
        "9007199254740993.0",
        "9007199254740993e0",
        "1.7976931348623158e308",
        "1.7976931348623157e308",
        "1.7976931348623159e308",
        "1e309",
        "-1.7976931348623158e308",
        "0.1",
        "1e22",
        "123456789012345678.5",
        "4.9e-324",
        "2.2250738585072011e-308",
        "0.30000000000000004",
        "100000000000000000000000.0",
    ];
    for text in texts {
        let want = serde_json::from_str::<f64>(text).ok();
        let got = NumberReading::Cel.read(text);
        let got = match got {
            Some(Number::Float(n)) => Some(n),
            None => None,
            other => panic!("{text}: {other:?}"),
        };
        assert_eq!(got.map(f64::to_bits), want.map(f64::to_bits), "{text}");
        let exact = NumberReading::Exact.read(text);
        assert_eq!(exact.is_some(), want.is_some(), "{text}");
    }
}

#[test]
fn the_readings_differ_past_the_integer_range_and_on_minus_zero() {
    use Number::{Float, Int, UInt};
    let wide_digits = "9".repeat(400);
    // Text, then what Exact reads, then what Cel reads.
    let cases: &[(&str, Option<Number>, Option<Number>)] = &[
        ("0", Some(Int(0)), Some(Int(0))),
        ("42", Some(Int(42)), Some(Int(42))),
        ("-7", Some(Int(-7)), Some(Int(-7))),
        ("-0", Some(Int(0)), Some(Float(-0.0))),
        ("+0", Some(Int(0)), Some(Int(0))),
        ("+5", Some(Int(5)), Some(Int(5))),
        ("007", Some(Int(7)), Some(Int(7))),
        (
            "9223372036854775807",
            Some(Int(i64::MAX)),
            Some(Int(i64::MAX)),
        ),
        (
            "9223372036854775808",
            Some(UInt(1 << 63)),
            Some(UInt(1 << 63)),
        ),
        (
            "18446744073709551615",
            Some(UInt(u64::MAX)),
            Some(UInt(u64::MAX)),
        ),
        (
            "000000000000000000000018446744073709551615",
            Some(UInt(u64::MAX)),
            Some(UInt(u64::MAX)),
        ),
        (
            "-9223372036854775808",
            Some(Int(i64::MIN)),
            Some(Int(i64::MIN)),
        ),
        (
            "18446744073709551616",
            None,
            Some(Float(18_446_744_073_709_551_616.0)),
        ),
        (
            "+18446744073709551616",
            None,
            Some(Float(18_446_744_073_709_551_616.0)),
        ),
        (
            "-9223372036854775809",
            None,
            Some(Float(-9_223_372_036_854_775_808.0)),
        ),
        (
            "9007199254740993",
            Some(Int(9_007_199_254_740_993)),
            Some(Int(9_007_199_254_740_993)),
        ),
        ("1.5", Some(Float(1.5)), Some(Float(1.5))),
        ("1.0", Some(Float(1.0)), Some(Float(1.0))),
        ("1e5", Some(Float(1e5)), Some(Float(1e5))),
        ("1E+3", Some(Float(1000.0)), Some(Float(1000.0))),
        (".5", Some(Float(0.5)), Some(Float(0.5))),
        ("5.", Some(Float(5.0)), Some(Float(5.0))),
        ("-0.0", Some(Float(-0.0)), Some(Float(-0.0))),
        ("1e-9999", Some(Float(0.0)), Some(Float(0.0))),
        ("-1e-9999", Some(Float(-0.0)), Some(Float(-0.0))),
        ("1e309", None, None),
        ("-1e309", None, None),
        (&wide_digits, None, None),
        ("", None, None),
        ("-", None, None),
        ("+", None, None),
        (".", None, None),
        ("e5", None, None),
        ("1e", None, None),
        ("1e+", None, None),
        ("--1", None, None),
        ("1+2", None, None),
        ("1.5.2", None, None),
        (" 1", None, None),
        ("1 ", None, None),
        ("1\n", None, None),
        ("0x10", None, None),
        ("1_000", None, None),
        ("1,5", None, None),
        ("inf", None, None),
        ("-inf", None, None),
        ("infinity", None, None),
        ("NaN", None, None),
        ("nan", None, None),
        ("\u{661}\u{662}", None, None),
    ];
    for (text, exact, cel) in cases {
        let got = NumberReading::Exact.read(text);
        assert!(same(got, *exact), "Exact {text}: {got:?}, want {exact:?}");
        let got = NumberReading::Cel.read(text);
        assert!(same(got, *cel), "Cel {text}: {got:?}, want {cel:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn every_i64_reads_the_same_under_both(n in any::<i64>()) {
        let want = Some(Number::Int(n));
        for reading in [NumberReading::Exact, NumberReading::Cel] {
            prop_assert!(same(reading.read(&n.to_string()), want), "{:?} {}", reading, n);
        }
    }

    #[test]
    fn every_u64_reads_the_same_under_both(n in any::<u64>()) {
        let want = Some(i64::try_from(n).map_or(Number::UInt(n), Number::Int));
        for reading in [NumberReading::Exact, NumberReading::Cel] {
            prop_assert!(same(reading.read(&n.to_string()), want), "{:?} {}", reading, n);
        }
    }

    /// Past `u64` the digits have no `Exact` value, and `Cel` rounds them.
    #[test]
    #[allow(
        clippy::cast_precision_loss,
        reason = "rounding to the nearest double is the point"
    )]
    fn a_whole_number_past_u64_is_rounded_only_by_cel(
        n in (u128::from(u64::MAX) + 1)..=u128::MAX,
        negative in any::<bool>(),
    ) {
        let text = if negative { format!("-{n}") } else { n.to_string() };
        prop_assert_eq!(NumberReading::Exact.read(&text), None);
        let rounded = if negative { -(n as f64) } else { n as f64 };
        prop_assert!(
            same(NumberReading::Cel.read(&text), Some(Number::Float(rounded))),
            "{}",
            text
        );
    }

    /// Below `i64::MIN` is past the range too.
    #[test]
    #[allow(
        clippy::cast_precision_loss,
        reason = "rounding to the nearest double is the point"
    )]
    fn a_whole_number_below_i64_min_is_rounded_only_by_cel(
        n in (i128::from(i64::MIN) - (1_i128 << 100))..i128::from(i64::MIN),
    ) {
        let text = n.to_string();
        prop_assert_eq!(NumberReading::Exact.read(&text), None);
        prop_assert!(
            same(NumberReading::Cel.read(&text), Some(Number::Float(n as f64))),
            "{}",
            text
        );
    }

    #[test]
    fn every_finite_f64_reads_the_same_under_both(
        x in any::<f64>().prop_filter("finite", |x| x.is_finite()),
    ) {
        // `{x}` writes a large float out whole, which is whole text, so only a
        // spelling with a point or an exponent is a float.
        for text in [format!("{x}"), format!("{x:e}"), format!("{x:E}")] {
            if !text.contains(['.', 'e', 'E']) {
                continue;
            }
            for reading in [NumberReading::Exact, NumberReading::Cel] {
                let got = reading.read(&text);
                prop_assert!(
                    same(got, Some(Number::Float(x))),
                    "{:?} {}: {:?}",
                    reading,
                    text,
                    got
                );
            }
        }
    }

    /// Any text, whatever it holds, reads under both without a panic, and the
    /// two differ only where `Cel` rounds a whole number or reads `-0`.
    #[test]
    fn any_text_reads_and_the_readings_differ_only_on_rounding(text in "[-+.eE0-9 xnaif_,]{0,24}") {
        let exact = NumberReading::Exact.read(&text);
        let cel = NumberReading::Cel.read(&text);
        if !same(exact, cel) {
            prop_assert!(matches!(cel, Some(Number::Float(_))), "{}", text);
            let digits = text.strip_prefix(['+', '-']).unwrap_or(&text);
            prop_assert!(
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
                "{}",
                text
            );
            // Rounded past `i64` and `u64`, or a negative zero.
            let zero = text.starts_with('-') && digits.bytes().all(|b| b == b'0');
            prop_assert!(exact.is_none() || zero, "{}", text);
        }
    }
}

/// What a parser wrote before `number` existed: a whole number as
/// `to_string`, a float as `{:?}`.
#[test]
fn number_text_is_what_parsers_wrote_before() {
    use super::{NumberText, number_from_hint};
    use Number::{Float, Int, UInt};
    let mut text = NumberText::new();
    let cases = [
        Int(0),
        Int(-1),
        Int(i64::MAX),
        Int(i64::MIN),
        Int(9),
        Int(10),
        Int(-10),
        Int(1_000_000_000_000),
        UInt(i64::MAX.cast_unsigned() + 1),
        UInt(u64::MAX),
        Float(0.0),
        Float(-0.0),
        Float(1.0),
        Float(0.1),
        Float(1e21),
        Float(1.5e-7),
        Float(f64::MAX),
        Float(f64::MIN),
        Float(f64::MIN_POSITIVE),
        Float(-2.225_073_858_507_201_4e-308),
        Float(5e-324),
        Float(f64::from(0.1_f32)),
    ];
    for number in cases {
        let want = match number {
            Int(n) => n.to_string(),
            UInt(n) => n.to_string(),
            Float(n) => format!("{n:?}"),
        };
        let got = text.write(number).to_vec();
        assert_eq!(String::from_utf8(got).unwrap(), want, "{number:?}");
        // The text reads back as the number, under the hint it was written with.
        let read = number_from_hint(want.as_bytes(), number.hint());
        assert!(same(read, Some(number)), "{want}: {read:?} for {number:?}");
    }
}

#[test]
fn a_u64_is_the_narrowest_number_that_holds_it() {
    use Number::{Int, UInt};
    assert_eq!(Number::from_u64(0), Int(0));
    assert_eq!(Number::from_u64(i64::MAX.cast_unsigned()), Int(i64::MAX));
    assert_eq!(
        Number::from_u64(i64::MAX.cast_unsigned() + 1),
        UInt(1 << 63)
    );
    assert_eq!(Number::from_u64(u64::MAX), UInt(u64::MAX));
}
