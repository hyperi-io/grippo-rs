// Project:   grippo
// File:      crates/grippo/src/sub/text/convert/tests.rs
// Purpose:   Tests for converting field text to typed values
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::{
    ConvertError, IntSyntax, IpText, Width, narrow, parse_bool, parse_bool_words, parse_float,
    parse_int, parse_int_as, parse_ip, truncate,
};

/// The transforms' integer read, the reference, less its one known divergence.
fn consumer_int(text: &str) -> Option<i64> {
    let text = text.trim();
    text.strip_prefix("0x").map_or_else(
        || text.parse::<i64>().ok(),
        |hex| i64::from_str_radix(hex, 16).ok(),
    )
}

/// The transforms' float read: an `f64` first, then narrowed through its text.
fn consumer_float(text: &str, width: Width) -> Option<f64> {
    let value = text.trim().parse::<f64>().ok()?;
    Some(match width {
        Width::Double => value,
        #[allow(clippy::cast_possible_truncation, reason = "the consumer's narrowing")]
        Width::Single => (value as f32).to_string().parse::<f64>().unwrap_or(value),
    })
}

/// Equal as floats, with every `NaN` equal to every other.
fn same(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan())
}

#[test]
fn integers_read_hex_or_decimal_and_never_octal() {
    use ConvertError::{NotInteger, OutOfRange};
    let cases: &[(&str, Result<i64, ConvertError>)] = &[
        ("0x1F", Ok(31)),
        ("0x1f", Ok(31)),
        (" 0x1F\n", Ok(31)),
        ("7", Ok(7)),
        (" 42 ", Ok(42)),
        ("\t7\n", Ok(7)),
        ("\u{a0}7", Ok(7)),
        ("+5", Ok(5)),
        ("-5", Ok(-5)),
        ("010", Ok(10)),
        ("0080", Ok(80)),
        ("0", Ok(0)),
        ("-0", Ok(0)),
        ("9223372036854775807", Ok(i64::MAX)),
        ("-9223372036854775808", Ok(i64::MIN)),
        ("0x7FFFFFFFFFFFFFFF", Ok(i64::MAX)),
        ("9223372036854775808", Err(OutOfRange)),
        ("-9223372036854775809", Err(OutOfRange)),
        ("0x8000000000000000", Err(OutOfRange)),
        // Digits past the type before a bad character are still no integer.
        ("12345678901234567890.1234567890", Err(NotInteger)),
        ("99999999999999999999x", Err(NotInteger)),
        ("0xfffffffffffffffffg", Err(NotInteger)),
        ("not a number", Err(NotInteger)),
        ("", Err(NotInteger)),
        ("   ", Err(NotInteger)),
        ("+", Err(NotInteger)),
        ("-", Err(NotInteger)),
        ("0x", Err(NotInteger)),
        ("0XFF", Err(NotInteger)),
        ("-0x1F", Err(NotInteger)),
        ("0x-1F", Err(NotInteger)),
        ("0x+1F", Err(NotInteger)),
        ("0x1G", Err(NotInteger)),
        ("1.5", Err(NotInteger)),
        ("2.7", Err(NotInteger)),
        ("1e3", Err(NotInteger)),
        ("1_000", Err(NotInteger)),
        ("1 000", Err(NotInteger)),
        ("true", Err(NotInteger)),
        ("\u{661}\u{662}", Err(NotInteger)),
    ];
    for (text, want) in cases {
        assert_eq!(parse_int(text), *want, "{text:?}");
    }
}

/// A leading `0` means base 8 only where no sign is before it.
#[test]
fn a_signed_leading_zero_is_decimal_under_auto_radix() {
    for (text, want) in [("0500", 320), ("+0500", 500), ("-0800", -800)] {
        let got = parse_int_as(text, IntSyntax::AutoRadix);
        assert_eq!(got, Ok(want), "{text:?}");
    }
}

#[test]
fn floats_read_at_their_width() {
    let cases: &[(&str, Width, Option<f64>)] = &[
        ("1.5", Width::Double, Some(1.5)),
        ("0.1", Width::Double, Some(0.1)),
        (" 0.1 ", Width::Single, Some(0.1)),
        ("0.3", Width::Single, Some(0.3)),
        ("1.23456789012345", Width::Single, Some(1.234_567_9)),
        (
            "1.23456789012345",
            Width::Double,
            Some(1.234_567_890_123_45),
        ),
        ("31", Width::Single, Some(31.0)),
        ("-2.5e-3", Width::Single, Some(-0.0025)),
        ("16777217", Width::Single, Some(16_777_216.0)),
        ("3.4028235e38", Width::Single, Some(3.402_823_5e38)),
        ("1e39", Width::Single, Some(f64::INFINITY)),
        ("1e39", Width::Double, Some(1e39)),
        ("1e-50", Width::Single, Some(0.0)),
        (".5", Width::Double, Some(0.5)),
        ("5.", Width::Double, Some(5.0)),
        ("inf", Width::Double, Some(f64::INFINITY)),
        ("-Infinity", Width::Single, Some(f64::NEG_INFINITY)),
        ("NaN", Width::Single, Some(f64::NAN)),
        ("", Width::Double, None),
        ("abc", Width::Single, None),
        ("0x1F", Width::Double, None),
        ("1.5f", Width::Single, None),
        ("1,5", Width::Double, None),
        ("false", Width::Double, None),
    ];
    for (text, width, want) in cases {
        let got = parse_float(text, *width);
        match want {
            Some(want) => {
                let got = got.unwrap_or_else(|e| panic!("{text:?} {width:?}: {e}"));
                assert!(same(got, *want), "{text:?} {width:?}: {got} != {want}");
            }
            None => assert_eq!(got, Err(ConvertError::NotFloat), "{text:?} {width:?}"),
        }
    }
}

#[test]
fn a_number_narrows_through_its_shortest_decimal() {
    let cases: &[(f64, Width, f64)] = &[
        (0.1, Width::Single, 0.1),
        (0.1, Width::Double, 0.1),
        (2.7, Width::Single, 2.7),
        (1.000_000_01, Width::Single, 1.0),
        (1e300, Width::Single, f64::INFINITY),
        (-0.0, Width::Single, -0.0),
        (f64::NAN, Width::Single, f64::NAN),
    ];
    for (value, width, want) in cases {
        let got = narrow(*value, *width);
        assert!(same(got, *want), "{value} {width:?}: {got} != {want}");
    }
}

#[test]
fn booleans_are_exact_words_in_any_case() {
    use ConvertError::NotBoolean;
    let cases: &[(&str, Result<bool, ConvertError>)] = &[
        ("true", Ok(true)),
        ("TRUE", Ok(true)),
        ("True", Ok(true)),
        ("false", Ok(false)),
        ("FaLsE", Ok(false)),
        (" true", Ok(true)),
        ("false\t", Ok(false)),
        ("true\n", Ok(true)),
        ("\u{a0}true", Ok(true)),
        ("tr ue", Err(NotBoolean)),
        ("1", Err(NotBoolean)),
        ("0", Err(NotBoolean)),
        ("yes", Err(NotBoolean)),
        ("t", Err(NotBoolean)),
        ("", Err(NotBoolean)),
        ("tru\u{e9}", Err(NotBoolean)),
    ];
    for (text, want) in cases {
        assert_eq!(parse_bool(text), *want, "{text:?}");
        // Java reads the same text with nothing trimmed.
        let untrimmed = if text.trim() == *text {
            *want
        } else {
            Err(NotBoolean)
        };
        assert_eq!(super::java::parse_bool(text), untrimmed, "java {text:?}");
    }
}

/// The settings of a real server's file, `yes` and `no` among them, and the
/// variables of real dotenv files, against a match on the lowercased word.
#[test]
fn boolean_words_read_as_settings_files_write_them() {
    let reference = |text: &str| match text.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Ok(true),
        "0" | "no" | "false" | "off" => Ok(false),
        _ => Err(ConvertError::NotBoolean),
    };
    let (mut read, mut refused) = (0, 0);
    let mut check = |text: &str| {
        let got = parse_bool_words(text);
        assert_eq!(got, reference(text), "{text:?}");
        if got.is_ok() {
            read += 1;
        } else {
            refused += 1;
        }
    };
    for tag in ["sizes", "env-templates", "yaml", "naughty"] {
        for (_, _, bytes) in grippo_testkit::corpus::files(tag) {
            for word in String::from_utf8_lossy(&bytes).split([' ', '=', '\n', '"', '\'']) {
                check(word);
                check(&word.to_ascii_uppercase());
            }
        }
    }
    for text in [
        "",
        " yes\n",
        "y",
        "t",
        "enabled",
        "01",
        "\u{ff11}",
        "o\u{fb00}",
    ] {
        check(text);
    }
    assert!(read > 200 && refused > 1_000, "{read} read, {refused} not");
}

#[test]
fn ip_addresses_keep_their_trimmed_text() {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let cases: &[(&str, Option<(&str, IpAddr)>)] = &[
        ("10.0.0.1", Some(("10.0.0.1", v4(10, 0, 0, 1)))),
        (" 192.168.1.1\t", Some(("192.168.1.1", v4(192, 168, 1, 1)))),
        ("::1", Some(("::1", IpAddr::V6(Ipv6Addr::LOCALHOST)))),
        (
            "2001:DB8::1",
            Some((
                "2001:DB8::1",
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            )),
        ),
        (
            "::ffff:10.0.0.1",
            Some((
                "::ffff:10.0.0.1",
                IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
            )),
        ),
        ("010.0.0.1", None),
        ("10.0.0", None),
        ("10.0.0.256", None),
        ("fe80::1%eth0", None),
        ("[::1]", None),
        ("10.0.0.1:80", None),
        ("host.example", None),
        ("", None),
    ];
    for (text, want) in cases {
        let got = parse_ip(text);
        match want {
            Some((span, addr)) => {
                assert_eq!(
                    got,
                    Ok(IpText {
                        text: span,
                        addr: *addr
                    }),
                    "{text:?}"
                );
            }
            None => assert_eq!(got, Err(ConvertError::NotIp), "{text:?}"),
        }
    }
}

#[test]
fn floats_truncate_toward_zero_and_never_clamp() {
    use ConvertError::{NotInteger, OutOfRange};
    #[allow(
        clippy::cast_precision_loss,
        reason = "the bounds as the f64s that hold them"
    )]
    let (top, past_u64) = (i64::MAX as f64, u64::MAX as f64);
    let cases: &[(f64, Result<i64, ConvertError>)] = &[
        (2.7, Ok(2)),
        (-2.7, Ok(-2)),
        (0.0, Ok(0)),
        (-0.0, Ok(0)),
        (9.2e18, Ok(9_200_000_000_000_000_000)),
        (-9_223_372_036_854_775_808.0, Ok(i64::MIN)),
        (top, Err(OutOfRange)),
        (past_u64, Err(OutOfRange)),
        (1e300, Err(OutOfRange)),
        (-1e300, Err(OutOfRange)),
        (f64::INFINITY, Err(OutOfRange)),
        (f64::NEG_INFINITY, Err(OutOfRange)),
        (f64::NAN, Err(NotInteger)),
    ];
    for (value, want) in cases {
        assert_eq!(truncate(*value), *want, "{value}");
    }
}

/// The convert tests in the transforms' `codegen_api.rs`, as grippo's calls.
#[test]
fn the_transforms_convert_cases_agree() {
    assert_eq!(parse_int("0x1F"), Ok(31));
    assert_eq!(["7", "8"].map(parse_int), [Ok(7), Ok(8)]);
    assert!(
        ["7", "not a number"]
            .map(parse_int)
            .iter()
            .any(Result::is_err)
    );
    #[allow(
        clippy::cast_precision_loss,
        reason = "the JSON number as the f64 it reads as"
    )]
    let past = u64::MAX as f64;
    assert!(truncate(past).is_err());
    assert!(truncate(1e300).is_err());
    assert_eq!(truncate(2.7), Ok(2));
}

/// Text near a number or an address, white space and other scripts included.
const NEAR: &str = concat!(
    "[ \\t\u{a0}\u{2003}]{0,2}([+-]?[0-9]{0,21}|[+-]?[0-9x_a\u{661}]{0,6}|0x[+-]?[0-9a-fA-F]{0,17}",
    "|[0-9]{1,4}([.][0-9]{1,3}){2,4}|(25[0-9]|0?[0-9]{1,2})([.](25[0-9]|[0-9]{1,2})){3}[.x:%]?",
    "|[0-9a-f]{0,4}(:[0-9a-f]{0,4}){1,7}|::ffff:[0-9]{1,3}([.][0-9]{1,3}){3})[ \\n\u{3000}]{0,2}"
);

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    #[test]
    fn numbers_and_addresses_read_as_std_reads_the_trimmed_text(text in NEAR) {
        let trimmed = text.trim();
        let (digits, base) = trimmed.strip_prefix("0x").map_or((trimmed, 10), |hex| (hex, 16));
        let std = match i64::from_str_radix(digits, base) {
            _ if base == 16 && digits.starts_with(['+', '-']) => Err(ConvertError::NotInteger),
            read => read.map_err(|error| super::int_error(&error, digits, base)),
        };
        prop_assert_eq!(parse_int(&text), std);
        let addr = parse_ip(&text).map(|ip| (ip.text, ip.addr));
        let std = trimmed.parse::<IpAddr>().map_err(|_| ConvertError::NotIp);
        prop_assert_eq!(addr, std.map(|addr| (trimmed, addr)));
        prop_assert_eq!(parse_bool(&text), super::bool_word(trimmed));
        let float = parse_float(&text, Width::Double).ok().map(f64::to_bits);
        prop_assert_eq!(float, trimmed.parse::<f64>().ok().map(f64::to_bits));
    }
}

proptest! {
    #[test]
    fn integers_agree_with_the_transforms(text in r"\s?[+-]?(0x)?[0-9a-fA-F]{0,20}\s?") {
        prop_assert_eq!(parse_int(&text).ok(), consumer_int(&text));
    }

    #[test]
    fn a_sign_after_the_hex_prefix_is_the_one_divergence(digits in "[0-9a-f]{1,15}", sign in "[+-]") {
        let text = format!("0x{sign}{digits}");
        prop_assert!(consumer_int(&text).is_some());
        prop_assert_eq!(parse_int(&text), Err(ConvertError::NotInteger));
    }

    #[test]
    fn short_decimals_agree_with_the_transforms(
        text in r"-?[0-9]{1,4}(\.[0-9]{1,3})?(e-?[0-9]{1,2})?",
        single in any::<bool>(),
    ) {
        let width = if single { Width::Single } else { Width::Double };
        let want = consumer_float(&text, width).unwrap_or(f64::NAN);
        let got = parse_float(&text, width).unwrap_or(f64::NAN);
        prop_assert!(same(got, want), "{} {:?}: {} != {}", text, width, got, want);
    }

    #[test]
    fn narrowing_matches_the_shortest_decimal_route(bits in any::<u32>()) {
        let single = f32::from_bits(bits);
        let want = single.to_string().parse::<f64>().unwrap_or(f64::NAN);
        let got = narrow(f64::from(single), Width::Single);
        prop_assert!(same(got, want), "{}: {} != {}", single, got, want);
    }

    #[test]
    fn a_truncated_float_is_the_cast_when_in_range(value in -9.2e18_f64..9.2e18) {
        #[allow(clippy::cast_possible_truncation, reason = "in range by the strategy")]
        let want = value as i64;
        prop_assert_eq!(truncate(value), Ok(want));
    }
}

/// Each `convert` row Elasticsearch 9.2.2 was run on, and the Java readings
/// around them. The default readings are unchanged.
#[test]
fn java_reads_as_elasticsearch_convert_does() {
    use super::java;
    use ConvertError::{NotFloat, NotInteger, NotIp, OutOfRange};
    let ints: &[(&str, Result<i64, ConvertError>)] = &[
        (" 443 ", Err(NotInteger)),
        (" 0080 ", Err(NotInteger)),
        (" 2", Err(NotInteger)),
        ("-0x1F", Ok(-31)),
        ("0x1F", Ok(31)),
        ("0x3", Ok(3)),
        ("0x-1F", Err(NotInteger)),
        ("0x+1F", Err(NotInteger)),
        ("0X1F", Err(NotInteger)),
        ("+0x1F", Err(NotInteger)),
        ("0x", Err(NotInteger)),
        ("010", Ok(10)),
        ("+5", Ok(5)),
        ("1.9", Err(NotInteger)),
        ("-1.9", Err(NotInteger)),
        ("-9.223372036854776E18", Err(NotInteger)),
        ("-0x8000000000000000", Ok(i64::MIN)),
        ("0x7fffffffffffffff", Ok(i64::MAX)),
        ("0x8000000000000000", Err(OutOfRange)),
        ("-0x8000000000000001", Err(OutOfRange)),
        ("9223372036854775808", Err(OutOfRange)),
        ("12345678901234567890.1234567890", Err(NotInteger)),
        ("99999999999999999999x", Err(NotInteger)),
        ("0xfffffffffffffffffg", Err(NotInteger)),
        ("", Err(NotInteger)),
    ];
    for (text, want) in ints {
        assert_eq!(java::parse_int(text), *want, "{text:?}");
    }
    assert_eq!(parse_int(" 443 "), Ok(443), "the default still trims");

    let floats: &[(&str, Width, Result<f64, ConvertError>)] = &[
        ("inf", Width::Double, Err(NotFloat)),
        ("nan", Width::Double, Err(NotFloat)),
        ("-infinity", Width::Double, Err(NotFloat)),
        ("NaN", Width::Double, Ok(f64::NAN)),
        ("-NaN", Width::Double, Ok(f64::NAN)),
        ("Infinity", Width::Double, Ok(f64::INFINITY)),
        ("-Infinity", Width::Single, Ok(f64::NEG_INFINITY)),
        ("1e40", Width::Single, Ok(f64::INFINITY)),
        ("1e40", Width::Double, Ok(1e40)),
        (" 1.5\t", Width::Double, Ok(1.5)),
        ("\u{a0}1.5", Width::Double, Err(NotFloat)),
        ("1.5f", Width::Single, Ok(1.5)),
        ("2D", Width::Double, Ok(2.0)),
        ("1.5ff", Width::Double, Err(NotFloat)),
        ("NaNd", Width::Double, Err(NotFloat)),
        ("f", Width::Double, Err(NotFloat)),
        ("0x1p3", Width::Double, Err(NotFloat)),
        (
            "1.000000059604644775390625000000000001",
            Width::Single,
            Ok(1.000_000_1),
        ),
    ];
    for (text, width, want) in floats {
        let got = java::parse_float(text, *width);
        match (got, want) {
            (Ok(a), Ok(b)) => assert!(same(a, *b), "{text:?} {width:?}: {a} against {b}"),
            (got, want) => assert_eq!(got, *want, "{text:?} {width:?}"),
        }
    }

    let zoned = java::parse_ip("fe80::1%eth0").unwrap();
    assert_eq!(zoned.text, "fe80::1%eth0");
    assert_eq!(
        zoned.addr,
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
    );
    assert_eq!(
        java::parse_ip("10.0.0.1").map(|ip| ip.addr),
        Ok(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    for text in [
        " 10.0.0.1",
        "10.0.0.1 ",
        " 10.0.0.1 ",
        "10.0.0.1%eth0",
        "fe80::1%",
        "010.0.0.1",
    ] {
        assert_eq!(java::parse_ip(text), Err(NotIp), "{text:?}");
    }
}

/// `Long.decode` from `OpenJDK`'s `test/jdk/java/lang/Long/Decode.java` and the method's source:
/// a sign before the prefix, `#`, a leading `0` as octal, the minimum, and no trim.
#[test]
fn java_decode_reads_long_decode() {
    use super::java::decode;
    use ConvertError::{NotInteger, OutOfRange};
    let rows: &[(&str, Result<i64, ConvertError>)] = &[
        ("10", Ok(10)),
        ("0x10", Ok(16)),
        ("0X10", Ok(16)),
        ("010", Ok(8)),
        ("#10", Ok(16)),
        ("+10", Ok(10)),
        ("+0x10", Ok(16)),
        ("+0X10", Ok(16)),
        ("+010", Ok(8)),
        ("+#10", Ok(16)),
        ("-10", Ok(-10)),
        ("-0x10", Ok(-16)),
        ("-0X10", Ok(-16)),
        ("-010", Ok(-8)),
        ("-#10", Ok(-16)),
        ("-9223372036854775808", Ok(i64::MIN)),
        ("9223372036854775807", Ok(i64::MAX)),
        ("-0x8000000000000000", Ok(i64::MIN)),
        ("0x7FFFFFFFFFFFFFFF", Ok(i64::MAX)),
        ("-01000000000000000000000", Ok(i64::MIN)),
        ("0", Ok(0)),
        ("-0", Ok(0)),
        ("00", Ok(0)),
        ("0x0", Ok(0)),
        ("#ff", Ok(255)),
        ("#FF", Ok(255)),
        ("0x-10", Err(NotInteger)),
        ("0x+10", Err(NotInteger)),
        ("--5", Err(NotInteger)),
        ("+-5", Err(NotInteger)),
        ("#-1", Err(NotInteger)),
        ("+", Err(NotInteger)),
        ("-", Err(NotInteger)),
        ("", Err(NotInteger)),
        ("0x", Err(NotInteger)),
        ("#", Err(NotInteger)),
        ("-#", Err(NotInteger)),
        ("08", Err(NotInteger)),
        ("0x1g", Err(NotInteger)),
        ("1.5", Err(NotInteger)),
        (" 10", Err(NotInteger)),
        ("10 ", Err(NotInteger)),
        ("1_000", Err(NotInteger)),
        ("9223372036854775808", Err(OutOfRange)),
        ("-9223372036854775809", Err(OutOfRange)),
        ("0x8000000000000000", Err(OutOfRange)),
        ("-0x8000000000000001", Err(OutOfRange)),
        ("0xFFFFFFFFFFFFFFFFF", Err(OutOfRange)),
        ("99999999999999999999999", Err(OutOfRange)),
    ];
    for (text, want) in rows {
        assert_eq!(decode(text), *want, "{text:?}");
    }
}

/// `Double.toString` from its Javadoc and the checker in `OpenJDK`'s
/// `test/jdk/jdk/internal/math/ToDecimal/java.base/jdk/internal/math/DoubleToDecimalChecker.java`.
#[test]
fn java_format_double_writes_double_to_string() {
    use super::java::format_double;
    let rows: &[(f64, &str)] = &[
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (1.0, "1.0"),
        (-1.5, "-1.5"),
        (100.0, "100.0"),
        (f64::NAN, "NaN"),
        (f64::INFINITY, "Infinity"),
        (f64::NEG_INFINITY, "-Infinity"),
        // Plain from 10^-3 up to 10^7, scientific outside it.
        (0.001, "0.001"),
        (0.002, "0.002"),
        (0.000_999, "9.99E-4"),
        (0.0001, "1.0E-4"),
        (123e-4, "0.0123"),
        (123e-1, "12.3"),
        (123e2, "12300.0"),
        (9_999_999.0, "9999999.0"),
        (9_999_999.5, "9999999.5"),
        (10_000_000.0, "1.0E7"),
        (12_345_678.0, "1.2345678E7"),
        (123e-21, "1.23E-19"),
        (1e23, "1.0E23"),
        // Shortest digits, not a fixed count.
        (0.1 + 0.2, "0.30000000000000004"),
        (1.0 / 3.0, "0.3333333333333333"),
        (100.0 / 3.0, "33.333333333333336"),
        (9_007_199_254_740_992.0, "9.007199254740992E15"),
        (f64::MAX, "1.7976931348623157E308"),
        (f64::MIN_POSITIVE, "2.2250738585072014E-308"),
        (-f64::MAX, "-1.7976931348623157E308"),
        // A one-digit shortest decimal takes the closest of one or two digits.
        (5e-324, "4.9E-324"),
        (1e-323, "9.9E-324"),
        (1.5e-323, "1.5E-323"),
    ];
    for (value, want) in rows {
        assert_eq!(format_double(*value), *want, "{value:e}");
    }
    // The renderings an older JDK got wrong, which the checker pins as `Anomalies`.
    for text in [
        "2.82879384806159E17",
        "1.387364135037754E18",
        "1.45800632428665E17",
        "1.6E-322",
        "6.3E-322",
        "7.3879E20",
        "2.0E23",
        "7.0E22",
        "9.2E22",
        "9.5E21",
        "3.1E22",
        "5.63E21",
        "8.41E21",
        "9.9E-324",
        "9.9E-323",
        "1.9400994884341945E25",
        "3.6131332396758635E25",
        "2.5138990223946153E25",
    ] {
        let value: f64 = text.parse().unwrap();
        assert_eq!(format_double(value), text, "{value:e}");
    }
}

/// `String.trim` takes every character up to U+0020 and nothing past it.
#[test]
fn java_trim_removes_characters_up_to_a_space() {
    use super::java::trim;
    for (text, want) in [
        ("a", "a"),
        ("  a b  ", "a b"),
        ("\t\n\r a \u{1f}\u{0}", "a"),
        ("", ""),
        ("   ", ""),
        ("\u{21}", "!"),
        ("\u{a0}a\u{a0}", "\u{a0}a\u{a0}"),
        ("\u{2003}a", "\u{2003}a"),
        ("\u{85}a", "\u{85}a"),
    ] {
        assert_eq!(trim(text), want, "{text:?}");
    }
}

/// A typed value converts as the text it prints would, where that text is a
/// whole number, a float or a boolean, and a string is read as text.
#[test]
fn a_typed_value_converts_as_its_text_does() {
    use crate::sub::core::Value;
    use ConvertError::{NotBoolean, NotFloat, NotInteger, NotIp, OutOfRange};

    let int = |v: Value<'_>| super::int(&v);
    assert_eq!(int(Value::Int(-7)), Ok(-7));
    assert_eq!(int(Value::UInt(7)), Ok(7));
    assert_eq!(int(Value::UInt(u64::MAX)), Err(OutOfRange));
    assert_eq!(int(Value::Str(" 0x1F ".into())), Ok(31));
    assert_eq!(int(Value::Str("1.0".into())), Err(NotInteger));
    for v in [Value::Float(1.0), Value::Bool(true), Value::Null] {
        assert_eq!(int(v), Err(NotInteger));
    }

    let float = |v: Value<'_>, w| super::float(&v, w);
    assert_eq!(float(Value::Int(3), Width::Double), Ok(3.0));
    assert_eq!(
        float(Value::UInt(u64::MAX), Width::Double),
        Ok(18_446_744_073_709_551_616.0)
    );
    assert_eq!(
        float(Value::Float(0.1), Width::Single),
        Ok(narrow(0.1, Width::Single))
    );
    assert_eq!(float(Value::Str("1e3".into()), Width::Double), Ok(1000.0));
    assert_eq!(float(Value::Str("x".into()), Width::Double), Err(NotFloat));
    assert_eq!(float(Value::Bool(false), Width::Double), Err(NotFloat));

    let bool = |v: Value<'_>| super::bool(&v);
    assert_eq!(bool(Value::Bool(false)), Ok(false));
    assert_eq!(bool(Value::Str(" TRUE ".into())), Ok(true));
    assert_eq!(bool(Value::Int(1)), Err(NotBoolean));

    let text = Value::Str(" 10.0.0.1 ".into());
    let ip = super::ip(&text).unwrap();
    assert_eq!(
        (ip.text, ip.addr),
        ("10.0.0.1", "10.0.0.1".parse().unwrap())
    );
    assert_eq!(super::ip(&Value::Int(1)), Err(NotIp));

    // A string takes the text path, so its answer is the text reader's.
    for text in ["12", "-0x1", "9223372036854775808", "1.5", ""] {
        assert_eq!(int(Value::Str(text.into())), parse_int(text), "{text:?}");
    }
}

/// A whole number held at single precision is rounded once, as the text of it
/// is. Past 2^53 a round through a double first moves a number across an
/// `f32` midpoint, where these sit one past it.
#[test]
#[allow(
    clippy::cast_precision_loss,
    reason = "the round through a double is the case the test holds out"
)]
fn a_whole_number_at_single_width_rounds_once() {
    use crate::sub::core::Value;

    let past_midpoint = (1_u64 << 60) + (1 << 36) + 1;
    let cases: &[u64] = &[
        past_midpoint,
        (1 << 62) + (1 << 38) + 1,
        (1 << 53) + 1,
        (1 << 24) + 1,
        u64::MAX,
        7,
    ];
    for &n in cases {
        let want = parse_float(&n.to_string(), Width::Single);
        assert_eq!(super::float(&Value::UInt(n), Width::Single), want, "{n}");
        if let Ok(signed) = i64::try_from(n) {
            assert_eq!(
                super::float(&Value::Int(signed), Width::Single),
                want,
                "{n}"
            );
            let negative = parse_float(&(-signed).to_string(), Width::Single);
            assert_eq!(
                super::float(&Value::Int(-signed), Width::Single),
                negative,
                "-{n}"
            );
        }
    }
    // The one that a double rounds across the midpoint.
    let through_a_double = narrow(past_midpoint as f64, Width::Single);
    assert_ne!(
        through_a_double,
        parse_float(&past_midpoint.to_string(), Width::Single).unwrap()
    );
}
