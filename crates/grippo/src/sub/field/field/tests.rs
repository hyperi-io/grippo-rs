// Project:   grippo
// File:      crates/grippo/src/sub/field/field/tests.rs
// Purpose:   What each field takes, and the checks and tables beside its regex
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt::Write;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use proptest::prelude::*;
use proptest::strategy::ValueTree;

use super::*;

/// A field, a line, and what the field takes at its start.
pub const KNOWN: &[(&str, &str, Option<&str>)] = &[
    ("IPV4", "10.1.2.3:443", Some("10.1.2.3")),
    // An IPv6 form starts `:`, or one to four hex digits and a `:`.
    ("IPV6", "1:2:3:4:5:6:7:8 x", Some("1:2:3:4:5:6:7:8")),
    ("IPV6", "::1 x", Some("::1")),
    ("IPV6", "fe80::1%eth0 x", Some("fe80::1%eth0")),
    ("IPV6", "abcde::1", None),
    ("IPV6", "12345:1::", None),
    ("IPV6", "abc", None),
    ("IPV6", "127.0.0.1", None),
    ("IP", "127.0.0.1 x", Some("127.0.0.1")),
    ("IP", "deadbeef", None),
    ("IPV4", "203.0.113.199", Some("203.0.113.199")),
    ("IPV4", "1.2.3.4567", None),
    ("IPV4", "x1.2.3.4", None),
    ("IPV4", "10.0.0.1host.example", Some("10.0.0.1")),
    ("IPV4", "10.0.0.1_x", Some("10.0.0.1")),
    ("IPV4", "010.001.00.1 x", Some("010.001.00.1")),
    ("IPV4", "255.255.255.255.", Some("255.255.255.255")),
    ("IPV4", "1.2.3.4.5", Some("1.2.3.4")),
    ("IPV4", "1.2.3.4\u{663}", Some("1.2.3.4")),
    ("IPV4", "1.2.3.256", None),
    ("IPV4", "256.2.3.4", None),
    ("IPV4", "1.0002.3.4", None),
    ("IPV4", "1..3.4", None),
    ("IPV4", "1.2.3.", None),
    ("IPV4", "1.2.3", None),
    ("IP", "1::2.3.4.5 x", Some("1::2")),
    ("IPORHOST", "1.2.3.256 x", Some("1.2.3.256")),
    ("IPORHOST", "10.0.0.1.example.com", Some("10.0.0.1")),
    ("WORD", "error: disk", Some("error")),
    ("INT", "-42ms", Some("-42")),
    ("INT", "+x", None),
    ("INT", "\u{661}\u{662}\u{663}", None),
    ("INT", "12\u{663}", Some("12")),
    ("PORT", "\u{661}\u{662}", None),
    ("NUMBER", "\u{661}.\u{662}", None),
    ("TIME", "1\u{663}:00", None),
    ("NUMBER", "3.14.15", Some("3.14")),
    ("NUMBER", ".5", Some(".5")),
    ("NUMBER", "7.", Some("7")),
    ("POSINT", "012", None),
    ("NONNEGINT", "12ab", None),
    ("MAC", "00:1a:2b:3c:4d:5e", Some("00:1a:2b:3c:4d:5e")),
    ("MAC", "001a.2b3c.4d5e", Some("001a.2b3c.4d5e")),
    (
        "UUID",
        "9b2c4e71-5a08-11d3-8c16-2e7a90b4d5f1",
        Some("9b2c4e71-5a08-11d3-8c16-2e7a90b4d5f1"),
    ),
    (
        "QUOTEDSTRING",
        r#""a \"b\" c" tail"#,
        Some(r#""a \"b\" c""#),
    ),
    ("QUOTEDSTRING", "''", Some("''")),
    ("LOGLEVEL", "ERROR:", Some("ERROR")),
    ("LOGLEVEL", "Warning", Some("Warning")),
    ("LOGLEVEL", "FATAL", Some("FATAL")),
    ("LOGLEVEL", "Fatal:", Some("Fatal")),
    ("LOGLEVEL", "SEVERE|", Some("SEVERE")),
    ("LOGLEVEL", "\u{17f}evere|", Some("\u{17f}evere")),
    ("LOGLEVEL", "panic: x", Some("panic")),
    // The upstream definitions read a number and an address as they are written.
    ("NUMBER", "1.234,56", Some("1.234")),
    ("NUMBER", "1,234.56", Some("1")),
    ("NUMBER", "1e5", Some("1")),
    ("IPV6", "::ffff:192.168.1.1", Some("::ffff:192")),
    ("MONTH", "June", Some("June")),
    ("MONTH", "Junk", Some("Jun")),
    ("YEAR", "123", Some("12")),
    ("HOUR", "24", Some("2")),
    ("TIME", "9:05:07.123 x", Some("9:05:07.123")),
    ("TIME", "123:45", None),
    ("ISO8601_TIMEZONE", "+130", Some("+130")),
    (
        "TIMESTAMP_ISO8601",
        "2026-11-26T11:22:33.456+11:00 x",
        Some("2026-11-26T11:22:33.456+11:00"),
    ),
    (
        "TIMESTAMP_ISO8601",
        "2026-11-26 11:22Z",
        Some("2026-11-26 11:22Z"),
    ),
    (
        "TIMESTAMP_ISO8601",
        "2026-11-30 10:00:00 +1000 x",
        Some("2026-11-30 10:00:00 +1000"),
    ),
    (
        "TIMESTAMP_ISO8601",
        "2026-11-30 10:00:00 -10:00 x",
        Some("2026-11-30 10:00:00 -10:00"),
    ),
    (
        "TIMESTAMP_ISO8601",
        "2026-11-30T10:00:00+10 x",
        Some("2026-11-30T10:00:00+10"),
    ),
    // Hours alone need no space and a space needs minutes.
    (
        "TIMESTAMP_ISO8601",
        "2026-11-30 10:00:00 +10 x",
        Some("2026-11-30 10:00:00"),
    ),
    (
        "TIMESTAMP_ISO8601",
        "2026-11-30 10:00:00 +1:00",
        Some("2026-11-30 10:00:00"),
    ),
    (
        "SYSLOGTIMESTAMP",
        "Nov  6 08:01:02 host",
        Some("Nov  6 08:01:02"),
    ),
    (
        "HTTPDATE",
        "26/Nov/2026:11:22:33 +1100]",
        Some("26/Nov/2026:11:22:33 +1100"),
    ),
    ("BASE10NUM", "-3.25e", Some("-3.25")),
    ("BASE10NUM", "+.5", Some("+.5")),
    ("BASE16NUM", "0x1Fz", Some("0x1F")),
    ("BASE16NUM", "0xg", Some("0")),
    ("URIPATH", "/a/b.html?q=1", Some("/a/b.html")),
    ("URIPATH", "a/b", None),
    ("URIPARAM", "?q=1&r=[2] x", Some("?q=1&r=[2]")),
    ("UNIXPATH", "/var/log/syslog.1 x", Some("/var/log/syslog.1")),
    ("WINPATH", r"C:\Windows\x.dll? y", Some(r"C:\Windows\x.dll")),
    ("WINPATH", r"\\srv\share", Some(r"\\srv\share")),
    ("WINPATH", r"\srv", None),
    (
        "JAVACLASS",
        "org.example.Main.run()",
        Some("org.example.Main.run"),
    ),
    ("JAVACLASS", "a..b", Some("a")),
    (
        "EMAILADDRESS",
        "ops+alerts@mail.example.com>",
        Some("ops+alerts@mail.example.com"),
    ),
    ("EMAILADDRESS", "a@b", Some("a@b")),
    ("EMAILADDRESS", "o'b@x.ie;", Some("o'b@x.ie")),
    ("EMAILADDRESS", "a;b@example.com", None),
    ("EMAILADDRESS", "\"a b\"@example.com", None),
];

#[test]
fn known_lines_give_the_text_they_should() {
    for (name, hay, want) in KNOWN {
        let f = field(name).unwrap();
        let got = match (f.scan)(hay.as_bytes(), 0) {
            Scan::Match(end) => Some(&hay[..end]),
            Scan::NoMatch => None,
            Scan::Defer => panic!("{name} deferred on ASCII {hay:?}"),
        };
        assert_eq!(got, *want, "{name} on {hay:?}");
    }
}

#[test]
fn the_ascii_classes_hold_what_their_char_tests_do() {
    for byte in 0..=255_u8 {
        let ascii = byte.is_ascii().then(|| char::from(byte));
        assert_eq!(
            NOTSPACE.has(byte),
            ascii.is_some_and(|c| !c.is_whitespace()),
            "NOTSPACE {byte:#x}"
        );
        assert_eq!(WORD.has(byte), ascii.is_some_and(is_word), "WORD {byte:#x}");
    }
    // A vertical tab ends a run, and so does a space past ASCII.
    for (line, end) in [("abc\u{b}def", 3), ("abc\u{a0}def", 3), ("ab\u{e9}c d", 5)] {
        assert_eq!(notspace(line.as_bytes(), 0), Scan::Match(end), "{line:?}");
    }
    assert_eq!(word("na\u{ef}ve_1 x".as_bytes(), 0), Scan::Match(8));
    // Runs long enough for whole vector steps on either side of a char past
    // ASCII, at every offset into a step.
    for lead in 0..40 {
        let line = format!(
            "{}{}\u{e9}{} tail",
            " ".repeat(lead),
            "a".repeat(45),
            "b".repeat(37)
        );
        let end = lead + 45 + 2 + 37;
        assert_eq!(notspace(line.as_bytes(), lead), Scan::Match(end), "{lead}");
        assert_eq!(word(line.as_bytes(), lead), Scan::Match(end), "{lead}");
    }
}

#[test]
fn a_unicode_digit_is_no_digit_and_a_unicode_letter_is_a_word() {
    let arabic_three = "\u{0663}";
    let int = field("INT").unwrap().scan;
    let hay = format!("1{arabic_three}");
    assert_eq!(int(hay.as_bytes(), 0), Scan::Match(1));
    assert_eq!(int(arabic_three.as_bytes(), 0), Scan::NoMatch);
    let hay = "é12";
    assert_eq!(
        (field("NONNEGINT").unwrap().scan)(hay.as_bytes(), 2),
        Scan::NoMatch
    );
    assert_eq!(field("NOPE").map(|f| f.name), None);
}

/// A wide zone runs from the `%` to the end of the line, where the bounded one
/// stops at the first character RFC 6874 leaves reserved.
#[test]
fn a_wide_zone_runs_to_the_end_of_the_line() {
    for (hay, wide, bounded) in [
        ("fe80::1%eth0 up", Scan::Match(15), Scan::Match(12)),
        ("fe80::1%a b\nc", Scan::Match(11), Scan::Match(9)),
        ("fe80::1%eth0/1", Scan::Match(14), Scan::Match(12)),
        ("fe80::1%", Scan::Match(7), Scan::Match(7)),
        ("fe80::1%\n", Scan::Match(7), Scan::Match(7)),
        ("fe80::1", Scan::Match(7), Scan::Match(7)),
        ("10.0.0.1%x", Scan::NoMatch, Scan::NoMatch),
    ] {
        assert_eq!(ipv6_wide(hay.as_bytes(), 0), wide, "{hay:?} wide");
        assert_eq!(ipv6(hay.as_bytes(), 0), bounded, "{hay:?} bounded");
    }
    assert_eq!(ip_wide(b"10.0.0.1%x", 0), Scan::Match(8));
    assert_eq!(ip_wide_checked(b"999.1.1.1", 0), Scan::NoMatch);
    assert_eq!(ipv6_checked_wide(b"::ffff:1.2.3.4%a b", 0), Scan::Match(18));
    assert_eq!(ipv6_checked_wide(b"fe80::1x%eth0", 0), Scan::NoMatch);
    // The unchecked `IPV6` stops at `::ffff:192`, as the upstream regex does.
    assert_eq!(ipv6(b"::ffff:192.168.1.1 up", 0), Scan::Match(10));
    assert_eq!(ipv6_checked(b"::ffff:192.168.1.1 up", 0), Scan::Match(18));
    assert_eq!(iporhost_wide_checked(b"999.1.1.1", 0), Scan::Match(9));
    assert_eq!(iporhost_wide(b"db-1.example.com", 0), Scan::Match(16));
}

/// `UNIXPATH` takes a Unicode letter, mark or digit, and only the regex has
/// the table, so a segment with a byte past ASCII defers.
#[test]
fn a_unixpath_segment_past_ascii_defers_to_the_regex() {
    let path = field("UNIXPATH").unwrap().scan;
    assert_eq!(path(b"/var/log x", 0), Scan::Match(8));
    assert_eq!(path(b"x/var", 1), Scan::Match(5));
    assert_eq!(path(b"var", 0), Scan::NoMatch);
    for hay in [
        "/caf\u{e9}/app.log",
        "/var/\u{65e5}\u{672c}",
        "/a/\u{2192}b",
    ] {
        assert_eq!(path(hay.as_bytes(), 0), Scan::Defer, "{hay:?}");
    }
}

fn pieces() -> Vec<&'static str> {
    vec![
        "0",
        "1",
        "2",
        "3",
        "5",
        "6",
        "9",
        "12",
        "60",
        "255",
        "256",
        "2026",
        "-",
        "+",
        ".",
        ",",
        ":",
        "/",
        "T",
        " ",
        "  ",
        "Z",
        "a",
        "e",
        "A",
        "_",
        "x",
        "Jan",
        "June",
        "Jul",
        "Nov",
        "Sep",
        "err",
        "INFO",
        "warn",
        "\"",
        "'",
        "`",
        "\\",
        "\n",
        "\t",
        "%",
        "fe",
        "1a",
        "é",
        "\u{0663}",
        "\u{00a0}",
        // Near-valid tokens, so the structured fields get exercised at their edges.
        "fe80::1",
        "2001:db8::8a2e:370:7334",
        "::1",
        "::ffff:192.168.1.1",
        "1:2:3:4:5:6:7:8",
        "%eth0",
        "%3",
        "::",
        "1::",
        "abcd:",
        "256.1.2.3",
        "host.example.com",
        "a-b.",
        "web01",
        "http",
        "x+y-z.w",
        "10.1.2.3",
        "1.2.3.4567",
        "255.255.255.255",
        "1.2.3.",
        "00:1a:2b:3c:4d:5e",
        "001a.2b3c.4d5e",
        "9b2c4e71-5a08-11d3-8c16-2e7a90b4d5f1",
        "2026-11-26T11:22:33",
        "2026-11-26 11:22",
        ".456",
        "+11:00",
        "+1100",
        "-0530",
        "Nov  6 08:01:02",
        "26/Nov/2026:11:22:33 +1100",
        "23:59",
        "9:05",
        "\"a\\\"b\"",
        "\\\n",
        "C:",
        "\\",
        "\\\\srv\\share",
        "?",
        "*",
        "?a=b&c=[1]",
        "/var/log",
        "/a(b)",
        "@",
        "a.B$c_1",
        "0x",
        "0x1F",
        "0X",
        "g",
        "user+tag@",
        "x=y:z",
        "64:ff9b::",
        "::ffff:",
        "1.2.3.4",
        "1::2::3",
        "dead:beef::",
        "%eth0.1-",
        "d",
        "f",
        "\u{17f}",
        "\u{b}",
        "\u{c}",
        "\r",
        ";",
        "<",
        "#!{|}~",
    ]
}

/// `n` strings of up to 14 pieces, the same ones every run.
pub fn drawn(n: usize) -> Vec<String> {
    let parts = prop::collection::vec(prop::sample::select(pieces()), 1..15);
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let draw = |_| parts.new_tree(&mut runner).unwrap().current().concat();
    (0..n).map(draw).collect()
}

/// The pieces of an IPv6 token, in orders no address has too.
const V6_PIECES: &[&str] = &[
    "0", "1", "a", "f", "ff", "dead", "12345", "255", "256", "01", ":", ":", "::", ".", "1.2.3.4",
    "%", "eth0", "g", "-",
];

static CHECKED_V6_WHOLE: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    let f = CHECKED.iter().find(|f| f.name == "IPV6").unwrap();
    fancy_regex::Regex::new(&format!("^(?:{})$", f.regex)).unwrap()
});

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20000))]

    /// A whole token is in the checked regex's language exactly when
    /// `Ipv6Addr` and the zone rule read it, and the scan ends where the regex does.
    #[test]
    fn the_checked_ipv6_regex_and_the_validator_read_the_same_tokens(
        parts in prop::collection::vec(prop::sample::select(V6_PIECES), 1..13),
    ) {
        let token = parts.concat();
        prop_assert_eq!(
            CHECKED_V6_WHOLE.is_match(&token).unwrap(),
            ipv6_valid(token.as_bytes()),
            "{:?}", token
        );
        let checked = CHECKED.iter().find(|f| f.name == "IPV6").unwrap();
        prop_assert_eq!(
            matches!((checked.scan)(token.as_bytes(), 0), Scan::Match(e) if e == token.len()),
            ipv6_valid(token.as_bytes()),
            "scan on {:?}", token
        );
    }
}

#[test]
fn validation_is_opt_in_and_steps_away_from_the_regex_on_purpose() {
    let ipv4 = field("IPV4").unwrap();
    assert_eq!(
        (ipv4.scan)(b"192.168.1.256", 0),
        Scan::NoMatch,
        "an octet past 255 is no match"
    );
    let check = validator("IPV4").unwrap();
    for (text, want) in [
        ("192.168.1.255", true),
        ("192.168.1.256", false),
        ("0.0.0.0", true),
        ("010.1.1.0001", true),
        ("+1.2.3.4", true),
        ("1.2.3.999", false),
        ("1.2..4", false),
        ("1.2.3.", false),
        ("1.2.3.+", false),
        ("1.2.3.-4", false),
        ("1.2.3.4a", false),
        ("1.2.3.\u{663}", false),
    ] {
        let parsed = text.split('.').all(|o| o.parse::<u8>().is_ok());
        assert_eq!(check(text.as_bytes()), want, "{text}");
        assert_eq!(parsed, want, "{text} as str::parse reads it");
    }
    let port = validator("PORT").unwrap();
    for (text, want) in [
        ("65535", true),
        ("65536", false),
        ("0", true),
        ("00443", true),
        ("+80", true),
        ("", false),
        ("+", false),
        ("-1", false),
        ("99999999999", false),
        ("8o", false),
    ] {
        assert_eq!(port(text.as_bytes()), want, "{text}");
        assert_eq!(
            text.parse::<u16>().is_ok(),
            want,
            "{text} as str::parse reads it"
        );
    }
    let ip = validator("IP").unwrap();
    assert!(ip(b"fe80::1"));
    assert!(!ip(b"999.1.1.1"));
    assert!(!ip(b"1::2::3"));
    assert!(validator("WORD").is_none());
}

/// IPv6 forms as `std::net::Ipv6Addr` reads them, with a zone as the
/// regex bounds it.
const V6_FORMS: &[(&str, bool)] = &[
    ("::", true),
    ("::1", true),
    ("1::", true),
    ("2001:db8::1", true),
    ("2001:DB8::A", true),
    ("1:2:3:4:5:6:7:8", true),
    ("1:2:3:4:5:6:7::", true),
    ("::2:3:4:5:6:7:8", true),
    ("1::3:4:5:6:7:8", true),
    ("::ffff:1.2.3.4", true),
    ("64:ff9b::1.2.3.4", true),
    ("1:2:3:4:5:6:1.2.3.4", true),
    ("fe80::1%eth0", true),
    ("fe80::1%en0.1-x~", true),
    ("1::2::3", false),
    ("12345::1", false),
    (":::::", false),
    ("1:2:3:4:5:6:7:8:9", false),
    ("1:2:3:4:5:6:7", false),
    ("1::2:3:4:5:6:7:8", false),
    ("::1.2.3", false),
    ("::ffff:1.2.3.256", false),
    ("::ffff:01.2.3.4", false),
    ("1::g", false),
    ("2001:db8::1x", false),
    ("[::1]", false),
    ("1.2.3.4", false),
    ("fe80::1%", false),
    ("fe80::1%a b", false),
    ("fe80::1%\u{e9}", false),
    (":", false),
    ("", false),
];

#[test]
fn the_ipv6_validator_reads_an_address_as_std_does() {
    let v6 = validator("IPV6").unwrap();
    let ip = validator("IP").unwrap();
    let host = validator("IPORHOST").unwrap();
    for &(text, want) in V6_FORMS {
        let bare = text.split('%').next().unwrap_or_default();
        if !text.contains('%') {
            assert_eq!(
                bare.parse::<Ipv6Addr>().is_ok(),
                want,
                "{text:?} as std reads it"
            );
        }
        assert_eq!(v6(text.as_bytes()), want, "IPV6 {text:?}");
        if text.contains(':') {
            assert_eq!(ip(text.as_bytes()), want, "IP {text:?}");
            assert_eq!(host(text.as_bytes()), want, "IPORHOST {text:?}");
        }
    }
    for (text, ip_ok, host_ok) in [
        ("1.2.3.4", true, true),
        ("999.1.1.1", false, true),
        ("web-01.example.com", false, true),
    ] {
        assert_eq!(ip(text.as_bytes()), ip_ok, "IP {text:?}");
        assert_eq!(host(text.as_bytes()), host_ok, "IPORHOST {text:?}");
    }
}

/// The checked `IPV6` takes a whole address: its longest form, no word
/// character beside it, and nothing beside it that would extend it. Rows are
/// (text, start, checked end, default end).
#[test]
fn the_checked_ipv6_scan_takes_the_address_whole() {
    let checked = CHECKED.iter().find(|f| f.name == "IPV6").unwrap();
    let default = field("IPV6").unwrap();
    let rows: &[(&str, usize, Option<usize>, Option<usize>)] = &[
        ("2001:db8::1", 0, Some(11), Some(11)),
        ("fe80::1%eth0", 0, Some(12), Some(12)),
        ("2001:db8::1x", 0, None, Some(11)),
        ("abcd:ef01::1g", 0, None, Some(12)),
        ("12345::1", 1, None, Some(8)),
        ("x2001:db8::1", 1, None, Some(12)),
        ("::ffff:1.2.3.4", 0, Some(14), Some(8)),
        ("64:ff9b::1.2.3.4", 0, Some(16), Some(10)),
        ("1:2:3:4:5:6:1.2.3.4", 0, Some(19), Some(19)),
        ("fe80::1%eth0\u{e9}", 0, Some(7), Some(12)),
        ("1::2::3", 0, None, Some(4)),
        ("1::2::3", 4, None, Some(7)),
        ("1:2:3:4:5:6:7:8:9", 0, None, Some(15)),
        ("2001:db8::1.", 0, Some(11), Some(11)),
        ("2001:db8::1.5", 0, None, Some(11)),
        ("fe80::1%eth0:80", 0, Some(12), Some(12)),
        ("not an address", 0, None, None),
    ];
    for &(text, at, want_checked, want_default) in rows {
        let end = |f: &Field| match (f.scan)(text.as_bytes(), at) {
            Scan::Match(end) => Some(end),
            Scan::NoMatch => None,
            Scan::Defer => panic!("{} deferred on {text:?}", f.name),
        };
        assert_eq!(
            end(checked),
            want_checked,
            "checked IPV6 on {text:?} at {at}"
        );
        assert_eq!(
            end(default),
            want_default,
            "default IPV6 on {text:?} at {at}"
        );
    }
}

#[test]
fn the_replacement_list_in_docs_matches_the_table() {
    let mut want =
        String::from("| Pattern | Dialect | Replaced by | Tier |\n| --- | --- | --- | --- |\n");
    for f in FIELDS {
        writeln!(want, "| `{0}` | grok | `field(\"{0}\")` | Field |", f.name).unwrap();
    }
    let doc = include_str!("../../../../../../docs/replaces.md");
    let table = doc
        .split("<!-- replaces:begin -->\n")
        .nth(1)
        .and_then(|rest| rest.split("<!-- replaces:end -->").next())
        .unwrap_or_default();
    assert_eq!(table, want, "docs/replaces.md disagrees with field::FIELDS");
}

/// A scan that wants a few hex digits or digits reads that many, not the whole
/// run. Tried at each byte of a 200 KB hex dump, IPV6 took three minutes.
#[test]
fn a_scan_on_a_long_run_reads_only_what_it_needs() {
    use std::time::{Duration, Instant};
    // Below this a scan is too quick for the clock to tell apart.
    const FLOOR: Duration = Duration::from_micros(1);
    for unit in ["a", "1", "f0"] {
        let short = unit.repeat(1_000 / unit.len());
        let long = unit.repeat(64_000 / unit.len());
        for name in ["IPV6", "IP", "IPORHOST", "IPV4", "MAC", "UUID"] {
            let f = field(name).expect("the field is in the table");
            let time = |line: &str| {
                let t = Instant::now();
                let _ = (f.scan)(line.as_bytes(), 0);
                t.elapsed()
            };
            time(&short);
            time(&long);
            let (mut fast, mut slow) = (Duration::MAX, Duration::MAX);
            for _ in 0..5 {
                fast = fast.min(time(&short));
                slow = slow.min(time(&long));
            }
            assert!(
                slow < fast.max(FLOOR) * 16,
                "{name} on {unit:?}: 64x the run took {slow:?} against {fast:?}"
            );
        }
    }
}

/// A scan's work grows with the text, not its square, on text unlike the
/// field's own matches, which [`check::field`](crate::check::field) can't time.
#[test]
fn a_scan_s_work_grows_with_the_length() {
    use std::time::{Duration, Instant};
    let time = |call: &dyn Fn()| {
        let start = Instant::now();
        call();
        start.elapsed()
    };
    for unit in ["a", "1", "1.", "a ", ":", "-", "\u{e9}"] {
        let short = unit.repeat(1_000 / unit.len());
        let long = unit.repeat(32_000 / unit.len());
        for f in every() {
            let scan = |line: &str| _ = std::hint::black_box((f.scan)(line.as_bytes(), 0));
            // The same bytes in 32 texts cost a 32nd where work grows with the square.
            let few = || time(&|| (0..32).for_each(|_| scan(&short)));
            let slow = || time(&|| scan(&long)) > few().max(Duration::from_micros(30)) * 8;
            assert!(!(0..5).all(|_| slow()), "{} on {unit:?}", f.name);
        }
    }
}

/// Lines of every field's own kind.
pub const NON_UTF8_BASES: &[&str] = &[
    "xyz",
    "a b c",
    "\"x y\" tail",
    "'q r' tail",
    "`q` tail",
    "\"a \\\" b\" tail",
    "\"a\\x b\"",
    "/a/b.c d",
    "/caf\u{e9}/b d",
    "C:\\dir\\file x",
    "\\\\host\\share",
    "10.0.0.1 x",
    "fe80::1%eth0 up",
    "::1 up",
    "example.com x",
    "ERROR: x",
    "caf\u{e9}_ab x",
    "a@b.com x",
    "Jan  1 00:00:00 h",
    "26/Nov/2026:11:22:33 +1100",
    "2026-11-26T11:22:33.5Z x",
    "a.b.C d",
    "00:1a:2b:3c:4d:5e x",
    "9b2c4e71-5a08-11d3-8c16-2e7a90b4d5f1 x",
    "/p?x=1&y=2 z",
    "12:34:56 x",
    "+0x1F x",
    "-12.5e3 x",
    "   \t x",
];

/// Every maximal run of hex digits, `:` and `.` in the corpus with two colons
/// is read as `Ipv6Addr` reads it by the validator, and the checked scan
/// takes exactly the ones it accepts, whole, or defers where the next byte
/// isn't UTF-8.
#[test]
fn real_ipv6_candidates_are_validated_as_std_reads_them() {
    use crate::sub::field::shared_tests::corpus::{MANIFEST, for_each_record_of};
    let mut tags: Vec<&str> = MANIFEST
        .iter()
        .flat_map(|s| &s.files)
        .flat_map(|f| f.tags.iter().map(String::as_str))
        .collect();
    tags.sort_unstable();
    tags.dedup();
    let checked = CHECKED.iter().find(|f| f.name == "IPV6").unwrap();
    let v6 = validator("IPV6").unwrap();
    let is_run = |b: u8| b.is_ascii_hexdigit() || matches!(b, b':' | b'.');
    let (mut accepted, mut rejected, mut whole) = (0, 0, 0);
    let mut problems = Vec::new();
    for_each_record_of(&tags, |r| {
        let h = r.bytes;
        let mut i = 0;
        while i < h.len() {
            if !is_run(h[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < h.len() && is_run(h[i]) {
                i += 1;
            }
            let dots = h[start..i].iter().rev().take_while(|&&b| b == b'.').count();
            let run = &h[start..i - dots];
            if run.split(|&b| b == b':').count() < 3 {
                continue;
            }
            let end = start + run.len();
            let text = std::str::from_utf8(run).unwrap_or_default();
            let std_ok = text.parse::<Ipv6Addr>().is_ok();
            if v6(run) != std_ok {
                problems.push(format!("{}: validator and std differ on {text:?}", r.at()));
            }
            if std_ok {
                accepted += 1;
            } else {
                rejected += 1;
            }
            let scan = (checked.scan)(h, start);
            let bounded = !word_before(h, start) && !word_at(h, end);
            if std_ok && bounded && h.get(end) != Some(&b'%') {
                whole += 1;
                let defers = end < h.len() && char_at(h, end).is_none();
                if scan != Scan::Match(end) && !(defers && scan == Scan::Defer) {
                    problems.push(format!("{}: checked scan {scan:?} on {text:?}", r.at()));
                }
            }
            if !std_ok && scan == Scan::Match(end) {
                problems.push(format!("{}: checked scan took bad {text:?}", r.at()));
            }
        }
    });
    assert!(
        problems.is_empty(),
        "{} problems: {:#?}",
        problems.len(),
        &problems[..problems.len().min(20)]
    );
    println!(
        "corpus IPv6 candidates: {accepted} accepted, {rejected} rejected, {whole} scanned whole"
    );
    assert!(
        accepted >= 450 && rejected >= 1000 && whole >= 350,
        "the corpus lost its IPv6 data"
    );
}
