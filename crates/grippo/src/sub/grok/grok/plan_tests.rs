// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/plan_tests.rs
// Purpose:   Native steps against the regex they lower, input by input
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use proptest::prelude::*;

use super::plan::{FIRST_ENDS, Outcome};
use super::*;
use crate::sub::grok::parse::{Fields, Parsed, Parser};

/// Patterns that lower, each with inputs that exercise its boundaries.
const LOWERED: [&str; 45] = [
    "%{IPV4:ip}:%{POSINT:port}",
    "^%{WORD:verb} %{NOTSPACE:path} HTTP/%{NUMBER:v}$",
    "%{IPORHOST:host} %{DATA:prog}: %{GREEDYDATA:msg}",
    "^%{DATA:a} %{WORD:b}$",
    "user=%{USERNAME:u} ip=%{IP:ip}",
    "^%{INT:n} %{WORD:w}%{SPACE}",
    "\\[%{HTTPDATE:t}\\] %{QS:q}",
    "%{HTTPD_COMMONLOG}",
    "%{WORD:a}(?: %{INT:n})? (?:-|%{NUMBER:b})",
    "^[a-z]+=%{INT:n}",
    "user=\\w+ id=\\d{2,4}(?:x)?",
    "^%{WORD:k} +\\S+$",
    "^%{WORD:k}\\s+%{NOTSPACE:v}$",
    "^(?:%{INT},)+%{WORD:w}$",
    "^%{WORD:a}(?: [a-z]+)*$",
    "x(?:ab|a)+?y",
    "^(?:[0-9]+,)*%{GREEDYDATA:rest}",
    r"^\[%{WORD:w}] %{INT:n}$",
    "%{WORD:a}%{WORD:b}",
    "%{NUMBER:a}.%{INT:b}",
    "^%{INT:n}%{SPACE}%{WORD:w}",
    "%{SYSLOGTIMESTAMP:ts} %{WORD:h}",
    "%{IP:ip}:%{INT:port}",
    "^%{TIMESTAMP_ISO8601:t} %{WORD:w}",
    "%{IPORHOST:h}:%{POSINT:p}",
    r"%{NUMBER:n}\b",
    r"(?:^%{WORD:a}:%{INT:b})",
    r"\b%{INT:n}\b x",
    r"(?:^%{INT:n}|x%{WORD:w})",
    r"%{WORD:w}$|%{INT:n} ",
    "%{GREEDYDATA:a} x%{INT:n}",
    "%{NOTSPACE:a} %{INT:n}",
    "%{DATA:a}: %{WORD:b}",
    "(?<a>[a-z]+)=%{INT:n}",
    "(?i)user=%{WORD:u}",
    "(?i:err|warn) %{INT:n}",
    "^(?i)%{INT:n}k",
    "x[.]%{INT:n}",
    "(?i)\u{e9}%{INT:n}",
    "^(?i)%{MONTH:m} %{INT:d}",
    "x%{INT:n}(?i)k",
    "a(?i)b|c%{INT:n}",
    "%{DATA:a}(?s)%{DATA:b}x",
    "(?:^%{DATA:a} has) x",
    "a}%{INT:n}",
];

/// Oniguruma patterns: `^` and `$` at every line, `\<` a bracket, `\h` hex.
const ONIG: [&str; 10] = [
    r"^\<%{INT:pri}\>%{WORD:w}$",
    "^%{WORD:a} %{GREEDYDATA:b}$",
    r"id=\h{2,4} %{WORD:w}$",
    r"^\<(?<pri>[0-9]+)\>(?<rest>.*)$",
    r"(?:^%{WORD:a} %{INT:n})",
    r"%{WORD:w}$\n%{WORD:v}",
    "^%{WORD:w} (?m)%{GREEDYDATA:rest}",
    "^{%{DATA:x}}$",
    r"^(?<time>[^ ]*)\s+(?<severity>\w)\s+(?<component>[^ ]+)\s+\[(?<context>[^\]]+)]\s+(?<message>.*?) *(?<ms>(\d+))?(:?ms)?$",
    r"^\<(?<pri>[0-9]+)\>(?<time>[^ ]* {1,2}[^ ]* [^ ]*) (?<host>[^ ]*) (?<ident>[a-zA-Z0-9_\/\.\-]*)(?:\[(?<pid>[0-9]+)\])?(?:[^\:]*\:)? *(?<message>.*)$",
];

/// PCRE patterns: `\<` a bracket, a `{` that opens no interval, a `[` in a
/// class, possessive runs.
const PCRE: [&str; 5] = [
    r"^\<%{INT:pri}\>%{WORD:w}$",
    r#"^{"id":%{INT:n},"tag":"(?<tag>[^"\>]+)"}"#,
    r"(?<p>[\w[\]]+) %{INT:n}",
    r"to=\<(?<to>[^\>\s]+)\>",
    r#"^(?<k>[a-z]++)="(?<v>[^"]*+)" %{INT:n}"#,
];

/// [`ONIG`] then [`PCRE`], each built in its dialect.
static ONIG_BUILT: std::sync::LazyLock<Vec<Grok>> = std::sync::LazyLock::new(|| {
    let onig = ONIG.iter().map(|p| (*p, Dialect::Oniguruma));
    onig.chain(PCRE.iter().map(|p| (*p, Dialect::Pcre)))
        .map(|(p, dialect)| {
            Grok::builder("grok:o")
                .pattern(p)
                .dialect(dialect)
                .strict(true)
                .build()
                .unwrap()
        })
        .collect()
});

fn grok(pattern: &str) -> Grok {
    Grok::builder("grok:p").pattern(pattern).build().unwrap()
}

static BUILT: std::sync::LazyLock<Vec<Grok>> =
    std::sync::LazyLock::new(|| LOWERED.iter().map(|p| grok(p)).collect());

fn regex_fields(g: &Grok, input: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut out = Fields::new();
    let parsed = g.parse_regex(input, &mut out).unwrap();
    fields_of(&parsed, &out)
}

/// What [`Grok::parse`] writes: the steps from the regex's start, or the
/// regex when they can't decide.
fn parse_fields(g: &Grok, input: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut out = Fields::new();
    let parsed = g.parse(input, &mut out).unwrap();
    fields_of(&parsed, &out)
}

fn fields_of(parsed: &Parsed, out: &Fields<'_>) -> Option<Vec<(String, Vec<u8>)>> {
    match parsed {
        Parsed::NoMatch => None,
        _ => Some(
            out.iter()
                .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
                .collect(),
        ),
    }
}

/// `Some(true)` when the native steps decided and agree with the regex,
/// `None` when they left it to the regex.
fn agrees(g: &Grok, input: &[u8]) -> Result<Option<bool>, TestCaseError> {
    let (outcome, native) = g.native_outcome(input).expect("the pattern lowers");
    let regex = regex_fields(g, input);
    match outcome {
        Outcome::Unsure => Ok(None),
        Outcome::NoMatch => {
            prop_assert_eq!(regex, None, "{:?}", String::from_utf8_lossy(input));
            Ok(Some(true))
        }
        Outcome::Matched => {
            prop_assert_eq!(regex, Some(native), "{:?}", String::from_utf8_lossy(input));
            Ok(Some(true))
        }
    }
}

#[test]
fn patterns_lower_only_when_each_boundary_is_decided() {
    for p in LOWERED {
        let g = grok(p);
        assert_eq!(g.blocked(), [None], "{p}");
        assert_eq!(g.tier(), crate::sub::grok::tier::Tier::Field, "{p}");
    }
    for (p, why) in [
        (
            "[a-z]{1,63}x",
            "an unanchored pattern that starts with a run",
        ),
        ("\\b\\d+", "an unanchored pattern that starts with a run"),
        ("(?x)%{INT:n}", "regex syntax outside a reference"),
        ("(?:%{INT:n},)+", "a repeated group with a capture"),
        (r"a(?:\b)+", "a repeated group that can match nothing"),
        (r"a(?:b|$)+", "a repeated group that can match nothing"),
        (
            r"a(?:(?:\b)?-?)+",
            "a repeated group that can match nothing",
        ),
    ] {
        assert_eq!(grok(p).blocked(), [Some(why)], "{p}");
    }
}

#[test]
fn known_lines_take_the_regex_answer() {
    let g = grok("^%{DATA:a} %{WORD:b}$");
    // The regex's lazy DATA moves on to the last space, and so do the steps.
    assert_eq!(
        g.native_outcome(b"x y z"),
        Some((
            Outcome::Matched,
            vec![("a".into(), b"x y".to_vec()), ("b".into(), b"z".to_vec())]
        ))
    );
    let mut out = Fields::new();
    assert_eq!(g.parse(b"x y z", &mut out).unwrap(), Parsed::Done);
    let got: Vec<_> = out.iter().map(|(n, v)| (n, v.bytes.to_vec())).collect();
    assert_eq!(got, [("a", b"x y".to_vec()), ("b", b"z".to_vec())]);
    // IPV4's own answer stops inside the run, and the regex goes on to HOSTNAME.
    let g = grok("%{IPORHOST:host} %{DATA:prog}: %{GREEDYDATA:msg}");
    assert_eq!(
        g.native_outcome(b"10.1.2.3.4 p: m").map(|o| o.0),
        Some(Outcome::Unsure)
    );
    let g = grok("%{HTTPD_COMMONLOG}");
    let line = br#"10.0.0.1 - frank [26/Nov/2026:11:22:33 +1100] "GET /a.gif HTTP/1.0" 200 2326"#;
    assert_eq!(g.native_outcome(line).map(|o| o.0), Some(Outcome::Matched));
    assert_eq!(
        g.native_outcome(line).map(|o| o.1),
        Some(regex_fields(&g, line).unwrap())
    );
    let raw = br#"10.0.0.1 - - [26/Nov/2026:11:22:33 +1100] "\x16\x03" 400 -"#;
    assert_eq!(
        g.native_outcome(raw).map(|o| o.1),
        Some(regex_fields(&g, raw).unwrap())
    );
    let g = grok("%{IPV4:ip}:%{POSINT:port}");
    assert_eq!(
        g.native_outcome(b"to 10.1.2.3:443 ok").map(|o| o.0),
        Some(Outcome::Matched)
    );
    assert_eq!(
        g.native_outcome(b"10.1.2.3:x").map(|o| o.0),
        Some(Outcome::NoMatch)
    );
}

/// A greedy run steps back over the bytes the rest can't start with, by table and by vector.
#[test]
fn a_greedy_run_ends_where_the_regex_ends_it() {
    let patterns = [
        "k=%{WORD:k} .*S=%{INT:n} ",
        "k=%{WORD:k} .+S=%{INT:n} ",
        "k=%{WORD:k} (?<t>[^=]*)=%{INT:n} ",
        "k=%{WORD:k} .*S=%{INT:n} .*D=%{INT:m}",
    ];
    let mut decided = 0;
    for g in patterns.map(grok) {
        for gap in [0, 1, 31, 32, 33, 64, 100] {
            for fill in ["x", "S", "\u{e9}", "a\u{4e2d}"] {
                let gap = fill.repeat(gap);
                for tail in ["S=7 ", "S=x S=7 ", "S=7 S=x ", "=7 ", "S=7 D=8", "S=x "] {
                    let line = format!("k=v {gap}{tail}{gap}S{gap}");
                    decided += usize::from(agrees(&g, line.as_bytes()).unwrap().is_some());
                }
            }
        }
    }
    assert_eq!(decided, 4 * 7 * 4 * 6, "the steps answer every line");
}

fn pieces() -> Vec<&'static str> {
    vec![
        "10.1.2.3",
        "1.2.3.4567",
        "2026-11-26",
        "T",
        "10:00",
        ":30",
        "Z",
        "+11:00",
        "+",
        "USER=",
        "user=",
        "Err",
        "WARN",
        "k",
        "K",
        "\u{c9}",
        "\u{e9}",
        "Jan",
        "{",
        "}",
        "a}",
        " has",
        "JAN",
        "jan",
        "5",
        "::1",
        "fe80::1",
        ":",
        "443",
        "0",
        "80x",
        " ",
        "  ",
        "GET",
        "/a/b",
        "HTTP/",
        "1.1",
        "2",
        "x",
        "y",
        "Nov  6 08:01:02",
        "host.example.com",
        "sshd[12]",
        ": ",
        "msg",
        "\n",
        "user=",
        "ip=",
        "bob",
        "é",
        "-",
        "[",
        "]",
        "26/Nov/2026:11:22:33 +1100",
        "\"q\"",
        "\"",
        "\\",
        "\t",
        ".",
        "4",
        ".4",
        "\r",
        "\r\n",
        "<",
        ">",
        "<13>",
        "1f",
        "id=",
        "Nov  6",
        "{\"id\":7,\"tag\":\"x\"}",
        "to=<a@b.c>",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn native_steps_agree_with_the_regex(
        which in 0..LOWERED.len(),
        body in prop::collection::vec(prop::sample::select(pieces()), 0..10),
    ) {
        agrees(&BUILT[which], body.concat().as_bytes())?;
    }

    #[test]
    fn other_dialects_steps_agree_with_the_regex(
        which in 0..ONIG.len() + PCRE.len(),
        body in prop::collection::vec(prop::sample::select(pieces()), 0..10),
    ) {
        agrees(&ONIG_BUILT[which], body.concat().as_bytes())?;
    }
}

/// Patterns holding a checked address, built with `validate`.
const GUARDED: [&str; 7] = [
    "%{IPV6:x}",
    "^%{IPV6:x}$",
    "%{IP:x}",
    "%{IPORHOST:x}",
    "%{IPV6:x} %{WORD:w}",
    "%{IPV6:a}:%{INT:p}",
    "(?:%{IPV6:a}|%{WORD:w}) %{INT:n}",
];

static GUARDED_BUILT: std::sync::LazyLock<Vec<Grok>> = std::sync::LazyLock::new(|| {
    GUARDED
        .iter()
        .map(|p| {
            Grok::builder("grok:g")
                .pattern(*p)
                .validate(true)
                .strict(true)
                .build()
                .unwrap()
        })
        .collect()
});

/// Address pieces, in orders no address has too.
const ADDRESS_PIECES: &[&str] = &[
    "0",
    "1",
    "a",
    "f",
    "dead",
    "12345",
    "255",
    "256",
    "01",
    ":",
    ":",
    "::",
    ".",
    "1.2.3.4",
    "%",
    "eth0",
    "g",
    "-",
    " ",
    " ",
    ",",
    "x",
    "::ffff:",
    "2001:db8::1",
    "1::2::3",
    "10",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20000))]

    /// With `validate` the steps and the regex tier read an address and its
    /// neighbours the same, and the whole parse takes the regex tier's answer.
    #[test]
    fn validate_reads_an_address_alike_on_both_tiers(
        which in 0..GUARDED.len(),
        body in prop::collection::vec(prop::sample::select(ADDRESS_PIECES), 0..9),
    ) {
        let hay = body.concat();
        let g = &GUARDED_BUILT[which];
        agrees(g, hay.as_bytes())?;
        prop_assert_eq!(
            parse_fields(g, hay.as_bytes()),
            regex_fields(g, hay.as_bytes()),
            "{} on {:?}", GUARDED[which], hay
        );
    }
}

#[test]
fn oniguruma_m_lets_dot_cross_a_newline() {
    let g = &Grok::builder("grok:o")
        .pattern("^%{WORD:w} (?m)%{GREEDYDATA:rest}")
        .dialect(Dialect::Oniguruma)
        .strict(true)
        .build()
        .unwrap();
    let line = b"a b\nc";
    let (outcome, fields) = g.native_outcome(line).unwrap();
    assert_eq!(outcome, Outcome::Matched);
    assert_eq!(fields[1].1, b"b\nc");
    assert_eq!(Some(fields), regex_fields(g, line));
}

/// Only a step that copies a wide set pays for its ranges, so 700 captures beside one still build.
#[test]
fn captures_beside_a_wide_set_build_strict() {
    let mut pattern = String::new();
    for i in 0..700 {
        write!(pattern, "(?<x{i}>)").unwrap();
    }
    pattern.push('[');
    pattern.extend((0x4e00..0x6e00_u32).step_by(2).filter_map(char::from_u32));
    pattern.push(']');
    let built = Grok::builder("grok:wide")
        .pattern(pattern)
        .strict(true)
        .build();
    assert!(built.is_ok(), "{:?}", built.err());
}

#[test]
fn oniguruma_anchors_are_line_anchors() {
    let g = &ONIG_BUILT[0];
    for (line, pri) in [
        (&b"<13>up"[..], Some("13")),
        (b"<13>up\n", Some("13")),
        (b"<13>up\r\n", Some("13")),
        (b"<13>up\r", Some("13")),
        (b"junk\n<14>up", Some("14")),
        (b"<13>up\n\n", Some("13")),
        (b"<13>up\r\r", None),
        (b"<13>up x", None),
    ] {
        let (outcome, fields) = g.native_outcome(line).unwrap();
        let got = (outcome == Outcome::Matched).then(|| fields[0].1.clone());
        assert_eq!(got.as_deref(), pri.map(str::as_bytes), "{line:?}");
        assert_eq!(
            got,
            regex_fields(g, line).map(|f| f[0].1.clone()),
            "{line:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// The rows whose fields can end where the next step starts.
    #[test]
    fn ambiguous_fields_agree_with_the_regex(
        which in 18..LOWERED.len(),
        body in prop::collection::vec(prop::sample::select(pieces()), 0..10),
    ) {
        agrees(&BUILT[which], body.concat().as_bytes())?;
    }
}

/// A field that shares characters with what follows decides its end from
/// the regex's own ends for it.
#[test]
fn an_ambiguous_field_takes_its_one_viable_end() {
    for (p, line, field) in [
        (
            "%{IP:ip}:%{INT:port}",
            &b"to 10.1.2.3:443 ok"[..],
            "10.1.2.3",
        ),
        (
            "^%{TIMESTAMP_ISO8601:t} %{WORD:w}",
            b"2026-11-26 10:00:00 INFO x",
            "2026-11-26 10:00:00",
        ),
        (
            "%{SYSLOGTIMESTAMP:ts} %{WORD:h}",
            b"Nov  6 08:01:02 host sshd",
            "Nov  6 08:01:02",
        ),
        (
            "%{IPORHOST:h}:%{POSINT:p}",
            b"example.com:443",
            "example.com",
        ),
    ] {
        let g = grok(p);
        let (outcome, fields) = g.native_outcome(line).unwrap();
        assert_eq!(outcome, Outcome::Matched, "{p}");
        assert_eq!(fields[0].1, field.as_bytes(), "{p}");
        assert_eq!(Some(fields), regex_fields(&g, line), "{p}");
    }
    let g = grok("%{IP:ip}:%{INT:port}");
    // `fe80` and `fe80:` aren't addresses, so `fe80::1` is the one end.
    let (outcome, fields) = g.native_outcome(b"fe80::1:443").unwrap();
    assert_eq!(outcome, Outcome::Matched);
    assert_eq!(Some(fields), regex_fields(&g, b"fe80::1:443"));
    // `\b` holds inside NUMBER's characters: the regex backs off to `12`.
    for (p, line) in [
        (r"%{NUMBER:n}\b", &b"12.5x"[..]),
        (r"%{NUMBER:n}$", b"12.5"),
    ] {
        let g = grok(p);
        let (outcome, fields) = g.native_outcome(line).unwrap();
        assert_ne!(outcome, Outcome::NoMatch, "{p}");
        if outcome == Outcome::Matched {
            assert_eq!(Some(fields), regex_fields(&g, line), "{p}");
        }
    }
    // `1::2` and `1::2:3` can each take the port: the regex decides.
    assert_eq!(
        g.native_outcome(b"1::2:3:4").map(|o| o.0),
        Some(Outcome::Unsure)
    );
}

/// Where a field has more than one end that could work, the steps take the one its scan gives
/// and have to give the regex's match from it. Every field runs, on lines its scan reads: whole,
/// cut at each byte and with text put in at each.
#[test]
fn a_field_with_several_ends_takes_the_one_the_regex_tries_first() {
    use crate::sub::field::field::tests::{KNOWN, drawn};
    use crate::sub::grok::field::{CHECKED, Field, Scan, WIDE_ZONE, WIDE_ZONE_CHECKED, every};
    let one_of = |set: &'static [Field], f: &Field| set.iter().any(|held| std::ptr::eq(held, f));
    // What follows starts with what most fields hold, or checks it.
    let rests = [
        "%{NOT_DIGIT}(?<rest>[^|]*)$",
        r"(?<next>[\w.:/+-])(?<rest>[^|]*)$",
        r"\b(?<rest>[^|]*)$",
        "(?<next>[0-9]+|[a-z.]+)[ ]",
    ];
    let mut lines: Vec<String> = KNOWN.iter().map(|row| row.1.to_owned()).collect();
    lines.extend(drawn(400));
    lines.extend(["1.2.3-rc.1+5 up", "10.20.30"].map(str::to_owned));
    let mut unused = Vec::new();
    for f in every() {
        let mut library = Library::default();
        library.add("NOT_DIGIT", "(?![0-9])");
        let both = one_of(&WIDE_ZONE_CHECKED, f);
        let read: Vec<&String> = lines
            .iter()
            .filter(|l| matches!((f.scan)(l.as_bytes(), 0), Scan::Match(end) if end > 0))
            .collect();
        let mut made = Vec::new();
        for line in read.iter().step_by(read.len().div_ceil(40).max(1)) {
            let Scan::Match(end) = (f.scan)(line.as_bytes(), 0) else {
                unreachable!("invariant: `read` holds the lines the scan matches");
            };
            for at in (0..=end + 1)
                .filter(|&at| line.is_char_boundary(at))
                .take(48)
            {
                let (head, tail) = line.split_at(at);
                made.push(head.to_owned());
                made.extend(
                    ["0", "5", ".", ":", "a", " ", "-"].map(|put| format!("{head}{put}{tail}")),
                );
            }
        }
        assert!(!made.is_empty(), "no line here holds a {}", f.name);
        let before = FIRST_ENDS.with(std::cell::Cell::get);
        for rest in rests {
            let g = Grok::builder("grok:first")
                .pattern(format!("^%{{{}:v}}{rest}", f.name))
                .library(library.clone())
                .validate(both || one_of(&CHECKED, f))
                .wide_ipv6_zone(both || one_of(&WIDE_ZONE, f))
                .build()
                .unwrap();
            assert_eq!(g.blocked(), [None], "{} then {rest}", f.name);
            for line in &made {
                if let Err(why) = agrees(&g, line.as_bytes()) {
                    panic!("{} then {rest}: {why}", f.name);
                }
            }
        }
        let used = FIRST_ENDS.with(std::cell::Cell::get) - before;
        if used == 0 {
            unused.push(f.name);
        }
    }
    // Each of these runs as a character run, or has one end from any start.
    let runs = [
        "GREEDYDATA",
        "NOTSPACE",
        "SPACE",
        "PORT",
        "USERNAME",
        "MONTHDAY",
    ];
    let one_end = [
        "POSINT",
        "NONNEGINT",
        "IPV4",
        "MAC",
        "UUID",
        "QUOTEDSTRING",
        "MINUTE",
        "SEMVER",
    ];
    unused.retain(|name| !runs.contains(name) && !one_end.contains(name));
    assert!(unused.is_empty(), "never from a first end: {unused:?}");
}

/// A pass of a straight loop is never gone back into, so a field in one with two ends is left
/// to the regex: `HOUR` tries `12` first here, and only `1` lets the rest match.
#[test]
fn a_field_with_several_ends_in_a_straight_loop_goes_to_the_regex() {
    let g = grok("^(?:a%{HOUR}%{MINUTE})+55x(?<rest>.*)$");
    let line = b"a12355x!";
    assert!(regex_fields(&g, line).is_some());
    assert_eq!(g.native_outcome(line).unwrap().0, Outcome::Unsure);
}

/// Under `(?i)` literals and classes fold as the regex folds them, and a
/// field whose regex isn't case-free runs as its definition's steps.
#[test]
fn folded_patterns_match_as_the_regex_does() {
    for (p, line) in [
        ("^(?i)%{MONTH:m} %{INT:d}", &b"JAN 5"[..]),
        ("^(?i)%{MONTH:m} %{INT:d}", b"jan 5"),
        ("(?i)user=%{WORD:u}", b"USER=bob"),
        ("(?i:err|warn) %{INT:n}", b"WaRn 3"),
        ("(?i)\u{e9}%{INT:n}", "\u{c9}7".as_bytes()),
        ("a(?i)b|c%{INT:n}", b"C5"),
        ("x%{INT:n}(?i)k", b"x1K"),
        ("%{DATA:a}(?s)%{DATA:b}x", b"p\nqx"),
    ] {
        let g = grok(p);
        let (outcome, fields) = g.native_outcome(line).unwrap();
        assert_eq!(outcome, Outcome::Matched, "{p} on {line:?}");
        assert_eq!(Some(fields), regex_fields(&g, line), "{p} on {line:?}");
    }
}

/// A flag starts where it's written and ends with its group.
#[test]
fn a_flag_covers_only_what_follows_it_in_its_group() {
    for (p, line) in [
        ("x%{INT:n}(?i)k", &b"X1k"[..]),
        ("(?:(?i)a)b", b"AB"),
        ("(?:(?i)a)[b]", b"AB"),
        ("%{DATA:a}(?s)%{DATA:b}x", b"p\nq\nx"),
    ] {
        let g = grok(p);
        assert_eq!(
            regex_fields(&g, line).is_none(),
            p != "%{DATA:a}(?s)%{DATA:b}x",
            "{p}"
        );
        let (outcome, fields) = g.native_outcome(line).unwrap();
        match outcome {
            Outcome::Matched => assert_eq!(Some(fields), regex_fields(&g, line), "{p}"),
            Outcome::NoMatch => assert_eq!(None, regex_fields(&g, line), "{p}"),
            Outcome::Unsure => {}
        }
    }
}

/// Every library definition that lowers agrees with its regex on lines
/// drawn from that regex, and on the same lines prefixed, suffixed and cut
/// in half. Assertions are dropped from the regex the lines are drawn from,
/// since the generator can't read them.
#[test]
fn every_lowered_definition_agrees_on_lines_drawn_from_its_regex() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let lib = Library::default();
    let mut names: Vec<&str> = lib.names().collect();
    names.sort_unstable();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    let mut matched = 0;
    for dialect in [Dialect::Rust, Dialect::Oniguruma] {
        for name in &names {
            let p = format!("%{{{name}}}");
            let Ok(g) = Grok::builder("grok:d").pattern(&p).dialect(dialect).build() else {
                continue;
            };
            if g.blocked()[0].is_some() {
                continue;
            }
            let shape = expand_linear(&p, &lib, dialect)
                .unwrap()
                .regex
                .replace("(?m)", "")
                .replace("\\b", "")
                .replace(['^', '$'], "");
            let Ok(lines) = proptest::string::string_regex(&shape) else {
                continue;
            };
            for _ in 0..3 {
                let line = lines.new_tree(&mut runner).unwrap().current();
                let half: String = line.chars().take(line.chars().count() / 2).collect();
                for input in [format!("x {line}"), format!("{line} y"), half, line] {
                    let (outcome, fields) = g.native_outcome(input.as_bytes()).unwrap();
                    let regex = regex_fields(&g, input.as_bytes());
                    assert_eq!(
                        parse_fields(&g, input.as_bytes()),
                        regex,
                        "{p} parses {input:?}"
                    );
                    match outcome {
                        Outcome::Matched => {
                            matched += 1;
                            assert_eq!(Some(fields), regex, "{p} on {input:?}");
                        }
                        Outcome::NoMatch => assert_eq!(None, regex, "{p} on {input:?}"),
                        Outcome::Unsure => {}
                    }
                }
            }
        }
    }
    assert!(matched > 1_000, "only {matched} lines matched natively");
}

/// A pattern built from a date format lowers, and its steps agree with the
/// regex on lines drawn from it, alone, mid-line and cut short.
#[test]
fn every_date_format_lowers_and_agrees_with_the_regex() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[11; 32]),
    );
    let mut matched = 0;
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%d/%b/%Y:%H:%M:%S %z",
        "%b %e %H:%M:%S",
        "%a, %d %b %Y %T %z",
        "%Y%m%d%H%M%S",
        "%m/%d/%y %I:%M:%S %p",
        "%s.%f",
        "%C%y-%j",
        "%Y-%m-%dT%H:%M%:::z",
    ] {
        for p in [
            format!("%{{:ts:date({format})}}"),
            format!("^%{{:ts:date({format})}} %{{WORD:w}}"),
        ] {
            let g = grok(&p);
            assert!(g.blocked()[0].is_none(), "{p}: {}", g.explain());
            let lines =
                proptest::string::string_regex(&super::date_pattern(format).unwrap()).unwrap();
            for _ in 0..40 {
                let line = format!("{} ok", lines.new_tree(&mut runner).unwrap().current());
                let half: String = line.chars().take(line.chars().count() / 2).collect();
                for input in [format!("x {line}"), half, line] {
                    let (outcome, fields) = g.native_outcome(input.as_bytes()).unwrap();
                    let regex = regex_fields(&g, input.as_bytes());
                    assert_eq!(
                        parse_fields(&g, input.as_bytes()),
                        regex,
                        "{p} parses {input:?}"
                    );
                    match outcome {
                        Outcome::Matched => {
                            matched += 1;
                            assert_eq!(Some(fields), regex, "{p} on {input:?}");
                        }
                        Outcome::NoMatch => assert_eq!(None, regex, "{p} on {input:?}"),
                        Outcome::Unsure => {}
                    }
                }
            }
        }
    }
    assert!(matched > 500, "only {matched} lines matched natively");
}

/// Most inputs are decided natively: the regex is the exception.
#[test]
fn the_regex_decides_few_inputs() {
    let lines: [&[u8]; 16] = [
        b"10.1.2.3:443",
        b"GET /a HTTP/1.1",
        b"host sshd[12]: msg",
        b"user=bob ip=::1",
        b"12 word  ",
        b"[26/Nov/2026:11:22:33 +1100] \"q\"",
        br#"10.0.0.1 - frank [26/Nov/2026:11:22:33 +1100] "GET /a HTTP/1.0" 200 2326"#,
        b"a 1 -",
        b"abc=12",
        b"user=bob id=123x",
        b"key  value",
        b"key\tvalue",
        b"1,22,x",
        b"go a bc",
        b"xabay",
        b"1,22,x",
    ];
    for (p, line) in LOWERED
        .iter()
        .filter(|p| **p != "^%{DATA:a} %{WORD:b}$")
        .zip(lines)
    {
        let g = grok(p);
        assert_eq!(
            g.native_outcome(line).map(|o| o.0),
            Some(Outcome::Matched),
            "{p}"
        );
    }
}

#[test]
fn strict_refuses_a_pattern_on_the_regex_and_explain_says_why() {
    let refused = Grok::builder("grok:s")
        .pattern("(?x)%{INT:n}")
        .strict(true)
        .build();
    assert!(matches!(
        refused,
        Err(GrokBuildError::NotNative {
            index: 0,
            reason: "regex syntax outside a reference",
            ..
        })
    ));
    assert!(
        Grok::builder("grok:s")
            .pattern("%{IPV4:ip}:%{POSINT:p}")
            .strict(true)
            .build()
            .is_ok()
    );
    let g = Grok::builder("grok:e")
        .pattern("%{IPV4:ip}")
        .pattern("(?x)%{INT:n}")
        .build()
        .unwrap();
    let text = g.explain();
    assert!(text.starts_with("0: native steps"), "{text}");
    assert!(
        text.contains("1: regex: regex syntax outside a reference"),
        "{text}"
    );
    let g = grok("(?x)%{INT:n}");
    assert!(
        g.explain()
            .starts_with("0: regex: regex syntax outside a reference. Write the class"),
        "{}",
        g.explain()
    );
    // Prices come from the x86_64 table, and every other target has none.
    let text = grok("%{IPV4:ip}").explain();
    if cfg!(target_arch = "x86_64") {
        assert!(
            text.starts_with("0: native steps, tier Field, about "),
            "{text}"
        );
    } else {
        assert!(
            text.starts_with("0: native steps") && !text.contains("about"),
            "{text}"
        );
    }
}

/// Escapes the regex reads differently, bytes that aren't UTF-8, and lines
/// that cost the steps far more than the regex.
#[test]
fn the_steps_never_read_a_pattern_or_a_line_differently_from_the_regex() {
    for p in ["\\<%{WORD:a}\\>", "%{POSINT:n}\\>"] {
        assert_eq!(
            grok(p).blocked(),
            [Some("an escape that isn't a literal")],
            "{p}"
        );
    }
    // A literal written as its code says so, for the message a developer reads.
    assert_eq!(
        grok("\\x73%{INT:n}").blocked(),
        [Some("a character written as its code")]
    );
    assert_eq!(grok("\\[%{INT:n}\\]").blocked(), [None]);
    let rows: [(&str, &[u8]); 6] = [
        ("%{QS:q}", b"\"\xFF\""),
        ("%{IPV4:ip}:%{POSINT:port}", b"\xE4\xB8\xAD\x8010.1.2.3:443"),
        ("%{POSINT:n}:", b"\xC3\xA9\x8012:"),
        ("%{HOSTNAME:h}!", b"\xC3\xA9\x80foo!"),
        ("%{WINPATH:p}", b"C:\\a\xFFb"),
        ("^(?:%{NONNEGINT})?", b"\xBF"),
    ];
    for (p, input) in rows {
        let g = grok(p);
        let mut out = Fields::new();
        let parsed = g.parse(input, &mut out).unwrap();
        let native: Option<Vec<(String, Vec<u8>)>> = (parsed != Parsed::NoMatch).then(|| {
            out.iter()
                .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
                .collect()
        });
        assert_eq!(native, regex_fields(&g, input), "{p} on {input:?}");
    }
    assert_eq!(
        grok("[a-z]{1,40}%{INT:n}").blocked(),
        [Some("an unanchored pattern that starts with a run")]
    );
}

/// The budget charges bytes scanned, so native work grows with the line,
/// not its square.
#[test]
fn a_long_line_costs_the_steps_in_proportion_to_its_length() {
    costs_grow_with_the_line();
}

/// A line 32 times longer gets the same outcome and spends at most 40 times
/// the budget units: a run that rescans the line from each start, at 1024
/// times, would run out of budget on the long line and change its outcome. The
/// elapsed time is held only to 256 times, so a quadratic step the budget
/// doesn't charge still fails while a busy shared runner doesn't: short and
/// long runs alternate, so a slow spell slows both.
fn costs_grow_with_the_line() {
    let (short, long) = (vec![b'a'; 1_000], vec![b'a'; 32_000]);
    for p in [
        "%{MAC:m}",
        "%{DATA:a}%{WORD:b}",
        "%{GREEDYDATA:a} x%{INT:n}",
    ] {
        let g = grok(p);
        let (outcome, few, _) = g.native_units(&short).unwrap();
        let (long_outcome, many, _) = g.native_units(&long).unwrap();
        assert_eq!(long_outcome, outcome, "{p}: the long line's outcome");
        assert!(
            many < few * 40,
            "{p}: 32x the line spent {many} units against {few}"
        );
        let time = |line: &[u8]| {
            let t = std::time::Instant::now();
            g.native_outcome(line);
            t.elapsed()
        };
        time(&short);
        time(&long);
        let (mut fast, mut slow) = (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..5 {
            fast = fast.min(time(&short));
            slow = slow.min(time(&long));
        }
        assert!(
            slow < fast * 256,
            "{p}: 32x the line took {slow:?} against {fast:?}"
        );
    }
}

/// Anchored lists run natively pattern by pattern, so `parse` is held to
/// the regex's earliest-start, first-listed answer end to end.
static LISTS: std::sync::LazyLock<Vec<Grok>> = std::sync::LazyLock::new(|| {
    [
        &["^%{IPV4:ip} %{WORD:w}", "^%{WORD:w} %{INT:n}"][..],
        &["^%{INT:n}", "^%{WORD:w}", "^%{DATA:d}x"],
        &[
            "^%{IPORHOST:h} %{DATA:p}: %{GREEDYDATA:m}",
            "^%{IPV4:ip}:%{POSINT:port}",
        ],
    ]
    .iter()
    .map(|ps| {
        ps.iter()
            .fold(Grok::builder("grok:l"), |b, p| b.pattern(*p))
            .build()
            .unwrap()
    })
    .collect()
});

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn an_anchored_list_parses_as_the_regex_does(
        which in 0..3_usize,
        body in prop::collection::vec(prop::sample::select(pieces()), 0..8),
    ) {
        let g = &LISTS[which];
        prop_assert_eq!(g.tier(), crate::sub::grok::tier::Tier::Field);
        let input = body.concat();
        let mut out = Fields::new();
        let parsed = g.parse(input.as_bytes(), &mut out).unwrap();
        let native: Option<Vec<(String, Vec<u8>)>> = (parsed != Parsed::NoMatch).then(|| {
            out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec())).collect()
        });
        prop_assert_eq!(native, regex_fields(g, input.as_bytes()), "{:?}", input);
    }
}

#[test]
fn a_line_without_the_leading_literals_is_no_match_on_one_scan() {
    let g = grok("user=%{USERNAME:u} ip=%{IP:ip}");
    let mut out = Fields::new();
    assert_eq!(g.parse(b"nothing here", &mut out).unwrap(), Parsed::NoMatch);
    assert_eq!(regex_fields(&g, b"nothing here"), None);
    assert_eq!(
        g.parse(b"x user=bob ip=::1", &mut out).unwrap(),
        Parsed::Done
    );
}

#[test]
fn an_absent_optional_tail_is_decided_natively() {
    for (p, line) in [
        ("%{WORD:a}(?: %{INT:n})?", &b"foo"[..]),
        ("%{IPV4:ip}(?::%{POSINT:port})?", b"10.1.2.3"),
        ("%{NUMBER:n}(?:ms)?", b"12"),
    ] {
        let g = grok(p);
        let (outcome, fields) = g.native_outcome(line).unwrap();
        assert_eq!(outcome, Outcome::Matched, "{p}");
        assert_eq!(Some(fields), regex_fields(&g, line), "{p}");
    }
}

/// The share of the bundled library that lowers, and what blocks the rest.
/// Run with `--run-ignored only` to print it.
#[test]
#[ignore = "a report, not a check"]
fn by_hand_report_the_library_lowering_share() {
    let lib = Library::default();
    let mut names: Vec<&str> = lib.names().collect();
    names.sort_unstable();
    let mut blockers = std::collections::BTreeMap::<&str, usize>::new();
    let mut lowered = 0;
    for name in &names {
        match Grok::builder("grok:r")
            .pattern(format!("%{{{name}}}"))
            .build()
        {
            Ok(g) => match g.blocked()[0] {
                None => {
                    lowered += 1;
                }
                Some(why) => {
                    *blockers.entry(why).or_default() += 1;
                }
            },
            Err(_) => {
                *blockers
                    .entry("does not build on the linear engine")
                    .or_default() += 1;
            }
        }
    }
    eprintln!("REPORT lowered {lowered} of {}", names.len());
    for (why, n) in blockers {
        eprintln!("REPORT {n:4} {why}");
    }
}

#[test]
fn a_definition_with_groups_lowers_and_captures_as_the_regex_does() {
    let mut lib = Library::default();
    lib.add("PAIR", "(?<key>[a-z]+)=([0-9]+)(?: (?<unit>ms|s))?");
    let g = Grok::builder("grok:g")
        .library(lib)
        .pattern("^%{PAIR}$")
        .build()
        .unwrap();
    assert_eq!(g.blocked(), [None]);
    for line in [&b"lat=12 ms"[..], b"lat=12", b"lat=x", b"lat=12 h"] {
        let native = g.native_outcome(line).unwrap();
        let regex = regex_fields(&g, line);
        match native.0 {
            Outcome::Matched => assert_eq!(Some(native.1), regex, "{line:?}"),
            Outcome::NoMatch => assert_eq!(regex, None, "{line:?}"),
            Outcome::Unsure => {}
        }
    }
    assert_eq!(
        g.native_outcome(b"lat=12 ms").map(|o| o.1),
        Some(vec![
            ("key".into(), b"lat".to_vec()),
            ("unit".into(), b"ms".to_vec())
        ])
    );
}

#[test]
fn an_optional_reference_is_tried_then_skipped() {
    let g = grok("^%{INT:n}?:%{WORD:w}$");
    assert_eq!(g.blocked(), [None]);
    for line in [&b"12:ab"[..], b":ab", b"12ab", b"x:ab"] {
        let (outcome, fields) = g.native_outcome(line).unwrap();
        match outcome {
            Outcome::Matched => assert_eq!(Some(fields), regex_fields(&g, line), "{line:?}"),
            Outcome::NoMatch => assert_eq!(regex_fields(&g, line), None, "{line:?}"),
            Outcome::Unsure => {}
        }
    }
    assert_eq!(
        g.native_outcome(b":ab").map(|o| o.0),
        Some(Outcome::Matched)
    );
    assert_eq!(g.native_outcome(b"12:ab").map(|o| o.1.len()), Some(2));
}

#[test]
fn a_greedy_loop_takes_the_most_iterations_first() {
    let g = grok("^(?:[0-9]+,)*%{GREEDYDATA:rest}");
    assert_eq!(
        g.native_outcome(b"1,22,x"),
        Some((Outcome::Matched, vec![("rest".into(), b"x".to_vec())]))
    );
    let lazy = grok("^(?:[0-9]+,)*?%{GREEDYDATA:rest}");
    assert_eq!(
        lazy.native_outcome(b"1,22,x").map(|o| o.1),
        Some(regex_fields(&lazy, b"1,22,x").unwrap())
    );
}

/// The literals a pattern needs, in its order, and what it ends with: through
/// groups and repeats of one or more, and not past a choice, an optional part, a
/// class or a case-folded literal.
#[test]
fn a_pattern_needs_its_literals_in_order_and_its_suffix() {
    use super::needs::Needs;
    let holds = |regex: &str, line: &[u8]| Needs::new(regex).unwrap().holds(line);
    // Two literals of two bytes or more, in order.
    assert!(holds("ab[0-9]+cd", b"x ab12 cd"));
    assert!(!holds("ab[0-9]+cd", b"x cd12 ab"), "out of order");
    assert!(!holds("ab[0-9]+cd", b"x ab12 c"), "the second is missing");
    // Through a group and a repeat of one or more.
    assert!(holds("(ab)+cd", b"abab cd"));
    assert!(!holds("(ab)+cd", b"cd"));
    // Not past a choice or an optional part: `zz` isn't required.
    assert!(holds("ab(?:zz|yy)cd", b"ab cd"));
    assert!(holds("ab(?:zz)?cd", b"ab cd"));
    assert!(holds("ab(?:zz)*cd", b"abcd"));
    // A case-folded literal is a class, so it is no need, and a pattern whose
    // only literals are one byte has no chain.
    assert!(Needs::new("(?i)ab[0-9]+cd").is_none());
    assert!(Needs::new("a[0-9]b").is_none());
    // The suffix.
    let ends = Needs::new("[0-9]+xyz$").unwrap();
    assert!(ends.holds(b"12xyz") && !ends.holds(b"12xyz "));
    assert!(ends.rejects(b"12xyz "), "a missing suffix rejects at once");
    // An end look that isn't the end of the input is no suffix.
    let line_end = Needs::new("(?m)[0-9]+xyz$").unwrap();
    assert!(line_end.holds(b"12xyz "));
}

/// The `vs_crates` rules turn their misses away on the chain: the access rule
/// the common log format, which holds `] "` and ends where the combined format
/// goes on, and the firewall and key=value rules every other product's line.
#[test]
fn the_chain_turns_away_the_lines_of_other_formats() {
    use crate::sub::grok::shared_tests::corpus::{file_bytes, lines};
    let rows: [(&str, &str, &str, bool); 6] = [
        (
            "%{COMBINEDAPACHELOG}",
            "own-httpd",
            "access-common.log",
            true,
        ),
        ("%{COMBINEDAPACHELOG}", "own-nginx", "access.json", true),
        (
            "%{CISCOFW106023}",
            "logtriage",
            "samples/fortigate/benign/fortigate_normal.log",
            true,
        ),
        ("%{CISCOFW106023}", "own-nginx", "access.json", true),
        (
            r#"srcip=%{IP:srcip} srcport=%{INT:srcport} dstip=%{IP:dstip} dstport=%{INT:dstport} proto=%{INT:proto} action="%{WORD:action}""#,
            "logtriage",
            "samples/cisco-asa/benign/cisco_asa_normal.log",
            true,
        ),
        ("%{COMBINEDAPACHELOG}", "own-httpd", "access.log", false),
    ];
    for (pattern, source, path, all_rejected) in rows {
        let g = grok(pattern);
        let needs = g.needs().expect("the pattern has a chain");
        let bytes = file_bytes(source, path);
        let (mut total, mut held) = (0, 0);
        for (_, line) in lines(&bytes) {
            total += 1;
            let holds = needs.holds(line);
            held += usize::from(holds);
            // What the regex takes, the chain holds.
            if regex_fields(&g, line).is_some() {
                assert!(holds, "{pattern} on {:?}", String::from_utf8_lossy(line));
            }
        }
        assert!(total > 0, "{path} has no lines");
        if all_rejected {
            assert_eq!(
                held, 0,
                "{pattern}: {held} of {total} lines of {path} hold the chain"
            );
        } else {
            assert!(held > 0, "{pattern}: no line of {path} holds the chain");
        }
    }
}

/// The chain is skipped once it stops turning lines away, and back on within a
/// probe interval of the first line it rejects again.
#[test]
fn the_chain_is_off_while_it_rejects_nothing_and_back_when_it_does() {
    use crate::sub::grok::shared_tests::corpus::{file_bytes, lines};
    let g = grok("%{COMBINEDAPACHELOG}");
    let needs = g.needs().unwrap();
    let hits = file_bytes("own-httpd", "access.log");
    let hits: Vec<&[u8]> = lines(&hits)
        .map(|(_, l)| l)
        .filter(|l| regex_fields(&g, l).is_some())
        .collect();
    assert!(hits.len() >= 2, "the file has hit lines");
    // 32 passes take the score from its bound to zero.
    for line in hits.iter().cycle().take(32) {
        assert!(!needs.rejects(line));
    }
    assert!(needs.off(), "off after 32 lines that held every literal");
    // Off, a rejected line goes through to the engines until a probe runs.
    let common = file_bytes("own-httpd", "access-common.log");
    let common: Vec<&[u8]> = lines(&common).map(|(_, l)| l).collect();
    let mut first_rejected = None;
    for (i, line) in common.iter().cycle().take(64).enumerate() {
        if needs.rejects(line) {
            first_rejected = Some(i);
            break;
        }
    }
    let first = first_rejected.expect("a probe runs inside 64 lines");
    assert!(first < 32, "back on within 32 lines, not {first}");
    assert!(!needs.off(), "a rejecting probe turns the chain back on");
    assert!(needs.rejects(common[0]));
}

/// Each pattern probes its own chain: with two switched off and their lines
/// alternating, the one whose lines turn selective again gets its chain back,
/// and the other, whose lines never do, stays off.
#[test]
fn two_parsers_with_the_chain_off_probe_on_their_own_lines() {
    use super::needs::Needs;
    let (a, b) = (
        Needs::new("ab[0-9]+cd").unwrap(),
        Needs::new("ab[0-9]+cd").unwrap(),
    );
    for needs in [&a, &b] {
        for _ in 0..32 {
            assert!(!needs.rejects(b"x ab12 cd"));
        }
        assert!(needs.off());
    }
    // `a` sees lines that lack the literals, `b` lines that hold them.
    for _ in 0..32 {
        a.rejects(b"cd ab");
        assert!(!b.rejects(b"x ab12 cd"));
    }
    assert!(
        !a.off(),
        "a's 32nd line probed and turned the chain back on"
    );
    assert!(
        b.off(),
        "b's lines held every literal, so its chain stays off"
    );
}

/// Lowering charges the pattern's own text and every reference, whatever the
/// reference becomes, before it builds a step: a bare reference chain, DATA
/// and a recognised field each leave the regex a pattern past the limits.
#[test]
fn lowering_charges_every_path_before_it_builds_steps() {
    use super::plan::Plan;
    let mut lib = Library::default();
    for i in 0..5 {
        lib.add(format!("CHAIN{i}"), format!("%{{CHAIN{}}}", i + 1));
    }
    lib.add("CHAIN5", "%{IPV4}");
    let refs = super::plan::MAX_REFERENCES + 1;
    let rows: [(&str, String); 5] = [
        ("the pattern's own text", "a".repeat(MAX_EXPANDED + 1)),
        (
            "a bare reference chain",
            format!("^{}", "%{CHAIN0}".repeat(refs / 3)),
        ),
        ("DATA", format!("^{}", "%{DATA}".repeat(refs))),
        ("a recognised field", format!("^{}", "%{IPV4}".repeat(refs))),
        ("a captured field", format!("^{}", "%{WORD:w}".repeat(refs))),
    ];
    for (path, pattern) in rows {
        let lowered = Plan::lower(&pattern, &lib, Dialect::Rust, Span::Part);
        assert!(lowered.is_err(), "{path} lowered");
    }
}

/// Nested loops are settled in work that grows with their depth, not with
/// two to its power.
#[test]
fn twenty_nested_loops_build_in_bounded_work() {
    use super::plan::Plan;
    let depth: u8 = 24;
    let mut pattern = String::from("x");
    for level in 0..depth {
        pattern = format!("(?:{}{pattern})+", char::from(b'a' + level % 20));
    }
    let lib = Library::default();
    let start = std::time::Instant::now();
    let _ = Plan::lower(&format!("^{pattern}$"), &lib, Dialect::Rust, Span::Part);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "{depth} nested loops took {:?}",
        start.elapsed()
    );
}

/// The counts `Grok::cost` prices a plan by, on the patterns the cost table
/// measures them with.
#[test]
fn a_plan_counts_what_its_hit_runs() {
    use super::plan::{Plan, Tail};
    let lib = Library::default();
    let terms = |p: &str| {
        Plan::lower(p, &lib, Dialect::Rust, Span::Part)
            .unwrap()
            .terms()
    };
    let base = terms("^l");
    let steps = terms(&format!("^{}", "[a-z]-".repeat(16)));
    assert_eq!(base.steps, 1, "{base:?}");
    assert_eq!(steps.steps - base.steps, 31, "{base:?} {steps:?}");
    let nested = r"^(?:(?:(?:ab){10000000}){10000000}){10000000}";
    assert_eq!(
        terms(nested).steps,
        usize::MAX,
        "a count that stops at the top"
    );
    assert_eq!(terms("^%{TIMESTAMP_ISO8601:t} ").settled, 1);
    assert_eq!(terms("^%{TIMESTAMP_ISO8601:t}[|]").settled, 0);
    assert_eq!(terms("^[a-z ]+$").tail, Some(Tail::Class));
    assert_eq!(terms("^.*$").tail, Some(Tail::Line), "a line run is memchr");
    assert_eq!(
        terms("^%{WORD:w} [FP]$").tail,
        Some(Tail::Field("WORD")),
        "a bounded run isn't a tail"
    );
    for p in [
        "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$",
        "^%{COMBINEDAPACHELOG}$",
        "^%{WORD:k}=%{INT:v} %{NOTSPACE:rest}$",
    ] {
        println!("{p}: {:?}", terms(p));
    }
}

/// Each stock format runs its generated code first, and parses lines drawn
/// from its regex as the regex does, whole, mid-line and cut short.
#[test]
fn every_stock_format_runs_compiled_code_that_agrees_with_the_regex() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let lib = Library::default();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[13; 32]),
    );
    assert!(
        super::stock::STOCK.len() > 100,
        "{}",
        super::stock::STOCK.len()
    );
    for &(pattern, _) in super::stock::STOCK {
        let g = grok(pattern);
        assert!(
            g.explain()
                .starts_with("0: compiled code, then native steps"),
            "{}",
            g.explain()
        );
        let shape = expand_linear(pattern, &lib, Dialect::Rust)
            .unwrap()
            .regex
            .replace("\\b", "")
            .replace(['^', '$'], "");
        let Ok(lines) = proptest::string::string_regex(&shape) else {
            continue;
        };
        for _ in 0..3 {
            let line = lines.new_tree(&mut runner).unwrap().current();
            let half: String = line.chars().take(line.chars().count() / 2).collect();
            // A byte no UTF-8 holds, set at three points of the line: a try
            // the code skips must still leave the far mark past what it read.
            let damaged = (1..4).map(|k| {
                let mut bytes = line.clone().into_bytes();
                let at = bytes.len() * k / 4;
                if let Some(b) = bytes.get_mut(at) {
                    *b = 0xFF;
                }
                bytes
            });
            for input in damaged {
                assert_eq!(
                    parse_fields(&g, &input),
                    regex_fields(&g, &input),
                    "{pattern} on {input:?}"
                );
            }
            for input in [format!("{line} y"), half, line] {
                assert_eq!(
                    parse_fields(&g, input.as_bytes()),
                    regex_fields(&g, input.as_bytes()),
                    "{pattern} on {input:?}"
                );
            }
        }
    }
}

/// A list's regex path takes each match's captures from that pattern's own
/// regex. They are the combined regex's captures, on lines drawn from each
/// pattern, whole, after a prefix and cut short.
#[test]
fn a_list_captures_as_the_combined_regex_does() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    use regex_automata::meta::Regex;
    let lib = Library::default();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[17; 32]),
    );
    for list in [
        &["%{IPV4:ip} %{WORD:w}", "%{WORD:w} %{INT:n}"][..],
        &["%{INT:n}x", "%{WORD:w}", "%{DATA:d}x"],
        &[
            "%{IPORHOST:h} %{DATA:p}: %{GREEDYDATA:m}",
            "%{IPV4:ip}:%{POSINT:port}",
        ],
    ] {
        let g = list
            .iter()
            .fold(Grok::builder("grok:l"), |b, p| b.pattern(*p))
            .build()
            .unwrap();
        let expanded: Vec<_> = list
            .iter()
            .map(|p| expand_linear(p, &lib, Dialect::Rust).unwrap())
            .collect();
        let combined = Regex::new_many(
            &expanded
                .iter()
                .map(|e| e.regex.as_str())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let combined_answer = |input: &[u8]| {
            let mut caps = combined.create_captures();
            combined.search_captures(&regex_automata::Input::new(input), &mut caps);
            let pid = caps.pattern()?;
            let names: Vec<Option<std::sync::Arc<str>>> = combined
                .group_info()
                .pattern_names(pid)
                .map(|n| n.map(Into::into))
                .collect();
            Some(
                names
                    .iter()
                    .enumerate()
                    .filter_map(|(i, name)| {
                        let k: usize = name.as_ref()?.strip_prefix('g')?.parse().ok()?;
                        let span = caps.get_group(i)?;
                        Some((
                            expanded[pid.as_usize()].captures[k].field.clone(),
                            input[span.range()].to_vec(),
                        ))
                    })
                    .collect::<Vec<_>>(),
            )
        };
        for e in &expanded {
            let lines = proptest::string::string_regex(&e.regex.replace("\\b", "")).unwrap();
            for _ in 0..40 {
                let line = lines.new_tree(&mut runner).unwrap().current();
                let half: String = line.chars().take(line.chars().count() / 2).collect();
                for input in [format!("x {line}"), half, line] {
                    assert_eq!(
                        regex_fields(&g, input.as_bytes()),
                        combined_answer(input.as_bytes()),
                        "{list:?} on {input:?}"
                    );
                }
            }
        }
    }
}

/// A first try's budget covers the lines it is for: each stock definition's
/// own lines, matched from the start, against what the budget allows.
#[test]
fn a_first_try_budget_covers_matching_lines() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let lib = Library::default();
    let mut names: Vec<&str> = lib.names().collect();
    names.sort_unstable();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    let (mut lines, mut over) = (0_usize, Vec::new());
    for name in &names {
        let p = format!("^%{{{name}}}");
        let Ok(g) = Grok::builder("grok:d").pattern(&p).build() else {
            continue;
        };
        if g.blocked()[0].is_some() {
            continue;
        }
        let shape = expand_linear(&p, &lib, Dialect::Rust)
            .unwrap()
            .regex
            .replace("(?m)", "")
            .replace("\\b", "")
            .replace(['^', '$'], "");
        let Ok(drawn) = proptest::string::string_regex(&shape) else {
            continue;
        };
        for _ in 0..8 {
            let line = drawn.new_tree(&mut runner).unwrap().current();
            for input in [format!("{line} y"), line] {
                let (outcome, spent, budget) = g.first_try_units(input.as_bytes()).unwrap();
                if outcome == Outcome::Matched {
                    lines += 1;
                    if spent > budget {
                        over.push(*name);
                    }
                }
            }
        }
    }
    assert!(lines > 3_000, "only {lines} lines matched");
    // The lines over loop a step a character or repeat a group of fields:
    // 7 definitions on this seed, 11 at most on any other.
    over.dedup();
    assert!(
        over.len() <= 12,
        "a first try's budget is short for {} definitions: {over:?}",
        over.len()
    );
}

const RETRIES: &str = "^%{DATA:a} %{DATA:b} %{DATA:c} %{INT:n}$";

/// Words and spaces: every space is an end the steps must try.
fn words(bytes: usize) -> String {
    "x ".repeat(bytes / 2)
}

/// Each budget, by what the steps make of a line under it.
#[test]
fn the_budgets_take_the_lines_they_are_for() {
    use super::plan::{First, Located};
    let matched = |first_fits| Located {
        outcome: Outcome::Matched,
        first_fits,
    };
    let g = grok(RETRIES);
    assert_eq!(
        g.first_and_located(b"alpha beta gamma 42").unwrap(),
        (First::Matched, matched(true))
    );
    // An end to try at every space: past a first try, inside a located run.
    for bytes in [256, 1024, 4096] {
        let long_hit = format!("{}5", words(bytes));
        assert_eq!(
            g.first_and_located(long_hit.as_bytes()).unwrap(),
            (First::Spent, matched(false)),
            "{bytes} bytes"
        );
        let miss = words(bytes);
        assert_eq!(
            g.first_and_located(miss.as_bytes()).unwrap().0,
            First::Spent
        );
    }
    // A plain miss decides inside a first try and is not the budget's doing.
    assert_eq!(g.first_and_located(b"alpha").unwrap().0, First::Missed);
    // A short line under a long plan: both budgets have the plan's steps in them.
    let fields: Vec<String> = (0..24).map(|i| format!("%{{INT:n{i}}}")).collect();
    let long_plan = grok(&format!("^{}$", fields.join("-")));
    let line: Vec<String> = (0..24).map(|i| i.to_string()).collect();
    assert_eq!(
        long_plan
            .first_and_located(line.join("-").as_bytes())
            .unwrap(),
        (First::Matched, matched(true))
    );
    // The second branch takes any line, and the first spends both budgets.
    let second = grok("^(?:%{DATA:a} %{DATA:b} %{DATA:c} %{INT:n}|%{GREEDYDATA:rest})$");
    let (first, located) = second.first_and_located(words(1024).as_bytes()).unwrap();
    assert_eq!((first, located.outcome), (First::Spent, Outcome::Unsure));
}

#[test]
fn two_first_tries_that_run_out_turn_the_first_try_off() {
    let g = grok(RETRIES);
    let miss = words(1024);
    assert_eq!(parse_fields(&g, b"alpha beta gamma 42").unwrap().len(), 4);
    assert!(g.tries_first());
    assert_eq!(parse_fields(&g, miss.as_bytes()), None);
    assert!(g.tries_first(), "one line that ran out leaves it on");
    assert_eq!(parse_fields(&g, miss.as_bytes()), None);
    assert!(!g.tries_first());
}

#[test]
fn a_line_past_a_first_trys_budget_does_not_turn_it_back_on() {
    let g = grok(RETRIES);
    let miss = words(1024);
    let long_hit = format!("{}5", words(1024));
    for _ in 0..2 {
        assert_eq!(parse_fields(&g, miss.as_bytes()), None);
    }
    assert!(!g.tries_first());
    // The steps match it from the start, and spend more than a first try may.
    for _ in 0..40 {
        assert_eq!(
            parse_fields(&g, long_hit.as_bytes()),
            regex_fields(&g, long_hit.as_bytes())
        );
    }
    assert!(!g.tries_first());
    for _ in 0..20 {
        parse_fields(&g, b"alpha beta gamma 42");
    }
    assert!(g.tries_first(), "lines a first try wins turn it back on");
}

#[test]
fn a_first_try_that_runs_out_on_a_matching_line_gives_the_regexs_fields() {
    let long_hit = format!("{}5", words(1024));
    let g = grok(RETRIES);
    assert!(g.tries_first());
    assert_eq!(
        parse_fields(&g, long_hit.as_bytes()),
        regex_fields(&g, long_hit.as_bytes())
    );
    // The second branch takes any line, once the steps give up on the first.
    let second = grok("^(?:%{DATA:a} %{DATA:b} %{DATA:c} %{INT:n}|%{GREEDYDATA:rest})$");
    let line = words(1024);
    for _ in 0..3 {
        let fields = parse_fields(&second, line.as_bytes());
        assert_eq!(fields, regex_fields(&second, line.as_bytes()));
        assert_eq!(fields.unwrap()[0].0, "rest");
    }
}

/// A stock parser fed lines its compiled code can't settle, which the regex
/// matches, turns its first try off and keeps it off: each such line would
/// pay the code and then the DFA. Lines the code settles bring it back.
#[test]
fn a_stock_parser_on_lines_its_code_cant_settle_stops_trying_first() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let lib = Library::default();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    // A stock pattern, a line its code can't settle that the regex matches,
    // and a line its code settles.
    let mut case = None;
    'patterns: for (p, _) in super::stock::STOCK {
        let g = grok(p);
        let shape = expand_linear(p, &lib, Dialect::Rust)
            .unwrap()
            .regex
            .replace(['^', '$'], "");
        let Ok(drawn) = proptest::string::string_regex(&shape) else {
            continue;
        };
        let (mut open, mut settled) = (None, None);
        for _ in 0..64 {
            let line = drawn.new_tree(&mut runner).unwrap().current();
            if regex_fields(&g, line.as_bytes()).is_none() {
                continue;
            }
            match g.stock_says(line.as_bytes()) {
                Some(None) => open = open.or(Some(line)),
                Some(Some(Parsed::Done)) if line.is_ascii() => settled = settled.or(Some(line)),
                _ => {}
            }
            if let (Some(o), Some(s)) = (&open, &settled) {
                case = Some((*p, o.clone(), s.clone()));
                break 'patterns;
            }
        }
    }
    let (p, open, settled) = case.expect("a line some stock code can't settle");
    let g = grok(p);
    assert!(g.tries_first());
    for _ in 0..64 {
        assert_eq!(
            parse_fields(&g, open.as_bytes()),
            regex_fields(&g, open.as_bytes()),
            "{p}"
        );
    }
    assert!(!g.tries_first(), "{p} on {open:?}");
    for _ in 0..64 {
        parse_fields(&g, settled.as_bytes());
    }
    assert!(g.tries_first(), "{p} back on with {settled:?}");
}

/// Whole-line lists written the ways whole-line grok callers write them: an
/// unanchored search spelled `.*?P.*`, line anchors inside, optional groups,
/// and names from [`whole_aliases`].
const WHOLE: [&[&str]; 5] = [
    &[
        ".*?^%{IPV4:addr}:%{PORT:port}$.*",
        r".*?^\[%{IPV6:addr}\]:%{PORT:port}$.*",
        ".*?^%{IPV6:addr}%{SEP}%{PORT:port}$.*",
    ],
    &["^%{DATA} %{DATA:host} %{DATA:kind} %{DATA}$"],
    &[
        ".*?%{KIND}( %{NOTSPACE:op})? src=%{IP:src}( sport=%{NONNEGINT:sport})?.*",
        "%{WORD:w}",
    ],
    &[
        "%{HDR}%{SPACE}%{WORD:host} %{GREEDYDATA:rest}",
        "%{GREEDYDATA:all}",
    ],
    &[
        ".*?=%{INT:n}",
        "%{WORD:w}=.*",
        "(?:in %{WORD:dir}|out %{WORD:dir})",
    ],
];

/// The aliases [`WHOLE`]'s lists call.
fn whole_aliases() -> Library {
    let mut a = Library::empty();
    a.add("SEP", "(?: port |[p#.])");
    a.add("KIND", "(alpha|beta|gamma)");
    a.add("HDR", "<%{NONNEGINT:pri}>%{VER}");
    a.add("VER", r"\b(?:\d{1,2})\b");
    a
}

fn whole(list: &[&str]) -> Grok {
    list.iter()
        .fold(Grok::builder("grok:w"), |b, p| b.pattern(*p))
        .aliases(whole_aliases())
        .dialect(Dialect::Oniguruma)
        .span(Span::Whole)
        .drop_empty(true)
        .build()
        .unwrap()
}

/// Each pattern of a list expanded as a whole-line parser builds it, on the
/// `regex` crate, with the captures behind its groups.
type Listed = Vec<(fancy_regex::Regex, Vec<Capture>)>;

fn first_listed(list: &[&str], aliases: &Library) -> Listed {
    let mut lib = Library::default();
    let owned: Vec<String> = list.iter().map(|p| (*p).to_owned()).collect();
    super::layer_aliases(&owned, aliases, &mut lib, Dialect::Oniguruma)
        .iter()
        .map(|p| {
            let e = expand_as(
                p,
                &lib,
                Dialect::Oniguruma,
                Span::Whole,
                Possessive::Greedy,
                Reads::default(),
                Render::Lookarounds,
            )
            .unwrap();
            (fancy_regex::Regex::new(&e.regex).unwrap(), e.captures)
        })
        .collect()
}

/// [`WHOLE`] built, beside the reference that tries each pattern's regex in
/// list order.
static WHOLE_BUILT: std::sync::LazyLock<Vec<(Grok, Listed)>> = std::sync::LazyLock::new(|| {
    WHOLE
        .iter()
        .map(|l| (whole(l), first_listed(l, &whole_aliases())))
        .collect()
});

/// A field name and the bytes written under it.
type Written = Vec<(String, Vec<u8>)>;

/// The first pattern in list order that fancy-regex matches on `input`, and the captures it
/// writes, empty ones left out.
fn fancy_first_match(listed: &Listed, input: &[u8]) -> Option<(usize, Written)> {
    listed.iter().enumerate().find_map(|(i, (re, captures))| {
        let caps = re.captures(input).unwrap()?;
        let fields = re
            .capture_names()
            .enumerate()
            .filter_map(|(g, name)| {
                let k: usize = name?.strip_prefix('g')?.parse().ok()?;
                let m = caps.get(g).filter(|m| m.start() < m.end())?;
                Some((captures[k].field.clone(), input[m.range()].to_vec()))
            })
            .collect();
        Some((i, fields))
    })
}

fn indexed(g: &Grok, input: &[u8]) -> Option<(usize, Written)> {
    let mut out = Fields::new();
    let won = g.parse_indexed(input, &mut out).unwrap()?;
    let fields = out
        .iter()
        .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
        .collect();
    Some((won, fields))
}

fn whole_pieces() -> Vec<&'static str> {
    let mut p = pieces();
    p.extend([
        "src=", " sport=", "alpha", "gamma", " op", "p", "#", " port ", "in ", "out ", "=", "a=",
        "<13>1", "\n\n",
    ]);
    p
}

#[test]
fn whole_lists_lower_and_run_natively() {
    for (list, (g, _)) in WHOLE.iter().zip(WHOLE_BUILT.iter()) {
        assert_eq!(g.tier(), crate::sub::grok::tier::Tier::Field, "{list:?}");
        assert!(
            g.blocked().iter().all(Option::is_none),
            "{list:?}: {:?}",
            g.blocked()
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// The parser and the first-listed reference agree on the pattern that
    /// wins and the fields it writes, and so does the regex path.
    #[test]
    fn a_whole_list_parses_as_the_first_listed_match(
        which in 0..WHOLE.len(),
        body in prop::collection::vec(prop::sample::select(whole_pieces()), 0..10),
    ) {
        let (g, listed) = &WHOLE_BUILT[which];
        let input = body.concat();
        let want = fancy_first_match(listed, input.as_bytes());
        prop_assert_eq!(&indexed(g, input.as_bytes()), &want, "{:?}", input);
        let regex = regex_fields(g, input.as_bytes())
            .map(|f| f.into_iter().filter(|(_, v)| !v.is_empty()).collect::<Vec<_>>());
        prop_assert_eq!(regex, want.map(|(_, f)| f), "{:?}", input);
    }
}

/// `regex` with the zero-width checks proptest can't draw taken out.
fn drawable(regex: &str) -> String {
    regex
        .replace(r"\A", "")
        .replace(r"\z", "")
        .replace(r"\b", "")
        .replace(['^', '$'], "")
}

/// Lines drawn from each pattern of each whole list, whole, after a prefix,
/// cut short and with a newline after, parse as the first-listed reference
/// does.
#[test]
fn whole_lists_agree_on_lines_drawn_from_their_regexes() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[29; 32]),
    );
    let mut hits = 0;
    for (list, (g, listed)) in WHOLE.iter().zip(WHOLE_BUILT.iter()) {
        for (re, _) in listed {
            let relaxed = crate::sub::grok::field::Edge::relaxed(re.as_str());
            let lines = proptest::string::string_regex(&drawable(&relaxed)).unwrap();
            for _ in 0..64 {
                let line = lines.new_tree(&mut runner).unwrap().current();
                let half: String = line.chars().take(line.chars().count() / 2).collect();
                for input in [format!("x {line}"), format!("{line}\nx"), half, line] {
                    let want = fancy_first_match(listed, input.as_bytes());
                    hits += usize::from(want.is_some());
                    assert_eq!(indexed(g, input.as_bytes()), want, "{list:?} on {input:?}");
                }
            }
        }
    }
    assert!(hits > 1000, "{hits} drawn lines matched");
}

/// One row of a corpus file: `pattern<TAB>source`, with a third column
/// `alias=NAME` for a definition local to the call at that source, or
/// `libdef=NAME` for a definition the source's engine ships in its library.
struct Row {
    line: usize,
    text: String,
    source: String,
    alias: Option<String>,
    libdef: bool,
}

/// The rows of the corpus held in the environment variable `var`, or `None`
/// when it isn't set: a corpus belongs to its consumer and stays out of this
/// repository.
fn corpus(var: &str) -> Option<Vec<Row>> {
    let text = std::env::var(var).ok()?;
    Some(
        text.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                let mut cols = l.splitn(3, '\t');
                let text = cols.next().unwrap_or_default().to_owned();
                let source = cols.next().unwrap_or_default().to_owned();
                let tag = cols.next().unwrap_or_default();
                Row {
                    line: i + 1,
                    text,
                    source,
                    alias: tag.strip_prefix("alias=").map(str::to_owned),
                    libdef: tag.starts_with("libdef="),
                }
            })
            .collect(),
    )
}

impl Row {
    /// The aliases of the call this row belongs to. A library definition
    /// belongs to none.
    fn aliases(&self, rows: &[Self]) -> Library {
        let mut a = Library::empty();
        if !self.libdef {
            for r in rows.iter().filter(|r| r.source == self.source) {
                if let Some(name) = &r.alias {
                    a.add(name.clone(), r.text.clone());
                }
            }
        }
        a
    }
}

/// The corpus of whole-line lists with call-local aliases.
const WHOLE_CORPUS: &str = "GRIPPO_GROK_WHOLE_CORPUS";

/// The corpus of patterns whose unknown names read as `.+?`.
const LENIENT_CORPUS: &str = "GRIPPO_GROK_CORPUS";

/// Rows that don't build on the linear engine, by corpus and line: each is a
/// definition with lookaround or an atomic group.
const CORPUS_REFUSED: [(&str, usize); 5] = [
    (WHOLE_CORPUS, 120),
    (WHOLE_CORPUS, 129),
    (WHOLE_CORPUS, 135),
    (WHOLE_CORPUS, 140),
    (WHOLE_CORPUS, 144),
];

/// How a corpus row builds: whole lines with call-local aliases, or the
/// default span with unknown names read as `.+?`.
fn corpus_builder(var: &str, row: &Row, rows: &[Row], backtrack: bool) -> GrokBuilder {
    let b = Grok::builder("grok:c").dialect(Dialect::Oniguruma);
    #[cfg(feature = "backtracking")]
    let b = if backtrack {
        b.backtracking_pattern(row.text.clone())
    } else {
        b.pattern(row.text.clone())
    };
    #[cfg(not(feature = "backtracking"))]
    let b = {
        let _ = backtrack;
        b.pattern(row.text.clone())
    };
    if var == WHOLE_CORPUS {
        b.aliases(row.aliases(rows))
            .span(Span::Whole)
            .drop_empty(true)
    } else {
        b.unknown(".+?")
    }
}

/// Whether `row` lowers on the default span with its aliases put in the
/// library and unknown names an error: the build with no whole-line options.
fn lowered_on_the_default_span(row: &Row, rows: &[Row]) -> bool {
    let mut lib = Library::default();
    for (name, def) in row.aliases(rows).entries() {
        lib.add(name, def);
    }
    Grok::builder("grok:b")
        .pattern(row.text.clone())
        .library(lib)
        .dialect(Dialect::Oniguruma)
        .build()
        .is_ok_and(|b| b.blocked()[0].is_none())
}

/// Every row of each corpus the environment supplies builds, or is one
/// [`CORPUS_REFUSED`] records, which builds once it opts into backtracking.
/// Lines drawn from each built row's regex parse as its regex does.
#[test]
fn every_corpus_row_builds_or_is_recorded() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[31; 32]),
    );
    for var in [WHOLE_CORPUS, LENIENT_CORPUS] {
        let Some(rows) = corpus(var) else {
            eprintln!("{var} isn't set: no corpus to check");
            continue;
        };
        let (mut lowered, mut before, mut hits) = (0, 0, 0);
        for row in &rows {
            let refused = CORPUS_REFUSED.contains(&(var, row.line));
            before += usize::from(lowered_on_the_default_span(row, &rows));
            let g = match corpus_builder(var, row, &rows, false).build() {
                Ok(g) if !refused => g,
                Ok(_) => panic!("{var} row {} builds: take it off the list", row.line),
                Err(GrokBuildError::Regex(_)) if refused => {
                    #[cfg(feature = "backtracking")]
                    corpus_builder(var, row, &rows, true).build().unwrap();
                    continue;
                }
                Err(e) => panic!("{var} row {}: {e}", row.line),
            };
            lowered += usize::from(g.blocked()[0].is_none());
            let Ok(lines) = proptest::string::string_regex(&drawable(&g.regexes()[0])) else {
                continue;
            };
            for _ in 0..8 {
                let line = lines.new_tree(&mut runner).unwrap().current();
                let half: String = line.chars().take(line.chars().count() / 2).collect();
                for input in [format!("x {line}"), half, line] {
                    let mut out = Fields::new();
                    let parsed = g.parse(input.as_bytes(), &mut out).unwrap();
                    let got = fields_of(&parsed, &out);
                    hits += usize::from(got.is_some());
                    let regex = regex_fields(&g, input.as_bytes()).map(|f| {
                        let kept = |v: &Vec<u8>| var != WHOLE_CORPUS || !v.is_empty();
                        f.into_iter().filter(|(_, v)| kept(v)).collect::<Vec<_>>()
                    });
                    assert_eq!(got, regex, "{var} row {} on {input:?}", row.line);
                }
            }
        }
        eprintln!(
            "REPORT {var}: {} rows, {lowered} lower, {before} lowered on the default span, {hits} drawn lines matched",
            rows.len()
        );
    }
}

/// Each call of the whole-line corpus, its patterns as one list with its
/// aliases, takes the first-listed reference's pattern and fields on lines
/// drawn from each of its patterns.
#[test]
fn every_whole_corpus_call_takes_the_first_listed_match() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let Some(rows) = corpus(WHOLE_CORPUS) else {
        eprintln!("{WHOLE_CORPUS} isn't set: no corpus to check");
        return;
    };
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[37; 32]),
    );
    let mut sources: Vec<&str> = Vec::new();
    for row in rows.iter().filter(|r| r.alias.is_none() && !r.libdef) {
        if !sources.contains(&row.source.as_str()) {
            sources.push(&row.source);
        }
    }
    let (mut native, mut hits) = (0, 0);
    for source in &sources {
        let call: Vec<&Row> = rows
            .iter()
            .filter(|r| r.source == *source && r.alias.is_none() && !r.libdef)
            .collect();
        let list: Vec<&str> = call.iter().map(|r| r.text.as_str()).collect();
        let aliases = call[0].aliases(&rows);
        let g = list
            .iter()
            .fold(Grok::builder("grok:c"), |b, p| b.pattern(*p))
            .aliases(aliases.clone())
            .dialect(Dialect::Oniguruma)
            .span(Span::Whole)
            .drop_empty(true)
            .build()
            .unwrap();
        native += usize::from(g.tier() == crate::sub::grok::tier::Tier::Field);
        let listed = first_listed(&list, &aliases);
        for (re, _) in &listed {
            let Ok(lines) = proptest::string::string_regex(&drawable(re.as_str())) else {
                continue;
            };
            for _ in 0..16 {
                let line = lines.new_tree(&mut runner).unwrap().current();
                let half: String = line.chars().take(line.chars().count() / 2).collect();
                for input in [format!("x\n{line}"), format!("{line}\n"), half, line] {
                    let want = fancy_first_match(&listed, input.as_bytes());
                    hits += usize::from(want.is_some());
                    assert_eq!(indexed(&g, input.as_bytes()), want, "{source} on {input:?}");
                }
            }
        }
    }
    eprintln!(
        "REPORT {WHOLE_CORPUS}: {} calls, {native} run on native steps, {hits} drawn lines matched",
        sources.len()
    );
}

/// Pattern text pieces that sit where the rewrites slice: brackets, escapes,
/// braces and groups next to characters of two, three and four bytes.
fn slicing_pieces() -> Vec<&'static str> {
    vec![
        "[",
        "]",
        "[:",
        ":]",
        "[[",
        "\\",
        "{",
        "}",
        "{,",
        "(",
        ")",
        "(?",
        "(?<",
        "(?'",
        "%{",
        "'",
        ">",
        "|",
        "^",
        "$",
        "*",
        "+",
        "?",
        ".",
        "a",
        "d",
        "h",
        "k",
        "1",
        ",",
        "\u{e9}",
        "\u{17f}",
        "\u{2028}",
        "\u{1f600}",
    ]
}

/// Each dialect builds a pattern or refuses it by error, never panicking on
/// text where a rewrite would slice inside a character or past the end.
fn builds_or_refuses(pattern: &str) {
    for dialect in [Dialect::Rust, Dialect::Oniguruma, Dialect::Pcre] {
        let built = std::panic::catch_unwind(|| {
            Grok::builder("grok:p")
                .pattern(pattern)
                .dialect(dialect)
                .build()
                .map(drop)
        });
        assert!(built.is_ok(), "{dialect:?} panics on {pattern:?}");
    }
}

#[test]
fn a_rewrite_never_slices_inside_a_character_or_past_the_end() {
    for pattern in [
        "[[\u{e9}]",
        "\\\u{3bb}",
        "temp %{NUMBER:t}\\\u{b0}C",
        "[[\u{3010}]%{WORD:w}",
        "[a[",
        "[",
        "[[",
        "[a[:\u{e9}",
        "\\\u{e9}",
        "[\\\u{e9}]",
        "a\\",
        "{\u{e9}",
        "%{",
        "(?<\u{e9}",
    ] {
        builds_or_refuses(pattern);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn any_pattern_text_builds_or_refuses_in_every_dialect(
        pieces in prop::collection::vec(prop::sample::select(slicing_pieces()), 0..16),
        text in "\\PC{0,16}",
    ) {
        builds_or_refuses(&pieces.concat());
        builds_or_refuses(&text);
    }
}

/// An anchored pattern has a table for each end that refuses enough bytes,
/// and the table refuses the first or last bytes of another product's line.
#[test]
fn anchored_patterns_have_tables_for_the_ends_that_refuse() {
    let syslog = grok("^%{SYSLOGLINE}$");
    let tables = syslog
        .needs()
        .and_then(super::needs::Needs::tables)
        .unwrap();
    assert!(
        tables.has_open() && !tables.has_close(),
        "a syslog line may end in any byte"
    );
    assert!(tables.refuses_line(br#"{"time":"2016-12-22","level":"info"}"#));
    assert!(!tables.refuses_line(b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey"));
    let access = grok("^%{COMBINEDAPACHELOG}$");
    let tables = access
        .needs()
        .and_then(super::needs::Needs::tables)
        .unwrap();
    assert!(tables.has_open() && tables.has_close());
    assert!(tables.refuses_line(
        br#""192.168.4.25 - - [22/Dec/2016:16:30:52 +0300] "GET / HTTP/1.1" 200 5 "-" "x""#
    ));
    assert!(tables.refuses_line(
        br#"192.168.4.25 - - [22/Dec/2016:16:30:52 +0300] "GET / HTTP/1.1" 200 5 "-" "x"}"#
    ));
    assert!(!tables.refuses_line(
        br#"192.168.4.25 - - [22/Dec/2016:16:30:52 +0300] "GET / HTTP/1.1" 200 5 "-" "x""#
    ));
    // An unanchored pattern has none, and neither does a list with one.
    assert!(
        grok("%{COMBINEDAPACHELOG}")
            .needs()
            .and_then(super::needs::Needs::tables)
            .is_none()
    );
}

/// A parser builds its tables on the 40th line that asks, never at build
/// and never for a short job: the lines before it take the engines.
#[test]
fn a_parser_builds_its_tables_after_40_lines_have_asked() {
    let g = grok("^%{SYSLOGLINE}$");
    let needs = g.needs().unwrap();
    let json = br#"{"time":"x"}"#;
    assert!(!needs.tables_built());
    for line in 1..40 {
        assert!(
            !needs.refuses(json),
            "line {line} has no table to refuse it"
        );
    }
    assert!(!needs.tables_built(), "39 lines asked and none built");
    assert!(needs.refuses(json), "the 40th line builds and is refused");
    assert!(needs.tables_built());
}

/// A line that asks while another thread builds the tables takes the engines
/// at once: it neither waits nor builds.
#[test]
fn a_line_asking_during_a_build_takes_the_engines() {
    let g = grok("^%{SYSLOGLINE}$");
    let needs = g.needs().unwrap();
    needs.pretend_building();
    let json = br#"{"time":"x"}"#;
    for _ in 0..50 {
        assert!(!needs.refuses(json), "no table yet, so no refusal");
    }
    assert!(!needs.tables_built(), "the asking line didn't build");
}

/// Parsers that all ask at once never run more table builds together than
/// the limit, a parser refused a slot takes the engines without waiting, and
/// every answer is the regex's.
#[test]
fn many_parsers_asking_at_once_never_run_more_builds_than_the_limit() {
    use super::ondemand::{MAX_BUILDERS, PEAK_BUILDERS};
    use std::sync::atomic::Ordering;
    let parsers: Vec<Grok> = (0..24).map(|_| grok("^%{SYSLOGLINE}$")).collect();
    let lines: [&[u8]; 3] = [
        br#"{"time":"2016-12-22","level":"info"}"#,
        b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey for alice",
        b"x",
    ];
    let barrier = std::sync::Barrier::new(parsers.len());
    std::thread::scope(|scope| {
        for g in &parsers {
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                let needs = g.needs().unwrap();
                for _ in 0..40 {
                    for line in lines {
                        if needs.refuses(line) {
                            assert_eq!(regex_fields(g, line), None, "{line:?}");
                        }
                        assert_eq!(parse_fields(g, line), regex_fields(g, line), "{line:?}");
                    }
                }
            });
        }
    });
    let peak = PEAK_BUILDERS.load(Ordering::Relaxed);
    assert!(
        (1..=MAX_BUILDERS).contains(&peak),
        "{peak} builds ran at once, the limit is {MAX_BUILDERS}"
    );
}

/// Threads at the end of a refused parser's countdown let exactly its lines
/// pass, and the count stops at zero.
#[test]
fn the_retry_countdown_stops_at_zero_on_every_thread() {
    let g = grok("^%{SYSLOGLINE}$");
    let needs = g.needs().unwrap();
    for (lines, threads) in [(1, 16), (64, 16), (5000, 8)] {
        let (passed, left) = needs.count_down_from(lines, threads);
        assert_eq!((passed, left), (lines, 0), "{threads} threads");
    }
}

/// Every stock format, unanchored, on lines of real syslog, firewall, key=value
/// and access logs: the lazy DFA pair finds the regex's pattern, start and end
/// or gives up, and the parser, its first try switched off by the misses,
/// writes what the regex does.
#[test]
fn the_lazy_dfa_pair_finds_the_regexs_match_for_every_stock_format() {
    use crate::sub::grok::shared_tests::corpus::{file_bytes, lines};
    let files = [
        ("own-syslog", "3164/sshd.log"),
        ("logtriage", "samples/cisco-asa/benign/cisco_asa_normal.log"),
        ("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
        ("own-httpd", "access.log"),
        ("own-nginx", "access.json"),
    ];
    let bytes: Vec<Vec<u8>> = files.iter().map(|(s, p)| file_bytes(s, p)).collect();
    let sample: Vec<&[u8]> = bytes
        .iter()
        .flat_map(|b| {
            let all: Vec<&[u8]> = lines(b).map(|(_, l)| l).collect();
            let step = all.len().div_ceil(24).max(1);
            all.into_iter().step_by(step)
        })
        .collect();
    assert!(grok("%{SYSLOGLINE}").may_hold_direct());
    let (mut pairs, mut runs, mut gave_up) = (0, 0, 0);
    for (stock, _) in super::stock::STOCK {
        let pattern = stock.trim_start_matches('^').trim_end_matches('$');
        let g = grok(pattern);
        if !g.may_hold_direct() {
            continue;
        }
        let mut built = false;
        for line in &sample {
            if let Some((direct, regex)) = g.direct_and_regex(line) {
                built = true;
                runs += 1;
                match direct {
                    Ok(found) => assert_eq!(found, regex, "{pattern} on {line:?}"),
                    Err(_) => gave_up += 1,
                }
            }
            assert_eq!(
                parse_fields(&g, line),
                regex_fields(&g, line),
                "{pattern} on {line:?}"
            );
        }
        pairs += usize::from(built);
    }
    assert!(pairs > 0 && runs > 0, "{pairs} pairs, {runs} runs");
    assert_eq!(gave_up, 0, "{gave_up} of {runs} runs gave up");
}

/// The shadow checks the lazy DFA pair a parse takes: a pair that reports a
/// miss on real syslog lines the first try can't settle is a disagreement on
/// every one, and a true pair is none.
#[test]
fn the_shadow_catches_a_lazy_dfa_pair_that_misses() {
    use crate::sub::grok::shared_tests::corpus::{file_bytes, lines};
    let bytes = file_bytes("own-syslog", "3164/sshd.log");
    let sample: Vec<Vec<u8>> = lines(&bytes)
        .take(64)
        .map(|(_, l)| [b"- ".as_slice(), l].concat())
        .collect();
    for lies in [false, true] {
        let g = Grok::builder("grok:shadow")
            .pattern("%{SYSLOGLINE}")
            .shadow(std::num::NonZeroU32::MIN)
            .build()
            .unwrap();
        assert!(g.may_hold_direct());
        super::parser::DIRECT_LIES.with(|l| l.set(lies));
        for line in &sample {
            parse_fields(&g, line);
        }
        super::parser::DIRECT_LIES.with(|l| l.set(false));
        let hits = sample
            .iter()
            .filter(|l| regex_fields(&g, l).is_some())
            .count();
        assert!(hits > 0);
        let disagreed = g.shadow_disagreements().unwrap();
        assert_eq!(
            disagreed as usize,
            if lies { hits } else { 0 },
            "pair lies: {lies}"
        );
    }
}

/// A list's regex starts without a lazy DFA only where every pattern lowers
/// to steps that start at the line's start, as the regex is then their
/// fallback alone.
#[test]
fn the_regex_behind_anchored_steps_starts_on_the_nfa() {
    for (patterns, nfa) in [
        (&["^%{SYSLOG5424LINE}$"][..], true),
        (&["^%{INT:a}", "^%{WORD:b} %{INT:c}"], true),
        (&["%{INT:a}"], false),
        (&["^%{INT:a}", "%{WORD:b}"], false),
        (&["^(?:%{INT:n},)+"], false),
    ] {
        let g = patterns
            .iter()
            .fold(Grok::builder("grok:floor"), |b, p| b.pattern(*p))
            .build()
            .unwrap();
        assert_eq!(g.starts_on_nfa(), nfa, "{patterns:?}");
    }
}

/// The tables are built from the parser's own regex text, and a list over
/// the source limit keeps no copy of it.
#[test]
fn the_tables_share_the_parsers_text_and_a_large_list_keeps_none() {
    let g = grok("^%{SYSLOGLINE}$");
    let source = g.needs().and_then(super::needs::Needs::source).unwrap();
    assert!(
        std::ptr::eq(source.as_ptr(), g.regexes().as_ptr()),
        "the tables read a copy of the regex text"
    );
    let mut library = Library::empty();
    library.add("SMALL", "(?:ab|cd|ef|gh)".repeat(30));
    let big = Grok::builder("grok:big")
        .pattern(format!("^{}", "%{SMALL}".repeat(700)))
        .library(library)
        .build()
        .unwrap();
    let text: usize = big.regexes().iter().map(String::len).sum();
    assert!(text > 256 << 10, "{text} bytes of pattern");
    assert!(
        big.needs().and_then(super::needs::Needs::source).is_none(),
        "a list over the source limit holds no text for tables"
    );
}

/// The tables are off while they refuse nothing, and a refusal on one of
/// the next 32 lines turns them back on.
#[test]
fn the_tables_go_off_on_a_stream_they_never_refuse_and_back_on_when_they_do() {
    let g = grok("^%{SYSLOGLINE}$");
    let needs = g.needs().unwrap();
    let syslog = b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey for alice";
    let json = br#"{"time":"2016-12-22","level":"info"}"#;
    for _ in 0..40 {
        assert!(!needs.refuses(syslog));
    }
    assert!(needs.tables_built());
    for _ in 0..40 {
        assert!(!needs.refuses(syslog));
    }
    assert!(needs.tables_off(), "off after lines that read to the depth");
    let again = (1..=32).find(|_| needs.refuses(json));
    assert!(again.is_some(), "a probe line within 32 refuses json");
    assert!(!needs.tables_off());
    assert!(needs.refuses(json));
}

/// Lines that fail after a long first field are refused by the tables, and
/// keep them on.
#[test]
fn the_tables_refuse_a_line_past_its_timestamp() {
    let g = grok("^%{TIMESTAMP_ISO8601:ts} %{LOGLEVEL:level} %{GREEDYDATA:msg}");
    let needs = g.needs().unwrap();
    let late = b"2026-11-27T08:00:00.123+11:00 chatty request_id=req_abc123";
    let refused = (0..200).filter(|_| needs.refuses(late)).count();
    assert_eq!(refused, 161, "every line from the 40th, which builds them");
    assert!(!needs.refuses(b"2026-11-27T08:00:00.123+11:00 critical disk"));
}

/// The rare literal's find turns the first JSON line away and becomes the
/// pivot, which the chain then tries on its own, so a stream of lines that
/// lack it costs one find a line. A stream that holds the literal pays the
/// lone find once. That stream turns the chain and the rare find off, and a
/// JSON stream after it gets both back through their probes, inside 96 lines,
/// at one find a line again.
#[test]
fn the_pivot_follows_the_stream() {
    let g = grok("%{COMBINEDAPACHELOG}");
    let needs = g.needs().unwrap();
    let json = br#"{"time":"2016-12-22T16:30:52Z","remote":"192.168.4.25","status":200}"#;
    let access = br#"192.168.4.25 - - [22/Dec/2016:16:30:52 +0300] "GET / HTTP/1.1" 200 5 "-" "x""#;
    for _ in 0..64 {
        assert!(needs.rejects(json));
    }
    let first = needs.lone_finds();
    assert!(
        (62..=64).contains(&first),
        "{first} lone finds in 64 json lines"
    );
    for _ in 0..64 {
        assert!(!needs.rejects(access));
    }
    let held = needs.lone_finds();
    assert!(
        held - first <= 1,
        "{} lone finds on lines that hold it",
        held - first
    );
    for _ in 0..96 {
        std::hint::black_box(needs.rejects(json));
    }
    let before = needs.finds();
    for _ in 0..32 {
        assert!(needs.rejects(json), "back on inside 96 lines");
    }
    assert_eq!(needs.finds() - before, 32, "one find a json line");
}

/// The chain looks for its rarest literal first, `] "` here, so a line of
/// another format costs one find a line once the pivot settles, where the
/// leading spaces of the pattern always hit. A line that holds the literal
/// pays one find more until that find goes off, then one probe line in 32.
/// Lines from `benches/grok.rs`: a JSON line, a syslog line that holds a `[`,
/// the apache line cut short at its status, and the apache line.
#[test]
fn the_chain_looks_for_its_rarest_literal_first() {
    const OTHER: &[u8] =
        br#"{"ts":"2026-11-27T08:00:00Z","level":"info","msg":"cache warm","n":42}"#;
    const SYSLOG: &[u8] = b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey for alice from 10.0.0.5 port 50522 ssh2";
    // The access line is after Apache's example: <https://httpd.apache.org/docs/2.4/logs.html>.
    const LATE_MISS: &[u8] =
        br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" OK 2326"#;
    const HIT: &[u8] = br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#;
    let chain = u32::try_from(grok("%{COMBINEDAPACHELOG}").needs().unwrap().chain_len()).unwrap();
    // (line, rejected, finds on each of calls 2 to 4, finds over calls 41 to 72).
    // The late miss fails at the twelfth literal, a space, so its walk makes 12
    // finds, and by call 33 the rare find is off but for one probe in 32.
    let rows: [(&str, &[u8], bool, u32, Option<u32>); 4] = [
        ("json", OTHER, true, 1, Some(32)),
        ("syslog", SYSLOG, true, 1, Some(32)),
        ("late miss", LATE_MISS, true, 13, Some(32 * 12 + 1)),
        ("hit", HIT, false, chain + 1, None),
    ];
    for (name, line, rejects, early, late) in rows {
        let g = grok("%{COMBINEDAPACHELOG}");
        let needs = g.needs().unwrap();
        assert_eq!(needs.holds(line), !rejects, "{name}");
        let mut finds = Vec::new();
        for _ in 0..72 {
            let before = needs.finds();
            assert_eq!(needs.rejects(line), rejects, "{name}");
            finds.push(needs.finds() - before);
        }
        assert!(finds[1..4].iter().all(|&f| f == early), "{name}: {finds:?}");
        if let Some(want) = late {
            assert_eq!(finds[40..].iter().sum::<u32>(), want, "{name}: {finds:?}");
        }
    }
}

/// Every stock format on every real line: the compiled code and native
/// steps write what the regex writes. Counted per file, a hit when any
/// format matched.
#[test]
fn every_stock_format_agrees_with_the_regex_on_real_lines() {
    use crate::sub::grok::shared_tests::corpus::{Join, Tally, for_each_record_of};
    let groks: Vec<(&str, Grok)> = super::stock::STOCK
        .iter()
        .map(|&(pattern, _)| (pattern, grok(pattern)))
        .collect();
    let tags = [
        "syslog",
        "access",
        "mixed",
        "text",
        "cef",
        "kv",
        "cloud-alb",
        "cloud-s3",
    ];
    let mut tally = Tally::default();
    for_each_record_of(&tags, |r| {
        let mut matched = false;
        for (pattern, g) in &groks {
            let Some((native, regex)) = tally.caught("grok", r, || {
                (parse_fields(g, r.bytes), regex_fields(g, r.bytes))
            }) else {
                continue;
            };
            matched |= native.is_some();
            if native != regex {
                tally.problem("grok", r, &format!("{pattern} disagrees with its regex"));
            }
            // A line the regex takes holds every literal the pattern needs.
            if regex.is_some() && g.needs().is_some_and(|n| !n.holds(r.bytes)) {
                tally.problem("grok", r, &format!("{pattern}: a match fails its needs"));
            }
            // A line the regex takes is never turned away by the pivot, whatever
            // literal it has been set to.
            if regex.is_some()
                && let Some(n) = g.needs()
            {
                for place in 0..n.chain_len() {
                    n.seed_pivot(place);
                    if n.rejects(r.bytes) {
                        tally.problem(
                            "grok",
                            r,
                            &format!("{pattern}: pivot {place} turns away a match"),
                        );
                    }
                }
            }
            // No table turns away a line the regex takes, whole or with one
            // of its first or last 16 bytes damaged.
            if regex.is_some()
                && let Some(tables) = g.needs().and_then(super::needs::Needs::tables)
            {
                let n = r.bytes.len();
                let ends = (0..n.min(16)).chain(n.saturating_sub(16)..n);
                let mut lines = vec![r.bytes.to_vec()];
                for at in ends {
                    for b in [0xFF_u8, b' '] {
                        let mut damaged = r.bytes.to_vec();
                        damaged[at] = b;
                        lines.push(damaged);
                    }
                }
                for line in lines {
                    if tables.refuses(&line).0 && regex_fields(g, &line).is_some() {
                        tally.problem("grok", r, &format!("{pattern}: a table refuses a match"));
                    }
                }
            }
        }
        tally.count("grok", r, matched);
    });
    let seed = tally.longest().to_vec();
    tally.scales_work("grok", &seed, Join::SPACE, |input| {
        let (mut outcomes, mut units) = (Vec::new(), 0);
        for (_, g) in &groks {
            let run = g.native_units(input);
            units += run.as_ref().map_or(0, |r| r.1);
            outcomes.push(run.map(|r| r.0));
        }
        (outcomes, units)
    });
    tally.finish("grok");
}

/// The rules `benches/vs_crates.rs` times, on every fetched line it draws from: grippo
/// writes what the regex writes. The bench leaves out `SotM34`'s few lines that aren't UTF-8,
/// as the other engines take a `str`, and here they are read as bytes.
#[test]
fn the_timed_rules_agree_with_the_regex_on_real_lines() {
    use crate::sub::grok::shared_tests::corpus::for_each_record;
    let logs: [(&str, &[&str]); 3] = [
        ("real-syslog", &["%{SYSLOGLINE}", "^%{SYSLOGLINE}$"]),
        (
            "real-access",
            &["%{COMBINEDAPACHELOG}", "^%{COMBINEDAPACHELOG}$"],
        ),
        (
            "real-firewall",
            &[
                "%{CISCOFW106023}",
                r#"srcip=%{IP:srcip} srcport=%{INT:srcport} srcintf="%{DATA:srcintf}" dstip=%{IP:dstip} dstport=%{INT:dstport} dstintf="%{DATA:dstintf}""#,
                "IN=%{WORD:in} .*SRC=%{IP:src} DST=%{IP:dst} LEN=%{INT:len} .*PROTO=%{WORD:proto} SPT=%{INT:spt} DPT=%{INT:dpt}",
            ],
        ),
    ];
    for (tag, patterns) in logs {
        for pattern in patterns {
            let g = grok(pattern);
            let mut hits = 0;
            let lines = for_each_record(tag, |r| {
                let fields = parse_fields(&g, r.bytes);
                assert_eq!(fields, regex_fields(&g, r.bytes), "{pattern}: {}", r.at());
                hits += usize::from(fields.is_some());
                if tag == "real-syslog" && std::str::from_utf8(r.bytes).is_err() {
                    assert_eq!(fields.is_some(), !pattern.starts_with('^'), "{}", r.at());
                }
            });
            assert!(lines == 0 || hits > 0, "{pattern} takes no {tag} line");
            println!("{pattern}: {hits} of {lines} lines");
        }
    }
}

/// A `.` takes a character, so a message ends at its first byte that isn't UTF-8, and a
/// pattern that has to reach the line's end refuses the line. The bytes are of the attack on
/// rpc.statd that `SotM34`'s lines hold.
#[test]
fn a_syslog_line_that_is_not_utf8_reads_up_to_its_raw_bytes() {
    let line = b"Nov 27 08:00:01 host01 rpc.statd[1234]: gethostbyname error for \xf7\xff\xbf%8x";
    let open = grok("%{SYSLOGLINE}");
    let fields = parse_fields(&open, line).expect("the line parses");
    assert_eq!(Some(&fields), regex_fields(&open, line).as_ref());
    let (name, message) = fields.last().expect("a field");
    assert_eq!(
        (name.as_str(), message.as_slice()),
        ("message", &b"gethostbyname error for "[..])
    );
    let whole = grok("^%{SYSLOGLINE}$");
    assert_eq!(parse_fields(&whole, line), None);
    assert_eq!(regex_fields(&whole, line), None);
}

/// The file of lenient-corpus rows to tally. An environment string can't hold
/// more than 128 KiB, which a corpus of thousands of patterns passes.
const LENIENT_CORPUS_FILE: &str = "GRIPPO_GROK_CORPUS_FILE";

/// Where each row of the lenient corpus file builds: on native steps, on the
/// linear regex, on the backtracking engine once it opts in, or not at all.
/// A row that builds nowhere is printed, and no count fails the test.
#[test]
fn lenient_corpus_file_tally() {
    let Ok(path) = std::env::var(LENIENT_CORPUS_FILE) else {
        eprintln!("{LENIENT_CORPUS_FILE} isn't set: no corpus to tally");
        return;
    };
    let text = std::fs::read_to_string(path).unwrap();
    let rows: Vec<Row> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            let mut cols = l.splitn(3, '\t');
            Row {
                line: i + 1,
                text: cols.next().unwrap_or_default().to_owned(),
                source: cols.next().unwrap_or_default().to_owned(),
                alias: None,
                libdef: false,
            }
        })
        .collect();
    let (mut native, mut regex, mut backtracking, mut failed) = (0, 0, 0, 0);
    for row in &rows {
        match corpus_builder(LENIENT_CORPUS, row, &rows, false).build() {
            Ok(g) if g.blocked()[0].is_none() => native += 1,
            Ok(_) => regex += 1,
            Err(e) => {
                if corpus_builder(LENIENT_CORPUS, row, &rows, true)
                    .build()
                    .is_ok()
                {
                    backtracking += 1;
                } else {
                    failed += 1;
                    eprintln!("FAIL row {}: {e}", row.line);
                }
            }
        }
    }
    eprintln!(
        "TALLY rows={} native={native} regex={regex} backtracking={backtracking} failed={failed}",
        rows.len()
    );
}

/// `find` takes the first start in `from..=last` and never one past it.
#[test]
fn find_stops_at_the_last_start() {
    use super::spec::find;
    let h = b"a,b,,cd,cd";
    for (from, last, literal, want) in [
        (0, 1, &b","[..], Some(1)),
        (0, 0, b",", None),
        (2, 2, b",", None),
        (2, 3, b",", Some(3)),
        (0, 4, b"cd", None),
        (0, 5, b"cd", Some(5)),
        (6, 9, b"cd", Some(8)),
        (9, 9, b"d", Some(9)),
        (11, 20, b",", None),
        (3, 1, b",", None),
    ] {
        assert_eq!(
            find(h, from, last, literal),
            want,
            "{from} {last} {literal:?}"
        );
    }
}

/// Every field's scanner gives the same answer on a slice cut at what a miss
/// is charged for as on the whole line, at every position of the real lines of
/// the corpus and of long near-match runs. A scanner that read further would
/// give another answer somewhere, and its charge would be short.
#[test]
fn a_scanner_gives_the_same_answer_on_the_slice_it_is_charged_for() {
    use crate::sub::grok::field::every;
    use crate::sub::grok::shared_tests::corpus::for_each_record_of;
    let fields: Vec<_> = every()
        .filter_map(|f| super::plan::field_alphabet(f).map(|a| (f, a)))
        .collect();
    assert!(
        fields.len() > 30,
        "{} fields compile as scans",
        fields.len()
    );
    let check = |h: &[u8], seen: &mut usize| {
        for &(field, alphabet) in &fields {
            for at in 0..=h.len() {
                let whole = (field.scan)(h, at);
                // SEMVER also looks at the byte after a `_`.
                let far = usize::from(field.name == "SEMVER");
                let end = (super::spec::reach(h, at, alphabet) + far).min(h.len());
                let cut = (field.scan)(&h[..end], at);
                assert_eq!(
                    cut,
                    whole,
                    "{} at {at} of {:?}",
                    field.name,
                    String::from_utf8_lossy(h)
                );
                *seen += 1;
            }
        }
    };
    let (mut seen, mut records) = (0, 0);
    for_each_record_of(
        &[
            "syslog",
            "access",
            "mixed",
            "text",
            "cef",
            "kv",
            "cloud-alb",
            "cloud-s3",
        ],
        |r| {
            if records < 1500 && r.bytes.len() <= 600 {
                records += 1;
                check(r.bytes, &mut seen);
            }
        },
    );
    assert!(records > 100, "{records} corpus lines");
    for unit in [
        "a", "1", ".", "a.", "a-", "a:", "f0", "a/", "a@", "1.1", "\u{e9}a",
    ] {
        let line = format!("{}!x", unit.repeat(300 / unit.len()));
        check(line.as_bytes(), &mut seen);
    }
    assert!(seen > 100_000, "{seen} scans compared");
}

/// Every scanner reads no further than the run it is charged for, plus the
/// whole literals it compares past it, at every position of the real lines of
/// the corpus and of long near-match runs. The furthest byte a scan asks to
/// read is recorded before it reads, so this holds the logical work and not
/// only the answer. A vectorised search may load up to one vector width more,
/// a constant per call that isn't recorded.
#[cfg(feature = "grok-meter")]
#[test]
fn every_scanner_reads_within_the_run_it_is_charged_for() {
    use crate::sub::grok::field::{every, reach_high, reach_reset};
    use crate::sub::grok::shared_tests::corpus::for_each_record_of;
    /// The bytes past its charged slice a scanner's whole-literal compares may
    /// look at, by field. Every other scanner reads none.
    const LOOKAHEAD: &[(&str, usize)] = &[
        ("BASE16NUM", 1),
        ("HTTPDATE", 2),
        ("IP", 1),
        ("IPORHOST", 1),
        ("IPV6", 1),
        ("LOGLEVEL", 5),
        ("MONTH", 4),
        ("SEMVER", 1),
        ("SYSLOGTIMESTAMP", 4),
    ];
    let lookahead = |name: &str| {
        LOOKAHEAD
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |&(_, n)| n)
    };
    let fields: Vec<_> = every()
        .filter_map(|f| super::plan::field_alphabet(f).map(|a| (f, a)))
        .collect();
    let mut over: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    let mut check = |h: &[u8], positions: &mut dyn Iterator<Item = usize>| {
        for at in positions {
            for &(field, alphabet) in &fields {
                reach_reset();
                let _ = (field.scan)(h, at);
                let charged = super::spec::reach(h, at, alphabet);
                let excess = reach_high().saturating_sub(charged);
                assert!(
                    excess <= lookahead(field.name),
                    "{} at {at} read {excess} past its charge on {:?}",
                    field.name,
                    String::from_utf8_lossy(&h[..h.len().min(80)])
                );
                if excess > 0 {
                    let worst = over.entry(field.name).or_default();
                    *worst = (*worst).max(excess);
                }
            }
        }
    };
    let mut records = 0;
    for_each_record_of(
        &[
            "syslog",
            "access",
            "mixed",
            "text",
            "cef",
            "kv",
            "cloud-alb",
            "cloud-s3",
        ],
        |r| {
            if records < 1500 && r.bytes.len() <= 600 {
                records += 1;
                check(r.bytes, &mut (0..=r.bytes.len()));
            }
        },
    );
    assert!(records > 100, "{records} corpus lines");
    for unit in [
        "a", "1", ".", "a.", "a-", "a:", "f0", "a/", "a@", "1.1", "\u{e9}a",
    ] {
        let line = format!("{}!x", unit.repeat(300 / unit.len()));
        check(line.as_bytes(), &mut (0..=line.len()));
    }
    // One digit and a stopper before a long run of digits: nothing past the
    // stopper is read, however far the digits go.
    let line = format!("1!{}", "7".repeat(20_000));
    check(line.as_bytes(), &mut (0..8));
    let base10 = fields
        .iter()
        .find(|(f, _)| f.name == "BASE10NUM")
        .map(|&(f, a)| (f, a))
        .unwrap();
    reach_reset();
    let _ = (base10.0.scan)(line.as_bytes(), 0);
    assert!(reach_high() <= 3, "BASE10NUM read to {}", reach_high());
    // An address with no `%` after it never reads the rest of its line.
    let line = format!("::1 {}", "x".repeat(20_000));
    for field in every().filter(|f| f.name == "IPV6") {
        reach_reset();
        let _ = (field.scan)(line.as_bytes(), 0);
        assert!(reach_high() <= 8, "IPV6 read to {}", reach_high());
    }
    // A long-s prefix whose suffix compare fails: the compare's extent is
    // recorded before it runs, so the failed compare is seen.
    let level = every().find(|f| f.name == "LOGLEVEL").unwrap();
    let long_s = "\u{17f}evxxxx!";
    reach_reset();
    assert_eq!(
        (level.scan)(long_s.as_bytes(), 0),
        crate::sub::grok::field::Scan::NoMatch
    );
    assert!(
        reach_high() >= 7,
        "a failed long-s compare read to {}",
        reach_high()
    );
    // NOTSPACE stops at the space: its extent is the run and that byte.
    let notspace = every().find(|f| f.name == "NOTSPACE").unwrap();
    let spaced = format!("{} {}", "x".repeat(10), "y".repeat(200));
    reach_reset();
    let _ = (notspace.scan)(spaced.as_bytes(), 0);
    assert_eq!(reach_high(), 11, "NOTSPACE extent");
    // A count capped at `max` stops there however long the run is: YEAR takes
    // four digits, and IPV4's first octet looks at four and gives up. A count
    // that read the whole run and clamped would pass the charge below, since
    // the charge covers the run, and cost the run's length at every position.
    let run = "7".repeat(20_000);
    for (name, want, extent) in [
        ("YEAR", crate::sub::grok::field::Scan::Match(4), 4),
        ("IPV4", crate::sub::grok::field::Scan::NoMatch, 4),
    ] {
        let field = every().find(|f| f.name == name).unwrap();
        reach_reset();
        assert_eq!(
            (field.scan)(run.as_bytes(), 0),
            want,
            "{name} on a long run"
        );
        assert_eq!(reach_high(), extent, "{name} extent on a long run");
    }
    // A successful scan reads its match and the byte that ends it, however
    // long the run, so a run of any length costs what it holds.
    for &(field, alphabet) in &fields {
        reach_reset();
        if let crate::sub::grok::field::Scan::Match(_) = (field.scan)(run.as_bytes(), 0) {
            let excess =
                reach_high().saturating_sub(super::spec::reach(run.as_bytes(), 0, alphabet));
            assert!(
                excess <= lookahead(field.name),
                "{} read {excess} past",
                field.name
            );
        }
    }
    eprintln!("scanners that read past their charged slice, with the most: {over:?}");
}

/// A stock parser on the common access-log format, with a real line its code
/// settles and a real line it can't settle.
fn stock_stream() -> (Grok, Vec<u8>, Vec<u8>) {
    use crate::sub::grok::shared_tests::corpus::for_each_record_of;
    let g = grok("^%{COMMONAPACHELOG}$");
    let (mut hit, mut miss) = (None, None);
    let tags = ["access", "syslog", "mixed", "text", "cloud-alb", "cloud-s3"];
    for_each_record_of(&tags, |r| match g.stock_says(r.bytes) {
        Some(Some(Parsed::Done)) if hit.is_none() => hit = Some(r.bytes.to_vec()),
        Some(None) if miss.is_none() => miss = Some(r.bytes.to_vec()),
        _ => {}
    });
    (
        g,
        hit.expect("a line the stock code settles"),
        miss.expect("a line the stock code can't settle"),
    )
}

/// Lines the stock code can't settle turn the first try off.
fn turn_off(g: &Grok, miss: &[u8]) {
    for _ in 0..64 {
        parse_fields(g, miss);
    }
    assert!(!g.tries_first());
}

/// Whichever line of a repeating stream the compiled code can't settle, the
/// first try is back on within 24 lines: the hit rate decides, so no period
/// lines a schedule up against it.
#[test]
fn a_periodic_stream_turns_the_first_try_back_on_within_24_lines() {
    let (g, hit, miss) = stock_stream();
    for period in 2..=64_usize {
        for phase in 0..period {
            turn_off(&g, &miss);
            let back = (1..=24).find(|line| {
                parse_fields(
                    &g,
                    if (line + phase) % period == 0 {
                        &miss
                    } else {
                        &hit
                    },
                );
                g.tries_first()
            });
            assert!(
                back.is_some(),
                "period {period} phase {phase}: still off after 24 lines"
            );
        }
    }
}

/// Threads that each parse a short batch with the unsettled line last, on a
/// parser they share, turn it back on though none runs long.
#[test]
fn batches_on_fresh_threads_turn_the_first_try_back_on() {
    let (g, hit, miss) = stock_stream();
    turn_off(&g, &miss);
    for _ in 0..4 {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..15 {
                    parse_fields(&g, &hit);
                }
                parse_fields(&g, &miss);
            });
        });
    }
    assert!(g.tries_first());
}

/// A stock parser's first try comes back on from the plan's `first_fits` on
/// the regex path, so a line the compiled code can't settle must not fit one,
/// or a stream of them would turn it on to waste runs.
#[test]
fn a_line_the_stock_code_cant_settle_never_fits_a_first_try() {
    use crate::sub::grok::shared_tests::corpus::for_each_record_of;
    let groks: Vec<(&str, Grok)> = super::stock::STOCK
        .iter()
        .map(|&(pattern, _)| (pattern, grok(pattern)))
        .collect();
    let tags = [
        "syslog",
        "access",
        "mixed",
        "text",
        "cef",
        "kv",
        "cloud-alb",
        "cloud-s3",
    ];
    let (mut unsure, mut fits) = (0_u64, Vec::new());
    for_each_record_of(&tags, |r| {
        for (pattern, g) in &groks {
            if g.stock_says(r.bytes) != Some(None) {
                continue;
            }
            unsure += 1;
            if g.scores_as_first(r.bytes) == Some(true) {
                fits.push(format!("{pattern}: {}", r.at()));
            }
        }
    });
    assert!(unsure > 100, "{unsure} lines the stock code can't settle");
    assert!(fits.is_empty(), "{fits:#?}");
}

/// Each stock field's regex, the option variants' too, is parsed once for the process, and every
/// read of it on any thread gets that tree, equal to a fresh parse.
#[test]
fn a_field_regex_is_parsed_once_for_the_process() {
    for field in crate::sub::grok::field::every() {
        let fresh = regex_syntax::parse(&crate::sub::grok::field::Edge::relaxed(field.regex)).ok();
        let start = std::sync::Barrier::new(4);
        let read = || {
            start.wait();
            match super::plan::field_hir(field) {
                Ok(std::borrow::Cow::Borrowed(tree)) => Some(tree),
                _ => None,
            }
        };
        let trees = std::thread::scope(|s| {
            let readers = [(); 4].map(|()| s.spawn(read));
            readers.map(|r| r.join().unwrap())
        });
        for tree in &trees {
            assert_eq!(*tree, fresh.as_ref(), "{}", field.name);
            let same = match (tree, &trees[0]) {
                (Some(a), Some(b)) => std::ptr::eq(*a, *b),
                (a, b) => a.is_none() && b.is_none(),
            };
            assert!(same, "{} is parsed twice", field.name);
        }
    }
}
