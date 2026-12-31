// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/tests.rs
// Purpose:   Grok expansion, dialects and the grok list's semantics
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use std::collections::BTreeMap;

use super::*;
use crate::sub::grok::parse::{Fields, Parsed, Parser};
#[cfg(feature = "backtracking")]
use crate::sub::grok::{parse::ParseError, tier::Tier};

pub(super) type Written = Option<Vec<(String, String, Hint)>>;

fn written(parsed: &Parsed, out: &Fields<'_>) -> Written {
    match parsed {
        Parsed::NoMatch => None,
        _ => Some(
            out.iter()
                .map(|(n, v)| {
                    (
                        n.to_owned(),
                        String::from_utf8_lossy(&v.bytes).into_owned(),
                        v.hint,
                    )
                })
                .collect(),
        ),
    }
}

pub(super) fn parse(g: &Grok, input: &str) -> Written {
    let mut out = Fields::new();
    let parsed = g.parse(input.as_bytes(), &mut out).unwrap();
    written(&parsed, &out)
}

/// What the regex alone makes of `input`.
pub(super) fn parse_by_regex(g: &Grok, input: &str) -> Written {
    let mut out = Fields::new();
    let parsed = g.parse_regex(input.as_bytes(), &mut out).unwrap();
    written(&parsed, &out)
}

fn grok(patterns: &[&str]) -> Grok {
    patterns
        .iter()
        .fold(Grok::builder("grok:test"), |b, p| b.pattern(*p))
        .build()
        .unwrap()
}

/// The fields of a parse, by name.
pub(super) fn fields(written: &Written) -> Option<BTreeMap<String, String>> {
    written
        .as_ref()
        .map(|all| all.iter().map(|(n, v, _)| (n.clone(), v.clone())).collect())
}

/// The fields the `grok` crate finds, by name.
pub(super) fn crate_fields(
    pattern: &grok_crate::Pattern,
    line: &str,
) -> Option<BTreeMap<String, String>> {
    pattern.match_against(line).map(|m| {
        m.iter()
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect()
    })
}

#[allow(clippy::unnecessary_wraps, reason = "compared with what parse returns")]
pub(super) fn text(fields: &[(&str, &str)]) -> Option<Vec<(String, String, Hint)>> {
    Some(
        fields
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned(), Hint::Text))
            .collect(),
    )
}

#[test]
fn a_reference_expands_to_a_numbered_group_with_its_field() {
    let lib = Library::default();
    let e = expand(
        "%{WORD:verb} %{NUMBER:[http][bytes]:int} %{SPACE}",
        &lib,
        Dialect::Rust,
    )
    .unwrap();
    assert!(e.regex.starts_with(r"(?P<g0>\b\w+\b) "), "{}", e.regex);
    // The exact reading keeps the lookaround and adds no group for it.
    assert!(e.regex.contains("(?<![0-9.+-])") && !e.regex.contains("(?P<e"));
    assert_eq!(e.edges, []);
    assert_eq!(
        e.captures,
        [
            Capture {
                field: "verb".into(),
                hint: Hint::Text,
                filter: None
            },
            Capture {
                field: "http.bytes".into(),
                hint: Hint::Int,
                filter: None
            },
        ]
    );
    // A dot inside a bracket is part of the key.
    let e = expand(
        "%{WORD:[a.b][c]} %{WORD:[x][y.z]} %{WORD:[q\"t]} %{WORD:d.e}",
        &lib,
        Dialect::Rust,
    )
    .unwrap();
    let fields: Vec<&str> = e.captures.iter().map(|c| c.field.as_str()).collect();
    assert_eq!(
        fields,
        [r#"["a.b"].c"#, r#"x["y.z"]"#, r#"["q\"t"]"#, "d.e"]
    );
    // An inline group in a definition is a capture too, renamed so names never clash.
    let e = expand("%{RCONTROLLER}", &lib, Dialect::Rust).unwrap();
    let fields: Vec<&str> = e.captures.iter().map(|c| c.field.as_str()).collect();
    assert_eq!(fields, ["controller", "action"]);
    assert!(!e.regex.contains("(?<controller>"));
}

#[test]
fn a_bad_reference_says_why() {
    let lib = Library::default();
    assert_eq!(
        expand("%{NOPE}", &lib, Dialect::Rust),
        Err(GrokError::Unknown("NOPE".into()))
    );
    assert!(matches!(
        expand("%{WORD:x:bytes}", &lib, Dialect::Rust),
        Err(GrokError::Malformed(_))
    ));
    assert!(matches!(
        expand("%{WORD", &lib, Dialect::Rust),
        Err(GrokError::Malformed(_))
    ));
    let mut looped = Library::empty();
    looped.add("A", "x%{B}");
    looped.add("B", "%{A}");
    assert_eq!(
        expand("%{A}", &looped, Dialect::Rust),
        Err(GrokError::Cycle("A".into()))
    );
    // A reference inside a class is the class's own characters.
    let e = expand("[%{]", &lib, Dialect::Rust).unwrap();
    assert_eq!(e.regex, "[%{]");
}

/// Every definition in the default library expands and builds on the linear
/// engine.
#[test]
fn every_library_definition_expands_and_the_linear_engine_runs_all() {
    let lib = Library::default();
    let mut refused: Vec<&str> = lib
        .names()
        .filter(|name| {
            let e = expand_linear(&format!("%{{{name}}}"), &lib, Dialect::Rust).unwrap();
            regex_automata::meta::Regex::new(&e.regex).is_err()
        })
        .collect();
    refused.sort_unstable();
    assert!(refused.is_empty(), "{refused:?}");
}

/// A byte that isn't UTF-8 changes no answer before it or after it: every library
/// pattern, a few with edges, and lists read it as they do a line end, which
/// none of the answers compared holds.
#[test]
fn a_broken_byte_reads_as_a_line_end_in_every_library_pattern() {
    let lib = Library::default();
    let mut lists: Vec<Vec<String>> = lib.names().map(|n| vec![format!("%{{{n}:x}}")]).collect();
    let edged = [
        "%{IP:a}.*%{IP:b}",
        "%{INT:n} %{DATA:d}[,;]%{NUMBER:m}",
        "%{WORD:w}=%{NUMBER:n}",
        "%{HOSTNAME:h}:%{POSINT:p}",
        "x%{INT:n}",
    ];
    lists.extend(edged.map(|p| vec![p.to_owned()]));
    lists.push(edged.map(str::to_owned).to_vec());
    #[cfg(feature = "backtracking")]
    lists.push(vec![
        "x%{INT:n}".into(),
        r"(?>%{INT:n}a?)[ ,]".into(),
        r"(?<!\d)%{INT:m}:(?=\d)".into(),
    ]);
    let lines = [
        "@10.0.0.1 ab=3.5 x7@@ 10.0.0.2, end",
        "a.b-7 @12 k,5;6 @ x-1 aab@bbc 1a,",
        "Dec 17 02:03:04 h1@ sshd[42]: @web-1.example.com:8080 /var/log@ \"q\"@",
        "2019-12-04T21:02:31Z@ 00:1a:2b:3c:4d:5e @INFO@ http://a.example/x?y=1@z",
    ];
    let mut wrong = Vec::new();
    for list in &lists {
        let mut builder = Grok::builder("grok:broken");
        for p in list {
            #[cfg(feature = "backtracking")]
            if p.starts_with("(?") {
                builder = builder.backtracking_pattern(p);
                continue;
            }
            builder = builder.pattern(p);
        }
        let g = builder.build().unwrap();
        for (line, byte) in lines.iter().flat_map(|l| {
            [
                b"\xff".as_slice(),
                b"\x80",
                b"\xe2\x82",
                b"\xf0\x9f\x98",
                b"\xff\xfe",
            ]
            .map(|b| (l, b))
        }) {
            let put = |byte: &[u8]| {
                line.as_bytes()
                    .split(|&b| b == b'@')
                    .collect::<Vec<_>>()
                    .join(byte)
            };
            let read = |line: &[u8]| {
                let mut out = Fields::new();
                let won = g.parse_indexed(line, &mut out).unwrap();
                let fields: Vec<_> = out
                    .iter()
                    .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
                    .collect();
                (won, fields)
            };
            let (got, want) = (read(&put(byte)), read(&put(&vec![b'\n'; byte.len()])));
            if got != want && !want.1.iter().any(|(_, v)| v.contains(&b'\n')) {
                wrong.push(format!(
                    "{list:?} on {}: {got:?}, not {want:?}",
                    put(byte).escape_ascii()
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_earliest_match_wins_and_a_tie_goes_to_the_first_pattern() {
    let g = grok(&["%{INT:late}", "x %{WORD:early}"]);
    assert_eq!(parse(&g, "x a 23"), text(&[("early", "a")]));
    let g = grok(&["%{WORD:a}", "%{WORD:b}"]);
    assert_eq!(parse(&g, "hi"), text(&[("a", "hi")]));
    assert_eq!(parse(&g, "  "), None);
}

/// A field name and its value, as a table writes them.
type Pairs = &'static [(&'static str, &'static str)];

/// A list over [`Span::Whole`] in the Oniguruma dialect, empty captures
/// dropped, with `aliases`.
fn whole(patterns: &[&str], aliases: Pairs) -> Result<Grok, GrokBuildError> {
    let mut a = Library::empty();
    for (name, def) in aliases {
        a.add(*name, *def);
    }
    patterns
        .iter()
        .fold(Grok::builder("grok:w"), |b, p| b.pattern(*p))
        .aliases(a)
        .dialect(Dialect::Oniguruma)
        .span(Span::Whole)
        .drop_empty(true)
        .build()
}

/// The pattern that won and the fields it wrote, `None` for no match.
fn won(g: &Grok, input: &str) -> Option<(usize, Vec<(String, String)>)> {
    let mut out = Fields::new();
    let index = g.parse_indexed(input.as_bytes(), &mut out).unwrap()?;
    let fields = out
        .iter()
        .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
        .collect();
    Some((index, fields))
}

/// Whole-line lists, each with its aliases, a line, and the pattern that wins
/// with the fields it writes.
#[test]
fn a_whole_line_list_takes_the_first_pattern_that_matches_all_of_it() {
    type Row = (
        &'static [&'static str],
        Pairs,
        &'static str,
        Option<(usize, Pairs)>,
    );
    let rows: [Row; 17] = [
        // An unanchored search written `.*?P` keeps its place in the list.
        (
            &[".*?=%{INT:n}", "%{WORD:w}=.*"],
            &[],
            "k=5",
            Some((0, &[("n", "5")])),
        ),
        (
            &["%{WORD:w}=.*", ".*?=%{INT:n}"],
            &[],
            "k=5",
            Some((0, &[("w", "k")])),
        ),
        // A pattern that matches part of the line doesn't win.
        (
            &["%{WORD:a}", "%{WORD:a} %{WORD:b}"],
            &[],
            "x y",
            Some((1, &[("a", "x"), ("b", "y")])),
        ),
        (&["%{WORD:a}"], &[], "x y", None),
        // `.` crosses a newline, in a library definition too.
        (
            &["%{WORD:a} %{GREEDYDATA:r}"],
            &[],
            "x y\nz",
            Some((0, &[("a", "x"), ("r", "y\nz")])),
        ),
        (&["%{DATA:d}!"], &[], "a\nb!", Some((0, &[("d", "a\nb")]))),
        // `^` and `$` match at lines inside the line.
        (
            &[".*?^%{INT:n}$.*"],
            &[],
            "a\n42\nb",
            Some((0, &[("n", "42")])),
        ),
        // A final `$` takes no line terminator: the line has to end there.
        (&["%{WORD:w}$"], &[], "a\n", None),
        (&["%{WORD:w}$"], &[], "a", Some((0, &[("w", "a")]))),
        // An alias shadows the library in the patterns and other aliases, and
        // a library definition's own references still find the library.
        (
            &["%{PORT:p}"],
            &[("PORT", "x+")],
            "xx",
            Some((0, &[("p", "xx")])),
        ),
        (
            &["%{HOSTPORT:hp}"],
            &[("PORT", "x+")],
            "h:80",
            Some((0, &[("hp", "h:80")])),
        ),
        (&["%{HOSTPORT:hp}"], &[("PORT", "x+")], "h:xx", None),
        (
            &["%{HDR} %{WORD:w}"],
            &[("HDR", "<%{PRI}>"), ("PRI", "%{INT:pri}")],
            "<13> up",
            Some((0, &[("pri", "13"), ("w", "up")])),
        ),
        // An empty capture writes nothing, and nor does a group that took no part.
        (
            &["%{DATA:a}=%{DATA:b}"],
            &[],
            "=x",
            Some((0, &[("b", "x")])),
        ),
        (
            &["%{WORD:a}(?: %{INT:n})?"],
            &[],
            "x",
            Some((0, &[("a", "x")])),
        ),
        // No pattern matches: nothing is written.
        (&["%{INT:n}", "%{WORD:w}"], &[], "a b", None),
        (&["%{INT:n}"], &[], "", None),
    ];
    for (patterns, aliases, input, want) in rows {
        let g = whole(patterns, aliases).unwrap();
        let want = want.map(|(i, f)| {
            let f = f.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned()));
            (i, f.collect::<Vec<_>>())
        });
        assert_eq!(
            won(&g, input),
            want,
            "{patterns:?} {aliases:?} on {input:?}"
        );
    }
    // The default span takes the match that starts earliest instead.
    let part = Grok::builder("grok:p")
        .pattern("=%{INT:n}")
        .pattern("%{WORD:w}=")
        .build()
        .unwrap();
    assert_eq!(won(&part, "k=5"), Some((1, vec![("w".into(), "k".into())])));
    // So does an earlier pattern that matches part of the line.
    let part = grok(&["%{WORD:a}", "%{WORD:a} %{WORD:b}"]);
    assert_eq!(won(&part, "x y"), Some((0, vec![("a".into(), "x".into())])));
}

#[test]
fn an_alias_that_reaches_itself_or_nothing_says_why() {
    let cycle = whole(&["%{A}"], &[("A", "x%{B}"), ("B", "%{A}")]);
    assert!(
        matches!(cycle, Err(GrokBuildError::Expand { index: 0, source: GrokError::Cycle(ref n) }) if n == "A"),
        "{cycle:?}"
    );
    let unknown = whole(&["%{A}"], &[("A", "%{NOPE}")]);
    assert!(
        matches!(unknown, Err(GrokBuildError::Expand { source: GrokError::Unknown(ref n), .. }) if n == "NOPE"),
        "{unknown:?}"
    );
}

#[test]
fn aliases_load_from_json_and_a_later_definition_wins() {
    let mut a = Library::empty();
    a.add("A", "x");
    a.add_json(r#"{"A": "%{B}y", "B": "z"}"#).unwrap();
    a.add_json(r#"{"B": "q"}"#).unwrap();
    let g = Grok::builder("grok:j")
        .pattern("%{A:a}")
        .aliases(a.clone())
        .span(Span::Whole)
        .build()
        .unwrap();
    assert_eq!(won(&g, "qy"), Some((0, vec![("a".into(), "qy".into())])));
    assert_eq!(won(&g, "x"), None);
    for bad in ["[]", r#"{"A": 1}"#, "{", ""] {
        let mut b = a.clone();
        assert!(matches!(b.add_json(bad), Err(GrokError::Json(_))), "{bad}");
        assert_eq!(b.get("A"), Some("%{B}y"), "{bad} added nothing");
    }
}

#[test]
fn an_unknown_name_expands_to_the_definition_asked_for() {
    let lenient = |p: &str| {
        Grok::builder("grok:u")
            .pattern(p)
            .dialect(Dialect::Oniguruma)
            .unknown(".+?")
            .build()
            .unwrap()
    };
    let g = lenient("%{NOPE:f} x");
    assert_eq!(parse(&g, "ab x"), text(&[("f", "ab")]));
    assert_eq!(g.blocked(), [None]);
    // A name inside a definition, and a known one beside it.
    let mut lib = Library::default();
    lib.add("PAIR", "%{MISSING}=%{INT:v}");
    let g = Grok::builder("grok:u")
        .pattern("^%{PAIR}$")
        .library(lib)
        .unknown(".+?")
        .build()
        .unwrap();
    assert_eq!(parse(&g, "k=12"), text(&[("v", "12")]));
    assert_eq!(parse(&g, "=12"), None);
    // Without it the build says which name.
    assert!(matches!(
        Grok::builder("grok:u").pattern("%{NOPE:f}").build(),
        Err(GrokBuildError::Expand { source: GrokError::Unknown(ref n), .. }) if n == "NOPE"
    ));
}

/// The winning pattern's place in the list, on the default span.
#[test]
fn parse_indexed_names_the_pattern_that_won() {
    let g = grok(&["%{INT:late}", "x %{WORD:early}"]);
    assert_eq!(
        won(&g, "x a 23"),
        Some((1, vec![("early".into(), "a".into())]))
    );
    assert_eq!(won(&g, "23"), Some((0, vec![("late".into(), "23".into())])));
    assert_eq!(won(&g, "x"), None);
    let anchored = grok(&["^%{INT:n}", "^%{WORD:w}"]);
    assert_eq!(
        won(&anchored, "ab"),
        Some((1, vec![("w".into(), "ab".into())]))
    );
}

#[test]
fn empty_captures_are_dropped_on_the_default_span_too() {
    let g = Grok::builder("grok:e")
        .pattern("^%{WORD:a}(?: %{INT:b})?=%{DATA:c}$")
        .drop_empty(true)
        .build()
        .unwrap();
    assert_eq!(parse(&g, "hi="), text(&[("a", "hi")]));
    assert_eq!(
        parse(&g, "hi 3=x"),
        text(&[("a", "hi"), ("b", "3"), ("c", "x")])
    );
}

/// `IPV4` range-checks octets as the reference grok does, on native steps,
/// with `validate` on or off.
#[test]
fn ipv4_range_checks_octets_on_native_steps() {
    let build = |p: &str, validate: bool| {
        Grok::builder("grok:v")
            .pattern(p)
            .validate(validate)
            .strict(true)
            .build()
            .unwrap()
    };
    let rows: &[(&str, &str, bool)] = &[
        // (pattern, line, matches)
        ("^%{IPV4:x}$", "999.1.1.1", false),
        ("^%{IPV4:x}$", "256.0.0.1", false),
        ("^%{IPV4:x}$", "01.2.3.4", true),
        ("^%{IPV4:x}$", "001.002.003.004", true),
        ("^%{IPV4:x}$", "255.255.255.255", true),
        ("^%{IPV4:x}$", "0.0.0.0", true),
        ("^%{IPV4:x}$", "1.2.3.4x", false),
        ("^%{IPV4:x}$", "1.2.3", false),
        ("^%{IPV4:x}$", "10.0.0.7:443", false),
        ("^%{IPV4:x}$", "1.2.3.0001", false),
        ("^%{IP:x}$", "999.1.1.1", false),
        ("^%{IP:x}$", "fe80::1", true),
        ("^%{IP:x}$", "192.168.1.255", true),
        ("^%{IPORHOST:x}$", "999.1.1.1", true),
        ("%{IPV4:x}", "from 1.2.3.256 to 10.0.0.1", true),
    ];
    for &(pattern, line, want) in rows {
        for validate in [true, false] {
            let got = parse(&build(pattern, validate), line);
            assert_eq!(
                got.is_some(),
                want,
                "{pattern} on {line:?}, validate {validate}"
            );
        }
    }
    assert_eq!(
        parse(&build("%{IPV4:x}", false), "from 1.2.3.256 to 10.0.0.1"),
        parse(&build("%{IPV4:x}", false), "to 10.0.0.1"),
        "a bad address is skipped for the next"
    );
}

/// The value of the field `x` in `g`'s parse of `line`.
fn x_of(g: &Grok, line: &str) -> Option<String> {
    parse(g, line)?
        .into_iter()
        .find(|(name, ..)| name == "x")
        .map(|(_, value, _)| value)
}

/// `wide_ipv6_zone` ends an `IPV6` zone at the end of the line, on native
/// steps, and off leaves the bounded zone.
#[test]
fn wide_ipv6_zone_runs_a_zone_to_the_end_of_the_line() {
    // (pattern, line, field with the wide zone, field without)
    let rows: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        (
            "^%{IPV6:x}$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0 up"),
            None,
        ),
        (
            "^%{IPV6:x}$",
            "fe80::1%eth0",
            Some("fe80::1%eth0"),
            Some("fe80::1%eth0"),
        ),
        ("^%{IPV6:x}!$", "fe80::1%a b!", Some("fe80::1%a b"), None),
        (
            "^%{IPV6:x} up$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0"),
            Some("fe80::1%eth0"),
        ),
        (
            "%{IPV6:x}",
            "ip fe80::1%eth0/1 up",
            Some("fe80::1%eth0/1 up"),
            Some("fe80::1%eth0"),
        ),
        (
            "%{IPV6:x}",
            "fe80::1%a b\nc",
            Some("fe80::1%a b"),
            Some("fe80::1%a"),
        ),
        ("%{IPV6:x}", "fe80::1%", Some("fe80::1"), Some("fe80::1")),
        ("^%{IPV6:x}$", "::1", Some("::1"), Some("::1")),
        (
            "^%{IP:x}$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0 up"),
            None,
        ),
        ("^%{IP:x}$", "10.0.0.1", Some("10.0.0.1"), Some("10.0.0.1")),
        (
            "^%{IPORHOST:x}$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0 up"),
            None,
        ),
        (
            "^%{IPORHOST:x}$",
            "db-1.example.com",
            Some("db-1.example.com"),
            Some("db-1.example.com"),
        ),
    ];
    for dialect in [Dialect::Rust, Dialect::Oniguruma] {
        let build = |p: &str, wide: bool| {
            Grok::builder("grok:z")
                .pattern(p)
                .dialect(dialect)
                .wide_ipv6_zone(wide)
                .strict(true)
                .build()
                .unwrap()
        };
        for &(pattern, line, wide, bounded) in rows {
            for (on, want) in [(true, wide), (false, bounded)] {
                let got = x_of(&build(pattern, on), line);
                let at = format!("{dialect:?} {pattern} on {line:?}, wide {on}");
                assert_eq!(got.as_deref(), want, "{at}");
                let by_regex = parse_by_regex(&build(pattern, on), line);
                assert_eq!(
                    by_regex,
                    parse(&build(pattern, on), line),
                    "{at} by the regex"
                );
            }
        }
    }
}

/// `validate` with `wide_ipv6_zone` takes the address whole, as `validate`
/// does, and runs its zone to the end of the line. `IP` keeps the octet check
/// and `IPORHOST` its host name.
#[test]
fn validate_and_wide_ipv6_zone_take_the_address_whole_with_a_wide_zone() {
    // (pattern, line, field with both, field with validate alone)
    let rows: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        (
            "^%{IPV6:x}$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0 up"),
            None,
        ),
        (
            "^%{IPV6:x} up$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0"),
            Some("fe80::1%eth0"),
        ),
        (
            "%{IPV6:x}",
            "::ffff:1.2.3.4%eth0 up",
            Some("::ffff:1.2.3.4%eth0 up"),
            Some("::ffff:1.2.3.4%eth0"),
        ),
        ("%{IPV6:x}", "fe80::1x%eth0", None, None),
        (
            "%{IPV6:x}",
            "from 1::2::3 to 2001:db8::7%a b",
            Some("2001:db8::7%a b"),
            Some("2001:db8::7%a"),
        ),
        ("%{IPV6:x}", "fe80::1%", Some("fe80::1"), Some("fe80::1")),
        (
            "^%{IP:x}$",
            "64:ff9b::1.2.3.4%a b",
            Some("64:ff9b::1.2.3.4%a b"),
            None,
        ),
        ("^%{IP:x}$", "999.1.1.1", None, None),
        ("^%{IP:x}$", "10.0.0.1", Some("10.0.0.1"), Some("10.0.0.1")),
        (
            "%{IP:x}",
            "src=2001:db8::1x dst=10.0.0.1",
            Some("10.0.0.1"),
            Some("10.0.0.1"),
        ),
        (
            "^%{IPORHOST:x}$",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0 up"),
            None,
        ),
        (
            "^%{IPORHOST:x}$",
            "999.1.1.1",
            Some("999.1.1.1"),
            Some("999.1.1.1"),
        ),
        ("%{IPORHOST:x}", "1::2::3", Some("1"), Some("1")),
        (
            "^%{IPV6:x}:%{INT:p}$",
            "fe80::1%eth0:80",
            Some("fe80::1%eth0"),
            Some("fe80::1%eth0"),
        ),
        (
            "%{IPV6:x}",
            "at 1::2%a:3 up",
            Some("1::2%a:3 up"),
            Some("1::2%a"),
        ),
    ];
    for dialect in [Dialect::Rust, Dialect::Oniguruma] {
        let build = |p: &str, wide: bool| {
            Grok::builder("grok:vz")
                .pattern(p)
                .dialect(dialect)
                .validate(true)
                .wide_ipv6_zone(wide)
                .strict(true)
                .build()
                .unwrap()
        };
        for &(pattern, line, both, validate) in rows {
            for (wide, want) in [(true, both), (false, validate)] {
                let g = build(pattern, wide);
                let at = format!("{dialect:?} {pattern} on {line:?}, wide {wide}");
                assert_eq!(x_of(&g, line).as_deref(), want, "{at}");
                assert_eq!(
                    parse_by_regex(&g, line),
                    parse(&g, line),
                    "{at} by the regex"
                );
            }
        }
    }
}

/// `atomic_number` gives no digit back to what follows. A pattern the steps
/// show can't tell builds as it was, and any other is refused.
#[test]
fn atomic_number_builds_where_no_digit_can_be_given_back() {
    for dialect in [Dialect::Rust, Dialect::Oniguruma] {
        let build = |p: &str, span: Span, atomic: bool| {
            Grok::builder("grok:a")
                .pattern(p)
                .dialect(dialect)
                .span(span)
                .atomic_number(atomic)
                .strict(true)
                .build()
        };
        for (pattern, span, line, want) in [
            (
                "^%{NUMBER:x} %{WORD:w}$",
                Span::Part,
                "12.5 up",
                Some("12.5"),
            ),
            (
                "^%{NUMBER:x}%{GREEDYDATA:g}",
                Span::Part,
                "12.5.7",
                Some("12.5"),
            ),
            ("^%{BASE10NUM:x}$", Span::Part, "-.5", Some("-.5")),
            ("^%{NUMBER:x}-3$", Span::Part, "12-3", Some("12")),
            ("%{NUMBER:x}ms", Span::Part, "took 15ms", Some("15")),
            ("^%{NUMBER:x}$", Span::Part, "1.", None),
            // A whole-line pattern ends in the end of the input, and a run that
            // may be empty takes whatever a shorter number would leave it.
            ("%{NUMBER:x}.*", Span::Whole, "1.5a", Some("1.5")),
            (
                "%{NUMBER:x}[a-z0-9.]{0,3}",
                Span::Whole,
                "12abc",
                Some("12"),
            ),
            ("%{NUMBER:x}[a-z0-9.]{0,3}", Span::Whole, "12abcd", None),
            // A word starts with a word character, which a boundary after a
            // digit never lets through.
            (
                "%{NUMBER:x}%{SPACE}%{WORD:w}",
                Span::Whole,
                "1.5 up",
                Some("1.5"),
            ),
            ("%{NUMBER:x}\\b\\w+", Span::Whole, "1.5.up", None),
            // The boundary is at the end, where only the longest number is.
            ("%{NUMBER:x}\\b", Span::Whole, "1.5", Some("1.5")),
            ("%{NUMBER:x}\\b", Span::Whole, "1.5a", None),
        ] {
            for atomic in [true, false] {
                let g = build(pattern, span, atomic).unwrap();
                let at = format!("{dialect:?} {pattern} {span:?} on {line:?}, atomic {atomic}");
                assert_eq!(x_of(&g, line).as_deref(), want, "{at}");
                assert_eq!(
                    parse_by_regex(&g, line),
                    parse(&g, line),
                    "{at} by the regex"
                );
            }
        }
        // The default number takes 1234 and leaves the INT its 5.
        let gives_back = "^%{NUMBER:a}%{INT:b}$";
        let plain = build(gives_back, Span::Part, false).unwrap();
        assert_eq!(parse(&plain, "12345"), text(&[("a", "1234"), ("b", "5")]));
        // Each of these could take a digit or a point the number gave up: a
        // run of at least one, a literal or a class a digit can be, a rest
        // that starts with a boundary a point passes, a field a digit starts.
        for pattern in [
            gives_back,
            "%{NUMBER:a}.+",
            "%{NUMBER:a}.*0",
            "%{NUMBER:a}\\s*\\w+",
            "%{NUMBER:a}%{INT:b}",
            "%{NUMBER:a}\\.?\\b\\w+",
            "%{NUMBER:a}(?:%{WORD}|%{INT})",
        ] {
            for span in [Span::Part, Span::Whole] {
                let result = build(pattern, span, true);
                assert!(
                    matches!(result, Err(GrokBuildError::Atomic { index: 0, .. })),
                    "{dialect:?} {pattern} {span:?}: {result:?}"
                );
            }
        }
        // A boundary after the number holds before a point, so a shorter end
        // could take it, unless the line ends there.
        let result = build("%{NUMBER:a}\\b", Span::Part, true);
        assert!(
            matches!(result, Err(GrokBuildError::Atomic { index: 0, .. })),
            "{dialect:?}: {result:?}"
        );
        // A number defined as another name keeps the group that name lost.
        for definition in ["%{PORT}", "%{DATA}", "%{BASE10NUM}"] {
            let mut library = Library::default();
            library.add("NUMBER", definition);
            let result = Grok::builder("grok:a")
                .pattern("^%{NUMBER:a}%{PORT:b}$")
                .library(library)
                .dialect(dialect)
                .atomic_number(true)
                .build();
            assert!(
                matches!(result, Err(GrokBuildError::Atomic { index: 0, .. })),
                "{dialect:?} {definition}: {result:?}"
            );
        }
    }
}

/// An atomic number that could give digits back runs on the backtracking
/// engine when its pattern opts in, and gives none back there.
#[cfg(feature = "backtracking")]
#[test]
fn an_atomic_number_that_could_give_back_runs_on_the_backtracking_engine() {
    let build = |atomic: bool| {
        Grok::builder("grok:a")
            .atomic_number(atomic)
            .backtracking_pattern("^%{NUMBER:a}%{INT:b}$")
            .build()
            .unwrap()
    };
    let atomic = build(true);
    assert_eq!(atomic.tier(), Tier::Backtracking);
    assert_eq!(parse(&atomic, "12345"), None);
    assert_eq!(parse(&atomic, "12"), None);
    assert_eq!(parse(&atomic, "12-3"), text(&[("a", "12"), ("b", "-3")]));
    let plain = build(false);
    assert_eq!(parse(&plain, "12"), text(&[("a", "1"), ("b", "2")]));
}

/// `validate` reads `IPV6` and the IPv6 half of `IP` and `IPORHOST` whole: the
/// longest form, with no word character beside it. Each row is (pattern, line,
/// the address captured with validate, and without).
#[test]
fn validate_takes_an_ipv6_address_whole_on_native_steps() {
    let build = |p: &str, validate: bool| {
        Grok::builder("grok:v6")
            .pattern(p)
            .validate(validate)
            .strict(true)
            .build()
            .unwrap()
    };
    let rows: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        (
            "%{IPV6:x}",
            "from 2001:db8::1 ok",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
        ("%{IPV6:x}", "2001:db8::1x", None, Some("2001:db8::1")),
        ("%{IPV6:x}", "abcd:ef01::1g", None, Some("abcd:ef01::1")),
        ("%{IPV6:x}", "from 12345::1", None, Some("2345::1")),
        (
            "%{IPV6:x}",
            "::ffff:1.2.3.4",
            Some("::ffff:1.2.3.4"),
            Some("::ffff:1"),
        ),
        (
            "%{IPV6:x}",
            "64:ff9b::1.2.3.4",
            Some("64:ff9b::1.2.3.4"),
            Some("64:ff9b::1"),
        ),
        (
            "%{IPV6:x}",
            "fe80::1%eth0 up",
            Some("fe80::1%eth0"),
            Some("fe80::1%eth0"),
        ),
        (
            "^%{IPV6:x}$",
            "2001:db8::1",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
        (
            "^%{IPV6:x}$",
            "::ffff:1.2.3.4",
            Some("::ffff:1.2.3.4"),
            Some("::ffff:1.2.3.4"),
        ),
        ("^%{IPV6:x}$", "1::2::3", None, None),
        (
            "^%{IP:x}$",
            "64:ff9b::1.2.3.4",
            Some("64:ff9b::1.2.3.4"),
            Some("64:ff9b::1.2.3.4"),
        ),
        ("%{IP:x}", "src=2001:db8::1x", None, Some("2001:db8::1")),
        (
            "%{IP:x}",
            "src=12345::1 dst=10.0.0.1",
            Some("10.0.0.1"),
            Some("2345::1"),
        ),
        (
            "^%{IPORHOST:x}$",
            "64:ff9b::1.2.3.4",
            Some("64:ff9b::1.2.3.4"),
            Some("64:ff9b::1.2.3.4"),
        ),
        ("%{IPORHOST:x}:%{POSINT:p}", "[2001:db8::1]:443", None, None),
        (
            "\\[%{IPV6:x}\\]:%{POSINT:p}",
            "[2001:db8::1]:443",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
    ];
    for &(pattern, line, on, off) in rows {
        for (validate, want) in [(true, on), (false, off)] {
            let got = parse(&build(pattern, validate), line)
                .and_then(|fields| fields.into_iter().find(|f| f.0 == "x").map(|f| f.1));
            assert_eq!(
                got.as_deref(),
                want,
                "{pattern} on {line:?}, validate {validate}"
            );
        }
    }
}

/// With `validate`, an IPv6 address with a `:` or `.` beside it that would
/// extend it is no match, and the next branch at that start gets its turn. A
/// `:` or a sentence's `.` that extends nothing is fine. Each row is (pattern,
/// line, the value of `x` with validate, and without).
#[test]
fn validate_refuses_an_address_a_neighbour_would_extend() {
    let build = |p: &str, validate: bool| {
        Grok::builder("grok:v6g")
            .pattern(p)
            .validate(validate)
            .strict(true)
            .build()
            .unwrap()
    };
    let rows: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        ("%{IPV6:x}", "1::2::3", None, Some("1::2")),
        (
            "%{IPV6:x}",
            "1:2:3:4:5:6:7:8:9",
            None,
            Some("1:2:3:4:5:6:7:8"),
        ),
        (
            "%{IPV6:x}",
            "2001:db8::1.",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
        ("%{IPV6:x}", "2001:db8::1.5", None, Some("2001:db8::1")),
        (
            "%{IPV6:x}",
            "2001:db8::1: up",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
        (
            "%{IPV6:x}",
            "2001:db8::1:",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
        ("%{IPV6:x}", "::ffff:1.2.3.4.5", None, Some("::ffff:1")),
        (
            "%{IPV6:x}",
            "from 1::2::3 to 2001:db8::7",
            Some("2001:db8::7"),
            Some("1::2"),
        ),
        (
            "%{IPV6:x}",
            "[2001:db8::1]:443",
            Some("2001:db8::1"),
            Some("2001:db8::1"),
        ),
        ("^%{IPV6:x}$", "1::2::3", None, None),
        (
            "%{IP:x}",
            "1::2::3 10.0.0.1",
            Some("10.0.0.1"),
            Some("1::2"),
        ),
        ("%{IP:x}", "10.0.0.1:80", Some("10.0.0.1"), Some("10.0.0.1")),
        ("%{IPORHOST:x}", "1::2::3 web-01", Some("1"), Some("1::2")),
        (
            "^%{IPV6:x}:%{INT:p}$",
            "fe80::1%eth0:80",
            Some("fe80::1%eth0"),
            Some("fe80::1%eth0"),
        ),
        (
            "%{IPV6:x}",
            "at 1::2%a:3 up",
            Some("1::2%a"),
            Some("1::2%a"),
        ),
        (
            "%{IPORHOST:x}",
            "web-01:443",
            Some("web-01"),
            Some("web-01"),
        ),
    ];
    for &(pattern, line, on, off) in rows {
        for (validate, want) in [(true, on), (false, off)] {
            let g = build(pattern, validate);
            let value = |fields: Option<Vec<(String, String, Hint)>>| {
                fields.and_then(|f| f.into_iter().find(|f| f.0 == "x").map(|f| f.1))
            };
            let by_steps = value(parse(&g, line));
            let mut out = Fields::new();
            let regex_parsed = g.parse_regex(line.as_bytes(), &mut out).unwrap();
            let by_regex = (regex_parsed != Parsed::NoMatch)
                .then(|| {
                    out.iter()
                        .find(|(n, _)| *n == "x")
                        .map(|(_, v)| String::from_utf8_lossy(&v.bytes).into_owned())
                })
                .flatten();
            assert_eq!(
                by_steps.as_deref(),
                want,
                "{pattern} on {line:?}, validate {validate}"
            );
            assert_eq!(
                by_regex.as_deref(),
                want,
                "{pattern} regex tier on {line:?}, validate {validate}"
            );
        }
    }
}

/// Lines where vrl's `parse_grok`, on Oniguruma, and grippo differed over
/// 100,000 records, with upstream's answer: run with `wide_ipv6_zone` and
/// `atomic_number` on and `validate` off, and with no option where `plain`
/// says the answer is the same. Native steps, the regex tier and the backtracking
/// engine all give it.
#[test]
fn numbers_and_ipv4_start_and_end_where_upstream_does() {
    type Row<'r> = (&'r str, &'r str, Option<&'r [(&'r str, &'r str)]>, bool);
    let rows: &[Row<'_>] = &[
        ("%{NUMBER:n}", "+-1e3", Some(&[("n", "3")]), true),
        ("%{NUMBER:n}", "..42xhost.example", None, true),
        ("%{NUMBER:a}%{INT:b}", "1e310.0.0.1-10.0.0.10", None, false),
        (
            "%{IP:ip}",
            "10.0.0.1host.example",
            Some(&[("ip", "10.0.0.1")]),
            true,
        ),
        (
            "%{IP:ip}",
            "10.0.0.1fe80::110.0.0.1abc",
            Some(&[("ip", "10.0.0.1")]),
            true,
        ),
        (
            "%{IPV4:ip}",
            "abc10.0.0.1 x",
            Some(&[("ip", "10.0.0.1")]),
            true,
        ),
        ("%{IPV4:ip}", "110.0.0.1234", None, true),
        ("%{WORD:w}-%{NUMBER:n}", "build-42 x", None, true),
        (
            "%{WORD:w} %{NUMBER:n}",
            "build 42",
            Some(&[("w", "build"), ("n", "42")]),
            true,
        ),
        (
            "%{BASE10NUM:a}.%{INT:b}",
            "v1.2.3",
            Some(&[("a", "1.2"), ("b", "3")]),
            true,
        ),
        (
            "%{INT:a}:%{NUMBER:b}",
            "5:-3",
            Some(&[("a", "5"), ("b", "-3")]),
            true,
        ),
        (
            "%{IPORHOST:x}",
            "1::2::3 web-01",
            Some(&[("x", "1::2")]),
            true,
        ),
        // The `+` is before the number, whose own check refuses it.
        (r"\A%{IPV4}{0}[+]%{NUMBER:n}$", "+123", None, true),
        (
            r"\A%{IPV4}{0}[+]%{INT:n}$",
            "+123",
            Some(&[("n", "123")]),
            true,
        ),
        ("%{IPV4:ip}", "999.1.1.1", None, true),
        (
            "%{IP:ip}",
            "999.1.1.1 10.0.0.1",
            Some(&[("ip", "10.0.0.1")]),
            true,
        ),
        (
            "%{IPORHOST:h} %{WORD:w}",
            "999.1.1.1 up",
            Some(&[("h", "999.1.1.1"), ("w", "up")]),
            true,
        ),
        (
            "%{IPORHOST:h}:%{POSINT:p}",
            "10.0.0.1:80",
            Some(&[("h", "10.0.0.1"), ("p", "80")]),
            true,
        ),
    ];
    let builder = |upstream: bool| {
        let b = Grok::builder("grok:edges").dialect(Dialect::Oniguruma);
        if upstream {
            b.wide_ipv6_zone(true).atomic_number(true)
        } else {
            b
        }
    };
    for &(pattern, line, want, plain) in rows {
        let want = want.and_then(text);
        for upstream in [true, false].into_iter().filter(|&u| u || plain) {
            let at = format!("{pattern} on {line:?}, options {upstream}");
            match builder(upstream).pattern(pattern).build() {
                Ok(g) => {
                    assert_eq!(parse(&g, line), want, "{at}");
                    assert_eq!(parse_by_regex(&g, line), want, "{at}, regex tier");
                }
                Err(GrokBuildError::Atomic { .. }) if upstream => {}
                Err(e) => panic!("{at}: {e}"),
            }
            #[cfg(feature = "backtracking")]
            {
                let g = builder(upstream)
                    .backtracking_pattern(format!("{pattern}(?=)"))
                    .build()
                    .unwrap();
                assert_eq!(g.tier(), Tier::Backtracking, "{at}");
                assert_eq!(parse(&g, line), want, "{at}, backtracking");
            }
        }
    }
}

/// A shadowed record the steps hand to the regex, whose answer an edge check
/// refuses, runs fancy-regex once: the shadow reuses the regex's answer, so
/// the record's backtrack budget is spent once.
#[test]
fn a_shadowed_record_spends_the_backtrack_budget_once() {
    let g = Grok::builder("grok:shadow")
        .pattern("%{WORD:w}-%{NUMBER:n}")
        .shadow(std::num::NonZeroU32::MIN)
        .build()
        .unwrap();
    for (line, want) in [("build-42 x", None), ("a.b-7", None), ("no dash", None)] {
        let before = super::backtrack::SEARCHES.with(std::cell::Cell::get);
        assert_eq!(parse(&g, line), want, "{line:?}");
        let ran = super::backtrack::SEARCHES.with(std::cell::Cell::get) - before;
        assert!(ran <= 1, "{line:?} ran {ran} fancy-regex searches");
    }
    let refused = super::backtrack::SEARCHES.with(std::cell::Cell::get);
    parse(&g, "build-42 x");
    assert_eq!(
        super::backtrack::SEARCHES.with(std::cell::Cell::get) - refused,
        1,
        "an edge refusal runs fancy-regex once"
    );
}

/// A pattern with a lookaround field that fancy-regex refuses fails the
/// build, not the first record that needs fancy-regex. The linear engine takes
/// `(?-u:\b)` and fancy-regex refuses the unicode switch.
#[test]
fn a_pattern_fancy_regex_refuses_fails_the_build() {
    assert!(
        Grok::builder("grok:test")
            .pattern(r"%{WORD:w}(?-u:\b)")
            .build()
            .is_ok()
    );
    for patterns in [
        &[r"%{WORD:w}-%{NUMBER:n}(?-u:\b)"][..],
        &["%{WORD:w} %{INT:i}", r"%{WORD:w}-%{NUMBER:n}(?-u:\b)"],
    ] {
        let built = patterns
            .iter()
            .fold(Grok::builder("grok:test"), |b, p| b.pattern(*p))
            .build();
        assert!(
            matches!(built, Err(GrokBuildError::Regex(_))),
            "{patterns:?}: {built:?}"
        );
    }
}

/// Grok's exact reading of `line` as (field, value) pairs: each pattern's
/// expansion with its lookarounds as written, on fancy-regex, the earliest
/// match winning and a tie going to the pattern listed first.
fn by_fancy(patterns: &[&str], line: &str) -> Option<Vec<(String, String)>> {
    let lib = Library::default();
    patterns
        .iter()
        .filter_map(|p| {
            let e = expand(p, &lib, Dialect::Rust).unwrap();
            let re = fancy_regex::Regex::new(&e.regex).unwrap();
            let c = re.captures(line).unwrap()?;
            let fields: Vec<(String, String)> = re
                .capture_names()
                .enumerate()
                .filter_map(|(g, name)| {
                    let i: usize = name?.strip_prefix('g')?.parse().ok()?;
                    Some((e.captures[i].field.clone(), c.get(g)?.as_str().to_owned()))
                })
                .collect();
            Some((c.get(0)?.start(), fields))
        })
        .min_by_key(|(start, _)| *start)
        .map(|(_, fields)| fields)
}

/// Each pattern's own regex, for a list, builds on the first record the
/// regex answers, and not at build, and a lone pattern never builds one. The
/// answers are grok's exact reading on the first record and every later one,
/// and four threads that reach one at once build it once and answer alike.
#[test]
fn each_patterns_regex_builds_on_the_first_record_that_needs_it() {
    let builds = || super::parser::OWN_BUILDS.with(std::cell::Cell::get);
    let fancy_searches = || super::backtrack::SEARCHES.with(std::cell::Cell::get);
    // What a parse wrote, as (field, value) pairs.
    let pairs = |written: Written| -> Option<Vec<(String, String)>> {
        written.map(|f| f.into_iter().map(|(n, v, _)| (n, v)).collect())
    };
    let list = ["%{WORD:w}-%{NUMBER:n}", "%{WORD:w} %{INT:i}"];
    let lines = [
        "build-42 7",
        "x 5",
        "no-dash",
        "ab -12",
        "v-1.5 x",
        "n 12-3",
    ];
    for patterns in [&list[..1], &list[..]] {
        let (builds_before, fancy_before) = (builds(), fancy_searches());
        let g = grok(patterns);
        assert_eq!(
            builds(),
            builds_before,
            "{patterns:?}: built with the parser"
        );
        for line in lines {
            let want = by_fancy(patterns, line);
            assert_eq!(
                pairs(parse_by_regex(&g, line)),
                want,
                "{patterns:?} {line:?}"
            );
            assert_eq!(
                pairs(parse_by_regex(&g, line)),
                want,
                "{patterns:?} {line:?}"
            );
            assert_eq!(pairs(parse(&g, line)), want, "{patterns:?} {line:?}");
        }
        let want_builds = if patterns.len() > 1 {
            patterns.len()
        } else {
            0
        };
        assert_eq!(
            builds() - builds_before,
            want_builds,
            "{patterns:?}: each built once for a list"
        );
        assert!(
            fancy_searches() > fancy_before,
            "{patterns:?}: no line reached fancy-regex"
        );
    }
    // A record only the second pattern matches builds that one's regex alone.
    let before = builds();
    parse_by_regex(&grok(&list), "x 5");
    assert_eq!(builds() - before, 1);
    let before = builds();
    parse_by_regex(&grok(&list), lines[0]);
    let alone = builds() - before;
    let g = grok(&list);
    let start = std::sync::Barrier::new(4);
    let (answers, built): (Vec<Written>, Vec<usize>) = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    let before = builds();
                    let answer = parse_by_regex(&g, lines[0]);
                    (answer, builds() - before)
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).unzip()
    });
    assert_eq!(built.iter().sum::<usize>(), alone, "{built:?}");
    for answer in answers {
        assert_eq!(pairs(answer), by_fancy(&list, lines[0]));
    }
}

/// The shadow runs the regex first once the native-first latency, its
/// fallback to the regex included, passes twice the regex-only latency. A
/// sampled fallback books the regex's own time, read before the steps' whole
/// time, so the test scripts the two. One line in two is sampled, so the line
/// after the switch runs the regex first, refused or matched.
#[test]
fn shadowed_fallbacks_switch_to_the_regex_first_past_twice_its_time() {
    let build = |p: &str| {
        Grok::builder("grok:shadow")
            .pattern(p)
            .shadow(std::num::NonZeroU32::new(2).unwrap())
            .build()
            .unwrap()
    };
    let lines = [
        ("%{WORD:w}-%{NUMBER:n}", "build-42 x", None),
        (
            "%{IPORHOST:host} %{DATA:prog}: %{GREEDYDATA:msg}",
            "10.1.2.3.4 p: m",
            text(&[("host", "10.1.2.3.4"), ("prog", "p"), ("msg", "m")]),
        ),
    ];
    for (native, regex, switches) in [(300.0, 100.0, true), (200.0, 100.0, false)] {
        for &(pattern, line, ref want) in &lines {
            let g = build(pattern);
            for i in 0..31 {
                if i % 2 == 0 {
                    super::shadow::script(&[regex, native]);
                }
                assert_eq!(&parse(&g, line), want, "{pattern} on {line:?}");
            }
            let at = format!("{pattern}, native {native}, regex {regex}");
            assert_eq!(g.shadow_state(), Some((16, switches)), "{at}");
            let before = super::parser::REGEX_FIRST.with(std::cell::Cell::get);
            assert_eq!(&parse(&g, line), want, "{at}");
            let ran = super::parser::REGEX_FIRST.with(std::cell::Cell::get) - before;
            assert_eq!(ran, usize::from(switches), "{at}: regex-first runs");
        }
    }
}

/// The stock `SYSLOG5424PRI`, `PROG` and `MONGO3_SEVERITY` read as the legacy
/// files of logstash-patterns-core v4.3.4 (Apache-2.0,
/// <https://github.com/logstash-plugins/logstash-patterns-core/tree/v4.3.4/patterns/legacy>)
/// define them: `<%{NONNEGINT}>`, `[\x21-\x5a\x5c\x5e-\x7e]+` and `\w`.
/// `SYSLOG5424SD` stays the RFC 5424 reading, as their `\[%{DATA}\]+` ends at
/// an escaped `]` inside a value.
#[test]
fn four_stock_patterns_read_as_the_legacy_files_do() {
    let build = |p: &str| {
        Grok::builder("grok:s")
            .pattern(p)
            .library(Library::default())
            .dialect(Dialect::Oniguruma)
            .build()
            .unwrap()
    };
    let pri = build("^%{SYSLOG5424PRI}%{GREEDYDATA:rest}$");
    for (line, value) in [("<999>x", "999"), ("<01>x", "01"), ("<123456>x", "123456")] {
        assert_eq!(
            parse(&pri, line),
            text(&[("syslog5424_pri", value), ("rest", "x")]),
            "{line}"
        );
    }
    assert_eq!(parse(&pri, "<-1>x"), None);
    let prog = build("^%{PROG:p}%{GREEDYDATA:r}$");
    assert_eq!(parse(&prog, "a:b c"), text(&[("p", "a:b"), ("r", " c")]));
    let severity = build("^%{MONGO3_SEVERITY:s} %{GREEDYDATA:r}$");
    assert_eq!(parse(&severity, "x y"), text(&[("s", "x"), ("r", "y")]));
    let field = |pattern: &str, line: &str, name: &str| {
        parse(&build(pattern), line)
            .unwrap()
            .into_iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, v, _)| v)
    };
    let syslog = "Oct 11 22:14:15 host a:b: msg";
    assert_eq!(
        field("^%{SYSLOGLINE}$", syslog, "program").as_deref(),
        Some("a:b")
    );
    assert_eq!(
        field("^%{SYSLOGLINE}$", syslog, "message").as_deref(),
        Some("msg")
    );
    // (SD, the SD read when the line matches), each read by the steps and by
    // the compiled code as the regex reads it. A value escapes `"`, `\` and
    // `]`, and an unescaped `]` inside one is the pattern's reading too.
    let compiled = grok(&["^%{SYSLOG5424LINE}$"]);
    let steps = build("^%{SYSLOG5424LINE}$");
    for (sd, read) in [
        (r#"[a m="foo\] bar"]"#, Some(r#"[a m="foo\] bar"]"#)),
        (r#"[a m="say \"hi\""]"#, Some(r#"[a m="say \"hi\""]"#)),
        (r#"[a m="C:\\"]"#, Some(r#"[a m="C:\\"]"#)),
        (r#"[a m="x\"] y"]"#, Some(r#"[a m="x\"] y"]"#)),
        (r#"[a m="C:\\]x"]"#, Some(r#"[a m="C:\\]x"]"#)),
        (r#"[a m=""]"#, Some(r#"[a m=""]"#)),
        ("[x]", Some("[x]")),
        (
            r#"[x][a@1 m="1" n="2"][b@2 o="3"]"#,
            Some(r#"[x][a@1 m="1" n="2"][b@2 o="3"]"#),
        ),
        (r#"[a m="v""#, None),
        (r#"[a m="v" n="w""#, None),
        (r#"[a m="a"b"]"#, None),
        (r#"[a m="v\"]"#, None),
        ("[a m=v]", None),
        ("[a b]", None),
        ("[]", None),
        (r#"[a m="v"] [b n="w"]"#, Some(r#"[a m="v"]"#)),
    ] {
        let line = format!("<34>1 - host app proc msgid {sd} message");
        let want = parse_by_regex(&compiled, &line);
        let got = want.as_ref().and_then(|w| {
            w.iter()
                .find(|(n, _, _)| n == "syslog5424_sd")
                .map(|(_, v, _)| v.as_str())
        });
        assert_eq!(got, read, "{line}");
        assert_eq!(parse(&compiled, &line), want, "compiled on {line}");
        assert_eq!(parse(&steps, &line), want, "steps on {line}");
        assert!(
            compiled
                .stock_says(line.as_bytes())
                .is_some_and(|s| s.is_some()),
            "the compiled code leaves {line} to the regex"
        );
    }
    // The steps run a held loop's passes in turn, so 200 elements, or a value
    // of 360 characters, are theirs to settle.
    for sd in [
        r#"[a m="1"]"#.repeat(200),
        format!(r#"[a m="{}"]"#, r#"x\"y"#.repeat(90)),
    ] {
        let line = format!("<34>1 - host app proc msgid {sd} message");
        let want = parse_by_regex(&compiled, &line);
        assert!(want.is_some(), "{line}");
        assert_eq!(parse(&steps, &line), want, "steps on {line}");
        assert_eq!(
            steps.native_outcome(line.as_bytes()).map(|o| o.0),
            Some(super::plan::Outcome::Matched),
            "{line}"
        );
    }
    // Every RFC 5424 line of the corpus: the compiled code settles each ASCII
    // one, and it and the steps write what the regex does.
    let files = [
        ("own-syslog", "5424/dovecot.log"),
        ("own-syslog", "5424/named.log"),
        ("own-syslog", "5424/postfix.log"),
        ("own-syslog", "5424/sshd.log"),
        ("own-syslog", "5424/system.log"),
        ("own-syslog", "5424/vsftpd.log"),
        ("jc", "tests/fixtures/generic/syslog-5424.out"),
        (
            "jc",
            "tests/fixtures/generic/syslog-5424-escaped-backslash.out",
        ),
        ("jc", "tests/fixtures/generic/syslog-5424-long-sd.out"),
        ("logtriage", "samples/syslog/malicious/syslog_port_scan.log"),
    ];
    let (mut matched, mut with_sd) = (0, 0);
    for (source, path) in files {
        let bytes = crate::sub::grok::shared_tests::corpus::file_bytes(source, path);
        for (_, line) in crate::sub::grok::shared_tests::corpus::lines(&bytes) {
            let line = std::str::from_utf8(line).unwrap();
            let want = parse_by_regex(&compiled, line);
            assert_eq!(parse(&compiled, line), want, "{source} {path}: {line}");
            assert_eq!(
                parse(&steps, line),
                want,
                "steps on {source} {path}: {line}"
            );
            if line.is_ascii() {
                assert!(
                    compiled
                        .stock_says(line.as_bytes())
                        .is_some_and(|s| s.is_some()),
                    "{source} {path}: {line}"
                );
            }
            matched += usize::from(want.is_some());
            with_sd +=
                usize::from(want.is_some_and(|w| w.iter().any(|(n, _, _)| n == "syslog5424_sd")));
        }
    }
    assert!(
        matched > 400 && with_sd >= 14,
        "{matched} lines, {with_sd} with SD"
    );
}

#[test]
fn names_collect_a_list_unless_only_one_branch_can_take_part() {
    let g = grok(&["%{WORD:x} %{WORD:x}"]);
    assert_eq!(parse(&g, "a b"), text(&[("x", "a"), ("x", "b")]));
    let g = grok(&["(?:%{INT:v}|%{WORD:v})"]);
    assert_eq!(parse(&g, "abc"), text(&[("v", "abc")]));
}

#[test]
fn a_group_that_took_no_part_writes_nothing_and_an_empty_one_writes_empty() {
    let g = grok(&["^%{WORD:a}(?: %{INT:b})?=%{DATA:c}$"]);
    assert_eq!(parse(&g, "hi="), text(&[("a", "hi"), ("c", "")]));
    assert_eq!(
        parse(&g, "hi 3=x"),
        text(&[("a", "hi"), ("b", "3"), ("c", "x")])
    );
}

/// The parser drops a group repeated zero times, and each field after it keeps its own text.
#[test]
fn a_group_repeated_zero_times_moves_no_field() {
    let want = text(&[("a", "hi"), ("b", "3")]);
    for pattern in [
        "(x){0}%{WORD:a} (y){0}%{INT:b}",
        "(?<w>x){0}%{WORD:a} (?:(?<v>y)){0}%{INT:b}",
        "%{WORD:w}{0}%{WORD:a} (?:%{INT:v}=){0}%{INT:b}",
    ] {
        let g = grok(&[pattern]);
        assert_eq!(parse(&g, "hi 3"), want, "{pattern}");
        assert_eq!(parse_by_regex(&g, "hi 3"), want, "{pattern}");
        let g = grok(&["=%{WORD:z}", pattern]);
        assert_eq!(parse(&g, "hi 3"), want, "{pattern} in a list");
        #[cfg(feature = "backtracking")]
        {
            let look = format!("{pattern}(?!~)");
            let g = Grok::builder("grok:b").backtracking_pattern(&look).build();
            assert_eq!(parse(&g.unwrap(), "hi 3"), want, "{look}");
        }
    }
}

#[test]
fn a_type_suffix_sets_the_hint() {
    let g = grok(&["%{INT:n:int} %{NUMBER:f:float} %{WORD:b:boolean}"]);
    assert_eq!(
        parse(&g, "1 2.5 true"),
        Some(vec![
            ("n".into(), "1".into(), Hint::Int),
            ("f".into(), "2.5".into(), Hint::Float),
            ("b".into(), "true".into(), Hint::Bool),
        ])
    );
    // The spellings whole-line grok functions use, in a whole-line list.
    let g = whole(&["%{INT:n:integer} %{NUMBER:f:number} %{INT:i:int}"], &[]).unwrap();
    let mut out = Fields::new();
    g.parse(b"-7 2.5 3", &mut out).unwrap();
    let hints: Vec<(&str, Hint)> = out.iter().map(|(n, v)| (n, v.hint)).collect();
    assert_eq!(
        hints,
        [("n", Hint::Int), ("f", Hint::Float), ("i", Hint::Int)]
    );
}

#[test]
fn a_typed_capture_reads_as_the_number_its_suffix_names() {
    use crate::sub::grok::number::Number;
    let g = grok(&[
        "%{INT:n:int} %{NUMBER:f:float} %{NUMBER:t} %{NUMBER:i:int} %{NUMBER:g:float} %{INT:u:long} %{INT:x:long}",
    ]);
    let mut out = Fields::new();
    let line = b"007 3 4 2.5 2.5 18446744073709551615 18446744073709551616";
    g.parse(line, &mut out).unwrap();
    let number = |name: &str| out.get(name).unwrap().number();
    assert_eq!(number("n"), Some(Number::Int(7)));
    assert_eq!(
        number("f"),
        Some(Number::Float(3.0)),
        "whole text, Float hint"
    );
    assert_eq!(number("t"), None, "no suffix is text");
    assert_eq!(number("i"), None, "2.5 is no whole number");
    assert_eq!(number("g"), Some(Number::Float(2.5)));
    assert_eq!(number("u"), Some(Number::UInt(u64::MAX)));
    assert_eq!(number("x"), None, "past u64");
}

#[test]
fn the_pcre_dialect_reads_patterns_written_for_it() {
    let rows: [(&str, &str, &[(&str, &str)]); 9] = [
        // `\<` and `\>` are the brackets, in a class too.
        (r"\<%{INT:n}\>", "<7>", &[("n", "7")]),
        (r"to=\<(?<to>[^\>\s]+)\>", "to=<a@b.c>", &[("to", "a@b.c")]),
        // A `{` that opens no interval is the brace.
        (
            r#"^{"time":"%{INT:t}"}"#,
            r#"{"time":"12"}"#,
            &[("t", "12")],
        ),
        (r"v=({.+?})", "v={a}", &[]),
        // An interval stays one, and `{,n}` is `{0,n}`.
        (r"a{2}b{,2}(?<n>\d)", "aab5", &[("n", "5")]),
        // A `[` in a class is the bracket, and `[:name:]` still a class.
        (r"(?<p>[\w [\]]+)!", "a [b]!", &[("p", "a [b]")]),
        (r"(?<k>[[:alpha:][]+)=", "a[b=", &[("k", "a[b")]),
        // A branch-reset group is a plain group: each branch names the field.
        (
            r#"^(?|"(?<d>[^"]+)"|(?<d>\S+)) x"#,
            r#""a b" x"#,
            &[("d", "a b")],
        ),
        (r#"^(?|"(?<d>[^"]+)"|(?<d>\S+)) x"#, "ab x", &[("d", "ab")]),
    ];
    for (pattern, input, want) in rows {
        let g = Grok::builder("grok:p")
            .pattern(pattern)
            .dialect(Dialect::Pcre)
            .build()
            .unwrap();
        assert_eq!(parse(&g, input), text(want), "{pattern} on {input}");
    }
    // As written, `\<` is a word boundary, so the brackets needn't be there.
    let angled = |dialect| {
        let g = Grok::builder("grok:a")
            .pattern(r"\<%{INT:n}\>")
            .dialect(dialect)
            .build();
        parse(&g.unwrap(), "7")
    };
    assert_eq!(angled(Dialect::Rust), text(&[("n", "7")]));
    assert_eq!(angled(Dialect::Pcre), None);
    // A library definition isn't PCRE: `UNIXPATH` nests a class.
    let path = Grok::builder("grok:u")
        .pattern("%{UNIXPATH:p}")
        .dialect(Dialect::Pcre)
        .build();
    assert_eq!(
        parse(&path.unwrap(), "/var/log"),
        text(&[("p", "/var/log")])
    );
}

#[test]
fn the_oniguruma_dialect_reads_patterns_written_for_it() {
    let onig = |p: &str| {
        Grok::builder("grok:o")
            .pattern(p)
            .dialect(Dialect::Oniguruma)
            .build()
            .unwrap()
    };
    // `\<` and `\>` are the brackets.
    assert_eq!(
        parse(&onig(r"\<%{INT:a}\.%{INT:b}\>"), "<0.222>"),
        text(&[("a", "0"), ("b", "222")])
    );
    // `^` and `$` match at lines.
    assert_eq!(
        parse(&onig("^%{WORD:w}$"), "one two\nthree"),
        text(&[("w", "three")])
    );
    // `(?m)` lets `.` cross a newline.
    assert_eq!(
        parse(&onig("(?m)a%{GREEDYDATA:r}"), "a1\n2"),
        text(&[("r", "1\n2")])
    );
    // `\h` is a hex digit.
    assert_eq!(
        parse(&onig("%{RUUID:id}"), "id=0123456789abcdef0123456789ABCDEF"),
        text(&[("id", "0123456789abcdef0123456789ABCDEF")])
    );
    // A `{` that opens no interval is the brace, `{,n}` is `{0,n}`, and
    // `(?'name'...)` is a named group.
    assert_eq!(
        parse(&onig("^{%{DATA:x}}$"), "{abc}"),
        text(&[("x", "abc")])
    );
    assert_eq!(
        parse(&onig(r"k={%{WORD:x}} a{,2}b x{2}"), "k={v} aab xx"),
        text(&[("x", "v")])
    );
    assert_eq!(parse(&onig("a{,2}b"), "aaab"), Some(Vec::new()));
    assert_eq!(parse(&onig("^a{,2}b"), "aaab"), None);
    assert_eq!(
        parse(&onig("(?'k.v'[0-9]+)"), "n=42"),
        text(&[("k.v", "42")])
    );
    // Names and suffixes in the Oniguruma dialect's form.
    let typed = |p: &str, input: &str| {
        let mut out = Fields::new();
        onig(p).parse(input.as_bytes(), &mut out).unwrap();
        out.iter()
            .map(|(n, v)| (n.to_owned(), v.hint))
            .collect::<Vec<_>>()
    };
    for (p, field, hint) in [
        (r"(?<INT:n.c:int>\d+)", "n.c", Hint::Int),
        (r"(?<n:long>\d+)", "n", Hint::Int),
        (r"(?<n:ip>\d+)", "n:ip", Hint::Text),
        ("%{INT:n:ip}", "n", Hint::Text),
        ("%{INT:n:}", "n", Hint::Text),
    ] {
        assert_eq!(typed(p, "42"), vec![(field.to_owned(), hint)], "{p}");
    }
    // Rust's dialect reads the same patterns as written.
    assert_eq!(parse(&grok(&["^%{WORD:w}$"]), "one two\nthree"), None);
}

#[test]
fn the_oniguruma_line_break_is_one_break_whatever_the_platform() {
    let onig = |p: &str| {
        Grok::builder("grok:r")
            .pattern(p)
            .dialect(Dialect::Oniguruma)
            .build()
            .unwrap()
    };
    // Each break `\R` takes, and what it doesn't: one break only, and not `R`.
    let between = onig(r"a\Rb");
    for (input, hit) in [
        ("a\r\nb", true),
        ("a\nb", true),
        ("a\rb", true),
        ("a\x0bb", true),
        ("a\x0cb", true),
        ("a\u{85}b", true),
        ("a\u{2028}b", true),
        ("a\u{2029}b", true),
        ("ab", false),
        ("a b", false),
        ("aRb", false),
        ("a\n\nb", false),
        ("a\r\n\r\nb", false),
        ("a\n\rb", false),
    ] {
        assert_eq!(parse(&between, input).is_some(), hit, "{input:?}");
    }
    // `\R` has no native step, and the Rust dialect and a class don't take it.
    assert_eq!(between.tier(), crate::sub::grok::tier::Tier::Regex);
    assert!(Grok::builder("grok:r").pattern(r"a\Rb").build().is_err());
    assert!(
        Grok::builder("grok:r")
            .pattern(r"a[\R]b")
            .dialect(Dialect::Oniguruma)
            .build()
            .is_err()
    );
    // The regex gives back the `\n` of a pair, Oniguruma doesn't.
    assert!(parse(&onig(r"a\R\nb"), "a\r\nb").is_some());
    // Windows text reads as its LF twin, and GREEDYDATA keeps its `\r`.
    let (crlf, lf) = crate::sub::grok::shared_tests::windows_text::event_4688();
    let (crlf, lf) = (
        String::from_utf8(crlf).unwrap(),
        String::from_utf8(lf).unwrap(),
    );
    let names = onig(r"Account Name:\s+%{DATA:name}\R\s+Account Domain:\s+%{DATA:domain}\R");
    let want = text(&[("name", "Administrator"), ("domain", "ATTACKRANGE")]);
    assert_eq!(parse(&names, &crlf), want);
    assert_eq!(parse(&names, &lf), want);
    let greedy = onig(r"Account Name:\s+%{GREEDYDATA:name}");
    assert_eq!(parse(&greedy, &crlf), text(&[("name", "Administrator\r")]));
    assert_eq!(parse(&greedy, &lf), text(&[("name", "Administrator")]));
}

/// Code points apart by spaces or newlines in one `\x{...}` or `\o{...}` are
/// those characters in turn, and `(?x)` skips comments but not a class's `#`,
/// as Oniguruma reads them.
#[test]
fn oniguruma_code_points_and_flags_read_as_oniguruma_reads_them() {
    let onig = |p: &str| {
        Grok::builder("grok:x")
            .pattern(p)
            .dialect(Dialect::Oniguruma)
            .build()
    };
    for (pattern, input, want) in [
        (r"^(?<m>\x{41 42})$", "AB", Some("AB")),
        (r"(?x)^(?<m>\x{41 42})$", "AB", Some("AB")),
        (r"(?x)^(?<m>\x{41 42})$", "\u{4142}", None),
        (r"^(?<m>\x{4142})$", "\u{4142}", Some("\u{4142}")),
        (r"^(?<m>\x{00000041})$", "A", Some("A")),
        ("^(?<m>\\x{41  0042\n43})$", "ABC", Some("ABC")),
        (r"^(?<m>\x{41 42 })$", "AB", Some("AB")),
        (r"^(?<m>\o{101 102})$", "AB", Some("AB")),
        (r"^(?<m>\o{101})$", "A", Some("A")),
        // A repeat takes the last code point.
        (r"^(?<m>\x{41 42}+)$", "ABB", Some("ABB")),
        (r"^(?<m>\x{41 42}+)$", "ABAB", None),
        // In a class a `-` between two code points is a range.
        (r"^(?<m>[\x{41 43-45}]+)$", "ADE", Some("ADE")),
        (r"^(?<m>[\x{41 43-45}]+)$", "B", None),
        (r"^(?<m>[\o{101 103-105}]+)$", "ADE", Some("ADE")),
        (r"^(?<m>[-\x{43-45}]+)$", "-D", Some("-D")),
        (r"^(?<m>[A-\x{43 45}]+)$", "BE", Some("BE")),
        // `(?x)` skips a comment, and a `#` or space in a class is the character.
        ("(?x)^(?<m>a+) # \\x{41 zz}\n$", "aa", Some("aa")),
        ("(?ix)^(?<m>A+) # \\x{41 zz}\n$", "aa", Some("aa")),
        (r"(?x)^(?<m>[#a ]+)$", "a# a", Some("a# a")),
        (r"(?x)^(?<m>\#a)$", "#a", Some("#a")),
        (r"^(?<m>a#b)$", "a#b", Some("a#b")),
        // `\s` takes the space and `\S` leaves it out, in a class or not.
        (r"(?x)^(?<m>a\sb)$", "a b", Some("a b")),
        (r"(?x)^(?<m>a[\s]b)$", "a b", Some("a b")),
        (r"(?x)^(?<m>\S)$", " ", None),
        (r"(?x)^(?<m>[\S])$", " ", None),
        (r"(?x)^(?<m>\S)$", "a", Some("a")),
        // A final `$` allows one line terminator, past what `(?x)` skips after it.
        (r"^(?<m>a)$", "a\r", Some("a")),
        ("(?x)^(?<m>a)$ ", "a\r", Some("a")),
        ("(?x)^(?<m>a)$ # end", "a\r\n", Some("a")),
        ("^(?<m>a)$ ", "a\r", None),
        // An escaped backslash leaves the `$` after it a final `$`, and an
        // escaped `$` is the character.
        (r"^(?<m>a\\)$", "a\\\r\n", Some("a\\")),
        (r"^(?<m>a\$)$", "a$\n", Some("a$")),
        // An `m` in any flag group lets `.` cross a newline.
        (r"(?im)^(?<m>a.b)$", "A\nb", Some("A\nb")),
    ] {
        assert_eq!(
            parse(&onig(pattern).unwrap(), input),
            want.and_then(|m| text(&[("m", m)])),
            "{pattern:?} on {input:?}"
        );
    }
    // Each code point is 1 to 8 hex or 1 to 11 octal digits naming a
    // character, and a range ends at one, or the build fails.
    for pattern in [
        r"\x{41 110000}",
        r"\x{41 D800}",
        r"\x{41 zz}",
        r"\x{41 }",
        r"\x{ 41}",
        "\\x{41\t42}",
        r"\x{41 123456789}",
        r"\x{}",
        r"\x{000000041}",
        r"\x{D800}",
        r"\x{110000}",
        r"[\x{000000041}]",
        r"\x{41-43}",
        r"[\x{41-}]",
        r"[\x{41-43-45}]",
        r"[A-\x{43-45}]",
        r"[\d-\x{43-45}]",
        r"\o{101 8}",
        r"\o{4200000}",
        r"\o{101 154000}",
        r"\o{101 777777777777}",
        r"\o{101 }",
        // Past the group `(?x)` scopes, or after `(?-x)`, `#` is the character.
        r"(?x:a)# \x{41 zz}",
        r"(?x)(?-x)# \x{41 zz}",
    ] {
        assert!(
            matches!(
                onig(pattern),
                Err(GrokBuildError::Expand {
                    source: GrokError::CodePoints(_),
                    ..
                })
            ),
            "{pattern:?}"
        );
    }
}

#[test]
fn the_signature_comes_from_the_literals_every_match_starts_with() {
    let g = grok(&["CEF:%{INT:v}", "LEEF:%{INT:v}"]);
    assert!(g.signature().may_match(b"x CEF:1"));
    assert!(!g.signature().may_match(b"syslog line"));
    assert!(grok(&["%{IP:a}"]).signature().is_literal_free());
}

#[test]
fn lookaround_is_refused_on_the_linear_engine() {
    let built = Grok::builder("grok:x").pattern("(?<=a)%{WORD:f}").build();
    assert!(matches!(built, Err(GrokBuildError::Regex(_))));
    assert!(matches!(
        Grok::builder("grok:x").build(),
        Err(GrokBuildError::Empty)
    ));
}

/// A lone pattern runs its steps before the regex while lines mostly match
/// from the start, and the answer is the same either way.
#[test]
fn a_lone_pattern_stops_trying_first_on_a_run_of_misses() {
    let g = Grok::builder("grok:f")
        .pattern("%{INT:n} %{WORD:w}$")
        .build()
        .unwrap();
    let hit = text(&[("n", "7"), ("w", "up")]);
    assert!(g.tries_first());
    assert_eq!(parse(&g, "7 up"), hit);
    for _ in 0..40 {
        assert_eq!(parse(&g, "no match here"), None);
    }
    assert!(!g.tries_first());
    // A match later in the line counts against a first try too.
    assert_eq!(parse(&g, "x 7 up"), hit);
    assert!(!g.tries_first());
    for _ in 0..20 {
        assert_eq!(parse(&g, "7 up"), hit);
    }
    assert!(g.tries_first());
}

/// Where every pattern can only match at the start, a first try settles a
/// miss with the regex's answer. A miss walks the line where the DFA rejects
/// it for less, so a run of misses turns the first try off, for interpreted
/// steps and compiled code alike, and a run of hits turns it back on.
#[test]
fn a_run_of_settled_misses_turns_the_first_try_off() {
    // The access line is after Apache's example: <https://httpd.apache.org/docs/2.4/logs.html>.
    let apache = r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.gif HTTP/1.0" 200 2326 "-" "curl/8""#;
    let apache_late =
        r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.gif HTTP/1.0" OK 2326"#;
    let rows: [(&[&str], &[&str], &[&str]); 3] = [
        (
            &["^%{INT:n} %{WORD:w}$"],
            &["no match here!", "7", "x=", "a b c"],
            &["7 up", "7 \u{e9}t\u{e9}"],
        ),
        (
            &[
                "^%{INT:n} %{WORD:w}$",
                "^x=%{INT:x}",
                "^%{WORD:a} %{WORD:b}$",
            ],
            &["no match here!", "7", "x=", "a b c"],
            &["7 up", "x=12 y", "a b", "7 \u{e9}t\u{e9}"],
        ),
        (
            &["^%{COMBINEDAPACHELOG}$"],
            &[r#"{"level":"info"}"#, apache_late],
            &[apache],
        ),
    ];
    for (patterns, misses, hits) in rows {
        let g = grok(patterns);
        assert!(g.tries_first(), "{patterns:?}");
        for _ in 0..40 {
            for line in misses {
                assert_eq!(parse(&g, line), None, "{line}");
                assert_eq!(parse_by_regex(&g, line), None, "{line}");
            }
        }
        assert!(!g.tries_first(), "{patterns:?}");
        for _ in 0..20 {
            for line in hits {
                assert_eq!(parse(&g, line), parse_by_regex(&g, line), "{line}");
            }
        }
        assert!(g.tries_first(), "{patterns:?}");
    }
    assert!(
        grok(&["^%{COMBINEDAPACHELOG}$"])
            .explain()
            .contains("compiled code")
    );
}

/// A pattern whose steps leave a line open hasn't won it, though a later one
/// matches it, so a run of such lines turns that pattern's steps off and keeps
/// them off.
#[test]
fn an_open_first_try_loses_the_line_to_a_later_plan() {
    use super::plan::First;
    let g = grok(&[
        "^%{IPORHOST:host} %{DATA:prog}: %{GREEDYDATA:msg}[!?]$",
        "^%{GREEDYDATA:rest}$",
    ]);
    let line = "10.1.2.3.4 p: m";
    assert_eq!(g.first_and_located(line.as_bytes()).unwrap().0, First::Open);
    assert!(g.tries_pattern(0), "the steps start on");
    for _ in 0..64 {
        assert_eq!(parse(&g, line), parse_by_regex(&g, line));
    }
    for n in 0..64 {
        assert!(!g.tries_pattern(0), "line {n}");
        assert_eq!(parse(&g, line), parse_by_regex(&g, line));
    }
}

/// Oniguruma's `x*+`, `x++` and `x?+` never give a character back, in a
/// definition too, `x{1,2}+` repeats the counted `x` and `x{2}?` is an option.
/// C Oniguruma 6.9.10 in its Ruby syntax gives each answer, but for `\pL`,
/// which it reads as a plain `p`.
#[cfg(feature = "backtracking")]
#[test]
fn oniguruma_possessive_repeats_read_as_c_oniguruma_reads_them() {
    let rows: [(&str, &str, bool); 34] = [
        ("[^ ]*+-", "a-", false),
        ("a++b", "aab", true),
        ("a++a", "aa", false),
        ("a?+a", "a", false),
        ("a?+a", "aa", true),
        ("a{1,2}+b", "aaaab", true),
        ("^a{1,2}+a$", "aa", true),
        ("^a{1,2}+a$", "aaaaa", true),
        ("^a{2}+$", "aaaa", true),
        ("^a{,2}+a$", "aaaa", true),
        ("^a{1,2}++a$", "aaaa", false),
        ("^a+?+a$", "aaa", true),
        ("^(?:ab)*+ab$", "abab", false),
        ("^(?:b|[ab]{1,2})+a$", "baaa", true),
        ("(?x)^a+ +a$", "aaa", true),
        ("^a{2}?b$", "b", true),
        ("^a{2}?b$", "ab", false),
        ("^(?:ab){2}?b$", "b", true),
        ("^a{1,2}?a$", "aaa", true),
        ("^%{HELD}a$", "aa", false),
        // A second quantifier repeats an escape whole, and the last of a run.
        (r"^\x41{2}?$", "", true),
        (r"^\x41{2}?$", "AA", true),
        (r"^\x41{2}?$", "A", false),
        (r"^\u0041{2}?$", "AA", true),
        (r"^\pL{2}?$", "", true),
        (r"^\pL{2}?$", "ab", true),
        (r"^\pL{2}?$", "a", false),
        (r"^\x{41 42}{2}?$", "A", true),
        (r"^\x{41 42}{2}?$", "ABB", true),
        (r"^\x{41 42}{2}?$", "", false),
        (r"^\x{41 42}{2}?$", "AB", false),
        (r"^\o{101 102}{2}?$", "A", true),
        (r"^\p{Lu}{2}?$", "AB", true),
        (r"^\p{Lu}{2}?$", "A", false),
    ];
    // The rows only a backtracking build takes.
    let refused = [
        "[^ ]*+-",
        "a++a",
        "a?+a",
        "^a{1,2}++a$",
        "^(?:ab)*+ab$",
        "^%{HELD}a$",
    ];
    let mut library = Library::default();
    library.add("HELD", "a++");
    for (pattern, line, hit) in rows {
        let start = || {
            let all = Grok::builder("grok:possessive").library(library.clone());
            all.dialect(Dialect::Oniguruma)
        };
        match start().pattern(pattern).build() {
            Ok(g) if !refused.contains(&pattern) => {
                assert_eq!(parse(&g, line).is_some(), hit, "{pattern} on {line}");
            }
            Err(GrokBuildError::Possessive { .. }) if refused.contains(&pattern) => {}
            built => panic!("{pattern}: {:?}", built.map(|_| ())),
        }
        // The lookahead puts it on the engine that keeps a possessive repeat.
        for pattern in [pattern.to_owned(), format!("{pattern}(?=)")] {
            let g = start().backtracking_pattern(&*pattern).build().unwrap();
            assert_eq!(
                parse(&g, line).is_some(),
                hit,
                "{pattern} on {line}, opted in"
            );
        }
    }
}

/// A possessive repeat never gives a character back. Where the next step
/// could use one, the greedy repeat would match lines the engine doesn't.
#[test]
fn a_possessive_repeat_builds_only_where_it_is_the_greedy_one() {
    for dialect in [Dialect::Pcre, Dialect::Oniguruma] {
        possessive_repeats_in(dialect);
    }
}

fn possessive_repeats_in(dialect: Dialect) {
    let pcre = |p: &str| Grok::builder("grok:p").pattern(p).dialect(dialect);
    // What follows can't start with a character of the run, or always matches.
    let rows: [(&str, &str, &[(&str, &str)]); 3] = [
        (
            r#""(?<q>[^"]*+)" (?<n>\d++)!"#,
            r#""a b" 42!"#,
            &[("q", "a b"), ("n", "42")],
        ),
        (r"ip=(?<ip>\d{1,3}+)", "ip=1234", &[("ip", "123")]),
        (r"(?<w>\w?+)-", "a-", &[("w", "a")]),
    ];
    for (pattern, input, want) in rows {
        // Oniguruma has no possessive count.
        if dialect == Dialect::Oniguruma && pattern.contains('}') {
            continue;
        }
        let g = pcre(pattern).build().unwrap();
        assert_eq!(g.blocked(), [None], "{pattern}");
        assert_eq!(parse(&g, input), text(want), "{pattern} on {input}");
    }
    // `\w++\w` matches nothing in PCRE, and `ab` as the greedy repeat.
    let gives_back = r"(?<a>\w++)\w";
    assert!(matches!(
        pcre(gives_back).build(),
        Err(GrokBuildError::Possessive { index: 0, .. })
    ));
    // As written it's a repeat of a repeat, which gives back.
    let rust = Grok::builder("grok:r").pattern(gives_back).build().unwrap();
    assert_eq!(parse(&rust, "ab"), text(&[("a", "a")]));
    #[cfg(feature = "backtracking")]
    {
        let g = Grok::builder("grok:b")
            .backtracking_pattern(gives_back)
            .dialect(dialect)
            .build()
            .unwrap();
        assert_eq!(g.tier(), Tier::Backtracking);
        assert_eq!(parse(&g, "ab"), None);
    }
}

#[cfg(feature = "backtracking")]
#[test]
fn a_pattern_that_opts_in_runs_on_backtracking() {
    let look = "(?<=id=)%{WORD:id}";
    assert!(matches!(
        Grok::builder("grok:b").pattern(look).build(),
        Err(GrokBuildError::Regex(_))
    ));
    let g = Grok::builder("grok:b")
        .backtracking_pattern(look)
        .build()
        .unwrap();
    assert_eq!(g.tier(), Tier::Backtracking);
    assert!(g.explain().starts_with("0: backtracking"));
    assert_eq!(parse(&g, "x id=abc"), text(&[("id", "abc")]));
    assert_eq!(parse(&g, "x ix=abc"), None);
    let mut out = Fields::new();
    assert!(matches!(
        g.parse(b"\xff id=abc", &mut out),
        Ok(Parsed::Done)
    ));
    // A backreference by name follows its group's new name.
    for dialect in [Dialect::Rust, Dialect::Oniguruma] {
        let quoted = Grok::builder("grok:b")
            .backtracking_pattern(r#"(?<q>['"])%{WORD:w}\k<q>"#)
            .dialect(dialect)
            .build()
            .unwrap();
        assert_eq!(
            parse(&quoted, r#"say "hi""#),
            text(&[("q", "\""), ("w", "hi")])
        );
        assert_eq!(parse(&quoted, r#"say "hi'"#), None);
    }
    // The last turn of a repeated group, not the first.
    let turns = Grok::builder("grok:b")
        .backtracking_pattern("^(?<n>[0-9]+?)*(?!z)")
        .build()
        .unwrap();
    assert_eq!(parse(&turns, "12 x"), text(&[("n", "2")]));
    // A pattern that opts in but needs no backtracking stays linear.
    let plain = Grok::builder("grok:b")
        .backtracking_pattern("%{WORD:w}")
        .build()
        .unwrap();
    assert_ne!(plain.tier(), Tier::Backtracking);
}

#[cfg(feature = "backtracking")]
#[test]
fn the_earliest_match_wins_across_both_engines() {
    let list = |first: &str, second: &str, backtrack_first: bool| {
        let b = Grok::builder("grok:b");
        let b = if backtrack_first {
            b.backtracking_pattern(first).pattern(second)
        } else {
            b.pattern(first).backtracking_pattern(second)
        };
        b.build().unwrap()
    };
    let look = "(?=b)b%{INT:look}";
    // The linear pattern starts earlier.
    assert_eq!(
        parse(&list("a%{INT:lin}", look, false), "xa1b2"),
        text(&[("lin", "1")])
    );
    // The backtracking pattern starts earlier.
    assert_eq!(
        parse(&list("c%{INT:lin}", look, false), "b1c2"),
        text(&[("look", "1")])
    );
    // A tie goes to the pattern listed first, whichever engine it runs on.
    assert_eq!(
        parse(&list("b%{INT:lin}", look, false), "b1"),
        text(&[("lin", "1")])
    );
    // And with a second linear pattern, by each one's own place in the list.
    let three = Grok::builder("grok:b")
        .pattern("z%{INT:first}")
        .backtracking_pattern(look)
        .pattern("b%{INT:third}")
        .build()
        .unwrap();
    assert_eq!(parse(&three, "b1"), text(&[("look", "1")]));
    assert_eq!(parse(&three, "z7"), text(&[("first", "7")]));
    assert_eq!(
        parse(&list(look, "b%{INT:lin}", true), "b1"),
        text(&[("look", "1")])
    );
}

#[cfg(feature = "backtracking")]
#[test]
fn a_blown_backtracking_budget_is_a_limit() {
    let g = Grok::builder("grok:b")
        .backtracking_pattern(r"^((a|a)*)\1c")
        .build()
        .unwrap();
    let mut out = Fields::new();
    let line = "a".repeat(40);
    assert!(matches!(
        g.parse(line.as_bytes(), &mut out),
        Err(ParseError::Limit { .. })
    ));
}

/// fancy-regex's optimiser stays off for a repeat it rewrites, however many
/// groups a reference writes round it. Rewritten, `(?:\d+(?:\.\d+)?)+` reads
/// `1.2.3`, and `(?:(\d+)+,)\1` misses `12,2`.
#[cfg(feature = "backtracking")]
#[test]
fn a_repeat_the_optimiser_rewrites_is_read_as_written() {
    let mut library = Library::default();
    library.add("DEC", r"\d+(?:\.\d+)?");
    library.add("AB", "a+(?:ba+)?");
    for (pattern, line, hit) in [
        (r"^(?=\d)(?:%{DEC})+$", "1.2.3", false),
        (r"^(?=\d)(?:%{DEC})+$", "1.23", true),
        (r"^(?=a)(?:(?:%{AB}))+$", "ababa", false),
        (r"^(?=a)(?:(?:%{AB}))+$", "abaa", true),
        (r"^(?:(\d+)+,)\1$", "12,2", true),
        (r"^(?:(\d+)+,)\1$", "12,1", false),
    ] {
        let g = Grok::builder("grok:rewritten")
            .library(library.clone())
            .backtracking_pattern(pattern)
            .build()
            .unwrap();
        assert_eq!(parse(&g, line).is_some(), hit, "{pattern} on {line}");
    }
}

/// Regexes of the kind an expansion holds: groups in groups, repeated and not.
fn shapes() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::collection::vec;
    use proptest::sample::select;
    use proptest::strategy::Strategy;
    let quant = || select(&["", "", "+", "+", "*", "?", "?", "{2}", "+?"][..]);
    let atom = (select(&["a", "a", "a", "b", "[ab]"][..]), quant());
    let atom = atom.prop_map(|(a, q)| format!("{a}{q}"));
    atom.prop_recursive(5, 24, 3, move |inner| {
        let open = select(&["(?:", "(?:", "(?:", "(?i:", "(?P<g0>"][..]);
        let branch = proptest::bool::weighted(0.1);
        (open, vec(inner, 1..3), branch, quant()).prop_map(|(open, parts, branch, q)| {
            let parts = parts.join(if branch { "|" } else { "" });
            format!("{open}{parts}){q}")
        })
    })
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(400_000))]

    /// The text shortcut never leaves the optimiser on for a tree it would rewrite.
    #[test]
    fn a_repeat_read_from_the_text_is_one_the_tree_keeps(regex in shapes()) {
        if super::plan::keeps_repeats(&regex).is_some()
            && let Ok(tree) = fancy_regex::Expr::parse_tree(&regex)
        {
            let rewritten = crate::sub::grok::strmatch::repeats_rewritten(&tree.expr);
            proptest::prop_assert!(!rewritten, "{}", regex);
        }
    }
}

/// A pattern that ends in a lookahead runs on the regex crate, so long text
/// with no end marker is a miss, not a limit.
#[cfg(feature = "backtracking")]
#[test]
fn a_trailing_lookahead_misses_long_text_within_the_limit() {
    let g = Grok::builder("grok:b")
        .backtracking_pattern(r"note:(?<body>.*\s)*(?=end_marker:)")
        .build()
        .unwrap();
    let miss = format!("note: {}", "one two three\n".repeat(500));
    let mut out = Fields::new();
    let missed = g.parse(miss.as_bytes(), &mut out);
    assert!(matches!(missed, Ok(Parsed::NoMatch)), "{missed:?}");
    assert_eq!(
        parse(&g, "note: one\ntwo\nend_marker: x"),
        text(&[("body", "two\n")])
    );
}

#[test]
fn only_named_fields_are_capture_slots() {
    use regex_automata::PatternID;
    use regex_automata::meta::Regex;
    let lib = Library::default();
    let mut checked = 0;
    for name in lib.names() {
        let e = expand_linear(&format!("%{{{name}:f}}"), &lib, Dialect::Rust).unwrap();
        let Ok(regex) = Regex::new(&e.regex) else {
            continue;
        };
        let slots = regex.group_info().group_len(PatternID::ZERO) - 1;
        assert_eq!(
            slots,
            e.captures.len() + e.edges.len(),
            "{name}: {}",
            e.regex
        );
        checked += 1;
    }
    assert!(checked > 300, "only {checked} definitions built");
    // A numbered backreference counts groups as written, so they stay.
    let kept = expand(r"((a|b)*)\1c", &lib, Dialect::Rust).unwrap();
    assert_eq!(kept.regex, r"((a|b)*)\1c");
    let plain = expand("(a|b)+c", &lib, Dialect::Rust).unwrap();
    assert_eq!(plain.regex, "(?:a|b)+c");
}

/// Patterns a literal prefilter has got wrong elsewhere: an optional
/// character kept as required, a group's name read as text, an empty group
/// and an empty alternative.
#[test]
fn a_signature_never_rules_out_a_line_the_pattern_matches() {
    for (pattern, line) in [
        ("colou?r=%{INT:n}", "color=5"),
        ("(?<level>warn)ing %{INT:n}", "warning 5"),
        ("a()b%{INT:n}", "ab5"),
        ("(?:x|)y%{INT:n}", "y5"),
        ("%{WORD:w}(?:\\.)?end", "abc.end"),
        ("^(?:)a%{INT:n}", "a5"),
    ] {
        let g = grok(&[pattern]);
        assert!(parse(&g, line).is_some(), "{pattern} matches {line:?}");
        assert!(
            g.signature().may_match(line.as_bytes()),
            "{pattern}: the signature rules out {line:?}"
        );
    }
}

/// Each of grippo's own definitions reads its format's documented example,
/// natively where it lowers, and the same as the regex.
///
/// The ALB, S3 and VPC flow records are AWS's examples (the S3 checksum one
/// cut short): <https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html>,
/// <https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html>
/// and <https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html>.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of examples")]
fn grippo_definitions_read_their_formats_examples() {
    let alb = concat!(
        "http 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 ",
        "192.168.131.39:2817 10.0.0.1:80 0.000 0.001 0.000 200 200 34 366 ",
        "\"GET http://www.example.com:80/ HTTP/1.1\" \"curl/7.46.0\" - - ",
        "arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067 ",
        "\"Root=1-58337262-36d228ad5d99923122bbe354\" \"-\" \"-\" ",
        "0 2018-07-02T22:22:48.364000Z \"forward\" \"-\" \"-\" \"10.0.0.1:80\" \"200\" \"-\" \"-\" ",
        "TID_1234abcd5678ef90 \"-\" \"-\" \"-\"",
    );
    let ingress = concat!(
        "10.0.0.7 - - [27/Nov/2026:13:55:36 +1100] \"GET /a HTTP/1.1\" 200 612 \"-\" \"curl/8.0\" ",
        "78 0.004 [default-web-80] [] 10.1.0.5:80, 10.1.0.6:80 612, 612 0.003, 0.001 502, 200 ",
        "2c5e7e1f0b2d4e9a",
    );
    let redirected = concat!(
        "10.0.0.7 - - [27/Nov/2026:13:55:36 +1100] \"GET /a HTTP/1.1\" 200 612 \"-\" \"curl/8.0\" ",
        "78 0.004 [default-web-80] [] 192.168.1.1:80, unix:/tmp/sock : 192.168.10.1:80 ",
        "0, 0 : 612 0.003, 0.001 : 0.002 502, 502 : 200 2c5e7e1f0b2d4e9a",
    );
    // The first record of the S3 page, and its one for a checksum job.
    let s3 = concat!(
        "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be amzn-s3-demo-bucket1 ",
        "[06/Feb/2019:00:00:38 +0000] 192.0.2.3 ",
        "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be 3E57427F3EXAMPLE ",
        "REST.GET.VERSIONING - \"GET /amzn-s3-demo-bucket1?versioning HTTP/1.1\" 200 - 113 - 7 - ",
        "\"-\" \"S3Console/0.4\" - ",
        "s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 ",
        "ECDHE-RSA-AES128-GCM-SHA256 AuthHeader amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com ",
        "TLSV1.2 arn:aws:s3:us-west-1:123456789012:accesspoint/example-AP Yes us-east-1",
    );
    let s3_later = format!("{s3} new-field -");
    let s3_checksum = concat!(
        "7cd47ef2be amzn-s3-demo-bucket [06/Feb/2019:00:00:38 +0000] - ",
        "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be ",
        "e5042925-b524-4b3b-a869-f3881e78ff3a S3.COMPUTE.OBJECT.CHECKSUM example-object ",
        "- - - - 1048576 - - - - - bPf7qjG4XwYdPgDQTl72GW== - - - - - - - -",
    );
    // A record of Zeek's own baseline, and the two layouts before it.
    let zeek = concat!(
        "1357000000.123456\tCHhAvVGS1DHFjwGM9\t0.0.0.0\t68\t255.255.255.255\t67\tudp\tdhcp\t",
        "5.099034\t1560\t0\tS0\tT\tT\t0\tD\t6\t1728\t0\t0\t-\t17",
    );
    let zeek_21 = zeek.strip_suffix("\t17").unwrap();
    let zeek_20 = zeek_21.replacen("\tT\tT\t", "\tT\t", 1);
    let rfc5424 = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 -";
    let rows: &[(&str, &str, &[(&str, &str)])] = &[
        (
            "KLOG",
            "I1103 11:57:31.739339   24395 google.cc:2341] Command line: ./some_prog",
            &[
                ("level", "I"),
                ("thread", "24395"),
                ("file", "google.cc"),
                ("message", "Command line: ./some_prog"),
            ],
        ),
        (
            "GLOG",
            "W20261127 13:55:36.000012 7 main.cc:12] disk at 91%",
            &[
                ("level", "W"),
                ("year", "2026"),
                ("line", "12"),
                ("message", "disk at 91%"),
            ],
        ),
        (
            "GLOG",
            "I1103 11:57:31.739339 24395 my file.cc:2341] Command line: ./some_prog",
            &[("month", "11"), ("day", "03"), ("file", "my file.cc")],
        ),
        (
            "KLOG",
            "I1103 11:57:31.739339 24395 my file.cc:2341] ok",
            &[("day", "03"), ("file", "my file.cc"), ("line", "2341")],
        ),
        (
            "S3_ACCESS_LOG",
            s3,
            &[("acl_required", "Yes"), ("source_region", "us-east-1")],
        ),
        (
            "S3_ACCESS_LOG",
            &s3_later,
            &[("source_region", "us-east-1"), ("rest", "new-field -")],
        ),
        (
            "S3_ACCESS_LOG",
            s3_checksum,
            &[("object_size", "1048576"), ("source_region", "-")],
        ),
        (
            "BRO_CONN",
            zeek,
            &[
                ("local_orig", "T"),
                ("local_resp", "T"),
                ("missed_bytes", "0"),
                ("history", "D"),
                ("ip_proto", "17"),
            ],
        ),
        (
            "BRO_CONN",
            zeek_21,
            &[
                ("local_resp", "T"),
                ("missed_bytes", "0"),
                ("tunnel_parents", "-"),
            ],
        ),
        (
            "BRO_CONN",
            &zeek_20,
            &[
                ("local_orig", "T"),
                ("missed_bytes", "0"),
                ("orig_pkts", "6"),
            ],
        ),
        ("SYSLOG5424LINE", rfc5424, &[("syslog5424_msgid", "ID47")]),
        (
            "SYSLOG5424LINE",
            &format!("{rfc5424}  indented"),
            &[("syslog5424_msg", " indented")],
        ),
        (
            "INGRESS_NGINX",
            redirected,
            &[
                (
                    "upstream_addr",
                    "192.168.1.1:80, unix:/tmp/sock : 192.168.10.1:80",
                ),
                ("upstream_response_length", "0, 0 : 612"),
                ("upstream_status", "502, 502 : 200"),
                ("req_id", "2c5e7e1f0b2d4e9a"),
            ],
        ),
        (
            "NGINX_ERROR",
            "2026/11/27 13:55:36 [error] 1234#0: *5 open() \"/var/www/x\" failed (2: No such file or directory)",
            &[("level", "error"), ("pid", "1234"), ("connection", "5")],
        ),
        (
            "INGRESS_NGINX",
            ingress,
            &[
                ("upstream_addr", "10.1.0.5:80, 10.1.0.6:80"),
                ("upstream_status", "502, 200"),
                ("req_id", "2c5e7e1f0b2d4e9a"),
            ],
        ),
        (
            "VPC_FLOW_V2",
            "2 123456789010 eni-1235b8ca123456789 172.31.16.139 172.31.16.21 20641 22 6 20 4249 1418530010 1418530070 ACCEPT OK",
            &[
                ("srcaddr", "172.31.16.139"),
                ("dstport", "22"),
                ("action", "ACCEPT"),
                ("log_status", "OK"),
            ],
        ),
        (
            "ALB_ACCESS_LOG",
            alb,
            &[
                ("type", "http"),
                ("client", "192.168.131.39:2817"),
                ("request", "GET http://www.example.com:80/ HTTP/1.1"),
                ("actions_executed", "forward"),
            ],
        ),
    ];
    for &(name, line, want) in rows {
        let g = Grok::builder("grok:own")
            .pattern(format!("^%{{{name}}}$"))
            .build()
            .unwrap();
        let got = parse(&g, line).unwrap_or_else(|| panic!("{name} misses its example"));
        for (field, value) in want {
            assert!(
                got.iter().any(|(f, v, _)| f == field && v == value),
                "{name}: {field} isn't {value:?} in {got:?}"
            );
        }
        let mut out = Fields::new();
        let by_regex = g.parse_regex(line.as_bytes(), &mut out).unwrap();
        assert_ne!(by_regex, Parsed::NoMatch, "{name}");
        let regex: Vec<(String, String)> = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        let native: Vec<(String, String)> = got.into_iter().map(|(n, v, _)| (n, v)).collect();
        assert_eq!(native, regex, "{name}");
    }
    // Another version's record has its own fields in its own order.
    let v3 = "3 123456789010 eni-1235b8ca123456789 172.31.16.139 172.31.16.21 20641 22 6 20 4249 1418530010 1418530070 ACCEPT OK";
    assert_eq!(parse(&grok(&["%{VPC_FLOW_V2}"]), v3), None);
    let v12 = v3.replacen('3', "12", 1);
    assert_eq!(parse(&grok(&["%{VPC_FLOW_V2}"]), &v12), None);
    // A message left out isn't one that's empty.
    let absent = parse(&grok(&["^%{SYSLOG5424LINE}$"]), rfc5424).unwrap();
    assert!(
        absent.iter().all(|(n, ..)| n != "syslog5424_msg"),
        "{absent:?}"
    );
    // Structured data ends the line or a space follows it, so a line it breaks off in misses.
    let open = grok(&["%{SYSLOG5424LINE}"]);
    for (rest, reads) in [
        ("-", true),
        (r#"[a x="1"] An event"#, true),
        (r#"[a x="1"][b y="un"escaped"] An application event"#, false),
        ("-garbage", false),
    ] {
        let line = rfc5424.replacen("ID47 -", &format!("ID47 {rest}"), 1);
        assert_eq!(parse(&open, &line).is_some(), reads, "{line}");
        assert_eq!(parse(&open, &line), parse_by_regex(&open, &line), "{line}");
    }
}

/// The third-party pattern files grippo's own definitions replace, kept
/// outside the repo and named by `GRIPPO_ORACLE_DIR`, with grippo's definition
/// of each name they leave out. `None` when the variable or a file is missing,
/// and the comparison with them is skipped.
#[cfg(feature = "backtracking")]
fn third_party_library(names: &[&str]) -> Option<Library> {
    let dir = std::env::var_os("GRIPPO_ORACLE_DIR")?;
    let mut bundled = Library::default();
    for name in names {
        bundled.add_file(&std::fs::read_to_string(std::path::Path::new(&dir).join(name)).ok()?);
    }
    Some(bundled)
}

/// Whether `name` in `lib` matches all of `line`, or why nothing can say.
#[cfg(feature = "backtracking")]
fn accepts(lib: &Library, name: &str, line: &str) -> Result<bool, String> {
    let e = expand(&format!("^%{{{name}}}$"), lib, Dialect::Rust).map_err(|e| e.to_string())?;
    let regex = fancy_regex::Regex::new(&e.regex).map_err(|e| e.to_string())?;
    regex.is_match(line).map_err(|e| e.to_string())
}

/// Adds to `wrong` each hit `name` in `own` misses and each miss it matches,
/// and prints the lines where `bundled` answers differently. The lines are its
/// hits, its misses and those only compared.
#[cfg(feature = "backtracking")]
fn compare<S: AsRef<str>>(
    own: &Library,
    bundled: Option<&Library>,
    name: &str,
    lines: [&[S]; 3],
    wrong: &mut Vec<String>,
) {
    for (lines, want) in lines.into_iter().zip([Some(true), Some(false), None]) {
        for line in lines.iter().map(AsRef::as_ref) {
            let answer = accepts(own, name, line).unwrap_or_else(|e| panic!("{name}: {e}"));
            if want.is_some_and(|want| want != answer) {
                wrong.push(format!("{name} gives {answer} on {line:?}"));
            }
            let other = bundled.map(|lib| accepts(lib, name, line));
            if other.as_ref().is_some_and(|other| *other != Ok(answer)) {
                println!("DIFF {name} {line:?}: own {answer}, bundled {other:?}");
            }
        }
    }
}

/// Each base definition holds its hits and misses, and every line where it
/// answers differently from the bundled `grok-patterns` text is printed.
#[cfg(feature = "backtracking")]
#[test]
#[allow(clippy::too_many_lines, reason = "one table of 32 definitions")]
fn base_definitions_hold_their_lines_and_report_where_the_bundled_ones_differ() {
    let bundled = third_party_library(&["grok-patterns"]);
    let own = Library::default();
    // (name, lines it must match, lines it must not, lines only compared)
    #[allow(clippy::type_complexity, reason = "a literal table")]
    let rows: &[(&str, &[&str], &[&str], &[&str])] = &[
        ("USER", &["root", "a.b-c_d"], &["a b", ""], &[]),
        (
            "QS",
            &[r#""a b""#, "'x'", r#""a\"b""#],
            &["abc", r#""open"#],
            &[],
        ),
        ("DATA", &["", "anything at all"], &[], &[]),
        (
            "BASE16FLOAT",
            &["1A", "0x1F.8", "-.5", "+0Xff.", "3.14"],
            &["", "g1", "1.2.3"],
            &["1.", "x1", "1.5e3"],
        ),
        (
            "URN",
            &[
                "urn:isbn:0451450523",
                "URN:ietf:rfc:2648",
                "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66",
                "urn:example:a%20b",
                "urn:example:a/b?+r=1?=q=2#frag",
            ],
            &[
                "urn:a:x",
                "urn:-ab:x",
                "urn:ab-:x",
                "urn:example:",
                "urn:example:a b",
                "mailto:x",
            ],
            &["urn:example:a?b", "urn:example:%zz"],
        ),
        (
            "CISCOMAC",
            &["0011.2233.4455", "aAbB.cCdD.eEfF"],
            &["00:11:22:33:44:55", "0011.2233", "0011.2233.445g"],
            &[],
        ),
        (
            "WINDOWSMAC",
            &["00-11-22-33-44-55", "AA-bb-CC-dd-EE-ff"],
            &["00:11:22:33:44:55", "00-11-22-33-44", "00-11-22-33-44-5"],
            &[],
        ),
        (
            "COMMONMAC",
            &["00:11:22:33:44:55", "aa:BB:cc:DD:ee:FF"],
            &["00-11-22-33-44-55", "00:11:22:33:44", "00:11:22:33:44:gg"],
            &[],
        ),
        (
            "HOSTPORT",
            &["example.com:80", "10.0.0.1:8080", "host:0", "host:080"],
            &["example.com", "example.com:", "example.com:http"],
            &[],
        ),
        (
            "PATH",
            &[
                "/var/log/syslog",
                "/",
                r"C:\Windows\System32",
                r"\\srv\share\f.txt",
            ],
            &["relative/path", "var/log", ""],
            &[],
        ),
        (
            "TTY",
            &[
                "/dev/pts/0",
                "/dev/tty1",
                "/dev/ttyS0",
                "/dev/ttyUSB12",
                "/dev/ttyp3",
                "/dev/ttys003",
            ],
            &["/dev/tty", "/dev/pts/", "/dev/sda1", "tty1"],
            &["/dev/pts0", "/dev/tty/3", "/dev/ttyp"],
        ),
        (
            "URIHOST",
            &[
                "example.com",
                "example.com:8080",
                "10.1.2.3:80",
                "[::1]:443",
                "[2001:db8::1]",
            ],
            &["", "/path", "[::1"],
            &[],
        ),
        (
            "URIPATHPARAM",
            &["/a/b", "/a/b?x=1&y=2", "/", "/index.html?q=a%20b"],
            &["a/b", "?x=1", ""],
            &[],
        ),
        (
            "URI",
            &[
                "http://example.com",
                "https://example.com:8443/a/b?x=1",
                "ftp://user:pa55@host/file.txt",
                "file:///etc/hosts",
                "http://[::1]:80/x",
                "ldap://u@h",
            ],
            &[
                "example.com/a",
                "http:/example.com",
                "http//example.com",
                "",
            ],
            &["ftp://u:p ss@h/", "http://u:p@ss@h/"],
        ),
        (
            "MONTHNUM",
            &["1", "01", "9", "12"],
            &["0", "00", "13", "x"],
            &[],
        ),
        ("MONTHNUM2", &["01", "09", "12"], &["1", "00", "13"], &[]),
        (
            "DAY",
            &[
                "Mon", "Monday", "Tue", "Tuesday", "Wed", "Thu", "Fri", "Sat", "Sun", "Sunday",
            ],
            &["mon", "Mo", "Funday", ""],
            &[],
        ),
        (
            "DATE_US",
            &["12/31/2023", "1-2-23", "01/02/99"],
            &["13/01/2023", "12.31.2023"],
            &["12/32/2023"],
        ),
        (
            "DATE_EU",
            &["31/12/2023", "31.12.2023", "1-2-23"],
            &["31/13/2023", "31 12 2023"],
            &["32/12/2023"],
        ),
        (
            "ISO8601_HOUR",
            &["0", "00", "7", "07", "19", "23"],
            &["24", "99", "123", "", "-1", "a"],
            &[],
        ),
        (
            "ISO8601_SECOND",
            &["00", "59", "60", "05.123", "30,5"],
            &["5", "61", "70", ""],
            &["59:123"],
        ),
        (
            "DATE",
            &["12/31/2023", "31.12.2023"],
            &["2023-12-31", "x"],
            &[],
        ),
        (
            "DATESTAMP",
            &[
                "12/31/2023 23:59:59",
                "31.12.2023-01:02:03",
                "1-2-23 4:05:06",
            ],
            &["12/31/2023", "12/31/2023T23:59:59"],
            &[],
        ),
        (
            "TZ",
            &[
                "UTC", "UT", "GMT", "EST", "EDT", "CST", "CDT", "MST", "MDT", "PST", "PDT", "AST",
            ],
            &["CET", "est", "ABC", ""],
            &["ADT"],
        ),
        (
            "DATESTAMP_RFC822",
            &[
                "Sat, 21 Aug 2021 10:11:12 GMT",
                "21 Aug 2021 10:11 UT",
                "Sat, 21 Aug 21 10:11:12 +0000",
                "Sat Aug 21 2021 10:11:12 EST",
            ],
            &[
                "Sat, 21 Aug 2021",
                "Sat, 21 Aug 2021 10:11:12",
                "2021-08-21 10:11:12 GMT",
            ],
            &["Sat, 21 Aug 2021 10:11:12 +00:00"],
        ),
        (
            "DATESTAMP_RFC2822",
            &[
                "Fri, 21 Nov 1997 09:55:06 -0600",
                "21 Nov 1997 09:55 +0000",
                "Tue, 1 Jul 2003 10:52:37 +0200",
                "Fri, 21 Nov 1997 09:55:06 GMT",
                "Fri, 21 Nov 1997 09:55:06 Z",
            ],
            &[
                "Fri 21 Nov 1997 09:55:06 -0600",
                "Fri, 21 Nov 1997 09:55:06",
                "1997-11-21 09:55:06 -0600",
            ],
            &["Fri, 21 Nov 1997 09:55:06 +06:00"],
        ),
        (
            "DATESTAMP_OTHER",
            &[
                "Tue Nov 28 12:00:00 UTC 2023",
                "Tue Nov  5 12:00:00 UTC 2023",
                "Tue Nov 5 12:00:00 EST 2023",
            ],
            &["Tue Nov 28 2023 12:00:00 UTC", "Nov 28 12:00:00 UTC 2023"],
            &[],
        ),
        (
            "DATESTAMP_EVENTLOG",
            &["20231128120000", "19991231235960"],
            &[
                "2023112812000",
                "20231328120000",
                "20231128246000",
                "2023-11-28 12:00:00",
            ],
            &["2023112812000000", "231128120000"],
        ),
        (
            "PROG",
            &["sshd", "systemd-logind", "CRON", "a/b.c_d", "a:b", "sshd:"],
            &["", "a b", "a[1]"],
            &[],
        ),
        (
            "SYSLOGPROG",
            &["sshd", "sshd[1234]", "kernel[0]", "dhclient[99]"],
            &["", "sshd[]", "sshd[x]", "sshd [1]"],
            &[],
        ),
        (
            "SYSLOGHOST",
            &["host1", "host1.example.com", "10.0.0.1", "2001:db8::1"],
            &["", "a b"],
            &[],
        ),
        (
            "SYSLOGFACILITY",
            &["<1.6>", "<16.0>"],
            &["<1,6>", "<34>", "<a.b>", "1.6"],
            &["<1x6>"],
        ),
        (
            "SYSLOGBASE",
            &[
                "Jan  5 10:11:12 host sshd[42]:",
                "Nov 28 12:00:00 <4.6> host.example.com CRON:",
                "Dec 31 23:59:59 10.0.0.1 kernel[0]:",
            ],
            &[
                "Jan  5 10:11:12 host sshd",
                "host sshd[42]:",
                "2023-11-28T12:00:00 host sshd:",
            ],
            &[],
        ),
    ];
    assert_eq!(rows.len(), 33);
    let mut wrong = Vec::new();
    for (name, hits, misses, probes) in rows {
        compare(
            &own,
            bundled.as_ref(),
            name,
            [hits, misses, probes],
            &mut wrong,
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Each of grippo's definitions for the linux-syslog, java, httpd, aws and firewalls
/// files holds its hits and misses, and every line where it answers
/// differently from the bundled text is printed.
///
/// The S3, ELB and `CloudFront` lines follow the examples at
/// <https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html>,
/// <https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/access-log-collection.html>
/// and <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logs-reference.html>,
/// the Apache ones those at <https://httpd.apache.org/docs/2.4/logs.html>, and the ASA message text is Cisco's:
/// <https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog.html>.
#[cfg(feature = "backtracking")]
#[test]
#[allow(clippy::too_many_lines, reason = "one table of 82 definitions")]
fn own_file_definitions_hold_their_lines_and_report_where_the_bundled_ones_differ() {
    let bundled = third_party_library(&["linux-syslog", "java", "httpd", "aws", "firewalls"]);
    let own = Library::default();
    let s3 = concat!(
        "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be DOC-EXAMPLE-BUCKET1 ",
        "[06/Feb/2019:00:00:38 +0000] 192.0.2.3 ",
        "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be 3E57427F3EXAMPLE ",
        "REST.GET.VERSIONING - \"GET /DOC-EXAMPLE-BUCKET1?versioning HTTP/1.1\" 200 - 113 - 7 - ",
        "\"-\" \"S3Console/0.4\" -",
    );
    let s3_full = format!(
        "{s3} s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= \
         SigV2 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader DOC-EXAMPLE-BUCKET1.s3.us-west-1.amazonaws.com TLSV1.1"
    );
    let s3_ap = format!("{s3_full} arn:aws:s3:us-west-1:123456789012:accesspoint/ap Yes");
    let cf_short = "2019-12-04\t21:02:31\tSFO5-C1\t392\t192.0.2.100\tGET\td111111abcdef8.cloudfront.net\t/index.html\t200\t-\tMozilla/5.0%20(Windows)\tkey1=value1\t-\tHit\tSOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ==\td111111abcdef8.cloudfront.net\thttps\t23\t0.001\t-\tTLSv1.2\tECDHE-RSA-AES128-GCM-SHA256\tHit";
    let cf_full = format!("{cf_short}\tHTTP/2.0\t-\t-\t11040\t0.001\tHit\ttext/html\t78\t-\t-");
    let cf_spaces = cf_short.replace('\t', " ");
    let cf_cut = cf_short.rsplit_once('\t').unwrap().0.to_string();
    let elb = "2015-05-13T23:39:43.945958Z my-loadbalancer 192.168.131.39:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 0 29 \"GET http://www.example.com:80/ HTTP/1.1\"";
    let elb_full = format!("{elb} \"curl/7.38.0\" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2");
    let elb_down = "2015-05-13T23:39:43.945958Z lb 192.168.131.39:2817 - -1 -1 -1 503 0 0 0 \"GET http://www.example.com:80/ HTTP/1.1\" \"curl/7.38.0\" - -";
    let elb_cut = elb.rsplit_once(' ').unwrap().0.to_string();
    let rfc5424_a = r"<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed for lonvick on /dev/pts/8";
    let rfc5424_b = r#"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] An application event log entry"#;
    let rfc5424_nil = "<165>1 - - - - - -";
    let rfc5424_base = r#"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3"]"#;
    let rfc5424_nosd = "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47";
    let rfc5424_ver0 = "<165>0 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 -";
    let rfc5424_underscore = "<165>1 2003-10-11T22:14:15.003Z my_machine evntslog - ID47 -";
    // The `pam_unix` messages are Linux-PAM's own, from `pam_unix_sess.c` and its siblings.
    let pam_open = "Oct 11 22:14:15 host sshd[1]: pam_unix(sshd:session): session opened for user root by (uid=0)";
    let pam_close =
        "Oct 11 22:14:15 host sshd[1]: pam_unix(sshd:session): session closed for user root";
    let pam_auth =
        "Oct 11 22:14:15 host sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0";
    let cron_hour =
        "Oct 11 22:15:01 host CRON[1234]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)";
    let cron_nested = "Oct 11 22:15:01 host CRON[1234]: (root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts))";
    let cron_reload = "Nov  1 03:00:00 host cron[9]: (alice) RELOAD (crontabs/alice)";
    let cron_lower = "Oct 11 22:15:01 host CRON[1234]: (root) cmd (x)";
    let cron_nouser = "Oct 11 22:15:01 host CRON[1234]: root CMD (x)";
    let common =
        r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326"#;
    let common_dav = r#"10.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "M-SEARCH * HTTP/1.1" 200 -"#;
    let common_408 = r#"host.example.com - - [10/Oct/2000:13:55:36 +0000] "-" 408 -"#;
    let common_raw = r#"10.0.0.1 - - [10/Oct/2000:13:55:36 +0000] "GARBAGE" 400 226"#;
    let common_nobytes = r#"127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200"#;
    let common_badstatus = r#"127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" ok 12"#;
    let combined =
        format!(r#"{common} "http://example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#);
    let combined_short = common;
    let err20 = "[Fri Sep 09 10:42:29 2011] [error] [client 72.15.99.187] File does not exist: /srv/www/htdocs/missing.png";
    let err20_notice = "[Fri Sep 09 10:42:29 2011] [notice] Apache/2.2.15 configured";
    let err20_nobracket = "[Fri Sep 09 10:42:29 2011] error [client 1.2.3.4] x";
    let err24 = "[Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 35708:tid 4328636416] [client 72.15.99.187:50343] AH00124: Request exceeded the limit of 10 internal redirects";
    let err24_authz = "[Thu Mar 10 11:12:13.123456 2016] [authz_core:error] [pid 1:tid 2] [client 10.0.0.1:5000] AH01630: client denied by server configuration: /var/www/";
    let err24_os = "[Thu Mar 10 11:12:13.123456 2016] [core:error] [pid 3:tid 4] (13)Permission denied: [client 1.2.3.4:80] AH00035: access to / denied (filesystem path '/x') because search permissions are missing";
    let err24_start = "[Thu Mar 10 11:12:13.123456 2016] [mpm_prefork:notice] [pid 7] AH00163: Apache/2.4.7 configured";
    let err24_nomodule = "[Thu Mar 10 11:12:13.123456 2016] [:error] [pid 1] AH00001: x";
    let err24_text = "[Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 1:tid 2] [client 1.2.3.4:80] File does not exist: /x";
    let err24_nopid = "[Fri Sep 09 10:42:29.902022 2011] [core:error] [client 1.2.3.4:80] x";
    let err24_nocolon = "[Fri Sep 09 10:42:29.902022 2011] [error] [pid 1] x";
    let s3_trunc = "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be DOC-EXAMPLE-BUCKET1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3";
    let ns = r#"Nov 21 10:00:00 10.0.0.1 ns204: NetScreen device_id=ns204 [Root]system-notification-00257(traffic): start_time="2007-04-30 13:25:22" duration=0 policy_id=2 service=udp/port:135 proto=17 src zone=Untrust dst zone=Trust action=Deny sent=0 rcvd=0 src=1.2.3.4 dst=5.6.7.8 src_port=1034 dst_port=135 src-xlated ip=1.2.3.4 port=1034 dst-xlated ip=5.6.7.8 port=135 session_id=0 reason=Close - AGE OUT"#;
    let ns_cut = ns.split(" reason=").next().unwrap().to_string();
    let t302013 = "Built inbound TCP connection 12345 for outside:10.1.1.1/1234 (10.1.1.1/1234) to inside:10.2.2.2/80 (10.2.2.2/80)";
    let t302014 = "Teardown TCP connection 12345 for outside:1.1.1.1/1 to inside:2.2.2.2/80 duration 0:00:05 bytes 1234 TCP FINs";
    let t302014_rst = "Teardown TCP connection 1 for outside:1.1.1.1/1 to inside:2.2.2.2/80 duration 0:00:05 bytes 1234 TCP Reset-I";
    let t302014_user = format!("{t302014} (bob)");
    let t302015 = "Built outbound UDP connection 2 for dmz:1.1.1.1/53 (1.1.1.1/53) to inside:2.2.2.2/53 (2.2.2.2/53)";
    let t302013_noid = "Built inbound TCP connection for outside:10.1.1.1/1234 (10.1.1.1/1234) to inside:10.2.2.2/80 (10.2.2.2/80)";
    let t313005 = "No matching connection for ICMP error message: icmp src outside:10.1.1.1 dst inside:10.2.2.2 (type 3, code 3) on outside interface.  Original IP payload: tcp src 10.2.2.2/1234 dst 10.3.3.3/80";
    let t313005_one = t313005.replace(".  Original", ". Original");
    let t313005_noport = t313005.replace("10.2.2.2/1234", "10.2.2.2");
    let t713172 = "Group = g1, IP = 1.1.1.1, Automatic NAT Detection Status:     Remote end    is NOT behind a NAT device     This   end   IS behind a NAT device";
    let t713172_cut = t713172.split("     This").next().unwrap().to_string();
    let t733100 = "[ 10.1.1.1] drop rate-1 exceeded. Current burst rate is 1 per second, max configured rate is 10; Current average rate is 0 per second, max configured rate is 5; Cumulative total count is 20";
    let t733100_cut = t733100.replace(
        "Cumulative total count is 20",
        "Cumulative total count is x",
    );
    let mac = "MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00";
    let nf_tcp = format!(
        "IN=eth0 OUT= {mac} SRC=1.2.3.4 DST=5.6.7.8 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1234 DF PROTO=TCP SPT=1234 DPT=22 WINDOW=1 RES=0x00 SYN URGP=0"
    );
    let nf_icmp = format!(
        "IN=eth0 OUT= {mac} SRC=1.2.3.4 DST=5.6.7.8 LEN=84 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=2"
    );
    let nf_out = "IN= OUT=eth1 SRC=1.2.3.4 DST=5.6.7.8 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 PROTO=UDP SPT=53 DPT=53 LEN=40";
    let shorewall = format!("Nov 27 10:00:00 fw kernel: Shorewall:net2fw:DROP:{nf_tcp}");
    let shorewall_icmp = format!("Nov 27 10:00:00 fw kernel: Shorewall:net2fw:DROP:{nf_icmp}");
    let shorewall_egress = format!("Nov 27 10:00:00 fw kernel: Shorewall:fw2net:ACCEPT:{nf_out}");
    let shorewall_cut = "Nov 27 10:00:00 fw kernel: Shorewall:net2fw:DROP:IN=eth0 OUT= SRC=1.2.3.4";
    let shorewall_noprefix = format!("Nov 27 10:00:00 fw kernel: {nf_tcp}");
    let sfw2 = format!("Nov 27 10:00:00 linux kernel: SFW2-INext-DROP-DEFLT {nf_tcp}");
    let sfw2_uptime =
        format!("Nov 27 10:00:00 linux kernel: [1234.5678] SFW2-INext-DROP-DEFLT {nf_tcp}");
    let sfw2_iso = format!("2023-11-27T10:00:00+11:00 linux kernel: SFW2-INext-ACC-TCP {nf_tcp}");
    let sfw2_icmp = format!("Nov 27 10:00:00 linux kernel: SFW2-INext-DROP-DEFLT {nf_icmp}");
    let sfw2_egress = format!("Nov 27 10:00:00 linux kernel: SFW2-OUT-DROP {nf_tcp}");
    let sfw2_cut = "Nov 27 10:00:00 linux kernel: SFW2-INext-DROP-DEFLT IN=eth0 OUT= MAC=";

    // (name, lines it must match, lines it must not, lines only compared)
    #[allow(clippy::type_complexity, reason = "a literal table")]
    let rows: Vec<(&str, Vec<&str>, Vec<&str>, Vec<&str>)> = vec![
        (
            "SYSLOG5424PRINTASCII",
            vec!["abc", "!~"],
            vec!["", "a b"],
            vec![],
        ),
        (
            "SYSLOG5424PRI",
            vec![
                "<0>", "<34>", "<191>", "<192>", "<034>", "<999>", "<123456>",
            ],
            vec!["<>", "<a>", "34", "<-1>"],
            vec![],
        ),
        (
            "SYSLOG5424SD",
            vec![
                r#"[exampleSDID@32473 iut="3" eventSource="Application"]"#,
                r#"[a@1 x="1"][b@2 y="2"]"#,
                "[x]",
                r#"[a@1 m="say \"hi\" \] ok"]"#,
                r#"[a m="C:\\"][x]"#,
                r#"[a m="x\"] y" n=""]"#,
            ],
            vec![
                "-",
                "",
                "[a@1 x=1]",
                "[a b]",
                "[]",
                r#"[a m="v""#,
                r#"[a m="a"b"]"#,
                r#"[a m="v\"]"#,
            ],
            vec!["[a@1 x=\"1\"] trailing"],
        ),
        (
            "SYSLOG5424BASE",
            vec![rfc5424_base, rfc5424_nil, rfc5424_underscore],
            vec![rfc5424_ver0, rfc5424_nosd, "<165>1"],
            vec![],
        ),
        (
            "SYSLOG5424LINE",
            vec![rfc5424_a, rfc5424_b],
            vec!["<34>1 x", "no priority here"],
            vec![],
        ),
        (
            "SYSLOGBASE2",
            vec![
                "Oct 11 22:14:15 mymachine",
                "Oct 11 22:14:15 mymachine su[12]:",
                "2003-10-11T22:14:15 host sshd:",
                "Oct 11 22:14:15 <4.6> host sshd:",
            ],
            vec!["mymachine su:", "Oct 11 22:14:15"],
            vec!["Oct 11 22:14:15 host sshd[12]: msg"],
        ),
        (
            "SYSLOGLINE",
            vec![
                "Oct 11 22:14:15 mymachine su: 'su root' failed",
                "Oct 11 22:14:15 host hello",
            ],
            vec!["Oct 11 22:14:15", "hello world"],
            vec![],
        ),
        (
            "SYSLOGPAMSESSION",
            vec![pam_open, pam_close],
            vec![
                pam_auth,
                "sshd[1]: pam_unix(sshd:session): session opened for user root",
            ],
            vec![],
        ),
        (
            "CRON_ACTION",
            vec!["CMD", "BEGIN EDIT", "RELOAD"],
            vec!["cmd", "", " CMD"],
            vec!["CMD "],
        ),
        (
            "CRONLOG",
            vec![cron_hour, cron_nested, cron_reload],
            vec![cron_lower, cron_nouser],
            vec![],
        ),
        (
            "JAVACLASS",
            vec![
                "java.lang.NullPointerException",
                "Foo",
                "com.example.Outer$Inner",
                "_a.$b",
            ],
            vec!["", "1abc", "a..b", ".a"],
            vec!["a.b."],
        ),
        (
            "JAVAFILE",
            vec!["Foo.java", "Native Method", "Unknown Source", "Foo$Bar.kt"],
            vec!["", "a(b)"],
            vec!["Foo.java:12"],
        ),
        (
            "JAVAMETHOD",
            vec!["main", "<init>", "<clinit>", "lambda$run$0"],
            vec!["", "<foo>", "1x"],
            vec![],
        ),
        (
            "JAVASTACKTRACEPART",
            vec![
                "\tat com.example.Foo.bar(Foo.java:42)",
                "    at com.example.Worker.run(Worker.java:83)",
                "\tat com.example.Foo.<init>(Foo.java:10)",
                "\tat com.example.NativeCodec.decode0(Native Method)",
                "\tat java.base/com.example.Worker.run(Worker.java:83)",
                "\tat app//com.example.Foo.bar(Foo.java:7)",
                "\tat jdk.internal@17.0.1/jdk.internal.Foo.bar(Foo.java:7)",
                "\tat Foo.lambda$main$0(Foo.java:5)",
            ],
            vec![
                "\tat com.example.Foo.bar(Foo.java:abc)",
                "\tin com.example.Foo.bar(Foo.java:1)",
                "",
            ],
            vec![],
        ),
        (
            "JAVATHREAD",
            vec!["TP-Processor12", "HP-Processor1"],
            vec!["tp-Processor1", "TP-Processor", "main"],
            vec![],
        ),
        ("JAVALOGMESSAGE", vec!["", "any text"], vec![], vec![]),
        (
            "CATALINA_DATESTAMP",
            vec!["Jan 9, 2014 7:13:13 AM", "Dec 31, 2023 12:00:01 PM"],
            vec![
                "Jan 9, 2014 13:13:13 PM",
                "Jan 9, 14 7:13:13 AM",
                "Jan 9, 2014 7:13:13",
            ],
            vec!["Jan 9, 2014 07:13:13 AM", "Jan 9, 2014 7:13:13 am"],
        ),
        (
            "TOMCAT_DATESTAMP",
            vec!["2014-01-09 17:32:25,527 -0800", "2014-01-09 17:32:25 +0000"],
            vec!["2014-01-09 17:32:25,527", "14-01-09 17:32:25 -0800"],
            vec!["2014-1-9 17:32:25,527 -0800"],
        ),
        (
            "CATALINALOG",
            vec!["Jan 9, 2014 7:13:13 AM com.example.core.PoolListener init"],
            vec!["com.example.core.PoolListener init"],
            vec![],
        ),
        (
            "TOMCATLOG",
            vec![
                "2014-01-09 20:03:28,269 -0800 | ERROR | com.example.service.ExampleService - something happened",
            ],
            vec!["2014-01-09 20:03:28,269 -0800 ERROR | c - m"],
            vec![],
        ),
        (
            "HTTPDUSER",
            vec!["-", "alice", "alice@example.com"],
            vec!["", "a b"],
            vec![],
        ),
        (
            "HTTPDERROR_DATE",
            vec![
                "Fri Sep 09 10:42:29.902022 2011",
                "Fri Sep 09 10:42:29 2011",
            ],
            vec!["Sep 09 10:42:29 2011", "2011-09-09 10:42:29"],
            vec![],
        ),
        (
            "HTTPD_COMMONLOG",
            vec![common, common_dav, common_408, common_raw],
            vec![common_nobytes, common_badstatus, "no brackets here"],
            vec![],
        ),
        (
            "HTTPD_COMBINEDLOG",
            vec![&combined],
            vec![combined_short],
            vec![],
        ),
        (
            "HTTPD20_ERRORLOG",
            vec![err20, err20_notice],
            vec![err20_nobracket],
            vec![],
        ),
        (
            "HTTPD24_ERRORLOG",
            vec![err24, err24_authz, err24_os, err24_start, err24_nomodule],
            vec![err24_nopid, err24_nocolon],
            vec![err24_text],
        ),
        (
            "HTTPD_ERRORLOG",
            vec![err20, err24, err24_os],
            vec![err20_nobracket],
            vec![],
        ),
        (
            "COMMONAPACHELOG",
            vec![common],
            vec![common_nobytes],
            vec![],
        ),
        (
            "COMBINEDAPACHELOG",
            vec![&combined],
            vec![combined_short],
            vec![],
        ),
        (
            "S3_REQUEST_LINE",
            vec!["GET /b/k?x=1 HTTP/1.1", "-"],
            vec![],
            vec!["GET /b/k"],
        ),
        (
            "S3_ACCESS_LOG",
            vec![&s3, &s3_full, &s3_ap],
            vec![s3_trunc, ""],
            vec![],
        ),
        (
            "ELB_URIPATHPARAM",
            vec!["/a/b?x=1", "/"],
            vec!["a/b", "?x=1"],
            vec![],
        ),
        (
            "ELB_URI",
            vec![
                "http://www.example.com:80/",
                "https://host/p?q=1",
                "http://u:p@host:8080/x",
            ],
            vec!["www.example.com/", "/path"],
            vec!["http://[::1]:80/"],
        ),
        (
            "ELB_REQUEST_LINE",
            vec!["GET http://www.example.com:80/ HTTP/1.1", "- - - "],
            vec![],
            vec!["GET /relative HTTP/1.1"],
        ),
        (
            "ELB_ACCESS_LOG",
            vec![elb, &elb_full, elb_down],
            vec![&elb_cut, ""],
            vec![],
        ),
        (
            "CLOUDFRONT_ACCESS_LOG",
            vec![cf_short, &cf_full],
            vec![&cf_spaces, &cf_cut],
            vec![],
        ),
        (
            "NETSCREENSESSIONLOG",
            vec![ns],
            vec![&ns_cut, "NetScreen device_id=ns204"],
            vec![],
        ),
        (
            "CISCO_TAGGED_SYSLOG",
            vec![
                "<166>Jan 05 2023 10:11:12 fw01 : %ASA-6-302013:",
                "<166>Jan  5 10:11:12 : %ASA-4-106023:",
                "<189>Jan  5 10:11:12 sw01 : %C6KPWR-SP-4-PSOK:",
            ],
            vec![
                "<166>Jan 5 10:11:12 fw01 %ASA-6-302013:",
                "<166>Jan 5 10:11:12 fw01 : %ASA-9-302013:",
                "Jan 5 10:11:12 fw01 : %ASA-6-302013:",
            ],
            vec![],
        ),
        (
            "CISCOTIMESTAMP",
            vec!["Jan 05 2023 10:11:12", "Jan  5 10:11:12", "Nov 28 12:00:00"],
            vec!["2023-01-05 10:11:12", "Jan 05"],
            vec![],
        ),
        (
            "CISCOTAG",
            // IOS tags: dfe-transform-elastic's tests/fixtures/unencumbered/
            // cisco_ios/cisco-ios-syslog.log. Subfacility: IOS 12.2SX system message guide.
            vec![
                "ASA-6-302013",
                "PIX-4-106023",
                "FWSM-1-105005",
                "SYS-5-CONFIG_I",
                "LINK-5-CHANGED",
                "LINEPROTO-5-UPDOWN",
                "OSPF-5-ADJCHG",
                "C6KPWR-SP-4-PSOK",
                "SYS-SP-3-LOGGER_FLUSHED",
            ],
            vec![
                "ASA-9-302013",
                "ASA-6-",
                "asa-6-302013",
                "SYS-8-CONFIG_I",
                "SYS-SP-8-LOGGER_FLUSHED",
                "SYS-SP-X-LOGGER_FLUSHED",
                "SYS-SP--LOGGER_FLUSHED",
                "SYS-SP-3-",
            ],
            vec![],
        ),
        (
            "CISCO_ACTION",
            vec!["Built", "Denied", "denied by ACL", "Dropping"],
            vec!["", "Allowed"],
            vec![],
        ),
        (
            "CISCO_REASON",
            vec![
                "No matching connection",
                "TCP Reset-I",
                "TCP FINs",
                "Duplicate TCP SYN",
            ],
            vec!["", "TCP:"],
            vec!["a  b"],
        ),
        (
            "CISCO_DIRECTION",
            vec!["Inbound", "outbound"],
            vec!["inout", ""],
            vec![],
        ),
        (
            "CISCO_INTERVAL",
            vec!["first hit", "300-second interval"],
            vec!["second interval", "first"],
            vec![],
        ),
        (
            "CISCO_XLATE_TYPE",
            vec!["static", "dynamic"],
            vec!["Static", ""],
            vec![],
        ),
        // The message text of the ASA rows is Cisco's: <https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog.html>.
        (
            "CISCOFW104001",
            vec!["(Primary) Switching to ACTIVE - HELLO not heard from mate."],
            vec!["Switching to ACTIVE - x"],
            vec![],
        ),
        (
            "CISCOFW104002",
            vec!["(Secondary) Switching to STANDBY - Other unit set to Active"],
            vec!["(Third) Switching to STANDBY - x"],
            vec![],
        ),
        (
            "CISCOFW104003",
            vec!["(Primary) Switching to FAILED."],
            vec!["(Primary) Switching to FAILED"],
            vec![],
        ),
        (
            "CISCOFW104004",
            vec!["(Secondary) Switching to OK."],
            vec!["(Secondary) Switching to Ok."],
            vec![],
        ),
        (
            "CISCOFW105003",
            vec!["(Primary) Monitoring on interface outside waiting"],
            vec!["(Primary) Monitoring on interface waiting"],
            vec![],
        ),
        (
            "CISCOFW105004",
            vec!["(Primary) Monitoring on Interface inside normal"],
            vec!["(Primary) Monitoring on interface inside"],
            vec![],
        ),
        (
            "CISCOFW105005",
            vec!["(Primary) Lost Failover communications with mate on interface outside"],
            vec!["(Primary) Lost communications with mate on interface outside"],
            vec![],
        ),
        (
            "CISCOFW105008",
            vec!["(Primary) Testing Interface inside"],
            vec!["(Primary) Testing inside"],
            vec![],
        ),
        (
            "CISCOFW105009",
            vec!["(Primary) Testing on interface inside Passed"],
            vec!["(Primary) Testing on interface inside Maybe"],
            vec![],
        ),
        (
            "CISCOFW106001",
            vec![
                "Inbound TCP connection denied from 10.1.1.1/12345 to 10.2.2.2/80 flags SYN on interface outside",
            ],
            vec![
                "Inbound TCP connection denied from 10.1.1.1 to 10.2.2.2/80 flags SYN on interface outside",
            ],
            vec![],
        ),
        (
            "CISCOFW106006_106007_106010",
            vec![
                "Deny inbound UDP from 10.1.1.1/137 to 10.2.2.2/137 on interface outside",
                "Deny inbound UDP from 10.1.1.1/53 to 10.2.2.2/1024 due to DNS Response",
                "Deny inbound TCP from 10.1.1.1/1(bob) to 10.2.2.2/80(alice) on interface dmz",
            ],
            vec![
                "Deny inbound UDP from 10.1.1.1/137 to 10.2.2.2/137",
                "Allow inbound UDP from 10.1.1.1/137 to 10.2.2.2/137 on interface outside",
            ],
            vec![],
        ),
        (
            "CISCOFW106014",
            vec!["Deny inbound icmp src outside:10.1.1.1 dst inside:10.2.2.2 (type 8, code 0)"],
            vec!["Deny inbound icmp src outside:10.1.1.1 dst inside:10.2.2.2"],
            vec![],
        ),
        (
            "CISCOFW106015",
            vec![
                "Deny TCP (no connection) from 10.1.1.1/80 to 10.2.2.2/1234 flags RST on interface outside",
            ],
            vec!["Deny TCP from 10.1.1.1/80 to 10.2.2.2/1234 flags RST on interface outside"],
            vec![],
        ),
        (
            "CISCOFW106021",
            vec!["Deny tcp reverse path check from 10.1.1.1 to 10.2.2.2 on interface outside"],
            vec!["Deny tcp reverse path check from 10.1.1.1 to 10.2.2.2"],
            vec![],
        ),
        (
            "CISCOFW106023",
            vec![
                r#"Deny tcp src outside:10.1.1.1/1234 dst inside:10.2.2.2/80 by access-group "acl_in" [0x0, 0x0]"#,
                r#"Deny icmp src outside:10.1.1.1 dst inside:10.2.2.2 (type 8, code 0) by access-group "acl_in" [0x0, 0x0]"#,
            ],
            vec![
                "Deny tcp src outside:10.1.1.1/1234 dst inside:10.2.2.2/80 by access-group acl_in",
            ],
            vec![],
        ),
        (
            "CISCOFW106100_2_3",
            vec![
                "access-list acl_in permitted tcp for user 'bob' outside/10.1.1.1(1234) -> inside/10.2.2.2(80) hit-cnt 1 first hit [0x1a2b, 0x0]",
            ],
            vec![
                "access-list acl_in permitted tcp outside/10.1.1.1(1234) -> inside/10.2.2.2(80) hit-cnt 1 first hit [0x1a2b, 0x0]",
            ],
            vec![],
        ),
        (
            "CISCOFW106100",
            vec![
                "access-list acl_in permitted tcp outside/10.1.1.1(1234) -> inside/10.2.2.2(80) hit-cnt 1 first hit [0x1a2b3c4d, 0x0]",
                "access-list acl_in denied udp outside/10.1.1.1(53)(bob) -> inside/10.2.2.2(53)(alice) hit-cnt 3 300-second interval [0x1, 0x2]",
            ],
            vec![
                "access-list acl_in permitted tcp outside/10.1.1.1(1234) inside/10.2.2.2(80) hit-cnt 1 first hit [0x1, 0x0]",
            ],
            vec![],
        ),
        (
            "CISCOFW304001",
            vec![
                "10.1.1.1 Accessed URL 10.2.2.2:http://example.com/index.html",
                "10.1.1.1(bob) Accessed URL 10.2.2.2:http://example.com/",
            ],
            vec!["10.1.1.1 Visited URL 10.2.2.2:x"],
            vec![],
        ),
        (
            "CISCOFW110002",
            vec![
                "Failed to locate egress interface for TCP from outside:10.1.1.1/1234 to 10.2.2.2/80",
            ],
            vec!["Failed to locate egress interface for TCP from 10.1.1.1/1234 to 10.2.2.2/80"],
            vec![],
        ),
        (
            "CISCOFW302010",
            vec!["5 in use, 10 most used"],
            vec!["five in use, 10 most used"],
            vec![],
        ),
        (
            "CISCOFW302013_302014_302015_302016",
            vec![t302013, t302014, t302014_rst, &t302014_user, t302015],
            vec![t302013_noid],
            vec![],
        ),
        (
            "CISCOFW302020_302021",
            vec![
                "Built inbound ICMP connection for faddr 10.1.1.1/0 gaddr 10.2.2.2/0 laddr 10.2.2.2/0",
                "Teardown ICMP connection for faddr 1.1.1.1/1 gaddr 2.2.2.2/0 laddr 3.3.3.3/0 (bob)",
            ],
            vec!["Built inbound ICMP connection for faddr 10.1.1.1/0 gaddr 10.2.2.2/0"],
            vec![],
        ),
        (
            "CISCOFW305011",
            vec![
                "Built dynamic TCP translation from inside:10.2.2.2/1234 to outside:192.0.2.1/5678",
                "Built static TCP translation from inside:10.2.2.2 to outside:192.0.2.1/0",
            ],
            vec![
                "Built random TCP translation from inside:10.2.2.2/1234 to outside:192.0.2.1/5678",
            ],
            vec![],
        ),
        (
            "CISCOFW313001_313004_313008",
            vec![
                "Denied ICMP type=8, code=0 from 10.1.1.1 on interface outside",
                "Denied ICMP type=3, code=3 from 1.1.1.1 on interface outside to 2.2.2.2",
            ],
            vec!["Denied ICMP type=8 from 10.1.1.1 on interface outside"],
            vec![],
        ),
        (
            "CISCOFW313005",
            vec![t313005, &t313005_one],
            vec![&t313005_noport],
            vec![],
        ),
        (
            "CISCOFW321001",
            vec!["Resource 'conns' limit of 5000 reached for system"],
            vec!["Resource conns limit of 5000 reached for system"],
            vec![],
        ),
        (
            "CISCOFW402117",
            vec!["IPSEC: Received a non-IPSec packet (protocol= TCP) from 10.1.1.1 to 10.2.2.2"],
            vec!["IPSEC: Received a non-IPSec packet from 10.1.1.1 to 10.2.2.2"],
            vec![],
        ),
        (
            "CISCOFW402119",
            vec![
                "IPSEC: Received an ESP packet (SPI= 0x1234, sequence number= 0x5) from 10.1.1.1 (user= bob) to 10.2.2.2 that failed anti-replay checking",
            ],
            vec![
                "IPSEC: Received an ESP packet (SPI= 0x1234, sequence number= 0x5) from 10.1.1.1 (user= bob) to 10.2.2.2",
            ],
            vec![],
        ),
        (
            "CISCOFW419001",
            vec![
                "Dropping TCP packet from outside:1.1.1.1/1 to inside:2.2.2.2/80, reason: MSS exceeded, MSS 1380, data 1460",
            ],
            vec!["Dropping TCP packet from outside:1.1.1.1/1 to inside:2.2.2.2/80"],
            vec![],
        ),
        (
            "CISCOFW419002",
            vec![
                "Duplicate TCP SYN from outside:1.1.1.1/1 to inside:2.2.2.2/80 with different initial sequence number",
            ],
            vec!["Duplicate TCP SYN from outside:1.1.1.1/1 to inside:2.2.2.2/80"],
            vec![],
        ),
        (
            "CISCOFW500004",
            vec!["Invalid transport field for protocol=TCP, from 1.1.1.1/0 to 2.2.2.2/80"],
            vec!["Invalid transport field for protocol=TCP from 1.1.1.1/0 to 2.2.2.2/80"],
            vec![],
        ),
        (
            "CISCOFW602303_602304",
            vec![
                "IPSEC: An outbound LAN-to-LAN SA (SPI= 0x1234) between 1.1.1.1 and 2.2.2.2 (user= bob) has been created",
                "IPSEC: An inbound remote access SA (SPI= 0x1) between 1.1.1.1 and 2.2.2.2 (user= bob) has been deleted",
            ],
            vec![
                "IPSEC: An outbound LAN-to-LAN SA (SPI= 0x1234) between 1.1.1.1 and 2.2.2.2 (user= bob) has been renamed",
            ],
            vec![],
        ),
        (
            "CISCOFW710001_710002_710003_710005_710006",
            vec![
                "TCP access requested from 10.1.1.1/1234 to inside:10.2.2.2/22",
                "UDP request discarded from 10.1.1.1/53 to outside:10.2.2.2/53",
            ],
            vec!["TCP access requested from 10.1.1.1/1234 to 10.2.2.2/22"],
            vec![],
        ),
        ("CISCOFW713172", vec![t713172], vec![&t713172_cut], vec![]),
        ("CISCOFW733100", vec![t733100], vec![&t733100_cut], vec![]),
        (
            "SHOREWALL",
            vec![&shorewall, &shorewall_icmp, &shorewall_egress],
            vec![shorewall_cut, &shorewall_noprefix],
            vec![],
        ),
        (
            "SFW2",
            vec![&sfw2, &sfw2_uptime, &sfw2_iso, &sfw2_icmp],
            vec![&sfw2_egress, sfw2_cut],
            vec![],
        ),
    ];
    assert_eq!(rows.len(), 82);
    let mut wrong = Vec::new();
    for (name, hits, misses, probes) in &rows {
        compare(
            &own,
            bundled.as_ref(),
            name,
            [hits, misses, probes],
            &mut wrong,
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let g = Grok::builder("grok:own")
        .pattern("^%{SYSLOGPAMSESSION}$")
        .build()
        .unwrap();
    let got = parse(&g, pam_open).expect("SYSLOGPAMSESSION reads its example");
    for (field, value) in [
        ("pam_module", "pam_unix"),
        ("pam_caller", "sshd:session"),
        ("pam_session_state", "opened"),
        ("username", "root"),
        ("pam_by", "(uid=0)"),
        (
            "message",
            "pam_unix(sshd:session): session opened for user root by (uid=0)",
        ),
    ] {
        assert!(
            got.iter().any(|(f, v, _)| f == field && v == value),
            "{field} isn't {value:?} in {got:?}"
        );
    }
}

/// Each definition of the sixteen product files holds lines it must take and
/// lines it must refuse, and every line the bundled definition answers
/// differently from is printed.
#[cfg(feature = "backtracking")]
#[test]
#[allow(clippy::too_many_lines, reason = "one table of 165 definitions")]
fn product_file_definitions_hold_their_lines_and_report_where_the_bundled_ones_differ() {
    const BUNDLED: [&str; 16] = [
        "bacula",
        "bind",
        "bro",
        "exim",
        "haproxy",
        "junos",
        "maven",
        "mcollective",
        "mcollective-patterns",
        "mongodb",
        "nagios",
        "postgresql",
        "rails",
        "redis",
        "ruby",
        "squid",
    ];
    let bundled = third_party_library(&BUNDLED);
    let own = Library::default();
    let tabs = |cols: &[&str]| cols.join("\t");
    let r = |name: &str, hits: &[&str], misses: &[&str]| {
        (
            name.to_owned(),
            hits.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            misses.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
    };

    let conn_head = [
        "1357000000.123",
        "CHhAvVGS1DHFjwGM9",
        "10.0.0.1",
        "51234",
        "192.0.2.5",
        "80",
    ];
    let with = |head: &[&str], tail: &[&str]| tabs(&[head, tail].concat());
    let http = with(
        &conn_head,
        &[
            "1",
            "GET",
            "example.com",
            "/",
            "-",
            "curl/7.38.0",
            "0",
            "1256",
            "200",
            "OK",
            "-",
            "-",
            "-",
            "(empty)",
            "-",
            "-",
            "-",
            "-",
            "-",
            "FRxyz",
            "text/html",
        ],
    );
    let dns = with(
        &conn_head,
        &[
            "udp",
            "4242",
            "example.com",
            "1",
            "C_INTERNET",
            "1",
            "A",
            "0",
            "NOERROR",
            "F",
            "F",
            "T",
            "T",
            "0",
            "93.184.216.34",
            "3600.000000",
            "F",
        ],
    );
    let conn = with(
        &conn_head,
        &[
            "tcp", "http", "0.5", "100", "1256", "SF", "-", "0", "ShADadFf", "6", "400", "5",
            "1500", "(empty)",
        ],
    );
    let conn_unset = with(
        &conn_head,
        &[
            "tcp", "-", "-", "-", "-", "S0", "-", "0", "S", "1", "60", "0", "0", "(empty)",
        ],
    );
    let files = with(
        &["1357000000.123", "FRxyz"],
        &[
            "10.0.0.1,10.0.0.2",
            "192.0.2.5",
            "CHhAvVGS1DHFjwGM9",
            "HTTP",
            "0",
            "MD5,SHA1",
            "text/html",
            "-",
            "0.0",
            "-",
            "F",
            "1256",
            "1256",
            "0",
            "0",
            "F",
            "-",
            "-",
            "-",
            "-",
            "-",
        ],
    );
    let cut = |s: &str| s.rsplit_once('\t').unwrap().0.to_owned();

    // The HTTP and TCP lines are the HAProxy manual's: <https://www.haproxy.org/download/2.8/doc/configuration.txt>.
    let hap_http = r#"10.0.1.2:33317 [06/Feb/2009:12:14:14.655] http-in static/srv1 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0 {1wt.eu} {} "GET /index.html HTTP/1.1""#;
    let hap_syslog = format!("Feb  6 12:14:14 localhost haproxy[14389]: {hap_http}");
    let hap_iso = format!("2009-02-06T12:14:14+00:00 localhost haproxy[14389]: {hap_http}");
    let hap_bad = hap_http.replace("\"GET /index.html HTTP/1.1\"", "\"<BADREQ>\"");
    let hap_cookie = hap_http.replace(" - - ---- ", " SRV=1 - ---- ");
    let hap_nostatus = hap_http.replace(" 200 2750", "");
    let hap_tcp_base =
        "10.0.1.2:33313 [06/Feb/2009:12:12:51.443] fnt bck/srv1 0/0/5007 212 -- 0/0/0/0/3 0/0";
    let hap_tcp = format!("Feb  6 12:12:56 localhost haproxy[14387]: {hap_tcp_base}");
    let hap_tcp_cut = hap_tcp.rsplit_once(' ').unwrap().0.to_owned();

    let exim_head = "2002-10-31 08:57:53 16ZCW1-0005MB-00 <=";
    let exim_arrival = format!(
        "{exim_head} kryten@dwarf.fict.example H=mailer.fict.example (helo.example) [192.168.123.123]:25 U=exim P=smtp S=5678 id=abc@dwarf.fict.example"
    );
    let exim_pid = "2002-10-31 08:57:53 [1234] 16ZCW1-0005MB-00 <= ab@cd.example P=local S=10 for ef@gh.example";
    let exim_bounce = format!("{exim_head} <> R=16ZCW1-0005MB-00 U=mail P=local S=1234");
    let exim_long = "2002-10-31 08:57:53 1ZCW1a-0005MBabcde-0001 <= ab@cd.example P=local S=10";
    let exim_delivery =
        "2002-10-31 08:57:53 16ZCW1-0005MB-00 => a@b.example R=dnslookup T=remote_smtp";

    let junos_close = "RT_FLOW_SESSION_CLOSE: session closed TCP FIN: 10.1.1.1/54321->192.0.2.5/80 junos-http 203.0.113.1/54321->192.0.2.5/80 source-nat-rule None 6 allow-web trust untrust 1234567 12(1234) 10(4321) 30 UNKNOWN UNKNOWN N/A(N/A) ge-0/0/1.0 UNKNOWN";
    let junos_create = "RT_FLOW_SESSION_CREATE: session created 10.1.1.1/54321->192.0.2.5/80 junos-http 203.0.113.1/54321->192.0.2.5/80 source-nat-rule None 6 allow-web trust untrust 1234567 N/A(N/A) ge-0/0/1.0 UNKNOWN";
    let junos_deny = "RT_FLOW_SESSION_DENY: session denied 10.1.1.1/54321->192.0.2.5/22 junos-ssh 6(0) deny-all trust untrust UNKNOWN UNKNOWN N/A(N/A) ge-0/0/1.0";
    let junos_deny_icmp = junos_deny.replace("6(0)", "1(8)");

    let mongo_slow = "query test.foo query: { a: 1 } ntoreturn:0 ntoskip:0 nscanned:10 keyUpdates:0 numYields: 0 locks(micros) r:1234 nreturned:1 reslen:50 5ms";
    let mongo3 = "2016-01-12T10:00:00.123+0000 I NETWORK  [listener] accepted 4 connections";

    let rails_head = r#"Started GET "/users/1?x=2" for 127.0.0.1 at 2012-01-01 10:00:00 +0000"#;
    let rails_full = format!(
        "{rails_head}\nProcessing by UsersController#show as HTML\n  Parameters: {{\"id\"=>\"1\"}}\n  Rendered users/show.html.erb (1.0ms)\nCompleted 200 OK in 15ms (Views: 10.5ms | ActiveRecord: 2.0ms)"
    );

    let squid = "1766620800.049   5006 10.7.4.21 TCP_MISS/200 4087 GET http://www.example.com/x - DIRECT/93.184.216.34 text/html";
    let squid_host = squid.replace("10.7.4.21", "proxy.example.com");
    let squid_cut = squid.rsplit_once(' ').unwrap().0.to_owned();

    let mut rows = vec![
        // Bacula
        r(
            "BACULA_TIMESTAMP",
            &["09-Jan 14:05"],
            &["Jan 09 14:05", "09-Jan"],
        ),
        r("BACULA_HOST", &["backup-dir", "bacula-fd1"], &["a b", ""]),
        r("BACULA_VOLUME", &["Vol-0001", "Full.0001"], &["a b"]),
        r("BACULA_DEVICE", &["FileStorage", "Drive-1"], &["a b"]),
        r("BACULA_DEVICEPATH", &["/var/bacula/storage"], &["storage"]),
        r(
            "BACULA_CAPACITY",
            &["0", "1,234,567", "12345"],
            &["1,23", ",123", "a"],
        ),
        r("BACULA_VERSION", &["5.2.13"], &["5 2"]),
        r(
            "BACULA_JOB",
            &["BackupClient1.2013-01-09_14.05.00_03"],
            &["a b"],
        ),
        r(
            "BACULA_LOG_MAX_CAPACITY",
            &[
                r#"User defined maximum volume capacity 1,000,000 exceeded on device "FileStorage" (/var/bacula)"#,
            ],
            &[
                r#"User defined maximum volume capacity exceeded on device "FileStorage" (/var/bacula)"#,
            ],
        ),
        r(
            "BACULA_LOG_END_VOLUME",
            &[r#"End of medium on Volume "Vol-0001" Bytes=1,234 Blocks=5 at 09-Jan-2013 14:05."#],
            &[r#"End of medium on Volume "Vol-0001" Bytes=1,234 Blocks=5 at 09-Jan 14:05."#],
        ),
        r(
            "BACULA_LOG_NEW_VOLUME",
            &[r#"Created new Volume "Vol-0001" in catalog."#],
            &[r"Created new Volume Vol-0001 in catalog."],
        ),
        r(
            "BACULA_LOG_NEW_LABEL",
            &[r#"Labeled new Volume "Vol-0001" on device "Drive-1" (/dev/nst0)."#],
            &[r#"Labeled new Volume "Vol-0001" on device "Drive-1""#],
        ),
        r(
            "BACULA_LOG_WROTE_LABEL",
            &[r#"Wrote label to prelabeled Volume "Vol-0001" on device "Drive-1" (/dev/nst0)"#],
            &[r#"Wrote label to Volume "Vol-0001" on device "Drive-1" (/dev/nst0)"#],
        ),
        r(
            "BACULA_LOG_NEW_MOUNT",
            &[
                r#"New volume "Vol-0001" mounted on device "Drive-1" (/dev/nst0) at 09-Jan-2013 14:05."#,
            ],
            &[r#"New volume "Vol-0001" mounted on device "Drive-1" (/dev/nst0)"#],
        ),
        r(
            "BACULA_LOG_VOLUME_PREVWRITTEN",
            &[r#"Volume "Vol-0001" previously written, moving to end of data."#],
            &[r#"Volume "Vol-0001" written, moving to end of data."#],
        ),
        r(
            "BACULA_LOG_READYAPPEND",
            &[r#"Ready to append to end of Volume "Vol-0001" size=1234"#],
            &[r#"Ready to append to end of Volume "Vol-0001""#],
        ),
        r(
            "BACULA_LOG_USEDEVICE",
            &[r#"Using Device "Drive-1""#],
            &["Using Device Drive-1"],
        ),
        r(
            "BACULA_LOG_NOOPEN",
            &[
                "Cannot open /etc/shadow: ERR=Permission denied",
                "  Cannot open \"/x\": ERR=No such file",
            ],
            &["Cannot open /etc/shadow"],
        ),
        r(
            "BACULA_LOG_NOOPENDIR",
            &["Could not open directory /root: ERR=Permission denied"],
            &["Could not open directory /root"],
        ),
        r(
            "BACULA_LOG_NOSTAT",
            &["Could not stat /proc/1/fd: ERR=No such file"],
            &["Could not stat /proc/1/fd"],
        ),
        r(
            "BACULA_LOG_DIFF_FS",
            &["  /mnt/usb is a different filesystem. Will not descend from / into it."],
            &["/mnt/usb is a different filesystem."],
        ),
        r(
            "BACULA_LOG_NOJOBS",
            &[r#"There are no more Jobs associated with Volume "Vol-0001". Marking it purged."#],
            &[r#"There are no more Jobs associated with Volume "Vol-0001"."#],
        ),
        r(
            "BACULA_LOG_ALL_RECORDS_PRUNED",
            &[r#"All records pruned from Volume "Vol-0001"; marking it "Purged""#],
            &[r#"All records pruned from Volume "Vol-0001""#],
        ),
        r(
            "BACULA_LOG_BEGIN_PRUNE_JOBS",
            &[
                "Begin pruning Jobs older than 6 months .",
                "Begin pruning Jobs older than 1 month 5 days .",
            ],
            &["Begin pruning Jobs older than ."],
        ),
        r(
            "BACULA_LOG_BEGIN_PRUNE_FILES",
            &["Begin pruning Files."],
            &["Begin pruning Jobs."],
        ),
        r(
            "BACULA_LOG_PRUNED_JOBS",
            &[
                "Pruned 2 Jobs for client web-fd from catalog.",
                "Pruned 1 Job for client web-fd from catalog.",
            ],
            &["Pruned Jobs for client web-fd from catalog."],
        ),
        r(
            "BACULA_LOG_PRUNED_FILES",
            &["Pruned Files from 2 Jobs for client web-fd from catalog."],
            &["Pruned Files from Jobs for client web-fd from catalog."],
        ),
        r("BACULA_LOG_ENDPRUNE", &["End auto prune."], &["End prune."]),
        r(
            "BACULA_LOG_NOPRUNE_JOBS",
            &["No Jobs found to prune."],
            &["No Files found to prune."],
        ),
        r(
            "BACULA_LOG_NOPRUNE_FILES",
            &["No Files found to prune."],
            &["No Jobs found to prune."],
        ),
        r(
            "BACULA_LOG_STARTJOB",
            &["Start Backup JobId 123, Job=BackupClient1.2013-01-09_14.05.00_03"],
            &["Start Backup JobId 123"],
        ),
        r(
            "BACULA_LOG_STARTRESTORE",
            &["Start Restore Job RestoreFiles.2013-01-09_14.05.00_03"],
            &["Start Restore"],
        ),
        r(
            "BACULA_LOG_JOBEND",
            &[
                "Job write elapsed time = 00:01:02, Transfer rate = 7.35 M Bytes/second",
                "Job write elapsed time = 00:00:01, Transfer rate = 0  Bytes/second",
            ],
            &["Job write elapsed time = 00:01:02"],
        ),
        r(
            "BACULA_LOG_CANCELLING",
            &["Cancelling duplicate JobId=12."],
            &["Cancelling duplicate JobId=."],
        ),
        r(
            "BACULA_LOG_MARKCANCEL",
            &["JobId 12, Job BackupClient1.2013-01-09_14.05.00_03 marked to be canceled."],
            &["JobId 12, Job x"],
        ),
        r(
            "BACULA_LOG_CLIENT_RBJ",
            &[r#"shell command: run ClientRunBeforeJob "/bin/true""#],
            &["shell command: run ClientRunBeforeJob /bin/true"],
        ),
        r(
            "BACULA_LOG_VSS",
            &["VSS ", "Generate VSS Writer", "VSS Writer"],
            &["XVSS "],
        ),
        r(
            "BACULA_LOG_NOSUIT",
            &["No prior or suitable Full backup found in catalog. Doing FULL backup."],
            &["No prior Full backup found in catalog. Doing FULL backup."],
        ),
        r(
            "BACULA_LOG_NOPRIOR",
            &["No prior Full backup Job record found."],
            &["No Full backup Job record found."],
        ),
        r(
            "BACULA_LOG_MAXSTART",
            &["Fatal error: Job canceled because max start delay time exceeded."],
            &["Job canceled because max start delay time exceeded."],
        ),
        r(
            "BACULA_LOG_DUPLICATE",
            &["Fatal error: JobId 12 already running. Duplicate job not allowed."],
            &["Fatal error: JobId already running. Duplicate job not allowed."],
        ),
        r(
            "BACULA_LOG_NOJOBSTAT",
            &["Fatal error: No Job status returned from FD."],
            &["Fatal error: No Job status returned."],
        ),
        r(
            "BACULA_LOG_FATAL_CONN",
            &[
                "Fatal error: bsock.c:133 Unable to connect to Client: web-fd on web.example.com:9102. ERR=Connection refused",
                "Fatal error: bsock.c:127 Unable to connect to Storage daemon on sd.example.com:9103. ERR=timed out",
            ],
            &[
                "Fatal error: bsock.c:133 Unable to connect to Client: web-fd on web.example.com. ERR=x",
            ],
        ),
        r(
            "BACULA_LOG_NO_CONNECT",
            &[
                "Warning: bsock.c:127 Could not connect to Client: web-fd on web.example.com:9102. ERR=Connection refused",
            ],
            &["Warning: bsock.c:127 Could not connect to Client: web-fd. ERR=x"],
        ),
        r(
            "BACULA_LOG_NO_AUTH",
            &[
                "Fatal error: Unable to authenticate with File daemon at web.example.com. Possible causes:",
            ],
            &["Fatal error: Unable to authenticate with File daemon at web.example.com."],
        ),
        r(
            "BACULA_LOG_JOB",
            &[
                "Bacula backup-dir 5.2.13 (19Jan13):",
                "Error: Bacula backup-dir 5.2.13 (19Jan13):",
            ],
            &["Bacula backup-dir 5.2.13"],
        ),
        r(
            "BACULA_LOGLINE",
            &[
                "09-Jan 14:05 backup-dir JobId 12: Start Backup JobId 12, Job=BackupClient1.2013-01-09_14.05.00_03",
                "09-Jan 14:05 backup-sd: Using Device \"Drive-1\"",
                "09-Jan 14:05 backup-dir JobId 12: Pruned 2 Jobs for client web-fd from catalog.",
            ],
            &[
                "09-Jan 14:05 backup-dir JobId 12: Something else entirely",
                "backup-dir JobId 12: End auto prune.",
            ],
        ),
        // BIND
        r(
            "BIND9_TIMESTAMP",
            &["28-Jul-2022 10:15:12.123"],
            &["2022-07-28 10:15:12"],
        ),
        r(
            "BIND9",
            &[
                "28-Jul-2022 10:15:12.123 queries: info: client 192.0.2.1#53412 (example.com): query: example.com IN A + (192.0.2.53)",
                "28-Jul-2022 10:15:12.123 queries: info: client @0x7f1234 192.0.2.1#53412 (example.com): query: example.com IN AAAA +E(0) (192.0.2.53)",
                "28-Jul-2022 10:15:12.123 queries: info: client 192.0.2.1#53412 (example.com): view internal: query: example.com IN A + (192.0.2.53)",
            ],
            &[
                "28-Jul-2022 10:15:12.123 queries: info: client 192.0.2.1#53412 (example.com): query: example.com IN A +",
                "28-Jul-2022 10:15:12.123 security: info: client 192.0.2.1#53412 (example.com): query: example.com IN A + (192.0.2.53)",
            ],
        ),
        // Zeek
        r(
            "BRO_HTTP",
            &[&http],
            &[&cut(&http), &http.replace('\t', " ")],
        ),
        r("BRO_DNS", &[&dns], &[&cut(&dns)]),
        r("BRO_CONN", &[&conn, &conn_unset], &[&cut(&conn)]),
        r("BRO_FILES", &[&files], &[&cut(&files)]),
        // Exim
        r(
            "EXIM_MSGID",
            &["16ZCW1-0005MB-00", "1ZCW1a-0005MBabcde-0001"],
            &["16ZCW1-0005MB", "16ZCW1_0005MB_00"],
        ),
        r(
            "EXIM_FLAGS",
            &["<=", "=>", "->", ">>", "*>", "**", "==", "(="],
            &["<>", "=", "<<"],
        ),
        r(
            "EXIM_DATE",
            &["2002-10-31 08:57:53"],
            &["31/10/2002 08:57:53"],
        ),
        r("EXIM_PID", &["[1234]"], &["[abc]", "1234"]),
        r("EXIM_QT", &["3s", "1h2m3s", "2w1d"], &["1x", "s3"]),
        r(
            "EXIM_EXCLUDE_TERMS",
            &[
                "Message is frozen",
                "Start queue run",
                "End queue run",
                " Warning: ",
                " retry time not reached ",
                " no IP address found for host ",
                "another process is handling this message",
            ],
            &["queue running", "Message is thawed"],
        ),
        r(
            "EXIM_REMOTE_HOST",
            &[
                "H=[192.0.2.1]",
                "H=mail.example.org [192.0.2.1]:25",
                "H=mail.example.org (helo.example.org) [192.0.2.1]:25",
            ],
            &["H=[]", "H=mail.example.org", "[192.0.2.1]"],
        ),
        r(
            "EXIM_INTERFACE",
            &["I=[192.0.2.9]:25"],
            &["I=[192.0.2.9]", "I=192.0.2.9:25"],
        ),
        r("EXIM_PROTOCOL", &["P=esmtpsa"], &["P=", "esmtp"]),
        r("EXIM_MSG_SIZE", &["S=5678"], &["S=", "S=big"]),
        r("EXIM_HEADER_ID", &["id=abc@host.example"], &["id=", "id"]),
        r("EXIM_SUBJECT", &[r#"T="hello there""#], &["T=hello"]),
        r(
            "EXIM_UNKNOWN_FIELD",
            &["U=exim", "QT=3s", "DN=x"],
            &["U=", "toolong=1"],
        ),
        r(
            "EXIM_NAMED_FIELDS",
            &[" H=[192.0.2.1] P=smtp S=10", "", " U=exim QT=3s"],
            &["H=[192.0.2.1]"],
        ),
        r(
            "EXIM_MESSAGE_ARRIVAL",
            &[&exim_arrival, exim_pid, &exim_bounce, exim_long],
            &[exim_delivery, "2002-10-31 08:57:53 16ZCW1-0005MB-00 <= "],
        ),
        r("EXIM", &[&exim_arrival, &exim_bounce], &[exim_delivery]),
        // HAProxy
        r(
            "HAPROXYTIME",
            &["12:14:14", "07:01:02"],
            &["12:14", "12:14:99"],
        ),
        r(
            "HAPROXYDATE",
            &["06/Feb/2009:12:14:14.655"],
            &["06/Feb/2009:12:14:14", "06-Feb-2009:12:14:14.655"],
        ),
        r(
            "HAPROXYCAPTUREDREQUESTHEADERS",
            &["1wt.eu", "Host|Agent", ""],
            &["a}b"],
        ),
        r(
            "HAPROXYCAPTUREDRESPONSEHEADERS",
            &["text/html|gzip", ""],
            &["a}b"],
        ),
        r(
            "HAPROXYHTTPBASE",
            &[hap_http, &hap_bad, &hap_cookie],
            &[
                &hap_nostatus,
                "10.0.1.2:33317 [06/Feb/2009:12:14:14.655] http-in",
            ],
        ),
        r(
            "HAPROXYHTTP",
            &[&hap_syslog, &hap_iso],
            &[
                hap_http,
                &hap_syslog.replace("haproxy[14389]:", "haproxy[14389]"),
            ],
        ),
        r("HAPROXYTCP", &[&hap_tcp], &[&hap_tcp_cut, hap_tcp_base]),
        // Junos
        r(
            "RT_FLOW_EVENT",
            &[
                "RT_FLOW_SESSION_CREATE",
                "RT_FLOW_SESSION_CLOSE",
                "RT_FLOW_SESSION_DENY",
            ],
            &["RT_FLOW_SESSION_OPEN", "rt_flow_session_close"],
        ),
        r(
            "RT_FLOW1",
            &[junos_close],
            &[
                "RT_FLOW_SESSION_CLOSE: session closed TCP FIN: 10.1.1.1/54321->192.0.2.5/80 junos-http",
                junos_create,
            ],
        ),
        r("RT_FLOW2", &[junos_create], &[junos_close, junos_deny]),
        r(
            "RT_FLOW3",
            &[junos_deny, &junos_deny_icmp],
            &[
                junos_create,
                "RT_FLOW_SESSION_DENY: session denied 10.1.1.1/54321->192.0.2.5/22 junos-ssh 6 deny-all trust untrust x",
            ],
        ),
        // Maven
        r(
            "MAVEN_VERSION",
            &["1.2.3", "1.0-SNAPSHOT", "2.*", "3", "1.2.3-RELEASE"],
            &["abc", "1.2.3.4", "1.0-alpha"],
        ),
        // MCollective
        r(
            "MCOLLECTIVEAUDIT",
            &["2012-01-01T10:00:00.123:", "2012-01-01 10:00:00:"],
            &["2012-01-01T10:00:00.123", "audit:"],
        ),
        r(
            "MCOLLECTIVE",
            &[
                "I, [2012-01-01T10:00:00.123456 #1234]  INFO",
                "E, [2012-01-01T10:00:00.123456 #1]ERROR",
            ],
            &[
                "Q, [2012-01-01T10:00:00.123456 #1234]  INFO",
                "I, [2012-01-01T10:00:00 #x]  INFO",
            ],
        ),
        // MongoDB
        r(
            "MONGO_LOG",
            &[
                "Jan  3 12:00:00.123 [conn7] db version v2.4.1",
                "Mar 21 15:06:24 [conn5] end connection",
            ],
            &[
                "Thu Jan  3 12:00:00.123 [conn7] x",
                "Jan  3 12:00:00.123 conn7 x",
            ],
        ),
        r("MONGO_WORDDASH", &["my-db_1", "users"], &["a.b", "a b", ""]),
        r(
            "MONGO_QUERY",
            &["{ a: 1 }", "{ a: { b: 1 } }"],
            &["a: 1", "{a: 1}"],
        ),
        r(
            "MONGO_SLOWQUERY",
            &[mongo_slow],
            &[
                "query test.foo query: { a: 1 } ntoreturn:0 ntoskip:0 nscanned:10 nreturned:1 reslen:50",
                "query foo query: { a: 1 } ntoreturn:0 ntoskip:0 nscanned:10 nreturned:1 reslen:50 5ms",
            ],
        ),
        r(
            "MONGO3_SEVERITY",
            &["I", "F", "D", "X", "i", "_"],
            &["II", "", "-"],
        ),
        r(
            "MONGO3_COMPONENT",
            &["NETWORK", "-", "STORAGE"],
            &["a b", ""],
        ),
        r(
            "MONGO3_LOG",
            &[
                mongo3,
                "2016-01-12T10:00:00.123+0000 W -  [conn3] slow thing",
                "2016-01-12T10:00:00.123+0000 I COMMAND  msg without context",
            ],
            &["garbage", "2016-01-12T10:00:00.123+0000 I"],
        ),
        // Nagios
        r(
            "NAGIOSTIME",
            &["[1357000000]", "[1357000000.5]"],
            &["[abc]", "1357000000"],
        ),
        r(
            "NAGIOS_WARNING",
            &[
                "Warning: Return code of 127 for check of host 'web01' was out of bounds.",
                "Warning:x",
            ],
            &["Warn: x", "warning: x"],
        ),
        r(
            "NAGIOS_CURRENT_SERVICE_STATE",
            &["CURRENT SERVICE STATE: web01;HTTP;OK;HARD;1;HTTP OK: 200"],
            &[
                "CURRENT SERVICE STATE: web01;HTTP;OK;HARD;1",
                "CURRENT HOST STATE: web01;UP;HARD;1;ok",
            ],
        ),
        r(
            "NAGIOS_CURRENT_HOST_STATE",
            &["CURRENT HOST STATE: web01;UP;HARD;1;PING OK"],
            &["CURRENT HOST STATE: web01;UP;HARD"],
        ),
        r(
            "NAGIOS_SERVICE_NOTIFICATION",
            &[
                "SERVICE NOTIFICATION: ops;web01;HTTP;CRITICAL;notify-service-by-email;Connection refused",
            ],
            &["SERVICE NOTIFICATION: ops;web01;HTTP;CRITICAL"],
        ),
        r(
            "NAGIOS_HOST_NOTIFICATION",
            &["HOST NOTIFICATION: ops;web01;DOWN;notify-host-by-email;PING CRITICAL"],
            &["HOST NOTIFICATION: ops;web01;DOWN"],
        ),
        r(
            "NAGIOS_SERVICE_ALERT",
            &["SERVICE ALERT: web01;HTTP;CRITICAL;SOFT;1;Connection refused"],
            &[
                "SERVICE ALERT: web01;HTTP;CRITICAL;SOFT;x;msg",
                "SERVICE ALERT: web01;HTTP;CRITICAL",
            ],
        ),
        r(
            "NAGIOS_HOST_ALERT",
            &["HOST ALERT: web01;DOWN;HARD;3;CRITICAL - Host Unreachable"],
            &["HOST ALERT: web01;DOWN;HARD;x;msg"],
        ),
        r(
            "NAGIOS_SERVICE_FLAPPING_ALERT",
            &[
                "SERVICE FLAPPING ALERT: web01;HTTP;STARTED; Service appears to have started flapping (21.5% change >= 20.0% threshold)",
            ],
            &["SERVICE FLAPPING ALERT: web01;HTTP"],
        ),
        r(
            "NAGIOS_HOST_FLAPPING_ALERT",
            &["HOST FLAPPING ALERT: web01;STOPPED; Host appears to have stopped flapping"],
            &["HOST FLAPPING ALERT: web01"],
        ),
        r(
            "NAGIOS_SERVICE_DOWNTIME_ALERT",
            &[
                "SERVICE DOWNTIME ALERT: web01;HTTP;STARTED; Service has entered a period of scheduled downtime",
            ],
            &["SERVICE DOWNTIME ALERT: web01;HTTP"],
        ),
        r(
            "NAGIOS_HOST_DOWNTIME_ALERT",
            &[
                "HOST DOWNTIME ALERT: web01;STARTED; Host has entered a period of scheduled downtime",
            ],
            &["HOST DOWNTIME ALERT: web01"],
        ),
        r(
            "NAGIOS_PASSIVE_SERVICE_CHECK",
            &["PASSIVE SERVICE CHECK: web01;HTTP;0;OK"],
            &["PASSIVE SERVICE CHECK: web01;HTTP"],
        ),
        r(
            "NAGIOS_PASSIVE_HOST_CHECK",
            &["PASSIVE HOST CHECK: web01;0;UP"],
            &["PASSIVE HOST CHECK: web01"],
        ),
        r(
            "NAGIOS_SERVICE_EVENT_HANDLER",
            &["SERVICE EVENT HANDLER: web01;HTTP;CRITICAL;SOFT;restart-httpd"],
            &[
                "SERVICE EVENT HANDLER: web01;HTTP;CRITICAL;SOFT;restart;extra",
                "SERVICE EVENT HANDLER: web01;HTTP",
            ],
        ),
        r(
            "NAGIOS_HOST_EVENT_HANDLER",
            &["HOST EVENT HANDLER: web01;DOWN;HARD;restart-host"],
            &[
                "HOST EVENT HANDLER: web01;DOWN;HARD;restart;extra",
                "HOST EVENT HANDLER: web01;DOWN",
            ],
        ),
        r(
            "NAGIOS_TIMEPERIOD_TRANSITION",
            &["TIMEPERIOD TRANSITION: 24x7;-1;1"],
            &["TIMEPERIOD TRANSITION: 24x7;a;1"],
        ),
        r(
            "NAGIOS_EC_LINE_DISABLE_SVC_CHECK",
            &["EXTERNAL COMMAND: DISABLE_SVC_CHECK;web01;HTTP"],
            &[
                "EXTERNAL COMMAND: DISABLE_SVC_CHECK;web01",
                "EXTERNAL COMMAND: ENABLE_SVC_CHECK;web01;HTTP",
            ],
        ),
        r(
            "NAGIOS_EC_LINE_DISABLE_HOST_CHECK",
            &["EXTERNAL COMMAND: DISABLE_HOST_CHECK;web01"],
            &[
                "EXTERNAL COMMAND: DISABLE_HOST_CHECK;web01;extra",
                "EXTERNAL COMMAND: DISABLE_HOST_CHECK",
            ],
        ),
        r(
            "NAGIOS_EC_LINE_ENABLE_SVC_CHECK",
            &["EXTERNAL COMMAND: ENABLE_SVC_CHECK;web01;HTTP"],
            &["EXTERNAL COMMAND: ENABLE_SVC_CHECK;web01"],
        ),
        r(
            "NAGIOS_EC_LINE_ENABLE_HOST_CHECK",
            &["EXTERNAL COMMAND: ENABLE_HOST_CHECK;web01"],
            &["EXTERNAL COMMAND: ENABLE_HOST_CHECK;web01;extra"],
        ),
        r(
            "NAGIOS_EC_LINE_PROCESS_SERVICE_CHECK_RESULT",
            &["EXTERNAL COMMAND: PROCESS_SERVICE_CHECK_RESULT;web01;HTTP;0;OK - fine"],
            &["EXTERNAL COMMAND: PROCESS_SERVICE_CHECK_RESULT;web01;HTTP"],
        ),
        r(
            "NAGIOS_EC_LINE_PROCESS_HOST_CHECK_RESULT",
            &["EXTERNAL COMMAND: PROCESS_HOST_CHECK_RESULT;web01;0;UP - fine"],
            &["EXTERNAL COMMAND: PROCESS_HOST_CHECK_RESULT;web01"],
        ),
        r(
            "NAGIOS_EC_LINE_DISABLE_HOST_SVC_NOTIFICATIONS",
            &["EXTERNAL COMMAND: DISABLE_HOST_SVC_NOTIFICATIONS;web01"],
            &["EXTERNAL COMMAND: DISABLE_HOST_SVC_NOTIFICATIONS"],
        ),
        r(
            "NAGIOS_EC_LINE_DISABLE_HOST_NOTIFICATIONS",
            &["EXTERNAL COMMAND: DISABLE_HOST_NOTIFICATIONS;web01"],
            &["EXTERNAL COMMAND: DISABLE_HOST_NOTIFICATIONS"],
        ),
        r(
            "NAGIOS_EC_LINE_DISABLE_SVC_NOTIFICATIONS",
            &["EXTERNAL COMMAND: DISABLE_SVC_NOTIFICATIONS;web01;HTTP"],
            &["EXTERNAL COMMAND: DISABLE_SVC_NOTIFICATIONS;web01"],
        ),
        r(
            "NAGIOS_EC_LINE_ENABLE_HOST_SVC_NOTIFICATIONS",
            &["EXTERNAL COMMAND: ENABLE_HOST_SVC_NOTIFICATIONS;web01"],
            &["EXTERNAL COMMAND: ENABLE_HOST_SVC_NOTIFICATIONS"],
        ),
        r(
            "NAGIOS_EC_LINE_ENABLE_HOST_NOTIFICATIONS",
            &["EXTERNAL COMMAND: ENABLE_HOST_NOTIFICATIONS;web01"],
            &["EXTERNAL COMMAND: ENABLE_HOST_NOTIFICATIONS"],
        ),
        r(
            "NAGIOS_EC_LINE_ENABLE_SVC_NOTIFICATIONS",
            &["EXTERNAL COMMAND: ENABLE_SVC_NOTIFICATIONS;web01;HTTP"],
            &["EXTERNAL COMMAND: ENABLE_SVC_NOTIFICATIONS;web01"],
        ),
        r(
            "NAGIOS_EC_LINE_SCHEDULE_HOST_DOWNTIME",
            &[
                "EXTERNAL COMMAND: SCHEDULE_HOST_DOWNTIME;web01;1357000000;1357003600;1;0;3600;ops;patching",
            ],
            &[
                "EXTERNAL COMMAND: SCHEDULE_HOST_DOWNTIME;web01;1357000000;1357003600;1;0;3600;ops",
                "EXTERNAL COMMAND: SCHEDULE_HOST_DOWNTIME;web01;a;b;1;0;3600;ops;x",
            ],
        ),
        r(
            "NAGIOSLOGLINE",
            &[
                "[1357000000] SERVICE ALERT: web01;HTTP;CRITICAL;SOFT;1;Connection refused",
                "[1357000000] Warning: something",
                "[1357000000] EXTERNAL COMMAND: ENABLE_HOST_CHECK;web01",
                "[1357000000] TIMEPERIOD TRANSITION: 24x7;-1;1",
            ],
            &[
                "1357000000 SERVICE ALERT: web01;HTTP;CRITICAL;SOFT;1;msg",
                "[1357000000] UNKNOWN ENTRY: a;b",
            ],
        ),
        // PostgreSQL
        r(
            "POSTGRESQL",
            &[
                "2013-01-09 12:00:00.123 UTC [1234]",
                "2013-01-09 12:00:00 AEDT [77]",
                "01/09/2013 12:00:00 UTC alice 50e0f3a2.1a2b 4321",
            ],
            &["2013-01-09 12:00:00.123 UTC 1234", "garbage"],
        ),
        // Rails
        r(
            "RUUID",
            &["0123456789abcdef0123456789ABCDEF"],
            &[
                "0123456789abcdef0123456789ABCDE",
                "0123456789abcdef0123456789ABCDEG",
            ],
        ),
        r(
            "RCONTROLLER",
            &["UsersController#show", "Admin::UsersController#index"],
            &["NoHash", "#show"],
        ),
        r(
            "RAILS3HEAD",
            &[
                rails_head,
                r#"Started POST "/login" for 10.0.0.1 at 2012-01-01 10:00:00 -0700"#,
            ],
            &[
                r#"Started "/" for 127.0.0.1 at 2012-01-01 10:00:00 +0000"#,
                r#"Started GET "/" for 127.0.0.1 at 2012-01-01 10:00:00"#,
            ],
        ),
        r(
            "RPROCESSING",
            &[
                "Processing by UsersController#show as HTML",
                "Processing by UsersController#show as JSON\n  Parameters: {\"id\"=>\"1\"}",
            ],
            &[
                "Processing UsersController#show as HTML",
                "Processing by UsersController as HTML",
            ],
        ),
        r(
            "RAILS3PROFILE",
            &[
                "(Views: 1.0ms | ActiveRecord: 2.0ms",
                "(ActiveRecord: 2.0ms",
                "(Views: 3.0ms",
                "",
            ],
            &["(Views", "Views: 1.0ms"],
        ),
        r(
            "RAILS3FOOT",
            &[
                "Completed 200 OK in 15ms (Views: 10.5ms | ActiveRecord: 2.0ms)",
                "Completed 302 Found in 5ms",
                "Completed 200 OK in 4ms (Views: 3.0ms)",
                "Completed 200 OK in 4ms (Views: 3.0ms | ActiveRecord: 1.0ms | Allocations: 1234)",
            ],
            &["Completed in 15ms", "Finished 200 OK in 15ms"],
        ),
        r(
            "RAILS3",
            &[&rails_full, rails_head],
            &["Processing by UsersController#show as HTML"],
        ),
        // Redis
        r(
            "REDISTIMESTAMP",
            &["14 Nov 07:01:22.119", "4 Nov 07:01:22"],
            &["Nov 14 07:01:22", "14 November"],
        ),
        r(
            "REDISLOG",
            &[
                "[4018] 14 Nov 07:01:22.119 * ",
                "1234:M 14 Nov 07:01:22.119 # ",
                "1234:S 14 Nov 07:01:22.119 - ",
            ],
            &[
                "[4018] 14 Nov 07:01:22.119 ? ",
                "[4018] 14 Nov 07:01:22.119 *",
            ],
        ),
        r(
            "REDISMONLOG",
            &[
                r#"1339518083.107412 [0 127.0.0.1:60866] "keys" "*""#,
                r#"1339518083.107412 [0 127.0.0.1:60866] "ping""#,
            ],
            &[
                r#"1339518083.107412 [0 lua] "get" "x""#,
                "1339518083.107412 [0 127.0.0.1:60866] keys",
            ],
        ),
        // Ruby
        r(
            "RUBY_LOGLEVEL",
            &["DEBUG", "FATAL", "ERROR", "WARN", "INFO", "ANY"],
            &["TRACE", "info"],
        ),
        r(
            "RUBY_LOGGER",
            &[
                "I, [2012-01-01T10:00:00.123456 #1234]  INFO -- app: started",
                "E, [2012-01-01T10:00:00.123456 #1234] ERROR -- : boom",
                "A, [2012-01-01T10:00:00.123456 #1]   ANY -- x: y",
            ],
            &[
                "X, [2012-01-01T10:00:00.123456 #1234]  INFO -- app: started",
                "I, [2012-01-01T10:00:00.123456 #1234]  INFO app: started",
            ],
        ),
        // Squid
        r(
            "SQUID3",
            &[
                squid,
                &squid_host,
                "1157689312.049      5 10.0.0.1 TCP_DENIED/403 3652 GET http://x.example/ alice NONE/- text/html",
            ],
            &[&squid_cut, "garbage"],
        ),
    ];
    for t in [
        "CURRENT_SERVICE_STATE",
        "CURRENT_HOST_STATE",
        "SERVICE_NOTIFICATION",
        "HOST_NOTIFICATION",
        "SERVICE_ALERT",
        "HOST_ALERT",
        "SERVICE_FLAPPING_ALERT",
        "HOST_FLAPPING_ALERT",
        "SERVICE_DOWNTIME_ALERT",
        "HOST_DOWNTIME_ALERT",
        "PASSIVE_SERVICE_CHECK",
        "PASSIVE_HOST_CHECK",
        "SERVICE_EVENT_HANDLER",
        "HOST_EVENT_HANDLER",
        "EXTERNAL_COMMAND",
        "TIMEPERIOD_TRANSITION",
    ] {
        let hit = t.replace('_', " ");
        let miss = hit.to_lowercase();
        rows.push(r(
            &format!("NAGIOS_TYPE_{t}"),
            &[&hit],
            &[&miss, "OTHER TYPE"],
        ));
    }
    for c in [
        "DISABLE_SVC_CHECK",
        "ENABLE_SVC_CHECK",
        "DISABLE_HOST_CHECK",
        "ENABLE_HOST_CHECK",
        "PROCESS_SERVICE_CHECK_RESULT",
        "PROCESS_HOST_CHECK_RESULT",
        "SCHEDULE_SERVICE_DOWNTIME",
        "SCHEDULE_HOST_DOWNTIME",
        "DISABLE_HOST_SVC_NOTIFICATIONS",
        "ENABLE_HOST_SVC_NOTIFICATIONS",
        "DISABLE_HOST_NOTIFICATIONS",
        "ENABLE_HOST_NOTIFICATIONS",
        "DISABLE_SVC_NOTIFICATIONS",
        "ENABLE_SVC_NOTIFICATIONS",
    ] {
        rows.push(r(
            &format!("NAGIOS_EC_{c}"),
            &[c],
            &[&c.to_lowercase(), "OTHER_COMMAND"],
        ));
    }

    let own_files: Vec<String> = BUNDLED
        .iter()
        .map(|n| {
            std::fs::read_to_string(format!(
                "{}/src/sub/grok_patterns/patterns/{n}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap_or_default()
        })
        .collect();
    let mut expected: Vec<&str> = own_files
        .iter()
        .flat_map(|f| f.lines())
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    expected.sort_unstable();
    expected.dedup();
    let mut covered: Vec<&str> = rows.iter().map(|(n, _, _)| n.as_str()).collect();
    covered.sort_unstable();
    assert_eq!(
        covered, expected,
        "a bundled name has no row, or a row is repeated"
    );

    let mut wrong = Vec::new();
    for (name, hits, misses) in &rows {
        compare(
            &own,
            bundled.as_ref(),
            name,
            [hits, misses, &[]],
            &mut wrong,
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A definition written inside the reference, `%{NAME:field=regex}`, is used
/// for that name, as patterns written for other grok engines do.
#[test]
fn an_inline_definition_names_its_own_regex() {
    let rows: [(&str, &str, &[(&str, &str)]); 3] = [
        (
            r"^%{TICKET:t=[A-Z]{3}-[0-9]+} %{WORD:w}$",
            "ABC-12 open",
            &[("t", "ABC-12"), ("w", "open")],
        ),
        (
            r"^%{CODE=[0-9]{3}} %{TICKET:t=T[0-9]+}$",
            "404 T7",
            &[("t", "T7")],
        ),
        (r"^%{INT:n:int}$", "42", &[("n", "42")]),
    ];
    for (pattern, input, want) in rows {
        let g = Grok::builder("grok:i").pattern(pattern).build().unwrap();
        let got = parse(&g, input).unwrap_or_else(|| panic!("{pattern} misses {input}"));
        let got: Vec<(String, String)> = got.into_iter().map(|(n, v, _)| (n, v)).collect();
        let want: Vec<(String, String)> = want
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        assert_eq!(got, want, "{pattern}");
    }
    assert_eq!(
        parse(
            &Grok::builder("grok:i")
                .pattern("^%{TICKET:t=[A-Z]{3}-[0-9]+}$")
                .build()
                .unwrap(),
            "abc-12"
        ),
        None
    );
    // Each pattern of a list has its own.
    for order in [["a", "b"], ["b", "a"]] {
        let g = grok(
            &order
                .map(|x| format!("^%{{X:x{x}={x}}}$"))
                .each_ref()
                .map(String::as_str),
        );
        for (index, x) in order.into_iter().enumerate() {
            let want = vec![(format!("x{x}"), x.to_owned())];
            assert_eq!(won(&g, x), Some((index, want)), "{order:?} on {x}");
        }
    }
    let shared = Grok::builder("grok:i")
        .pattern("^1%{X:x=a}$")
        .pattern("^2%{X:x}$")
        .build();
    assert!(
        matches!(shared, Err(GrokBuildError::Expand { index: 1, source: GrokError::Unknown(ref n) }) if n == "X"),
        "{shared:?}"
    );
}

/// An alias changes a reference and no other text: a `%{` in a class or after
/// a backslash is characters, and one in an inline definition is a reference.
#[test]
fn an_alias_changes_references_alone() {
    let rows: [(&str, &str, bool); 8] = [
        ("^[%{X}]$", "\u{1}", false),
        ("^[%{X}]$", "X", true),
        (r"^\%\{X\}%{X}$", "%{X}abc", true),
        ("^%{Y=[%{X}]%{X}}$", "}abc", true),
        ("^%{Y=[%{X}]%{X}}$", "\u{1}abc", false),
        ("^%{W:y:nullif([)}%{X}$", "_abc", true),
        ("^%{W:y:nullif([)}%{X}$", "_x", false),
        ("^%{X}%{X:y}$", "abcabc", true),
    ];
    for (pattern, line, hit) in rows {
        let g = whole(&[pattern], &[("X", "abc"), ("W", "_")]).unwrap();
        assert_eq!(won(&g, line).is_some(), hit, "{pattern} on {line:?}");
    }
}

/// A suffix can filter a value as it's written: case, or no field at all for
/// a placeholder.
#[test]
fn a_filter_suffix_changes_or_drops_the_value() {
    let g = Grok::builder("grok:f")
        .pattern("^%{WORD:level:lowercase} %{WORD:host:uppercase} %{NOTSPACE:user:nullif(-)}$")
        .build()
        .unwrap();
    assert_eq!(
        parse(&g, "WARN web01 alice"),
        text(&[("level", "warn"), ("host", "WEB01"), ("user", "alice")])
    );
    assert_eq!(
        parse(&g, "Info Web01 -"),
        text(&[("level", "info"), ("host", "WEB01")])
    );
}

#[test]
fn a_date_format_matches_and_hints_a_timestamp() {
    let g = Grok::builder("grok:d")
        .pattern("^\\[%{:ts:date(%d/%b/%Y:%H:%M:%S %z)}\\] %{WORD:verb} %{:day:date(%F)}$")
        .build()
        .unwrap();
    assert!(
        g.explain().starts_with("0: native steps"),
        "{}",
        g.explain()
    );
    let ts = |n: &str, v: &str| (n.to_owned(), v.to_owned(), Hint::Timestamp);
    assert_eq!(
        parse(&g, "[27/Nov/2026:18:30:00 +1100] GET 2026-11-27"),
        Some(vec![
            ts("ts", "27/Nov/2026:18:30:00 +1100"),
            ("verb".to_owned(), "GET".to_owned(), Hint::Text),
            ts("day", "2026-11-27"),
        ])
    );
    // Month 13 and hour 24 are out of range, so the format doesn't match.
    assert_eq!(
        parse(&g, "[27/Nov/2026:24:30:00 +1100] GET 2026-13-27"),
        None
    );
    // A named pattern keeps its matcher and takes the hint.
    let e = expand(
        "%{NOTSPACE:ts:date(%s)}",
        &Library::default(),
        Dialect::Rust,
    )
    .unwrap();
    assert_eq!(e.captures[0].hint, Hint::Timestamp);
    assert!(matches!(
        expand("%{:ts:date(%Z)}", &Library::default(), Dialect::Rust),
        Err(GrokError::Date(_))
    ));
}

#[cfg(feature = "time")]
#[test]
fn a_chrono_date_format_matches_and_hints_a_timestamp() {
    let g = Grok::builder("grok:c")
        .pattern("^\\[%{:ts:chrono(%d/%b/%Y:%H:%M:%S %z)}\\] %{WORD:verb} %{:day:chrono(%F)}$")
        .build()
        .unwrap();
    let ts = |n: &str, v: &str| (n.to_owned(), v.to_owned(), Hint::Timestamp);
    // chrono reads an offset with a colon, which jiff's `%z` doesn't.
    assert_eq!(
        parse(&g, "[27/Nov/2026:18:30:00 +11:00] GET 2026-11-27"),
        Some(vec![
            ts("ts", "27/Nov/2026:18:30:00 +11:00"),
            ("verb".to_owned(), "GET".to_owned(), Hint::Text),
            ts("day", "2026-11-27"),
        ])
    );
    assert_eq!(
        parse(&g, "[27/Nov/2026:24:30:00 +1100] GET 2026-13-27"),
        None
    );
    assert!(matches!(
        expand("%{:ts:chrono(%Q)}", &Library::default(), Dialect::Rust),
        Err(GrokError::Date(_))
    ));
}

/// A cost priced from a plan's steps lands in the same 2x band as the grok
/// rows the table measured whole. One on the regex grows with its fields.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_priced_grok_cost_is_within_a_band_of_the_measured_one() {
    for (row, pattern) in [
        (
            "grok.cri",
            "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$",
        ),
        (
            "grok.syslog",
            "^<%{NONNEGINT:pri}>%{NONNEGINT:version} %{TIMESTAMP_ISO8601:timestamp} %{NOTSPACE:hostname} %{NOTSPACE:appname} %{NOTSPACE:procid} %{NOTSPACE:msgid} - %{GREEDYDATA:message}$",
        ),
        ("grok.access", "^%{COMBINEDAPACHELOG}$"),
    ] {
        let g = Grok::builder("grok:c").pattern(pattern).build().unwrap();
        let (priced, measured) = (g.cost().unwrap(), crate::sub::grok::cost::of(row).unwrap());
        let ratio = priced.label() / measured.label();
        assert!(
            (0.5..=2.0).contains(&ratio),
            "{row}: priced {priced:?}, measured {measured:?}"
        );
        assert!(g.explain().contains("ns a hit"), "{}", g.explain());
    }
    // A pattern on the regex is priced from its capture groups.
    let on_regex = |p: &str| Grok::builder("grok:r").pattern(p).build().unwrap();
    let (one, three) = (
        on_regex("^(?:%{WORD:w} )+$"),
        on_regex("^(?:%{WORD:w} )+%{INT:n} %{INT:m}$"),
    );
    assert!(one.blocked()[0].is_some() && three.blocked()[0].is_some());
    let (a, b) = (one.cost().unwrap(), three.cost().unwrap());
    assert!(b.hit.ns_per_byte > a.hit.ns_per_byte);
    assert_eq!(
        a.miss,
        crate::sub::grok::cost::of("lazy_dfa_find").unwrap().miss
    );
    assert!(one.explain().contains("ns a hit"), "{}", one.explain());
    // More than one pattern runs the DFA first, so it isn't priced.
    let two = Grok::builder("grok:c")
        .pattern("^a")
        .pattern("^b")
        .build()
        .unwrap();
    assert!(two.cost().is_none());
}

/// A parser that samples every line writes what one that samples none does.
#[test]
fn a_shadowed_parser_writes_the_same_fields() {
    let pattern = "^%{IPV4:ip} %{WORD:verb} %{NOTSPACE:path}( %{INT:n})?$";
    let plain = Grok::builder("grok:s").pattern(pattern).build().unwrap();
    let shadowed = Grok::builder("grok:s")
        .pattern(pattern)
        .shadow(std::num::NonZeroU32::MIN)
        .build()
        .unwrap();
    for line in [
        "10.0.0.1 GET /a 7",
        "10.0.0.1 GET /a",
        "nope",
        "10.0.0.1 GET /\u{e9}",
        "",
    ] {
        assert_eq!(parse(&shadowed, line), parse(&plain, line), "{line:?}");
    }
}

/// A lazy field up to a literal leaves later runs free to backtrack, so the
/// compiled code settles the line itself.
#[test]
fn compiled_code_backtracks_after_a_lazy_field() {
    let line = br#"Deny tcp src outside:192.0.2.10/41200 dst inside:10.1.2.3/443 by access-group "OUTSIDE_IN" [0x0, 0x0]"#;
    let (_, code) = super::stock::STOCK
        .iter()
        .find(|(p, _)| *p == "^%{CISCOFW106023}$")
        .unwrap();
    let mut caps = [super::spec::UNSET; super::spec::MAX_CAPTURES];
    assert_eq!(code(line, &mut caps), super::spec::Steps::Matched);
    assert_eq!(caps[3], (21, 31));
}

/// `explain` names `grok!` for a lone pattern it could compile, and not for
/// a compiled stock format, an unanchored pattern or a list.
#[test]
fn explain_names_the_macro_for_a_pattern_it_could_compile() {
    let says = |g: &Grok| g.explain().contains("grok! compiles it");
    let built = |ps: &[&str]| {
        ps.iter()
            .fold(Grok::builder("grok:m"), |b, p| b.pattern(*p))
            .build()
            .unwrap()
    };
    assert!(says(&built(&["^%{INT:n} %{WORD:w}$"])));
    for ps in [
        &["^%{SYSLOGLINE}$"][..],
        &["%{INT:n} %{WORD:w}$"],
        &["^%{INT:n} %{WORD:w}$", "^%{WORD:w}$"],
    ] {
        assert!(!says(&built(ps)), "{ps:?}");
    }
    let one = ["^%{INT:n} %{WORD:w}$"];
    assert!(says(&lossy_list(&one, Span::Part, false)));
    assert!(!says(&lossy_list(&one, Span::Part, true)));
}

/// Generated code has slots for 64 captures, so a pattern with more is refused.
#[test]
fn compiled_code_takes_at_most_64_captures() {
    let build = |n: usize| {
        let pattern = format!("^{}$", "%{INT:a} ".repeat(n));
        Compiled::new("grok:c", &pattern, |_, _| super::spec::Steps::Unsure)
    };
    assert_eq!(build(64).unwrap().steps(b"1"), super::spec::Steps::Unsure);
    let refused = build(65);
    assert!(
        matches!(refused, Err(GrokBuildError::NotNative { index: 0, .. })),
        "{refused:?}"
    );
}

/// A pattern that can only match from the start of the input anchors its
/// signature there. One that can match anywhere keeps a searched literal.
#[test]
fn an_anchored_pattern_has_an_anchored_signature() {
    let anchored = Grok::builder("grok:a")
        .pattern("^job %{WORD:name} done$")
        .build()
        .unwrap();
    assert!(anchored.signature().may_match(b"job nightly done"));
    assert!(!anchored.signature().may_match(b"a job nightly done"));
    assert!(matches!(
        anchored.parse(b"a job nightly done", &mut Fields::new()),
        Ok(Parsed::NoMatch)
    ));

    let floating = Grok::builder("grok:b")
        .pattern("job %{WORD:name} done")
        .build()
        .unwrap();
    assert!(floating.signature().may_match(b"a job nightly done"));
    let mixed = Grok::builder("grok:c")
        .pattern("^job %{WORD:name} done$")
        .pattern("task %{WORD:name}")
        .build()
        .unwrap();
    assert!(mixed.signature().may_match(b"a job nightly done"));
    assert!(mixed.signature().may_match(b"x task nightly"));
}

/// (patterns, a line they match): on native steps, on the regex, and a list
/// whose second pattern takes the line.
const TIERS: [(&[&str], &str); 3] = [
    (&["^%{WORD:a} %{INT:b}$"], "alpha 42"),
    (&["^(?:%{WORD:w} )+%{INT:n}$"], "alpha beta 42"),
    (&["x%{INT:n}", "%{WORD:a} %{INT:b}"], "alpha 42"),
];

/// A sink that parses the line again, with the same parser, from inside its
/// first `field`.
struct Again<'g> {
    grok: &'g Grok,
    line: &'static str,
    outer: Vec<(String, String)>,
    inner: Option<Vec<(String, String, Hint)>>,
}

impl<'a> crate::sub::grok::parse::FieldSink<'a> for Again<'_> {
    fn field(&mut self, name: &str, value: crate::sub::grok::parse::FieldValue<'a>) {
        if self.outer.is_empty() {
            self.inner = parse(self.grok, self.line);
        }
        let text = String::from_utf8_lossy(&value.bytes).into_owned();
        self.outer.push((name.to_owned(), text));
    }
    fn push_prefix(&mut self, _: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> crate::sub::grok::parse::SinkMark {
        crate::sub::grok::parse::SinkMark(self.outer.len())
    }
    fn rollback(&mut self, mark: crate::sub::grok::parse::SinkMark) {
        self.outer.truncate(mark.0);
    }
}

#[test]
fn the_tiers_are_the_ones_their_tests_mean() {
    assert_eq!(grok(TIERS[0].0).blocked(), [None]);
    assert!(grok(TIERS[1].0).blocked()[0].is_some());
    assert_eq!(grok(TIERS[2].0).blocked().len(), 2);
    // The thread bench's three cases: two on steps, one on the regex.
    let plan = |p: &str| grok(&[p]).explain();
    assert!(plan("%{COMBINEDAPACHELOG}").contains("native steps"));
    let flow = "%{IP:src}:%{INT:sport} -> %{IP:dst}:%{INT:dport} %{WORD:proto}";
    assert!(plan(flow).contains("native steps"));
    assert!(plan("^(?:%{WORD:w} )+%{INT:n}$").contains("regex:"));
}

#[test]
fn a_sink_that_parses_again_reads_the_same_fields_both_times() {
    for (patterns, line) in TIERS {
        let g = grok(patterns);
        let alone = parse(&g, line).unwrap();
        assert_ne!(alone.len(), 0, "{line}");
        let mut sink = Again {
            grok: &g,
            line,
            outer: Vec::new(),
            inner: None,
        };
        g.parse(line.as_bytes(), &mut sink).unwrap();
        let outer: Vec<(String, String)> = alone
            .iter()
            .map(|(n, v, _)| (n.clone(), v.clone()))
            .collect();
        assert_eq!(sink.outer, outer, "{line}");
        assert_eq!(sink.inner.as_ref(), Some(&alone), "{line}");
    }
}

#[test]
fn sixteen_threads_on_one_parser_read_what_one_reads() {
    for (patterns, line) in TIERS {
        let g = grok(patterns);
        let alone = parse(&g, line);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        assert_eq!(parse(&g, line), alone, "{line}");
                        assert_eq!(parse(&g, "no match here"), None);
                    }
                });
            }
        });
    }
}

/// A sink that panics leaves the thread's buffers usable.
#[test]
fn a_parse_after_a_sink_panicked_reads_as_before() {
    struct Bang;
    impl<'a> crate::sub::grok::parse::FieldSink<'a> for Bang {
        fn field(&mut self, _: &str, _: crate::sub::grok::parse::FieldValue<'a>) {
            panic!("the sink gave up");
        }
        fn push_prefix(&mut self, _: &str) {}
        fn pop_prefix(&mut self) {}
        fn mark(&self) -> crate::sub::grok::parse::SinkMark {
            crate::sub::grok::parse::SinkMark(0)
        }
        fn rollback(&mut self, _: crate::sub::grok::parse::SinkMark) {}
    }
    for (patterns, line) in TIERS {
        let g = grok(patterns);
        let alone = parse(&g, line);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = g.parse(line.as_bytes(), &mut Bang);
        }));
        assert!(caught.is_err(), "{line}");
        assert_eq!(parse(&g, line), alone, "{line}");
    }
}

type Wanted = Option<&'static [(&'static str, &'static str)]>;

/// Where Unicode and ASCII part, each dialect reads `\d`, `\w`, `\s` and the
/// POSIX brackets as it should, on the steps and on the regex alike. The
/// numeric stock patterns take ASCII digits in both.
#[test]
fn a_class_reads_by_dialect() {
    const WORD: Wanted = Some(&[("w", "caf\u{e9}")]);
    const PATH: Wanted = Some(&[("p", "/var/log/caf\u{e9}/app.log")]);
    const NONE: Wanted = None;
    const EMPTY: Wanted = Some(&[]);
    // (pattern, input, Rust's reading, Oniguruma's reading)
    let rows: &[(&str, &str, Wanted, Wanted)] = &[
        ("%{WORD:w}", "caf\u{e9}!", WORD, NONE),
        (
            "^%{NOTSPACE:a} %{NOTSPACE:b}$",
            "x\u{a0}y z",
            NONE,
            Some(&[("a", "x\u{a0}y"), ("b", "z")]),
        ),
        ("%{UNIXPATH:p}", "/var/log/caf\u{e9}/app.log", PATH, PATH),
        ("^%{INT:n:int}$", "\u{661}\u{662}\u{663}", NONE, NONE),
        ("^%{PORT:n:int}$", "\u{661}\u{662}", NONE, NONE),
        ("^%{NUMBER:n:float}$", "\u{661}.\u{662}", NONE, NONE),
        ("^%{TIME:t}$", "1\u{663}:00", NONE, NONE),
        ("^%{MONTHDAY:d}$", "\u{661}", NONE, NONE),
        ("^a%{SPACE}b$", "a\u{3000}b", EMPTY, NONE),
        (
            r"^(?<n>\d+)$",
            "\u{661}\u{662}",
            Some(&[("n", "\u{661}\u{662}")]),
            NONE,
        ),
        (r"^(?<w>\w+)$", "caf\u{e9}", WORD, NONE),
        (r"^(?<w>[\w.-]+)$", "caf\u{e9}", WORD, NONE),
        (r"^a\sb$", "a\u{a0}b", EMPTY, NONE),
        (r"^a\Wb$", "a\u{e9}b", NONE, EMPTY),
        (r"^(?<s>[^\S]+)$", "\u{a0}", Some(&[("s", "\u{a0}")]), NONE),
        (r"^(?<w>\w+)\b", "caf\u{e9}", WORD, NONE),
        (r"^(?<w>[[:alpha:]]+)$", "caf\u{e9}", NONE, WORD),
        (
            r"^(?<w>[[:upper:]]+)$",
            "\u{c9}COLE",
            NONE,
            Some(&[("w", "\u{c9}COLE")]),
        ),
        (
            r"^(?<w>[[:^alpha:]0-9]+)$",
            "12\u{e9}",
            Some(&[("w", "12\u{e9}")]),
            NONE,
        ),
        (
            r"^(?<w>[[:alnum:]_]+)$",
            "caf\u{e9}_1",
            NONE,
            Some(&[("w", "caf\u{e9}_1")]),
        ),
        (r"^(?<w>\p{L}+)$", "caf\u{e9}", WORD, WORD),
        (
            r"^(?i)(?<w>\w+)$",
            "\u{212a}",
            Some(&[("w", "\u{212a}")]),
            NONE,
        ),
        ("^(?i)a\\Wb$", "a\u{212a}b", NONE, EMPTY),
        (r"^caf\x{e9}$", "caf\u{e9}", EMPTY, EMPTY),
        (
            "^%{LOGLEVEL:l}$",
            "info\u{e9}",
            Some(&[("l", "info\u{e9}")]),
            NONE,
        ),
        (
            "^%{NOTSPACE:a} %{NOTSPACE:b}$",
            "x y",
            Some(&[("a", "x"), ("b", "y")]),
            Some(&[("a", "x"), ("b", "y")]),
        ),
        (
            "%{WORD:w}",
            "cafe!",
            Some(&[("w", "cafe")]),
            Some(&[("w", "cafe")]),
        ),
        (r"^a\sb$", "a\tb", EMPTY, EMPTY),
    ];
    for (pattern, input, rust, onig) in rows {
        for (dialect, want) in [(Dialect::Rust, rust), (Dialect::Oniguruma, onig)] {
            let g = Grok::builder("grok:c")
                .pattern(*pattern)
                .dialect(dialect)
                .build()
                .unwrap();
            let want = (*want).and_then(text);
            let at = format!("{dialect:?} {pattern} on {input:?}");
            assert_eq!(parse(&g, input), want, "{at}");
            assert_eq!(parse_by_regex(&g, input), want, "{at} by the regex");
        }
    }
}

/// An Oniguruma pattern with a class that reads differently from Rust's runs
/// its steps on an ASCII line alone, and any other pattern runs them on a
/// line of any text.
#[test]
fn oniguruma_steps_answer_for_a_line_where_the_classes_agree() {
    use super::plan::Outcome;
    let onig = |p: &str| {
        Grok::builder("grok:c")
            .pattern(p)
            .dialect(Dialect::Oniguruma)
            .build()
            .unwrap()
    };
    let outcome = |g: &Grok, line: &str| g.native_outcome(line.as_bytes()).unwrap().0;
    let classed = onig("^%{IPV4:ip} %{NOTSPACE:d}$");
    assert_eq!(outcome(&classed, "10.0.0.1 cafe"), Outcome::Matched);
    assert_eq!(outcome(&classed, "10.0.0.1 caf\u{e9}"), Outcome::Unsure);
    let plain = onig("^%{IPV4:ip} %{DATA:d}$");
    assert_eq!(outcome(&plain, "10.0.0.1 caf\u{e9}"), Outcome::Matched);
    let rust = grok(&["^%{IPV4:ip} %{NOTSPACE:d}$"]);
    assert_eq!(outcome(&rust, "10.0.0.1 caf\u{e9}"), Outcome::Matched);
}

/// Run `f` on a 2 MiB stack, the size a spawned thread gets by default.
fn on_small_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

/// A repeated group nests each pass in the one before it, so the steps give
/// up past a fixed depth and leave a long record to the regex. A held one
/// with one end a pass runs its passes in turn, on any length.
#[test]
fn a_long_line_of_passes_goes_to_the_regex_unless_the_loop_is_held() {
    use super::plan::Outcome;
    for (pattern, tail, want) in [
        ("^(?:[a-z]+ )+[a-z]+$", "a", Outcome::Unsure),
        ("^(?:[a-z]+ )+$", "", Outcome::Matched),
    ] {
        let (outcome, parsed, by_regex) = on_small_stack(move || {
            let g = grok(&[pattern]);
            assert_eq!(g.blocked(), [None]);
            let line = "a ".repeat(500_000) + tail;
            (
                g.native_outcome(line.as_bytes()).unwrap().0,
                parse(&g, &line),
                parse_by_regex(&g, &line),
            )
        });
        assert_eq!(outcome, want, "{pattern}");
        assert_eq!(parsed, by_regex, "{pattern}");
        assert!(parsed.is_some(), "{pattern}");
    }
    // A check or an end after the loop that holds at an earlier pass only:
    // the loop isn't held where it could, so the steps back off as the regex
    // does. An end can't hold before a pass, so that loop stays held.
    for (dialect, pattern, line, held) in [
        (
            Dialect::Rust,
            r"^(?<x>(?:a)+)\B",
            "aa",
            Err("an escape that isn't a literal"),
        ),
        (Dialect::Rust, r"^(?<x>(?:a)+)\b", "aa", Ok(false)),
        (Dialect::Rust, r"^(?<x>(?:a )+)\b", "a a ", Ok(false)),
        (Dialect::Rust, r"^(?<x>(?:a )+)\b", "a a b", Ok(false)),
        (Dialect::Oniguruma, r"^(?<x>(?:a )+)\b", "a a ", Ok(false)),
        (Dialect::Rust, r"^(?<x>(?:a)+)$", "aa", Ok(true)),
        (Dialect::Rust, r"^(?<x>(?:a)+)$", "aab", Ok(true)),
        (Dialect::Oniguruma, r"^(?<x>(?:a)+)$", "aa\n", Ok(true)),
    ] {
        let at = format!("{pattern} ({dialect:?}) on {line:?}");
        let plan = super::plan::Plan::lower(pattern, &Library::default(), dialect, Span::Part)
            .map(|p| format!("{p:?}").contains("held: true"));
        assert_eq!(plan, held, "{at}");
        let g = Grok::builder("grok:held")
            .pattern(pattern)
            .dialect(dialect)
            .build()
            .unwrap();
        let want = parse_by_regex(&g, line);
        assert_eq!(parse(&g, line), want, "{at}");
        match g.native_outcome(line.as_bytes()).map(|o| o.0) {
            Some(Outcome::Matched) => assert!(want.is_some(), "{at}: the steps match alone"),
            Some(Outcome::NoMatch) => assert_eq!(want, None, "{at}: the steps miss alone"),
            Some(Outcome::Unsure) | None => {}
        }
    }
}

/// A flag written inside a definition ends with the definition, as it does in
/// the expanded regex.
#[test]
fn a_flag_in_a_definition_ends_with_it() {
    use super::plan::Outcome;
    let mut lib = Library::default();
    lib.add("CI", "(?i)error");
    lib.add("DOTALL", "(?s).");
    let build = |p: &str| {
        Grok::builder("grok:flags")
            .pattern(p)
            .library(lib.clone())
            .build()
            .unwrap()
    };
    for (pattern, line) in [
        ("%{CI} (?:Foo|Bar)", "error foo"),
        ("^%{DOTALL:first}.$", "x\n"),
        ("^%{CI:level} foo$", "ERROR FOO"),
    ] {
        let g = build(pattern);
        assert_eq!(g.blocked(), [None], "{pattern}");
        let steps = g.native_outcome(line.as_bytes()).unwrap().0;
        let regex = parse_by_regex(&g, line);
        assert_eq!(parse(&g, line), regex, "{pattern} on {line:?}");
        assert!(
            matches!(
                (&steps, regex.is_some()),
                (Outcome::Matched, true) | (Outcome::NoMatch, false) | (Outcome::Unsure, _)
            ),
            "{pattern} on {line:?}: steps {steps:?}, regex {regex:?}"
        );
    }
    let g = build("%{CI} (?:Foo|Bar)");
    assert_eq!(g.native_outcome(b"error foo").unwrap().0, Outcome::NoMatch);
    assert_eq!(g.native_outcome(b"ERROR Foo").unwrap().0, Outcome::Matched);
    let g = build("^%{DOTALL:first}.$");
    assert_eq!(g.native_outcome(b"x\n").unwrap().0, Outcome::NoMatch);
}

/// A library whose definitions each use the one before twice doubles at every
/// level: the expansion is refused before it is built.
#[test]
fn an_expansion_past_the_size_limit_is_a_limit() {
    use crate::sub::core::{Classify, ErrorClass};
    let mut lib = Library::empty();
    lib.add("L0", "a");
    for k in 1..=30 {
        lib.add(format!("L{k}"), format!("%{{L{}}}%{{L{}}}", k - 1, k - 1));
    }
    let refused = expand("%{L30}", &lib, Dialect::Rust).unwrap_err();
    assert!(matches!(refused, GrokError::TooLarge(_)), "{refused:?}");
    assert_eq!(refused.class(), ErrorClass::Limit);
    let built = Grok::builder("grok:big")
        .pattern("%{L30}")
        .library(lib.clone())
        .build()
        .unwrap_err();
    assert!(
        matches!(
            built,
            GrokBuildError::Expand {
                index: 0,
                source: GrokError::TooLarge(_)
            }
        ),
        "{built:?}"
    );
    assert_eq!(built.class(), ErrorClass::Limit);
    // 2^10 references is well inside the limit.
    assert!(
        Grok::builder("grok:big")
            .pattern("^%{L10}$")
            .library(lib)
            .build()
            .is_ok()
    );
}

/// The limit holds on every append: a pattern of literal text alone, a
/// definition that is the last thing written, and the `)` that closes a
/// reference.
#[test]
fn the_size_limit_holds_on_literal_text_and_on_the_last_append() {
    let max = super::MAX_EXPANDED;
    let mut lib = Library::empty();
    lib.add("TERMINAL", "a".repeat(max + 1));
    // `(?:` and `)` are 4 bytes, so a definition of `max - 3` ends one past.
    lib.add("CLOSE_OVER", "a".repeat(max - 3));
    lib.add("CLOSE_AT", "a".repeat(max - 4));
    let rows: [(String, bool); 6] = [
        ("a".repeat(max), true),
        ("a".repeat(max + 1), false),
        ("%{TERMINAL}".to_owned(), false),
        ("%{CLOSE_OVER}".to_owned(), false),
        ("%{CLOSE_AT}".to_owned(), true),
        (format!("{}%{{CLOSE_AT}}", "b".repeat(8)), false),
    ];
    for (pattern, fits) in rows {
        let got = expand(&pattern, &lib, Dialect::Rust);
        let shown = &pattern[..pattern.len().min(24)];
        if fits {
            assert!(got.is_ok(), "{shown}");
        } else {
            assert!(
                matches!(got, Err(GrokError::TooLarge(_))),
                "{shown}: {got:?}"
            );
        }
    }
}

/// Definitions nested past the depth the expander allows are refused by the
/// steps' lowering with the depth as the reason, not as a cycle.
#[test]
fn definitions_nested_too_deep_are_not_a_cycle() {
    let mut lib = Library::empty();
    lib.add("D0", "a");
    for k in 1..=70 {
        lib.add(format!("D{k}"), format!("%{{D{}}}x", k - 1));
    }
    assert_eq!(
        expand("%{D70}", &lib, Dialect::Rust),
        Err(GrokError::TooDeep("D6".into()))
    );
    let lowered = super::plan::Plan::lower("%{D70}", &lib, Dialect::Rust, Span::Part);
    assert_eq!(lowered.err(), Some("definitions nested too deep"));
    let lowered = super::plan::Plan::lower("%{D60}", &lib, Dialect::Rust, Span::Part);
    assert!(lowered.is_ok());
}

/// A pattern of unclosed groups is refused by a depth counter before the
/// recursion that lowers it can fill the stack.
#[test]
fn deeply_nested_groups_fail_the_build_and_not_the_stack() {
    use crate::sub::core::{Classify, ErrorClass};
    let (lowered, built) = on_small_stack(|| {
        let nested = format!("{}a{}", "(".repeat(100_000), ")".repeat(100_000));
        let lowered =
            super::plan::Plan::lower(&nested, &Library::empty(), Dialect::Rust, Span::Part);
        let built = Grok::builder("grok:deep").pattern(nested).build();
        (lowered.err(), built.err().map(|e| e.class()))
    });
    assert_eq!(lowered, Some("groups nested too deep"));
    assert_eq!(built, Some(ErrorClass::Limit));
    // The regex's own limit is 250: a pattern under it builds and lowers.
    let nested = format!("{}a{}", "(".repeat(200), ")".repeat(200));
    assert_eq!(grok(&[&nested]).blocked(), [None]);
}

/// An unanchored list runs on the steps, strict or not: the match that starts
/// earliest wins, and a tie goes to the pattern listed first, as on the regex.
#[test]
fn an_unanchored_list_runs_on_the_steps_in_its_order() {
    for strict in [false, true] {
        let g = Grok::builder("grok:list")
            .pattern("b=%{INT:b}")
            .pattern("a=%{INT:a}")
            .pattern("a=%{WORD:w}")
            .strict(strict)
            .build()
            .unwrap();
        assert_eq!(g.blocked(), [None, None, None]);
        assert_eq!(g.tier(), crate::sub::grok::tier::Tier::Field);
        for (line, want) in [
            ("x a=1 b=2", Some((1, "a", "1"))),
            ("x b=2 a=1", Some((0, "b", "2"))),
            ("x a=z b=2", Some((2, "w", "z"))),
            ("x c=3", None),
        ] {
            let want = want.map(|(i, k, v)| (i, vec![(k.to_owned(), v.to_owned())]));
            assert_eq!(won(&g, line), want, "{line}");
            assert_eq!(parse(&g, line), parse_by_regex(&g, line), "{line}");
        }
    }
}

/// An `=` inside a suffix's parentheses belongs to the suffix. The first one
/// outside them starts an inline definition.
#[test]
fn an_equals_sign_in_a_suffix_does_not_start_an_inline_definition() {
    let g = grok(&["^%{NOTSPACE:value:nullif(=)}$"]);
    assert_eq!(parse(&g, "="), Some(Vec::new()));
    assert_eq!(parse(&g, "x"), text(&[("value", "x")]));
    let g = grok(&[r"^%{WORD:n=\d{3}}-%{NOTSPACE:m:nullif(=)}$"]);
    assert_eq!(parse(&g, "123-="), text(&[("n", "123")]));
    let g = grok(&["^%{:ts:date(%Y=%m)}$"]);
    assert!(parse(&g, "2026=12").is_some());
}

/// In a class `\k` is the letter alone, so what follows it can close the class.
#[cfg(feature = "backtracking")]
#[test]
fn a_named_escape_in_a_class_is_its_letter_alone() {
    let g = Grok::builder("grok:class")
        .backtracking_pattern(r"^[\k<a]>\d(?=\z)$")
        .dialect(Dialect::Oniguruma)
        .build()
        .unwrap();
    assert!(parse(&g, "k>5").is_some());
    assert_eq!(parse(&g, "k>0-9"), None);
}

/// A `%{` inside a class, or after a backslash, is text and starts no inline
/// definition.
#[test]
fn a_reference_in_a_class_or_after_an_escape_is_text() {
    let library = Library::default();
    for pattern in [r"x[%{a=b}]", r"x\%{a=b}", r"[\]%{a=b}]", r"[]%{a=b}]"] {
        let (read, defined) = inline_definitions(pattern, &library, Dialect::Rust);
        assert_eq!((&*read, defined.get("a")), (pattern, None));
    }
    let (read, defined) = inline_definitions("[a]%{a=b}", &library, Dialect::Rust);
    assert_eq!((&*read, defined.get("a")), ("[a]%{a}", Some("b")));
    // A `]` first in a class inside a class is the bracket too, and in a class
    // no name is a backreference.
    for (pattern, want) in [
        ("[a[^]]%{INT}]", "[a[^]]%{INT}]"),
        ("[a[]]%{INT}]", "[a[]]%{INT}]"),
        (r"(?<x>a)[\k<x>]", r"(?P<g0>a)[\k<x>]"),
    ] {
        let e = expand(pattern, &library, Dialect::Rust).unwrap();
        assert_eq!(e.regex, want, "{pattern}");
    }
    // A PCRE class holds no class, so its first `]` ends it.
    let mut alias = Library::empty();
    alias.add("INT", "x");
    for (pattern, line) in [("^[^[]%{INT:v}$", "ax"), ("^[[]%{V:v=x}$", "[x")] {
        let g = Grok::builder("grok:pcre")
            .pattern(pattern)
            .aliases(alias.clone())
            .dialect(Dialect::Pcre)
            .build()
            .unwrap();
        assert_eq!(parse(&g, line), text(&[("v", "x")]), "{pattern}");
    }
    let g = grok(&[r"^x[%{a=b}]$"]);
    for (input, hit) in [("x=", true), ("xb", true), ("x%", true), ("xc", false)] {
        assert_eq!(parse(&g, input).is_some(), hit, "{input}");
    }
}

/// `expand` keeps a PCRE possessive repeat: greedy, `a++a` would match `aa`.
#[test]
fn expand_keeps_a_pcre_possessive_repeat() {
    let lib = Library::default();
    let e = expand("a++a", &lib, Dialect::Pcre).unwrap();
    assert_eq!(e.regex, "a++a");
    let e = expand("x*+y?+", &lib, Dialect::Pcre).unwrap();
    assert_eq!(e.regex, "x*+y?+");
}

/// A definition is in Rust's syntax whatever the pattern's: `a{2}+` in one
/// repeats the pair, where the same text in a PCRE pattern is possessive.
#[test]
fn a_definition_under_pcre_reads_as_rust() {
    let mut library = Library::default();
    library.add("PAIR", "a{2}+");
    for (pattern, want) in [
        ("^%{PAIR:v}", "aaaa"),
        ("^%{INLINE:v=a{2}+}", "aaaa"),
        ("^(?<v>a{2}+)", "aa"),
    ] {
        let g = Grok::builder("grok:pcre")
            .pattern(pattern)
            .library(library.clone())
            .dialect(Dialect::Pcre)
            .build()
            .unwrap();
        assert_eq!(parse(&g, "aaaab"), text(&[("v", want)]), "{pattern}");
    }
}

/// A property and a code point keep their braces under PCRE, and the repeat
/// after one is a repeat.
#[test]
fn pcre_property_and_code_point_escapes_keep_their_braces() {
    let lib = Library::default();
    for pattern in [r"\p{L}+", r"\P{L}+", r"\x{41}+", r"[\p{L}\x{41}]+"] {
        let e = expand(pattern, &lib, Dialect::Pcre).unwrap();
        assert_eq!(e.regex, pattern);
    }
    let g = Grok::builder("grok:pcre")
        .pattern(r"^%{WORD:w}-\x{41}+-\p{Lu}+$")
        .dialect(Dialect::Pcre)
        .build()
        .unwrap();
    assert_eq!(parse(&g, "ab-AAA-XYZ"), text(&[("w", "ab")]));
    assert_eq!(parse(&g, "ab-AAA-xyz"), None);
}

/// A flat pattern thousands of choices or runs long reads as the regex does
/// on every call, the third on the located path included, on a 1 MiB stack.
#[test]
fn a_flat_pattern_thousands_long_reads_on_a_small_stack() {
    let rows = [
        (format!("^{}", "(?:a|b)".repeat(20_000)), "a".repeat(20_000)),
        (format!("^{}", "a+b+".repeat(10_000)), "ab".repeat(10_000)),
    ];
    for (pattern, line) in rows {
        let g = grok(&[pattern.as_str()]);
        std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                for _ in 0..4 {
                    assert_eq!(parse(&g, &line), parse_by_regex(&g, &line));
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

/// A field whose rest is partly nullable, as a repeat's next pass is, ends
/// where the regex ends it.
#[test]
fn a_field_before_a_partly_nullable_rest_reads_as_the_regex_does() {
    let g = grok(&[r"^(?:!%{IPV6}){2}"]);
    let line = "!::ffff:1.2.3.4!::1";
    assert!(parse_by_regex(&g, line).is_some());
    for _ in 0..3 {
        assert_eq!(parse(&g, line), parse_by_regex(&g, line));
    }
}

fn parse_bytes(g: &Grok, input: &[u8]) -> Written {
    let mut out = Fields::new();
    let parsed = g.parse(input, &mut out).unwrap();
    written(&parsed, &out)
}

fn lossy_list(patterns: &[&str], span: Span, lossy: bool) -> Grok {
    patterns
        .iter()
        .fold(Grok::builder("grok:lossy"), |b, p| b.pattern(*p))
        .span(span)
        .lossy_utf8(lossy)
        .build()
        .unwrap()
}

/// With `lossy_utf8`, `.` and `GREEDYDATA` take an invalid UTF-8 sequence as
/// one U+FFFD and a capture holds it. Without, the line reads as it did.
#[test]
fn lossy_utf8_reads_an_invalid_sequence_as_one_replacement_character() {
    const WHOLE: &[&str] = &["^%{WORD:verb} %{GREEDYDATA:rest}$"];
    let rows: [(&[&str], Span, &[u8], Written, Written); 8] = [
        // A lone invalid byte: no match without the option, a match with it.
        (
            WHOLE,
            Span::Whole,
            b"GET /a\xffb",
            None,
            text(&[("verb", "GET"), ("rest", "/a\u{fffd}b")]),
        ),
        // Two invalid bytes in a row are two sequences.
        (
            WHOLE,
            Span::Whole,
            b"GET /a\xff\xfeb",
            None,
            text(&[("verb", "GET"), ("rest", "/a\u{fffd}\u{fffd}b")]),
        ),
        // A truncated multi-byte character is one sequence, at the end of the line too.
        (
            WHOLE,
            Span::Whole,
            b"GET /\xe2\x82",
            None,
            text(&[("verb", "GET"), ("rest", "/\u{fffd}")]),
        ),
        // A valid line, multi-byte characters included, reads the same either way.
        (
            WHOLE,
            Span::Whole,
            "GET /caf\u{e9}".as_bytes(),
            text(&[("verb", "GET"), ("rest", "/caf\u{e9}")]),
            text(&[("verb", "GET"), ("rest", "/caf\u{e9}")]),
        ),
        // A line the pattern refuses stays refused.
        (WHOLE, Span::Whole, b"\xff", None, None),
        // Without a whole span the capture stops at the byte, so only the option reads past it.
        (
            &["%{WORD:verb} %{GREEDYDATA:rest}"],
            Span::Part,
            b"GET /a\xffb",
            text(&[("verb", "GET"), ("rest", "/a")]),
            text(&[("verb", "GET"), ("rest", "/a\u{fffd}b")]),
        ),
        // A typed capture keeps its hint.
        (
            &["^%{INT:n:int} %{GREEDYDATA:rest}$"],
            Span::Whole,
            b"7 \xff",
            None,
            Some(vec![
                ("n".into(), "7".into(), Hint::Int),
                ("rest".into(), "\u{fffd}".into(), Hint::Text),
            ]),
        ),
        // A list takes the first pattern that matches the repaired line.
        (
            &["^%{INT:n} .*$", "^%{WORD:w} .*\u{fffd}$"],
            Span::Whole,
            b"abc \xff",
            None,
            text(&[("w", "abc")]),
        ),
    ];
    for (patterns, span, line, plain, lossy) in rows {
        let name = String::from_utf8_lossy(line);
        assert_eq!(
            parse_bytes(&lossy_list(patterns, span, false), line),
            plain,
            "off: {name:?}"
        );
        assert_eq!(
            parse_bytes(&lossy_list(patterns, span, true), line),
            lossy,
            "on: {name:?}"
        );
    }
}

/// With `lossy_utf8` no line the parser matches is one its signature rules
/// out, where an invalid byte stands for a U+FFFD the pattern names.
#[test]
fn a_signature_admits_every_line_a_lossy_parser_matches() {
    let rows: [(&[&str], &[u8]); 3] = [
        (&["^\u{fffd}(?<value>abc)$", "^other$"], b"\xffabc"),
        (&["x\u{fffd}(?<value>abc)", "other"], b"- x\xe2\x82abc"),
        (&["^[\u{fffd}\u{e9}](?<value>abc)$"], b"\xffabc"),
    ];
    for (patterns, line) in rows {
        let g = lossy_list(patterns, Span::Part, true);
        assert_eq!(
            parse_bytes(&g, line),
            text(&[("value", "abc")]),
            "{patterns:?}"
        );
        assert!(g.signature().may_match(line), "{patterns:?}");
    }
    // The literals no invalid byte can stand for still rule lines out.
    let g = lossy_list(&["^GET %{GREEDYDATA:rest}"], Span::Part, true);
    assert!(!g.signature().may_match(b"PUT /\xff"));
}

#[test]
fn lossy_utf8_names_the_pattern_that_matched_and_drops_empty_captures() {
    let g = Grok::builder("grok:lossy")
        .pattern("^%{INT:n} .*$")
        .pattern("^%{WORD:w}(?<tail>.*)$")
        .span(Span::Whole)
        .drop_empty(true)
        .lossy_utf8(true)
        .build()
        .unwrap();
    let mut out = Fields::new();
    assert_eq!(g.parse_indexed(b"abc\xff", &mut out).unwrap(), Some(1));
    let fields: Vec<(&str, Vec<u8>)> = out.iter().map(|(n, v)| (n, v.bytes.to_vec())).collect();
    assert_eq!(
        fields,
        [
            ("w", b"abc".to_vec()),
            ("tail", "\u{fffd}".as_bytes().to_vec())
        ]
    );
    let mut out = Fields::new();
    assert_eq!(g.parse_indexed(b"abc", &mut out).unwrap(), Some(1));
    assert_eq!(
        out.len(),
        1,
        "an empty tail writes no field: {:?}",
        out.names().collect::<Vec<_>>()
    );
}

/// A group named with dots or letters outside ASCII, `(?<user.name>...)`,
/// writes the field `user.name` in every spelling of a named group, and a
/// backreference by that name reads the group.
#[test]
fn oniguruma_group_names_may_hold_dots_and_letters() {
    let rows: &[(&str, &str, Option<&[(&str, &str)]>)] = &[
        (
            r"^(?<user.name>\w+)@(?<host.name>[\w.]+)$",
            "bob@a.example",
            Some(&[("user.name", "bob"), ("host.name", "a.example")]),
        ),
        (r"^(?'e.f'\w+)$", "ab", Some(&[("e.f", "ab")])),
        ("^(?<\u{fc}ser>\\w+)$", "ab", Some(&[("\u{fc}ser", "ab")])),
        (
            "^(?'\u{fc}\u{663}'\\w+)$",
            "ab",
            Some(&[("\u{fc}\u{663}", "ab")]),
        ),
        (r"^(?P<g.h>\w+)$", "ab", Some(&[("g.h", "ab")])),
        (
            r"^(?<a.b.c>\w+)-(?<a.b.d>\w+)$",
            "x-y",
            Some(&[("a.b.c", "x"), ("a.b.d", "y")]),
        ),
        (
            r"^%{WORD:a.b} (?<c.d>\w+)$",
            "x y",
            Some(&[("a.b", "x"), ("c.d", "y")]),
        ),
        (r"^(?<[a][b.c]>\w+)$", "ab", Some(&[("a[\"b.c\"]", "ab")])),
        (r"^(?:(?<m.n>x)|(?<m.n>y))$", "y", Some(&[("m.n", "y")])),
        (r"^(?<m.n>x)|(?<o.p>y)$", "y", Some(&[("o.p", "y")])),
        (r"^(?<m.n>x", "x", None),
    ];
    let mut failed = Vec::new();
    for (pattern, line, want) in rows {
        let built = Grok::builder("grok:dots")
            .pattern(*pattern)
            .library(Library::default())
            .dialect(Dialect::Oniguruma)
            .build();
        match (built, want) {
            (Ok(g), Some(_)) => {
                let got = parse(&g, line);
                if got != (*want).and_then(text) {
                    failed.push(format!("{pattern} on {line:?}: {got:?}"));
                }
            }
            (Err(_), None) => {}
            (Ok(_), None) => failed.push(format!("{pattern} built")),
            (Err(e), Some(_)) => failed.push(format!("{pattern}: {e}")),
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A backreference by a dotted name, which the backtracking engine reads.
#[cfg(feature = "backtracking")]
#[test]
fn a_backreference_by_a_dotted_name_reads_its_group() {
    let g = Grok::builder("grok:dots")
        .backtracking_pattern(r"^(?<x.y>\w+) \k<x.y>$")
        .dialect(Dialect::Oniguruma)
        .build()
        .unwrap();
    assert_eq!(parse(&g, "ab ab"), text(&[("x.y", "ab")]));
    assert_eq!(parse(&g, "ab cd"), None);
    let named = |p: &str| {
        Grok::builder("grok:names")
            .backtracking_pattern(p)
            .dialect(Dialect::Oniguruma)
            .build()
    };
    let g = named("^(?<\u{e9}>\\w+) \\k<\u{e9}>$").unwrap();
    assert_eq!(parse(&g, "ab ab"), text(&[("\u{e9}", "ab")]));
    // Oniguruma would take any of the groups with the name.
    let twice = named(r"^(?:(?<m>x)|(?<m>y))\k<m>$");
    assert!(
        matches!(twice, Err(GrokBuildError::Expand { index: 0, source: GrokError::Backreference(ref n) }) if n == "m"),
        "{twice:?}"
    );
    // A group after the backreference isn't one it could mean.
    let g = named(r"^(?<m>x)\k<m>(?<m>y)$").unwrap();
    assert!(parse(&g, "xxy").is_some());
}

/// `grok!` takes no loop whose pass can end in a lazy run: the run ends at the
/// next pass or at what follows the loop, and the code would know one of them.
#[test]
fn a_loop_whose_pass_ends_in_a_lazy_run_does_not_compile() {
    for pattern in [
        "^(?:a[0-9]*?)+b$",
        "^(?:a[0-9]*?)*a1(?<tail>.*)$",
        "^(?:a(?:x|y[0-9]*?))+b$",
    ] {
        assert!(super::spec::ops(pattern).is_err(), "{pattern}");
    }
    for pattern in ["^(?:a[0-9]*?;)+b$", "^(?:a[0-9]*?)?b$", "^(?:a|b[0-9]*?)c$"] {
        assert!(super::spec::ops(pattern).is_ok(), "{pattern}");
    }
}

/// A `-` before `&&` is the character, `&&` starts the class again so a `-` after
/// it is the character too, and a `(?x)` comment on the last line runs to the end
/// of the pattern. Each row is held to C Oniguruma as well.
#[test]
fn oniguruma_dash_around_and_and_a_trailing_comment_read_as_c_oniguruma_reads_them() {
    let onig = |p: &str| {
        Grok::builder("grok:edges")
            .pattern(p)
            .dialect(Dialect::Oniguruma)
            .span(Span::Whole)
            .build()
    };
    // The class, and the printable ASCII characters it matches.
    for (class, want) in [
        (r"[a-&&-]", "-"),
        (r"[ab-&&b-]", "-b"),
        (r"[a-z-&&b-d]", "bcd"),
        (r"[a-&&\x{41 42}]", ""),
        (r"[a&&--c]", "a"),
        (r"[a-c&&--c]", "abc"),
        // Unchanged: a `-` after `&&` that no other `-` follows.
        (r"[a&&-a]", "a"),
        (r"[a-z&&[^a]-c]", "bcdefghijklmnopqrstuvwxyz"),
        (r"[-a]", "-a"),
    ] {
        let g = onig(class).unwrap();
        let reference = grok_crate::Grok::empty()
            .compile(&format!(r"\A{class}\z"), true)
            .unwrap();
        let (mut ours, mut theirs) = (String::new(), String::new());
        for c in (0x20_u8..0x7F).map(char::from) {
            let one = c.to_string();
            if parse(&g, &one).is_some() {
                ours.push(c);
            }
            if reference.match_against(&one).is_some() {
                theirs.push(c);
            }
        }
        assert_eq!(theirs, want, "{class} by C Oniguruma");
        assert_eq!(ours, want, "{class}");
    }
    // The comment has no newline to end it, so the wrapper that anchors the
    // whole line mustn't be read as part of it.
    for pattern in [
        "(?x)^(?<m>a+) # end",
        "(?x)^(?<m>a+)$ # end",
        "(?x)^(?<m>a+) #",
        "(?x)^(?<m>a+)",
    ] {
        let g = onig(pattern).unwrap();
        let reference = grok_crate::Grok::empty().compile(pattern, true).unwrap();
        assert!(
            reference.match_against("aa").is_some(),
            "{pattern} by C Oniguruma"
        );
        assert_eq!(parse(&g, "aa"), text(&[("m", "aa")]), "{pattern}");
        assert_eq!(parse(&g, "ab"), None, "{pattern} on ab");
    }
    // Over the whole line a final `$` is no more than the line's end.
    let g = onig(r"^(?<m>a)$").unwrap();
    assert_eq!(parse(&g, "a"), text(&[("m", "a")]));
    assert_eq!(parse(&g, "a\r"), None);
    // Oniguruma refuses a `-` after `\d` that starts a range, and grippo reads it as the character.
    let g = onig(r"[\d-C]").unwrap();
    for (input, want) in [("5", true), ("-", true), ("C", true), ("D", false)] {
        assert_eq!(parse(&g, input).is_some(), want, "[\\d-C] on {input:?}");
    }
    // A set ends no range: C Oniguruma refuses each of these.
    for pattern in [
        r"[0-\h]", r"[a-\h]", r"[0-\H]", r"[+-\d]", r"[+-\s]", r"[a-\w]",
    ] {
        assert!(onig(pattern).is_err(), "{pattern}");
    }
    for (pattern, hits, misses) in [
        (r"^[\h-]$", "09afAF-", "gG"),
        (r"^[-\h]$", "09afAF-", "gG"),
        (r"^[x-z-\h]$", "xz09afAF-", "gG"),
    ] {
        let g = onig(pattern).unwrap();
        for (chars, want) in [(hits, true), (misses, false)] {
            for c in chars.chars() {
                assert_eq!(
                    parse(&g, &c.to_string()).is_some(),
                    want,
                    "{pattern} on {c}"
                );
            }
        }
    }
}

/// A `$` after an escaped backslash is the line's end, and one after a lone
/// backslash is the character.
#[test]
fn a_dollar_after_an_escaped_backslash_ends_the_line() {
    for (pattern, line, hit) in [
        (r"^a\\$", "a\\", true),
        (r"^a\\$", "a\\\r", true),
        (r"^a\\$", "a\\\r\nnext", true),
        (r"^a\\$", "a\\x", false),
        (r"^a\$", "a$", true),
        (r"^a\$", "a", false),
        (r"^a\\\$", "a\\$", true),
        (r"^a\\\$", "a\\", false),
    ] {
        for list in [&[pattern][..], &[pattern, "^b$"]] {
            let start = Grok::builder("grok:d").dialect(Dialect::Oniguruma);
            let g = list
                .iter()
                .fold(start, |b, p| b.pattern(*p))
                .build()
                .unwrap();
            assert_eq!(parse(&g, line).is_some(), hit, "{list:?} on {line:?}");
        }
    }
    assert!(super::spec::ops(r"^a\\$").is_ok());
}

/// A second quantifier repeats a backreference whole, by name or by number.
#[cfg(feature = "backtracking")]
#[test]
fn a_second_quantifier_repeats_a_backreference_whole() {
    let tenth = r"^(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\10{2}?$";
    for (pattern, hits, miss) in [
        (r"^(?<q>a)\k<q>{2}?$", ["a", "aaa"], "aa"),
        (r"^(?<q>a)\k'q'{2}?$", ["a", "aaa"], "aa"),
        (r"^(a)\1{2}?$", ["a", "aaa"], "aa"),
        (tenth, ["abcdefghij", "abcdefghijjj"], "abcdefghijj"),
    ] {
        let g = Grok::builder("grok:back")
            .backtracking_pattern(pattern)
            .dialect(Dialect::Oniguruma)
            .build()
            .unwrap_or_else(|e| panic!("{pattern}: {e}"));
        for hit in hits {
            assert!(parse(&g, hit).is_some(), "{pattern} on {hit}");
        }
        assert_eq!(parse(&g, miss), None, "{pattern} on {miss}");
    }
}

/// The Oniguruma rewrite costs what a pattern's length does, not its square,
/// however many quantifiers follow one another.
#[test]
fn a_run_of_quantifiers_is_rewritten_in_one_pass() {
    use std::time::Instant;
    let flat: fn(usize) -> String = |n| format!("a{}", "*".repeat(n));
    let nested: fn(usize) -> String = |n| format!("{}a{}", "(".repeat(n / 3), ")**".repeat(n / 3));
    for shape in [flat, nested] {
        let times = [10_000, 20_000, 40_000, 80_000].map(|n| {
            let pattern = shape(n);
            let best = (0..3).map(|_| {
                let start = Instant::now();
                let out = oniguruma(&pattern, "", Reads::default(), Possessive::Greedy).unwrap();
                assert!(out.len() > 2 * pattern.len());
                start.elapsed()
            });
            best.min().unwrap_or_default()
        });
        assert!(
            times.windows(2).any(|w| w[1] < w[0] * 3),
            "{times:?} for twice the quantifiers each time"
        );
    }
}

/// A PCRE class holds no other class, so a `[` in one opens none and every
/// reference after it is read.
#[test]
fn a_pcre_class_holding_a_bracket_hides_no_reference() {
    let mut aliases = Library::default();
    aliases.add("WORD", "[0-9]+");
    aliases.add("MYID", "[0-9]+");
    let built = |p: &str| {
        Grok::builder("grok:class")
            .pattern(p)
            .aliases(aliases.clone())
            .unknown("[0-9]+")
            .dialect(Dialect::Pcre)
            .build()
            .unwrap_or_else(|e| panic!("{p}: {e}"))
    };
    for class in ["[^[:]", "[^[]", "[^[:x]", "[^[:alpha:][:]", "[][:#]"] {
        for name in ["WORD:w", "MYID:w", "NOPE:w", "N:w=[0-9]+"] {
            let pattern = format!("^{class}+ %{{{name}}}$");
            let g = built(&pattern);
            assert_eq!(parse(&g, "# 12"), text(&[("w", "12")]), "{pattern}");
            assert_eq!(parse(&g, "# abc"), None, "{pattern}");
        }
    }
}

/// Each expansion of a definition has its own group names, so a backreference in
/// one reads that expansion's group.
#[cfg(feature = "backtracking")]
#[test]
fn a_definition_with_a_backreference_is_used_twice() {
    let mut library = Library::default();
    library.add("QS", r#"(?<q>['"])\w+\k<q>"#);
    library.add("SAME", r"x\k<s>");
    let built = |p: &str| {
        Grok::builder("grok:twice")
            .library(library.clone())
            .backtracking_pattern(p)
            .build()
    };
    let g = built("^%{QS:a} %{QS:b}$").unwrap();
    assert!(parse(&g, r#"'x' "y""#).is_some());
    for line in [r#"'x' "y'"#, r#"'x" 'y'"#] {
        assert_eq!(parse(&g, line), None, "{line}");
    }
    // One use leaves the name to the pattern, and a definition reads a group
    // written before it.
    for (pattern, hit, miss) in [
        (r"^%{QS} \k<q>$", "'x' '", r#"'x' ""#),
        (r"^(?<s>-)%{SAME}$", "-x-", "-x+"),
    ] {
        let g = built(pattern).unwrap();
        assert!(parse(&g, hit).is_some(), "{pattern} on {hit}");
        assert_eq!(parse(&g, miss), None, "{pattern} on {miss}");
    }
    // Past one use the name is two groups.
    let both = built(r"^%{QS} %{QS} \k<q>$");
    assert!(
        matches!(both, Err(GrokBuildError::Expand { source: GrokError::Backreference(ref n), .. }) if n == "q"),
        "{both:?}"
    );
}

/// A line that isn't UTF-8 is searched once, on one backtrack budget.
#[cfg(feature = "backtracking")]
#[test]
fn a_broken_line_is_searched_once() {
    use crate::sub::grok::strmatch::broken::RUNS;
    let g = Grok::builder("grok:once")
        .backtracking_pattern(r"(?<w>a)(?=b)")
        .build()
        .unwrap();
    let mut out = Fields::new();
    for line in [&b"ab"[..], b"ab\xff", b"\xffab", b"x\xff"] {
        let before = RUNS.get();
        g.parse(line, &mut out).unwrap();
        assert_eq!(RUNS.get() - before, 1, "{}", line.escape_ascii());
    }
}

/// An absent repeater reads a line that ends in a cut character.
#[cfg(feature = "backtracking")]
#[test]
fn an_absent_repeater_reads_a_line_ending_in_a_cut_character() {
    let g = Grok::builder("grok:absent")
        .backtracking_pattern(r"^(?<m>(?~x))")
        .build()
        .unwrap();
    let mut out = Fields::new();
    for line in [&b"a\xff"[..], b"a\xf0\x9f", b"a\x80", b"a\xffb"] {
        let parsed = g.parse(line, &mut out).unwrap();
        assert!(
            !matches!(parsed, Parsed::NoMatch),
            "{}",
            line.escape_ascii()
        );
    }
}
