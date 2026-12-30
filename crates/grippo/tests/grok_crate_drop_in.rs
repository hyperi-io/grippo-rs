// Project:   grippo
// File:      crates/grippo/tests/grok_crate_drop_in.rs
// Purpose:   grippo::grok_crate against the grok crate, pattern by pattern
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo::grok_crate` gives the grok crate's answer: each pattern and line here goes through
//! both, and every name, value, extract and kind of error has to agree.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use std::panic::{RefUnwindSafe, UnwindSafe};

use grippo::Tier;
use grippo::grok_crate as ours;
use grippo_testkit::corpus;
use grippo_testkit::instructions::{not_counted, user_instructions};
use grok_crate as theirs;

/// Lines taken of each corpus file, evenly.
const PER_FILE: usize = 20;

/// The corpus tags the default patterns are for, and `naughty` for text past ASCII. The `real-`
/// files run where they are fetched.
const TAGS: [&str; 9] = [
    "syslog",
    "access",
    "meraki",
    "cloud-alb",
    "cloud-s3",
    "naughty",
    "real-syslog",
    "real-access",
    "real-firewall",
];

/// What a collector or a stray quote puts in front of a line, so a match starts partway along it.
const PREFIXES: [&str; 5] = [
    "\"",
    "<134>",
    "Mar  1 07:08:09 web-1 httpd[1021]: ",
    "2024-03-01T07:08:09.123456789Z stdout F ",
    "caf\u{e9} ",
];

/// Lines of each file, but for those where `\b` reads a character apart in the two, and every
/// second one again behind one of [`PREFIXES`].
fn lines() -> Vec<String> {
    let mut out = Vec::new();
    for (_, _, bytes) in TAGS.into_iter().flat_map(corpus::files) {
        let all: Vec<&str> = corpus::lines(&bytes)
            .filter_map(|(_, line)| std::str::from_utf8(line).ok())
            .filter(|line| line.len() <= 2048 && !line.contains(NOT_RUSTS_WORD))
            .collect();
        let step = all.len().div_ceil(PER_FILE).max(1);
        for (n, line) in all.into_iter().step_by(step).enumerate() {
            if n % 2 == 0 {
                out.push(format!("{}{line}", PREFIXES[out.len() % PREFIXES.len()]));
            }
            out.push(line.to_owned());
        }
    }
    out
}

/// What `\b` reads as a word character in one of the two and not the other.
const NOT_RUSTS_WORD: [char; 8] = [
    '\u{b2}', '\u{b3}', '\u{b9}', '\u{bc}', '\u{bd}', '\u{be}', '\u{200c}', '\u{200d}',
];

/// What puts a `\b` in a pattern.
const BOUNDARY: [&str; 4] = [r"\b", "WORD", "HOST", "%{IP"];

/// `text` compiled by both, where both take it. Fails where one does, or where the errors differ
/// in kind.
fn both(
    grok: (&ours::Grok, &theirs::Grok),
    text: &str,
    alias_only: bool,
) -> Option<(ours::Pattern, theirs::Pattern)> {
    match (
        grok.0.compile(text, alias_only),
        grok.1.compile(text, alias_only),
    ) {
        (Ok(o), Ok(t)) => {
            assert!(o.capture_names().eq(t.capture_names()), "names of {text}");
            for name in t.capture_names() {
                assert_eq!(o.get_extract(name), t.get_extract(name), "{name} of {text}");
            }
            Some((o, t))
        }
        (Err(o), Err(t)) => {
            assert_eq!(kind(&o), kind(&t), "{text}: {o} against {t}");
            None
        }
        (Err(o), Ok(_)) => panic!("{text} compiles in the grok crate alone: {o}"),
        (Ok(_), Err(t)) => panic!("{text} compiles here alone: {t}"),
    }
}

#[allow(deprecated, reason = "the grok crate has it, so the stand-in does")]
fn description(e: &impl std::error::Error) -> &str {
    e.description()
}

/// An error's variant, with the text of those that quote only their input.
fn kind(e: &impl std::fmt::Debug) -> String {
    let text = format!("{e:?}");
    match text.split_once('(') {
        Some(("RegexCompilationFailed", _)) => "RegexCompilationFailed".to_owned(),
        _ => text,
    }
}

/// Why the two differ on `line`, `None` where they agree.
fn differs(o: &ours::Pattern, t: &theirs::Pattern, line: &str) -> Option<String> {
    let (o, t) = (o.match_against(line), t.match_against(line));
    let o_all: Option<Vec<_>> = o.as_ref().map(|m| m.iter().collect());
    let t_all: Option<Vec<_>> = t.as_ref().map(|m| m.iter().collect());
    if o_all != t_all {
        return Some(format!("on {line:?}\n ours   {o_all:?}\n theirs {t_all:?}"));
    }
    let (o, t) = (o?, t?);
    let mut names = t.pattern().capture_names();
    let name = names.find(|name| o.get(name) != t.get(name))?;
    Some(format!("get({name}) on {line:?}"))
}

/// Every default pattern alone, anchored and with an alias, over real lines.
#[test]
fn every_default_pattern_reads_real_lines_as_the_grok_crate_does() {
    assert_eq!(ours::patterns(), theirs::patterns());
    let (o, t) = (ours::Grok::default(), theirs::Grok::default());
    let lines = lines();
    let (mut compiled, mut native, mut hits) = (0, 0, 0);
    let mut bad = Vec::new();
    for (name, _) in ours::patterns() {
        for (text, alias_only) in [
            (format!("%{{{name}}}"), false),
            (format!("^%{{{name}:whole}}$"), false),
            (format!("%{{{name}:whole}}"), true),
        ] {
            let (o, t) = both((&o, &t), &text, alias_only).unwrap();
            compiled += 1;
            native += usize::from(o.tier() == Tier::Field);
            for line in &lines {
                hits += usize::from(t.match_against(line).is_some());
                bad.extend(differs(&o, &t, line).map(|why| format!("{text} {why}")));
            }
        }
    }
    println!(
        "{compiled} patterns, {native} native, {} lines, {hits} matches",
        lines.len()
    );
    assert!(bad.is_empty(), "{} differ, first {}", bad.len(), bad[0]);
    assert!(hits > 10_000, "too few matches to compare: {hits}");
    assert!(native * 100 >= compiled * 95, "{native} of {compiled}");
}

/// Texts that show where the two engines could part.
const TEXTS: &[&str] = &[
    "",
    "a",
    "ab",
    "aab",
    "abc123",
    "12",
    "12.5",
    "1.2.3.4",
    "a\n",
    "a\r\n",
    "a\r",
    "a\nb",
    "\na",
    "a\n\n",
    "a b",
    "a  b c",
    "caf\u{e9} x",
    "\u{e9}",
    "\u{b2}5",
    "\u{663}4",
    "a\u{a0}b",
    "\u{df}",
    "SS",
    "\u{212a}",
    "k",
    "K",
    "a-b",
    "a\\b",
    "\"q\"",
    "\\\"q\"",
    "%{X}",
    "100%",
    "%%",
    "{",
    "a{",
    "a{,2}",
    "x=1,y=22",
    "fe80::1%eth0 up",
    "::foo bar",
    "::1 ::2",
    "aXbXc",
    "aaa",
    "foobar",
    "foobaz",
    "[x]",
    "a]",
    "tab\tx",
    "<a>",
    "+1-2",
    "beef",
    "\u{4e2d}\u{6587}",
    "e\u{301}",
    "a.b.c. d",
    "2026-12-26T01:02:03Z",
];

/// Patterns Oniguruma reads apart from Rust's regex.
const SYNTAX: &[&str] = &[
    // Anchors and line ends.
    r"^%{WORD:w}$",
    r"%{WORD:w}\Z",
    r"%{WORD:w}\z",
    r"\A%{WORD:w}",
    r"^(?<l>.*)$",
    r"a$|b$",
    r"(?<x>a$)",
    r"%{DOLLAR:d}",
    r"b$",
    r"\$$",
    r"$",
    r"^",
    r"(?m)a.b",
    r"(?m:a.)b",
    // Classes.
    r"(?<x>\w+)",
    r"(?<x>\W+)",
    r"(?<x>\d+)",
    r"(?<x>\s+)",
    r"(?<x>\S+)",
    r"(?<x>\h+)",
    r"(?<x>\H+)",
    r"(?<x>[[:^digit:]]+)",
    r"(?<x>[[:punct:]]+)",
    r"(?<x>[[:space:]]+)",
    r"(?<x>[^\w\s]+)",
    r"(?<x>[a-z&&[^b]]+)",
    r"(?<x>[]a]+)",
    r"(?<x>[a\]]+)",
    r"(?<x>\p{L}+)",
    r"(?<x>\p{^L}+)",
    r"(?<x>\p{LC}+)",
    r"(?<x>\P{LC}+)",
    r"(?<x>\p{^LC}+)",
    r"(?<x>[\h]+)",
    r"\bx\b",
    r"(?<x>\b\w+\b)",
    r"\Bb",
    r"(?<x>\R)",
    // Atomic groups, possessive repeats and lookaround.
    r"(?>a+)b",
    r"(?>a+)a",
    r"(?<x>(?>a|ab)c)",
    r"a++b",
    r"a*+a",
    r"a?+a",
    r"a{1,2}+b",
    r"foo(?=bar)",
    r"foo(?!bar)(?<x>\w+)",
    r"(?<=a)b",
    r"(?<!a)b",
    r"(?<!\\)(?<q>\x22)",
    r"(?<x>\w+)(?<!r)$",
    // Repeats and braces.
    r"a{,2}",
    r"a{",
    r"a{x}",
    r"a{2}",
    r"(?<x>a|ab)(c|bcd)?",
    r"(?<x>a+?)",
    r"a{1,2}?b",
    r"(?:(?<x>a)|b)+",
    r"(?<x>[a-z]\d*)+",
    r"%{AB}+",
    r"%{AB:n}+c",
    r"(?:%{AB:n}X?)+",
    r"%{NEST}",
    r"%{NEST:n} %{NEST:n}",
    r"(?:%{INT:n}[.]?)+$",
    r"(%{WORD:k}=%{INT:v},?)+",
    r"(?:%{USERNAME:u} ?)+c",
    r"(?:%{WORD:a}(?:\s+%{WORD:b})?)+",
    // Flags, comments and escapes.
    r"(?i)K",
    r"(?i:b)c",
    r"\x61",
    r"\x{61}",
    r"\t(?<x>x)",
    r"\<a\>",
    r"\e",
    // Names and groups.
    r"(?<x>a)(?<x>b)",
    r"(?<x>a)|(?<x>b)",
    r"(?<x>a)|%{AB:x}",
    r"%{AB:x}|(?<x>c)",
    r"(?'x'a)b",
    r"(?<x>a)\k<x>",
    r"(?<x>a)(b)",
    r"(?<x.y>a)",
    // Percent signs and inline definitions.
    r"%{PCT:p}",
    r"%%",
    r"%%{X}",
    r"100%",
    r"%",
    r"[%]{1}",
    r"%{N=[0-9]+} ?",
    r"%{N:x=[0-9]+}.%{N}",
    r"%{INT:a=[a-z]+}%{INT:b}",
    r"%{EMPTY}",
    r"%{EMPTY:e}a",
    r"%{AB:x:int}",
    r"%{AB::int}",
    // The names a default definition nests.
    r"%{IP:ip}",
    r"^%{IP:ip} up",
    r"%{SYSLOGHOST:h}+ ",
    r"%{NUMBER:n}%{INT:i}",
    r"%{QS:q}",
    r"%{QUOTEDSTRING}",
    r"%{TIMESTAMP_ISO8601:t}",
    r"%{RUUID}",
    r"%{BASE16NUM:n}",
    r"%{NUMBER:n}",
    r"%{HOSTNAME:h}",
    r"%{YEAR:y}%{INT:i}",
    r"%{TIME}",
    // What doesn't compile.
    r"(",
    r")",
    r"[a",
    r"*",
    r"a{2}{3}",
    r"\p{Nope}",
    r"(?<x",
    r"\k<nope>",
    r"[b-a]",
    r"\",
    r"(?z)a",
    r"[]",
];

/// Each of [`SYNTAX`] on each of [`TEXTS`].
#[test]
fn oniguruma_syntax_reads_as_the_grok_crate_reads_it() {
    let mut o = ours::Grok::default();
    let mut t = theirs::Grok::default();
    for (name, text) in [
        ("EMPTY", ""),
        ("DOLLAR", "a$"),
        ("PCT", "100%"),
        ("AB", "(?<ab>a|b)"),
        ("NEST", "%{AB}%{AB}"),
    ] {
        o.add_pattern(name, text);
        t.add_pattern(name, text);
    }
    let mut bad = Vec::new();
    let mut compared = 0;
    for &text in SYNTAX {
        let Some((o, t)) = both((&o, &t), text, false) else {
            continue;
        };
        for &line in TEXTS {
            if BOUNDARY.iter().any(|b| text.contains(b)) && line.contains(NOT_RUSTS_WORD) {
                continue;
            }
            compared += 1;
            bad.extend(differs(&o, &t, line).map(|why| format!("{text} {why}")));
        }
    }
    println!("{compared} compared");
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
}

/// Definitions to add, a pattern, and the lines it reads.
type Case = (
    &'static [(&'static str, &'static str)],
    &'static str,
    &'static [&'static str],
);

/// Patterns that need definitions or lines of their own to show how the two could part.
const CASES: &[Case] = &[
    // The last pass's value of a capture in a repeated group.
    (
        &[],
        "^(?:%{WORD:k}=%{INT:v};)+$",
        &[
            "k1=1;k2=2;k3=3;k4=4;k5=5;k6=6;k7=7;k8=8;k9=9;ka=10;kb=11;kc=12;kd=13;ke=14;",
            "a=1;b=2;",
            "a=1;b=2;c",
        ],
    ),
    (
        &[],
        "^(?<outer>(?<inner>[a-z])){17}",
        &["abcdefghijklmnopq", "abcdefghijklmnop"],
    ),
    (
        &[],
        "^(?<a>a)(?:(?<x>[bc])|(?<y>y))+",
        &["abyyyyyyyyyyyyyyyyyyyycyyyyyyyyyyyyyyyyyyyyyyyy!!!!!!!!!!!!!!!!"],
    ),
    (
        &[],
        "(?:%{DATA:k}=%{DATA:v}&?)+$",
        &["a=1&b=2", "a=&=", "="],
    ),
    // Names, those the grok crate gives its own captures included.
    (&[], "^(?<_n_00>a)%{INT:x}$", &["a7"]),
    (&[], "^(?<x>a)%{INT:x}(?<x>b)$", &["a7b"]),
    (&[], "%{INT:x}(?<_n_00>b)", &["1b"]),
    (&[], "%{INT:x}(?<_n_0>b)", &["1b"]),
    (&[], r"(?<_e_0>a)(?<!\\)b", &["ab"]),
    (&[], "(?<src-ip>a)", &["a"]),
    (&[], "(?<n:int>1)", &["1"]),
    (&[], r"(?<NUMBER:bytes:int>\d+)", &["12"]),
    (&[], "(?<user agent>a)", &["a"]),
    (&[], "(?<a/b@c>a)", &["a"]),
    (&[], "(?<[a][b]>a)", &["a"]),
    (&[], "(?<@timestamp>a)", &["a"]),
    (&[], "(?<-x>a)", &["a"]),
    (&[], "(?<a(b>a)", &["a"]),
    (&[], "(?<a)b>a)", &["a"]),
    (&[], "(?<1x>a)", &["a"]),
    (&[], "(?<>a)", &["a"]),
    (&[], "(?'a>b'a)", &["a"]),
    (&[], "(?<a[>x)%{INT:n}", &["x1"]),
    (&[], "(?'a[b'x)%{INT:n}[a%]", &["x1a"]),
    (&[], "(?P<x>a)", &["a"]),
    (&[], "(?P<g0>x)", &["x"]),
    (&[], "(?P<event>a)", &["a"]),
    (&[], r"(?<abc>a)\k<g0>", &["aa"]),
    (&[], "(?<a%{INT}>x)", &["x"]),
    (&[], "(?i)ss{foo}", &["\u{df}{foo}", "SS{foo}"]),
    (&[], r"%{INT:x}\k<_n_0>", &["1212", "12"]),
    (&[], "(?i)s(?<x>s)", &["ss", "\u{df}"]),
    // Backreferences.
    (&[], r"(?<x>a)(?<x-y>b)\k<x-y>", &["abb"]),
    (&[], r"%{INT:x}\k<x>", &["11"]),
    (&[], r"(?<x>a)\1", &["aa"]),
    (&[], r"%{INT:x}(a)\1", &["1aa", "1a1"]),
    (&[], r"%{INT:x}(a)\k<1>", &["1aa", "1a1"]),
    (&[], r"(?<x>a)?\k<x>b", &["aab", "b"]),
    (&[], r"(a)\2", &["aa"]),
    (&[], r"(?<x>a)\k<y>(?<y>b)", &["ab"]),
    (&[], r"(?<x.y>x)\k<x.y>", &["xx"]),
    (&[], r"(?<x.y>x)", &["x"]),
    // Options.
    (&[], "a(?i)b*(?-i)*c", &["abc"]),
    (&[], "(?i)a|(?-i)b", &["A", "B", "b"]),
    (&[], "(?i)", &["a"]),
    (&[], "a(?i)*", &["a"]),
    (&[], "(?s)a.b", &["a\nb"]),
    (&[], "(?U)a.b", &["a\nb"]),
    (&[], "a(?i-)b", &["aB"]),
    // What reads as a reference or a lookbehind is only characters in a class.
    (&[], r"(?<c>[(?<!\\)])", &["!", "e"]),
    (&[], r"^(?<s>[(?<!\\)]+)$", &["(!)", "%{e0}"]),
    (&[], r"(?<x>[a-z--b]+)", &["ab-", "[]", "9"]),
    (&[], r"(?<x>[--b]+)", &["ab-", "[]", "9"]),
    (&[], r"(?<x>[a-z--]+)", &["ab-", "[]", "9"]),
    (&[], r"(?<x>[a-z-9]+)", &["ab-", "[]", "9", "."]),
    (&[], r"(?<x>[a-z-[b]]+)", &["ab-", "[]", "9", "."]),
    (&[], r"(?<x>[a~~b]+)", &["ab~"]),
    (&[], r"(?<x>[a-\d]+)", &["a-1"]),
    // A default definition whose parts are the caller's.
    (&[("HOUR", "<1")], "^%{TIME:t}$", &["<1:02:03"]),
    (&[("HOUR", "<?[0-9]+")], "%{TIME:t}", &["<12:30:45"]),
    (&[("HOUR", "<?[0-9]+")], "%{HAPROXYTIME:t}", &["<12:30:45"]),
    (&[("SECOND", "x")], "%{TIME:t}", &["12:30:x"]),
    // Line ends.
    (&[], r"^a(?<r>\R)\nb$", &["a\r\nb", "a\n\nb"]),
    (&[], r"(?<x>\R+)\n", &["\r\n", "\r\n\n"]),
    (&[], r"(?<x>\R)?\n", &["\r\n", "\r\n\n"]),
    (&[], r"(?<w>\w+)($)", &["abc\r", "abc\n"]),
    // A backslash in front of a reference.
    (&[], r"\%{INT:n}", &["50%7", "7"]),
    (&[("P", r"a%{INT:n}\")], "%{P}", &["50%7", "7"]),
    (&[], r"\\%{INT:n}", &["\\7", "7"]),
    // Big repeats.
    (&[], r"(?<x>\w{1,100})", &["abc"]),
    (&[], r"(?<x>.{1,5000})", &["abc"]),
    // A version's checks, whose letters take the long s and the Kelvin sign under `(?i)`.
    (
        &[],
        r"(?i)(?<![0-9][._]|[0-9A-Za-z][+~])(?<![0-9])1(?![0-9A-Za-z+~-]|\.[0-9A-Za-z-]|_[0-9])",
        &[
            "1",
            "1\u{17f}",
            "1\u{212a}",
            "1.\u{17f}",
            "\u{212a}+1",
            "1a",
        ],
    ),
];

/// Each of [`CASES`] on its lines.
#[test]
fn each_case_reads_as_the_grok_crate_reads_it() {
    let mut bad = Vec::new();
    for &(definitions, text, lines) in CASES {
        let mut o = ours::Grok::default();
        let mut t = theirs::Grok::default();
        for &(name, definition) in definitions {
            o.add_pattern(name, definition);
            t.add_pattern(name, definition);
        }
        for alias_only in [true, false] {
            if let Some((o, t)) = both((&o, &t), text, alias_only) {
                for line in lines {
                    bad.extend(differs(&o, &t, line).map(|why| format!("{text} {why}")));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
}

/// Each set in a class, plain and negated, with `(?i)` and without, takes the characters
/// Oniguruma's takes, over every plane that has letters or marks, or is refused.
#[test]
fn a_set_in_a_class_takes_the_same_characters() {
    let names = [
        "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
        "space", "upper", "word", "xdigit",
    ];
    let posix = names.map(|name| [format!("[:{name}:]"), format!("[:^{name}:]")]);
    let escapes = [r"\w", r"\W", r"\d", r"\D", r"\s", r"\S", r"\h", r"\H"].map(str::to_owned);
    let sets: Vec<String> = posix.into_iter().flatten().chain(escapes).collect();
    let (mut bad, mut refused) = (Vec::new(), Vec::new());
    for fold in ["", "(?i)"] {
        for open in ["[", "[^"] {
            for set in &sets {
                let text = format!("{fold}^{open}{set}]+");
                let t = theirs::Grok::empty().compile(&text, false).unwrap();
                let Ok(o) = ours::Grok::empty().compile(&text, false) else {
                    refused.push(format!("{fold}{open}{set}]"));
                    continue;
                };
                let apart = ('\0'..='\u{323af}')
                    .chain('\u{e0000}'..='\u{e0fff}')
                    .find(|c| {
                        let mut buf = [0; 4];
                        let c = &*c.encode_utf8(&mut buf);
                        o.match_against(c).is_some() != t.match_against(c).is_some()
                    });
                bad.extend(apart.map(|c| format!("{text} on {c:?}")));
            }
        }
    }
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
    assert_eq!(
        refused,
        [
            "(?i)[[:alnum:]]",
            "(?i)[[:alpha:]]",
            "(?i)[[:^ascii:]]",
            "(?i)[[:lower:]]",
            "(?i)[[:^lower:]]",
            "(?i)[[:upper:]]",
            "(?i)[[:^upper:]]",
            "(?i)[[:^xdigit:]]",
            r"(?i)[\H]",
            "(?i)[^[:^ascii:]]",
            "(?i)[^[:^lower:]]",
            "(?i)[^[:^upper:]]",
        ]
    );
}

/// A match past a million backtracks still comes back, as Oniguruma counts them from each start.
#[test]
fn a_long_search_is_not_a_miss() {
    let line = "{ ".repeat(2000) + "\n{ a } ntoreturn:";
    let grok = (ours::Grok::default(), theirs::Grok::default());
    let (o, t) = both((&grok.0, &grok.1), "%{MONGO_QUERY}", false).unwrap();
    assert!(t.match_against(&line).is_some());
    assert_eq!(differs(&o, &t, &line), None);
}

/// Each kind of pattern `docs/grok-crate.md` says is refused: what the error names, and patterns
/// of that kind, which all compile in the grok crate.
const REFUSED: &[(&str, &[&str])] = &[
    (
        "a (? or (* group or option",
        &[
            "(?x)a b",
            "(?im-x)a.b",
            "(?W)a",
            "a(?#note)b",
            "(?~ab)",
            "(?<x>a)(?(<x>)b|c)",
            "a(*FAIL)|b",
        ],
    ),
    (
        "an option such as (?i) partway along a branch",
        &["^(?i)error|warning", "%{WORD:w} (?m)a|b", "%{O:o}|D"],
    ),
    (
        "an escape with no exact reading here",
        &[
            r"\X",
            r"foo\Kbar",
            r"\N+",
            r"\O+",
            r"\u0061",
            r"\141",
            r"(a)\1",
            r"\cA",
            r"\pL",
            r"\p{Graph}",
            r"\Qa\E",
            r"\xC3\xA9",
            r"(?i)\p{Lu}",
            r"(?<x>\w)\g<x>",
        ],
    ),
    (
        "a backreference by number, to no group before it or under (?i)",
        &[r"(a)\k<1>", r"(?i)(?<x>a)\k<x>", r"(?<x>a)\k<x+0>"],
    ),
    (
        "names more than one group",
        &[r"(?<x>a)(?<x>b)\k<x>", r"(?:(?<m>x)|(?<m>y))\k<m>"],
    ),
    (
        "a group with no name, or one past ASCII",
        &["(?<caf\u{e9}>a)", "(?<\u{e9}a>a)"],
    ),
    (
        "a %{...} in a class or after a \\",
        &["sshd[%{POSINT:pid}]"],
    ),
    ("a - beside a set in a class", &["[a-[b]]"]),
    (
        "a [: in a class that opens no POSIX bracket",
        &["[[:a1:]]", "[[::]]"],
    ),
    (
        "a [^...] in a [^...] or under (?i)",
        &["[^a[^b]]", "(?i)[a[^b]]"],
    ),
    ("a && in a class under (?i)", &["(?i)[a-z&&[b]]"]),
    (
        "a set in a class with no * or + after it under (?i)",
        &[r"(?i)[\w-]", "(?i)[[:word:]]{2}"],
    ),
    ("a character past ASCII under (?i)", &["(?i)caf\u{e9}"]),
    ("a run of f or s under (?i)", &["(?i)fff", "(?i)ss{1}"]),
    (
        "a pair such as ss in a lookbehind under (?i)",
        &["(?i)(?<=ss)a"],
    ),
    (
        "a repeat of what can match nothing",
        &[
            "(?<x>a*)+",
            r"(?<x>a|\b)+",
            "(?:%{DATA:x},?)+$",
            "%{DATA:x}{2}",
            "a**",
        ],
    ),
    (
        "a repeat of no times, past 100,000 or from more to fewer",
        &["a{0}", "x{3,1}"],
    ),
    (
        "a leading .* behind a check such as \\b",
        &[
            r"\b.*x",
            "(?=a).*",
            r"(?:\b|(?=a)).*x",
            r"\b(?:.*,)+",
            "(?>.*a|.*b)c",
            r"(?>\b).*x",
        ],
    ),
    (
        "a pair such as ss parted by a group or a count under (?i)",
        &["(?i)gro(?:s)s", "(?i)s{1}s", "(?i)s{1,01}s", "(?i)ff(?:i)"],
    ),
    (
        "a run of f or s under (?i)",
        &["(?i)ss{01}", "(?i)ss{1,01}"],
    ),
    (
        "in a class under (?i)",
        &[
            "(?i)[[:alpha:]]+",
            "(?i)[[:lower:]]+",
            r"(?i)[\H]+",
            "(?i)[[:^ascii:]]+",
            "(?i)[[:^lower:]]+",
            "(?i)[[:^upper:]]+",
            "(?i)[^[:^ascii:]]",
            "(?i)[^[:^lower:]]",
            "(?i)[^[:^upper:]]",
            r"(?i)[^\s[a[:^ascii:]]]+",
        ],
    ),
    ("a %{ in a group's name", &["(?<a%%{b}>x)"]),
    (
        "a %{...} in a class or after a \\",
        &["[%{YEAR:y}]", "[%{MONTHNUM}]"],
    ),
    (
        "names more than one group",
        &[r"(?<_n_0>a)%{INT:x}\k<_n_0>"],
    ),
    ("a lookbehind that holds a group", &["(?<=(?<x>a))b"]),
    // The engine's own words.
    ("Variable-length lookbehind", &["(?<=a+)b"]),
    ("arget of repeat operator is invalid", &["()+"]),
    ("error building NFA", &[r"(?<x>\w{1,1000})"]),
];

/// What isn't shown equal fails to build, and the error names it.
#[test]
fn what_would_differ_is_refused() {
    let (mut o, mut t) = (ours::Grok::default(), theirs::Grok::default());
    o.add_pattern("O", "a(?i)b|c");
    t.add_pattern("O", "a(?i)b|c");
    let mut bad = Vec::new();
    for &(names, patterns) in REFUSED {
        for &text in patterns {
            if let Err(e) = t.compile(text, false) {
                bad.push(format!("{text} fails in both: {e}"));
            }
            match o.compile(text, false) {
                Ok(_) => bad.push(format!("{text} compiles")),
                Err(e) if !e.to_string().contains(names) => bad.push(format!("{text}: {e}")),
                Err(_) => {}
            }
        }
    }
    // A field in place of a definition may have fewer groups, so no pattern counts them.
    for (name, _) in ours::patterns() {
        let text = format!(r"%{{{name}}}(a)\1");
        if t.compile(&text, true).is_ok() && o.compile(&text, true).is_ok() {
            bad.push(format!("{text} compiles"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Definitions nest as deep as the page says, and one that refers to itself fails in both.
#[test]
fn definitions_nest_as_deep_as_the_page_says() {
    let made = |definitions: Vec<(String, String)>| {
        let o: ours::Grok = definitions.iter().cloned().collect();
        let t: theirs::Grok = definitions.into_iter().collect();
        (
            o.compile("%{A0}", false).is_ok(),
            t.compile("%{A0}", false).is_ok(),
        )
    };
    let nested = |depth: usize| {
        let mut all: Vec<_> = (1..depth)
            .map(|n| (format!("A{}", n - 1), format!("%{{A{n}}}")))
            .collect();
        all.push((format!("A{}", depth - 1), "a".to_owned()));
        made(all)
    };
    assert_eq!(nested(60), (true, true));
    assert_eq!(nested(70), (false, true));
    let itself = |text: String| made(vec![("A0".to_owned(), text)]);
    assert_eq!(itself("a%{A0}".to_owned()), (false, false));
    assert_eq!(itself("x".repeat(1100) + "%{A0}"), (false, false));
}

/// Each difference the page lists that only a line can show is still one.
#[test]
fn the_differences_left_are_the_ones_the_page_lists() {
    let long = "a".repeat(1_000_001);
    for (text, line) in [
        (r"^\b\w+\b$", "\u{b2}5"),
        (r"^%{IPV6:x}$", "::\u{663}.1.1.1"),
        ("(?<x>a+)(?!b)", &long),
    ] {
        let o = ours::Grok::default().compile(text, false).unwrap();
        let t = theirs::Grok::default().compile(text, false).unwrap();
        assert!(differs(&o, &t, line).is_some(), "{text}");
    }
}

/// A line reads the same whatever lines came before it.
#[test]
fn no_line_changes_the_answer_to_another() {
    let mut lines: Vec<String> = (0..150)
        .map(|n| "a.b-c_1".repeat(n % 23) + &"10.2.3.4 ".repeat(n % 7))
        .collect();
    lines.extend(["ab-cd_", "http", "a b c a-", "x a-"].map(str::to_owned));
    let grok = ours::Grok::default();
    for text in [
        r"(?:\d|0)+(?:[.a-f]{0,30}|[0-9.]{0,30})%{IPV4:ip}",
        "%{URIPROTO:v}%{HOSTNAME:h}",
        "%{WORD:w} %{DATA:x}a-",
        "%{IPORHOST:h}%{NOTSPACE:n}%{IP:i}",
        "%{SYSLOGHOST:h}+ %{IPV4:i}",
    ] {
        let read = |p: &ours::Pattern, line: &str| format!("{:?}", p.match_against(line));
        let warm = grok.compile(text, false).unwrap();
        for line in lines.iter().cycle().take(3 * lines.len()) {
            read(&warm, line);
        }
        for line in &lines {
            let cold = grok.compile(text, false).unwrap();
            assert_eq!(read(&cold, line), read(&warm, line), "{text} on {line:?}");
        }
    }
}

/// Fails where `run` takes over twenty times the instructions at ten times the size.
fn grows_with_its_size(what: &str, mut run: impl FnMut(usize)) {
    let mut count = |size| user_instructions(|| run(size));
    match count(1).and_then(|small| Ok((small, count(10)?))) {
        Ok((small, large)) => assert!(large < 20 * small, "{what}: {small} then {large}"),
        Err(why) => not_counted(what, &why),
    }
}

fn nested(open: &str, depth: usize) -> String {
    open.repeat(depth) + "a" + &")a".repeat(depth)
}

/// A pattern's build grows with it, up to 120 KB and whether or not it compiles.
#[test]
fn a_build_grows_with_its_pattern() {
    type Shape = fn(usize) -> String;
    let shapes: [(&str, Shape); 13] = [
        ("lookbehinds left open", |n| "(?<=".repeat(n * 3_000)),
        ("atomic groups in one another", |n| {
            nested("(?>", n * 2 + 10)
        }),
        ("lookaheads in one another", |n| nested("(?=", n * 2 + 10)),
        ("fields past the cap", |n| {
            "%{INT:x}".repeat(n * 100_000) + "%{NOPE}"
        }),
        ("literals", |n| "a".repeat(n * 12_000)),
        ("optional characters", |n| {
            let all = ('\u{4e00}'..).take(n * 3_000);
            all.flat_map(|c| [c, '?']).collect()
        }),
        ("one name twice", |n| {
            "(?<x>a)".repeat(n * 900) + &r"\k<x>".repeat(n * 900)
        }),
        ("a group and its backreferences", |n| {
            "(?<x>a)".to_owned() + &r"\k<x>".repeat(n * 2_400)
        }),
        ("groups", |n| {
            let names = (0..n * 1_000).map(|i| i.to_string());
            names
                .flat_map(|i| ["(?<g".into(), i, ">a)".into()])
                .collect()
        }),
        ("fields", |n| "%{INT:x} ".repeat(n * 1_300)),
        ("names left open", |n| "(?<a".repeat(n * 3_000)),
        ("classes left open", |n| "[[:a".repeat(n * 3_000)),
        ("references left open", |n| "%{INT:a ".repeat(n * 1_500)),
    ];
    let grok = ours::Grok::default();
    // The first build of all reads the stock patterns.
    drop(grok.compile("a", false));
    for (name, shape) in shapes {
        let texts = [shape(1), shape(10)];
        grows_with_its_size(name, |n| {
            drop(grok.compile(&texts[usize::from(n > 1)], false));
        });
    }
}

/// A match grows with its line, up to 1 MB.
#[test]
fn a_match_grows_with_its_line() {
    for (text, piece) in [
        ("%{SYSLOGLINE}", "Mar  1 07:08:09 "),
        ("%{COMBINEDAPACHELOG}", "10.0.0.1 - - [x] \"\" "),
        ("%{IPORHOST:h}%{NOTSPACE:n}!", "10.0.0.1 "),
        ("%{SYSLOGHOST:h}+!", "ab.cd "),
        ("(?:%{WORD:k}=%{INT:v},)+!", "a=1,"),
        ("%{USERNAME:u} %{IP:i}", "a.b 1.2.3 "),
    ] {
        let pattern = ours::Grok::default().compile(text, true).unwrap();
        let lines = [1, 10].map(|n| piece.repeat(n * 100_000 / piece.len()));
        pattern.match_against(&lines[1]);
        grows_with_its_size(text, |n| {
            pattern.match_against(&lines[usize::from(n > 1)]);
        });
    }
}

/// A search for a long literal grows with the literal and the line.
#[test]
fn a_long_literal_is_searched_for_in_the_lines_length() {
    let cases = [1, 10].map(|n| {
        let run = "a".repeat(n * 10_000);
        let pattern = ours::Grok::empty().compile(&format!("{run}b"), true);
        (pattern.unwrap(), format!("{run}{run}b"))
    });
    for (pattern, line) in &cases {
        assert!(pattern.match_against(line).is_some());
    }
    grows_with_its_size("a long literal", |n| {
        let (pattern, line) = &cases[usize::from(n > 1)];
        pattern.match_against(line);
    });
}

/// A repeat of many captures gives the last of each, as the grok crate does.
#[test]
fn a_long_repeat_keeps_the_last_of_each_capture() {
    let grok = (ours::Grok::default(), theirs::Grok::default());
    for text in ["(?<x>a)+", "(?:(?<x>a)|(?<y>b)|(?<z>[c-e]))+"] {
        let (o, t) = both((&grok.0, &grok.1), text, true).unwrap();
        for line in [
            "!".to_owned() + &"a".repeat(5_000),
            "!bc".to_owned() + &"a".repeat(5_000) + "d",
            "ab".repeat(4_000) + "c!",
        ] {
            assert_eq!(differs(&o, &t, &line), None, "{text}");
        }
    }
}

/// Numbers for made-up patterns, the same every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap_or_default() % n
    }

    fn of(&mut self, all: &str) -> String {
        let all: Vec<&str> = all.split(' ').collect();
        all[self.below(all.len())]
            .replace('_', " ")
            .replace('@', "_")
    }

    fn escape(&mut self) -> String {
        match self.below(6) {
            0 => std::iter::once('\\')
                .chain(('!'..='~').nth(self.below(94)))
                .collect(),
            1 => self.of(r"\x41 \x61 \x80 \xC3\xA9 \x{61} \x{e9} \x4 \101 \0 \u0061 \cA \C-a"),
            2 => self.of(r"\p{L} \p{^L} \P{Lu} \p{Nd} \pL \p{Alpha} \p{Graph} \p{P} \P{^Zs}"),
            _ => self.of(r"\w \W \d \D \s \S \h \H \t \n \. \\ \- \[ \] \e \a"),
        }
    }

    fn class(&mut self, depth: usize) -> String {
        let mut out = self.of("[ [ [^");
        for _ in 0..=self.below(5) {
            out += &match self.below(12) {
                0..=4 => self.of(LETTERS),
                5 => self.of("- -- ~ ~~ & && ^ [: [ ."),
                6 => self.of("a-c 0-9 A-Z +-/ a- -z !-~"),
                7 => self.escape(),
                8 => self.of("[:alnum:] [:^xdigit:] [:^ascii:] [:alpha:] [:^digit:] [:punct:] [:upper:] [:lower:] [:^upper:] [:^lower:] [:word:] [:a1:]"),
                9 if depth > 0 => self.class(depth - 1),
                10 => "&&".to_owned() + &self.class(0),
                _ => self.of("%{INT:x} %{AB} %{YEAR} %{YEAR:y} a b"),
            };
        }
        out + "]"
    }

    fn piece(&mut self, depth: usize) -> String {
        let mut out = match self.below(if depth == 0 { 14 } else { 25 }) {
            0..=3 => self.of(LETTERS),
            4 => self.class(1),
            5 => self.escape(),
            6 => self.of(r"^ $ \b \B \Z \z \A \G \K"),
            7..=9 => "%{".to_owned() + &self.of(FIELDS) + "}",
            10 => self.of(
                r"\R \k<g0> \k<@n@0> \k<x> \k'x' \1 \k<1> \k<x+0> \g<x> (?i) (?i) s(?:s) s{1}s ss{ f(?:f) s{01}t %{S=s} (?x) (?m) (?-i) (?im) (?i-m) (?s) (?#n) (*FAIL) %",
            ),
            11 => self.of(r"(?<!a) (?=b) (?!1) (?<=a) (?<!\\) (?![0-9]) (?<=a|bc) (?<!ss) (?<=a+)"),
            12..=13 => self.of(". .* .+ .*? a* _"),
            14..=21 => {
                self.of("( (?: (?: (?<x> (?<y> (?<z> (?> (?i: (?m: (?P<g0> (?P<e0> (?<a%%{b}> (?<x-1> (?'q' (?<1> (?= (?! (?<= (?<! (?~ (?-i:")
                    + &self.text(depth - 1)
                    + ")"
            }
            _ => self.text(depth - 1),
        };
        if self.below(3) == 0 {
            out += &self.of(
                "* + ? *? +? ?? {1} {01} {1,2} {2} {,2} {2,} ++ *+ ?+ {1,2}? {2}? {1,2}+ {0,3} {3,2} {0} {x}",
            );
        }
        out
    }

    fn text(&mut self, depth: usize) -> String {
        let mut out = String::new();
        for branch in 0..=self.below(3) / 2 {
            out += if branch > 0 { "|" } else { "" };
            for _ in 0..=self.below(4) {
                out += &self.piece(depth);
            }
        }
        out
    }
}

const LETTERS: &str = "a b 1 _ - . ab A s st ss fi ffi f k ] } , \u{e9} \u{df} : %";
const FIELDS: &str = "INT:x INT WORD:w AB:x AB DATA:d NOTSPACE:x SPACE NUMBER:n L:l IPORHOST:h TWO:t USERNAME:u \
                      GREEDYDATA:g QS:q YEAR TIME:t UNIXPATH:p IP:i MONTH:m INT:x=[a-b]+";
const PIECES: &str = "i\u{307} t\u{308} ff \u{fb00} a b 1 2 _ - . A B ab \n \r\n c \\ \u{e9} 10.0.0.1 % # s ST ss \u{df} \u{fb01} \u{fb06} \
                      \u{212a} fi f k [ ] : ^ ~ & { } , \" \u{17f} \u{1e9e}";

/// `count` made-up patterns are each read as the grok crate reads them, or refused.
fn random_patterns_agree(count: usize, seed: u64) {
    let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut o, mut t) = (ours::Grok::default(), theirs::Grok::default());
    for (name, text) in [
        ("AB", "(?<ab>a|b)"),
        ("L", "a(?i)b|c"),
        ("TWO", "%{INT:i}-%{INT:i}"),
    ] {
        o.add_pattern(name, text);
        t.add_pattern(name, text);
    }
    let (mut compared, mut refused, mut hits) = (0, 0, 0);
    let mut bad = Vec::new();
    for _ in 0..count {
        let fold = if random.below(6) == 0 { "(?i)" } else { "" };
        let text = fold.to_owned() + &random.text(3);
        let alias_only = random.below(2) == 0;
        let Ok(t) = t.compile(&text, alias_only) else {
            if o.compile(&text, alias_only).is_ok() {
                bad.push(format!("{text} compiles here alone"));
            }
            continue;
        };
        let Ok(o) = o.compile(&text, alias_only) else {
            refused += 1;
            continue;
        };
        compared += 1;
        assert!(o.capture_names().eq(t.capture_names()), "names of {text}");
        for _ in 0..12 {
            let line: String = (0..random.below(9)).map(|_| random.of(PIECES)).collect();
            hits += usize::from(t.match_against(&line).is_some());
            if let Some(why) = differs(&o, &t, &line) {
                bad.push(format!("{text} {why}"));
                break;
            }
        }
    }
    println!("{compared} compared, {refused} refused, {hits} matches");
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
    assert!(
        hits > compared / 2 && compared > count / 10,
        "{compared} compared, {hits} matches"
    );
}

/// Made-up patterns from Oniguruma's grammar.
#[test]
fn a_random_pattern_reads_as_the_grok_crate_reads_it_or_is_refused() {
    random_patterns_agree(20_000, 1);
}

/// The same over more of them.
#[test]
#[ignore = "the full tier: 1,600,000 made-up patterns"]
fn many_random_patterns_read_as_the_grok_crate_reads_them_or_are_refused() {
    std::thread::scope(|s| {
        for seed in 2..10 {
            s.spawn(move || random_patterns_agree(200_000, seed));
        }
    });
}

/// Broken references, a definition that refers to itself, and a clash of a numbered alias fail
/// with the grok crate's error.
#[test]
fn errors_are_the_grok_crates() {
    let mut o = ours::Grok::default();
    let mut t = theirs::Grok::default();
    for (name, text) in [
        ("LOOP", "a%{LOOP}"),
        ("PING", "%{PONG}"),
        ("PONG", "%{PING}"),
    ] {
        o.add_pattern(name, text);
        t.add_pattern(name, text);
    }
    for text in [
        "",
        "%{",
        "%{}",
        "%{INT",
        "%{INT=",
        "%{INT=}",
        "%{INT=a",
        "%{INT:",
        "%{INT:}",
        "%{INT:a",
        "%{INT:a:b",
        "%{INT::",
        "%{INT::b",
        "%{INT:a:}",
        "%{INT::}",
        "%{IN.T:a:b}",
        "%{INT:a:b:c}",
        "%{INT:a:b:c:d}",
        "%{INT:a b}",
        "%{INT=a{2}}",
        "%{INT:=a}",
        "%{INT:a:=b}",
        "%{INT::b=c}",
        "%{NOPE}",
        "%{NOPE:a}",
        "[%{]",
        "%{INT:\u{e9}}",
        "%{LOOP}",
        "%{PING}",
        "%{INT:a[1]} %{INT:a} %{INT:a}",
        "%{INT:a} %{INT:a} %{INT:a[1]}",
        "%{INT:-x} %{INT:[a][b]} %{INT:c.d:e.f}",
    ] {
        let kinds = (o.compile(text, false).err(), t.compile(text, false).err());
        let same = match &kinds {
            (Some(o), Some(t)) => {
                kind(o) == kind(t)
                    && o.to_string() == t.to_string()
                    && description(o) == description(t)
            }
            (None, None) => true,
            _ => false,
        };
        assert!(same, "{text:?}: {kinds:?}");
    }
    let (o, t) = (o.compile("(", false).err(), t.compile("(", false).err());
    let (o, t) = (o.unwrap(), t.unwrap());
    assert_eq!(kind(&o), kind(&t));
}

/// The API's shape: what the grok crate's types can be sent, shared and built from.
#[test]
fn the_types_do_what_the_grok_crates_do() {
    const fn shared<T: Send + Sync + 'static>() {}
    const fn unwinds<T: UnwindSafe + RefUnwindSafe>() {}
    const NONE: ours::Grok = ours::Grok::empty();
    shared::<ours::Grok>();
    shared::<ours::Pattern>();
    shared::<ours::Error>();
    unwinds::<theirs::Pattern>();
    unwinds::<theirs::Matches<'_>>();
    unwinds::<ours::Grok>();
    unwinds::<ours::Pattern>();
    unwinds::<ours::Matches<'_>>();
    let from = ours::Grok::from([("A", "a")]);
    let theirs_from = theirs::Grok::from([("A", "a")]);
    assert_eq!(format!("{from:?}"), format!("{theirs_from:?}"));
    assert_eq!(format!("{from:#?}"), format!("{theirs_from:#?}"));
    let collected: ours::Grok = std::iter::once(("A", "a")).collect();
    assert_eq!(format!("{from:?}"), format!("{collected:?}"));
    assert!(NONE.compile("%{A}", false).is_err());
    let pattern = from.compile("%{A:x:y}", true).unwrap();
    let text = "bab".to_owned();
    let matches = pattern.match_against(&text).unwrap();
    assert_eq!(format!("{matches:?}"), r#"{"x": "a"}"#);
    assert_eq!(matches.collect::<Vec<_>>(), [("x", "a")]);
    let mut walked = Vec::new();
    for (name, value) in &matches {
        walked.push((name, value));
    }
    assert_eq!(walked, [("x", "a")]);
    assert_eq!(matches.pattern().get_extract("x"), Some("y"));
    assert_eq!(ours::patterns::grok::INT, theirs::patterns::grok::INT);
}
