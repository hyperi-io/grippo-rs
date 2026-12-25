// Project:   grippo
// File:      crates/grippo/tests/own_parts.rs
// Purpose:   A developer's fields and CEL functions, through the public API alone
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A developer's fields and CEL functions, added and run through the public
//! API alone. A field is held to its regex: wherever a pattern puts it, the
//! answer is the one the regex gives as a plain definition.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok patterns, not format strings"
)]

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};

use example::OFFICE;
use grippo::expr::{
    CallError, Engine, EvalError, Fallback, FunctionError, MAX_SET_FIELDS, Options, Outcome,
    Program, ProgramSet, ValueProgram,
};
use grippo::field::{FIELDS, Field, Scan, field};
use grippo::grok::{Dialect, Grok, GrokBuildError, GrokBuilder, GrokError, Library, Span};
use grippo::parse::Fields;
use grippo::{Classify, CustomPart, ErrorClass, Value};
use grippo_testkit::corpus;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

#[path = "../examples/extend.rs"]
#[allow(dead_code, reason = "its main is the example's own")]
mod example;

#[path = "../benches/common/part.rs"]
mod part;

type Answer = Result<Option<(usize, Vec<(String, String)>)>, String>;

/// The pattern that matched and every field, or the error's text.
fn ask(grok: &Grok, line: &[u8]) -> Answer {
    let mut out = Fields::new();
    let won = grok
        .parse_indexed(line, &mut out)
        .map_err(|e| e.to_string())?;
    let own = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    let mut fields: Vec<(String, String)> = out
        .iter()
        .map(|(name, v)| (name.to_owned(), own(&v.bytes)))
        .collect();
    fields.sort();
    Ok(won.map(|won| (won, fields)))
}

#[allow(clippy::unnecessary_wraps, reason = "compared with what `ask` gives")]
fn found(fields: &[(&str, &str)]) -> Answer {
    let own = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    Ok(Some((0, fields.iter().map(own).collect())))
}

fn grok(pattern: &str, library: &Library) -> Grok {
    let start = Grok::builder("grok:test").library(library.clone());
    start.pattern(pattern).build().unwrap()
}

/// A field a test makes, for as long as a `static` lives.
fn leaked(name: &str, regex: &'static str, scan: fn(&[u8], usize) -> Scan) -> &'static Field {
    Box::leak(Box::new(Field::new(name.to_owned().leak(), regex, scan)))
}

/// The stock library with `field` in it, in place of what holds its name.
fn library_of(field: &'static Field) -> Library {
    let mut library = Library::default();
    if library.get(field.name).is_some() {
        library.replace_field(field).unwrap();
    } else {
        library.add_field(field).unwrap();
    }
    library
}

const fn never(_: &[u8], _: usize) -> Scan {
    Scan::NoMatch
}

/// Each place in a pattern a field `F` can be: alone, before and after others,
/// twice, optional, repeated, folded and in a list. The steps can't run the
/// ones that capture inside a repeat, and `(?=` runs on fancy-regex.
const PLACES: &[&[&str]] = &[
    &["%{F:v}"],
    &["^%{F:v}$"],
    &["^%{F:v} %{GREEDYDATA:rest}$"],
    &["%{F:v}%{INT:n}"],
    &["^%{INT:n}%{F:v}"],
    &["%{F:v}(?:,%{F:w})?"],
    &["^(?:%{WORD}[, ])*%{F:v}"],
    &["(?:%{F},)+%{F:v}"],
    &["^(?:%{F})+%{INT:n}"],
    &["(?:x|%{F:v}|%{INT:n})[ ,]"],
    &["(?i)%{F:v} "],
    &["(?s)%{F:v}."],
    &["(?m)^%{F:v}$"],
    &["%{F:v}.*%{F:w}"],
    &["^%{WORD:w} %{F:v}", "%{F:v}:%{INT:port}", "%{INT:n}"],
    &["^(?:(?<w>[a-z0-9]+)[, ])+%{F:v}", "^%{F:v}"],
    &["(?:(?<w>[a-z0-9]+)[, ])+%{F:v}", "%{F:v}"],
    &["%{F:v}(?= |$)"],
];

const READINGS: &[fn(GrokBuilder) -> GrokBuilder] = &[
    |b| b,
    |b| b.dialect(Dialect::Oniguruma),
    |b| b.dialect(Dialect::Pcre),
    |b| b.span(Span::Whole),
    |b| b.atomic_number(true),
    |b| b.validate(true).wide_ipv6_zone(true),
];

/// The two parsers of each place and reading, the first with `left`'s name in
/// `F`'s place. A pattern neither side builds is left out.
fn pairs(left: (&Library, &str), right: (&Library, &str), readings: usize) -> Vec<[Grok; 2]> {
    let list = |(library, name): (&Library, &str), place: &[&str], reading: usize, slow: bool| {
        let start = READINGS[reading](Grok::builder("grok:pair").library(library.clone()));
        let list = place.iter().fold(start, |b, pattern| {
            let text = pattern.replace("%{F", &format!("%{{{name}"));
            if slow || text.contains("(?=") {
                b.backtracking_pattern(text)
            } else {
                b.pattern(text)
            }
        });
        list.build()
    };
    let build = |of: (&Library, &str), place: &[&str], reading: usize| {
        // The regex alone can't be read as an atom without backtracking.
        match list(of, place, reading, false) {
            Err(GrokBuildError::Atomic { .. }) => list(of, place, reading, true),
            built => built,
        }
    };
    let mut out = Vec::new();
    for reading in 0..readings {
        for place in PLACES {
            match (build(left, place, reading), build(right, place, reading)) {
                (Ok(a), Ok(b)) => out.push([a, b]),
                (Err(_), Err(_)) => {}
                (a, b) => panic!("{} {place:?}: {:?} {:?}", left.1, a.err(), b.err()),
            }
        }
    }
    assert!(out.len() >= readings * PLACES.len() / 2, "{}", left.1);
    out
}

fn differs([a, b]: &[Grok; 2], line: &[u8]) -> Option<String> {
    // fancy-regex finds no atomic group past a byte that isn't UTF-8.
    if line.contains(&0xff) && a.explain().contains("(?>") {
        return None;
    }
    let (left, right) = (ask(a, line), ask(b, line));
    (left != right).then(|| {
        let line = line.escape_ascii();
        format!(
            "{}\n{}\n{line}\n{left:?}\n{right:?}",
            a.explain(),
            b.explain()
        )
    })
}

/// Holds `field` to its regex over `lines`: the regex as a plain definition
/// has to give the same answer in every place.
fn agrees(field: &'static Field, lines: &[Vec<u8>]) -> Result<(), String> {
    let mut plain = Library::default();
    plain.add(field.name, field.regex);
    let own = library_of(field);
    let pairs = pairs((&plain, field.name), (&own, field.name), READINGS.len());
    let first = |line: &Vec<u8>| pairs.iter().find_map(|pair| differs(pair, line));
    lines.iter().find_map(first).map_or(Ok(()), Err)
}

fn draws<T>(n: usize, strategy: &impl Strategy<Value = T>) -> Vec<T> {
    let mut runner = TestRunner::default();
    let draw = |_| strategy.new_tree(&mut runner).unwrap().current();
    (0..n).map(draw).collect()
}

/// Lines of the words the stock fields read, some with a byte that isn't UTF-8.
fn stock_line() -> impl Strategy<Value = Vec<u8>> {
    let octet = prop_oneof![3 => (0..=300_u16).prop_map(|n| n.to_string()), 1 => "0[0-9]{1,2}"];
    let ip = prop::collection::vec(octet, 3..=5).prop_map(|o| o.join("."));
    let shaped = prop::sample::select(vec![
        "2001:db8::1%eth0",
        "00:1b:44:11:3a:b7",
        "Dec 22 13:55:36",
        "22/Dec/2026:13:55:36 +1100",
        "2026-12-22T13:55:36.123Z",
        "db1.corp.example:443",
        "http://a.example/x?y=1",
        "/var/log/a",
        r"C:\x\y",
        "\"a \\\" b\"",
        "'c'",
        "user@host",
        "-12.50",
        "0x1F",
        "sshd[42]",
        "WARN",
        "550e8400-e29b-41d4-a716-446655440000",
        "Tue",
        "AEST",
    ]);
    let word = prop_oneof![
        3 => ip,
        3 => shaped.prop_map(str::to_owned),
        2 => "[0-9]{1,4}",
        2 => "[a-z\u{e9}]{1,3}",
        1 => "[:.,-]{1,2}",
    ];
    let gap = prop_oneof![4 => Just(" "), 2 => Just(","), 1 => Just(":"), 1 => Just("")];
    let odd = prop_oneof![9 => Just(None), 1 => (0..40_usize).prop_map(Some)];
    (prop::collection::vec((word, gap), 0..6), odd).prop_map(|(words, odd)| {
        let text: String = words.iter().flat_map(|(w, g)| [w.as_str(), *g]).collect();
        broken(text.into_bytes(), odd)
    })
}

/// `line` with a byte that isn't UTF-8 at `odd`. fancy-regex 0.21 panics on a
/// character cut short by the line's end, so text follows it.
fn broken(mut line: Vec<u8>, odd: Option<usize>) -> Vec<u8> {
    if let Some(at) = odd {
        line.insert(at.min(line.len()), 0xff);
        line.extend_from_slice(b" end");
    }
    line
}

/// The same regex and scan under another name, and in place of the stock one,
/// give the stock answer. Each line goes to one place of each field, in turn.
#[test]
fn a_copy_of_a_stock_field_gives_the_stock_answer() {
    let mut lines = draws(4000, &stock_line());
    let drawn = lines.len();
    corpus::for_each_record_of(&["access", "syslog"], |r| {
        if lines.len() < drawn + 4000 {
            lines.push(r.bytes.to_vec());
        }
    });
    assert!(lines.len() > drawn + 1000, "{} lines", lines.len());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        // As many as .config/nextest.toml says the test takes.
        for _ in 0..2 {
            s.spawn(|| {
                while let Some(stock) = FIELDS.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let library = Library::default();
                    let copy = |name: &str| leaked(name, stock.regex, stock.scan);
                    let mut sets = Vec::new();
                    for own in [copy(&format!("OWN_{}", stock.name)), copy(stock.name)] {
                        let mine = library_of(own);
                        // Reading a number as an atom goes by the stock name.
                        sets.push(pairs((&library, stock.name), (&mine, own.name), 4));
                    }
                    for set in &sets {
                        for (i, line) in lines.iter().enumerate() {
                            if let Some(why) = differs(&set[i % set.len()], line) {
                                panic!("{}: {why}", stock.name);
                            }
                        }
                    }
                }
            });
        }
    });
}

/// A run of the bytes `take` holds from `at`, at least `min` of them.
fn run(line: &[u8], at: usize, min: usize, take: fn(&u8) -> bool) -> Scan {
    let len = line[at..].iter().take_while(|b| take(b)).count();
    if len < min {
        Scan::NoMatch
    } else {
        Scan::Match(at + len)
    }
}

/// `scan` where `line` doesn't have `side` just before `at`.
fn unless_after(line: &[u8], at: usize, side: fn(&u8) -> bool, scan: Scan) -> Scan {
    if at.checked_sub(1).is_some_and(|i| side(&line[i])) {
        Scan::NoMatch
    } else {
        scan
    }
}

static REGEXES: &[Field] = &[
    // One class repeated, but with a check beside it.
    Field::new("ALONE", "(?<![0-9])[0-9]+", |h, at| {
        unless_after(h, at, u8::is_ascii_digit, run(h, at, 1, u8::is_ascii_digit))
    }),
    Field::new("RUN", "[^,]*", |h, at| run(h, at, 0, |&b| b != b',')),
    // The text of a check in a class is characters of the class.
    Field::new("CLASS", "[a(?![0-9])]+", |h, at| {
        run(h, at, 1, |b| {
            matches!(b, b'a' | b'(' | b'?' | b'!' | b')' | b'0'..=b'9')
        })
    }),
    // The first way that matches, long or short, and never the longest as such.
    Field::new("SHORT", "a|ab", |h, at| match h.get(at) {
        Some(b'a') => Scan::Match(at + 1),
        _ => Scan::NoMatch,
    }),
    Field::new("LONG", "ab|a", |h, at| match &h[at..] {
        [b'a', b'b', ..] => Scan::Match(at + 2),
        [b'a', ..] => Scan::Match(at + 1),
        _ => Scan::NoMatch,
    }),
    Field::new("LAZY", "a+?", |h, at| match h.get(at) {
        Some(b'a') => Scan::Match(at + 1),
        _ => Scan::NoMatch,
    }),
    Field::new("MAYBE", "(?:ab)?", |h, at| {
        Scan::Match(at + 2 * usize::from(h[at..].starts_with(b"ab")))
    }),
    // A named group of its own is a field of the pattern's.
    Field::new("NAMED", "(?<n>[a-b])[0-9]", |h, at| match &h[at..] {
        [b'a' | b'b', d, ..] if d.is_ascii_digit() => Scan::Match(at + 2),
        _ => Scan::NoMatch,
    }),
    // No text at all, so what comes before it can give some back.
    Field::new("INSIDE", r"\B", |h, at| {
        let word = |i: Option<usize>| {
            i.and_then(|i| h.get(i))
                .is_some_and(u8::is_ascii_alphanumeric)
        };
        if word(at.checked_sub(1)) == word(Some(at)) {
            Scan::Match(at)
        } else {
            Scan::NoMatch
        }
    }),
    Field::new("LATER", r"\Ba", |h, at| match h.get(at) {
        Some(b'a') if at > 0 && h[at - 1].is_ascii_alphanumeric() => Scan::Match(at + 1),
        _ => Scan::NoMatch,
    }),
    // Oniguruma has its own reading of each of these two.
    Field::new("LAST", "a$", |h, at| match &h[at..] {
        [b'a'] => Scan::Match(at + 1),
        _ => Scan::NoMatch,
    }),
    Field::new("WORDS", r"\w+-?", |h, at| {
        let Ok(text) = std::str::from_utf8(&h[at..]) else {
            return Scan::Defer;
        };
        let word = |c: &char| c.is_alphanumeric() || *c == '_';
        let len: usize = text.chars().take_while(word).map(char::len_utf8).sum();
        if len == 0 {
            return Scan::NoMatch;
        }
        Scan::Match(at + len + usize::from(text[len..].starts_with('-')))
    }),
    Field::new("ANY", ".b", |h, at| {
        let Ok(text) = std::str::from_utf8(&h[at..]) else {
            return Scan::Defer;
        };
        match text.chars().next() {
            Some(c) if c != '\n' && text[c.len_utf8()..].starts_with('b') => {
                Scan::Match(at + c.len_utf8() + 1)
            }
            _ => Scan::NoMatch,
        }
    }),
    // Two names whose match keeps its end under `atomic_number`.
    Field::new("BASE10NUM", "[0-9]+", |h, at| {
        run(h, at, 1, u8::is_ascii_digit)
    }),
    Field::new("NUMBER", "[0-9]+a?", |h, at| {
        match run(h, at, 1, u8::is_ascii_digit) {
            Scan::Match(end) => Scan::Match(end + usize::from(h[end..].starts_with(b"a"))),
            scan => scan,
        }
    }),
];

/// Lines of what the regexes above read.
fn small_line() -> impl Strategy<Value = Vec<u8>> {
    let odd = prop_oneof![5 => Just(None), 1 => (0..12_usize).prop_map(Some)];
    let text = prop_oneof![3 => "[ab1 ,]{0,9}", 1 => "[abAB12 ,x%:_.\u{e9}\n-]{0,12}"];
    (text, odd).prop_map(|(text, odd)| broken(text.into_bytes(), odd))
}

#[test]
fn a_field_gives_its_regexs_answer_wherever_a_pattern_puts_it() {
    let lines = draws(600, &small_line());
    for field in REGEXES {
        agrees(field, &lines).unwrap_or_else(|why| panic!("{}: {why}", field.name));
    }
    agrees(&OFFICE, &draws(1500, &stock_line())).unwrap();
}

/// The comparison sees a scan that disagrees with its regex in a small way.
#[test]
fn the_comparison_catches_a_scan_that_isnt_exact() {
    static BYTE_SHORT: Field = Field::new("CODE", "[ab]+1?", |h, at| {
        match run(h, at, 1, |b| matches!(b, b'a' | b'b')) {
            // It forgets the digit after two letters.
            Scan::Match(end) if end - at < 2 => {
                Scan::Match(end + usize::from(h[end..].starts_with(b"1")))
            }
            scan => scan,
        }
    });
    assert!(agrees(&BYTE_SHORT, &draws(4000, &small_line())).is_err());
}

/// An end that can't be one is the regex's to give, on any line.
#[test]
fn a_bad_end_is_read_from_the_regex() {
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    static BROKEN: AtomicUsize = AtomicUsize::new(0);
    let regex = "[ab\u{e9}]+[0-9]?";
    let scans: [fn(&[u8], usize) -> Scan; 6] = [
        |_, at| Scan::Match(at),
        |_, _| Scan::Match(usize::MAX),
        |h, _| Scan::Match(h.len() + 1),
        |_, at| at.checked_sub(1).map_or(Scan::Defer, Scan::Match),
        |h, at| {
            let inside = h[at..].iter().position(|b| b & 0xC0 == 0x80);
            inside.map_or(Scan::Defer, |i| Scan::Match(at + i))
        },
        |h, _| {
            ASKED.fetch_add(1, Ordering::Relaxed);
            BROKEN.fetch_add(
                usize::from(std::str::from_utf8(h).is_err()),
                Ordering::Relaxed,
            );
            Scan::Defer
        },
    ];
    let mut lines = draws(600, &small_line());
    lines.extend(["", "\u{e9}", "a\u{e9}1 b", "\u{e9}\u{e9},a"].map(Vec::from));
    for (i, scan) in scans.into_iter().enumerate() {
        agrees(leaked("CODE", regex, scan), &lines).unwrap_or_else(|why| panic!("{i}: {why}"));
    }
    assert!(ASKED.load(Ordering::Relaxed) > 0);
    // A scan never sees a line that isn't valid UTF-8.
    assert_eq!(BROKEN.load(Ordering::Relaxed), 0);
}

/// A pattern the steps run asks the developer's scan, whatever name and regex
/// the field has, and one they don't is the regex's.
#[test]
fn a_pattern_the_steps_run_asks_the_developers_scan() {
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let asked = |_: &[u8], _: usize| {
        ASKED.fetch_add(1, Ordering::Relaxed);
        Scan::Defer
    };
    let mut native = 0;
    for f in FIELDS.iter().chain(REGEXES) {
        let library = library_of(leaked(f.name, f.regex, asked));
        for (i, reading) in READINGS.iter().enumerate() {
            let start = Grok::builder("grok:asked").library(library.clone());
            let start = start.pattern(format!("^%{{{}:v}} ", f.name));
            let Ok(grok) = reading(start).build() else {
                continue;
            };
            assert_eq!(grok.custom_parts().len(), 1, "{} {i}", f.name);
            let before = ASKED.load(Ordering::Relaxed);
            ask(&grok, b"a1 ").unwrap();
            let runs = ASKED.load(Ordering::Relaxed) > before;
            assert_eq!(runs, grok.blocked()[0].is_none(), "{} {i}", f.name);
            native += usize::from(runs);
        }
    }
    assert!(native > 100, "{native}");
}

#[test]
fn a_replacement_reaches_every_reference_to_its_name_and_no_other() {
    let mut library = library_of(&OFFICE);
    let line = b"8.8.8.8 up";
    assert_eq!(ask(&grok("^%{IPV4:ip} up$", &library), line), Ok(None));
    // `IP` holds its own copy of the address.
    let ip = grok("^%{IP:ip} up$", &library);
    assert_eq!(ask(&ip, line), found(&[("ip", "8.8.8.8")]));
    assert_eq!(ip.custom_parts(), []);
    library.add("PEER", "peer=%{IPV4:ip}");
    library.add("ALSO", "%{IPV4}");
    let near = found(&[("ip", "10.8.8.8")]);
    let peer = grok("^%{PEER}$", &library);
    assert_eq!(ask(&peer, b"peer=8.8.8.8"), Ok(None));
    assert_eq!(ask(&peer, b"peer=10.8.8.8"), near);
    assert_eq!(peer.custom_parts().len(), 1);
    let also = grok("^%{ALSO:ip} up$", &library);
    assert_eq!(ask(&also, line), Ok(None));
    assert_eq!(ask(&also, b"10.8.8.8 up"), near);
}

fn part(p: &CustomPart) -> (&str, bool) {
    (&p.name, p.replaced)
}

#[test]
fn a_name_is_added_once_and_replaced_only_when_held() {
    static ASSET: Field = Field::new("ASSET", "[A-Z]{2}[0-9]{4}", never);
    let taken = |name: &str| Err(GrokError::Taken(name.to_owned()));
    let mut library = Library::default();
    assert_eq!(library.add_field(&OFFICE), taken("IPV4"));
    // A definition of patterns alone holds its name too.
    let log = leaked("COMBINEDAPACHELOG", "a", never);
    assert_eq!(library.add_field(log), taken("COMBINEDAPACHELOG"));
    let refused = library.add_field(&OFFICE).unwrap_err();
    assert_eq!(refused.class(), ErrorClass::Refused);
    assert!(refused.to_string().contains("\"IPV4\""), "{refused}");
    let missing = library.replace_field(&ASSET);
    assert_eq!(missing, Err(GrokError::Unknown("ASSET".to_owned())));
    library.add_field(&ASSET).unwrap();
    assert_eq!(library.add_field(&ASSET), taken("ASSET"));
    library.replace_field(&ASSET).unwrap();
    library.replace_field(&OFFICE).unwrap();
    assert_eq!(library.get("ASSET"), Some(ASSET.regex));

    let list = grok("^%{IPV4:ip} %{ASSET:a} %{INT:n}", &library);
    let parts: Vec<_> = list.custom_parts().iter().map(part).collect();
    assert_eq!(parts, [("ASSET", false), ("IPV4", true)]);
    assert_eq!(grok("^%{INT:n}", &library).custom_parts(), []);

    // A definition added since takes the field's place, scan and all.
    let mut empty = Library::empty();
    empty.add_field(&ASSET).unwrap();
    let mine = grok("^%{ASSET:a}", &empty);
    assert_eq!(ask(&mine, b"AB1234"), Ok(None));
    assert_eq!(part(&mine.custom_parts()[0]), ("ASSET", false));
    empty.add("ASSET", "[A-Z0-9]+");
    let theirs = grok("^%{ASSET:a}", &empty);
    assert_eq!(ask(&theirs, b"AB1234"), found(&[("a", "AB1234")]));
    assert_eq!(theirs.custom_parts(), []);
    let mut same = Library::empty();
    same.add_field(&ASSET).unwrap();
    same.add("ASSET", ASSET.regex);
    let theirs = grok("^%{ASSET:a}", &same);
    assert_eq!(ask(&theirs, b"AB1234"), found(&[("a", "AB1234")]));
    assert_eq!(theirs.custom_parts(), []);
    // A parser built before keeps what it was built with.
    assert_eq!(ask(&mine, b"AB1234"), Ok(None));
}

/// Text that only looks like a reference uses no field.
#[test]
fn a_field_is_listed_only_where_a_pattern_refers_to_it() {
    let library = library_of(leaked("ASSET", "[A-Z]{2}", never));
    for pattern in [r"^\%{ASSET}", "^[%{ASSET}]"] {
        let built = Grok::builder("grok:text").library(library.clone());
        if let Ok(grok) = built.dialect(Dialect::Oniguruma).pattern(pattern).build() {
            assert_eq!(grok.custom_parts(), [], "{pattern}");
        }
    }
    assert_eq!(grok("^[%{ASSET}]", &library).custom_parts(), []);
}

/// An alias can be a field, and its references find it there.
#[test]
fn a_field_in_an_alias_library_runs() {
    let mut aliases = Library::empty();
    aliases.add_field(&OFFICE).unwrap();
    aliases.add("PEER", "peer=%{IPV4:ip}");
    let start = Grok::builder("grok:alias").aliases(aliases);
    let grok = start.pattern("^%{PEER} %{IPORHOST:h}$").build().unwrap();
    let near = found(&[("h", "8.8.8.8"), ("ip", "10.8.8.8")]);
    assert_eq!(ask(&grok, b"peer=10.8.8.8 8.8.8.8"), near);
    assert_eq!(ask(&grok, b"peer=8.8.8.8 8.8.8.8"), Ok(None));
    let parts: Vec<_> = grok.custom_parts().iter().map(part).collect();
    assert_eq!(parts, [("IPV4", true)]);
}

#[test]
fn a_name_no_pattern_can_refer_to_is_an_error() {
    for name in ["", "a:b", "a{b", "a}b", "a=b", "a%b"] {
        let refused = Library::default().add_field(leaked(name, "a", never));
        assert_eq!(refused, Err(GrokError::Malformed(name.to_owned())));
    }
    // A count of `%` reads as a reference too, as it does in Logstash.
    for (pattern, name) in [("a%{2}", "2"), ("a%{1,2}", "1,2")] {
        let refused = Grok::builder("grok:count").pattern(pattern).build();
        let unknown = GrokError::Unknown(name.to_owned());
        assert!(
            matches!(&refused, Err(GrokBuildError::Expand { source, .. }) if *source == unknown),
            "{refused:?}"
        );
        let mut library = Library::default();
        library.add(name, "b");
        assert_eq!(ask(&grok(pattern, &library), b"ab"), found(&[]));
    }
}

/// A field's regex is Rust's, so a count of `%` in it is a count. The first
/// pattern runs the scan and the rest run the regex.
#[test]
fn a_count_of_percent_in_a_fields_regex_is_a_count() {
    let field = leaked("PCT", "%{2}", |h, at| match h[at..] {
        [b'%', b'%', ..] => Scan::Match(at + 2),
        _ => Scan::NoMatch,
    });
    let mut library = library_of(field);
    library.add("SIGN", "%{PCT}");
    let want = found(&[("v", "%%")]);
    for pattern in ["^%{PCT:v}$", "^%{PCT:v}%*$", r"^%{SIGN:v}\x24?$"] {
        assert_eq!(ask(&grok(pattern, &library), b"%%"), want, "{pattern}");
        assert_eq!(ask(&grok(pattern, &library), b"%"), Ok(None), "{pattern}");
    }
}

/// Code generated for a stock pattern never answers for a replacement in it.
#[test]
fn a_stock_pattern_runs_the_replacement() {
    let log = "^%{COMBINEDAPACHELOG}$";
    let line =
        br#"8.8.8.8 - - [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.0" 200 2326 "-" "curl/8""#;
    let stock = Grok::builder("grok:stock").pattern(log).build().unwrap();
    let date = field("HTTPDATE").unwrap();
    let mine = |scan| grok(log, &library_of(leaked("HTTPDATE", date.regex, scan)));
    assert!(ask(&stock, line).unwrap().is_some());
    assert_eq!(ask(&mine(date.scan), line), ask(&stock, line));
    assert_eq!(ask(&mine(never), line), Ok(None));
    // A replacement the pattern doesn't reach changes none of its plan.
    let unused = grok(log, &library_of(&OFFICE));
    assert_eq!(unused.explain(), grok(log, &Library::default()).explain());
}

/// Every way a pattern is built asks the field.
#[test]
fn every_option_runs_the_replacement() {
    let library = library_of(&OFFICE);
    let start = || {
        let start = Grok::builder("grok:options").library(library.clone());
        start.pattern("%{IPV4:ip} up")
    };
    let near = found(&[("ip", "10.8.8.8")]);
    for (what, g) in [
        ("plain", start()),
        ("strict", start().strict(true)),
        ("drop_empty", start().drop_empty(true)),
        ("lossy", start().lossy_utf8(true)),
        ("shadow", start().shadow(NonZeroU32::MIN)),
        ("onig", start().dialect(Dialect::Oniguruma)),
        ("pcre", start().dialect(Dialect::Pcre)),
        ("atomic", start().atomic_number(true)),
        ("unknown", start().unknown(".+?")),
        ("validate", start().validate(true)),
        ("zone", start().wide_ipv6_zone(true)),
        ("whole", start().span(Span::Whole)),
    ] {
        let g = g.build().unwrap();
        // Enough records for the score, the DFA and the shadow to settle.
        for _ in 0..100 {
            assert_eq!(ask(&g, b"8.8.8.8 up"), Ok(None), "{what}");
            assert_eq!(ask(&g, b"10.8.8.8 up"), near, "{what}");
        }
    }
    let lossy = start().lossy_utf8(true).build().unwrap();
    assert_eq!(ask(&lossy, b"\xff 8.8.8.8 up"), Ok(None));
    assert_eq!(ask(&lossy, b"\xff 10.8.8.8 up"), near);
}

/// `node` and a number.
fn node(line: &[u8], at: usize) -> Scan {
    let digits = line.get(at..).and_then(|rest| rest.strip_prefix(b"node"));
    let n = digits.map_or(0, |d| d.iter().take_while(|b| b.is_ascii_digit()).count());
    if n == 0 {
        Scan::NoMatch
    } else {
        Scan::Match(at + 4 + n)
    }
}

/// The options that swap in a definition of grippo's own leave a developer's be,
/// however it was put there and whether a pattern or a definition names it, and
/// still change the names around it.
#[test]
fn an_option_never_puts_a_definition_back_over_a_replacement() {
    const NODE: &str = "node[0-9]+";
    type Put = fn(&mut Library, &str);
    let puts: [(&str, Put); 3] = [
        ("add", |library, name| library.add(name, NODE)),
        ("add_file", |library, name| {
            library.add_file(&format!("{name} {NODE}"));
        }),
        ("replace_field", |library, name| {
            library.replace_field(leaked(name, NODE, node)).unwrap();
        }),
    ];
    let v6 = found(&[("ip", "2001:db8::1")]);
    for name in ["IP", "IPV6", "IPORHOST"] {
        for (validate, wide) in [(true, false), (false, true), (true, true)] {
            for pattern in [format!("^%{{{name}:ip}} up$"), "^%{NESTED:ip} up$".into()] {
                let build = |library: &Library, pattern: &str| {
                    let mut library = library.clone();
                    library.add("NESTED", format!("(?:%{{{name}}})"));
                    let start = Grok::builder("grok:options").library(library);
                    let start = start.validate(validate).wide_ipv6_zone(wide);
                    start.pattern(pattern).build()
                };
                let stock = build(&Library::default(), &pattern).unwrap();
                assert_eq!(ask(&stock, b"2001:db8::1 up"), v6, "{pattern}");
                for (how, put) in puts {
                    let what = format!("{how} {name} {validate} {wide} {pattern}");
                    let mut own = Library::default();
                    put(&mut own, name);
                    let mine = build(&own, &pattern).unwrap();
                    assert_eq!(ask(&mine, b"node7 up"), found(&[("ip", "node7")]), "{what}");
                    assert_eq!(ask(&mine, b"2001:db8::1 up"), Ok(None), "{what}");
                    let fields = usize::from(how == "replace_field");
                    assert_eq!(mine.custom_parts().len(), fields, "{what}");
                    let other = if name == "IP" { "IPV6" } else { "IP" };
                    let other = build(&own, &format!("^%{{{other}:ip}}")).unwrap();
                    let zone = if wide {
                        "fe80::1%eth0 up"
                    } else {
                        "fe80::1%eth0"
                    };
                    assert_eq!(
                        ask(&other, b"fe80::1%eth0 up"),
                        found(&[("ip", zone)]),
                        "{what}"
                    );
                }
                let empty = build(&Library::empty(), &pattern);
                assert!(
                    empty.is_err(),
                    "an option defined {name} in an empty library"
                );
            }
        }
    }
    // An atomic number is the developer's own `NUMBER` read as an atom.
    let mut own = Library::default();
    own.add("NUMBER", NODE);
    let start = Grok::builder("grok:options")
        .library(own)
        .atomic_number(true);
    let mine = start
        .backtracking_pattern("^%{NUMBER:n} up$")
        .build()
        .unwrap();
    assert_eq!(ask(&mine, b"node7 up"), found(&[("n", "node7")]));
    assert_eq!(ask(&mine, b"7 up"), Ok(None));
}

/// A field's regex breaks the way a definition's does, when a pattern uses it.
#[test]
fn a_regex_that_doesnt_build_is_the_patterns_error() {
    let library = library_of(leaked("BAD", "(", never));
    let start = || Grok::builder("grok:bad").library(library.clone());
    let refused = start().pattern("%{BAD:b}").build();
    assert!(
        matches!(refused, Err(GrokBuildError::Regex(_))),
        "{refused:?}"
    );
    assert!(start().pattern("%{INT:n}").build().is_ok());
}

/// Options that hold `f` under `name`, in place of what holds it.
fn with(
    name: &str,
    f: impl Fn(&[Value<'_>]) -> Result<Value<'static>, CallError> + Clone + Send + Sync + 'static,
) -> Options {
    let mut options = Options::default().with_fallback(Fallback::Cel);
    if let Err(FunctionError::Taken(_)) = options.add_function(name, f.clone()) {
        options.replace_function(name, f).unwrap();
    }
    options
}

/// Parsers and programs side by side, on many threads: neither sees the
/// other's replacement.
#[test]
fn nothing_added_reaches_another_parser_or_program() {
    let (own, plain) = (library_of(&OFFICE), Library::default());
    let mine = with("size", |_| Ok(Value::Int(-1)));
    let stock = Options::default().with_fallback(Fallback::Cel);
    // `size(a) + 1` is text only cel runs, so both programs have an environment.
    let text = "size(a) + 1";
    std::thread::scope(|s| {
        for turn in 0..8 {
            let (own, plain, mine, stock) = (&own, &plain, &mine, &stock);
            s.spawn(move || {
                for _ in 0..20 {
                    let build = |library| grok("^%{IPV4:ip} %{GREEDYDATA:m}", library);
                    let (a, b) = if turn % 2 == 0 {
                        let a = build(own);
                        (a, build(plain))
                    } else {
                        let b = build(plain);
                        (build(own), b)
                    };
                    assert_eq!(ask(&a, b"8.8.8.8 up"), Ok(None));
                    let want = found(&[("ip", "8.8.8.8"), ("m", "up")]);
                    assert_eq!(ask(&b, b"8.8.8.8 up"), want);
                    let a = ValueProgram::compile_with(text, mine).unwrap();
                    let b = ValueProgram::compile_with(text, stock).unwrap();
                    assert_eq!(a.eval(br#"{"a":"xyz"}"#), Ok(Value::Int(0)));
                    assert_eq!(b.eval(br#"{"a":"xyz"}"#), Ok(Value::Int(4)));
                }
            });
        }
    });
}

#[test]
fn a_function_is_added_once_and_replaced_only_when_held() {
    let f = |_: &[Value<'_>]| Ok(Value::Int(7));
    let mut options = Options::default();
    let taken = |name: &str| Err(FunctionError::Taken(name.to_owned()));
    for name in ["size", "startsWith"] {
        assert_eq!(options.add_function(name, f), taken(name));
        options.replace_function(name, f).unwrap();
    }
    // No value of ours can hold what these take.
    for name in ["getFullYear", "getHours", "hasValue"] {
        assert_eq!(options.add_function(name, f), taken(name));
        let refused = options.replace_function(name, f).unwrap_err();
        assert_eq!(refused, FunctionError::Argument(name.to_owned()));
        assert_eq!(refused.class(), ErrorClass::Refused);
    }
    // Text that calls one needs cel, which `Refuse` says no to.
    for text in ["size(a) == 7", "a.startsWith('b')"] {
        let refused = Program::compile_with(text, &options).unwrap_err();
        assert_eq!(refused.class(), ErrorClass::Refused, "{text}");
        let refused = ValueProgram::compile_with(text, &options).unwrap_err();
        assert_eq!(refused.class(), ErrorClass::Refused, "{text}");
        let set = ProgramSet::compile(&["a == 1", text], &options).unwrap();
        assert_eq!(set.refused().len(), 1, "{text}");
    }
    options.fallback = Fallback::Cel;
    let missing = Err(FunctionError::Missing("seven".to_owned()));
    assert_eq!(options.replace_function("seven", f), missing);
    options.add_function("seven", f).unwrap();
    assert_eq!(options.add_function("seven", f), taken("seven"));
    for word in [
        "",
        "a-b",
        "a.b",
        "a b",
        "a(",
        "1st",
        "\u{e9}",
        "has",
        "map",
        "in",
        "type",
        "existsOne",
        "true",
        "null",
        "`a`",
        "\"a\"",
        "package",
    ] {
        let reserved = Err(FunctionError::Reserved(word.to_owned()));
        assert_eq!(options.add_function(word, f), reserved);
        assert_eq!(options.replace_function(word, f), reserved);
    }
    let parts = |text: &str| {
        let p = Program::compile_with(text, &options).unwrap();
        let parts = p
            .custom_parts()
            .iter()
            .map(|p| (p.name.clone(), p.replaced));
        (parts.collect::<Vec<_>>(), p.engine())
    };
    let both = vec![("size".to_owned(), true), ("seven".to_owned(), false)];
    assert_eq!(
        parts("seven() == size(a) && size(b) == 7"),
        (both, Engine::Cel)
    );
    assert_eq!(parts("a == 7"), (vec![], Engine::Lowered));

    // A program keeps the function it was compiled with.
    let one = ValueProgram::compile_with("seven()", &options).unwrap();
    options
        .replace_function("seven", |_| Ok(Value::Int(8)))
        .unwrap();
    let two = ValueProgram::compile_with("seven()", &options).unwrap();
    assert_eq!(
        (one.eval(b"{}"), two.eval(b"{}")),
        (Ok(Value::Int(7)), Ok(Value::Int(8)))
    );
    assert_eq!(part(&two.custom_parts()[0]), ("seven", false));
}

#[test]
fn a_function_is_called_plainly_or_on_a_value() {
    let mut options = with("join", |args| {
        let mut out = String::new();
        for arg in args {
            out += arg.as_str().ok_or(CallError::Type)?;
        }
        Ok(Value::Str(out.into()))
    });
    let two = |args: &[Value<'_>]| Ok(Value::Bool(args.len() == 2));
    options.replace_function("startsWith", two).unwrap();
    let yes = |_: &[Value<'_>]| Ok(Value::Bool(true));
    options.replace_function("matches", yes).unwrap();
    let json = br#"{"a":"x","b":"y","l":["p","q"],"o":{"k":"z"}}"#;
    let text = |t: &str| Ok::<Value<'_>, EvalError>(Value::Str(t.to_owned().into()));
    let yes = || Ok(Value::Bool(true));
    for (expr, want) in [
        ("join(a, b)", text("xy")),
        (".join(a, b)", text("xy")),
        ("a.join(b)", text("xy")),
        ("o.k.join(b, a)", text("zyx")),
        ("join()", text("")),
        ("join(a, join(b, b)) + a", text("xyyx")),
        ("l.map(e, e.join(a))[1]", text("qx")),
        ("l.exists(e, join(e, a) == 'qx')", yes()),
        ("has(o.k) ? join(o.k) : a", text("z")),
        // Past the arguments the stack holds.
        ("join(a, b, a, b, a, b)", text("xyxyxy")),
        // The lowering's own form, and one cel's method holds.
        ("a.startsWith('never')", yes()),
        // A replaced matches() is no regex, so it needs no leave to run one.
        ("a.matches('(')", yes()),
        // cel evaluates a method's arguments before its receiver.
        ("none.startsWith(1 / 0)", Err(EvalError::OutOfRange)),
        ("(1 / 0).startsWith(none)", Err(EvalError::MissingRoot)),
        ("none.join(a, 1 / 0)", Err(EvalError::OutOfRange)),
        ("none.join(1 / 0, none)", Err(EvalError::OutOfRange)),
        ("none.join()", Err(EvalError::MissingRoot)),
        ("a.join()", text("x")),
        // A global function's arguments stay in the order written.
        ("startsWith(none, 1 / 0)", Err(EvalError::MissingRoot)),
        ("join(1 / 0, none)", Err(EvalError::OutOfRange)),
        ("join(b) + b.join() + b.join(a)", text("yyyx")),
    ] {
        let p = ValueProgram::compile_with(expr, &options).unwrap();
        assert_eq!(p.eval(json), want, "{expr}");
        assert_eq!(p.engine(), Engine::Cel, "{expr}");
    }
    // Text that calls none of them is lowered as ever.
    let p = Program::compile_with("a == 'x' && b.contains('y')", &options).unwrap();
    assert_eq!((p.eval(json), p.engine()), (Outcome::True, Engine::Lowered));
}

#[test]
fn a_replaced_function_keeps_its_place() {
    let one = |_: &[Value<'_>]| Ok(Value::Int(1));
    let mut options = with("a", one);
    options.add_function("b", one).unwrap();
    options.replace_function("a", one).unwrap();
    let program = Program::compile_with("b() == a()", &options).unwrap();
    let names: Vec<&str> = program.custom_parts().iter().map(|p| &*p.name).collect();
    assert_eq!(names, ["a", "b"]);
}

#[test]
fn a_function_takes_and_gives_every_kind_of_value() {
    let mut options = with("same", |args| match args {
        [Value::Null] => Ok(Value::Null),
        [Value::Bool(b)] => Ok(Value::Bool(*b)),
        [Value::Int(n)] => Ok(Value::Int(*n)),
        [Value::UInt(n)] => Ok(Value::UInt(*n)),
        [Value::Float(n)] => Ok(Value::Float(*n)),
        [Value::Str(s)] => Ok(Value::Str(s.to_string().into())),
        [Value::List(s)] => Ok(Value::List(s.to_string().into())),
        [Value::Map(s)] => Ok(Value::Map(s.to_string().into())),
        _ => Err(CallError::Type),
    });
    let bad = |args: &[Value<'_>]| match args {
        [Value::Int(0)] => Err(CallError::Range),
        [Value::Int(1)] => Err(CallError::Failed),
        [Value::Int(2)] => Ok(Value::List("{".into())),
        [Value::Int(3)] => Ok(Value::Map("7".into())),
        [Value::Int(4)] => Ok(Value::List("{}".into())),
        [Value::Int(5)] => Ok(Value::Map("[]".into())),
        [Value::Int(6)] => Ok(Value::List("[1] 2".into())),
        _ => Err(CallError::Type),
    };
    options.add_function("bad", bad).unwrap();
    let eval = |text: &str, options: &Options| {
        let p = ValueProgram::compile_with(text, options).unwrap();
        p.eval(b"{}").map(|v| format!("{v:?}"))
    };
    let fallback = Options::default().with_fallback(Fallback::Cel);
    for text in [
        "null",
        "true",
        "-3",
        "3u",
        "1.5",
        "'x'",
        "[1,'a']",
        "{'a':[1]}",
    ] {
        let same = eval(&format!("same({text})"), &options);
        assert_eq!(same, eval(text, &fallback), "{text}");
    }
    for (text, why) in [
        ("bad(0)", EvalError::OutOfRange),
        ("bad(1)", EvalError::Function),
        ("bad(2)", EvalError::Function),
        ("bad(3)", EvalError::Function),
        ("bad(4)", EvalError::Function),
        ("bad(5)", EvalError::Function),
        ("bad(6)", EvalError::Function),
        ("bad('x')", EvalError::TypeMismatch),
        ("bad(1, 2)", EvalError::TypeMismatch),
        ("same(optional.of(1))", EvalError::TypeMismatch),
        // Bytes and a duration have no form in grippo's value.
        ("same(b'x')", EvalError::TypeMismatch),
        ("same(duration('1s'))", EvalError::TypeMismatch),
        ("same(absent)", EvalError::MissingRoot),
        // What JSON can't hold is the same error with or without the call.
        ("same([1.0 / 0.0])", EvalError::OutOfRange),
        ("same({1: 'a', '1': 'b'})", EvalError::DuplicateKey),
    ] {
        assert_eq!(eval(text, &options), Err(why), "{text}");
    }
}

#[test]
fn a_set_and_a_shared_read_use_the_functions_too() {
    let options = with("size", |_| Ok(Value::Int(9)));
    let texts = ["a == 'x'", "size(a) == 9", "size(a) == 1", "size(a) == "];
    let set = ProgramSet::compile(&texts, &options).unwrap();
    let mut out = Vec::new();
    set.matching(br#"{"a":"x"}"#, &mut out);
    assert_eq!(out, [0, 1]);
    assert_eq!(set.refused().len(), 1);
    assert_eq!(set.refused()[0].0, 3);
    // The paths a caller has to give the set hold the ones a function reads.
    let texts = ["a == 'x'", "size(b.c) == 9", "size(a) == 9"];
    let set = ProgramSet::compile(&texts, &options).unwrap();
    let reads: Vec<String> = set.reads().map(|path| path.join(".")).collect();
    assert_eq!(reads, ["a", "b.c"]);
    let long = format!("size('{}') == 9", "x".repeat(100_001));
    let refused = Program::compile_with(&long, &options).unwrap_err();
    assert_eq!(refused.class(), ErrorClass::Limit);
}

/// A text that calls a developer's function reads its own paths, so it takes
/// none of the set's, and the text past the limit is still the one named.
#[test]
fn a_set_past_its_field_limit_says_so_with_functions_too() {
    let options = with("size", |_| Ok(Value::Int(9)));
    let mut texts: Vec<String> = (0..MAX_SET_FIELDS).map(|i| format!("f{i} == 1")).collect();
    texts.push("size(mine) == 9".to_owned());
    let set = ProgramSet::compile(&texts, &options).unwrap();
    assert_eq!(set.refused().len(), 0);
    texts.push("one_more == 1".to_owned());
    let refused = ProgramSet::compile(&texts, &options).unwrap_err();
    assert_eq!(refused.index, MAX_SET_FIELDS + 1);
}

/// A name inside a qualified one is cel's function, so the text gets what it
/// gets with no function added.
#[test]
fn a_qualified_call_is_never_a_developers() {
    let with = with("of", |_| Ok(Value::Int(1)));
    for text in [
        "optional.of(1).hasValue()",
        "optional.of(1",
        "of",
        "of == 1 &&",
    ] {
        for fallback in [Fallback::Refuse, Fallback::Cel] {
            let answer = |o: &Options| {
                let options = o.clone().with_fallback(fallback);
                let built = Program::compile_with(text, &options).map_err(|e| e.to_string());
                built.map(|p| (p.eval(b"{}"), p.engine(), p.custom_parts().len()))
            };
            assert_eq!(answer(&with), answer(&Options::default()), "{text}");
        }
    }
    let p = ValueProgram::compile_with("a.of()", &with).unwrap();
    assert_eq!(p.eval(br#"{"a":2}"#), Ok(Value::Int(1)));
}

/// A function is the caller's own code: its panic is the caller's, and the
/// program is whole after it.
#[test]
fn a_functions_panic_reaches_the_caller() {
    let options = with("check", |args| match args {
        [Value::Int(n)] if *n > 0 => Ok(Value::Bool(true)),
        _ => panic!("not a count"),
    });
    let p = Program::compile_with("check(n) || check(n)", &options).unwrap();
    for _ in 0..3 {
        let caught = std::panic::catch_unwind(|| p.eval(br#"{"n":0}"#)).unwrap_err();
        assert_eq!(caught.downcast_ref(), Some(&"not a count"));
        assert_eq!(p.eval(br#"{"n":1}"#), Outcome::True);
    }
}

/// The scratch a program borrows for a record is never the one its function's
/// own program or parser borrows.
#[test]
fn a_function_can_use_grippo_itself() {
    let inner = with("half", |args| match args {
        [Value::Int(n)] => Ok(Value::Int(n / 2)),
        _ => Err(CallError::Type),
    });
    let half = std::sync::Arc::new(ValueProgram::compile_with("half(size(a))", &inner).unwrap());
    let word = std::sync::Arc::new(grok("%{WORD:w}$", &Library::default()));
    let options = with("outer", move |args| {
        let [Value::Str(text)] = args else {
            return Err(CallError::Type);
        };
        let Some((_, fields)) = ask(&word, text.as_bytes()).map_err(|_| CallError::Failed)? else {
            return Err(CallError::Range);
        };
        let record = format!(r#"{{"a":"{}"}}"#, fields[0].1);
        let value = half
            .eval(record.as_bytes())
            .map_err(|_| CallError::Failed)?;
        value.as_i64().map(Value::Int).ok_or(CallError::Type)
    });
    let p = ValueProgram::compile_with("outer(a) + outer(b) + size(c)", &options).unwrap();
    let line = br#"{"a":"x four","b":"sixsix","c":"xyz"}"#;
    assert_eq!(p.eval(line), Ok(Value::Int(2 + 3 + 3)));
}

const fn unwinds<T: Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}

/// The traits a parser and a program had before they could hold a developer's
/// code.
const _: () = {
    // `Grok` isn't one with the metrics feature, whose counters aren't.
    #[cfg(not(feature = "metrics"))]
    unwinds::<Grok>();
    unwinds::<GrokBuilder>();
    unwinds::<Library>();
    unwinds::<Options>();
    unwinds::<Program>();
    unwinds::<ValueProgram>();
    unwinds::<ProgramSet>();
};

#[test]
fn the_example_keeps_the_office_orders_with_a_good_check_digit() {
    let kept = example::office_orders(&[
        "SO1234561 from 10.1.2.3 asset AB1234",
        "SO1234562 from 10.1.2.3 asset AB1234",
        "SO11 from 10.1.2.3 asset AB1234",
        "SO1234561 from 8.8.8.8 asset AB1234",
        "SO1234561 from 172.16.0.1 asset AB1234",
        "SO1234561 from 10.1.2.3 asset A12345",
        // Pasted into a JSON record, each of these would hold a good order.
        r#"SO1234561","a":"b from 10.1.2.3 asset AB1234"#,
        r"SO123\u0034561 from 10.1.2.3 asset AB1234",
        "no order here",
    ]);
    assert_eq!(kept.unwrap(), ["SO1234561 from 10.1.2.3 on AB1234"]);
}

#[test]
fn the_two_sides_of_the_worked_bench_give_one_answer() {
    #[cfg(feature = "check")]
    grippo::check::field(&part::PART, part::VALUES).require();
    let (part, rival) = (part::part(), part::rival());
    for (value, end) in part::VALUES.iter().zip([2, 2, 0, 0]) {
        assert_eq!((part(value), rival(value)), (end, end), "{value}");
    }
}
