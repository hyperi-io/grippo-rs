// Project:   grippo
// File:      crates/grippo/tests/regex_drop_in.rs
// Purpose:   grippo::regex against the regex crate, pattern by pattern
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo::regex` gives the regex crate's answer: each pattern and text here goes through both,
//! and every span, group, error and panic has to agree.
//!
//! `scripts/regex_tests.py` runs the regex crate's own tests on it.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test fails by panicking"
)]

use std::borrow::Cow;
use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, RefUnwindSafe, UnwindSafe, catch_unwind};

use grippo::Tier;
use grippo::regex as ours;
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

/// The builder settings of one regex, `None` for one left at its default.
#[derive(Debug, Clone, Default)]
struct Settings {
    unicode: Option<bool>,
    case_insensitive: Option<bool>,
    multi_line: Option<bool>,
    dot_matches_new_line: Option<bool>,
    crlf: Option<bool>,
    line_terminator: Option<u8>,
    swap_greed: Option<bool>,
    ignore_whitespace: Option<bool>,
    octal: Option<bool>,
    size_limit: Option<usize>,
    dfa_size_limit: Option<usize>,
    nest_limit: Option<u32>,
}

/// Builds with each setting given, whichever crate the builder is from.
macro_rules! built {
    ($builder:expr, $settings:expr) => {
        built!(
            $builder,
            $settings,
            unicode,
            case_insensitive,
            multi_line,
            dot_matches_new_line,
            crlf,
            line_terminator,
            swap_greed,
            ignore_whitespace,
            octal,
            size_limit,
            dfa_size_limit,
            nest_limit
        )
    };
    ($builder:expr, $settings:expr, $($name:ident),+) => {{
        let mut builder = $builder;
        $(if let Some(value) = $settings.$name {
            builder.$name(value);
        })+
        builder.build()
    }};
}

/// Every replacement `$krate` makes in `$hay`: templates, literal text and functions, with the
/// count of matches capped or not.
macro_rules! replaced {
    ($krate:path, $re:expr, $hay:expr, $templates:expr) => {{
        use $krate as krate;
        let mut all = Vec::new();
        for limit in 0..3 {
            for template in $templates {
                all.push($re.replacen($hay, limit, template));
                all.push($re.replacen($hay, limit, krate::NoExpand(template)));
                let mut by_ref = template;
                all.push($re.replacen($hay, limit, krate::Replacer::by_ref(&mut by_ref)));
            }
            all.push($re.replacen($hay, limit, |caps: &krate::Captures<'_>| {
                format!("{caps:?}")
            }));
        }
        all.push($re.replace($hay, $templates[0]));
        all.push($re.replace_all($hay, $templates[0].to_owned()));
        all.into_iter()
            .map(|text| (matches!(text, Cow::Borrowed(_)), text.into_owned()))
            .collect::<Vec<_>>()
    }};
}

/// The checks of one haystack type, as the two crates share names and no trait.
macro_rules! haystack {
    ($kind:ident, $ours:path, $theirs:path, $text:ty, $templates:expr) => {
        mod $kind {
            use $ours as ours;
            use $theirs as theirs;

            use super::*;

            /// Both crates on `pattern`, `None` where both refuse it with one error.
            pub fn build(
                pattern: &str,
                settings: &Settings,
            ) -> Result<Option<(ours::Regex, theirs::Regex)>, TestCaseError> {
                both(
                    built!(ours::RegexBuilder::new(pattern), settings),
                    built!(theirs::RegexBuilder::new(pattern), settings),
                )
            }

            /// Every search of both crates on `hay`, from its start and from each byte of it.
            pub fn agree(
                ours: &ours::Regex,
                theirs: &theirs::Regex,
                hay: &$text,
            ) -> Result<(), TestCaseError> {
                let at = format!("{theirs:?} on {hay:?}, tier {:?}", ours.tier());
                macro_rules! same {
                    ($re:ident => $call:expr) => {{
                        let ours = {
                            let $re = ours;
                            $call
                        };
                        let theirs = {
                            let $re = theirs;
                            $call
                        };
                        prop_assert_eq!(ours, theirs, "{}: {}", stringify!($call), at);
                    }};
                }
                same!(re => re.as_str());
                same!(re => re.captures_len());
                same!(re => re.static_captures_len());
                same!(re => re.capture_names().collect::<Vec<_>>());
                same!(re => re.is_match(hay));
                same!(re => re.find(hay).map(|m| format!("{m:?}")));
                same!(re => re.find_iter(hay).map(|m| format!("{m:?}")).collect::<Vec<_>>());
                same!(re => re.find_iter(hay).count());
                same!(re => {
                    let mut found = re.find_iter(hay);
                    (found.next().map(|m| m.range()), found.count())
                });
                same!(re => re.captures(hay).map(|c| format!("{c:?} {c:#?}")));
                same!(re => re.captures_iter(hay).map(|c| format!("{c:?}")).collect::<Vec<_>>());
                same!(re => re.captures_iter(hay).count());
                same!(re => {
                    let mut locs = re.capture_locations();
                    let found = re.captures_read(&mut locs, hay).map(|m| m.range());
                    (found, (0..=locs.len()).map(|i| locs.get(i)).collect::<Vec<_>>())
                });
                same!(re => re.split(hay).collect::<Vec<_>>());
                for limit in 0..4 {
                    same!(re => {
                        let mut pieces = re.splitn(hay, limit);
                        let hint = pieces.size_hint();
                        let all: Vec<_> = pieces.by_ref().collect();
                        (hint, all, pieces.size_hint(), pieces.next())
                    });
                }
                prop_assert_eq!(
                    replaced!($ours, ours, hay, $templates),
                    replaced!($theirs, theirs, hay, $templates),
                    "{}",
                    at
                );
                // Builds the engine that `shortest_match_at` runs on, which a clone then shares.
                let _ = ours.shortest_match(hay);
                // An offset inside a character has no text to compare, so these compare spans.
                for from in 0..=hay.len() {
                    same!(re => re.is_match_at(hay, from));
                    // A clone's cache is empty. The offset depends on the engine, and a search moves to
                    // another once a cache of a small `dfa_size_limit` has filled too often.
                    same!(re => re.clone().shortest_match_at(hay, from));
                    same!(re => re.find_at(hay, from).map(|m| m.range()));
                    same!(re => re.captures_at(hay, from).map(|c| format!("{c:?}")));
                    same!(re => {
                        let mut locs = re.capture_locations();
                        let found = re.captures_read_at(&mut locs, hay, from).map(|m| m.range());
                        (found, (0..=locs.len()).map(|i| locs.get(i)).collect::<Vec<_>>())
                    });
                }
                Ok(())
            }

            /// Both crates' set of `patterns`, on `hay` from each byte of it.
            pub fn sets_agree(
                patterns: &[String],
                settings: &Settings,
                hay: &$text,
            ) -> Result<(), TestCaseError> {
                let Some((ours, theirs)) = both(
                    built!(ours::RegexSetBuilder::new(patterns), settings),
                    built!(theirs::RegexSetBuilder::new(patterns), settings),
                )?
                else {
                    return Ok(());
                };
                let at = format!("{ours:?} on {hay:?}");
                prop_assert_eq!(&at, &format!("{theirs:?} on {hay:?}"));
                prop_assert_eq!((ours.len(), ours.is_empty()), (theirs.len(), theirs.is_empty()));
                prop_assert_eq!(ours.patterns(), theirs.patterns());
                for from in 0..=hay.len() {
                    macro_rules! read {
                        ($set:expr) => {{
                            let found = $set.matches_at(hay, from);
                            let each: Vec<_> = (0..found.len()).map(|i| found.matched(i)).collect();
                            (
                                ($set.is_match_at(hay, from), each),
                                (found.matched_any(), found.matched_all()),
                                (found.iter().size_hint(), (&found).into_iter().count()),
                                found.iter().rev().collect::<Vec<_>>(),
                                found.clone().into_iter().rev().collect::<Vec<_>>(),
                                found.into_iter().collect::<Vec<_>>(),
                            )
                        }};
                    }
                    let found = read!(ours);
                    // The regex crate panics on a few sets that can match empty.
                    if let Ok(theirs) = catch_unwind(AssertUnwindSafe(|| read!(theirs))) {
                        prop_assert_eq!(found, theirs, "{} from {}", at, from);
                    }
                }
                Ok(())
            }
        }
    };
}

haystack!(
    text,
    grippo::regex,
    regex,
    str,
    ["[$1-$2-${n}]$$", "$0x", "plain"]
);
haystack!(
    raw,
    grippo::regex::bytes,
    regex::bytes,
    [u8],
    [&b"[$1-$2-${n}]$$"[..], b"$0x", b"\xFFplain"]
);

/// Both of what two builds gave, `None` where both failed with one error.
fn both<A: Debug, B: Debug>(
    ours: Result<A, ours::Error>,
    theirs: Result<B, regex::Error>,
) -> Result<Option<(A, B)>, TestCaseError> {
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => Ok(Some((ours, theirs))),
        (Err(ours), Err(theirs)) => {
            prop_assert_eq!(ours.to_string(), theirs.to_string());
            prop_assert_eq!(format!("{ours:?}"), format!("{theirs:?}"));
            Ok(None)
        }
        (ours, theirs) => Err(TestCaseError::fail(format!(
            "ours {ours:?}, theirs {theirs:?}"
        ))),
    }
}

/// `pattern` on each of `hays` as text and as bytes, and on bytes that aren't UTF-8.
fn agree_on(pattern: &str, settings: &Settings, hays: &[&str]) -> Result<(), TestCaseError> {
    if let Some((ours, theirs)) = text::build(pattern, settings)? {
        for hay in hays {
            text::agree(&ours, &theirs, hay)?;
        }
    }
    if let Some((ours, theirs)) = raw::build(pattern, settings)? {
        for hay in hays {
            let mut hay = hay.as_bytes().to_vec();
            raw::agree(&ours, &theirs, &hay)?;
            hay.insert(hay.len() / 2, 0xFF);
            raw::agree(&ours, &theirs, &hay)?;
        }
    }
    Ok(())
}

fn check(pattern: &str, settings: &Settings, hays: &[&str]) {
    if let Err(e) = agree_on(pattern, settings, hays) {
        panic!("{pattern:?} with {settings:?}: {e}");
    }
}

const HAYS: &[&str] = &[
    "",
    "a",
    "ab",
    "foo",
    "xfoo bar",
    "ERROR: disk full on /dev/sda1",
    "error errors err",
    "GET /index.html HTTP/1.1\r\n",
    "k=v; key=value",
    "2026-12-22T11:35:00Z",
    "caf\u{e9} \u{2603}\u{e9}",
    "\u{e9}",
    "\u{212a}elvin \u{17f}",
    "a\nb\r\nc\n",
    "aaaa bbbb aaaa",
];

/// A pattern for each plan, and the tier its search runs on.
#[test]
fn each_plan_agrees_with_the_regex_crate() {
    let plans = [
        ("a", Tier::Byte),
        ("[ab]", Tier::Byte),
        ("^a", Tier::Byte),
        (r"^[0-9]{4}-", Tier::Byte),
        (r"[^ ]+$", Tier::Byte),
        (r"\w+=\S+$", Tier::Byte),
        ("foo", Tier::Literal),
        ("(foo)", Tier::Literal),
        ("^foo", Tier::Literal),
        ("(fo)o$", Tier::Literal),
        ("^foo$", Tier::Literal),
        ("\u{e9}", Tier::Literal),
        ("foo|bar", Tier::LiteralSet),
        ("aa|ab", Tier::LiteralSet),
        ("(ab)|(abc)", Tier::LiteralSet),
        ("err|error|errors", Tier::LiteralSet),
        ("(?<e>errors|error)|(?<f>foo)", Tier::LiteralSet),
        ("^(?:foo|GET)", Tier::LiteralSet),
        ("^(foo|GET|G)", Tier::LiteralSet),
        ("(?:foo|bar|full)$", Tier::Regex),
        ("(?i-u)error", Tier::LiteralSet),
        (r"\bfoo\b", Tier::Regex),
        ("(?i)kelvin", Tier::Regex),
        (r"(\w+)=(\w+)", Tier::Regex),
        ("a*", Tier::Regex),
        ("", Tier::Regex),
        (r"\B", Tier::Regex),
        ("(a)?(b)?", Tier::Regex),
        ("(?m)^.*$", Tier::Regex),
        ("[a&&b]", Tier::Regex),
        (r"^\S+ (?<path>\S+) \S+$", Tier::Regex),
        (r"\d{4}-\d\d-\d\dT", Tier::Regex),
        ("^[0-9]+-([0-9]*)", Tier::Byte),
        (r"[0-9]+", Tier::Byte),
        ("([a-z]*?)=", Tier::Byte),
        ("abcd|bc|c", Tier::LiteralSet),
        ("(a){0}([a-z]+)=(b){0}([a-z]+)", Tier::Regex),
        ("(?<n>a){0}(kv)", Tier::Literal),
        (r"(a){0}(\w+)\b(b)?", Tier::Regex),
    ];
    let mut wrong = Vec::new();
    for (pattern, tier) in plans {
        let got = ours::Regex::new(pattern).unwrap().tier();
        if got != tier {
            wrong.push((pattern, got));
        }
        check(pattern, &Settings::default(), HAYS);
    }
    assert!(wrong.is_empty(), "on another tier: {wrong:?}");
}

/// Each builder setting, on and off, over patterns it changes and patterns it refuses.
#[test]
fn each_builder_setting_agrees_with_the_regex_crate() {
    let mut all = vec![Settings::default()];
    let mut with = |set: &dyn Fn(&mut Settings)| {
        let mut settings = Settings::default();
        set(&mut settings);
        all.push(settings);
    };
    for on in [true, false] {
        with(&|s| s.unicode = Some(on));
        with(&|s| s.case_insensitive = Some(on));
        with(&|s| s.multi_line = Some(on));
        with(&|s| s.dot_matches_new_line = Some(on));
        with(&|s| s.crlf = Some(on));
        with(&|s| s.swap_greed = Some(on));
        with(&|s| s.ignore_whitespace = Some(on));
        with(&|s| s.octal = Some(on));
    }
    for byte in [0, b'\n', b'a', 0xE9] {
        with(&|s| (s.line_terminator, s.multi_line) = (Some(byte), Some(true)));
    }
    for limit in [0, 1, 200, 5_000, 1 << 20] {
        with(&|s| s.size_limit = Some(limit));
    }
    for limit in [0, 1_000] {
        with(&|s| s.dfa_size_limit = Some(limit));
    }
    for limit in [0, 1, 2, 10] {
        with(&|s| s.nest_limit = Some(limit));
    }
    let patterns = [
        "foo",
        "FOO",
        "foo|bar",
        "a",
        "a b # c",
        "^a$",
        "a.b",
        ".",
        ".+",
        r"\w+",
        r"\W",
        r"\101",
        r"(\w+)\s*=\s*(\w+)",
        "(((a)))",
        "((a|b)|c)",
        "k",
        "s",
        "caf\u{e9}",
        "[^a]",
        r"\bfoo\b",
        r"\w{50}",
        r"[^ ]+$",
        "^[0-9]{4}-",
        "a{2,}",
    ];
    for settings in &all {
        for pattern in patterns {
            check(pattern, settings, HAYS);
        }
    }
}

/// A size limit only takes a pattern off its plan when it is under the default.
#[test]
fn a_size_limit_past_the_default_keeps_the_plan() {
    for pattern in ["error", "error|warn|fatal", "[^ ]+$"] {
        let tier = |limit: usize| {
            let mut builder = ours::RegexBuilder::new(pattern);
            builder.size_limit(limit).build().unwrap().tier()
        };
        let default = ours::Regex::new(pattern).unwrap().tier();
        assert_ne!(default, Tier::Regex, "{pattern}");
        assert_eq!(tier(10 << 20), default, "{pattern}");
        assert_eq!(tier(32 << 20), default, "{pattern}");
        assert_eq!(tier((10 << 20) - 1), Tier::Regex, "{pattern}");
    }
}

/// Patterns that match part of a character, which text refuses and bytes take.
#[test]
fn a_pattern_on_bytes_agrees_with_the_regex_crate() {
    for (pattern, tier) in [
        (r"(?-u)\xFF", Tier::Byte),
        (r"(?-u)[^a]", Tier::Regex),
        (r"(?-u).+", Tier::Regex),
        (r"(?-u:\W)foo", Tier::Regex),
        (r"(?-u)\xC3|\xA9foo", Tier::LiteralSet),
        (r"(?-u)(?<cstr>[^\x00]+)\x00", Tier::Regex),
        (r"(?s-u).", Tier::Regex),
    ] {
        assert!(ours::Regex::new(pattern).is_err(), "{pattern}");
        let bytes = ours::bytes::Regex::new(pattern).unwrap();
        assert_eq!(bytes.tier(), tier, "{pattern}");
        check(pattern, &Settings::default(), HAYS);
    }
}

/// Patterns the regex crate refuses, each by its own message.
#[test]
fn a_refused_pattern_gives_the_regex_crates_error() {
    let deep = format!("{}a{}", "(".repeat(300), ")".repeat(300));
    let long = "abcdefgh".repeat(200_000);
    for pattern in [
        "(",
        ")",
        "[",
        "*",
        r"\",
        r"\q",
        "(?<n>a)(?<n>b)",
        "(?=a)",
        r"(a)\1",
        "a{3,2}",
        "[z-a]",
        r"\p{Nope}",
        r"(?-u)\xFF",
        "(?-u)[^a]",
        "(?z)a",
        "(a\n|b",
        "\u{e9}(",
        r"(?:\w{100}){100}",
        "(?:a{1000}){1000}",
        &deep,
        &long,
    ] {
        let (Err(ours), Err(theirs)) = (ours::Regex::new(pattern), regex::Regex::new(pattern))
        else {
            panic!("{pattern:.60} isn't refused by both");
        };
        assert!(ours.to_string() == theirs.to_string(), "{pattern:.60}");
        assert!(
            format!("{ours:?}") == format!("{theirs:?}"),
            "{pattern:.60}"
        );
        assert_eq!(
            matches!(ours, ours::Error::CompiledTooBig(_)),
            matches!(theirs, regex::Error::CompiledTooBig(_)),
            "{pattern:.60}"
        );
    }
}

/// What `f` panics with, `None` when it returns.
fn panics<T>(f: impl FnOnce() -> T) -> Option<String> {
    let payload = catch_unwind(AssertUnwindSafe(f)).err()?;
    let text = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()));
    Some(text.expect("a panic with a message"))
}

/// A call the regex crate panics on panics here with its message.
#[test]
fn a_misuse_panics_as_the_regex_crate_does() {
    for pattern in [
        "foo",
        "a",
        "a*",
        "foo|ab",
        "(f)(o+)|(b)",
        "(f)(o)",
        "^foo",
        "[^ ]+$",
    ] {
        let (ours, theirs) = (
            ours::Regex::new(pattern).unwrap(),
            regex::Regex::new(pattern).unwrap(),
        );
        macro_rules! same {
            ($re:ident => $call:expr) => {{
                let ours = {
                    let $re = &ours;
                    panics(|| $call)
                };
                let theirs = {
                    let $re = &theirs;
                    panics(|| $call)
                };
                assert_eq!(ours, theirs, "{pattern}: {}", stringify!($call));
            }};
        }
        for start in 3..=5 {
            same!(re => re.is_match_at("foo", start));
            same!(re => re.find_at("foo", start).is_some());
            same!(re => re.captures_at("foo", start).is_some());
            same!(re => re.shortest_match_at("foo", start));
        }
        if theirs.is_match("foo") {
            for group in 0..5 {
                same!(re => re.captures("foo").unwrap()[group].len());
            }
            same!(re => re.captures("foo").unwrap()["n"].len());
            same!(re => re.captures("foo").unwrap().extract::<0>().0.len());
            same!(re => re.captures("foo").unwrap().extract::<2>().0.len());
        }
    }
}

/// The impls and small methods of each type, side by side.
#[test]
fn each_type_reads_as_the_regex_crates() {
    let pattern = r"(?<key>\w+)=(?<value>\w+)?";
    let (ours, theirs) = (
        ours::Regex::try_from(pattern).unwrap(),
        regex::Regex::try_from(pattern).unwrap(),
    );
    assert_eq!(ours.to_string(), theirs.to_string());
    assert_eq!(format!("{ours:?}"), format!("{theirs:?}"));
    assert!(pattern.parse::<ours::Regex>().is_ok());
    assert!(ours::Regex::try_from("(".to_owned()).is_err());

    let hay = "disk=full mem=";
    let (a, b) = (ours.find(hay).unwrap(), theirs.find(hay).unwrap());
    assert_eq!(format!("{a:?} {a:#?}"), format!("{b:?} {b:#?}"));
    assert_eq!((a.start(), a.end(), a.len()), (b.start(), b.end(), b.len()));
    assert_eq!(a.is_empty(), b.is_empty());
    assert_eq!(<&str>::from(a), <&str>::from(b));
    assert_eq!(std::ops::Range::from(a), std::ops::Range::from(b));

    let (a, b) = (ours.captures(hay).unwrap(), theirs.captures(hay).unwrap());
    assert_eq!(a.len(), b.len());
    assert_eq!(a.get_match().range(), b.get_match().range());
    assert_eq!((&a["key"], &a[2]), (&b["key"], &b[2]));
    assert_eq!(a.iter().size_hint(), b.iter().size_hint());
    assert_eq!(a.iter().count(), b.iter().count());
    let (mut to_ours, mut to_theirs) = (String::from(">"), String::from(">"));
    for template in [
        "$key-${value}",
        "$$1 $1 $3 ${nope}",
        "$1_x ${1}_x",
        "$",
        "${",
        "\u{e9}$2",
    ] {
        a.expand(template, &mut to_ours);
        b.expand(template, &mut to_theirs);
        assert_eq!(to_ours, to_theirs, "{template}");
    }

    let (names, their_names) = (ours.capture_names(), theirs.capture_names());
    assert_eq!(names.size_hint(), their_names.size_hint());
    assert_eq!(names.clone().count(), their_names.clone().count());
    let two = ours::Regex::new("(a)(b)").unwrap();
    let pairs: Vec<(&str, [&str; 2])> = two.captures_iter("ab ab").map(|c| c.extract()).collect();
    assert_eq!(pairs, [("ab", ["a", "b"]); 2]);
    for text in ["a.b*c", "[x]{2} #&-~", "\u{e9}"] {
        assert_eq!(ours::escape(text), regex::escape(text));
    }
}

#[test]
fn a_set_of_no_patterns_reads_as_the_regex_crates() {
    let theirs = regex::RegexSet::empty();
    for set in [ours::RegexSet::empty(), ours::RegexSet::default()] {
        assert_eq!(set.len(), theirs.len());
        assert_eq!(set.is_match("a"), theirs.is_match("a"));
        assert!(!set.matches("a").matched_any());
    }
}

// The cost table holds x86_64 rows only.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_planned_pattern_has_a_cost() {
    let re = ours::Regex::new("error").unwrap();
    assert!(
        re.tier() != Tier::Regex && re.cost().is_some(),
        "{}",
        re.tier()
    );
}

/// A set the regex crate 1.13.2 panics on, for a text its lazy DFA gives up on.
#[test]
fn a_set_with_an_empty_match_answers_on_any_text() {
    let set = ours::RegexSet::new(["^a", r"^\b"]).unwrap();
    assert!(set.is_match("\u{e9}"));
    assert_eq!(set.matches("\u{e9}").iter().collect::<Vec<_>>(), [1]);
}

/// The methods and the type the regex crate still exports and leaves out of its docs.
#[test]
fn each_hidden_name_answers_as_the_regex_crates() {
    macro_rules! hidden {
        ($krate:ident, $hay:expr) => {{
            let re = $krate::Regex::new("(?<a>x)(y)?").unwrap();
            let mut locs: $krate::Locations = re.locations();
            let found = re.read_captures_at(&mut locs, $hay, 1).map(|m| m.range());
            let set = $krate::RegexSet::new(["x", "y", "z"]).unwrap();
            let (mut a, mut b) = ([false, false, true], [false; 3]);
            let any = (
                set.matches_read_at(&mut a, $hay, 1),
                set.read_matches_at(&mut b, $hay, 4),
            );
            (found, locs.pos(0), locs.pos(2), locs.pos(9), any, a, b)
        }};
    }
    use {grippo::regex::bytes as our_bytes, regex::bytes as their_bytes};
    assert_eq!(hidden!(ours, "x xy"), hidden!(regex, "x xy"));
    assert_eq!(
        hidden!(our_bytes, b"x \xFFx"),
        hidden!(their_bytes, b"x \xFFx")
    );
}

/// Clones search on many threads at once, and each finds its own answer: on
/// the engine, on a set of literals, and on a run that ends in text past ASCII.
#[test]
fn clones_search_on_many_threads() {
    let pair = ours::Regex::new(r"(\w+)=(\d+)").unwrap();
    let words = ours::Regex::new("error|warn|fatal").unwrap();
    let last = ours::Regex::new("[^ ]+$").unwrap();
    std::thread::scope(|scope| {
        for t in 0..16 {
            let (pair, words, last) = (pair.clone(), words.clone(), last.clone());
            scope.spawn(move || {
                let hay = format!("a=1 thread={t} b=2");
                let end = format!("warn caf\u{e9}{t}");
                for _ in 0..200 {
                    let all: Vec<String> =
                        pair.captures_iter(&hay).map(|c| c[2].to_owned()).collect();
                    assert_eq!(all, ["1".to_owned(), t.to_string(), "2".to_owned()]);
                    assert_eq!(words.shortest_match(&end), Some(4));
                    assert_eq!(last.find(&end).map(|m| m.range()), Some(5..end.len()));
                }
            });
        }
    });
}

/// A clone of a clone, and so on, holds none of those between: 100,000 of them drop with no more
/// stack than one, and the last still builds its regex for a text past ASCII.
#[test]
fn a_long_line_of_clones_drops() {
    let mut pair = ours::Regex::new(r"(\w+)=(\d+)").unwrap();
    for _ in 0..100_000 {
        pair = pair.clone();
    }
    let found = pair.find("a \u{4e2d}\u{6587}=12").map(|m| m.range());
    assert_eq!(found, Some(2..11));
}

/// Each type is what the regex crate's is to a thread and to `catch_unwind`.
#[test]
fn each_type_has_the_regex_crates_auto_traits() {
    fn all<T: Send + Sync + UnwindSafe + RefUnwindSafe>() {}
    all::<(ours::Regex, regex::Regex)>();
    all::<(ours::RegexBuilder, regex::RegexBuilder)>();
    all::<(ours::Error, regex::Error)>();
    all::<(ours::Match<'_>, regex::Match<'_>)>();
    all::<(ours::Captures<'_>, regex::Captures<'_>)>();
    all::<(ours::CaptureLocations, regex::CaptureLocations)>();
    all::<(ours::CaptureNames<'_>, regex::CaptureNames<'_>)>();
    all::<(
        ours::SubCaptureMatches<'_, '_>,
        regex::SubCaptureMatches<'_, '_>,
    )>();
    all::<(ours::Matches<'_, '_>, regex::Matches<'_, '_>)>();
    all::<(ours::CaptureMatches<'_, '_>, regex::CaptureMatches<'_, '_>)>();
    all::<(ours::Split<'_, '_>, regex::Split<'_, '_>)>();
    all::<(ours::SplitN<'_, '_>, regex::SplitN<'_, '_>)>();
    all::<(ours::RegexSet, regex::RegexSet)>();
    all::<(ours::RegexSetBuilder, regex::RegexSetBuilder)>();
    all::<(ours::SetMatches, regex::SetMatches)>();
    all::<(ours::SetMatchesIntoIter, regex::SetMatchesIntoIter)>();
    all::<(ours::SetMatchesIter<'_>, regex::SetMatchesIter<'_>)>();
}

/// Patterns made of literals the plans take, classes, assertions, flags, groups and repeats.
fn pattern() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        4 => proptest::sample::select(vec![
            "a", "b", "ab", "abc", "ba", "foo", "\u{e9}", "\u{2603}", "=", " ", r"\.",
        ]),
        3 => proptest::sample::select(vec![
            "[ab]", "[a-c]", "[^a]", "[^ ]", ".", r"\d", r"\w", r"\s", r"\S", r"\pL", "[0-9]",
            "[A-Z]", "(?-u:[a-c])",
        ]),
        2 => proptest::sample::select(vec![
            "^", "$", r"\b", r"\B", r"\A", r"\z", "(?m:^)", "(?m:$)", r"(?-u:\b)", r"\b{start}",
            "", "(?i:ab)", "(?i:k)", "(?s:.)", "(?R:$)",
        ]),
    ]
    .prop_map(str::to_owned);
    piece.prop_recursive(4, 24, 4, |inner| {
        prop_oneof![
            4 => prop::collection::vec(inner.clone(), 1..4).prop_map(|parts| parts.concat()),
            3 => prop::collection::vec(inner.clone(), 2..5)
                .prop_map(|parts| format!("(?:{})", parts.join("|"))),
            2 => inner.clone().prop_map(|sub| format!("({sub})")),
            1 => inner.clone().prop_map(|sub| format!("(?<n>{sub})")),
            1 => inner.clone().prop_map(|sub| format!("^(?:{sub})")),
            1 => inner.clone().prop_map(|sub| format!("(?:{sub})$")),
            3 => (
                inner,
                proptest::sample::select(vec![
                    "?", "*", "+", "{2}", "{1,3}", "{2,}", "+?", "*?", "{0}",
                ]),
            )
                .prop_map(|(sub, times)| format!("(?:{sub}){times}")),
        ]
    })
}

/// Settings left at their defaults most of the time, so the plans run too.
fn settings() -> impl Strategy<Value = Settings> {
    let flag = || prop::option::weighted(0.1, any::<bool>());
    let flags = (
        (flag(), flag(), flag(), flag()),
        (flag(), flag(), flag(), flag()),
    );
    let bytes = proptest::sample::select(vec![0, b'\n', b' ', b'=', b'a', 0xFF]);
    let limits = (
        prop::option::weighted(0.05, bytes),
        prop::option::weighted(0.05, 0_usize..20_000),
        prop::option::weighted(0.05, 0_usize..100_000),
        prop::option::weighted(0.05, 0_u32..12),
    );
    (flags, limits).prop_map(|((a, b), limits)| Settings {
        unicode: a.0,
        case_insensitive: a.1,
        multi_line: a.2,
        dot_matches_new_line: a.3,
        crlf: b.0,
        swap_greed: b.1,
        ignore_whitespace: b.2,
        octal: b.3,
        line_terminator: limits.0,
        size_limit: limits.1,
        dfa_size_limit: limits.2,
        nest_limit: limits.3,
    })
}

proptest! {
    #[test]
    fn a_generated_pattern_agrees_with_the_regex_crate(
        pattern in pattern(),
        settings in settings(),
        hays in prop::collection::vec("[abcABkfo0-2=. \n\r\u{e9}\u{2603}\u{212a}]{0,24}", 1..4),
    ) {
        let hays: Vec<&str> = hays.iter().map(String::as_str).collect();
        agree_on(&pattern, &settings, &hays)?;
    }

    #[test]
    fn a_generated_set_agrees_with_the_regex_crate(
        patterns in prop::collection::vec(pattern(), 0..5),
        settings in settings(),
        hay in "[abcABkfo0-2=. \n\r\u{e9}\u{2603}\u{212a}]{0,16}",
    ) {
        text::sets_agree(&patterns, &settings, &hay)?;
        let mut bytes = hay.into_bytes();
        bytes.push(0xFF);
        raw::sets_agree(&patterns, &settings, &bytes)?;
    }

    #[test]
    fn any_text_as_a_pattern_agrees_with_the_regex_crate(
        pattern in r"[ab01()|*+?{}\[\]^$.\\,<>:=!&~#pPuUxdDwWsSbBk\u{e9}\n-]{0,16}",
        settings in settings(),
        hay in "[ab01 \n\u{e9}(]{0,12}",
    ) {
        agree_on(&pattern, &settings, &[&hay])?;
    }
}
