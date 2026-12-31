// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/list_tests.rs
// Purpose:   A list of patterns gives the earliest match, a tie to the first listed
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use std::sync::LazyLock;

use grippo_testkit::alloc::live;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

use super::backtrack::SEARCHES;
use super::parser::{BACKTRACKS, OWN_BUILDS, WORN};
use super::plan::LOCATED;
use super::{Dialect, Grok, GrokBuilder, Library, Span, expand, expand_linear};
use crate::sub::grok::parse::{Fields, Parsed, Parser, ParserCounts};
use crate::sub::grok::shared_tests::corpus::{file_bytes, lines};
use crate::sub::grok::strmatch::WIDE;
use crate::sub::grok::tier::Tier;

type Pairs = Vec<(String, Vec<u8>)>;

/// The pattern that won, and its fields.
type Won = Option<(usize, Pairs)>;

fn fields(won: Option<usize>, out: &Fields<'_>) -> Won {
    let pairs = out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec()));
    won.map(|won| (won, pairs.collect()))
}

/// A line's answer, or its error as text.
type Read = Result<Won, String>;

fn read(g: &Grok, line: &[u8]) -> Read {
    let mut out = Fields::new();
    let won = g.parse_indexed(line, &mut out);
    won.map(|won| fields(won, &out))
        .map_err(|e| format!("{e:?}"))
}

fn parse(g: &Grok, line: &[u8]) -> Won {
    read(g, line).unwrap()
}

/// What the combined regex alone makes of `line`.
fn by_regex(g: &Grok, line: &[u8]) -> Read {
    let mut out = Fields::new();
    let won = g.regex_indexed(line, &mut out);
    won.map(|won| fields(won, &out))
        .map_err(|e| format!("{e:?}"))
}

/// `g` after enough lines that a first try is off, and the literal check of a
/// pattern that holds its literals and misses.
fn warmed(g: Grok) -> Grok {
    for _ in 0..64 {
        let _ = read(&g, b"a-1yZZ");
    }
    for miss in [&b"~"[..], b""] {
        for _ in 0..40 {
            let _ = read(&g, miss);
        }
    }
    g
}

/// Lists take their combined DFA as worn out, or not, until this drops.
struct Worn;

impl Worn {
    fn set(worn: bool) -> Self {
        WORN.set(worn);
        Self
    }
}

impl Drop for Worn {
    fn drop(&mut self) {
        WORN.set(false);
    }
}

fn list(patterns: &[String]) -> Grok {
    list_in(Dialect::Rust, patterns)
}

fn list_in(dialect: Dialect, patterns: &[String]) -> Grok {
    let all = Grok::builder("grok:list").dialect(dialect);
    patterns
        .iter()
        .fold(all, GrokBuilder::pattern)
        .build()
        .unwrap()
}

/// Each pattern on fancy-regex alone, its lookarounds as written.
struct Reference(Vec<(fancy_regex::Regex, Vec<super::Capture>)>);

impl Reference {
    fn new(dialect: Dialect, patterns: &[String]) -> Self {
        let lib = Library::default();
        let one = |p: &String| {
            let e = expand(p, &lib, dialect).unwrap();
            (fancy_regex::Regex::new(&e.regex).unwrap(), e.captures)
        };
        Self(patterns.iter().map(one).collect())
    }

    /// The match that starts first, a tie to the pattern listed first. `None`
    /// where a pattern runs out of backtracks.
    fn won(&self, line: &str) -> Option<Won> {
        let mut found = Vec::new();
        for (pid, (re, named)) in self.0.iter().enumerate() {
            let Some(c) = re.captures(line).ok()? else {
                continue;
            };
            let written = re.capture_names().enumerate().filter_map(|(g, name)| {
                let i: usize = name?.strip_prefix('g')?.parse().ok()?;
                let value = c.get(g)?.as_str().as_bytes().to_vec();
                Some((named[i].field.clone(), value))
            });
            found.push((c.get(0)?.start(), pid, written.collect::<Pairs>()));
        }
        let first = found.into_iter().min_by_key(|f| (f.0, f.1));
        Some(first.map(|(_, pid, written)| (pid, written)))
    }
}

/// Stock formats and the patterns people write beside them.
const STOCK: [&str; 24] = [
    "%{COMBINEDAPACHELOG}",
    "%{COMMONAPACHELOG}",
    "^%{COMMONAPACHELOG}",
    "%{SYSLOGLINE}",
    "^%{SYSLOGLINE}$",
    "%{SYSLOG5424LINE}",
    "%{HTTPD_ERRORLOG}",
    "%{CISCOFW106023}",
    "%{SYSLOGBASE} Failed password for %{USER:user} from %{IP:src}",
    "%{SYSLOGBASE} Accepted %{WORD:method} for %{USER:user}",
    "%{TIMESTAMP_ISO8601:time} %{LOGLEVEL:level} %{GREEDYDATA:message}",
    "%{IP:src}",
    "%{IPV4:src}:%{INT:port}",
    "%{NUMBER:n}",
    "%{WORD:key}=%{NOTSPACE:value}",
    "%{QS:quoted}",
    "%{URIPATH:path}",
    "%{IPORHOST:host} %{WORD:word}",
    "%{DATA:a} - %{DATA:b} %{INT:c}$",
    "port %{INT:port}",
    "Failed password for (?:invalid user )?%{USER:user}",
    "%{GREEDYDATA:rest}",
    // Two that don't lower.
    "(?:%{INT:n},)+x",
    r"\b[a-z]+ %{INT:n}",
];

/// Real lines, and two lines drawn from each of [`STOCK`].
static LINES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let files = [
        ("own-syslog", "3164/sshd.log"),
        ("own-httpd", "access.log"),
        ("own-httpd", "error.log"),
        ("own-nginx", "access.json"),
        ("own-syslog", "5424/sshd.log"),
    ];
    let mut all = Vec::new();
    for (id, path) in files {
        let bytes = file_bytes(id, path);
        let step = lines(&bytes).count().div_ceil(6).max(1);
        all.extend(lines(&bytes).step_by(step).map(|(_, l)| l.to_vec()));
    }
    let mut runner = TestRunner::new_with_rng(
        ProptestConfig::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[11; 32]),
    );
    let lib = Library::default();
    for p in STOCK {
        let regex = expand_linear(p, &lib, Dialect::Rust).unwrap().regex;
        let plain = regex.replace("\\b", "").replace(['^', '$'], "");
        if let Ok(drawn) = proptest::string::string_regex(&plain) {
            for _ in 0..2 {
                let line = drawn.new_tree(&mut runner).unwrap().current();
                all.push(line.into_bytes());
            }
        }
    }
    all
});

/// A line of up to three pieces: a line of [`LINES`], half of one, or a few
/// bytes that patterns start and stop on.
fn line() -> impl Strategy<Value = Vec<u8>> {
    let whole = any::<prop::sample::Index>().prop_map(|i| i.get(&LINES).clone());
    let half = any::<prop::sample::Index>().prop_map(|i| {
        let l = i.get(&LINES);
        l[..l.len() / 2].to_vec()
    });
    let piece = prop_oneof![
        4 => whole,
        1 => half,
        2 => "[ab=x ,.:0-9\u{e9}-]{0,8}".prop_map(String::into_bytes),
        1 => Just(b"\xff\n".to_vec()),
    ];
    prop::collection::vec(piece, 0..=3).prop_map(|p| p.concat())
}

/// A dialect, and a list of small patterns that build in it.
fn small_list() -> impl Strategy<Value = (Dialect, Vec<String>)> {
    let dialects = [Dialect::Rust, Dialect::Oniguruma, Dialect::Pcre];
    prop::sample::select(dialects.to_vec()).prop_flat_map(|dialect| {
        let patterns = prop_oneof![
            15 => prop::collection::vec(small_pattern(dialect), 1..=8),
            1 => prop::collection::vec(small_pattern(dialect), 9..=70),
        ];
        (Just(dialect), patterns)
    })
}

/// A pattern of one to four small pieces over the bytes of [`short_line`].
fn small_pattern(dialect: Dialect) -> impl Strategy<Value = String> {
    let piece = prop::sample::select(vec![
        "a",
        "ab",
        "=",
        " ",
        "-",
        "x=",
        "%{WORD:w}",
        "%{INT:i}",
        "%{NUMBER:n}",
        "%{NOTSPACE:s}",
        "%{DATA:d}",
        "%{GREEDYDATA:g}",
        "%{IPV4:p}",
        "[ab]+",
        r"\d{2}",
        "(?:a|ab)",
        "(?:x|=)?",
        "(?<q>b|a1)",
        r"\b",
        r"(?:a|\b)+",
        // Text or a count, by the dialect.
        "a{+2}",
        ".{1,2}",
        "b{,2}",
        "x{",
        r"\h",
        r"\<",
        r"\w+",
        "[[:alpha:]]",
        "[^ ]*+",
        "(?i)A",
        "(?m)",
    ]);
    (
        prop::bool::weighted(0.2),
        prop::collection::vec(piece, 1..=4),
        prop::bool::weighted(0.2),
    )
        .prop_map(|(start, pieces, end)| {
            let (start, end) = (if start { "^" } else { "" }, if end { "$" } else { "" });
            format!("{start}{}{end}", pieces.concat())
        })
        // `x*+` is possessive to fancy-regex, and a repeat of a repeat to Rust.
        .prop_filter("one reading", move |p| {
            dialect != Dialect::Rust || !p.contains("*+")
        })
        .prop_filter("builds", move |p| {
            let one = Grok::builder("grok:one").dialect(dialect);
            one.pattern(p).build().is_ok()
        })
}

fn short_line() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        6 => "[abx= 0-9-]{0,14}".prop_map(String::into_bytes),
        1 => "[aAbx{}+2,<]{0,9}".prop_map(String::into_bytes),
        2 => "(?:1\\.2\\.3\\.4|a1|ab|x=| |-|\u{e9}|12){0,8}".prop_map(String::into_bytes),
        1 => prop::collection::vec(prop::sample::select(b"a1 =\xff\n".to_vec()), 0..6)
    ]
}

/// The list reads each line as the reference does, and as its own combined
/// regex does, errors included, on a fresh parser and on one its misses have
/// warmed, over enough rounds that a try goes off and comes back. A wide list,
/// which never searches the combined regex, reads each line the same.
fn agrees(
    dialect: Dialect,
    patterns: &[String],
    lines: &[Vec<u8>],
    worn: bool,
) -> Result<(), TestCaseError> {
    let build = || list_in(dialect, patterns);
    let parsers = [build(), warmed(build()), {
        WIDE.set(true);
        let wide = build();
        WIDE.set(false);
        wide
    }];
    let reference = Reference::new(dialect, patterns);
    let regex: Vec<Read> = lines.iter().map(|l| by_regex(&parsers[0], l)).collect();
    let _worn = Worn::set(worn);
    for round in 0..3 {
        for (line, want) in lines.iter().zip(&regex) {
            let text = std::str::from_utf8(line).ok();
            let fancy = text.and_then(|t| reference.won(t));
            for (g, how) in parsers.iter().zip(["fresh", "warmed", "wide"]) {
                let got = read(g, line);
                let at = (dialect, patterns, String::from_utf8_lossy(line), round, how);
                prop_assert_eq!(&got, want, "{:?}", &at);
                if let Some(want) = &fancy {
                    prop_assert_eq!(got.as_ref(), Ok(want), "{:?}", &at);
                }
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn a_list_of_stock_formats_gives_the_earliest_match(
        patterns in prop::collection::vec(prop::sample::select(STOCK.to_vec()), 1..=8),
        lines in prop::collection::vec(line(), 24),
        worn in any::<bool>(),
    ) {
        let patterns: Vec<String> = patterns.into_iter().map(str::to_owned).collect();
        agrees(Dialect::Rust, &patterns, &lines, worn)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(768))]

    #[test]
    fn a_list_of_small_patterns_gives_the_earliest_match(
        (dialect, patterns) in small_list(),
        lines in prop::collection::vec(short_line(), 40),
        worn in any::<bool>(),
    ) {
        agrees(dialect, &patterns, &lines, worn)?;
    }
}

/// A later pattern that starts earlier wins, and a tie goes to the one listed
/// first, at the line's start and past it, on every engine a list picks.
#[test]
fn the_earliest_start_wins_and_a_tie_goes_to_the_first_listed() {
    let rows: [(&[&str], &str, usize); 9] = [
        (&["b%{INT:n}", "a%{INT:n}"], "a1 b2", 1),
        (&["b%{INT:n}", "a%{INT:n}"], "- a1 b2", 1),
        (&["%{WORD:w} %{INT:n}", "%{WORD:w}"], "ab 12", 0),
        (&["%{WORD:w}", "%{WORD:w} %{INT:n}"], "ab 12", 0),
        (&["%{WORD:w}", "%{WORD:w} %{INT:n}"], "- ab 12", 0),
        (&["%{INT:n}", "%{WORD:w}"], "ab 12", 1),
        (&["^%{INT:n}", "%{WORD:w}$"], "7 ab", 0),
        (&["(?:%{INT:n},)+x", "%{WORD:w}"], "1,x", 0),
        // `\x61` runs on the regex.
        (&[r"^a(?:\b)+$", r"^\x61$"], "a", 0),
    ];
    for (patterns, line, want) in rows {
        let patterns: Vec<String> = patterns.iter().map(|&p| p.to_owned()).collect();
        for worn in [false, true] {
            let g = list(&patterns);
            let _worn = Worn::set(worn);
            for round in 0..80 {
                let won = parse(&g, line.as_bytes()).map(|(won, _)| won);
                assert_eq!(won, Some(want), "{patterns:?} on {line:?}, round {round}");
            }
        }
    }
}

/// A brace that opens no count is text, on a fresh list and a warmed one.
#[test]
fn a_brace_with_a_sign_is_text_in_oniguruma() {
    let patterns = ["(?<bad>.{+2})", "(?<good>aa)"].map(str::to_owned);
    let g = list_in(Dialect::Oniguruma, &patterns);
    for round in 0..80 {
        let won = parse(&g, b"aa").map(|(won, _)| won);
        assert_eq!(won, Some(1), "round {round}");
        assert_eq!(parse(&g, b""), None);
    }
}

/// Lists read whole lines and Oniguruma's line anchors as their combined regex
/// does.
#[test]
fn a_list_reads_spans_and_line_anchors_as_its_regex_does() {
    let patterns = [
        "^%{WORD:a} %{INT:b}$",
        "%{IP:c}",
        "^b%{NOTSPACE:d}",
        "%{DATA:e}=%{WORD:f}",
    ];
    let pieces = ["ab 12", "\n", "b=x", "1.2.3.4", " ", "x", "\u{e9}", "\r\n"];
    for (dialect, span) in [
        (Dialect::Oniguruma, Span::Part),
        (Dialect::Oniguruma, Span::Whole),
        (Dialect::Rust, Span::Whole),
    ] {
        let g = patterns
            .iter()
            .fold(Grok::builder("grok:list"), |b, p| b.pattern(*p))
            .dialect(dialect)
            .span(span)
            .build()
            .unwrap();
        for a in pieces {
            for b in pieces {
                for c in pieces {
                    let line = [a, b, c].concat();
                    let (got, want) = (read(&g, line.as_bytes()), by_regex(&g, line.as_bytes()));
                    assert_eq!(got, want, "{line:?} {dialect:?} {span:?}");
                }
            }
        }
    }
}

/// A list that holds a pattern on the regex still runs the others' steps, and
/// says it isn't native.
#[test]
fn one_pattern_on_the_regex_leaves_the_others_their_steps() {
    let g = list(&["(?:%{INT:n},)+x".to_owned(), "%{WORD:w} up".to_owned()]);
    assert_eq!(g.tier(), Tier::Regex);
    assert!(g.explain().contains("1: native steps"), "{}", g.explain());
    let won = |line: &str| parse(&g, line.as_bytes()).map(|(won, _)| won);
    assert_eq!(won("1,2,x up"), Some(0));
    assert_eq!(won("host up"), Some(1));
    assert_eq!(won("host down"), None);
}

/// A combined DFA that builds more states than it reads bytes is dropped for the
/// patterns' own regexes, and one that reads more is kept. Host names of every
/// length keep the states of `%{IPORHOST}`'s counted labels coming.
#[test]
fn a_combined_dfa_that_keeps_filling_its_cache_is_dropped() {
    let bytes = file_bytes("nasa-http", "NASA_access_log_Jul95.gz");
    let formats = ["%{COMBINEDAPACHELOG}", "%{COMMONAPACHELOG}"];
    let words = ["%{WORD:a} - %{WORD:b}", "%{INT:p} %{WORD:c}"];
    for (patterns, dropped) in [(formats, true), (words, false)] {
        let g = list(&patterns.map(str::to_owned));
        for (i, (_, line)) in lines(&bytes).enumerate() {
            let (a, b) = ("a".repeat(i % 61 + 1), "b-".repeat(i % 29 + 1));
            let log = String::from_utf8_lossy(line);
            let line = format!("<{b}{a}.{a}> {b}0.{log} \"-\" \"Mozilla/4.0\"");
            parse(&g, line.as_bytes());
        }
        assert_eq!(g.worn(), dropped, "{patterns:?}");
    }
}

/// `patterns` in Oniguruma's syntax over `span`, with every line checked.
fn onig(patterns: &[&str], span: Span) -> Grok {
    patterns
        .iter()
        .fold(Grok::builder("grok:list"), |b, p| b.pattern(*p))
        .dialect(Dialect::Oniguruma)
        .span(span)
        .shadow(std::num::NonZeroU32::MIN)
        .build()
        .unwrap()
}

/// A class in a class is lowered from Oniguruma's reading of it, where a `-`
/// after `&&` is the character.
#[test]
fn an_oniguruma_class_in_a_class_is_the_regexs() {
    let class = "[x[a-c&&--c]]";
    let named = [&*format!("(?<first>{class})"), "(?<second>.)"];
    for g in [onig(&named, Span::Part), warmed(onig(&named, Span::Part))] {
        let first = vec![("first".to_owned(), b"a".to_vec())];
        assert_eq!(read(&g, b"a"), Ok(Some((0, first))));
    }
    let g = onig(&[class, "."], Span::Whole);
    assert_eq!(read(&g, b"a"), Ok(Some((0, Vec::new()))));
    assert_eq!(g.shadow_disagreements(), Some(0));
}

/// A line past fancy-regex's backtracks reads the same whatever the parser has
/// read before it, on any thread.
#[test]
fn a_long_line_reads_the_same_after_any_others() {
    let line = [b"a-1".to_vec(), vec![b'x'; 1_000_001]].concat();
    let other = || Ok(Some((1, vec![("other".to_owned(), b"a".to_vec())])));
    let spent = r#"Limit { what: "the backtracking budget" }"#.to_owned();
    let third = || Ok(Some((2, vec![("other".to_owned(), b"1".to_vec())])));
    let doubled = "a-1(?:x|x){0,30}ZZ";
    let rows: [(&[&str], &str, Read); 5] = [
        (&["a-%{NUMBER:n}", "(?<other>.)"], "", other()),
        (&["^a-%{NUMBER:n}", "^(?<other>.)"], "", other()),
        (&["a-%{NUMBER:n}", "b%{INT:m}"], "", Err(spent)),
        (&["^a-%{NUMBER:n}"], "", Ok(None)),
        (&[doubled, "a-%{NUMBER:n}", "a-(?<other>.)"], "!", third()),
    ];
    let mut failed = Vec::new();
    for (patterns, before, want) in rows {
        let line = [before.as_bytes(), &line].concat();
        let patterns: Vec<String> = patterns.iter().map(|&p| p.to_owned()).collect();
        let shared = list(&patterns);
        let same = std::thread::scope(|s| {
            s.spawn(|| (0..2_000).for_each(|_| assert_eq!(read(&shared, b""), Ok(None))));
            let one = || (0..3).all(|_| read(&shared, &line) == want);
            let readers = [s.spawn(one), s.spawn(one)];
            readers.into_iter().all(|r| r.join().unwrap())
        });
        for (how, ok) in [
            ("fresh", read(&list(&patterns), &line) == want),
            ("warmed", read(&warmed(list(&patterns)), &line) == want),
            ("shared", same),
        ] {
            if !ok {
                failed.push((patterns.clone(), how));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// A pattern that can start nowhere in the line spends no backtracks, so a
/// failed lookaround in another is a miss and not a limit.
#[test]
fn a_pattern_the_line_cannot_match_spends_no_backtracks() {
    let g = list(&[r"\Aa-%{NUMBER:n}".to_owned(), "q%{NUMBER:m}".to_owned()]);
    let line = [b"a-1".to_vec(), vec![b'x'; 500_001]].concat();
    assert_eq!(read(&g, &line), Ok(None));
    assert_eq!(read(&warmed(g), &line), Ok(None));
}

/// Steps that ran out of budget at a place don't run there again: the regex
/// reads the captures.
#[test]
fn steps_that_ran_out_do_not_run_twice() {
    let g = list(&["HEAD.*?ZQ".to_owned(), "HEAD.*?ZX".to_owned()]);
    let line = ["HEAD", &"Z".repeat(500), "Q"].concat();
    let before = LOCATED.get();
    assert_eq!(read(&g, line.as_bytes()), Ok(Some((0, Vec::new()))));
    assert_eq!(LOCATED.get(), before);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// With few backtracks to spend, a line that runs out of them does so
    /// whatever the parser has read before it.
    #[test]
    fn a_limit_is_the_lines_and_not_the_parsers(
        patterns in prop::collection::vec(small_pattern(Dialect::Rust), 1..=6),
        lines in prop::collection::vec(short_line(), 40),
        worn in any::<bool>(),
        limit in 1_usize..12,
    ) {
        let whole = list(&patterns);
        BACKTRACKS.set(Some(limit));
        let (fresh, warm) = (list(&patterns), warmed(list(&patterns)));
        BACKTRACKS.set(None);
        let _worn = Worn::set(worn);
        for round in 0..3 {
            for line in &lines {
                let got = read(&fresh, line);
                let at = (&patterns, String::from_utf8_lossy(line), round, limit);
                prop_assert_eq!(&got, &read(&warm, line), "{:?}", &at);
                if got.is_ok() {
                    prop_assert_eq!(&got, &by_regex(&whole, line), "{:?}", &at);
                }
            }
        }
    }
}

/// A worn-out list past 64 patterns keeps its one combined search, where a search
/// for each pattern would build and run as many regexes.
#[test]
fn a_long_list_keeps_its_combined_search_when_worn() {
    let _worn = Worn::set(true);
    for (patterns, builds) in [(64, true), (65, false)] {
        let words = |n: usize| format!("%{{WORD:w}}{}%{{INT:n}}", "=".repeat(n + 1));
        let g = list(&(0..patterns).map(words).collect::<Vec<String>>());
        let before = OWN_BUILDS.get();
        for _ in 0..40 {
            assert_eq!(
                read(&g, format!("- a{}b", "=".repeat(80)).as_bytes()),
                Ok(None)
            );
        }
        assert_eq!(OWN_BUILDS.get() > before, builds, "{patterns} patterns");
    }
}

/// Lines a first try can never settle leave it off but for a look now and then.
#[test]
fn a_first_try_that_never_settles_stays_off() {
    let words = format!("{}\nQ BEGIN 1", "START".repeat(200));
    let rows: [(&[&str], &str); 3] = [
        (&["START.*?Q", "BEGIN.*?%{INT:n}"], &words),
        (
            &["START.*?(?:%{INT:n},)+x", "BEGIN.*?%{INT:n}"],
            "START BEGIN 1",
        ),
        (&["(?:%{INT:n},)+x", "(?:%{INT:n};)+y", "%{INT:n}"], "123"),
    ];
    for (patterns, line) in rows {
        let patterns: Vec<String> = patterns.iter().map(|&p| p.to_owned()).collect();
        let g = list(&patterns);
        let mut tried = 0;
        for _ in 0..400 {
            tried += usize::from(g.tries_first());
            assert!(read(&g, line.as_bytes()).unwrap().is_some());
        }
        assert!(tried < 40, "{patterns:?} tried first on {tried} of 400");
    }
}

/// Settled misses turn an anchored list's first try off, and keep it on for a
/// list searched from any start.
#[test]
fn a_settled_miss_keeps_the_first_try_on_only_off_the_start() {
    for (patterns, on) in [
        (["^%{INT:n} %{WORD:w}$", "^x=%{INT:x}$"], false),
        (["id=%{NOTSPACE:n};", "no=%{NOTSPACE:m};"], true),
    ] {
        let g = list(&patterns.map(str::to_owned));
        for _ in 0..400 {
            assert_eq!(read(&g, b"x=bad id=1 "), Ok(None));
        }
        assert_eq!(g.tries_first(), on, "{patterns:?}");
    }
}

/// A list whose patterns all start at the line's start looks nowhere else, one
/// on the regex among them.
#[test]
fn an_anchored_list_with_a_pattern_on_the_regex_looks_at_the_start_alone() {
    let patterns = ["^%{WORD:w}", "^(?:%{INT:n},)+x"];
    let whole = ["%{WORD:w}", "(?:%{INT:n},)+x"];
    let build = |patterns: [&str; 2], span| {
        let [a, b] = patterns;
        let all = Grok::builder("grok:list").pattern(a).pattern(b);
        all.span(span).build().unwrap()
    };
    for g in [build(patterns, Span::Part), build(whole, Span::Whole)] {
        let before = OWN_BUILDS.get();
        assert_eq!(read(&g, b"= 1,x"), Ok(None));
        assert_eq!(OWN_BUILDS.get(), before);
        assert_eq!(parse(&g, b"+1,x").map(|(won, _)| won), Some(1));
    }
}

/// Runs of misses and of hits switch the whole list's first look on and off
/// with every answer as before.
#[test]
fn a_list_answers_the_same_across_runs_of_misses_and_hits() {
    let g = list(&["^id=%{INT:n};$".to_owned(), "^%{WORD:w} up$".to_owned()]);
    for _ in 0..3 {
        for _ in 0..100 {
            assert_eq!(read(&g, b"id=x; host down "), Ok(None));
        }
        for _ in 0..100 {
            assert_eq!(parse(&g, b"id=7;").map(|(won, _)| won), Some(0));
            assert_eq!(parse(&g, b"host up").map(|(won, _)| won), Some(1));
        }
    }
}

/// A miss on a list with a pattern on the regex is the regex's record.
#[test]
fn a_miss_of_a_mixed_list_counts_for_the_regex() {
    let g = list(&["(?:%{INT:n},)+x".to_owned(), "%{WORD:w} up".to_owned()]);
    let mut counts = ParserCounts::new();
    for _ in 0..40 {
        let done = g.parse_counted(b"host down", &mut Fields::new(), &mut counts);
        assert_eq!(done.unwrap(), Parsed::NoMatch);
    }
    let held = format!("{counts:?}");
    assert!(held.contains("held: [None, Some("), "{held}");
}

/// Where the steps settle a line the regex ran out of backtracks on, the record
/// is theirs, and a sampled one runs the regex once.
#[test]
fn a_recovered_line_is_the_steps_and_runs_the_regex_once() {
    let [a, b] = ["a-%{NUMBER:n}", "(?<other>.)"];
    let all = Grok::builder("grok:list").pattern(a).pattern(b);
    let line = [b"a-1".to_vec(), vec![b'x'; 1_000_001]].concat();
    let shadowed = all.clone().shadow(std::num::NonZeroU32::MIN);
    for g in [all, shadowed.clone()] {
        let g = warmed(g.build().unwrap());
        let disagreed = g.shadow_disagreements();
        let mut counts = ParserCounts::new();
        let searches = SEARCHES.get();
        let done = g.parse_counted(&line, &mut Fields::new(), &mut counts);
        assert_eq!(done.unwrap(), Parsed::Done);
        assert_eq!(SEARCHES.get() - searches, 1, "{disagreed:?}");
        assert_eq!(g.shadow_disagreements(), disagreed.map(|n| n + 1));
        let held = format!("{counts:?}");
        assert_eq!(held.matches("Some(").count(), 1, "{held}");
        assert!(held.contains("held: [Some("), "{held}");
    }
    // The steps read a fresh parser's line first, and the count is the same.
    let fresh = shadowed.build().unwrap();
    assert_eq!(parse(&fresh, &line).map(|(won, _)| won), Some(1));
    assert_eq!(fresh.shadow_disagreements(), Some(1));
}

/// Recovery runs each pattern's steps at the line's start once, and a lone
/// pattern's on the regex it has.
#[test]
fn recovery_does_nothing_twice() {
    let line = |end: &str| [b"a-1".to_vec(), vec![b'x'; 1_000_001], end.into()].concat();
    let limit = |read: Read| assert!(read.unwrap_err().starts_with("Limit"));
    let g = warmed(list(&["a-%{NUMBER:n}".to_owned(), "b%{INT:m}".to_owned()]));
    let before = LOCATED.get();
    limit(read(&g, &line("")));
    assert_eq!(LOCATED.get() - before, 3);

    let single = Grok::builder("grok:one").pattern(r"a-%{NUMBER:n}\w");
    let g = single.dialect(Dialect::Oniguruma).build().unwrap();
    let before = OWN_BUILDS.get();
    limit(read(&g, &line("\u{e9}")));
    assert_eq!(OWN_BUILDS.get(), before);
}

/// Steps that ran out at the line's start still run where the match starts later.
#[test]
fn steps_that_ran_out_at_the_start_run_at_a_later_match() {
    let g = list(&["HEAD.*?ZQ".to_owned()]);
    let line = ["HEAD", &"Z".repeat(500), "\nHEADZQ"].concat();
    let before = LOCATED.get();
    assert_eq!(read(&g, line.as_bytes()), Ok(Some((0, Vec::new()))));
    assert_eq!(LOCATED.get() - before, 1);
}

/// The messages a syslog list holds a pattern each for.
const MESSAGES: [&str; 30] = [
    "Accepted %{WORD:m} for %{USER:u} from %{IP:ip} port %{INT:p} ssh2",
    "Failed password for %{USER:u} from %{IP:ip} port %{INT:p} ssh2",
    "Failed password for invalid user %{USER:u} from %{IP:ip} port %{INT:p} ssh2",
    "Invalid user %{USER:u} from %{IP:ip}",
    "Connection closed by %{IP:ip} port %{INT:p}",
    "Received disconnect from %{IP:ip}: %{GREEDYDATA:r}",
    r"pam_unix\(%{DATA:s}\): session opened for user %{USER:u}",
    r"pam_unix\(%{DATA:s}\): session closed for user %{USER:u}",
    r"reverse mapping checking getaddrinfo for %{HOSTNAME:h} \[%{IP:ip}\] failed",
    r"\(%{USER:u}\) CMD \(%{GREEDYDATA:c}\)",
    r"connect from %{HOSTNAME:h}\[%{IP:ip}\]",
    r"disconnect from %{HOSTNAME:h}\[%{IP:ip}\]",
    "%{WORD:q}: to=<%{DATA:to}>, relay=%{DATA:r}, delay=%{NUMBER:d}, status=%{WORD:st}",
    "%{WORD:q}: from=<%{DATA:f}>, size=%{INT:n}",
    r"%{WORD:q}: client=%{HOSTNAME:h}\[%{IP:ip}\]",
    "DHCPACK on %{IP:ip} to %{MAC:mac} via %{WORD:i}",
    "DHCPDISCOVER from %{MAC:mac} via %{WORD:i}",
    "DHCPREQUEST for %{IP:ip} from %{MAC:mac} via %{WORD:i}",
    "DHCPOFFER on %{IP:ip} to %{MAC:mac} via %{WORD:i}",
    r"query\[%{WORD:t}\] %{HOSTNAME:h} from %{IP:ip}",
    "IN=%{WORD:i} OUT=%{WORD:o} SRC=%{IP:s} DST=%{IP:d} LEN=%{INT:l}",
    r"Started %{GREEDYDATA:u}\.",
    r"Stopped %{GREEDYDATA:u}\.",
    "%{PATH:f}: %{GREEDYDATA:e}",
    "usb %{DATA:b}: new %{DATA:s} USB device number %{INT:n}",
    "link is %{WORD:s} at %{INT:mb} Mbps",
    r"Out of memory: Killed process %{INT:k} \(%{DATA:n}\)",
    "TCP: request_sock_TCP: Possible SYN flooding on port %{INT:p}",
    r"sudo: %{USER:u} : TTY=%{DATA:t} ; PWD=%{PATH:p} ; COMMAND=%{GREEDYDATA:c}",
    "%{TIMESTAMP_ISO8601:t} %{LOGLEVEL:l} %{GREEDYDATA:m}",
];

/// `count` patterns, each `head`, a syslog header and one message.
fn messages(head: &str, count: usize) -> Vec<String> {
    let last = "link is down on %{WORD:i}".to_owned();
    let one = |i: usize| "again ".repeat(i / MESSAGES.len()) + MESSAGES[i % MESSAGES.len()];
    (0..count - 1)
        .map(one)
        .chain([last])
        .map(|message| format!("{head}%{{SYSLOGBASE}} {message}"))
        .collect()
}

/// A long list holds at most twice the bytes its patterns do one at a time,
/// after a line that matches none of them or the last.
#[test]
fn a_long_list_holds_no_more_than_its_patterns_apart() {
    let last = MESSAGES.len() - 1;
    let mut cases: Vec<(&str, Vec<String>, String, Option<usize>)> = Vec::new();
    for (name, head) in [("messages", ""), ("messages at the start", "^")] {
        for (host, message, won) in [
            ("web1", "worker 7 finished job 88121 in 42 ms", None),
            ("web1", "worker 7 finished job caf\u{e9} in 42 ms", None),
            ("caf\u{e9}", "worker 7 finished job 88121 in 42 ms", None),
            ("web1", "link is down on eth0", Some(last)),
            ("web1", "link is down on eth0 \u{e9}", Some(last)),
        ] {
            let line = format!("Dec 27 09:41:02 {host} app[912]: {message}");
            cases.push((name, messages(head, last + 1), line, won));
        }
    }
    let empties: Vec<String> = (0..50).map(|i| format!("(?<f{i}>)")).collect();
    let captures = vec![format!(r"\b{}", empties.concat()); 100];
    cases.push(("empty captures", captures, "\u{2603}".repeat(256), None));
    let words = "%{WORD:a} %{WORD:b} %{WORD:c}";
    let words = (0..40).map(|i| format!("{words} code {i};")).collect();
    let line = "caf\u{e9} opened the door for nobody at noon ".repeat(8);
    cases.push(("words", words, line, None));

    let mut over = Vec::new();
    for (name, patterns, line, won) in cases {
        let before = live();
        let all = list(&patterns);
        assert_eq!(parse(&all, line.as_bytes()).map(|(pid, _)| pid), won);
        let together = live() - before;
        drop(all);
        let before = live();
        let one = |p: &String| list(std::slice::from_ref(p));
        let each: Vec<Grok> = patterns.iter().map(one).collect();
        let hit = |g: &Grok| parse(g, line.as_bytes()).is_some();
        assert_eq!(each.iter().position(hit), won);
        let apart = live() - before;
        if together > 2 * apart {
            over.push((name, line, together >> 10, apart >> 10));
        }
    }
    assert!(over.is_empty(), "KiB the list holds, then apart: {over:#?}");
}
