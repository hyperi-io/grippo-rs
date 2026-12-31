// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/joined.rs
// Purpose:   One engine over every pattern of a set that holds several regexes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A set's patterns as one regex engine, so a line is read once however many
//! regexes the set holds.
//!
//! The engine is a [`Direct`] pair of lazy DFAs. `meta::Regex` falls back to a
//! `PikeVM`, whose table of match offsets grows with the patterns times the
//! states: 950 MB for 1,000 words and 4 regexes. Where the pair gives up on a
//! haystack, the set asks its patterns one by one.

use std::sync::atomic::{AtomicU32, Ordering};

use regex_automata::nfa::thompson::WhichCaptures;
use regex_automata::{Input, MatchError, MatchErrorKind, MatchKind, PatternSet, hybrid::dfa, meta};
use regex_syntax::hir::Hir;

use super::direct::{Direct, DirectPlan};
use super::{Match, MergedAc, SetMatch, StrMatcher, hits_of};
use crate::sub::kernel::kernel::pool::{Guard, Pool};

/// The most regexes `find_iter` runs without first asking which patterns match,
/// as asking costs about as much as running eight.
const FEW: usize = 8;

/// Searches the patterns take one by one after one that ran out of room, as
/// filling an empty cache again can cost what 10,000 of them do.
const APART: u32 = 1 << 17;

/// The patterns go one by one: the engine gave up, or a search did less than [`APART`] ago.
#[derive(Debug)]
pub(super) struct Apart;

type Asked<T> = Result<T, Apart>;

/// The patterns of a set that one engine reads.
pub(super) struct Joined {
    /// Finds the leftmost match, and of those that start there the one of the
    /// pattern given first.
    pub(super) first: Direct,
    /// The searches left of [`APART`].
    apart: AtomicU32,
    /// Says which patterns match at all.
    which: dfa::DFA,
    caches: Pool<dfa::Cache>,
    /// The index in the set of each pattern of `hirs`, ascending.
    indices: Vec<usize>,
    /// The patterns that aren't words, by index in the set.
    pub(super) matchers: Vec<(usize, StrMatcher)>,
}

impl Joined {
    /// An engine over `hirs`, the patterns at `indices` in the set. Gives
    /// `matchers` back where the engine won't build.
    #[cold]
    pub(super) fn new(
        hirs: &[Hir],
        indices: Vec<usize>,
        matchers: Vec<(usize, StrMatcher)>,
    ) -> Result<Self, Vec<(usize, StrMatcher)>> {
        #[cfg(test)]
        if tests::OFF.with(std::cell::Cell::get) {
            return Err(matchers);
        }
        let config = meta::Config::new()
            .which_captures(WhichCaptures::None)
            .utf8_empty(false)
            .dfa(false);
        let Some(first) = DirectPlan::build_parsed(hirs, &config, 0) else {
            return Err(matchers);
        };
        let one = first.pair().forward();
        let config = one.get_config().clone().match_kind(MatchKind::All);
        let nfa = one.get_nfa().clone();
        let Ok(which) = dfa::Builder::new().configure(config).build_from_nfa(nfa) else {
            return Err(matchers);
        };
        Ok(Self {
            first,
            apart: AtomicU32::new(0),
            which,
            caches: Pool::new(),
            indices,
            matchers,
        })
    }

    /// Where in `matchers` the pattern `index` is, or for words would be.
    fn place(&self, index: usize) -> Result<usize, usize> {
        self.matchers.binary_search_by_key(&index, |(i, _)| *i)
    }

    /// `search`, or a give-up while the patterns go one by one.
    #[inline]
    pub(super) fn ask<T>(&self, search: impl FnOnce() -> Result<T, MatchError>) -> Asked<T> {
        let (order, one) = (Ordering::Relaxed, |left: u32| left.checked_sub(1));
        if self.apart.try_update(order, order, one).is_ok() {
            return Err(Apart);
        }
        let found = search();
        let full = |e: &MatchError| matches!(e.kind(), MatchErrorKind::GaveUp { .. });
        if found.as_ref().is_err_and(full) {
            self.first.clear();
            self.cache().reset(&self.which);
            self.apart.store(APART, Ordering::Relaxed);
        }
        found.map_err(|_| Apart)
    }

    /// The first match in `hay`. At one start the longest of `words` stands for
    /// them all, and the pattern given first wins.
    pub(super) fn find(&self, hay: &[u8], words: Option<&MergedAc>) -> Asked<Option<SetMatch>> {
        let Some((pid, start, end)) = self.ask(|| self.first.find(hay))? else {
            return Ok(None);
        };
        let index = self.indices[pid];
        let hit = |index, end| SetMatch { start, end, index };
        if let Some(words) = words.filter(|words| words.nested)
            && let Err(after) = self.place(index)
            && let Some(word) = words.find(hay, start)
        {
            let regexes = self.matchers[after..].iter();
            let before = regexes.take_while(|(index, _)| *index < word.index);
            let mut starting = before.filter_map(|(index, matcher)| {
                let found = matcher.plan.find_from(hay, start).ok()??;
                (found.start == start).then(|| hit(*index, found.end))
            });
            return Ok(Some(starting.next().unwrap_or(word)));
        }
        Ok(Some(hit(index, end)))
    }

    /// Every match in `hay`, by pattern.
    pub(super) fn hits(&self, hay: &[u8], words: Option<&MergedAc>) -> Vec<SetMatch> {
        let mut all = Vec::new();
        let found = match self.ask(|| self.first.find(hay)) {
            Ok(None) => return all,
            Ok(Some((pid, start, end))) => Some((self.indices[pid], start, end)),
            Err(_) => None,
        };
        let from = found.map_or(0, |(_, start, _)| start);
        let mut run = |(index, matcher): &(usize, StrMatcher)| {
            let index = *index;
            if !matcher.non_empty {
                all.extend(hits_of(index, matcher, hay));
                return;
            }
            // Most regexes match once or not at all, where an iterator costs
            // more to start than its searches do.
            let next = |at| matcher.plan.find_from(hay, at).ok().flatten();
            let mut hit = match found {
                Some((first, start, end)) if first == index => Some(Match { start, end }),
                _ => next(from),
            };
            while let Some(Match { start, end }) = hit {
                all.push(SetMatch { start, end, index });
                hit = (end < hay.len()).then(|| next(end)).flatten();
            }
        };
        let many = self.matchers.len() > FEW && found.is_some();
        let mut worded = true;
        if let Some(seen) = many.then(|| self.seen(hay, from)).flatten() {
            worded = false;
            for pid in seen.iter() {
                match self.place(self.indices[pid]) {
                    Ok(at) => run(&self.matchers[at]),
                    Err(_) => worded = true,
                }
            }
        } else {
            self.matchers.iter().for_each(run);
        }
        if let Some(words) = words.filter(|_| worded) {
            all.extend(words.hits(hay, from));
        }
        all
    }

    fn cache(&self) -> Guard<'_, dfa::Cache> {
        self.caches.get(|| self.which.create_cache())
    }

    /// Which patterns match in `hay`, where none does before `from`.
    fn seen(&self, hay: &[u8], from: usize) -> Option<PatternSet> {
        let mut seen = PatternSet::new(self.indices.len());
        let input = Input::new(hay).range(from..);
        let which = &self.which;
        self.ask(|| which.try_which_overlapping_matches(&mut self.cache(), &input, &mut seen))
            .ok()?;
        Some(seen)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use proptest::prelude::*;

    use super::*;
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, lines};
    use crate::sub::strmatch::strmatch::{Dialect, StrMatcherBuilder, StrMatcherSet};

    thread_local! {
        /// Builds a set with each regex on its own.
        pub(super) static OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The set, and the one that tries each regex on its own.
    fn both(builder: &StrMatcherBuilder, patterns: &[&str]) -> [StrMatcherSet; 2] {
        [false, true].map(|off| {
            OFF.with(|cell| cell.set(off));
            let set = builder.build_set(patterns);
            OFF.with(|cell| cell.set(false));
            set.unwrap_or_else(|e| panic!("{patterns:?}: {e}"))
        })
    }

    type Answers = (bool, Option<SetMatch>, Vec<SetMatch>);

    fn answers(set: &StrMatcherSet, hay: &[u8]) -> Answers {
        (
            set.is_match(hay),
            set.find(hay),
            set.find_iter(hay).collect(),
        )
    }

    /// Scanner names, client and request regexes, regexes no literal starts,
    /// words that start and overlap one another, anchors, look-around at a
    /// literal, and folded ones.
    const RULES: &[&str] = &[
        "sqlmap",
        "nikto",
        "HTTP",
        "HTTP/1",
        r"python-requests/\d+\.\d+",
        r"curl/[78]\.\d+",
        r"HTTP/\d\.\d",
        r"HTTP/1\.\d",
        r"/\.(?:env|git|svn|aws)\b",
        r"\bMozilla/\d",
        r"%27(?:%20)*(?:OR|AND)",
        r"[?&]id=\d+",
        r"(?i)\b(?:bot|crawler|spider)/\d",
        r"(?i)gecko",
        r"\w+\.html\?",
        r"\S+ HTTP/1\.1",
        r"\d+\.\d+\.\d+\.\d+ - - ",
        r"\d{2}/\w{3}/\d{4}",
        r"[\w.+-]+@[\w-]+\.\w+",
        r"^\S+ \S+ \S+ \[",
        r#""$"#,
        r"(\w+) (\w+)$",
        "GET /|POST /",
        r"GET /\S*",
        r"sshd\[\d+\]: \w+",
        r"port \d+",
    ];

    /// On every line of real web, mail and login logs, in either order and on
    /// eight threads at once, the set answers as each regex on its own does.
    #[test]
    fn a_set_answers_as_its_patterns_apart() {
        let files = [
            ("own-httpd", "access.log"),
            ("own-nginx", "access.log"),
            ("own-nginx", "error.log"),
            ("own-syslog", "3164/sshd.log"),
            ("own-syslog", "3164/postfix.log"),
        ];
        let hays: Vec<Vec<u8>> = files
            .iter()
            .flat_map(|(source, path)| {
                let bytes = file_bytes(source, path);
                let whole = bytes[..bytes.len().min(4096)].to_vec();
                let each = lines(&bytes).map(|(_, l)| l.to_vec());
                each.take(200).chain([whole]).collect::<Vec<_>>()
            })
            .collect();
        let mut found = [0_usize; 2];
        for fold in [false, true] {
            let builder = StrMatcher::builder().ascii_case_insensitive(fold);
            for patterns in [
                RULES,
                &RULES[..6],
                &RULES[4..6],
                &RULES[10..],
                &RULES[14..18],
            ] {
                let [set, apart] = both(&builder, patterns);
                assert!(set.joined.is_some() && apart.joined.is_none());
                let want: Vec<Answers> = hays.iter().map(|h| answers(&apart, h)).collect();
                std::thread::scope(|scope| {
                    for t in 0..8 {
                        let (set, hays, want) = (&set, &hays, &want);
                        scope.spawn(move || {
                            for i in 0..hays.len() {
                                let i = if t % 2 == 0 { i } else { hays.len() - 1 - i };
                                let line = String::from_utf8_lossy(&hays[i]);
                                assert_eq!(answers(set, &hays[i]), want[i], "{line:?}");
                            }
                        });
                    }
                });
                found[0] += want.iter().filter(|w| w.0).count();
                found[1] += want.iter().filter(|w| !w.0).count();
            }
        }
        assert!(
            found[0] > 0 && found[1] > 0,
            "{found:?} lines with and without"
        );
    }

    /// Where a word and a regex start together the longest word stands for the
    /// words, and the pattern given first wins.
    #[test]
    fn a_word_and_a_regex_at_one_start_keep_their_order() {
        for (patterns, want) in [
            // A longer word given later doesn't hide a regex given before it.
            (["ab", r"ab\d", "ab1c", r"\d+x"], (0, 3, 1)),
            (["ab", "ab1c", r"ab\d", r"\d+x"], (0, 4, 1)),
            ([r"ab\d", "ab", "ab1c", r"\d+x"], (0, 3, 0)),
            (["ab1c", "ab", r"ab\d", r"\d+x"], (0, 4, 0)),
            (["zz", r"b1\w", "ab1c", r"\d+x"], (0, 4, 2)),
        ] {
            let [set, apart] = both(&StrMatcher::builder(), &patterns);
            assert!(set.joined.is_some());
            let (got, hay) = (set.find(b"ab1c").unwrap(), b"ab1c ab ab1x");
            assert_eq!((got.start, got.end, got.index), want, "{patterns:?}");
            assert_eq!(answers(&set, hay), answers(&apart, hay), "{patterns:?}");
        }
    }

    /// A Unicode `\b` beside a character past ASCII stops the lazy DFA, and the
    /// set asks its patterns one by one.
    #[test]
    fn a_haystack_the_engine_gives_up_on_answers_the_same() {
        let patterns = ["ab", r"\bcd\d", r"\w+z\b", "abc", "^q"];
        let [set, apart] = both(&StrMatcher::builder(), &patterns);
        let joined = set.joined.as_ref().unwrap();
        for hay in ["\u{e9}cd1 abc fooz", "\u{e9} none", "x \u{e9}ab cd2"] {
            let hay = hay.as_bytes();
            assert!(joined.first.is_match(hay).is_err());
            assert_eq!(answers(&set, hay), answers(&apart, hay));
        }
    }

    /// In a dialect that matches characters, an empty match falls between two of
    /// them and never between one's bytes.
    #[test]
    fn an_empty_match_falls_between_characters() {
        let builder = StrMatcher::builder().dialect(crate::Dialect::JavaScript);
        let [set, apart] = both(&builder, &[r"\B", r"\d+x", r"\d+y"]);
        assert!(set.joined.is_some());
        let hay = "a\u{e9}".as_bytes();
        assert_eq!(set.find(hay).map(|m| (m.start, m.end)), Some((3, 3)));
        assert_eq!(answers(&set, hay), answers(&apart, hay));
    }

    /// Hundreds of words and regexes, with words that start one another.
    #[test]
    fn a_large_set_answers_as_its_patterns_apart() {
        let log = file_bytes("own-nginx", "error.log");
        for n in [40, 300] {
            let mut patterns: Vec<String> = (0..n).map(|i| format!("w{i}x")).collect();
            patterns.extend((0..n).map(|i| format!(r"r{i}-\d+")));
            let nested = |i| ["", "b", "bc"].map(|end| format!("n{i}a{end}"));
            patterns.extend((0..n).flat_map(nested));
            patterns.extend(RULES.iter().map(|p| (*p).to_owned()));
            let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
            let [set, apart] = both(&StrMatcher::builder(), &patterns);
            let made = format!("w3x r{}-17 w{}x r2- curl/7.1", n - 1, n - 2);
            let all: Vec<String> = (0..n).map(|i| format!("n{i}abc")).collect();
            let hays = lines(&log).map(|(_, l)| l.to_vec()).take(20);
            for hay in hays.chain([made.into_bytes(), all.join(" ").into_bytes()]) {
                assert_eq!(answers(&set, &hay), answers(&apart, &hay), "{n}");
            }
        }
    }

    /// Two regexes join, and one regex, words alone and an engine past its
    /// size limit don't.
    #[test]
    fn a_set_joins_two_regexes_or_more() {
        let joins = |patterns: &[&str]| StrMatcherSet::new(patterns).unwrap().joined.is_some();
        assert!(joins(&[r"a\d+b", r"c\d+d"]));
        assert!(!joins(&[r"a\d+b", "word", "other"]));
        assert!(!joins(&["word", "other", "^start"]));
        let big: Vec<String> = (0..30).map(|i| format!(r"{i}\w{{60}}")).collect();
        let big: Vec<&str> = big.iter().map(String::as_str).collect();
        assert!(!joins(&big));
        let set = StrMatcherSet::new(&big).unwrap();
        let hay = [b"x3".as_slice(), &[b'a'; 60]].concat();
        assert_eq!(set.find(&hay).map(|m| (m.start, m.index)), Some((1, 3)));
    }

    /// A pattern of literals and classes over two letters, so literals start
    /// and overlap one another and matches run into each other.
    fn pattern() -> impl Strategy<Value = String> {
        let piece = prop::sample::select(vec![
            "ab",
            "aba",
            "ba",
            "b",
            "a",
            "abab",
            "[ab]",
            "[ab]+",
            "a*",
            "b?",
            "(?:ab|ba)",
            "(?:a|ab)",
            r"\b",
            "^",
            "$",
            r"\d",
            "(?:ab)+",
            "(?i:ab)",
            ".",
            r"\w+?",
            "\u{e9}",
            "(?=b)",
            "()",
            r"\B",
            r"\b{start-half}",
            "(?m)^",
            "(?m)$",
            "(?R).",
            "(?s).",
            "[^a]",
            r"\W",
            r"\p{L}",
            r"\P{L}+",
            "[a-z--[b]]",
            "(?i)[a-z--[k]]",
            "(?i:[a-c--[b]])",
            "(?i-u:k)",
            "(?i)k",
            r"\s*",
        ]);
        prop::collection::vec(piece, 1..5).prop_map(|p| p.concat())
    }

    const DIALECTS: [Dialect; 5] = [
        Dialect::Rust,
        Dialect::Java,
        Dialect::JavaScript,
        Dialect::Python,
        Dialect::Pcre,
    ];

    /// In every dialect a match that ends before a byte that isn't UTF-8 is
    /// found beside a pattern that matches empty, in a set of two and of nine.
    #[test]
    fn a_match_before_a_broken_byte_is_found_beside_an_empty_one() {
        let broken: [&[u8]; 5] = [b"\x80", b"\xbf\x80", b"\xff", b"\xc3", b"\xe2\x82"];
        let nine = [
            ".", "a*", r"\d+", "[^a]b", r"\w+", r"\s", "b?", "[a-c]d", "$",
        ];
        for dialect in DIALECTS {
            let builder = StrMatcher::builder().dialect(dialect);
            for patterns in [&nine[..2], &nine] {
                let [set, apart] = both(&builder, patterns);
                assert!(set.joined.is_some());
                for (line, byte) in [" @", "7@", "a7@\u{e9}7@ab"]
                    .iter()
                    .flat_map(|line| broken.map(|byte| (line, byte)))
                {
                    let hay: Vec<&[u8]> = line.as_bytes().split(|&b| b == b'@').collect();
                    let hay = hay.join(byte);
                    let got = answers(&set, &hay);
                    let shown = format!("{patterns:?} in {dialect:?} on {}", hay.escape_ascii());
                    assert_eq!(got, answers(&apart, &hay), "{shown}");
                    let at = line.find('@');
                    let before = |m: &SetMatch| m.start < m.end && Some(m.end) == at;
                    assert!(got.2.iter().any(before), "{shown}: {:?}", got.2);
                }
            }
        }
    }

    /// Text that makes a new state at each word runs the engine out of room,
    /// and the patterns then go one by one for a while. The engine then starts
    /// on an empty cache. Text it can't read doesn't count.
    #[test]
    fn a_set_out_of_room_goes_one_by_one_for_a_while() {
        let patterns: Vec<String> = (0..24).map(|i| format!(r"\bk{i}=.*v{i}!")).collect();
        let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let [set, apart] = both(&StrMatcher::builder(), &patterns);
        let joined = set.joined.as_ref().unwrap();
        let rests = || joined.apart.load(Ordering::Relaxed);
        let unread = "k1=\u{e9} and v2!".as_bytes();
        assert_eq!(set.find(unread), None);
        assert!(joined.first.find(unread).is_err() && rests() == 0);
        let mut seed = 7_usize;
        let mut line = || {
            let mut line = String::new();
            for _ in 0..40 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                write!(line, "k{}=x ", (seed >> 33) % 24).unwrap();
            }
            line.into_bytes()
        };
        let lines = 4000;
        let ran = (0..lines).filter(|_| {
            let (hay, on) = (line(), rests() == 0);
            assert_eq!(set.find(&hay), apart.find(&hay));
            on
        });
        let ran = ran.count();
        assert!(ran > 0 && ran < lines / 2, "{ran} of {lines} lines");
        assert!(rests() > 0 && rests() < APART - 1000, "{}", rests());
        assert_eq!(joined.first.find(b"GET / k1=x v1!"), Ok(Some((1, 6, 14))));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn a_generated_set_answers_as_its_patterns_apart(
            patterns in prop::collection::vec(pattern(), 2..24),
            hays in prop::collection::vec(
                prop::collection::vec(
                    prop::sample::select(vec![
                        b"a".as_slice(), b"b", b"ab", b"AB", b"aba", b" ", b"1", b"k", b"K", b"\n", b"\r\n", b"\r",
                        "\u{e9}".as_bytes(), "\u{212a}".as_bytes(), "\u{1f600}".as_bytes(),
                        b"\xff", b"\x80", b"\xc3", b"\xe2\x82",
                    ]),
                    0..24,
                ),
                1..6,
            ),
            fold in any::<bool>(),
            dialect in prop::sample::select(DIALECTS.to_vec()),
        ) {
            let builder = StrMatcher::builder().ascii_case_insensitive(fold).dialect(dialect);
            // A dialect refuses what it doesn't have.
            let patterns: Vec<&str> = patterns
                .iter()
                .map(String::as_str)
                .filter(|p| builder.build(p).is_ok())
                .collect();
            let [set, apart] = both(&builder, &patterns);
            for hay in &hays {
                let hay = hay.concat();
                let (got, want) = (answers(&set, &hay), answers(&apart, &hay));
                prop_assert_eq!(got, want, "{:?} on {} in {:?}", patterns, hay.escape_ascii(), dialect);
            }
        }
    }
}
