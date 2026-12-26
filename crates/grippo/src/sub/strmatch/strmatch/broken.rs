// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/broken.rs
// Purpose:   fancy-regex on a haystack that isn't all UTF-8
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The one way into fancy-regex, so a byte that isn't UTF-8 matches nothing and
//! hides nothing after it, as on the regex crate.
//!
//! fancy-regex 0.21 and 0.22 step from start to start by the length the lead
//! byte claims. `\xff` claims 4 bytes and a stray `\x80` 2, so the starts in
//! between are never tried. Their `.` takes such a byte too.
//!
//! This file goes once a release steps one byte past a byte that isn't UTF-8,
//! forward and in a lookbehind, and its `.`, `(?s:.)`, `\N` and `\O` refuse
//! one. The tests then pass with `text` always the haystack and [`builder`] as
//! `RegexBuilder::new`.

use std::borrow::Cow;
use std::ops::Range;

use fancy_regex::{MatchBytes, Regex, RegexBuilder, RegexInput};

use super::Match;
use super::dialect::{Spot, rewrite_text};
use super::plan::{BacktrackLimitError, resume};
use crate::sub::kernel::kernel::quoted;

/// Two bytes that claim to be one character and aren't: fancy-regex steps over
/// both, either way, and no class takes them.
const BROKEN: &[u8] = b"\xC0\x80";

/// How far either side of a match a search from an offset checks. A path that reads further than
/// this past it, up to a stray continuation byte, and fails there can leave a lesser match.
const NEAR: usize = 256;

#[cfg(test)]
thread_local! {
    /// Searches this thread's readers have run.
    pub(crate) static RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Bytes this thread's readers have checked for UTF-8.
    static CHECKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether `hay` is UTF-8.
#[inline]
fn is_text(hay: &[u8]) -> bool {
    #[cfg(test)]
    CHECKED.set(CHECKED.get() + hay.len());
    quoted::text(hay).is_some()
}

/// `at`, or the end of the character it splits.
fn edge(hay: &[u8], at: usize) -> usize {
    let inside = |i: usize| hay.get(i).is_some_and(|b| (0x80..0xC0).contains(b));
    if !inside(at) {
        return at;
    }
    let lead = (at.saturating_sub(3)..at).rev().find(|&i| !inside(i));
    let whole = lead.and_then(|lead| {
        let chunk = hay[lead..hay.len().min(lead + 4)].utf8_chunks().next()?;
        Some(lead + chunk.valid().chars().next()?.len_utf8())
    });
    whole.map_or(at, |end| end.max(at))
}

/// Where a haystack is as fancy-regex reads it.
struct Text<'h> {
    bytes: Cow<'h, [u8]>,
    /// Where `bytes` starts in the haystack.
    base: usize,
    /// Where each byte that isn't UTF-8 is past `base`, and in `bytes`.
    broken: Vec<(usize, usize)>,
}

impl<'h> Text<'h> {
    const fn plain(hay: &'h [u8]) -> Self {
        Self {
            bytes: Cow::Borrowed(hay),
            base: 0,
            broken: Vec::new(),
        }
    }

    /// The part `at` of `hay`, with [`BROKEN`] for each byte that isn't UTF-8.
    #[cold]
    fn marked(hay: &[u8], at: Range<usize>) -> Self {
        let (mut bytes, mut broken) = (Vec::with_capacity(at.len()), Vec::new());
        for chunk in hay[at.clone()].utf8_chunks() {
            bytes.extend_from_slice(chunk.valid().as_bytes());
            for _ in chunk.invalid() {
                broken.push((bytes.len() - broken.len(), bytes.len()));
                bytes.extend_from_slice(BROKEN);
            }
        }
        Self {
            bytes: Cow::Owned(bytes),
            base: at.start,
            broken,
        }
    }

    /// A search from `at` in the haystack.
    fn input(&self, at: usize) -> RegexInput<'_, [u8]> {
        let at = at - self.base;
        let marks = self.broken.partition_point(|&(hay, _)| hay < at);
        RegexInput::new(&*self.bytes).from_pos(at + marks)
    }

    /// Where `m` is in the haystack.
    fn span(&self, m: &MatchBytes<'_>) -> Match {
        let back = |at| self.base + at - self.broken.partition_point(|&(_, text)| text < at);
        Match::over(back(m.start())..back(m.end()))
    }

    /// [`Self::span`] of a whole match from a search from `from`. A `\K` in a lookaround can put
    /// its start before `from` or past its end, so it is held between the two.
    fn whole(&self, m: &MatchBytes<'_>, from: usize) -> Match {
        let Match { start, end } = self.span(m);
        Match::over(start.max(from).min(end)..end)
    }
}

/// A builder for `pattern` with each `.`, `\N` and `\O` as a class, which takes
/// only characters.
pub(crate) fn builder(pattern: &str) -> RegexBuilder {
    let read = rewrite_text(pattern, |spot| {
        Ok(match spot {
            Spot::Dot { dot_all: true, .. } | Spot::Escape(b'O', false) => Some(r"(?u:[\s\S])"),
            Spot::Dot { crlf: true, .. } => Some(r"(?u:[^\r\n])"),
            Spot::Dot { .. } | Spot::Escape(b'N', false) => Some(r"(?u:[^\n])"),
            _ => None,
        })
    });
    let mut builder = RegexBuilder::new(&read.unwrap_or(Cow::Borrowed(pattern)));
    // For `Reader::joined`. Every `\z` would leave the regex engine for it.
    builder.allow_input_assertion_overrides(pattern.contains(r"\G"));
    builder
}

/// A regex on one haystack.
pub(crate) struct Reader<'r, 'h> {
    regex: &'r Regex,
    hay: &'h [u8],
    /// `hay` as every search of a run reads it, `None` for one search.
    text: Option<Text<'h>>,
    /// Whether `\G` holds where a search starts.
    joined: bool,
}

/// The matches of a haystack in order, each found by one search.
pub(crate) struct Run<'r, 'h> {
    reader: Reader<'r, 'h>,
    /// Where the next search starts.
    at: usize,
    /// Where the last match ends.
    last: Option<usize>,
    /// Whether an empty match stands where the last match ends, as in Java.
    java: bool,
}

impl<'r, 'h> Run<'r, 'h> {
    /// A run of `reader`'s searches from `at` on.
    pub(crate) const fn new(reader: Reader<'r, 'h>, at: usize, java: bool) -> Self {
        Self {
            reader,
            at,
            last: None,
            java,
        }
    }

    /// The next match. `search` gives the match its reader finds from an offset on.
    #[inline]
    pub(crate) fn next(
        &mut self,
        mut search: impl FnMut(&Reader<'r, 'h>, usize) -> Found,
    ) -> Found {
        while let Some(m) = search(&self.reader, self.at)? {
            let empty = m.start == m.end;
            // fancy-regex's own rule: `\G` holds after a match that read text, though `\K` left it empty.
            self.reader.joined = !(empty && m.end == self.at);
            self.at = if self.java {
                resume(self.reader.hay, m)
            } else {
                m.end + usize::from(empty)
            };
            let beside = self.last.replace(m.end) == Some(m.end);
            if self.java || !(empty && beside) {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }
}

type Searched = Result<Option<Match>, fancy_regex::Error>;

type Found = Result<Option<Match>, BacktrackLimitError>;

impl<'r, 'h> Reader<'r, 'h> {
    /// A reader for one search, which checks the text round it alone.
    pub(crate) const fn new(regex: &'r Regex, hay: &'h [u8]) -> Self {
        Self {
            regex,
            hay,
            text: None,
            joined: true,
        }
    }

    /// A reader for a run of searches, which checks `hay` once.
    pub(crate) fn run(regex: &'r Regex, hay: &'h [u8]) -> Self {
        let text = if is_text(hay) {
            Text::plain(hay)
        } else {
            Text::marked(hay, 0..hay.len())
        };
        Self {
            text: Some(text),
            ..Self::new(regex, hay)
        }
    }

    /// A reader for any number of searches of a `hay` that came as a `str`, which checks nothing.
    pub(crate) const fn text(regex: &'r Regex, hay: &'h [u8]) -> Self {
        Self {
            regex,
            hay,
            text: Some(Text::plain(hay)),
            joined: true,
        }
    }

    // Inlined, so fancy-regex's own `is_match` keeps two callers. With one it
    // costs 5 to 9% more.
    #[inline]
    pub(crate) fn is_match(&self) -> Result<bool, BacktrackLimitError> {
        let text = self.text.as_ref();
        if !text.map_or_else(|| is_text(self.hay), |text| text.broken.is_empty()) {
            return Ok(self.find(0)?.is_some());
        }
        let found = self.regex.is_match(self.hay);
        found.map_err(|_| BacktrackLimitError)
    }

    /// The leftmost match that starts at `from` or later.
    pub(crate) fn find(&self, from: usize) -> Found {
        self.search::<false>(from, |text, input| {
            let found = self.regex.find_input(input)?;
            Ok(found.map(|m| text.whole(&m, from)))
        })
    }

    /// Whether a search may step past the end: fancy-regex steps by the length a byte claims, and
    /// its absent repeater panics there.
    fn overruns(&self) -> bool {
        let tail = &self.hay[self.hay.len().saturating_sub(3)..];
        !tail.is_ascii() && self.is_absent() && !is_text(self.hay)
    }

    /// Whether the pattern may hold an absent repeater, which reads across a byte that isn't UTF-8.
    fn is_absent(&self) -> bool {
        self.regex.as_str().contains("(?~")
    }

    /// Whether the pattern may hold `\G`, whose place is where the last search ended.
    fn joins(&self) -> bool {
        self.regex.as_str().contains(r"\G")
    }

    /// Call `put` with the index of each group and its place in
    /// [`Self::find`]'s match. `false` where there is no match, whatever `put`
    /// was given. With `HELD` the match starts at `from`.
    #[inline]
    pub(crate) fn captures<const HELD: bool>(
        &self,
        from: usize,
        mut put: impl FnMut(usize, Option<Match>),
    ) -> Result<bool, BacktrackLimitError> {
        let found = self.search::<HELD>(from, |text, input| {
            let Some(found) = self.regex.captures_input(input)? else {
                return Ok(None);
            };
            for (index, m) in found.iter().enumerate().skip(1) {
                put(index, m.map(|m| text.span(&m)));
            }
            let whole = found.get(0).map(|m| text.whole(&m, from));
            put(0, whole);
            Ok(whole)
        });
        Ok(found?.is_some())
    }

    /// What `run` finds from `from` on. A search of the haystack itself is right where the text it
    /// passed is UTF-8, and any other runs again on marked copies.
    #[inline]
    fn search<const HELD: bool>(
        &self,
        from: usize,
        mut run: impl FnMut(&Text<'_>, RegexInput<'_, [u8]>) -> Searched,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        let at = edge(self.hay, from);
        if at > self.hay.len() || HELD && at != from {
            return Ok(None);
        }
        let mut find = |text: &Text<'_>, input: RegexInput<'_, [u8]>| {
            #[cfg(test)]
            RUNS.set(RUNS.get() + 1);
            let found = run(text, input.continue_from_previous_match_end(self.joined));
            found.map_err(|_| BacktrackLimitError)
        };
        if let Some(text) = &self.text {
            // Only an empty match stands inside a character.
            if at != from
                && let Some(m) = find(text, text.input(from).anchored(true))?
                && m.start == m.end
            {
                return Ok(Some(m));
            }
            return find(text, text.input(at).anchored(HELD));
        }
        if self.overruns() {
            return self.search_marked::<HELD>(at, run);
        }
        let text = Text::plain(self.hay);
        let found = find(&text, text.input(at).anchored(HELD))?;
        if self.read_right(at, found) {
            return Ok(found);
        }
        self.search_marked::<HELD>(at, run)
    }

    /// Whether the text round a search from `at` that found `found` is UTF-8. A loop of searches
    /// starts at 0 once, so that search checks it all.
    fn read_right(&self, at: usize, found: Option<Match>) -> bool {
        let found = found.filter(|_| at > 0);
        let end = found.map_or(self.hay.len(), |m| m.start.max(m.end) + NEAR);
        let end = edge(self.hay, end.min(self.hay.len()));
        let near = self.hay.get(edge(self.hay, at.saturating_sub(NEAR))..end);
        near.is_some_and(is_text)
    }

    /// Where a copy for a search from `at` starts: for a lookbehind, which may read back any
    /// distance, at the last byte before it that isn't UTF-8, or at the haystack's own start.
    fn back(&self, at: usize) -> usize {
        if !["(?<=", "(?<!"]
            .iter()
            .any(|b| self.regex.as_str().contains(b))
        {
            return edge(self.hay, at.saturating_sub(NEAR));
        }
        let mut size = NEAR;
        loop {
            let (mut last, mut end) = (None, edge(self.hay, at.saturating_sub(size)));
            for chunk in self.hay[end..at].utf8_chunks() {
                end += chunk.valid().len();
                if !chunk.invalid().is_empty() {
                    last = Some(end);
                    end += chunk.invalid().len();
                }
            }
            if last.is_some() || size >= at {
                return last.unwrap_or(0);
            }
            size *= 2;
        }
    }

    /// [`Self::search`] on copies that each end after a byte that isn't UTF-8, as no match and no
    /// lookaround reads across one but an absent repeater's.
    #[cold]
    fn search_marked<const HELD: bool>(
        &self,
        mut at: usize,
        mut run: impl FnMut(&Text<'_>, RegexInput<'_, [u8]>) -> Searched,
    ) -> Result<Option<Match>, BacktrackLimitError> {
        let hay = self.hay;
        let mut size = if self.joins() || self.is_absent() {
            hay.len()
        } else {
            NEAR
        };
        let mut start = self.back(at);
        loop {
            let next = edge(hay, hay.len().min(at.saturating_add(size)));
            let end = match std::str::from_utf8(&hay[next..]) {
                Ok(_) => hay.len(),
                Err(e) => next + e.valid_up_to() + 1,
            };
            let text = Text::marked(hay, start..end);
            #[cfg(test)]
            RUNS.set(RUNS.get() + 1);
            let found = run(&text, text.input(at).anchored(HELD));
            let found = found.map_err(|_| BacktrackLimitError)?;
            // A match at the end of the copy is the next copy's to find.
            if HELD || end == hay.len() || found.is_some_and(|m| m.start < end) {
                return Ok(found);
            }
            (at, start, size) = (end, end - 1, size * 2);
        }
    }
}

#[cfg(all(test, feature = "backtracking"))]
mod tests {
    use crate::sub::strmatch::strmatch::{BuildError, Dialect, ReplaceSyntax, StrMatcher, Tier};
    use proptest::prelude::*;

    /// Every kind of byte that isn't UTF-8: one that starts nothing, stray
    /// continuations, characters cut short, an overlong one and a surrogate.
    const BROKEN: [&[u8]; 9] = [
        b"\xff",
        b"\x80",
        b"\xc3",
        b"\xe2\x82",
        b"\xf0\x9f\x98",
        b"\xff\xfe",
        b"\x80\x80\x80\x80",
        b"\xc0\x80",
        b"\xed\xa0\x80",
    ];

    fn built(pattern: &str, dialect: Dialect) -> Result<StrMatcher, BuildError> {
        let builder = StrMatcher::builder();
        builder.backtracking(true).dialect(dialect).build(pattern)
    }

    /// `line` with each `@` as `byte`.
    fn put(line: &str, byte: &[u8]) -> Vec<u8> {
        line.as_bytes()
            .split(|&b| b == b'@')
            .collect::<Vec<_>>()
            .join(byte)
    }

    /// Every answer of `m` on `hay`: each call's matches and groups.
    fn answers(m: &StrMatcher, hay: &[u8]) -> Vec<Option<Vec<(usize, usize)>>> {
        let groups = |c: super::super::Captures| {
            Some(
                (0..3)
                    .filter_map(|i| c.get(i))
                    .map(|m| (m.start, m.end))
                    .collect(),
            )
        };
        let spans = |m: super::Match| Some(vec![(m.start, m.end)]);
        let mut all = vec![m.is_match(hay).then(Vec::new), m.find(hay).and_then(spans)];
        all.extend(m.find_iter(hay).map(spans));
        all.push(None);
        all.extend(m.captures_iter(hay).map(groups));
        for from in 0..=hay.len() {
            all.push(m.captures_at(hay, from).and_then(groups));
            all.push(m.try_find_from(hay, from).ok().flatten().and_then(spans));
        }
        all
    }

    /// A `str` is UTF-8 already, so a search of one reads no further than its match needs.
    #[test]
    fn a_search_of_a_str_checks_none_of_it() {
        let text = format!("k: a bb {}", "caf\u{e9} \u{20ac}9 ".repeat(5000));
        for pattern in [r"\w+(?=:)", r"(\w)\1", r"(?<=k: )(a)"] {
            let m = built(pattern, Dialect::Pcre).unwrap();
            let rep = m.replacement("$1", ReplaceSyntax::Rust);
            let mut caps = m.create_captures();
            super::CHECKED.set(0);
            assert!(m.is_match_str(&text) && m.try_is_match_str(&text).unwrap());
            assert!(m.find_str(&text).is_some() && m.captures_str(&text).is_some());
            assert!(m.captures_into_str(&text, &mut caps));
            assert!(m.try_captures_at_str(&text, 0).unwrap().is_some());
            assert!(m.find_iter_str(&text).count() + m.captures_iter_str(&text).count() > 1);
            assert!(m.replace_all_str(&text, &rep).len() <= text.len());
            assert!(m.split_str(&text).count() > 1);
            assert_eq!(super::CHECKED.get(), 0, "{pattern}");
            assert!(m.is_match(text.as_bytes()));
            assert_eq!(super::CHECKED.get(), text.len(), "{pattern}");
        }
    }

    /// A match that takes a character needs no search for its place, and an empty one does. A
    /// pattern with Unicode off, whose match may split a character, doesn't build.
    #[test]
    fn a_str_match_is_one_on_character_boundaries() {
        for pattern in [r"(?i-u:[^a])(?=.)", r"(?-u:\xA9)(?=:)"] {
            assert!(built(pattern, Dialect::Rust).is_err(), "{pattern}");
        }
        for (pattern, safe) in [
            (r"\w+(?=:)", true),
            (r"\w*(?=:)", false),
            (r"(?=a-u)a", true),
            (r"(?<=--user )\w+", true),
        ] {
            let m = built(pattern, Dialect::Rust).unwrap();
            assert_eq!(m.boundary_safe, safe, "{pattern}");
            for text in ["\u{e9}:", "ab:", ":", "\u{e9}a-u", "--user \u{e9}"] {
                assert_eq!(
                    m.is_match_str(text),
                    m.find_str(text).is_some(),
                    "{pattern}"
                );
            }
        }
    }

    /// An absent repeater reads on past a byte that isn't UTF-8, to an `x` a copy may leave out.
    #[test]
    fn an_absent_repeater_reads_the_whole_of_a_broken_text() {
        let m = built(r"\A(?~x)\z", Dialect::Rust).unwrap();
        for (line, found) in [("@x", false), ("@y", true)] {
            for n in [1, 255, 256, 257, 600] {
                let hay = put(&format!("{}{line}", "a".repeat(n)), b"\xff");
                assert_eq!(m.try_find(&hay).unwrap().is_some(), found, "{n} {line}");
                assert_eq!(m.find_iter(&hay).next().is_some(), found, "{n} {line}");
            }
        }
    }

    /// A byte that isn't UTF-8 reads as one the pattern can't match: a line end
    /// for a pattern with a dot, and `\x01` for the rest.
    #[test]
    fn a_broken_byte_hides_no_match() {
        let patterns = [
            r"(?>[0-9]+a?)[ ,]",
            r"[0-9]++,",
            r"(?:[0-9]a?)++,",
            r"\d(?=,)",
            r"\d(?!b)",
            r"(?<=\s)\d",
            r"(?<!\d)\d+(?!\d)",
            r"(?<=\d)[ ,]",
            r"(?<!\d)[ ,]",
            r"(?<=^|\s)\d",
            r"(?<=\d{2})\w",
            r"(?<=a|\d )[a-z]+",
            r"(?<!.)\d",
            r"(?<=.)\d",
            r"(\d)\w? *\1",
            r"(?i)(b)\1",
            r"(?=\d.*end)\d",
            r"(?!.*end)\d",
            r"(?>\d.*),?",
            r"\d.*,(?!z)",
            r"\d\N*,(?!z)",
            r"\b\d+,(?<!z,)",
            r"(?m)(?<!,)$",
            r"(?>(?:1|\d,)*)(?= |end)",
            r"(?:\d(?=[ ,])|(?<=b)[a-z ])+",
            r"\d,\K ?",
            r"(\d)?(?(1),|b)",
            r"(?~x)",
            // The linear tiers.
            r"\d+,",
            r"[ ,]",
            r"1|22|end",
            r"(?i)end|B@?",
            r"^\d|,$",
        ];
        let lines = [
            "1b, @ 1, end",
            "1b, @1, end",
            "1, @1b 1, 2, end",
            "b1@1,@1, end",
            "@1,",
            "1@,1 @22,b",
            "bb @bB 1,",
            "\u{e9}@1, \u{20ac}@\u{1f600}22, end@",
            "@",
        ];
        // A search from the broken byte itself, and one from inside a character.
        let m = built(r"\d*(?!b)", Dialect::Rust).unwrap();
        for (hay, from, at) in [(b"1b\xff1", 2, 2), (b"1\xc3\xa91", 2, 3)] {
            assert_eq!(m.captures_at(hay, from).unwrap().get(0).unwrap().start, at);
        }
        // `\K` in a lookaround starts no match before the last one's end, or past its own.
        for (pattern, spans, text) in [
            (r"a|b(?<=\Kab)", &[(0, 1), (1, 2)][..], "[][]"),
            (r"a(?=b\K)", &[(1, 1), (3, 3)], "a[]ba[]b"),
            (r"(a)\Kb", &[(1, 2), (3, 4)], "a[a]a[a]"),
        ] {
            let m = built(pattern, Dialect::Rust).unwrap();
            let hay = if spans[0].0 == 0 { "ab" } else { "abab" };
            let found: Vec<_> = m
                .find_iter(hay.as_bytes())
                .map(|m| (m.start, m.end))
                .collect();
            assert_eq!(found, spans, "{pattern}");
            let rep = m.replacement("[$1]", ReplaceSyntax::Rust);
            assert_eq!(m.replace_all_str(hay, &rep), text, "{pattern}");
        }
        // An empty match stands before and after each character and each such byte.
        for (pattern, hay, starts) in [
            ("(?>x*)", &b"a\xff"[..], &[0, 1, 2][..]),
            ("(?>x*)", b"a\xff1", &[0, 1, 2, 3]),
            ("(?>x*)", b"\xc3\xa9x1", &[0, 2, 4]),
            (r"(?>\Ga*)", b"aab", &[0]),
            (r"(?>\Ga*)", b"\xffaab", &[0]),
            (r"(\Gk)|(k)=\w+", b" k=hunter2", &[1]),
            (r"(?>1*)(?!~)", b"\xe2\x82", &[0, 1, 2]),
            ("(?~\u{e9})", b"\xc3\xa9", &[0, 1, 2]),
            ("(?~\u{1f600})", b"a\xf0\x9f\x98\x80", &[0, 5]),
            (r"a+(?>x*)(?!a)|a", b"aaa\x80", &[0]),
        ] {
            let m = built(pattern, Dialect::Rust).unwrap();
            let found: Vec<usize> = m.find_iter(hay).map(|m| m.start).collect();
            assert_eq!(found, starts, "{pattern} on {}", hay.escape_ascii());
            let whole = |c: super::super::Captures| c.get(0).map(|m| m.start);
            let groups: Vec<usize> = m.captures_iter(hay).filter_map(whole).collect();
            assert_eq!(
                groups,
                starts,
                "{pattern} on {}, groups",
                hay.escape_ascii()
            );
        }
        // Past the stretch a search checks: a broken byte well after the match, and well before it.
        let far = "a".repeat(3000);
        let m = built(r"(?<=b)a*+(?!a)|\d(?=,)", Dialect::Rust).unwrap();
        for (hay, want) in [
            (put(&format!("1,{far}@"), b"\xff"), (0, 1)),
            (put(&format!("@{far}1,"), b"\x80"), (3001, 3002)),
            (put(&format!("@{far}@b{far}@"), b"\x80"), (3003, 6003)),
        ] {
            assert_eq!(m.find(&hay).map(|m| (m.start, m.end)), Some(want));
        }
        // A lookbehind that reads back past the stretch a copy holds, and finds no start of text there.
        for (pattern, line, at) in [
            (r"(?<=^a{256})b", format!("z{}b", "a".repeat(300)), None),
            (r"(?<=^a{300})b", format!("{}b", "a".repeat(300)), Some(300)),
            (r"(?<=a{257})b", format!("{}b", "a".repeat(257)), Some(257)),
            (r"(?<=a{257})b", format!("@{}b", "a".repeat(257)), Some(258)),
            (r"(?<=a{257})b", format!("a@{}b", "a".repeat(256)), None),
            (r"(?<!za{300})b", format!("z{}b", "a".repeat(300)), None),
        ] {
            let m = built(pattern, Dialect::Rust).unwrap();
            let hay = put(&format!("{line}@"), b"\xff");
            let found = m.try_find_from(&hay, hay.len() - 2).unwrap();
            assert_eq!(found.map(|m| m.start), at, "{pattern} on {line}");
        }
        // Past the first step back, with a character across each place a step can start.
        for pad in 0..4 {
            let (fill, n) = ("\u{1f600}".repeat(400) + &"a".repeat(pad), 400 + pad);
            for (pattern, head, found) in [
                (format!(r"(?<=^\D{{{n}}})b"), "", true),
                (format!(r"(?<=^\D{{{n}}})b"), "z@", false),
                (format!(r"(?<=\D{{{n}}})b"), "z@", true),
                (format!(r"(?<=\D{{{}}})b", n + 1), "z@", false),
            ] {
                let m = built(&pattern, Dialect::Rust).unwrap();
                let hay = put(&format!("{head}{fill}b@"), b"\xe2\x82");
                let got = m.try_find_from(&hay, hay.len() - 3).unwrap();
                assert_eq!(got.is_some(), found, "{pattern} after {head:?}");
            }
        }
        for pattern in patterns {
            let plain = if pattern.contains(['.', 'N']) {
                b'\n'
            } else {
                1
            };
            for dialect in [Dialect::Rust, Dialect::Java] {
                let m = match built(pattern, dialect) {
                    Ok(m) => m,
                    // Java refuses `(?i)` on this tier, and `\N`.
                    Err(_) if dialect == Dialect::Java => continue,
                    Err(e) => panic!("{pattern}: {e}"),
                };
                for (line, byte) in lines.iter().flat_map(|l| BROKEN.map(|b| (l, b))) {
                    let hay = put(line, byte);
                    let plain = put(line, &vec![plain; byte.len()]);
                    let shown = hay.escape_ascii();
                    assert_eq!(
                        answers(&m, &hay),
                        answers(&m, &plain),
                        "{pattern} on {shown}"
                    );
                }
            }
        }
    }

    /// A caller's own loop over text whose every stretch ends in a byte that isn't UTF-8.
    #[test]
    fn a_loop_of_lookbehind_searches_reads_each_stretch_alone() {
        use std::time::Instant;
        let m = built(r"(?<=k=)(\w)\1", Dialect::Rust).unwrap();
        let stretch = put(&format!("{}k=aa@", "x ".repeat(148)), b"\xff");
        let run = |hay: &[u8]| {
            let (mut at, mut found) = (0, 0);
            while let Ok(Some(m)) = m.try_find_from(hay, at) {
                (at, found) = (m.end, found + 1);
            }
            found
        };
        // Work that grows with the square of the text takes 16 times as long for 4 times of it.
        let times: Vec<_> = [250, 500, 1000, 2000]
            .map(|n| {
                let hay = stretch.repeat(n);
                let best = (0..3).map(|_| {
                    let start = Instant::now();
                    assert_eq!(run(&hay), n);
                    start.elapsed()
                });
                best.min().unwrap_or_default()
            })
            .to_vec();
        assert!(
            times[3] < times[1] * 8,
            "{times:?} for twice the stretches each time"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// `.` in every mode and a negated class, on the backtracking tier, take
        /// what the regex crate takes on bytes.
        #[test]
        fn a_dot_or_negated_class_reads_as_the_regex_crates(
            hay in prop::collection::vec(prop::sample::select(b"a1,\n\r \xff\x80\xc3\xa9\xe2\x82\xac".to_vec()), 0..24),
        ) {
            for pattern in [
                r"a.", r".+,", r"(?s).", r"(?s)a.*1", r"(?R).+", r"(?sR).+1?", r"[^a]", r"[^a]+,?", r"\S+", r"\D\W?",
                r"(?x) . +", r"1.*?[^\n]", r"\P{L}+", r"[\s\S]a", r"(a.)*1", r"1*",
            ] {
                let m = built(&format!("(?:{pattern})(?!~)"), Dialect::Rust).unwrap();
                prop_assert_eq!(m.tier(), Tier::Backtracking);
                let regex = regex::bytes::Regex::new(pattern).unwrap();
                let want: Vec<_> = regex.find_iter(&hay).map(|m| (m.start(), m.end())).collect();
                let got: Vec<_> = m.find_iter(&hay).map(|m| (m.start, m.end)).collect();
                prop_assert_eq!(&got, &want, "{} on {}", pattern, hay.escape_ascii());
                let got: Vec<_> = m.captures_iter(&hay).filter_map(|c| c.get(0)).map(|m| (m.start, m.end)).collect();
                prop_assert_eq!(&got, &want, "{} on {}, groups", pattern, hay.escape_ascii());
            }
        }
    }
}
