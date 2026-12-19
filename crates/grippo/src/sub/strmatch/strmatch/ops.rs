// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/ops.rs
// Purpose:   Captures, replace and split on a compiled StrMatcher
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Captures, replace and split. The plan finds each match on its cheapest
//! engine, and a capture engine runs only on a hit, only when a group past
//! group 0 is asked for.

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::{Index, Range};

use regex_automata::util::captures::{Captures as Slots, GroupInfo};
use regex_automata::util::interpolate;
use regex_automata::util::iter::Searcher;
use regex_automata::util::primitives::{NonMaxUsize, PatternID};
use regex_automata::{Anchored, Input};

use super::cached::Lease;
use super::dialect;
use super::plan::{BacktrackLimitError, JavaEnd, Matches, Plan, count_regex, count_run, resume};
use super::replace::{self, Part};
use super::{Match, StrMatcher, on_boundaries};

/// The groups of one match. Make one with [`StrMatcher::create_captures`] and
/// reuse it, so a search allocates nothing.
#[derive(Debug, Clone)]
pub struct Captures {
    slots: Slots,
    /// Groups the pattern has, counting group 0. `slots` can hold one more,
    /// which the engine that reads `$` as Java's writes and the user never
    /// sees.
    len: usize,
    /// The id of the matcher these groups fit, 0 for none known.
    stamp: u64,
}

impl Captures {
    /// `true` when the last search matched.
    #[must_use]
    pub fn is_match(&self) -> bool {
        self.slots.is_match()
    }

    /// The span of group `index`, 0 being the whole match. `None` for a
    /// group that took no part, or no match.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<Match> {
        if index >= self.len {
            return None;
        }
        self.slots.get_group(index).map(|s| Match {
            start: s.start,
            end: s.end,
        })
    }

    /// The span of the group called `name`.
    #[must_use]
    pub fn name(&self, name: &str) -> Option<Match> {
        self.slots.get_group_by_name(name).map(|s| Match {
            start: s.start,
            end: s.end,
        })
    }

    /// Groups in the pattern, counting group 0.
    #[must_use]
    pub const fn group_len(&self) -> usize {
        self.len
    }

    /// Append `rep` to `dst` with each group it names copied from `hay`, as
    /// `replace` writes a match: `$2-$1` after `(\d+)-(\d+)` matched `10-20`
    /// appends `20-10`. A group that took no part, or that `hay` doesn't
    /// reach, writes nothing. Read `rep` with the matcher these groups came
    /// from, and pass the haystack it searched.
    pub fn expand(&self, hay: &[u8], rep: &Replacement, dst: &mut Vec<u8>) {
        rep.write(hay, |i| self.get(i), self.slots.group_info(), dst);
    }
}

/// How a replacement string reads `$` and `\`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplaceSyntax {
    /// Written out as given: `$` and `\` are text.
    Literal,
    /// The regex crate's: `$N` and `$name` take the longest run of letters,
    /// digits and `_`, `${N}` and `${name}` are braced, `$$` is a dollar.
    #[default]
    Rust,
    /// Java's `Matcher.replaceAll`: `$N` takes further digits only while the
    /// number still names a group, so `$1_x` is group 1 then `_x`. `${name}`
    /// is a named group, and `\` writes the next character as text.
    Java,
    /// JavaScript's `String.prototype.replace`: `$1` to `$99` take two digits
    /// when they name a group and one when they don't, `$<name>` is a named
    /// group where the pattern has any, `$&` is the match, `` $` `` and `$'`
    /// the haystack before and after it, `$$` a dollar, and every other
    /// `$` is text. It never fails.
    JavaScript,
    /// Python's `re.sub`: `\1` to `\99` and `\g<1>`, `\g<name>` and `\g<0>`
    /// are groups, `\a \b \f \n \r \t \v \\` and `\0` with up to two octal
    /// digits and `\ddd` are characters, and `$` is text.
    Python,
    /// GNU sed's `s` with `-E`: `&` and `\0` are the match, `\1` to `\9`
    /// groups, `\&` an ampersand, `\n \t \a \f \v \r` and `\cX`, `\dNNN`,
    /// `\oNNN` and `\xHH` characters, and `\` before any other character
    /// writes that character. The case conversions `\L \U \l \u \E` aren't
    /// read.
    Sed,
}

/// Why [`StrMatcher::try_replacement`] refused a replacement, where its
/// syntax's engine throws. `offset` is the byte offset of the `$` or `\`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReplaceError {
    /// A `$` ends the text.
    #[error("the `$` at byte {offset} ends the replacement")]
    MissingGroup {
        /// Where the `$` is.
        offset: usize,
    },
    /// A `$` before neither a digit nor `{`.
    #[error("the `$` at byte {offset} is followed by neither a digit nor `{{`")]
    IllegalReference {
        /// Where the `$` is.
        offset: usize,
    },
    /// `$N` whose first digit is past the last group.
    #[error("`${number}` at byte {offset} names no group")]
    NoGroup {
        /// The group number read.
        number: usize,
        /// Where the `$` is.
        offset: usize,
    },
    /// `${` not followed by ASCII letters and digits, a letter first, then `}`.
    #[error("the `${{` at byte {offset} doesn't hold a group name")]
    BadName {
        /// Where the `$` is.
        offset: usize,
    },
    /// `${name}` where no group has that name.
    #[error("`${{{name}}}` at byte {offset} names no group")]
    NoGroupNamed {
        /// The name read.
        name: String,
        /// Where the `$` is.
        offset: usize,
    },
    /// A `\` ends the text, with nothing to escape.
    #[error("the `\\` at byte {offset} ends the replacement")]
    TrailingBackslash {
        /// Where the `\` is.
        offset: usize,
    },
    /// A reference, in a Python or sed replacement, to a group number the
    /// pattern doesn't have.
    #[error("the reference to group {number} at byte {offset} names no group")]
    GroupRef {
        /// The group number read.
        number: usize,
        /// Where the `\` is.
        offset: usize,
    },
    /// A reference, in a Python replacement, to a group name the pattern
    /// doesn't have.
    #[error("the reference to group `{name}` at byte {offset} names no group")]
    UnknownName {
        /// The name read.
        name: String,
        /// Where the `\` is.
        offset: usize,
    },
    /// A Python `\g<...>` that isn't well formed.
    #[error("the `\\g` at byte {offset} doesn't hold a group number or name in `<>`")]
    BadReference {
        /// Where the `\` is.
        offset: usize,
    },
    /// An escape the syntax rejects, or sed's case conversion, which isn't
    /// read.
    #[error("the escape at byte {offset} isn't one this syntax reads")]
    BadEscape {
        /// Where the `\` is.
        offset: usize,
    },
}

/// A replacement read once against one matcher's groups.
#[derive(Debug, Clone)]
pub struct Replacement {
    /// In the regex crate's syntax, or the text to write for `Expand::None`.
    text: Text,
    expand: Expand,
    /// The pieces of a replacement the regex crate's syntax can't hold, which
    /// replace `text` when they are set.
    parts: Option<Box<[Part]>>,
}

/// A replacement's text, held as a `str` when it is UTF-8 so a replace over
/// a `str` writes it unchecked.
#[derive(Debug, Clone)]
enum Text {
    Str(Box<str>),
    Bytes(Box<[u8]>),
}

impl Text {
    fn new(text: Vec<u8>) -> Self {
        match String::from_utf8(text) {
            Ok(text) => Self::Str(text.into_boxed_str()),
            Err(error) => Self::Bytes(error.into_bytes().into_boxed_slice()),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Str(text) => text.as_bytes(),
            Self::Bytes(text) => text,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expand {
    None,
    WholeMatch,
    Groups,
}

impl Replacement {
    fn bind(text: Vec<u8>) -> Self {
        if memchr::memchr(b'$', &text).is_none() {
            return Self {
                text: Text::new(text),
                expand: Expand::None,
                parts: None,
            };
        }
        let (whole, groups) = (Cell::new(false), Cell::new(false));
        let mut plain: Vec<u8> = Vec::with_capacity(text.len());
        interpolate::bytes(
            &text,
            |index, _| {
                if index == 0 {
                    whole.set(true);
                } else {
                    groups.set(true);
                }
            },
            |_| {
                groups.set(true);
                None
            },
            &mut plain,
        );
        let (text, expand) = match (whole.get(), groups.get()) {
            (_, true) => (text, Expand::Groups),
            (true, false) => (text, Expand::WholeMatch),
            (false, false) => (plain, Expand::None),
        };
        Self {
            text: Text::new(text),
            expand,
            parts: None,
        }
    }

    /// A replacement written from `parts`. Text alone is a plain replacement.
    fn from_parts(parts: Vec<Part>) -> Self {
        let (mut whole, mut groups) = (false, false);
        for part in &parts {
            match part {
                Part::Group(0) | Part::Before | Part::After => whole = true,
                Part::Group(_) => groups = true,
                Part::Text(_) => {}
            }
        }
        if !whole && !groups {
            let text = parts.into_iter().flat_map(|p| match p {
                Part::Text(bytes) => bytes,
                _ => Vec::new(),
            });
            return Self {
                text: Text::new(text.collect()),
                expand: Expand::None,
                parts: None,
            };
        }
        Self {
            text: Text::new(Vec::new()),
            expand: if groups {
                Expand::Groups
            } else {
                Expand::WholeMatch
            },
            parts: Some(parts.into_boxed_slice()),
        }
    }

    /// Write the parts of a replacement for the match `group(0)` gives.
    fn write_parts(
        parts: &[Part],
        hay: &[u8],
        group: impl Fn(usize) -> Option<Match>,
        dst: &mut Vec<u8>,
    ) {
        let whole = group(0);
        for part in parts {
            match part {
                Part::Text(bytes) => dst.extend_from_slice(bytes),
                Part::Group(i) => {
                    if let Some(text) = group(*i).and_then(|m| hay.get(m.start..m.end)) {
                        dst.extend_from_slice(text);
                    }
                }
                Part::Before => {
                    if let Some(text) = whole.and_then(|m| hay.get(..m.start)) {
                        dst.extend_from_slice(text);
                    }
                }
                Part::After => {
                    if let Some(text) = whole.and_then(|m| hay.get(m.end..)) {
                        dst.extend_from_slice(text);
                    }
                }
            }
        }
    }

    fn write(
        &self,
        hay: &[u8],
        group: impl Fn(usize) -> Option<Match>,
        info: &GroupInfo,
        dst: &mut Vec<u8>,
    ) {
        if self.expand == Expand::None {
            dst.extend_from_slice(self.text.bytes());
            return;
        }
        if let Some(parts) = &self.parts {
            Self::write_parts(parts, hay, group, dst);
            return;
        }
        interpolate::bytes(
            self.text.bytes(),
            |index, dst| {
                if let Some(text) = group(index).and_then(|m| hay.get(m.start..m.end)) {
                    dst.extend_from_slice(text);
                }
            },
            |name| info.to_index(PatternID::ZERO, name),
            dst,
        );
    }
}

impl Replacement {
    /// [`Self::write`] into a `String`. `false` when the text isn't UTF-8 or a
    /// group's span splits a character of `hay`.
    fn write_str(
        &self,
        hay: &str,
        group: impl Fn(usize) -> Option<Match>,
        info: &GroupInfo,
        dst: &mut String,
    ) -> bool {
        if let Some(parts) = &self.parts {
            let mut bytes = Vec::new();
            Self::write_parts(parts, hay.as_bytes(), group, &mut bytes);
            return String::from_utf8(bytes).is_ok_and(|text| {
                dst.push_str(&text);
                true
            });
        }
        let Text::Str(text) = &self.text else {
            return false;
        };
        if self.expand == Expand::None {
            dst.push_str(text);
            return true;
        }
        let mut whole = true;
        interpolate::string(
            text,
            |index, dst| {
                if let Some(m) = group(index) {
                    match hay.get(m.start..m.end) {
                        Some(piece) => dst.push_str(piece),
                        None => whole = false,
                    }
                }
            },
            |name| info.to_index(PatternID::ZERO, name),
            dst,
        );
        whole
    }
}

/// The result of a `str` replace under way: `hay` cut at each match, with
/// what replaces it written in between.
struct Pieces<'h> {
    hay: &'h str,
    out: Option<String>,
    /// Where the piece of `hay` after the last match starts.
    last: usize,
    done: usize,
    limit: usize,
    /// `false` once a piece or group split a character.
    whole: bool,
}

impl<'h> Pieces<'h> {
    const fn new(hay: &'h str, limit: usize) -> Self {
        Self {
            hay,
            out: None,
            last: 0,
            done: 0,
            limit,
            whole: true,
        }
    }

    /// Write the text before `m`, then what `write` appends for it. `false`
    /// when the search should stop: the limit is reached, or a piece or
    /// group split a character.
    #[inline]
    fn put(&mut self, m: Match, write: impl FnOnce(&mut String) -> bool) -> bool {
        if m.start == m.end && !self.hay.is_char_boundary(m.start) {
            return true;
        }
        let hay = self.hay;
        let dst = self
            .out
            .get_or_insert_with(|| String::with_capacity(hay.len()));
        let Some(piece) = hay.get(self.last..m.start) else {
            self.whole = false;
            return false;
        };
        dst.push_str(piece);
        if !write(dst) {
            self.whole = false;
            return false;
        }
        self.last = m.end;
        self.done += 1;
        self.limit == 0 || self.done < self.limit
    }
}

/// Matches that can give back a regex cache they hold before they drop.
trait Finish: Iterator<Item = Match> {
    fn finish(&mut self);
}

impl Finish for Matches<'_, '_> {
    fn finish(&mut self) {
        Matches::finish(self);
    }
}

/// The matches of `inner` that start and end on a character boundary of `hay`.
struct OnBoundaries<'h, I> {
    hay: &'h str,
    inner: I,
}

impl<I: Iterator<Item = Match>> Iterator for OnBoundaries<'_, I> {
    type Item = Match;

    #[inline]
    fn next(&mut self) -> Option<Match> {
        let hay = self.hay;
        self.inner.find(|m| on_boundaries(hay, *m))
    }
}

impl<I: Finish> Finish for OnBoundaries<'_, I> {
    fn finish(&mut self) {
        self.inner.finish();
    }
}

/// The spans of a haystack between its matches, at most `left` of them. The
/// last holds the rest unsplit, so no search runs past it, and the matches
/// give back a regex cache with it.
struct Cuts<I> {
    matches: I,
    /// Where the piece after the last match starts.
    last: usize,
    len: usize,
    left: usize,
}

impl<I: Finish> Cuts<I> {
    const fn new(matches: I, len: usize, limit: usize) -> Self {
        Self {
            matches,
            last: 0,
            len,
            left: limit,
        }
    }
}

impl<I: Finish> Iterator for Cuts<I> {
    type Item = Range<usize>;

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline], a byte split in a `for` loop called `next` for each piece"
    )]
    fn next(&mut self) -> Option<Range<usize>> {
        self.left = self.left.checked_sub(1)?;
        if self.left > 0
            && let Some(m) = self.matches.next()
        {
            let piece = self.last..m.start;
            self.last = m.end;
            return Some(piece);
        }
        self.left = 0;
        self.matches.finish();
        Some(self.last..self.len)
    }

    /// A limit past the most matches `len` bytes hold never binds, so the
    /// pieces left are the matches left and one.
    #[inline]
    fn count(mut self) -> usize {
        if self.left > self.len.saturating_add(1) {
            return self.matches.count() + 1;
        }
        let mut n = 0;
        while self.next().is_some() {
            n += 1;
        }
        n
    }
}

/// The spans of a haystack between all its matches. `last` past `len` marks
/// the last piece as given, so no counter runs for each piece. `matches`
/// must give `None` again after its first `None`.
struct AllCuts<I> {
    matches: I,
    /// Where the piece after the last match starts.
    last: usize,
    len: usize,
}

impl<I> AllCuts<I> {
    const fn new(matches: I, len: usize) -> Self {
        Self {
            matches,
            last: 0,
            len,
        }
    }
}

impl<I: Iterator<Item = Match>> Iterator for AllCuts<I> {
    type Item = Range<usize>;

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "as `Cuts::next`, a call for each piece where it isn't inlined"
    )]
    fn next(&mut self) -> Option<Range<usize>> {
        if let Some(m) = self.matches.next() {
            let piece = self.last..m.start;
            self.last = m.end;
            return Some(piece);
        }
        if self.last > self.len {
            return None;
        }
        let piece = self.last..self.len;
        self.last = self.len + 1;
        Some(piece)
    }

    #[inline]
    fn count(self) -> usize {
        if self.last > self.len {
            return 0;
        }
        self.matches.count() + 1
    }
}

/// The pieces of `hay` that `cuts` marks, as `cuts.map(..)` would give them
/// but with the cuts' own `count`.
struct CutPieces<'h, C, T: ?Sized> {
    cuts: C,
    hay: &'h T,
}

impl<'h, C: Iterator<Item = Range<usize>>, T: ?Sized + Index<Range<usize>, Output = T>> Iterator
    for CutPieces<'h, C, T>
{
    type Item = &'h T;

    #[inline]
    fn next(&mut self) -> Option<&'h T> {
        let hay = self.hay;
        self.cuts.next().map(|piece| &hay[piece])
    }

    #[inline]
    fn count(self) -> usize {
        self.cuts.count()
    }
}

impl StrMatcher {
    /// Capture groups in the pattern, counting group 0.
    #[must_use]
    pub const fn group_len(&self) -> usize {
        self.group_count
    }

    /// Each group's name in group order, `None` for an unnamed group.
    pub fn group_names(&self) -> impl Iterator<Item = Option<&str>> + '_ {
        self.groups.info.pattern_names(PatternID::ZERO)
    }

    /// The index of the group called `name`.
    #[must_use]
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.groups.info.to_index(PatternID::ZERO, name)
    }

    /// Room for this matcher's groups, to pass to [`Self::captures_into`].
    #[must_use]
    pub fn create_captures(&self) -> Captures {
        let layout = self.plan.layout().unwrap_or(&self.groups.info);
        Captures {
            slots: Slots::all(layout.clone()),
            len: self.group_count,
            stamp: self.id,
        }
    }

    /// The groups of the first match, allocating their room.
    #[must_use]
    pub fn captures(&self, hay: &[u8]) -> Option<Captures> {
        let mut caps = self.create_captures();
        self.first_captures(hay, &mut caps).then_some(caps)
    }

    /// [`Self::captures`], `Err` where the backtracking tier passed its limit
    /// before the search finished.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_captures(&self, hay: &[u8]) -> Result<Option<Captures>, BacktrackLimitError> {
        let mut caps = self.create_captures();
        if !self.captures_from(&self.plan, hay, 0, &mut caps) {
            return Err(BacktrackLimitError);
        }
        Ok(caps.slots.is_match().then_some(caps))
    }

    /// Write the groups of the first match into `caps` and say whether there
    /// was one. `caps` from another matcher with a different group count or
    /// different group names is replaced.
    pub fn captures_into(&self, hay: &[u8], caps: &mut Captures) -> bool {
        self.fit(caps);
        self.first_captures(hay, caps)
    }

    /// [`Self::captures_into`] for `caps` that fit this matcher.
    fn first_captures(&self, hay: &[u8], caps: &mut Captures) -> bool {
        if let Plan::Meta(r) = &self.plan {
            r.search_captures(&Input::new(hay), &mut caps.slots);
        } else if !self.captures_from(&self.plan, hay, 0, caps) {
            caps.slots.set_pattern(None);
        }
        caps.slots.is_match()
    }

    /// Write the groups of the leftmost match starting at `from` or later
    /// into `caps`. Returns `false` when the backtracking tier passed its
    /// limit.
    fn captures_from(&self, plan: &Plan, hay: &[u8], from: usize, caps: &mut Captures) -> bool {
        let input = Input::new(hay).span(from.min(hay.len())..hay.len());
        match plan {
            Plan::Meta(r) => r.search_captures(&input, &mut caps.slots),
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Plan::Backtrack(r) => match r.on(hay).captures_from_pos(hay, from) {
                Ok(Some(found)) => fill_backtrack(&found, &self.groups.info, caps),
                Ok(None) => caps.slots.set_pattern(None),
                Err(_) => return false,
            },
            Plan::LineEnd(le) => match (le.terminators.final_in(hay), &le.java) {
                (None, _) => return self.captures_from(&le.inner, hay, from, caps),
                (Some(_), JavaEnd::Regex { find, groups, .. }) => {
                    let re = groups.as_ref().unwrap_or(find);
                    java_captures(&input, caps, |slots| re.search_captures(&input, slots));
                }
                (Some(t), JavaEnd::Literals { .. }) => match le.find_at(hay, t, from) {
                    Some(m) => self.read_groups(&hay[..m.end], m, caps),
                    None => caps.slots.set_pattern(None),
                },
            },
            plan => match plan.find_from(hay, from) {
                Ok(Some(m)) => self.read_groups(hay, m, caps),
                Ok(None) => caps.slots.set_pattern(None),
                Err(_) => return false,
            },
        }
        true
    }

    /// The groups of every non-overlapping match, in order. On the Regex tier
    /// each match is searched for as the iterator is advanced, on a cache the
    /// iterator holds from when it is made until its first `None` or its drop.
    /// Under Java's rule for empty matches, and on the other tiers, it finds
    /// every match up front.
    pub fn captures_iter(&self, hay: &[u8]) -> impl Iterator<Item = Captures> {
        let kind = match &self.plan {
            Plan::Meta(r) if !self.java_empty => {
                let input = Input::new(hay);
                if self.non_empty {
                    CapturesKind::Run {
                        lease: r.lease(hay.len()),
                        input,
                    }
                } else {
                    CapturesKind::Regex {
                        lease: r.lease(hay.len()),
                        it: Searcher::new(input),
                    }
                }
            }
            _ => {
                let mut out: Vec<Captures> = Vec::new();
                let mut caps = self.create_captures();
                if !self.each_captures(hay, 0, &mut caps, |c| {
                    out.push(c.clone());
                    true
                }) {
                    out.clear();
                }
                CapturesKind::Eager(out.into_iter())
            }
        };
        CapturesIter {
            kind,
            matcher: self,
            caps: None,
        }
    }

    /// The groups of the leftmost match that starts at `start` or later, as
    /// the regex crate's `captures_at` reads it: `^`, `\b` and lookbehind
    /// still see the bytes before `start`. `None` past the end, and where the
    /// backtracking tier passed its limit.
    #[must_use]
    pub fn captures_at(&self, hay: &[u8], start: usize) -> Option<Captures> {
        self.try_captures_at(hay, start).ok().flatten()
    }

    /// [`Self::captures_at`], `Err` where the backtracking tier passed its
    /// limit before the search finished.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_captures_at(
        &self,
        hay: &[u8],
        start: usize,
    ) -> Result<Option<Captures>, BacktrackLimitError> {
        let mut caps = self.create_captures();
        if !self.captures_from(&self.plan, hay, start, &mut caps) {
            return Err(BacktrackLimitError);
        }
        Ok(caps.slots.is_match().then_some(caps))
    }

    /// [`Self::try_captures_at`] over UTF-8 text, for the first match from
    /// `start` that starts and ends on a character boundary.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_captures_at_str(
        &self,
        hay: &str,
        start: usize,
    ) -> Result<Option<Captures>, BacktrackLimitError> {
        let Some(first) = self.try_captures_at(hay.as_bytes(), start)? else {
            return Ok(None);
        };
        if first.get(0).is_some_and(|m| on_boundaries(hay, m)) {
            return Ok(Some(first));
        }
        let mut caps = self.create_captures();
        let mut found = false;
        let done = self.each_captures(hay.as_bytes(), start, &mut caps, |c| {
            if c.get(0).is_none_or(|m| !on_boundaries(hay, m)) {
                return true;
            }
            found = true;
            false
        });
        if done {
            Ok(found.then_some(caps))
        } else {
            Err(BacktrackLimitError)
        }
    }

    /// The groups of every non-overlapping match that starts at `start` or
    /// later, by the iteration rule the builder chose, found up front.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_captures_iter_at(
        &self,
        hay: &[u8],
        start: usize,
    ) -> Result<Vec<Captures>, BacktrackLimitError> {
        let mut out: Vec<Captures> = Vec::new();
        let mut caps = self.create_captures();
        let done = self.each_captures(hay, start, &mut caps, |c| {
            out.push(c.clone());
            true
        });
        if done {
            Ok(out)
        } else {
            Err(BacktrackLimitError)
        }
    }

    /// [`Self::try_captures_iter_at`] over UTF-8 text, for the matches that
    /// start and end on a character boundary.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_captures_iter_at_str(
        &self,
        hay: &str,
        start: usize,
    ) -> Result<Vec<Captures>, BacktrackLimitError> {
        let mut out: Vec<Captures> = Vec::new();
        let mut caps = self.create_captures();
        let done = self.each_captures(hay.as_bytes(), start, &mut caps, |c| {
            if c.get(0).is_some_and(|m| on_boundaries(hay, m)) {
                out.push(c.clone());
            }
            true
        });
        if done {
            Ok(out)
        } else {
            Err(BacktrackLimitError)
        }
    }

    /// [`Self::captures`] over UTF-8 text, for the first match
    /// [`Self::find_str`] keeps.
    #[must_use]
    pub fn captures_str(&self, hay: &str) -> Option<Captures> {
        let mut caps = self.create_captures();
        self.first_captures_str(hay, &mut caps).then_some(caps)
    }

    /// [`Self::captures_into`] over UTF-8 text, for the first match
    /// [`Self::find_str`] keeps.
    pub fn captures_into_str(&self, hay: &str, caps: &mut Captures) -> bool {
        self.fit(caps);
        self.first_captures_str(hay, caps)
    }

    /// [`Self::captures_iter`] over UTF-8 text, for the matches
    /// [`Self::find_str`] keeps. A group's span can split a character only in
    /// a pattern read as bytes.
    pub fn captures_iter_str(&self, hay: &str) -> impl Iterator<Item = Captures> {
        let mut out: Vec<Captures> = Vec::new();
        let mut caps = self.create_captures();
        if !self.each_captures_str(hay, &mut caps, |c| {
            out.push(c.clone());
            true
        }) {
            out.clear();
        }
        out.into_iter()
    }

    /// [`Self::first_captures`] for a `str`, which only looks further than the
    /// first match when that one splits a character.
    fn first_captures_str(&self, hay: &str, caps: &mut Captures) -> bool {
        if !self.first_captures(hay.as_bytes(), caps) {
            return false;
        }
        if caps.get(0).is_some_and(|m| on_boundaries(hay, m)) {
            return true;
        }
        let mut found = false;
        if !self.each_captures_str(hay, caps, |_| {
            found = true;
            false
        }) || !found
        {
            caps.slots.set_pattern(None);
        }
        found
    }

    /// [`Self::each_captures`] from the start of `hay`, passing on only the
    /// matches that start and end on a character boundary.
    fn each_captures_str(
        &self,
        hay: &str,
        caps: &mut Captures,
        mut f: impl FnMut(&Captures) -> bool,
    ) -> bool {
        self.each_captures(hay.as_bytes(), 0, caps, |c| {
            c.get(0).is_none_or(|m| !on_boundaries(hay, m)) || f(c)
        })
    }

    /// Read `text` as a replacement for this matcher's groups. It never
    /// fails. Where Java would throw, the text is kept as written and a
    /// missing group writes nothing. `Python` and `Sed` text that
    /// [`Self::try_replacement`] refuses is written as given. The `Rust`
    /// syntax is the regex crate's, which has no error. Use
    /// [`Self::try_replacement`] to get the error.
    #[must_use]
    pub fn replacement(&self, text: impl AsRef<[u8]>, syntax: ReplaceSyntax) -> Replacement {
        let text = text.as_ref();
        match syntax {
            ReplaceSyntax::Literal => Replacement {
                text: Text::new(text.to_vec()),
                expand: Expand::None,
                parts: None,
            },
            ReplaceSyntax::Rust => Replacement::bind(text.to_vec()),
            ReplaceSyntax::Java => {
                Replacement::bind(dialect::java_replacement(text, self.group_len()))
            }
            ReplaceSyntax::JavaScript => self
                .with_groups(|groups| Replacement::from_parts(replace::javascript(text, groups))),
            ReplaceSyntax::Python | ReplaceSyntax::Sed => self
                .try_replacement(text, syntax)
                .unwrap_or_else(|_| self.replacement(text, ReplaceSyntax::Literal)),
        }
    }

    /// Run `read` with what a template may refer to in this matcher.
    fn with_groups<T>(&self, read: impl FnOnce(&replace::Groups<'_>) -> T) -> T {
        let index_of = |name: &str| self.group_index(name);
        read(&replace::Groups {
            len: self.group_len(),
            index_of: &index_of,
            named: self.group_names().any(|n| n.is_some()),
        })
    }

    /// [`Self::replacement`], failing where the syntax's own engine does.
    /// [`ReplaceSyntax::Java`] fails where `Matcher.replaceAll` throws: a `$`
    /// at the end or before neither a digit nor `{`, `$N` past the last group,
    /// `${1}`, `${name}` with no such group, and a `\` at the end.
    /// [`ReplaceSyntax::Python`] fails where `re.sub` raises: a group number
    /// or name the pattern lacks, a malformed `\g<...>`, a bad escape and a
    /// trailing `\`. [`ReplaceSyntax::Sed`] fails on a group past the last, a
    /// trailing `\`, and the case conversions `\L \U \l \u \E`, which aren't
    /// read. The other syntaxes never fail.
    ///
    /// # Errors
    ///
    /// The [`ReplaceError`] for the first place Java throws.
    pub fn try_replacement(
        &self,
        text: impl AsRef<[u8]>,
        syntax: ReplaceSyntax,
    ) -> Result<Replacement, ReplaceError> {
        let text = text.as_ref();
        match syntax {
            ReplaceSyntax::Java => {
                dialect::java_replacement_check(text, self.group_len(), |name| {
                    self.group_index(name).is_some()
                })?;
            }
            ReplaceSyntax::Python => {
                let parts = self.with_groups(|groups| replace::python(text, groups))?;
                return Ok(Replacement::from_parts(parts));
            }
            ReplaceSyntax::Sed => {
                let parts = self.with_groups(|groups| replace::sed(text, groups))?;
                return Ok(Replacement::from_parts(parts));
            }
            _ => {}
        }
        Ok(self.replacement(text, syntax))
    }

    /// Replace the first match. Borrows `hay` when nothing matches.
    #[must_use]
    #[inline]
    pub fn replace<'h>(&self, hay: &'h [u8], rep: &Replacement) -> Cow<'h, [u8]> {
        self.replacen(hay, 1, rep)
    }

    /// Replace every non-overlapping match. Borrows `hay` when nothing
    /// matches.
    #[must_use]
    #[inline]
    pub fn replace_all<'h>(&self, hay: &'h [u8], rep: &Replacement) -> Cow<'h, [u8]> {
        self.replacen(hay, 0, rep)
    }

    /// [`Self::replace`] over UTF-8 text, as [`Self::replacen_str`] writes it.
    #[inline]
    #[must_use]
    pub fn replace_str<'h>(&self, hay: &'h str, rep: &Replacement) -> Cow<'h, str> {
        self.replacen_str(hay, 1, rep)
    }

    /// [`Self::replace_all`] over UTF-8 text, as [`Self::replacen_str`]
    /// writes it.
    #[inline]
    #[must_use]
    pub fn replace_all_str<'h>(&self, hay: &'h str, rep: &Replacement) -> Cow<'h, str> {
        self.replacen_str(hay, 0, rep)
    }

    /// [`Self::replacen`] over UTF-8 text, giving UTF-8 back with no pass over
    /// the result: each piece is cut from `hay` at a character boundary, and
    /// the replacement's text was checked when it was read.
    ///
    /// An empty match inside a character is skipped, as the regex crate's
    /// `str` replace skips it. A longer match or group that splits a
    /// character, which a pattern read as bytes can give, or a replacement
    /// that isn't UTF-8, is replaced as bytes instead, and a broken character
    /// in the result is written as U+FFFD.
    #[must_use]
    pub fn replacen_str<'h>(&self, hay: &'h str, limit: usize, rep: &Replacement) -> Cow<'h, str> {
        self.try_replacen_str(hay, limit, rep)
            .unwrap_or(Cow::Borrowed(hay))
    }

    /// [`Self::replacen_str`], `Err` where the backtracking tier passed its
    /// limit before the last match was found, so what it replaced so far is
    /// not the answer.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_replacen_str<'h>(
        &self,
        hay: &'h str,
        limit: usize,
        rep: &Replacement,
    ) -> Result<Cow<'h, str>, BacktrackLimitError> {
        Ok(self.try_replacen_str_counted(hay, limit, rep)?.0)
    }

    /// [`Self::try_replacen_str`], and how many matches the one pass replaced.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_replacen_str_counted<'h>(
        &self,
        hay: &'h str,
        limit: usize,
        rep: &Replacement,
    ) -> Result<(Cow<'h, str>, usize), BacktrackLimitError> {
        if let Some(done) = self.replacen_text(hay, limit, rep)? {
            return Ok(done);
        }
        let (out, count) = self.try_replacen_counted(hay.as_bytes(), limit, rep)?;
        Ok((
            match out {
                Cow::Borrowed(_) => Cow::Borrowed(hay),
                Cow::Owned(bytes) => Cow::Owned(
                    String::from_utf8(bytes)
                        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
                ),
            },
            count,
        ))
    }

    /// [`Self::try_replacen_str`] while every piece falls on a character
    /// boundary, `Ok(None)` once one doesn't.
    fn replacen_text<'h>(
        &self,
        hay: &'h str,
        limit: usize,
        rep: &Replacement,
    ) -> Result<Option<(Cow<'h, str>, usize)>, BacktrackLimitError> {
        let Text::Str(text) = &rep.text else {
            return Ok(None);
        };
        let bytes = hay.as_bytes();
        let mut pieces = Pieces::new(hay, limit);
        let info = &self.groups.info;
        let complete = if rep.expand == Expand::Groups {
            let Some(first) = self.plan.try_find(bytes)? else {
                return Ok(Some((Cow::Borrowed(hay), 0)));
            };
            let mut caps = self.create_captures();
            self.each_captures(bytes, first.start, &mut caps, |c| {
                let Some(m) = c.get(0) else { return true };
                pieces.put(m, |dst| rep.write_str(hay, |i| c.get(i), info, dst))
            })
        } else if rep.expand == Expand::None {
            self.each_match(bytes, |m| {
                pieces.put(m, |dst| {
                    dst.push_str(text);
                    true
                })
            })
        } else {
            self.each_match(bytes, |m| {
                pieces.put(m, |dst| {
                    rep.write_str(hay, |i| (i == 0).then_some(m), info, dst)
                })
            })
        };
        if !complete {
            return Err(BacktrackLimitError);
        }
        if !pieces.whole {
            return Ok(None);
        }
        match pieces.out {
            Some(mut dst) => {
                let Some(rest) = hay.get(pieces.last..) else {
                    return Ok(None);
                };
                dst.push_str(rest);
                Ok(Some((Cow::Owned(dst), pieces.done)))
            }
            None => Ok(Some((Cow::Borrowed(hay), 0))),
        }
    }

    /// Replace the first `limit` matches, every one when `limit` is 0.
    /// Borrows `hay` when nothing matches, or when the backtracking tier
    /// passes its limit, where [`Self::try_replacen`] gives the error.
    #[must_use]
    pub fn replacen<'h>(&self, hay: &'h [u8], limit: usize, rep: &Replacement) -> Cow<'h, [u8]> {
        self.try_replacen(hay, limit, rep)
            .unwrap_or(Cow::Borrowed(hay))
    }

    /// [`Self::replacen`], `Err` where the backtracking tier passed its limit
    /// before the last match was found, so what it replaced so far is not the
    /// answer.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_replacen<'h>(
        &self,
        hay: &'h [u8],
        limit: usize,
        rep: &Replacement,
    ) -> Result<Cow<'h, [u8]>, BacktrackLimitError> {
        Ok(self.try_replacen_counted(hay, limit, rep)?.0)
    }

    /// [`Self::try_replacen`], and how many matches the one pass replaced.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_replacen_counted<'h>(
        &self,
        hay: &'h [u8],
        limit: usize,
        rep: &Replacement,
    ) -> Result<(Cow<'h, [u8]>, usize), BacktrackLimitError> {
        let mut out: Option<Vec<u8>> = None;
        let mut last = 0;
        let mut done = 0;
        let info = &self.groups.info;
        let mut put = |m: Match, write: &dyn Fn(&mut Vec<u8>)| {
            let dst = out.get_or_insert_with(|| Vec::with_capacity(hay.len()));
            dst.extend_from_slice(&hay[last..m.start]);
            write(dst);
            last = m.end;
            done += 1;
            limit == 0 || done < limit
        };
        let complete = if rep.expand == Expand::Groups {
            let Some(first) = self.plan.try_find(hay)? else {
                return Ok((Cow::Borrowed(hay), 0));
            };
            let mut caps = self.create_captures();
            self.each_captures(hay, first.start, &mut caps, |c| {
                let Some(m) = c.get(0) else { return true };
                put(m, &|dst| rep.write(hay, |i| c.get(i), info, dst))
            })
        } else {
            self.each_match(hay, |m| {
                put(m, &|dst| {
                    rep.write(hay, |i| (i == 0).then_some(m), info, dst);
                })
            })
        };
        if !complete {
            return Err(BacktrackLimitError);
        }
        let text = out.map_or(Cow::Borrowed(hay), |mut dst| {
            dst.extend_from_slice(&hay[last..]);
            Cow::Owned(dst)
        });
        Ok((text, done))
    }

    /// The pieces between every match.
    pub fn split<'h>(&self, hay: &'h [u8]) -> impl Iterator<Item = &'h [u8]> {
        CutPieces {
            cuts: AllCuts::new(self.matches_all(hay), hay.len()),
            hay,
        }
    }

    /// At most `limit` pieces: the last one holds the rest of `hay` unsplit,
    /// and a `limit` of 0 gives none. When the backtracking tier passes its
    /// limit, `hay` is the one piece, where [`Self::try_splitn`] gives the
    /// error.
    pub fn splitn<'h>(&self, hay: &'h [u8], limit: usize) -> impl Iterator<Item = &'h [u8]> {
        let matches = self
            .matches(hay, None, limit.saturating_sub(1))
            .unwrap_or_else(|_| Matches::none());
        CutPieces {
            cuts: Cuts::new(matches, hay.len(), limit),
            hay,
        }
    }

    /// [`Self::splitn`], `Err` where the backtracking tier passed its limit
    /// before the last match was found.
    ///
    /// # Errors
    ///
    /// [`BacktrackLimitError`] when the search didn't finish.
    pub fn try_splitn<'h>(
        &self,
        hay: &'h [u8],
        limit: usize,
    ) -> Result<impl Iterator<Item = &'h [u8]>, BacktrackLimitError> {
        let matches = self.matches(hay, None, limit.saturating_sub(1))?;
        Ok(CutPieces {
            cuts: Cuts::new(matches, hay.len(), limit),
            hay,
        })
    }

    /// [`Self::split`] over UTF-8 text, at the matches [`Self::find_str`]
    /// keeps, giving `&str` pieces.
    pub fn split_str<'h>(&self, hay: &'h str) -> impl Iterator<Item = &'h str> {
        let inner = self
            .matches(hay.as_bytes(), Some(hay), usize::MAX)
            .unwrap_or_else(|_| Matches::none());
        CutPieces {
            cuts: AllCuts::new(OnBoundaries { hay, inner }, hay.len()),
            hay,
        }
    }

    /// [`Self::splitn`] over UTF-8 text, at the matches [`Self::find_str`]
    /// keeps, giving `&str` pieces.
    pub fn splitn_str<'h>(&self, hay: &'h str, limit: usize) -> impl Iterator<Item = &'h str> {
        let inner = self
            .matches(hay.as_bytes(), Some(hay), limit.saturating_sub(1))
            .unwrap_or_else(|_| Matches::none());
        let matches = OnBoundaries { hay, inner };
        CutPieces {
            cuts: Cuts::new(matches, hay.len(), limit),
            hay,
        }
    }

    /// Make `caps` fit this matcher, rebuilt when its room or names differ.
    #[inline]
    fn fit(&self, caps: &mut Captures) {
        if caps.stamp != self.id {
            self.refit(caps);
        }
    }

    /// [`Self::fit`] for `caps` another matcher made.
    #[inline(never)]
    fn refit(&self, caps: &mut Captures) {
        if caps.slots.slots().len() != self.slot_count
            || caps.len != self.group_count
            || (self.group_count > 1 && !self.names_groups_as(caps))
        {
            *caps = self.create_captures();
        }
        caps.stamp = self.id;
    }

    /// Whether `caps` names its groups as this matcher does, so a lookup by
    /// name reads this matcher's groups.
    fn names_groups_as(&self, caps: &Captures) -> bool {
        let layout = self.plan.layout().unwrap_or(&self.groups.info);
        layout
            .pattern_names(PatternID::ZERO)
            .eq(caps.slots.group_info().pattern_names(PatternID::ZERO))
    }

    /// The groups of a hit a literal plan found at `m`. For a hit that ends
    /// before a final line terminator, pass `hay` cut there, so its `$` holds.
    fn read_groups(&self, hay: &[u8], m: Match, caps: &mut Captures) {
        if let Some(r) = &self.groups.anchored {
            let input = Input::new(hay).span(m.start..m.end).anchored(Anchored::Yes);
            r.search_captures(&input, &mut caps.slots);
            if caps.slots.is_match() {
                return;
            }
        }
        set_whole(m, &self.groups.info, caps);
    }

    /// Call `f` on the groups of each match from `from` on, until it returns
    /// `false`. `from` must be at or before the first match. Returns `false`
    /// when the backtracking tier passed its limit. Stops after a match that
    /// ends `hay` when no match is empty, as the search that follows can't
    /// find one.
    fn each_captures(
        &self,
        hay: &[u8],
        from: usize,
        caps: &mut Captures,
        mut f: impl FnMut(&Captures) -> bool,
    ) -> bool {
        self.fit(caps);
        if let (Plan::Meta(r), false, true) = (&self.plan, self.java_empty, self.non_empty) {
            let mut lease = r.lease(hay.len());
            let mut input = Input::new(hay).span(from.min(hay.len())..hay.len());
            loop {
                lease.search_captures(&input, &mut caps.slots);
                let Some(m) = caps.slots.get_match() else {
                    break;
                };
                if !f(caps) || m.end() == hay.len() {
                    break;
                }
                input.set_start(m.end());
            }
            return true;
        }
        let (end, non_empty) = (hay.len(), self.non_empty);
        let f = move |c: &Captures| {
            let last = non_empty && c.get(0).is_some_and(|m| m.end == end);
            f(c) && !last
        };
        if self.java_empty {
            self.each_captures_java(hay, from, caps, f)
        } else {
            self.each_captures_on(&self.plan, hay, from, caps, f)
        }
    }

    /// As [`Self::each_captures`], with Java's rule for empty matches.
    fn each_captures_java(
        &self,
        hay: &[u8],
        from: usize,
        caps: &mut Captures,
        mut f: impl FnMut(&Captures) -> bool,
    ) -> bool {
        let mut lease = match &self.plan {
            Plan::Meta(r) => Some(r.lease(hay.len())),
            _ => None,
        };
        let mut at = from;
        while at <= hay.len() {
            if let Some(lease) = &mut lease {
                lease.search_captures(&Input::new(hay).span(at..hay.len()), &mut caps.slots);
            } else if !self.captures_from(&self.plan, hay, at, caps) {
                return false;
            }
            let Some(m) = caps.get(0) else { break };
            if !f(caps) {
                break;
            }
            at = resume(hay, m);
        }
        true
    }

    fn each_captures_on(
        &self,
        plan: &Plan,
        hay: &[u8],
        from: usize,
        caps: &mut Captures,
        mut f: impl FnMut(&Captures) -> bool,
    ) -> bool {
        match plan {
            Plan::Meta(r) => {
                let mut lease = r.lease(hay.len());
                each_search(
                    hay,
                    from,
                    caps,
                    |input, caps| lease.search_captures(input, &mut caps.slots),
                    f,
                );
                true
            }
            #[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
            Plan::Backtrack(r) => {
                let (re, mut at, mut last_end) = (r.on(hay), from, None);
                while at <= hay.len() {
                    let Ok(found) = re.captures_from_pos(hay, at) else {
                        return false;
                    };
                    let Some(found) = found else { break };
                    fill_backtrack(&found, &self.groups.info, caps);
                    let Some(m) = caps.get(0) else { break };
                    // The regex crate drops an empty match at the last match's end.
                    if m.start == m.end && last_end == Some(m.end) {
                        at = resume(hay, m);
                        continue;
                    }
                    if !f(caps) {
                        break;
                    }
                    last_end = Some(m.end);
                    at = resume(hay, m);
                }
                true
            }
            Plan::LineEnd(le) => match (le.terminators.final_in(hay), &le.java) {
                (None, _) => self.each_captures_on(&le.inner, hay, from, caps, f),
                (Some(_), JavaEnd::Regex { find, groups, .. }) => {
                    let mut lease = groups.as_ref().unwrap_or(find).lease(hay.len());
                    each_search(
                        hay,
                        from,
                        caps,
                        |input, caps| {
                            java_captures(input, caps, |slots| {
                                lease.search_captures(input, slots);
                            });
                        },
                        f,
                    );
                    true
                }
                (Some(t), JavaEnd::Literals { .. }) => {
                    le.each_at(hay, t, from, &mut |m| {
                        self.read_groups(&hay[..m.end], m, caps);
                        f(caps)
                    });
                    true
                }
            },
            plan if from == 0 => plan.for_each_match(hay, |m| {
                self.read_groups(hay, m, caps);
                f(caps)
            }),
            plan => {
                // A literal or shape tier finds no empty match, so each search resumes at the last one's end.
                let mut at = from;
                while at <= hay.len() {
                    match plan.find_from(hay, at) {
                        Ok(Some(m)) => {
                            self.read_groups(hay, m, caps);
                            if !f(caps) {
                                break;
                            }
                            at = m.end.max(m.start + 1);
                        }
                        Ok(None) => break,
                        Err(_) => return false,
                    }
                }
                true
            }
        }
    }
}

/// [`StrMatcher::captures_iter`]'s matches.
struct CapturesIter<'m, 'h> {
    kind: CapturesKind<'m, 'h>,
    matcher: &'m StrMatcher,
    /// The groups each search writes, made at the first `next`.
    caps: Option<Captures>,
}

enum CapturesKind<'m, 'h> {
    /// The Regex tier, with the regex crate's rule for empty matches.
    Regex {
        lease: Lease<'m>,
        it: Searcher<'h>,
    },
    /// The Regex tier for a pattern with no empty match, each search run from
    /// the last match's end.
    Run {
        lease: Lease<'m>,
        input: Input<'h>,
    },
    /// Every match, found up front.
    Eager(std::vec::IntoIter<Captures>),
    Done,
}

impl Iterator for CapturesIter<'_, '_> {
    type Item = Captures;

    #[inline]
    fn next(&mut self) -> Option<Captures> {
        let matcher = self.matcher;
        let found = match &mut self.kind {
            CapturesKind::Run { lease, input } => {
                let caps = self.caps.get_or_insert_with(|| matcher.create_captures());
                lease.search_captures(input, &mut caps.slots);
                caps.slots.get_match().map(|m| {
                    input.set_start(m.end());
                    m.end() == input.haystack().len()
                })
            }
            CapturesKind::Regex { lease, it } => {
                let caps = self.caps.get_or_insert_with(|| matcher.create_captures());
                it.advance(|input| {
                    lease.search_captures(input, &mut caps.slots);
                    Ok(caps.slots.get_match())
                })
                .map(|_| false)
            }
            CapturesKind::Eager(found) => return found.next(),
            CapturesKind::Done => return None,
        };
        let Some(last) = found else {
            self.kind = CapturesKind::Done;
            return None;
        };
        let item = self.caps.clone();
        if last {
            self.kind = CapturesKind::Done;
        }
        item
    }

    /// On the Regex tier, each search asks for the match's end alone.
    #[inline]
    fn count(self) -> usize {
        match self.kind {
            CapturesKind::Regex { lease, it } => count_regex(lease, it),
            CapturesKind::Run { lease, input } => count_run(lease, input),
            CapturesKind::Eager(found) => found.len(),
            CapturesKind::Done => 0,
        }
    }
}

/// Call `f` on the groups of each match `search` writes into `caps`, from
/// `from` on, until it returns `false`, with the regex crate's rule for empty
/// matches.
fn each_search(
    hay: &[u8],
    from: usize,
    caps: &mut Captures,
    mut search: impl FnMut(&Input<'_>, &mut Captures),
    mut f: impl FnMut(&Captures) -> bool,
) {
    let mut it = Searcher::new(Input::new(hay).span(from..hay.len()));
    loop {
        let found = it.advance(|input| {
            search(input, caps);
            Ok(caps.slots.get_match())
        });
        if found.is_none() || !f(caps) {
            return;
        }
    }
}

/// `search` of `input` on a regex [`JavaEnd::Regex`] built, which marks in
/// its hidden last group a terminator a `$` stepped over. The match and each
/// group bound at the end move back to where that terminator starts, where
/// Java's `$` stood.
fn java_captures(input: &Input<'_>, caps: &mut Captures, search: impl FnOnce(&mut Slots)) {
    // The marker must read as unset unless this search set it.
    if let [.., start, end] = caps.slots.slots_mut() {
        (*start, *end) = (None, None);
    }
    search(&mut caps.slots);
    if !caps.slots.is_match() {
        return;
    }
    let end = input.haystack().len();
    let [groups @ .., start, marker_end] = caps.slots.slots_mut() else {
        return;
    };
    let Some(at) = start.take() else { return };
    *marker_end = None;
    for slot in groups
        .iter_mut()
        .filter(|s| s.is_some_and(|s| s.get() == end))
    {
        *slot = Some(at);
    }
}

/// Group 0 at `m` and every other group unset.
fn set_whole(m: Match, info: &GroupInfo, caps: &mut Captures) {
    caps.slots.set_pattern(Some(PatternID::ZERO));
    let slots = caps.slots.slots_mut();
    slots.fill(None);
    if let Some((start, end)) = info.slots(PatternID::ZERO, 0) {
        slots[start] = NonMaxUsize::new(m.start);
        slots[end] = NonMaxUsize::new(m.end);
    }
}

#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
fn fill_backtrack(found: &fancy_regex::Captures<'_, [u8]>, info: &GroupInfo, caps: &mut Captures) {
    caps.slots.set_pattern(Some(PatternID::ZERO));
    let slots = caps.slots.slots_mut();
    slots.fill(None);
    for index in 0..info.group_len(PatternID::ZERO) {
        if let (Some((start, end)), Some(m)) =
            (info.slots(PatternID::ZERO, index), found.get(index))
        {
            slots[start] = NonMaxUsize::new(m.start());
            slots[end] = NonMaxUsize::new(m.end());
        }
    }
}
