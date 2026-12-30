// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/parser/list.rs
// Purpose:   Where a list of grok patterns looks for its match
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The earliest start wins and a tie goes to the pattern listed first, so a
//! match at the line's start ends the search for every pattern after it, and
//! the ones before it only have to say no there.
//!
//! A list asks the cheapest engine that can say:
//!
//! 1. Where every match starts with a literal, the steps at each literal.
//! 2. Else, while matches mostly start at the line's start, each pattern that
//!    can start with the line's first byte, there alone.
//! 3. The own regex of the one pattern the line may hold every literal of.
//! 4. The combined regex's lazy DFA, from any start, or each pattern's own
//!    regex once that DFA has spent longer building states than those searches
//!    take. A wide list never searches the combined regex itself, whose
//!    `PikeVM` holds a slot for every state and group of the list.

use std::ops::Range;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use regex_automata::util::prefilter::Prefilter;
use regex_automata::{Anchored, Input, MatchKind, Span, hybrid};
use regex_syntax::hir::literal::{ExtractKind, Extractor, Seq};
use regex_syntax::hir::{ClassUnicode, Hir};

use super::{Engine, Grok, Line, Native, Place, Plan, SCORE_MAX, Tally, Went, count};
use crate::sub::grok::grok::needs::{Needs, Score};
use crate::sub::grok::grok::plan::{First, Outcome, add_first, fuel, located, starts_at_start};
use crate::sub::grok::grok::scratch;
use crate::sub::grok::parse::{FieldSink, ParseError, Parser};
use crate::sub::grok::strmatch::Direct;
use crate::sub::grok::tier::Tier;
use crate::sub::kernel::kernel::pool::Pool;

/// The patterns asked one by one about a line's start before the combined
/// regex is asked about the rest in one pass.
const MOST_ASKED: usize = 8;

/// The patterns of a list a line is held to one by one, by the literals each
/// needs, before the combined regex reads it: a missing literal takes about a
/// sixteenth of that pass.
const MOST_RULED: usize = 16;

/// Each capture the steps wrote: its index and its span.
type Caps = Vec<(usize, Range<usize>)>;

/// One pattern of a list.
struct One {
    /// What every match of it holds.
    needs: Option<Needs>,
    /// How its steps have done at the line's start, as [`Native`]'s score.
    tries: AtomicI32,
    /// Every match starts at a `^`, so a search looks nowhere else.
    anchored: bool,
    /// Its own regex looks for a literal. Asked by the first line searched.
    accelerated: OnceLock<bool>,
    /// How often a search on its own regex has gone past a line without a
    /// match, as [`Native`]'s score.
    skips: AtomicI32,
}

impl One {
    fn new(hir: Option<&Hir>) -> Self {
        Self {
            needs: Needs::of(&[""], &[hir], None),
            tries: AtomicI32::new(SCORE_MAX),
            anchored: hir.is_some_and(starts_at_start),
            accelerated: OnceLock::new(),
            skips: AtomicI32::new(SCORE_MAX),
        }
    }

    /// Whether `h` can't hold a match.
    fn rejects(&self, h: &[u8]) -> bool {
        self.needs.as_ref().is_some_and(|n| n.rejects(h))
    }

    /// Whether its steps have mostly missed at the places they were tried.
    fn misses(&self) -> bool {
        self.tries.load(Ordering::Relaxed) <= 0
    }
}

/// What a list knows of its patterns beside their combined regex.
pub(super) struct List {
    each: Box<[One]>,
    /// By byte, the patterns that can start a match with it, a bit each.
    /// `None` for a list past 64 patterns.
    starts: Option<Box<[u64; 256]>>,
    /// Finds the literals one of which starts every match, where there are few.
    heads: Option<Prefilter>,
    /// The most steps a hit of any pattern runs.
    size: usize,
    /// What each pattern needs may leave a line one pattern to read it for, or
    /// none, so a line is held to that first. Asked by the first line searched.
    rules_out: OnceLock<bool>,
    /// Whether a search on the combined regex could take a `PikeVM` too big to hold.
    pub(super) wide: bool,
    /// Whether the combined DFA may turn lines down ahead of the steps.
    sifts: bool,
    /// A cache fill was searched over too few bytes.
    worn: AtomicBool,
    /// How often the combined DFA has turned a line down.
    turns: Score,
    caches: Pool<Held>,
}

/// A cache of the combined DFA, and how its two halves fill.
struct Held {
    cache: hybrid::regex::Cache,
    fwd: Fills,
    rev: Fills,
}

/// How often one half of the DFA has cleared its states, and the bytes searched
/// since it last did.
#[derive(Default)]
struct Fills {
    clears: usize,
    searched: usize,
}

impl Fills {
    /// Whether a search of `len` more bytes, after `clears` clears in all, left
    /// a fill that was searched over fewer than `least` bytes.
    fn wore(&mut self, len: usize, clears: usize, least: usize) -> bool {
        self.searched = self.searched.saturating_add(len);
        let filled = clears - std::mem::replace(&mut self.clears, clears);
        filled > 0 && std::mem::take(&mut self.searched) / filled < least
    }
}

/// The patterns whose steps ran out of budget at one place, a bit each.
#[derive(Default)]
struct Spent {
    at: usize,
    pids: u64,
}

/// Which look the steps take at a line's literals.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Before any regex pass, on a small budget.
    First,
    /// After the regex ran out of backtracks: whatever a first look settles,
    /// this one does.
    Last,
}

/// What the steps made of a line before any regex pass over all of it.
enum Asked {
    /// The pattern that matches, its captures read.
    Won(usize),
    /// The pattern that matches at the line's start.
    AtStart(usize),
    /// No pattern matches the line.
    Missed,
    /// No pattern matches at the line's start.
    NotAtStart,
    /// The steps can't say.
    Open,
}

impl List {
    /// The list of the patterns parsed as `hirs`, `None` where one doesn't
    /// parse. `native` is their steps, when any pattern lowers.
    pub(super) fn new(
        hirs: &[Option<&Hir>],
        wide: bool,
        sifts: bool,
        native: Option<&Native>,
    ) -> Self {
        let starts = native.and_then(|_| starts(hirs));
        let searched = starts.is_some() && native.is_some_and(|n| !n.at_start);
        let each: Box<[One]> = hirs.iter().map(|&hir| One::new(hir)).collect();
        Self {
            rules_out: OnceLock::new(),
            each,
            starts,
            heads: searched.then(|| heads(hirs)).flatten(),
            size: native
                .and_then(|n| n.plans.iter().map(Plan::size).max())
                .unwrap_or(0),
            wide,
            sifts,
            worn: AtomicBool::new(false),
            turns: Score::new(),
            caches: Pool::new(),
        }
    }

    /// Whether pattern `pid` can't match `h`, by what it needs.
    pub(super) fn rejects(&self, pid: usize, h: &[u8]) -> bool {
        self.each[pid].rejects(h)
    }

    /// The patterns `h` may match, by what each needs.
    fn may_match(&self, h: &[u8]) -> impl Iterator<Item = usize> {
        (0..self.each.len()).filter(move |&pid| !self.rejects(pid, h))
    }

    /// What `line` is without a search of all of it, the winner's captures in
    /// `caps` and the steps that ran out of budget in `spent`.
    fn ask(
        &self,
        grok: &Grok,
        native: &Native,
        line: &Line<'_>,
        caps: &mut Caps,
        spent: &mut Spent,
    ) -> Asked {
        match (&self.starts, &self.heads) {
            (Some(starts), Some(heads)) => {
                self.ask_heads((heads, starts), native, line, caps, spent, Pass::First)
            }
            (Some(starts), None) => self.ask_start((grok, starts), native, line, caps, spent),
            (None, _) => Asked::Open,
        }
    }

    /// The steps at each literal a match can start with, leftmost first.
    fn ask_heads(
        &self,
        (heads, starts): (&Prefilter, &[u64; 256]),
        native: &Native,
        line: &Line<'_>,
        caps: &mut Caps,
        spent: &mut Spent,
        pass: Pass,
    ) -> Asked {
        let h = line.bytes;
        let mut budget = match pass {
            Pass::First => fuel(h.len(), self.size),
            Pass::Last => located(h.len(), self.size),
        };
        let mut opens = None;
        // The patterns checked for what each needs, once a line, and those left.
        let (mut checked, mut left) = (0, u64::MAX);
        let mut from = 0;
        while let Some(head) = heads.find(h, Span::from(from..h.len())) {
            let at = head.start;
            for pid in bits(h.get(at).map_or(0, |&b| starts[usize::from(b)]) & left) {
                let (plan, bit) = (&native.plans[pid], 1 << pid);
                if !reads(line, plan) {
                    return Asked::Open;
                }
                if !plan.starts_at(h, at) {
                    continue;
                }
                let one = &self.each[pid];
                if checked & bit == 0 && (pass == Pass::Last || one.misses()) {
                    checked |= bit;
                    let out = match pass {
                        Pass::First => one.rejects(h),
                        Pass::Last => one.needs.as_ref().is_some_and(|n| !n.holds(h)),
                    };
                    if out {
                        left &= !bit;
                        continue;
                    }
                }
                match plan.try_at(
                    h,
                    at,
                    (&mut *caps, opens.get_or_insert_with(|| scratch::opens(0))),
                    &mut budget,
                ) {
                    First::Matched => {
                        count(&one.tries, Went::First);
                        return Asked::Won(pid);
                    }
                    First::Missed => count(&one.tries, Went::Other),
                    First::Open => return Asked::Open,
                    First::Spent => {
                        *spent = Spent { at, pids: bit };
                        return Asked::Open;
                    }
                }
            }
            from = at + 1;
        }
        Asked::Missed
    }

    /// Each pattern that can start with the line's first byte, at the line's
    /// start alone: its steps while they mostly match there, else what every
    /// match of it holds, else its own regex. [`Asked::Open`] where that is
    /// too many.
    fn ask_start(
        &self,
        (grok, starts): (&Grok, &[u64; 256]),
        native: &Native,
        line: &Line<'_>,
        caps: &mut Caps,
        spent: &mut Spent,
    ) -> Asked {
        let h = line.bytes;
        let all = u64::MAX >> (64 - self.each.len());
        let can = h.first().map_or(all, |&b| starts[usize::from(b)]);
        let mut opens = None;
        let mut searched = false;
        for (before, pid) in bits(can).enumerate() {
            if before == MOST_ASKED {
                return Asked::Open;
            }
            let (one, plan) = (&self.each[pid], &native.plans[pid]);
            let tries = one.tries.load(Ordering::Relaxed);
            // The needs settle most misses for less than the steps.
            if tries < SCORE_MAX && one.rejects(h) {
                continue;
            }
            if tries > 0 && reads(line, plan) {
                let budget = plan.first(h);
                let mut left = budget;
                match plan.try_at(
                    h,
                    0,
                    (&mut *caps, opens.get_or_insert_with(|| scratch::opens(0))),
                    &mut left,
                ) {
                    First::Matched => {
                        count(&one.tries, Went::First);
                        return Asked::Won(pid);
                    }
                    First::Missed => {
                        // A dearer miss counts: the regex reads the line for less.
                        if tries == SCORE_MAX || budget - left > h.len() {
                            count(&one.tries, Went::Other);
                        }
                        continue;
                    }
                    First::Open => count(&one.tries, Went::Other),
                    First::Spent => {
                        spent.pids |= 1 << pid;
                        count(&one.tries, Went::Spent);
                    }
                }
            }
            // A second such pass is the combined regex's, over every pattern.
            if std::mem::replace(&mut searched, true) {
                return Asked::Open;
            }
            let anchored = Input::new(h).anchored(Anchored::Yes);
            match grok.own_regex(pid).map(|own| own.search_half(&anchored)) {
                Ok(Some(_)) => return Asked::AtStart(pid),
                Ok(None) => {}
                Err(_) => return Asked::Open,
            }
        }
        if native.at_start {
            Asked::Missed
        } else {
            Asked::NotAtStart
        }
    }

    /// The leftmost match in `h` on the combined DFA, unless it gave up, noting
    /// how long each fill of its cache lasts.
    fn find(&self, direct: &Direct, h: &[u8]) -> Place {
        let pair = direct.pair();
        // The bytes one fill of the cache has to be searched over to beat a search for each
        // pattern: building a byte of states takes about as long as one more pattern's pass over a
        // byte.
        let others = self.each.len().saturating_sub(1).max(1);
        let fill = pair.forward().get_config().get_cache_capacity() / others;
        let mut held = self.caches.get(|| Held {
            cache: pair.create_cache(),
            fwd: Fills::default(),
            rev: Fills::default(),
        });
        let Held { cache, fwd, rev } = &mut *held;
        let found = pair.try_search(cache, &Input::new(h));
        let (f, r) = cache.as_parts_mut();
        let wore = fwd.wore(h.len(), f.clear_count(), fill);
        if rev.wore(h.len(), r.clear_count(), fill) || wore {
            self.worn.store(true, Ordering::Relaxed);
        }
        found.map_or(Place::Unasked, |found| {
            Place::At(found.map(|m| (m.pattern().as_usize(), m.start())))
        })
    }

    /// Whether the combined DFA has been found to build more than it reads.
    fn worn(&self) -> bool {
        let worn = self.worn.load(Ordering::Relaxed);
        #[cfg(test)]
        let worn = worn || super::WORN.with(std::cell::Cell::get);
        worn
    }

    /// Whether one pass of the combined DFA says no pattern matches `h`. It
    /// runs while enough of the lines it reads are turned down.
    pub(super) fn turns_down(&self, grok: &Grok, h: &[u8]) -> bool {
        if !self.sifts || self.worn() {
            return false;
        }
        let Some(now) = self.turns.due() else {
            return false;
        };
        let Some(direct) = grok.direct() else {
            return false;
        };
        let down = matches!(direct.is_match(h), Ok(false));
        self.turns.record(now, down);
        down
    }

    /// The patterns `h` may match, by what each needs, a bit each. `None`
    /// where two or more of them read the whole line, which the combined DFA
    /// does once, unless that is `worn` out.
    fn left(&self, grok: &Grok, h: &[u8], worn: bool) -> Option<u64> {
        let rules_out = self.rules_out.get_or_init(|| {
            let each = self.each.iter().enumerate();
            let read = each.filter(|(pid, o)| o.needs.is_none() && grok.reads_all(*pid, o));
            self.each.len() <= MOST_RULED && read.take(2).count() < 2
        });
        if !(*rules_out || worn && self.each.len() <= 64) {
            return None;
        }
        let (mut left, mut read) = (0, 0);
        for (pid, one) in self.each.iter().enumerate() {
            if one.rejects(h) {
                continue;
            }
            left |= 1 << pid;
            read += usize::from(grok.reads_all(pid, one));
            if read > 1 && !worn {
                return None;
            }
        }
        Some(left)
    }
}

impl Grok {
    /// Whether a search on pattern `pid`'s own regex reads the whole line: it
    /// has no literal to look for, or mostly finds a match.
    fn reads_all(&self, pid: usize, one: &One) -> bool {
        let accelerated = || {
            let own = self.own_regex(pid);
            own.is_ok_and(regex_automata::meta::Regex::is_accelerated)
        };
        !one.anchored
            && (one.skips.load(Ordering::Relaxed) <= 0 || !one.accelerated.get_or_init(accelerated))
    }

    /// The leftmost match in `h` by a search for each pattern in `left`.
    fn apart(
        &self,
        list: &List,
        h: &[u8],
        left: impl Iterator<Item = usize>,
    ) -> Result<Option<(usize, usize)>, ParseError> {
        let mut best: Option<(usize, usize)> = None;
        for pid in left {
            let found = self.own_regex(pid)?.search(&Input::new(h));
            let went = if found.is_some() {
                Went::Other
            } else {
                Went::First
            };
            count(&list.each[pid].skips, went);
            if let Some(m) = found
                && best.is_none_or(|(_, start)| m.start() < start)
            {
                best = Some((pid, m.start()));
                if m.start() == 0 {
                    break;
                }
            }
        }
        Ok(best)
    }

    /// The leftmost match's pattern and start, for a list: on the patterns' own
    /// regexes where few are left to search, else on the combined lazy DFA while
    /// it reads more than it builds.
    pub(super) fn leftmost(&self, list: &List, h: &[u8]) -> Option<(usize, usize)> {
        let worn = list.worn();
        if let Some(left) = list.left(self, h, worn)
            && let Ok(found) = self.apart(list, h, bits(left))
        {
            return found;
        }
        if let Some(direct) = self.direct()
            && let Place::At(found) = list.find(direct, h)
        {
            return found;
        }
        if list.wide
            && let Ok(found) = self.apart(list, h, list.may_match(h))
        {
            return found;
        }
        let m = self.regex.engine(h.len()).search(&Input::new(h));
        m.map(|m| (m.pattern().as_usize(), m.start()))
    }

    /// The first pattern of a wide list that matches from the start of `h`, and that start.
    pub(super) fn first_at_start(
        &self,
        list: &List,
        h: &[u8],
    ) -> Result<Option<(usize, usize)>, ParseError> {
        if let Some(direct) = self.direct()
            && let Ok(found) = direct.at_start(h)
        {
            return Ok(found.map(|pid| (pid, 0)));
        }
        let anchored = Input::new(h).anchored(Anchored::Yes);
        for pid in list.may_match(h) {
            if self.own_regex(pid)?.search_half(&anchored).is_some() {
                return Ok(Some((pid, 0)));
            }
        }
        Ok(None)
    }

    /// Count a line no pattern of the list matches.
    pub(super) fn tier_missed(&self, tally: &mut Tally<'_>) {
        // A pattern on the regex leaves the list's misses to the regex.
        let mixed = Parser::tier(self) != Tier::Field;
        self.tier(tally, if mixed { Engine::Regex } else { Engine::Field });
    }

    /// One record of a list with a pattern that lowers: the pattern that matched.
    #[inline(never)]
    pub(super) fn run_list<'a>(
        &self,
        (list, native): (&List, &Native),
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
        regex_ns: Option<&mut Option<(f32, bool)>>,
    ) -> Result<Option<usize>, ParseError> {
        let line = Line::new(input);
        let mut lease = None;
        let mut spent = Spent::default();
        let search = || {
            if native.at_start {
                self.at_zero(input)
            } else {
                self.leftmost(list, input)
            }
        };
        let on = native.tries_first();
        let mut missed = Went::Other;
        let found = if on {
            let caps = lease.insert(scratch::steps());
            match list.ask(self, native, &line, caps, &mut spent) {
                Asked::Won(pid) => {
                    native.score(Went::First);
                    self.tier(tally, Engine::Field);
                    native.write(pid, caps, input, out);
                    return Ok(Some(pid));
                }
                Asked::AtStart(pid) => Some((pid, 0)),
                Asked::Missed => {
                    // An anchored list turns a miss away for less with the first try off.
                    if !native.at_start {
                        missed = Went::First;
                    }
                    None
                }
                Asked::NotAtStart => search(),
                Asked::Open => {
                    native.score(Went::Spent);
                    search()
                }
            }
        } else if self
            .needs
            .as_ref()
            .is_some_and(|n| n.refuses(input) || n.rejects(input))
        {
            None
        } else {
            search()
        };
        let Some((pid, start)) = found else {
            native.score(missed);
            self.tier_missed(tally);
            return Ok(None);
        };
        let plan = &native.plans[pid];
        // Steps that ran out here would only read it again, so the regex takes
        // the captures.
        let ran_out = spent.at == start && bits(spent.pids).any(|p| p == pid);
        if !ran_out && reads(&line, plan) {
            let caps = lease.get_or_insert_with(scratch::steps);
            let located = plan.run_at(input, start, caps);
            if located.outcome == Outcome::Matched {
                self.tier(tally, Engine::Field);
                native.write(pid, caps, input, out);
                if located.first_fits {
                    count(&list.each[pid].tries, Went::First);
                }
                // A first try that left this line to a search didn't settle it,
                // and with none run, one may.
                let may = !on && (located.first_fits || list.heads.is_some());
                native.score(if may { Went::Maybe } else { Went::Other });
                return Ok(Some(pid));
            }
        }
        native.score(Went::Other);
        drop(lease);
        let won = self.regex_timed(input, out, regex_ns, Place::At(Some((pid, start))));
        self.or_steps(won, input, out, tally)
    }

    /// What the steps make of a line that ran out of backtracks. They look
    /// everywhere a first try does, then where the regex finds the leftmost
    /// match, so a line that any route settles is settled here. An error is
    /// where they leave it to the regex.
    #[cold]
    #[inline(never)]
    pub(super) fn by_steps<'a>(
        &self,
        native: &Native,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Option<usize>, Place> {
        let line = Line::new(input);
        let mut caps = scratch::steps();
        if let Some(list) = &self.list
            && let (Some(heads), Some(starts)) = (&list.heads, &list.starts)
        {
            let (heads, spent) = ((heads, &**starts), &mut Spent::default());
            match list.ask_heads(heads, native, &line, &mut caps, spent, Pass::Last) {
                Asked::Won(pid) => {
                    native.write(pid, &caps, input, out);
                    return Ok(Some(pid));
                }
                Asked::Missed => return Ok(None),
                Asked::AtStart(_) | Asked::NotAtStart | Asked::Open => {}
            }
        }
        let mut run = |pid: usize, at: usize| {
            let plan = &native.plans[pid];
            if !reads(&line, plan) {
                return Outcome::Unsure;
            }
            let outcome = plan.run_at(input, at, &mut caps).outcome;
            if outcome == Outcome::Matched {
                native.write(pid, &caps, input, out);
            }
            outcome
        };
        let mut place = None;
        for pid in 0..native.plans.len() {
            match run(pid, 0) {
                Outcome::Matched => return Ok(Some(pid)),
                Outcome::NoMatch => {}
                Outcome::Unsure => {
                    let anchored = Input::new(input).anchored(Anchored::Yes);
                    let starts = if self.list.is_none() {
                        self.at_zero(input).is_some()
                    } else {
                        // One that doesn't build goes to the regex, which says why.
                        let own = self.own_regex(pid);
                        own.map_or(true, |own| own.search_half(&anchored).is_some())
                    };
                    if starts {
                        place = Some((pid, 0));
                        break;
                    }
                }
            }
        }
        if place.is_none() && !native.at_start {
            place = self.list.as_ref().map_or_else(
                || self.locate(native, input),
                |list| self.leftmost(list, input),
            );
        }
        let Some((pid, start)) = place else {
            return Ok(None);
        };
        if start > 0 && run(pid, start) == Outcome::Matched {
            return Ok(Some(pid));
        }
        Err(Place::Spent(pid, start))
    }

    /// Whether the combined DFA was dropped for the patterns' own regexes.
    #[cfg(test)]
    pub(in crate::sub::grok::grok) fn worn(&self) -> bool {
        let list = self.list.as_ref();
        list.is_some_and(|l| l.worn.load(Ordering::Relaxed))
    }

    /// Whether the next line that can start with pattern `pid` tries its steps
    /// at the line's start.
    #[cfg(test)]
    pub(in crate::sub::grok::grok) fn tries_pattern(&self, pid: usize) -> bool {
        let list = self.list.as_ref();
        list.is_some_and(|l| l.each[pid].tries.load(Ordering::Relaxed) > 0)
    }
}

/// Whether `plan` has steps, and they read `line` as the regex does.
fn reads(line: &Line<'_>, plan: &Plan) -> bool {
    !plan.regex_only() && line.reads_as_regex(plan)
}

/// The places of the bits set in `live`, lowest first.
fn bits(mut live: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let at = live.trailing_zeros() as usize;
        live &= live.checked_sub(1)?;
        Some(at)
    })
}

/// By byte, the patterns that can start a match with it. `None` past 64
/// patterns.
fn starts(hirs: &[Option<&Hir>]) -> Option<Box<[u64; 256]>> {
    if hirs.len() > 64 {
        return None;
    }
    let mut starts = Box::new([0; 256]);
    for (pid, hir) in hirs.iter().enumerate() {
        let mut first = ClassUnicode::empty();
        // A pattern that can match nothing can start before any byte.
        let any = hir.is_none_or(|hir| add_first(hir, &mut first));
        let past_ascii = first.ranges().last().is_some_and(|r| r.end() > '\x7f');
        for (b, bits) in (0_u8..=255).zip(starts.iter_mut()) {
            let c = char::from(b);
            let holds = if b.is_ascii() {
                first
                    .ranges()
                    .iter()
                    .any(|r| r.start() <= c && c <= r.end())
            } else {
                past_ascii
            };
            *bits |= u64::from(any || holds) << pid;
        }
    }
    Some(starts)
}

/// Finds the literals one of which starts every match, as regex-automata picks
/// its own prefilter, or `None` where they are slow to find or many a pattern,
/// when the literals each pattern needs cost less to look for.
fn heads(hirs: &[Option<&Hir>]) -> Option<Prefilter> {
    let mut extractor = Extractor::new();
    extractor.kind(ExtractKind::Prefix);
    let mut seq = Seq::empty();
    for hir in hirs {
        seq.union(&mut extractor.extract((*hir)?));
    }
    seq.optimize_for_prefix_by_preference();
    let literals = seq.literals().filter(|l| l.len() <= 2 * hirs.len())?;
    let heads = Prefilter::new(MatchKind::LeftmostFirst, literals)?;
    heads.is_fast().then_some(heads)
}

#[cfg(test)]
mod tests {
    use super::Fills;

    #[test]
    fn each_half_of_a_dfa_fills_on_its_own() {
        let (mut fwd, mut rev) = (Fills::default(), Fills::default());
        // Both halves are searched over 50 fills' worth before they clear, 1 line apart.
        assert!(!fwd.wore(5_000, 0, 100) && !rev.wore(5_000, 0, 100));
        assert!(!fwd.wore(10, 1, 100) && !rev.wore(10, 0, 100));
        assert!(!fwd.wore(10, 1, 100) && !rev.wore(10, 1, 100));
        // Four fills in one long line, each over 50 bytes.
        assert!(fwd.wore(200, 5, 100));
        // A fill over 90 bytes since.
        assert!(!rev.wore(80, 1, 100) && rev.wore(10, 2, 100));
    }
}
