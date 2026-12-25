// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/chain.rs
// Purpose:   A chain of literals and class runs, found with no regex engine
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `([a-z]+)=([0-9]+)` and `^\d{4}-\d{2}$` are chains of literals and class
//! runs where each run ends in one place, as what follows it can't start with
//! one of its members. A start has one way to match, so one walk along the
//! chain finds a match's end and its groups with nothing to go back to.
//!
//! A run its class doesn't end may still end at the text after it. `"(.*?)"`
//! reads to the first quote and `<(.*)>` to the last `>` of the line, as no
//! other end would match where that one fails. A longer or a shorter match may
//! then start in the same place.
//!
//! The last run of `\w+=\S+$` holds every byte before it too. One scan back
//! from the end finds where those bytes start, and one pass over them finds
//! the match.
//!
//! The walk reads ASCII, and past it in an endless run the characters of two
//! bytes, and longer ones where the class holds them all. Any other that a run
//! may hold goes to the regex engine, as does a search whose starts keep failing.

use std::sync::Arc;
#[cfg(test)]
use std::sync::LazyLock;

use memchr::memmem::{Finder, FinderRev};
use regex_automata::util::captures::{Captures as Slots, GroupInfo};
use regex_automata::util::primitives::{NonMaxUsize, PatternID};
use regex_automata::{Anchored, Input};
use regex_syntax::hir::{Class, Hir, HirKind, Look};

#[cfg(any(test, feature = "regex"))]
use super::cached::CachedRegex;
use super::cached::LateRegex;
use super::classify::{Members, START_CLASS_CAP, class_members};
use super::ops::{read_spans, set_whole};
use super::plan::Plan;
use super::{Match, Tier};
use crate::sub::kernel::kernel::ByteClass;
use crate::sub::kernel::kernel::run::{Run, Stop};

/// The most parts a chain has.
const PART_CAP: usize = 32;

/// A start that fails costs the bytes it read and [`START_COST`] more. The
/// regex engine takes over once they cost [`FREE_COST`] and [`COST_RATIO`] for
/// each byte the search has moved on.
const START_COST: usize = 32;
const FREE_COST: usize = 128;
const COST_RATIO: usize = 2;
/// The same while the engine is an NFA, which takes 40 times as long over a byte as the lazy DFA it
/// soon buys.
const NFA_RATIO: usize = 16;

/// How far the first look for the first text that ends a run goes, so each match in a long haystack
/// doesn't read all of it.
const NEAR: usize = 256;

/// The bytes text has most of.
const COMMON: u128 = 1 << b' ' | ((1 << 26) - 1) << b'a';

#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "a chain has a few parts, and a boxed run is a pointer more to follow for each"
)]
enum Part {
    Text(Box<[u8]>),
    Run(Run),
}

/// `at`, or past the rest of the character it's in.
fn next_char(h: &[u8], at: usize) -> usize {
    let rest = h[at..].iter().take(3);
    at + rest.take_while(|&b| b & 0xC0 == 0x80).count()
}

impl Part {
    /// The length of the part that starts `h`.
    #[expect(
        clippy::inline_always,
        reason = "a call for each part costs a match of a date half as much again"
    )]
    #[inline(always)]
    fn read(&self, h: &[u8]) -> Result<usize, Stop> {
        match self {
            // The first byte settles most misses, and a compare of any length is a call.
            Self::Text(text) => {
                if h.first() == text.first() && (text.len() == 1 || h.starts_with(text)) {
                    Ok(text.len())
                } else {
                    Err(Stop::Miss(0))
                }
            }
            Self::Run(run) => run.read(h),
        }
    }
}

/// The text that ends an endless run whose class may hold it.
#[derive(Debug)]
enum Gap {
    /// At the first one, for `.*?`.
    First(Box<Finder<'static>>),
    /// At the last one, for `.*`.
    Last(FinderRev<'static>),
}

impl Gap {
    fn new(text: &[u8], lazy: bool) -> Self {
        if lazy {
            Self::First(Box::new(Finder::new(text).into_owned()))
        } else {
            Self::Last(FinderRev::new(text).into_owned())
        }
    }

    /// Where `run` ends that starts at `at` in `h`.
    #[inline]
    fn end(&self, run: &Run, h: &[u8], at: usize) -> Result<usize, Halt> {
        let h = &h[at..];
        let held = |h: &[u8]| run.read(h).map_err(|_| Halt::Engine);
        match self {
            Self::First(finder) => {
                let mut room = NEAR;
                loop {
                    // A look ends after a character, and never inside one.
                    let near = h.get(room..).map_or(h, |rest| {
                        let cut = rest.iter().take(3).take_while(|&b| b & 0xC0 == 0x80);
                        &h[..room + cut.count()]
                    });
                    let found = finder.find(near);
                    let far = held(&near[..found.unwrap_or(near.len())])?;
                    // The text may start in the run and end past `near`.
                    let past = far + finder.needle().len() > near.len();
                    match found {
                        Some(len) if len == far => return Ok(at + len),
                        None if past && near.len() < h.len() => room = room.saturating_mul(4),
                        _ => return Err(Halt::Miss(at + far)),
                    }
                }
            }
            Self::Last(finder) => {
                let far = held(h)?;
                let len = finder.rfind(&h[..h.len().min(far + finder.needle().len())]);
                len.map(|len| at + len).ok_or(Halt::Miss(at + far))
            }
        }
    }
}

#[derive(Debug)]
enum Needle {
    Byte(u8),
    Text(Box<Finder<'static>>),
}

impl Needle {
    fn new(text: &[u8]) -> Self {
        match *text {
            [b] => Self::Byte(b),
            _ => Self::Text(Box::new(Finder::new(text).into_owned())),
        }
    }

    #[inline]
    fn find(&self, h: &[u8]) -> Option<usize> {
        match self {
            Self::Byte(b) => memchr::memchr(*b, h),
            Self::Text(finder) => finder.find(h),
        }
    }
}

/// The longest text after a chain's first and unlike it, and which walk the chain takes. One value
/// for both, so a chain with no gap pays nothing to be asked.
#[derive(Debug)]
enum Later {
    None,
    Text(Needle),
    /// For a chain with a gap.
    Gaps(Option<Needle>),
}

/// How a search gets to the next place a match may start.
#[derive(Debug)]
enum Seek {
    /// The pattern starts with `^`.
    Start,
    /// By the chain's first text, then back over what the runs before it may hold, read as one.
    /// With one run or none before the text, `after` is the part that follows it and the text's
    /// length, as the walk can go on from there.
    Text {
        needle: Needle,
        reach: Run,
        after: Option<(usize, usize)>,
    },
    /// To the first byte in `class`, or with `wide` to the first not in it, past ASCII included.
    Class { class: ByteClass, wide: bool },
    /// Back from the end.
    End(Box<Tail>),
}

/// A chain that ends the haystack in an endless run that holds every byte of the match.
#[derive(Debug)]
struct Tail {
    /// The last run, which isn't in the chain's parts.
    run: Run,
    /// An endless first run.
    lead: Option<Run>,
    /// A class for each byte between the two.
    rest: Box<[ByteClass]>,
}

impl Tail {
    /// Where the match in `h` starts, at `from` or later. Every start inside the lead run ends it
    /// in one place, so one try settles them all.
    #[inline]
    fn find(&self, h: &[u8], from: usize) -> Result<usize, Stop> {
        let mut at = h.len() - self.run.held_back(&h[from..]).ok_or(Stop::Wide)?;
        let after = self.rest.len() + self.run.min;
        let last = h.len().checked_sub(after).ok_or(Stop::Miss(0))?;
        // From `last` or before, `h` holds a byte for each class.
        let rest_at = |at: usize| self.rest.iter().zip(&h[at..]).all(|(c, &b)| c.has(b));
        let Some(lead) = &self.lead else {
            let start = (at..=last).find(|&at| rest_at(at));
            return start.ok_or(Stop::Miss(0));
        };
        while at < h.len() {
            let len = lead.class.run_by_table(&h[at..]);
            let stop = at + len;
            if len >= lead.min && stop <= last && rest_at(stop) {
                return Ok(at);
            }
            at = stop.max(at + 1);
        }
        Err(Stop::Miss(0))
    }
}

/// What a pattern reads as before its regex is built.
#[derive(Debug)]
pub(super) struct Links {
    parts: Box<[Part]>,
    /// For each part, the gap it is. Empty when none is.
    gaps: Box<[Option<Gap>]>,
    /// The parts each group opens before and closes before, by the group's number less one. `None`
    /// for a group repeated zero times, which the tree doesn't have.
    groups: Box<[Option<(usize, usize)>]>,
    seek: Seek,
    later: Later,
    /// Every match ends where the haystack does.
    at_end: bool,
    /// See [`Reader::forks`].
    forks: bool,
}

/// The regex engine has to answer, from [`Spent::next`] on.
struct Engine;

/// Why a walk found no match.
enum Halt {
    /// It stopped at this place.
    Miss(usize),
    Engine,
}

/// What the failed starts of a search have cost, which may be `FREE` and `RATIO` for each byte.
struct Spent<const FREE: usize, const RATIO: usize> {
    from: usize,
    cost: usize,
    /// The first place a match may still start, set where the walk gives up.
    next: usize,
}

impl<const FREE: usize, const RATIO: usize> Spent<FREE, RATIO> {
    const fn new(from: usize) -> Self {
        let (cost, next) = (0, from);
        Self { from, cost, next }
    }

    /// Adds a start at `start` that failed at `stop`, which leaves `next` as the first place a
    /// match may start.
    #[inline]
    const fn fail(&mut self, start: usize, stop: usize, next: usize) -> Result<(), Engine> {
        self.cost += START_COST + stop - start;
        if self.cost > FREE + RATIO * (start - self.from) {
            Err(self.give_up(next))
        } else {
            Ok(())
        }
    }

    const fn give_up(&mut self, next: usize) -> Engine {
        self.next = next;
        Engine
    }
}

/// A part as it is read from a pattern's tree.
struct Piece {
    part: Part,
    /// The bytes it may start with.
    members: Members,
    /// It takes as few as it can.
    lazy: bool,
    gap: Option<Gap>,
}

/// What follows a text, which each end of the run before it leaves to match or fail.
enum Next {
    /// It may fail after one end and match after another.
    Fails,
    /// It can't fail.
    Sure,
    /// A gap of these members. A later end leaves it less to read, as long as it holds all the run
    /// would skip.
    Gap(Box<Members>),
}

/// The parts of a pattern as they are read from its tree.
#[derive(Default)]
struct Reader {
    parts: Vec<Piece>,
    groups: Vec<Option<(usize, usize)>>,
    at_start: bool,
    at_end: bool,
    /// A run is a gap, or may share a character past ASCII with what follows it, so a start may
    /// have two ends.
    forks: bool,
}

impl Reader {
    fn add(&mut self, part: Part, members: &Members, lazy: bool) {
        self.parts.push(Piece {
            part,
            members: *members,
            lazy,
            gap: None,
        });
    }

    fn run(&mut self, members: &Members, unicode: bool, (min, max): (usize, usize), lazy: bool) {
        let pairs = unicode && members.wide;
        let run = Run {
            class: ByteClass::new(members.ascii),
            wide: members.wide,
            pairs: pairs.then(|| Box::new(members.pairs)),
            long: pairs && members.long.1,
            min,
            max,
        };
        self.add(Part::Run(run), members, lazy);
    }

    fn class(&mut self, class: &Class, count: (usize, usize), lazy: bool) {
        let unicode = matches!(class, Class::Unicode(_));
        self.run(&class_members(class), unicode, count, lazy);
    }

    /// Adds the parts of `hir`, `None` when it isn't a chain.
    fn push(&mut self, hir: &Hir) -> Option<()> {
        if self.at_end && !matches!(hir.kind(), HirKind::Empty | HirKind::Look(Look::End)) {
            return None;
        }
        match hir.kind() {
            HirKind::Empty => {}
            HirKind::Literal(text) => {
                self.add(Part::Text(text.0.clone()), &Members::of(&text.0), false);
            }
            HirKind::Class(class) => self.class(class, (1, 1), false),
            HirKind::Look(Look::Start) if self.parts.is_empty() => self.at_start = true,
            HirKind::Look(Look::End) => self.at_end = true,
            HirKind::Concat(parts) => parts.iter().try_for_each(|part| self.push(part))?,
            HirKind::Capture(group) => {
                let (slot, open) = (group.index as usize - 1, self.parts.len());
                self.push(&group.sub)?;
                self.groups.resize(self.groups.len().max(slot + 1), None);
                self.groups[slot] = Some((open, self.parts.len()));
            }
            HirKind::Repetition(rep) => {
                let min = usize::try_from(rep.min).ok()?;
                let max = rep.max.map_or(Ok(usize::MAX), usize::try_from).ok()?;
                let lazy = !rep.greedy && min != max;
                match rep.sub.kind() {
                    HirKind::Class(class) => self.class(class, (min, max), lazy),
                    HirKind::Literal(text) if matches!(*text.0, [b] if b.is_ascii()) => {
                        self.run(&Members::of(&text.0), false, (min, max), lazy);
                    }
                    _ if min == max
                        && min <= PART_CAP
                        && rep.sub.properties().explicit_captures_len() == 0 =>
                    {
                        (0..min).try_for_each(|_| self.push(&rep.sub))?;
                    }
                    _ => return None,
                }
            }
            HirKind::Look(_) | HirKind::Alternation(_) => return None,
        }
        (self.parts.len() <= PART_CAP).then_some(())
    }

    /// Ends an endless run at the text after it that its class may hold, where the first such text
    /// for `.*?`, or the last for `.*`, finds what trying each of them would.
    fn close_gaps(&mut self) {
        let mut next = if self.at_end { Next::Fails } else { Next::Sure };
        let mut after = None;
        for i in (0..self.parts.len()).rev() {
            let Piece {
                part: Part::Run(run),
                members,
                lazy,
                ..
            } = &self.parts[i]
            else {
                after = Some(std::mem::replace(&mut next, Next::Fails));
                continue;
            };
            let after = after.take();
            let (lazy, min) = (*lazy, run.min);
            let text = match self.parts.get(i + 1).map(|piece| &piece.part) {
                Some(Part::Text(text)) if run.max == usize::MAX => &**text,
                _ => &[],
            };
            let held = text.iter().take_while(|b| members.has(**b)).count();
            let ends = held > 0
                && match &after {
                    None | Some(Next::Fails) => false,
                    Some(Next::Sure) => true,
                    Some(Next::Gap(gap)) => lazy && held == text.len() && members.is_within(gap),
                };
            if !ends {
                if min > 0 || !matches!(next, Next::Sure) {
                    next = Next::Fails;
                }
                continue;
            }
            let mut class = *members;
            next = Next::Gap(Box::new(class));
            self.forks = true;
            let gap = match *text {
                // `.*?"` is `[^"\n]*"`.
                [b] if lazy => {
                    class.ascii &= !(1 << b);
                    None
                }
                _ => Some(Gap::new(text, lazy)),
            };
            let run = Run {
                class: ByteClass::new(class.ascii),
                min: 0,
                ..run.clone()
            };
            let gap = Piece {
                part: Part::Run(run),
                members: class,
                lazy,
                gap,
            };
            if min == 0 {
                self.parts[i] = gap;
                continue;
            }
            // The characters that have to be there are a part of their own.
            if let Piece {
                part: Part::Run(run),
                lazy,
                ..
            } = &mut self.parts[i]
            {
                (run.max, *lazy) = (min, false);
            }
            self.parts.insert(i + 1, gap);
            for (open, close) in self.groups.iter_mut().flatten() {
                *open += usize::from(*open > i);
                *close += usize::from(*close > i);
            }
        }
    }

    /// What the first byte of a match may be, `None` when a run may end in two places or the
    /// chain can match nothing.
    fn first(&mut self) -> Option<Members> {
        let mut first = Members::default();
        // Every part from here on can be empty.
        let mut open = true;
        for piece in self.parts.iter_mut().rev() {
            let members = &piece.members;
            let min = match &mut piece.part {
                Part::Text(_) => 1,
                Part::Run(run) => {
                    let (min, max) = (run.min, run.max);
                    // As few as it can is as many as fit only where something has to follow.
                    let few = piece.lazy && open && !self.at_end;
                    // Every match has a character past ASCII.
                    let past = min > 0 && members.ascii == 0;
                    let ends =
                        piece.gap.is_some() || Run::one_end(members.ascii, min, max, first.ascii);
                    if few || past || !ends {
                        return None;
                    }
                    self.forks |= min != max && members.wide && first.wide;
                    if min != max {
                        // The regex decides where the run and what follows it share a member.
                        let shared = |(a, b): (&u128, u128)| a & b != 0;
                        run.pairs
                            .take_if(|pairs| pairs.iter().zip(first.pairs).any(shared));
                        run.long &= run.pairs.is_some() && !first.long.0;
                    }
                    min
                }
            };
            if min > 0 {
                first = *members;
                open = false;
            } else {
                first.ascii |= members.ascii;
                first.wide |= members.wide;
                first.long.0 |= members.long.0;
                for (all, pairs) in first.pairs.iter_mut().zip(members.pairs) {
                    *all |= pairs;
                }
            }
        }
        (!open).then_some(first)
    }

    /// The search for the first text, `None` with no text or where a run before it may hold the
    /// character past ASCII it starts with.
    fn seek_text(&self) -> Option<Seek> {
        let mut held = Members::default();
        let (mut min, mut max) = (0, 0);
        for (i, piece) in self.parts.iter().enumerate() {
            let members = &piece.members;
            match &piece.part {
                Part::Text(text) => {
                    let reach = Run {
                        class: ByteClass::new(held.ascii),
                        wide: held.wide,
                        pairs: match &self.parts[0].part {
                            Part::Run(run) if i == 1 => run.pairs.clone(),
                            _ => None,
                        },
                        long: false,
                        min,
                        max,
                    };
                    let near = i < 2 && self.parts[0].gap.is_none();
                    let after = near.then_some((i + 1, text.len()));
                    return (!held.wide || !members.wide).then_some(Seek::Text {
                        needle: Needle::new(text),
                        reach,
                        after,
                    });
                }
                Part::Run(run) => {
                    held.ascii |= members.ascii;
                    held.wide |= members.wide;
                    min = run.min.saturating_add(min);
                    max = run.max.saturating_add(max);
                }
            }
        }
        None
    }

    /// Whether a start most likely matches: each run that has to be there goes on with any byte
    /// the first one starts with. Spaces seldom come two together.
    fn rarely_fails(&self) -> bool {
        let lead = self.parts[0].members.ascii;
        self.parts.iter().all(|piece| match &piece.part {
            Part::Text(_) => false,
            Part::Run(run) => {
                let held = piece.members.ascii;
                let spaces = held >> b' ' & 1 == 1;
                run.min == 0 || lead & !held == 0 && (run.min == 1 || !spaces)
            }
        })
    }

    /// Takes the last run off a chain with only its end fixed, `None` where some byte of the
    /// match may not be in it. The regex engine searches those back from the end.
    fn tail(&mut self) -> Option<Tail> {
        let Piece {
            part, members: all, ..
        } = self.parts.pop()?;
        let Part::Run(run) = part else {
            return None;
        };
        let mut lead = None;
        let mut rest = Vec::new();
        for (i, Piece { part, members, .. }) in self.parts.iter().enumerate() {
            let room = START_CLASS_CAP - rest.len();
            match part {
                Part::Text(text)
                    if text.len() <= room && text.iter().all(|&b| run.class.has(b)) =>
                {
                    rest.extend(text.iter().map(|&b| ByteClass::new(1 << b)));
                }
                Part::Run(_) if members.ascii & !all.ascii != 0 || members.wide && !all.wide => {
                    return None;
                }
                Part::Run(fixed) if fixed.min == fixed.max && fixed.min <= room => {
                    rest.extend(std::iter::repeat_n(&fixed.class, fixed.min).cloned());
                }
                Part::Run(first) if i == 0 && first.max == usize::MAX && first.min > 0 => {
                    lead = Some(first.clone());
                }
                _ => return None,
            }
        }
        (run.max == usize::MAX && run.min > 0).then(|| Tail {
            run,
            lead,
            rest: rest.into(),
        })
    }
}

impl Links {
    /// The chain `hir` is, `None` when it is something else.
    pub(super) fn of(hir: &Hir) -> Option<Self> {
        let mut read = Reader::default();
        read.push(hir)?;
        read.close_gaps();
        if read.parts.len() > PART_CAP {
            return None;
        }
        let first = read.first()?;
        let seek = if read.at_start {
            Seek::Start
        } else if read.at_end {
            Seek::End(Box::new(read.tail()?))
        } else if let Some(seek) = read.seek_text() {
            seek
        } else if first.ascii & COMMON == 0 || read.rarely_fails() {
            Seek::Class {
                class: ByteClass::new(if first.wide {
                    !first.ascii
                } else {
                    first.ascii
                }),
                wide: first.wide,
            }
        } else {
            return None;
        };
        let gaps: Box<[_]> = if read.parts.iter().any(|piece| piece.gap.is_some()) {
            read.parts.iter_mut().map(|p| p.gap.take()).collect()
        } else {
            Box::default()
        };
        let mut texts = read.parts.iter().filter_map(|piece| match &piece.part {
            Part::Text(text) => Some(text),
            Part::Run(_) => None,
        });
        let head = texts.next();
        let later = texts.filter(|text| Some(*text) != head);
        let later = later.max_by_key(|text| text.len()).map(|t| Needle::new(t));
        Some(Self {
            later: match later {
                later if !gaps.is_empty() => Later::Gaps(later),
                Some(text) => Later::Text(text),
                None => Later::None,
            },
            parts: read.parts.into_iter().map(|piece| piece.part).collect(),
            gaps,
            groups: read.groups.into(),
            seek,
            at_end: read.at_end,
            forks: read.forks,
        })
    }

    /// Whether each start has one way to match, whatever the text.
    pub(super) const fn is_one_way(&self) -> bool {
        !self.forks
    }

    /// Where the match ends whose parts from `skip` on start at `at`. `mark` gets the number of
    /// each, counted from 1, and its end.
    #[expect(
        clippy::inline_always,
        reason = "a call for each start costs a list of dotted quads 3% more"
    )]
    #[inline(always)]
    fn walk<const GAPS: bool>(
        &self,
        h: &[u8],
        skip: usize,
        mut at: usize,
        mark: &mut impl FnMut(usize, usize),
    ) -> Result<usize, Halt> {
        for (number, part) in (skip + 1..).zip(&self.parts[skip..]) {
            if GAPS && let (Some(Some(gap)), Part::Run(run)) = (self.gaps.get(number - 1), part) {
                at = gap.end(run, h, at)?;
                mark(number, at);
                continue;
            }
            match part.read(&h[at..]) {
                Ok(len) => at += len,
                Err(Stop::Miss(read)) => return Err(Halt::Miss(at + read)),
                Err(Stop::Wide) => return Err(Halt::Engine),
            }
            mark(number, at);
        }
        let left = h.len() - at;
        match &self.seek {
            Seek::End(tail) if left < tail.run.min => Err(Halt::Miss(at)),
            Seek::End(_) => Ok(h.len()),
            _ if !self.at_end || left == 0 => Ok(at),
            _ => Err(Halt::Miss(at)),
        }
    }

    /// [`Self::walk`] along the whole of any chain.
    #[inline]
    fn walk_all(
        &self,
        h: &[u8],
        at: usize,
        mark: &mut impl FnMut(usize, usize),
    ) -> Result<usize, Halt> {
        if self.gaps.is_empty() {
            self.walk::<false>(h, 0, at, mark)
        } else {
            self.walk_gaps(h, at, mark)
        }
    }

    /// Out of line, as its frame costs a chain with no gap 6 instructions a call.
    #[inline(never)]
    fn walk_gaps(
        &self,
        h: &[u8],
        at: usize,
        mark: &mut impl FnMut(usize, usize),
    ) -> Result<usize, Halt> {
        self.walk::<true>(h, 0, at, mark)
    }

    /// The match that starts at `start`, whose parts from `skip` on start at `at`, else the next
    /// start that may have one.
    #[expect(
        clippy::inline_always,
        reason = "a call for each start costs a list of dotted quads 3% more"
    )]
    #[inline(always)]
    fn go_on<const GAPS: bool, const FREE: usize, const RATIO: usize>(
        &self,
        h: &[u8],
        start: usize,
        (skip, at): (usize, usize),
        spent: &mut Spent<FREE, RATIO>,
        mark: &mut impl FnMut(usize, usize),
    ) -> Result<Result<Match, usize>, Engine> {
        let mut first = None;
        mark(0, start);
        let stop = match self.walk::<GAPS>(h, skip, at, &mut |number, end| {
            first.get_or_insert(end);
            mark(number, end);
        }) {
            Ok(end) => return Ok(Ok(Match { start, end })),
            Err(Halt::Miss(stop)) => stop,
            Err(Halt::Engine) => return Err(spent.give_up(start)),
        };
        let next = match (self.parts.first(), first) {
            // Every start inside an endless first run ends it where this one does.
            (Some(Part::Run(run)), Some(end)) if skip == 0 && run.max == usize::MAX => {
                end.max(start + 1)
            }
            // Each one inside a first run that is too short is shorter still.
            (Some(Part::Run(_)), None) if skip == 0 && !GAPS => next_char(h, stop.max(start + 1)),
            _ => start + 1,
        };
        spent.fail(start, stop, next)?;
        Ok(Err(next))
    }

    /// Whether no match starts at the two-byte character that starts `h`.
    #[cold]
    #[inline(never)]
    fn starts_past(&self, h: &[u8]) -> bool {
        for part in &self.parts {
            match part {
                Part::Run(run) if run.wide && run.has_pair(h.first_chunk()) != Some(false) => break,
                Part::Run(run) if run.min > 0 => return true,
                Part::Run(_) => {}
                Part::Text(_) => break,
            }
        }
        false
    }

    /// The leftmost match in `h` that starts at `spent.from` or later, `$` the end of `h`. `mark`
    /// gets its start as part 0, and the end of each part.
    #[expect(
        clippy::inline_always,
        reason = "a call for each of the allowances costs every find 10 instructions"
    )]
    #[inline(always)]
    fn find<const GAPS: bool, const FREE: usize, const RATIO: usize>(
        &self,
        h: &[u8],
        spent: &mut Spent<FREE, RATIO>,
        mark: &mut impl FnMut(usize, usize),
    ) -> Result<Option<Match>, Engine> {
        let mut at = spent.from;
        match &self.seek {
            Seek::Start | Seek::End(_) => {
                unreachable!("invariant: `Chain::find_in` reads a chain fixed at an end")
            }
            Seek::Class { class, wide } => loop {
                let left = &h[at..];
                at += if *wide {
                    class.run_near(left)
                } else {
                    class.until(left)
                };
                if at == h.len() {
                    return Ok(None);
                }
                if *wide && !h[at].is_ascii() && self.starts_past(&h[at..]) {
                    at += 2;
                    continue;
                }
                match self.go_on::<GAPS, _, _>(h, at, (0, at), spent, mark)? {
                    Ok(found) => return Ok(Some(found)),
                    Err(next) => at = next,
                }
            },
            Seek::Text {
                needle,
                reach,
                after,
            } => {
                // Every start before it has failed.
                let mut floor = at;
                // The bytes of `reach.min` characters, as it reads none of three.
                let back = |at: usize| at.saturating_sub(reach.min.saturating_mul(2));
                while let Some(hit) = h.get(at..).and_then(|left| needle.find(left)) {
                    let hit = at + hit;
                    let mut start = match reach.read_back(&h[floor..hit]) {
                        Ok(len) => hit - len,
                        // A later start is past the hit before it or fewer than `reach.min` back.
                        Err(Stop::Wide) => {
                            return Err(spent.give_up(floor.max(back(at))));
                        }
                        // What is left is too short for any start, where each hit reads it again.
                        Err(Stop::Miss(_)) if h.len() - floor <= reach.min => return Ok(None),
                        Err(Stop::Miss(count)) => {
                            // Up to there the run is still too short.
                            at = hit + (reach.min - count);
                            spent.fail(hit, hit + count, floor.max(back(at)))?;
                            continue;
                        }
                    };
                    at = hit + 1;
                    if let &Some((skip, len)) = after {
                        mark(1, hit);
                        mark(skip, hit + len);
                        let next = (skip, hit + len);
                        if let Ok(found) = self.go_on::<GAPS, _, _>(h, start, next, spent, mark)? {
                            return Ok(Some(found));
                        }
                        continue;
                    }
                    // The next text reads this many again.
                    spent.cost += reach.min;
                    let last = hit - reach.min;
                    while start <= last {
                        match self.go_on::<GAPS, _, _>(h, start, (0, start), spent, mark)? {
                            Ok(found) => return Ok(Some(found)),
                            Err(next) => start = next,
                        }
                    }
                    floor = last + 1;
                }
                Ok(None)
            }
        }
    }

    /// [`Self::find`] for a chain fixed at an end too, or with `HELD` the match at `spent.from`.
    #[inline]
    fn read<const HELD: bool>(
        &self,
        h: &[u8],
        spent: &mut Spent<0, COST_RATIO>,
        mark: &mut impl FnMut(usize, usize),
    ) -> Result<Option<Match>, Engine> {
        let from = spent.from;
        let start = match &self.seek {
            Seek::Start if from > 0 => return Ok(None),
            Seek::Start => from,
            Seek::End(tail) => {
                let start = if HELD {
                    let len = tail.run.held_back(&h[from..]).ok_or(Stop::Wide);
                    len.and_then(|len| (from + len == h.len()).then_some(from).ok_or(Stop::Miss(0)))
                } else {
                    tail.find(h, from)
                };
                mark(self.parts.len() + 1, h.len());
                match start {
                    Ok(start) => start,
                    Err(Stop::Miss(_)) => return Ok(None),
                    Err(Stop::Wide) => return Err(Engine),
                }
            }
            _ if HELD => from,
            _ if self.gaps.is_empty() => return self.find::<false, _, _>(h, spent, mark),
            _ => return self.find::<true, _, _>(h, spent, mark),
        };
        mark(0, start);
        match self.walk_all(h, start, mark) {
            Ok(end) => Ok(Some(Match { start, end })),
            Err(Halt::Miss(_)) => Ok(None),
            Err(Halt::Engine) => Err(Engine),
        }
    }
}

/// A chain and the regex that answers where a walk can't.
#[derive(Debug)]
pub(super) struct Chain {
    links: Arc<Links>,
    info: GroupInfo,
    /// Not behind a pointer: with no cell in a [`Chain`], LLVM passes its fields in place of
    /// `self`, and `find_in` takes 5 more instructions a call.
    regex: LateRegex,
    /// The plan that answers `is_match`, where a shorter pattern is in the same haystacks.
    ask: Option<Arc<Plan>>,
}

impl Chain {
    pub(super) fn new(
        links: Links,
        info: GroupInfo,
        regex: LateRegex,
        ask: Option<Arc<Plan>>,
    ) -> Self {
        Self {
            links: Arc::new(links),
            info,
            regex,
            ask,
        }
    }

    /// A copy that goes on to `regex`.
    #[cfg(feature = "regex")]
    pub(super) fn with_regex(&self, regex: LateRegex) -> Self {
        Self {
            links: Arc::clone(&self.links),
            info: self.info.clone(),
            regex,
            ask: self.ask.clone(),
        }
    }

    /// The regex with a pool of caches of its own.
    #[cfg(any(test, feature = "regex"))]
    pub(super) fn own_regex(&self) -> CachedRegex {
        self.regex.with_own_pool()
    }

    pub(super) const fn group_info(&self) -> &GroupInfo {
        &self.info
    }

    /// Whether a scan back from the haystack's end starts the search.
    pub(super) fn has_tail(&self) -> bool {
        matches!(self.links.seek, Seek::End(_))
    }

    /// [`Tier::Regex`] where some text sends a search to the regex engine: one with a character
    /// past ASCII that a run may hold, or whose starts fail until the allowance runs out. A scan
    /// back from the end is [`Tier::Byte`] whatever its runs hold.
    pub(super) fn tier(&self) -> Tier {
        let Links { parts, seek, .. } = &*self.links;
        let min = |part: &Part| match part {
            Part::Text(_) => 1,
            Part::Run(run) => run.min,
        };
        let ascii = |part: &Part| !matches!(part, Part::Run(run) if run.wide);
        // Every start matches where the search's own part is the one that has to be there.
        let sure = || parts.iter().filter(|part| min(part) > 0).count() == 1;
        let settles = match seek {
            Seek::End(_) => return Tier::Byte,
            Seek::Start => true,
            Seek::Text { after, .. } => after.is_some() && sure(),
            Seek::Class { .. } => min(&parts[0]) == 1 && sure(),
        };
        if settles && parts.iter().all(ascii) {
            Tier::Byte
        } else {
            Tier::Regex
        }
    }

    /// See [`Links::is_one_way`].
    pub(super) fn one_way(&self) -> bool {
        self.links.is_one_way()
    }

    /// Whether a haystack has one match at most.
    pub(super) fn is_once(&self) -> bool {
        self.links.at_end || matches!(self.links.seek, Seek::Start)
    }

    /// Searches with the regex until it has bought the rung above its NFA.
    #[cfg(test)]
    pub(super) fn buy_rung(&self, hay: &[u8]) {
        while self.regex.is_nfa(hay) {
            self.by_regex(hay, 0, hay.len(), Anchored::No);
        }
    }

    /// Whether a search has needed the regex.
    #[cfg(test)]
    pub(super) fn has_regex(&self) -> bool {
        LazyLock::get(&self.regex).is_some()
    }

    /// `self` with a regex that finds nothing, so a search that reaches it
    /// shows as a missing match.
    #[cfg(test)]
    pub(super) fn with_failing_fallback(mut self) -> Self {
        let never = || CachedRegex::new(regex_automata::meta::Regex::new(r"\b\B").unwrap());
        self.regex = LazyLock::new(Box::new(never));
        self
    }

    /// Whether `hay` holds a match.
    #[expect(
        clippy::inline_always,
        reason = "a call for the one test before the search costs 8 instructions"
    )]
    #[inline(always)]
    pub(super) fn is_match(&self, hay: &[u8]) -> bool {
        let find = || self.find_in(hay, 0, hay.len()).is_some();
        let ask = self.ask.as_deref();
        ask.map_or_else(find, |plan| plan.is_match_asked(hay))
    }

    /// The leftmost match inside `hay[from..to]`, with `^` and `$` read against all of `hay`.
    ///
    /// Out of line: inlined into `Plan::find_other` it adds two instructions
    /// to every other plan's find.
    #[inline(never)]
    pub(super) fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        // Each callee takes the arguments in the order they came, so a call is a jump.
        if let Seek::End(tail) = &self.links.seek {
            return if to == hay.len() {
                self.find_back(hay, from, tail)
            } else {
                None
            };
        }
        let later = &self.links.later;
        if matches!(self.links.seek, Seek::Start) {
            return match later {
                _ if from > 0 => None,
                Later::Gaps(_) => self.find_first::<true>(hay, to),
                _ => self.find_first::<false>(hay, to),
            };
        }
        match later {
            Later::None => self.find_on::<false, FREE_COST, COST_RATIO>(hay, from, to),
            Later::Text(_) => self.find_on::<false, 0, COST_RATIO>(hay, from, to),
            Later::Gaps(None) => self.find_on::<true, FREE_COST, COST_RATIO>(hay, from, to),
            Later::Gaps(Some(_)) => self.find_on::<true, 0, COST_RATIO>(hay, from, to),
        }
    }

    #[inline(never)]
    fn find_back(&self, hay: &[u8], from: usize, tail: &Tail) -> Option<Match> {
        if from >= hay.len() {
            return None;
        }
        match tail.find(hay, from) {
            Ok(start) => Some(Match::over(start..hay.len())),
            Err(Stop::Miss(_)) => None,
            Err(Stop::Wide) => self.by_regex(hay, from, hay.len(), Anchored::No),
        }
    }

    /// The match of a chain that starts with `^`, in `hay[..to]`. Apart from [`Self::find_on`],
    /// whose larger frame costs each call up to 70 instructions.
    #[inline(never)]
    fn find_first<const GAPS: bool>(&self, hay: &[u8], to: usize) -> Option<Match> {
        if to == 0 || (self.links.at_end && to < hay.len()) {
            return None;
        }
        match self.links.walk::<GAPS>(&hay[..to], 0, 0, &mut |_, _| {}) {
            Ok(end) => Some(Match { start: 0, end }),
            Err(Halt::Miss(_)) => None,
            Err(Halt::Engine) => self.by_regex(hay, 0, to, Anchored::No),
        }
    }

    #[inline(never)]
    fn find_on<const GAPS: bool, const FREE: usize, const RATIO: usize>(
        &self,
        hay: &[u8],
        from: usize,
        to: usize,
    ) -> Option<Match> {
        if from >= to {
            return None;
        }
        let mut spent = Spent::<FREE, RATIO>::new(from);
        let h = &hay[..to];
        let found = self.links.find::<GAPS, _, _>(h, &mut spent, &mut |_, _| {});
        found.unwrap_or_else(|Engine| self.hand_over::<FREE, RATIO>(hay, spent.next, to))
    }

    /// The answer for `hay[from..to]` once the walk gives up. It goes on with [`FREE_COST`] where a
    /// later text is there, then with [`NFA_RATIO`] while the regex is an NFA.
    #[cold]
    #[inline(never)]
    fn hand_over<const FREE: usize, const RATIO: usize>(
        &self,
        hay: &[u8],
        from: usize,
        to: usize,
    ) -> Option<Match> {
        if FREE == 0 {
            if let Later::Text(later) | Later::Gaps(Some(later)) = &self.links.later {
                later.find(&hay[from..to])?;
            }
            return self.search_on::<RATIO>(hay, from, to);
        }
        if RATIO < NFA_RATIO && self.regex.is_nfa(&hay[from..to]) {
            return self.search_on::<NFA_RATIO>(hay, from, to);
        }
        self.by_regex(hay, from, to, Anchored::No)
    }

    fn search_on<const RATIO: usize>(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        if self.links.gaps.is_empty() {
            self.find_on::<false, FREE_COST, RATIO>(hay, from, to)
        } else {
            self.find_on::<true, FREE_COST, RATIO>(hay, from, to)
        }
    }

    /// The match that starts at `from`.
    #[inline]
    pub(super) fn find_held(&self, hay: &[u8], from: usize) -> Option<Match> {
        let found = self
            .links
            .read::<true>(hay, &mut Spent::new(from), &mut |_, _| {});
        found.unwrap_or_else(|Engine| self.by_regex(hay, from, hay.len(), Anchored::Yes))
    }

    /// Write the groups of the match from `from`, or at it with `HELD`, into `spans`, group 0
    /// first, and say whether there is one.
    #[inline]
    pub(super) fn find_spans<const HELD: bool>(
        &self,
        hay: &[u8],
        from: usize,
        spans: &mut [Option<Match>],
    ) -> bool {
        let mut ends = [0; PART_CAP + 1];
        let mut spent = Spent::new(from);
        let mark = &mut |part, end| ends[part] = end;
        match self.links.read::<HELD>(hay, &mut spent, mark) {
            Ok(Some(m)) => {
                spans.fill(None);
                for (span, m) in spans.iter_mut().zip(self.spans(m, &ends)) {
                    *span = m;
                }
                true
            }
            Ok(None) => false,
            Err(Engine) if HELD || self.is_once() => {
                let anchored = if HELD { Anchored::Yes } else { Anchored::No };
                let input = Input::new(hay).span(from..hay.len()).anchored(anchored);
                read_spans(&self.regex, &input, spans)
            }
            Err(Engine) => {
                let found = self.hand_over::<0, COST_RATIO>(hay, spent.next, hay.len());
                found.is_some_and(|m| self.find_spans::<true>(hay, m.start, spans))
            }
        }
    }

    /// The regex's answer for `hay[from..to]`, whose bytes count before the search, so a long
    /// text buys the lazy DFA first.
    #[cold]
    #[inline(never)]
    fn by_regex(&self, hay: &[u8], from: usize, to: usize, anchored: Anchored) -> Option<Match> {
        let input = Input::new(hay).span(from..to).anchored(anchored);
        self.regex
            .engine(&hay[from..to])
            .with(|regex, cache| regex.search_with(cache, &input))
            .map(|m| Match::over(m.range()))
    }

    /// The groups of the match at `m`, in `slots`.
    pub(super) fn read_groups(&self, hay: &[u8], m: Match, slots: &mut Slots) {
        if self.links.groups.is_empty() {
            return set_whole(m, self.group_info(), slots);
        }
        let mut ends = [m.start; PART_CAP + 1];
        // The tail, where there is one, is the part after the last read.
        if let Some(end) = ends.get_mut(self.links.parts.len() + 1) {
            *end = m.end;
        }
        let mark = &mut |part, end| ends[part] = end;
        if self.links.walk_all(&hay[..m.end], m.start, mark).is_err() {
            let input = Input::new(hay).span(m.start..m.end).anchored(Anchored::Yes);
            return self.regex.search_captures(&input, slots);
        }
        slots.set_pattern(Some(PatternID::ZERO));
        let slots = slots.slots_mut();
        slots.fill(None);
        let spans = self.spans(m, &ends);
        for (slot, m) in slots.as_chunks_mut::<2>().0.iter_mut().zip(spans) {
            if let Some(m) = m {
                *slot = [NonMaxUsize::new(m.start), NonMaxUsize::new(m.end)];
            }
        }
    }

    /// The groups of the match at `m`, itself first, by the places its parts end.
    fn spans(&self, m: Match, ends: &[usize; PART_CAP + 1]) -> impl Iterator<Item = Option<Match>> {
        let groups = self
            .links
            .groups
            .iter()
            .map(|group| group.map(|(open, close)| Match::over(ends[open]..ends[close])));
        std::iter::once(Some(m)).chain(groups)
    }
}
