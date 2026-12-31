// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/plan.rs
// Purpose:   Lower a grok pattern to native steps that give the regex's answer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A pattern of literals, native fields, character-class runs and choices
//! runs on the field scanners instead of the regex, when the steps can be
//! shown to give the regex's answer.
//!
//! A run of one class, `%{DATA}` or `%{NOTSPACE}`, tries its ends in the
//! regex's order, longest first or shortest first when lazy, and a choice its
//! branches in order, so each retry the regex would make is made here too,
//! under a work budget. Any other field's match is a run of bytes from its
//! alphabet. When no byte of that alphabet can start what follows, what
//! follows can only start where the run ends, so a field whose own answer ends
//! there has the only end the regex could use. Where that isn't so, the record
//! goes to the regex.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::ops::{ControlFlow, Range};
use std::sync::{LazyLock, OnceLock};

use memchr::memmem;

use regex_syntax::hir::{Class, ClassUnicode, Hir, HirKind, LookSet};

use super::budget::Budget;
use super::ends::{self, End, Ends};
use super::spec::MAX_PASSES;
use super::{Library, MAX_DEPTH};
use crate::sub::grok::field::{Edge, FIELDS, Field, Scan, char_at, every};
use crate::sub::grok::kernel::ByteClass;

/// A set of characters.
type Set = ClassUnicode;

/// A set the steps test characters against, its ASCII members a bit each.
#[derive(Debug)]
struct Chars {
    ascii: u128,
    /// The ASCII members again, as the tables a vector run reads.
    class: ByteClass,
    /// Every character but a newline, so a run ends at the next newline.
    line: bool,
    set: Set,
}

impl Chars {
    fn new(set: Set) -> Self {
        let mut ascii = 0_u128;
        for r in set.ranges() {
            for c in u32::from(r.start())..=u32::from(r.end()).min(0x7F) {
                ascii |= 1 << c;
            }
        }
        let line = set == all_but_newline();
        Self {
            ascii,
            class: ByteClass::new(ascii),
            line,
            set,
        }
    }

    fn has(&self, c: char) -> bool {
        if c.is_ascii() {
            self.ascii >> u32::from(c) & 1 == 1
        } else {
            contains(&self.set, c)
        }
    }

    /// Bytes at the start of `h` that are characters in the set. `h` is
    /// valid UTF-8.
    fn run(&self, h: &[u8]) -> usize {
        if self.line {
            return memchr::memchr(b'\n', h).unwrap_or(h.len());
        }
        let mut at = 0;
        loop {
            at += self.class.run(h.get(at..).unwrap_or_default());
            // The run stops at a byte past ASCII as well as at a non-member.
            match char_at(h, at) {
                Some((c, w)) if !c.is_ascii() && contains(&self.set, c) => at += w,
                _ => return at,
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Runs of the steps this thread made at a place the regex located.
    pub(super) static LOCATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The definition `%{DATA}` has: a lazy run that never crosses a newline.
const DATA: &str = ".*?";

/// What a step run or an end tried costs the budget, where a byte scanned
/// costs 1: either does about the work of scanning this many bytes.
pub(super) const STEP: usize = 16;

/// What a line the regex located may spend before the record goes to the
/// regex: units for each of its bytes, and steps for each step a hit runs.
const WORK_PER_BYTE: usize = 64;
const WORK_PER_STEP: usize = 4;

/// What a first try may spend, made before the regex has said the line
/// matches: units for each byte, steps for each step a hit runs, and steps
/// to spare. A miss that backtracks stops here and the DFA rejects it.
const FIRST_PER_BYTE: usize = 2;
const FIRST_PER_STEP: usize = 2;
const FIRST_SPARE: usize = 16;

/// What a first try may spend on a line `len` bytes long, from `size` ops,
/// for the steps and for compiled code alike.
pub(super) const fn fuel(len: usize, size: usize) -> usize {
    len.saturating_mul(FIRST_PER_BYTE) + (size * FIRST_PER_STEP + FIRST_SPARE) * STEP
}

/// What the steps may spend on a located line `len` bytes long, from `size` ops.
pub(super) const fn located(len: usize, size: usize) -> usize {
    len.saturating_add(1)
        .saturating_mul(WORK_PER_BYTE)
        .saturating_add(size * WORK_PER_STEP * STEP)
}

/// Whether every match of `hir` starts at the line's start.
pub(super) fn starts_at_start(hir: &Hir) -> bool {
    let first = hir.properties().look_set_prefix();
    first.contains(regex_syntax::hir::Look::Start)
}

/// The most steps of one plan that add to a budget.
const SIZE_CAP: usize = 256;

/// How deep groups and definitions may nest together: regex-syntax's own
/// nest limit, so a pattern the regex would refuse never reaches the steps.
const NEST_LIMIT: usize = 250;

/// The most references one pattern may expand. A library whose definitions
/// each use the one before twice doubles at every level, and lowering runs
/// before the regex's size limit can refuse it.
pub(super) const MAX_REFERENCES: usize = 8192;

/// The longest run an unanchored pattern may start with when it can't skip
/// starts: each start rescans this much.
const MAX_LEADING_RUN: usize = 16;

/// A field that can end where what follows starts, settled per record: the
/// regex's ends for it, and where what follows can start.
#[derive(Debug)]
struct Ambiguous {
    ends: &'static Ends,
    follow: Chars,
    eoi: bool,
    /// What follows may also match nothing, so every end is viable.
    open: bool,
    /// No input gives the field two ends where what follows can start, so
    /// the field's scanner end is the one when what follows admits it.
    /// Proved only where the field's table is built with the pattern.
    unique: bool,
    /// [`Ends::plain`] without what follows can start with.
    gap: ByteClass,
}

impl Ambiguous {
    /// Whether what follows the field can start at `p`.
    fn viable(&self, h: &[u8], p: usize) -> bool {
        self.open || char_at(h, p).map_or(self.eoi, |(c, _)| self.follow.has(c))
    }

    /// The field's one end from `at` where no walk is needed, `None` where one is. Kept out of
    /// the step loop, which every other step runs through.
    #[inline(never)]
    fn end(&self, field: &Field, h: &[u8], at: usize, budget: &mut usize) -> Option<End> {
        let viable = |p: usize| self.viable(h, p);
        if let Some(end) = self.ends.sole(h, at, budget, viable) {
            return Some(end);
        }
        let known = if self.unique {
            match (field.scan)(h, at) {
                Scan::Match(end) => end,
                _ => return None,
            }
        } else if self.open {
            return None;
        } else {
            match self.lone_end(field, h, at, budget) {
                End::At(end) => end,
                End::Unsure => return None,
                end => return Some(end),
            }
        };
        Some(self.ends.only(h, at, budget, Some(known), viable))
    }

    /// The field's one end from `at`, of all its regex has.
    fn walked(&self, h: &[u8], at: usize, budget: &mut usize) -> End {
        self.ends.only(h, at, budget, None, |p| self.viable(h, p))
    }

    /// The field's end from `at` where its characters and its scanner can say.
    fn lone_end(&self, field: &Field, h: &[u8], at: usize, budget: &mut usize) -> End {
        let follow = (self.follow.ascii, self.eoi);
        let gap = |h: &[u8]| self.gap.run(h);
        match self.ends.lone_place(h, at, follow, gap, budget) {
            End::At(place) => match (field.scan)(h, at) {
                Scan::Match(end) if end == place => End::At(end),
                Scan::NoMatch => End::Nowhere,
                _ => End::Unsure,
            },
            place => place,
        }
    }
}

/// A zero-width check at a point in the input.
#[derive(Debug, Clone, Copy)]
enum Look {
    /// `\b`: one side a word character, the other not.
    Word,
    /// `^`, at the start of the input.
    Start,
    /// `^` under Oniguruma: the start of a line.
    StartLine,
    /// `$` under Oniguruma: before a newline or at the end.
    EndLine,
    /// An [`Edge`]'s lookaround, in a field regex read as steps.
    Edge(Edge),
}

#[derive(Debug)]
enum Step {
    Literal(Vec<u8>),
    Look(Look),
    /// A field the regex gives one answer for, given what follows.
    Field {
        field: &'static Field,
        capture: Option<usize>,
        alphabet: Box<Chars>,
        /// What follows may match nothing, so any end will do.
        rest_nullable: bool,
        /// What follows is the end of the input.
        then_end: bool,
        /// Set when the field's characters overlap what follows.
        ambiguous: Option<Box<Ambiguous>>,
        /// Read as an atomic group: it keeps the end its scan found.
        atomic: bool,
        /// A developer's, so its scan's end is checked before it's used.
        custom: bool,
    },
    /// One class, repeated: every end the regex could try.
    Run {
        capture: Option<usize>,
        class: Box<Chars>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
        /// PCRE's `x*+`: it never gives a character back.
        possessive: bool,
        /// Characters what follows can start with.
        next: Box<Chars>,
        /// ASCII bytes of the class that what follows can't start with: an
        /// unbounded run steps over them without trying an end. `None` for a
        /// bounded run, and while what follows may match nothing.
        skip: Option<Box<ByteClass>>,
        /// What follows may match nothing.
        next_nullable: bool,
        /// What follows can match once the input has ended.
        next_eoi: bool,
    },
    /// Branches in the regex's order. An optional group has an empty last one.
    Choice(Vec<Vec<Self>>),
    /// A group or reference repeated `min` to `max` times, the most first
    /// unless lazy.
    Loop {
        body: Vec<Self>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
        /// Greedy, and what follows can't start where a pass starts, so a
        /// shorter count never lets the rest match.
        held: bool,
        /// Held, and a pass has one end, so passes run one after another.
        straight: bool,
        /// Each pass writes its captures, for a caller that keeps the last.
        recaptures: bool,
    },
    /// Where capture `n` starts and ends, around a name with no native scanner.
    Open(usize),
    Close(usize),
    End,
    /// Oniguruma's final `$`: one optional line terminator, then the end of
    /// a line.
    LineEnd,
}

/// A lowered pattern. Parsing runs it from the regex's leftmost start, so
/// only the tests' every-start scan reads `lead`.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the every-start scan is test-only")
)]
pub(super) struct Plan {
    anchored: bool,
    /// `^` matches after every newline too, as Oniguruma reads it.
    lines: bool,
    /// The class of an unbounded run the pattern starts with. A start just
    /// after one of its characters reaches no end the run's own start
    /// can't, so the leftmost match never starts there.
    lead: Option<Set>,
    /// What a match can start with, and whether one can start at the line's
    /// end, for a pattern whose steps look all along the line.
    starts: Option<(Chars, bool)>,
    steps: Vec<Step>,
    /// A class in the steps reads as Rust reads it, where Oniguruma's `\d`,
    /// `\w` and `\s` are ASCII and its POSIX brackets are Unicode, so the steps
    /// answer for an ASCII line alone.
    ascii_lines: bool,
    /// Steps a hit runs, up to [`SIZE_CAP`], which sizes the budgets.
    size: usize,
    /// Group-start slots a run needs: one per capture when the pattern has a
    /// group step, else none.
    slots: usize,
}

/// What a first try made of a line.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum First {
    /// The regex's answer, as [`Outcome::Matched`].
    Matched,
    /// No match starts at the input's start, as [`Outcome::NoMatch`].
    Missed,
    /// The steps can't say: the regex decides.
    Open,
    /// The budget ran out.
    Spent,
}

impl First {
    /// What `outcome` is on a budget that was `spent` or not.
    const fn of(outcome: &Outcome, spent: bool) -> Self {
        match (outcome, spent) {
            (Outcome::Matched, _) => Self::Matched,
            (_, true) => Self::Spent,
            (Outcome::NoMatch, _) => Self::Missed,
            (Outcome::Unsure, _) => Self::Open,
        }
    }
}

/// A run from where the regex located a match.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Located {
    pub(super) outcome: Outcome,
    /// The run started at the input's start and a first try's budget covers it.
    pub(super) first_fits: bool,
}

/// What a plan's hit runs, counted by kind.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Terms {
    /// Steps of any kind.
    pub(super) steps: usize,
    /// The field scanners, by name, once per run.
    pub(super) fields: Vec<&'static str>,
    /// Fields whose end the regex settles from what follows.
    pub(super) settled: usize,
    /// The last step that can take any length, which on most lines takes
    /// the bytes that make one line longer than another.
    pub(super) tail: Option<Tail>,
}

/// How the last open-ended step reads its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tail {
    /// `memchr` to the line's end.
    Line,
    /// A class, byte by byte.
    Class,
    /// A field scanner.
    Field(&'static str),
}

/// Each step a hit runs and how often, a choice's first branch and a loop's
/// fewest passes, until `each` breaks.
fn on_a_hit(
    steps: &[Step],
    times: usize,
    each: &mut impl FnMut(&Step, usize) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for step in steps {
        each(step, times)?;
        match step {
            Step::Choice(branches) => {
                on_a_hit(branches.first().map_or(&[], Vec::as_slice), times, each)?;
            }
            Step::Loop { body, min, .. } => {
                on_a_hit(body, times.saturating_mul(*min), each)?;
            }
            _ => {}
        }
    }
    ControlFlow::Continue(())
}

/// What the native steps made of an input.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The regex's answer: these captures, by capture index.
    Matched,
    /// The regex can't match either.
    NoMatch,
    /// Only the regex can say.
    Unsure,
}

struct Lowerer<'l> {
    library: &'l Library,
    captures: usize,
    stack: Vec<String>,
    dialect: super::Dialect,
    /// Case is folded, as under `(?i)`.
    fold: bool,
    /// `.` matches a newline, as under Rust's `(?s)` or Oniguruma's `(?m)`.
    dotall: bool,
    /// A class or field read has a reading Oniguruma's differs from.
    by_dialect: bool,
    /// The names read as atomic groups: [`super::ATOMIC`], or none.
    atomic: &'static [&'static str],
    exact: super::Exact,
    /// Groups and definitions open now, up to [`NEST_LIMIT`].
    nest: usize,
    /// References expanded so far, up to [`MAX_REFERENCES`].
    references: usize,
    /// Definition text lowered so far, up to [`super::MAX_EXPANDED`].
    bytes: usize,
}

impl Plan {
    /// Lower `pattern` over `span` for code generated ahead, or say what kept
    /// it on the regex.
    pub(super) fn lower(
        pattern: &str,
        library: &Library,
        dialect: super::Dialect,
        span: super::Span,
    ) -> Result<Self, &'static str> {
        let reads = super::Reads::default();
        Self::lower_with(pattern, library, dialect, span, reads, Ends::force_table)
    }

    /// [`Plan::lower`] as `reads` says, with `tables` run on each field whose
    /// end is settled per record.
    pub(super) fn lower_with(
        pattern: &str,
        library: &Library,
        dialect: super::Dialect,
        span: super::Span,
        reads: super::Reads,
        tables: fn(&Ends),
    ) -> Result<Self, &'static str> {
        let onig = dialect == super::Dialect::Oniguruma;
        let whole = span == super::Span::Whole;
        let pattern = &*super::as_rust(pattern, dialect, super::Possessive::Kept);
        let mut l = Lowerer {
            library,
            captures: 0,
            stack: Vec::new(),
            dialect,
            fold: false,
            dotall: whole,
            by_dialect: false,
            atomic: if reads.atomic { &super::ATOMIC } else { &[] },
            exact: reads.exact,
            nest: 0,
            references: 0,
            bytes: 0,
        };
        l.charge(pattern.len(), 0)?;
        let (pattern, fold) = fold_prefix(pattern);
        l.fold = fold;
        // A whole-line pattern keeps its own `^` and `$` as steps: the line's
        // ends are the anchors.
        let (body, anchored, end) = if whole {
            (pattern, true, true)
        } else {
            let (body, anchored) = pattern
                .strip_prefix('^')
                .filter(|_| reads.exact != super::Exact::LineStarts)
                .map_or((pattern, false), |rest| (rest, true));
            // After an odd run of backslashes the `$` is the character.
            let slashes = |s: &str| s.len() - s.trim_end_matches('\\').len();
            match body.strip_suffix('$') {
                Some(rest) if slashes(rest).is_multiple_of(2) => (rest, anchored, true),
                _ => (body, anchored, false),
            }
        };
        let (mut branches, rest) = l.alternation(body)?;
        if !rest.is_empty() {
            return Err("an unbalanced parenthesis");
        }
        if !whole && (anchored || end) && branches.len() > 1 {
            return Err("an anchor beside a top-level alternation");
        }
        let mut steps = if branches.len() == 1 {
            branches.pop().unwrap_or_default()
        } else {
            vec![Step::Choice(branches)]
        };
        if end {
            steps.push(if onig && !whole {
                Step::LineEnd
            } else {
                Step::End
            });
        }
        if steps.is_empty() {
            return Err("an empty pattern");
        }
        let lead = match steps.iter().find(|s| !matches!(s, Step::Open(_))) {
            Some(Step::Run {
                class, max: None, ..
            }) if !anchored => Some(class.set.clone()),
            _ => None,
        };
        // Tried from every start, any other long leading run rescans the
        // line each time: the regex is the faster engine there. A leading
        // `^` lets only line starts through, so nothing rescans.
        let starts_at_line = matches!(
            steps.iter().find(|s| !matches!(s, Step::Open(_))),
            Some(Step::Look(Look::Start | Look::StartLine))
        );
        let first = steps
            .iter()
            .find(|s| !matches!(s, Step::Open(_) | Step::Look(_)));
        let long = |max: &Option<usize>| max.is_none_or(|m| m > MAX_LEADING_RUN);
        if !anchored
            && !starts_at_line
            && lead.is_none()
            && matches!(first, Some(Step::Run { max, .. }) if long(max))
        {
            return Err("an unanchored pattern that starts with a run");
        }
        let mut work = Budget::new(MAX_CHECK_STEPS);
        let track = reads_atomic(&steps);
        let f = check(
            &mut steps,
            &Follow::nothing(track),
            &mut work,
            track,
            tables,
        )?;
        let looks = reads.exact != super::Exact::No && !anchored && !f.nullable;
        // Only a group step reads a slot, so a pattern without one needs none.
        let slots = if opens(&steps) { l.captures } else { 0 };
        let mut size = 0;
        let _ = on_a_hit(&steps, 1, &mut |_, times| {
            size = times.saturating_add(size).min(SIZE_CAP);
            if size == SIZE_CAP {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        Ok(Self {
            anchored,
            lines: onig && !whole,
            lead,
            starts: looks.then(|| (Chars::new(f.first), f.eoi)),
            steps,
            ascii_lines: onig && l.by_dialect,
            size,
            slots,
        })
    }

    /// The place in a list of a pattern that didn't lower, parsed as `hir`.
    pub(super) fn on_regex(hir: Option<&Hir>) -> Self {
        Self {
            anchored: hir.is_some_and(starts_at_start),
            lines: false,
            lead: None,
            starts: None,
            steps: Vec::new(),
            ascii_lines: false,
            size: 0,
            slots: 0,
        }
    }

    /// `true` for a pattern that didn't lower: the steps answer for no line.
    pub(super) const fn regex_only(&self) -> bool {
        self.steps.is_empty()
    }

    /// `true` when the steps answer for an ASCII line alone.
    pub(super) const fn ascii_lines(&self) -> bool {
        self.ascii_lines
    }

    /// `true` when a match can only start at the input's start.
    pub(super) const fn starts_at_zero(&self) -> bool {
        self.anchored && !self.lines
    }

    /// What a hit runs, for pricing it: the first branch of each choice and
    /// each loop's minimum.
    pub(super) fn terms(&self) -> Terms {
        let mut t = Terms::default();
        let _ = on_a_hit(&self.steps, 1, &mut |step, times| {
            t.steps = t.steps.saturating_add(times);
            match step {
                Step::Field {
                    field, ambiguous, ..
                } => {
                    t.fields.extend(std::iter::repeat_n(field.name, times));
                    t.settled += times * usize::from(ambiguous.is_some());
                    t.tail = Some(Tail::Field(field.name));
                }
                Step::Run {
                    class, max: None, ..
                } => t.tail = Some(if class.line { Tail::Line } else { Tail::Class }),
                _ => {}
            }
            ControlFlow::Continue(())
        });
        t
    }

    /// Run on `h`, valid UTF-8, from `at` only, filling `caps` with each
    /// capture's range on a match. `at` is the input's start, or the leftmost
    /// start the regex found.
    pub(super) fn run_at(
        &self,
        h: &[u8],
        at: usize,
        caps: &mut Vec<(usize, Range<usize>)>,
    ) -> Located {
        #[cfg(test)]
        LOCATED.set(LOCATED.get() + 1);
        let budget = self.located(h);
        let opens = &mut super::scratch::opens(self.slots);
        let (outcome, left, _) = self.run_within(h, at, (caps, opens), budget);
        Located {
            outcome,
            first_fits: at == 0 && budget - left <= self.first(h),
        }
    }

    /// The steps from the input's start on a small budget, for a line the
    /// regex hasn't seen.
    pub(super) fn first_try(&self, h: &[u8], caps: &mut Vec<(usize, Range<usize>)>) -> First {
        let opens = &mut super::scratch::opens(self.slots);
        let (outcome, _, spent) = self.run_within(h, 0, (caps, opens), self.first(h));
        First::of(&outcome, spent)
    }

    /// [`Plan::first_try`] from `at`, spending from `budget`, with `opens` kept
    /// from one try of a record to the next.
    pub(super) fn try_at(
        &self,
        h: &[u8],
        at: usize,
        (caps, opens): (&mut Vec<(usize, Range<usize>)>, &mut Vec<usize>),
        budget: &mut usize,
    ) -> First {
        if opens.len() < self.slots {
            opens.resize(self.slots, 0);
        }
        let (outcome, left, spent) = self.run_within(h, at, (caps, opens), *budget);
        *budget = left;
        First::of(&outcome, spent)
    }

    /// The leftmost match in `h`, valid UTF-8, or [`First::Open`] where the
    /// steps don't look for one. Every place shares one budget, so the look
    /// takes time in the line's length.
    pub(super) fn search(&self, h: &[u8], caps: &mut Vec<(usize, Range<usize>)>) -> First {
        let Some((first, at_end)) = &self.starts else {
            return First::Open;
        };
        let opens = &mut super::scratch::opens(self.slots);
        let mut budget = self.located(h);
        // A long literal that leads is found, not tried at every place.
        let lead = self.steps.iter().find(|s| !matches!(s, Step::Open(_)));
        let long = match lead {
            Some(Step::Literal(l)) if l.len() > STEP => Some(memmem::Finder::new(l)),
            _ => None,
        };
        let mut next = 0;
        for at in 0..=h.len() {
            if at < next {
                continue;
            }
            if let Some(long) = &long {
                let Some(n) = long.find(&h[at..]) else {
                    return First::Missed;
                };
                next = at + n;
                if n > 0 {
                    continue;
                }
            }
            // No character starts at a continuation byte.
            if h.get(at).is_some_and(|b| b & 0xC0 == 0x80)
                || !char_at(h, at).map_or(*at_end, |(c, _)| first.has(c))
            {
                continue;
            }
            match self.try_at(h, at, (&mut *caps, &mut *opens), &mut budget) {
                First::Missed => {}
                found => return found,
            }
        }
        First::Missed
    }

    /// Whether the pattern's own `^` lets a match start at `at`.
    pub(super) const fn starts_at(&self, h: &[u8], at: usize) -> bool {
        !self.anchored || at == 0 || self.lines && h[at - 1] == b'\n'
    }

    /// Steps a hit runs, as the budgets count them.
    pub(super) const fn size(&self) -> usize {
        self.size
    }

    /// The budget for a line the regex located.
    const fn located(&self, h: &[u8]) -> usize {
        located(h.len(), self.size)
    }

    /// The budget for a first try.
    pub(super) const fn first(&self, h: &[u8]) -> usize {
        fuel(h.len(), self.size)
    }

    /// What the steps spend on `h` from its start with no budget to stop
    /// them, what they found, and the budget a first try gets.
    #[cfg(test)]
    pub(super) fn first_try_units(&self, h: &[u8]) -> (Outcome, usize, usize) {
        let whole = 1 << 40;
        let opens = &mut super::scratch::opens(self.slots);
        let (outcome, left, _) = self.run_within(h, 0, (&mut Vec::new(), opens), whole);
        (outcome, whole - left, self.first(h))
    }

    /// The outcome, what is left of `budget`, and whether it ran out.
    fn run_within(
        &self,
        h: &[u8],
        at: usize,
        (caps, opens): (&mut Vec<(usize, Range<usize>)>, &mut Vec<usize>),
        budget: usize,
    ) -> (Outcome, usize, bool) {
        let mut ctx = Ctx {
            h,
            caps,
            opens,
            budget,
            spent: false,
            passes: 0,
            pass_end: 0,
            straight: false,
            depth: 0,
        };
        ctx.caps.clear();
        let outcome = seq(&self.steps, None, at, &mut ctx);
        if outcome == Outcome::Matched {
            in_order(ctx.caps);
        }
        (outcome, ctx.budget, ctx.spent)
    }

    /// Run on `h` from every start, filling `caps` with each capture's range
    /// on a match: the native steps' own answer, which the tests hold to the
    /// regex's.
    #[cfg(test)]
    pub(super) fn run(&self, h: &[u8], caps: &mut Vec<(usize, Range<usize>)>) -> Outcome {
        self.run_budget(h, caps, self.located(h)).0
    }

    /// What [`Self::run`] spends on `h`: the outcome, the units spent, and
    /// the located budget it had.
    #[cfg(test)]
    pub(super) fn run_units(&self, h: &[u8]) -> (Outcome, usize, usize) {
        let budget = self.located(h);
        let (outcome, left) = self.run_budget(h, &mut Vec::new(), budget);
        (outcome, budget - left, budget)
    }

    /// [`Self::run`] on `budget`, returning what is left of it.
    #[cfg(test)]
    fn run_budget(
        &self,
        h: &[u8],
        caps: &mut Vec<(usize, Range<usize>)>,
        budget: usize,
    ) -> (Outcome, usize) {
        let mut ctx = Ctx {
            h,
            caps,
            opens: &mut super::scratch::opens(self.slots),
            budget,
            spent: false,
            passes: 0,
            pass_end: 0,
            straight: false,
            depth: 0,
        };
        let last = if self.anchored { 0 } else { h.len() };
        let line_starts = (self.anchored && self.lines)
            .then(|| {
                h.iter()
                    .enumerate()
                    .filter(|&(_, &b)| b == b'\n')
                    .map(|(i, _)| i + 1)
            })
            .into_iter()
            .flatten();
        for at in (0..=last).chain(line_starts) {
            if let Some(lead) = &self.lead
                && char_before(h, at).is_some_and(|(c, _)| contains(lead, c))
            {
                continue;
            }
            ctx.caps.clear();
            match seq(&self.steps, None, at, &mut ctx) {
                Outcome::NoMatch => {}
                Outcome::Matched => {
                    in_order(ctx.caps);
                    return (Outcome::Matched, ctx.budget);
                }
                Outcome::Unsure => return (Outcome::Unsure, ctx.budget),
            }
        }
        (Outcome::NoMatch, ctx.budget)
    }
}

impl Lowerer<'_> {
    const fn onig(&self) -> bool {
        matches!(self.dialect, super::Dialect::Oniguruma)
    }

    /// A `+` after the quantifier at the start of `rest` makes it possessive:
    /// in a PCRE pattern's own text, a definition being Rust's, and under
    /// Oniguruma after any but a count.
    fn possessive(&self, rest: &str) -> bool {
        match self.dialect {
            super::Dialect::Pcre => self.stack.is_empty(),
            super::Dialect::Oniguruma => !rest.starts_with('{'),
            _ => false,
        }
    }

    /// `f` one level deeper, or why the nesting is past [`NEST_LIMIT`]. The
    /// limit is checked before `f` descends, so a pattern of unclosed groups
    /// never reaches the bottom of the stack.
    fn nested<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        if self.nest == NEST_LIMIT {
            return Err("groups nested too deep");
        }
        self.nest += 1;
        let out = f(self);
        self.nest -= 1;
        out
    }

    /// Branches separated by `|`, up to an unmatched `)` or the end.
    fn alternation<'t>(
        &mut self,
        mut text: &'t str,
    ) -> Result<(Vec<Vec<Step>>, &'t str), &'static str> {
        let mut branches = Vec::new();
        loop {
            let (steps, rest) = self.sequence(text)?;
            branches.push(steps);
            match rest.strip_prefix('|') {
                Some(after) => text = after,
                None => return Ok((branches, rest)),
            }
        }
    }

    /// `(?:...)`, `(...)`, `(?<name>...)` or a flag group at the start of
    /// `rest`, with any quantifier after it. An unnamed group writes no field
    /// on either path, and a named one captures as expand numbers it.
    fn group<'t>(&mut self, rest: &'t str) -> Result<Option<(Vec<Step>, &'t str)>, &'static str> {
        let opened = if let Some(after) = rest.strip_prefix("(?:") {
            (None, after, None)
        } else if let Some(after) = rest.strip_prefix("(?i:") {
            (None, after, Some(Flag::Fold))
        } else if let Some(after) = rest.strip_prefix("(?s:").filter(|_| !self.onig()) {
            (None, after, Some(Flag::Dotall))
        } else if let Some((_, after)) = super::named_group(rest, self.onig(), self.exact) {
            self.captures += 1;
            (Some(self.captures - 1), after, None)
        } else if rest.starts_with('(') && !rest.starts_with("(?") {
            (None, &rest[1..], None)
        } else {
            return Ok(None);
        };
        let (capture, after, flag) = opened;
        let outer = (self.fold, self.dotall);
        self.fold |= flag == Some(Flag::Fold);
        self.dotall |= flag == Some(Flag::Dotall);
        let lowered = self.nested(|l| l.alternation(after));
        (self.fold, self.dotall) = outer;
        let (mut branches, tail) = lowered?;
        if let Some(c) = capture {
            let inner = if branches.len() == 1 {
                branches.pop().unwrap_or_default()
            } else {
                vec![Step::Choice(branches)]
            };
            let mut wrapped = vec![Step::Open(c)];
            wrapped.extend(inner);
            wrapped.push(Step::Close(c));
            branches = vec![wrapped];
        }
        let tail = tail.strip_prefix(')').ok_or("an unclosed group")?;
        let group = if branches.len() == 1 {
            branches.pop().unwrap_or_default()
        } else {
            vec![Step::Choice(branches)]
        };
        repeated(group, tail, self.exact != super::Exact::No).map(Some)
    }

    /// Steps up to `|`, an unmatched `)`, or the end.
    fn sequence<'t>(&mut self, mut rest: &'t str) -> Result<(Vec<Step>, &'t str), &'static str> {
        let mut steps = Vec::new();
        let mut literal = Vec::new();
        // A flag holds to the end of its group, later branches included.
        let mut fold_from = self.fold.then_some(0);
        while let Some(c) = rest.chars().next() {
            if c == '|' || c == ')' {
                break;
            }
            if let Some((flag, len)) = inline_flag(rest, self.onig()) {
                flush(&mut literal, &mut steps);
                match flag {
                    Flag::Fold => {
                        fold_from.get_or_insert(steps.len());
                        self.fold = true;
                    }
                    Flag::Dotall => self.dotall = true,
                }
                rest = &rest[len..];
                continue;
            }
            if let Some(after) = rest.strip_prefix("%{") {
                let end = after.find('}').ok_or("an unclosed reference")?;
                flush(&mut literal, &mut steps);
                let mark = steps.len();
                self.reference(&after[..end], &mut steps)?;
                let inner = steps.split_off(mark);
                let (inner, after) =
                    repeated(inner, &after[end + 1..], self.exact != super::Exact::No)?;
                steps.extend(inner);
                rest = after;
                continue;
            }
            if rest.starts_with('(') {
                flush(&mut literal, &mut steps);
            }
            if let Some((edge, len)) = Edge::at_start(rest) {
                steps.push(Step::Look(Look::Edge(edge)));
                rest = &rest[len..];
                continue;
            }
            if let Some((group, after)) = self.group(rest)? {
                steps.extend(group);
                rest = after;
                continue;
            }
            if let Some((class, after)) =
                raw_class(rest, self.onig(), self.fold, self.dotall, self.exact)?
            {
                self.by_dialect |= reads_by_dialect(&rest[..rest.len() - after.len()]);
                flush(&mut literal, &mut steps);
                let (step, after) = quantified(&class, after, self.possessive(after))?;
                steps.push(step);
                rest = after;
                continue;
            }
            let look = match c {
                '\\' if rest.starts_with("\\b") => Some((Step::Look(Look::Word), 2)),
                '^' if self.onig() => Some((Step::Look(Look::StartLine), 1)),
                '^' => Some((Step::Look(Look::Start), 1)),
                '$' if self.onig() => Some((Step::Look(Look::EndLine), 1)),
                '$' => Some((Step::End, 1)),
                _ => None,
            };
            if let Some((step, len)) = look {
                flush(&mut literal, &mut steps);
                steps.push(step);
                if c == '^' && self.exact == super::Exact::LineStarts {
                    steps.push(Step::Look(Look::Edge(Edge::TextToCome)));
                }
                rest = &rest[len..];
                continue;
            }
            if c == '\\' {
                let next = rest[1..].chars().next().ok_or("a trailing backslash")?;
                let byte = match next {
                    'n' => b'\n',
                    't' => b'\t',
                    'r' => b'\r',
                    // Oniguruma has no word-boundary escape: the bracket itself.
                    '<' if self.onig() => b'<',
                    '>' if self.onig() => b'>',
                    // Otherwise only where the regex reads the escape as that
                    // character: `\<` and `\>` are word boundaries there.
                    n if n.is_ascii() && regex_syntax::is_escapeable_character(n) => {
                        u8::try_from(n).unwrap_or_else(|_| unreachable!("invariant: ASCII"))
                    }
                    'x' | 'u' | 'U' => return Err("a character written as its code"),
                    _ => return Err("an escape that isn't a literal"),
                };
                literal.push(byte);
                rest = &rest[1 + next.len_utf8()..];
                continue;
            }
            // Oniguruma reads a `{` that opens no interval as the brace.
            if c == '{' && self.onig() && super::interval(rest).is_none() {
                literal.push(b'{');
                rest = &rest[1..];
                continue;
            }
            if "+*?{".contains(c) {
                // A quantifier on a literal applies to its last character.
                let last = std::str::from_utf8(&literal)
                    .ok()
                    .and_then(|l| l.chars().next_back())
                    .ok_or("a quantifier after a reference or group")?;
                literal.truncate(literal.len() - last.len_utf8());
                flush(&mut literal, &mut steps);
                let class = if self.fold {
                    fold_class(last)?
                } else {
                    ClassUnicode::new([regex_syntax::hir::ClassUnicodeRange::new(last, last)])
                };
                let (step, after) = quantified(&class, rest, self.possessive(rest))?;
                steps.push(step);
                rest = after;
                continue;
            }
            // A lone `]` or `}` is a literal to both dialects.
            if ".[(?*+{".contains(c) {
                return Err("regex syntax outside a reference");
            }
            let mut buf = [0; 4];
            literal.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            rest = &rest[c.len_utf8()..];
        }
        flush(&mut literal, &mut steps);
        if let Some(from) = fold_from {
            // One character past ASCII stands for `ss` or `st`, which the regex reads.
            self.by_dialect |= self.exact != super::Exact::No;
            let folded = fold_literals(steps.split_off(from))?;
            steps.extend(folded);
        }
        Ok((steps, rest))
    }

    /// Count `bytes` of text and `references` against the limits the
    /// expansion holds, before any step for them is built.
    const fn charge(&mut self, bytes: usize, references: usize) -> Result<(), &'static str> {
        self.references += references;
        if self.references > MAX_REFERENCES {
            return Err("a pattern that expands to too many references");
        }
        self.bytes += bytes;
        if self.bytes > super::MAX_EXPANDED {
            return Err("a pattern that expands past the size limit");
        }
        Ok(())
    }

    /// `%{NAME}`, `%{NAME:field}` or `%{NAME:field:type}`, as steps.
    fn reference(&mut self, inner: &str, steps: &mut Vec<Step>) -> Result<(), &'static str> {
        // Every reference is charged before anything is looked up or built.
        self.charge(0, 1)?;
        let mut parts = inner.splitn(3, ':');
        let mut name = parts.next().unwrap_or_default();
        let capture = parts.next().filter(|f| !f.is_empty()).map(|_| {
            self.captures += 1;
            self.captures - 1
        });
        let generated;
        let mut def = match parts.next().and_then(super::date_format) {
            Some((dialect, format)) if name.is_empty() => {
                generated = super::date_matcher(dialect, format)
                    .map_err(|_| "a date format with no matcher")?;
                generated.as_str()
            }
            _ => self.library.get(name).ok_or("an unknown name")?,
        };
        self.charge(def.len(), 0)?;
        let custom = |name: &str| self.library.custom(name);
        let mut held = false;
        // A definition that is one bare reference is that reference.
        for _ in 0..MAX_DEPTH {
            match def.strip_prefix("%{").and_then(|d| d.strip_suffix('}')) {
                Some(n) if custom(name).is_none() && !n.contains(['%', '}', ':']) => {
                    self.charge(0, 1)?;
                    held |= self.atomic.contains(&name);
                    name = n;
                    def = self.library.get(n).ok_or("an unknown name")?;
                    self.charge(def.len(), 0)?;
                }
                _ => break,
            }
        }
        let atomic = self.atomic.contains(&name);
        // Only a number's own field shows that no shorter end helps.
        if held && !atomic {
            return Err("a number that isn't the field");
        }
        if def == DATA {
            let class = if self.dotall {
                anything()
            } else {
                all_but_newline()
            };
            steps.push(run(capture, &class, 0, None, true));
            return Ok(());
        }
        let unflagged = |f: &Field| {
            (!self.fold || unchanged_by("i", &Edge::relaxed(f.regex)))
                && (!self.dotall || unchanged_by("s", &Edge::relaxed(f.regex)))
        };
        let custom = custom(name);
        if custom.is_some_and(|f| atomic || !unflagged(f) || !stands_alone(f, self.onig())) {
            return Err("a field of your own that only the regex can place");
        }
        if let Some(f) =
            custom.or_else(|| every().find(|f| f.name == name && f.regex == def && unflagged(f)))
        {
            self.by_dialect |= reads_by_dialect(f.regex);
            let mut step = field_step(f, capture, custom.is_some())?;
            if let Step::Field { atomic: held, .. } = &mut step {
                *held = atomic;
            }
            steps.push(step);
            return Ok(());
        }
        if atomic {
            return Err("a number that isn't the field");
        }
        if self.stack.iter().any(|s| s == name) {
            return Err("a definition that refers to itself");
        }
        if self.stack.len() == MAX_DEPTH {
            return Err("definitions nested too deep");
        }
        self.stack.push(name.to_owned());
        // A flag inside a definition ends with it, as it does in the
        // expanded regex, where the definition is a group.
        let outer = (self.fold, self.dotall);
        let lowered = self.nested(|l| l.alternation(def));
        (self.fold, self.dotall) = outer;
        let (mut branches, rest) = lowered?;
        self.stack.pop();
        if !rest.is_empty() {
            return Err("an unbalanced parenthesis in a definition");
        }
        if let Some(c) = capture {
            steps.push(Step::Open(c));
        }
        if branches.len() == 1 {
            steps.append(&mut branches[0]);
        } else {
            steps.push(Step::Choice(branches));
        }
        if let Some(c) = capture {
            steps.push(Step::Close(c));
        }
        Ok(())
    }
}

/// Whether a developer's field always takes text, looks past it with `\b`
/// and an [`Edge`] alone, and reads as its scan does in any pattern. A named
/// group in it is a field of the pattern's, and Oniguruma has its own reading
/// of some of Rust's syntax.
fn stands_alone(field: &Field, onig: bool) -> bool {
    let regex = &*Edge::relaxed(field.regex);
    let word = LookSet::singleton(regex_syntax::hir::Look::WordUnicode);
    let same = |hir: &Hir, read: String| regex_syntax::parse(&read).as_ref() == Ok(hir);
    regex_syntax::parse(regex).is_ok_and(|hir| {
        hir.properties().minimum_len() > Some(0)
            && hir.properties().look_set().union(word) == word
            && !["(?P<", "(?<"].iter().any(|group| regex.contains(group))
            && (!onig
                || super::oniguruma(
                    regex,
                    "",
                    super::Reads::default(),
                    super::Possessive::Greedy,
                )
                .is_ok_and(|r| same(&hir, r)))
    })
}

/// Whether `text` holds a class Oniguruma reads differently from Rust: `\d`,
/// `\w`, `\s` or a negation, or a POSIX bracket.
fn reads_by_dialect(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find(['\\', '[']) {
        rest = &rest[at..];
        if rest.starts_with("[:") {
            return true;
        }
        let Some(escaped) = rest.strip_prefix('\\').and_then(|r| r.chars().next()) else {
            rest = &rest[1..];
            continue;
        };
        if "dDwWsS".contains(escaped) {
            return true;
        }
        rest = &rest[1 + escaped.len_utf8()..];
    }
    false
}

/// `pattern` without a leading `(?i)`, and whether it had one.
fn fold_prefix(pattern: &str) -> (&str, bool) {
    pattern
        .strip_prefix("(?i)")
        .map_or((pattern, false), |rest| (rest, true))
}

/// An inline flag the steps follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flag {
    Fold,
    Dotall,
}

/// The flag `(?i)`, or the dotall one, at the start of `rest`, and its
/// length. Oniguruma spells dotall `(?m)`.
fn inline_flag(rest: &str, onig: bool) -> Option<(Flag, usize)> {
    if rest.starts_with("(?i)") {
        Some((Flag::Fold, 4))
    } else if rest.starts_with(if onig { "(?m)" } else { "(?s)" }) {
        Some((Flag::Dotall, 4))
    } else {
        None
    }
}

/// Whether `regex` matches the same under the inline `flag`.
fn unchanged_by(flag: &str, regex: &str) -> bool {
    let flagged = regex_syntax::parse(&format!("(?{flag}:{regex})"));
    flagged.is_ok() && flagged == regex_syntax::parse(&format!("(?:{regex})"))
}

/// The characters `c` matches with case folded, as the regex folds it.
fn fold_class(c: char) -> Result<ClassUnicode, &'static str> {
    let hir = regex_syntax::parse(&format!(
        "(?i){}",
        regex_syntax::escape(c.encode_utf8(&mut [0; 4]))
    ))
    .map_err(|_| "a character that doesn't fold")?;
    match hir.into_kind() {
        HirKind::Class(Class::Unicode(class)) => Ok(class),
        _ => Ok(ClassUnicode::new([
            regex_syntax::hir::ClassUnicodeRange::new(c, c),
        ])),
    }
}

/// `steps` with each literal character that has another case as a
/// one-character run of its folded class.
fn fold_literals(steps: Vec<Step>) -> Result<Vec<Step>, &'static str> {
    let mut out = Vec::with_capacity(steps.len());
    for step in steps {
        let Step::Literal(bytes) = step else {
            out.push(step);
            continue;
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| "a literal that isn't UTF-8")?;
        let mut plain = Vec::new();
        for c in text.chars() {
            let class = fold_class(c)?;
            if class.ranges().len() == 1 && class.ranges()[0].start() == class.ranges()[0].end() {
                plain.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                flush(&mut plain, &mut out);
                out.push(run(None, &class, 1, Some(1), false));
            }
        }
        flush(&mut plain, &mut out);
    }
    Ok(out)
}

/// A class written raw at the start of `rest`: `[...]`, `.`, or `\d`, `\s`,
/// `\w` and their negations, read by regex-syntax as the regex reads it.
fn raw_class(
    rest: &str,
    onig: bool,
    fold: bool,
    dotall: bool,
    exact: super::Exact,
) -> Result<Option<(ClassUnicode, &str)>, &'static str> {
    if onig && rest.starts_with("\\h") {
        let hex = regex_syntax::parse("[0-9A-Fa-f]").map_err(|_| "a class that doesn't parse")?;
        if let HirKind::Class(Class::Unicode(c)) = hex.into_kind() {
            return Ok(Some((c, &rest[2..])));
        }
    }
    let len = if rest.starts_with('.') {
        1
    } else if rest
        .strip_prefix('\\')
        .and_then(|r| r.chars().next())
        .is_some_and(|c| "dswDSW".contains(c))
    {
        2
    } else if rest.starts_with('[') {
        class_end(rest).ok_or("an unclosed class")?
    } else {
        return Ok(None);
    };
    let flags = match (fold, dotall) {
        (true, true) => "(?is)",
        (true, false) => "(?i)",
        (false, true) => "(?s)",
        (false, false) => "",
    };
    let class = &rest[..len];
    // The regex gets an Oniguruma class rewritten, so the steps read that.
    let text = if onig && class.starts_with('[') {
        let reads = super::Reads {
            exact,
            ..super::Reads::default()
        };
        let read = super::oniguruma(class, "", reads, super::Possessive::Kept);
        format!("{flags}{}", read.map_err(|_| "a class that doesn't parse")?)
    } else {
        format!("{flags}{class}")
    };
    let hir = regex_syntax::parse(&text).map_err(|_| "a class that doesn't parse")?;
    match hir.into_kind() {
        HirKind::Class(Class::Unicode(c)) => Ok(Some((c, &rest[len..]))),
        // `[.]` is one character, which the regex reads as a literal.
        HirKind::Literal(l) => {
            let mut chars = std::str::from_utf8(&l.0).unwrap_or_default().chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => Ok(Some((
                    ClassUnicode::new([regex_syntax::hir::ClassUnicodeRange::new(c, c)]),
                    &rest[len..],
                ))),
                _ => Err("a class that isn't one character"),
            }
        }
        _ => Err("a class that isn't one character"),
    }
}

/// Where the bracket class at the start of `rest` ends, just past its `]`.
fn class_end(rest: &str) -> Option<usize> {
    let b = rest.as_bytes();
    let mut i = 1;
    if b.get(i) == Some(&b'^') {
        i += 1;
    }
    if b.get(i) == Some(&b']') {
        i += 1;
    }
    let mut depth = 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if b.get(i + 1) == Some(&b':') => {
                i += rest[i..].find(":]")? + 1;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The quantifier at the start of `rest`: its counts, how it takes
/// characters, and what follows.
struct Quant<'t> {
    min: usize,
    max: Option<usize>,
    lazy: bool,
    possessive: bool,
    rest: &'t str,
}

/// `None` when `rest` starts with no quantifier.
fn quantifier(rest: &str) -> Result<Option<Quant<'_>>, &'static str> {
    let (min, max, rest) = match rest.chars().next() {
        Some('+') => (1, None, &rest[1..]),
        Some('*') => (0, None, &rest[1..]),
        Some('?') => (0, Some(1), &rest[1..]),
        Some('{') => {
            const NO_COUNT: &str = "a repetition that isn't counts";
            let (end, _) = super::interval(rest).ok_or(NO_COUNT)?;
            let inner = &rest[1..end - 1];
            let num = |t: &str| t.parse::<usize>().map_err(|_| NO_COUNT);
            let (min, max) = match inner.split_once(',') {
                None => (num(inner)?, Some(num(inner)?)),
                Some((lo, "")) => (num(lo)?, None),
                Some((lo, hi)) => (num(lo)?, Some(num(hi)?)),
            };
            (min, max, &rest[end..])
        }
        _ => return Ok(None),
    };
    let (lazy, possessive) = (rest.starts_with('?'), rest.starts_with('+'));
    if lazy && max == Some(min) {
        return Err("a fixed count with a ? after it, which Oniguruma reads as an option");
    }
    Ok(Some(Quant {
        min,
        max,
        lazy,
        possessive,
        rest: if lazy || possessive { &rest[1..] } else { rest },
    }))
}

/// `Some` when `repeats_rewritten` is certain not to hold for the tree of `regex`, read from its
/// text for a fraction of the parse, and `None` when only the tree can say.
pub(super) fn keeps_repeats(regex: &str) -> Option<()> {
    // The first two are groups the tree leaves out.
    const LOOKS: [&str; 6] = ["(?:", "(?i:", "(?=", "(?!", "(?<=", "(?<!"];
    let known = |c: char| c.is_ascii_punctuation() || "bdnrstwBDSW".contains(c);
    // How many parts the innermost group holds so far, and how its last three repeat: 0 not at
    // all, 1 a class an exact number of times, 2 any other way, 3 none to some and 4 lazily.
    let (mut open, mut parts, mut last, mut rest) = (Vec::new(), 0, [0; 3], regex);
    // What the last part holds, where it's a group the tree leaves out.
    let mut bare = None;
    while let Some(c) = rest.chars().next() {
        let (mut group, mut left_out) = ((0, [0; 3]), false);
        let len = match c {
            '(' => {
                open.push((
                    parts,
                    last,
                    LOOKS[..2].iter().any(|look| rest.starts_with(look)),
                ));
                let named = || Some(rest.strip_prefix("(?P<g")?.split_once('>')?.1);
                let body = LOOKS.iter().find_map(|look| rest.strip_prefix(look));
                (parts, last, bare, rest) = (0, [0; 3], None, body.or_else(named)?);
                continue;
            }
            // No rewrite reads a group with branches, so it counts as three parts.
            '|' => {
                (parts, last, bare, rest) = (3, [0; 3], None, &rest[1..]);
                continue;
            }
            ')' if parts > 0 => {
                // A group around one such group is that group in the tree.
                group = bare.filter(|_| parts == 1).unwrap_or((parts, last));
                (parts, last, left_out) = open.pop()?;
                1
            }
            '[' => class_end(rest).filter(|&end| !rest[1..end].contains('['))?,
            '\\' if rest[1..].starts_with(known) => 2,
            '\\' | ')' => return None,
            c => c.len_utf8(),
        };
        let q = quantifier(&rest[len..]).ok()?;
        rest = q.as_ref().map_or(&rest[len..], |q| q.rest);
        let nested = match group {
            (1, [.., kind]) => kind > 0 && q.is_some(),
            (2, [_, a, b]) => a * b > 0 && q.as_ref().is_some_and(|q| q.max != Some(1)),
            _ => false,
        };
        bare = (left_out && q.is_none()).then_some(group);
        let kind = match q {
            Some(q) if q.lazy => 4,
            Some(q) if q.min == 0 && q.max.is_some() => 3,
            Some(q) if c == '[' && q.max == Some(q.min) => 1,
            Some(_) => 2,
            None => usize::from(group.0 == 1) * group.1[2],
        };
        (parts, last) = (parts + 1, [last[1], last[2], kind]);
        let merged = matches!(last, [1, 4, 1] | [2, 1..=4, 1 | 2] | [1, 1..=4, 2]);
        if nested || merged {
            return None;
        }
    }
    Some(())
}

/// `class` with the quantifier at the start of `rest`, if any, as a run. Where
/// it can't be `possessive`, `x*+` repeats a repeat.
fn quantified<'t>(
    class: &ClassUnicode,
    rest: &'t str,
    possessive: bool,
) -> Result<(Step, &'t str), &'static str> {
    let Some(q) = quantifier(rest)? else {
        return Ok((run(None, class, 1, Some(1), false), rest));
    };
    if q.possessive && !possessive {
        return Err("a possessive repetition");
    }
    let mut step = run(None, class, q.min, q.max, q.lazy);
    if let Step::Run { possessive, .. } = &mut step {
        *possessive = q.possessive;
    }
    Ok((step, q.rest))
}

/// `inner` with the quantifier at the start of `rest`, if any: `?` as a
/// choice of it or nothing, any other as a loop.
fn repeated(
    mut inner: Vec<Step>,
    rest: &str,
    recaptures: bool,
) -> Result<(Vec<Step>, &str), &'static str> {
    Ok(match quantifier(rest)? {
        None => (inner, rest),
        Some(Quant {
            possessive: true, ..
        }) => return Err("a possessive repetition"),
        Some(Quant {
            min: 0,
            max: Some(1),
            lazy: false,
            rest,
            ..
        }) => (
            vec![Step::Choice(vec![std::mem::take(&mut inner), Vec::new()])],
            rest,
        ),
        Some(Quant {
            min,
            max,
            lazy,
            rest,
            ..
        }) => (
            vec![Step::Loop {
                recaptures: recaptures && captures(&inner),
                body: inner,
                min,
                max,
                lazy,
                held: false,
                straight: false,
            }],
            rest,
        ),
    })
}

/// A field's regex, lookarounds relaxed. A stock field's is parsed once for the process, as the
/// lowering reads each field it meets more than once.
pub(super) fn field_hir(field: &Field) -> Result<Cow<'static, Hir>, &'static str> {
    static PARSED: LazyLock<Vec<OnceLock<Option<Hir>>>> =
        LazyLock::new(|| every().map(|_| OnceLock::new()).collect());
    let parse = || regex_syntax::parse(&Edge::relaxed(field.regex)).ok();
    let stock = every().position(|f| std::ptr::eq(f, field));
    let hir = stock.map_or_else(
        || parse().map(Cow::Owned),
        |i| PARSED[i].get_or_init(parse).as_ref().map(Cow::Borrowed),
    );
    hir.ok_or("a field regex that doesn't parse")
}

/// A field, as a run when it's grippo's and its regex is one class repeated.
fn field_step(
    f: &'static Field,
    capture: Option<usize>,
    custom: bool,
) -> Result<Step, &'static str> {
    let hir = field_hir(f)?;
    if !custom
        && let HirKind::Repetition(r) = hir.kind()
        && let HirKind::Class(Class::Unicode(class)) = r.sub.kind()
    {
        let min = usize::try_from(r.min).map_err(|_| "a repetition too long")?;
        let max = r
            .max
            .map(usize::try_from)
            .transpose()
            .map_err(|_| "a repetition too long")?;
        return Ok(run(capture, class, min, max, !r.greedy));
    }
    let mut alphabet = Set::empty();
    add_alphabet(&hir, &mut alphabet);
    Ok(Step::Field {
        field: f,
        capture,
        alphabet: Box::new(Chars::new(alphabet)),
        rest_nullable: false,
        then_end: false,
        ambiguous: None,
        atomic: false,
        custom,
    })
}

/// The alphabet a compiled scan of `f` is charged against, or `None` for a
/// field that compiles as a run.
#[cfg(test)]
pub(super) fn field_alphabet(f: &'static Field) -> Option<super::spec::Class> {
    match field_step(f, None, false) {
        Ok(Step::Field { alphabet, .. }) => Some(class_of(&alphabet)),
        _ => None,
    }
}

fn run(
    capture: Option<usize>,
    class: &ClassUnicode,
    min: usize,
    max: Option<usize>,
    lazy: bool,
) -> Step {
    Step::Run {
        capture,
        class: Box::new(Chars::new(class.clone())),
        min,
        max,
        lazy,
        possessive: false,
        next: Box::new(Chars::new(Set::empty())),
        skip: None,
        next_nullable: false,
        next_eoi: false,
    }
}

/// `.` as Rust reads it: any character but a newline.
fn all_but_newline() -> ClassUnicode {
    let mut c = ClassUnicode::new([regex_syntax::hir::ClassUnicodeRange::new('\n', '\n')]);
    c.negate();
    c
}

fn flush(literal: &mut Vec<u8>, steps: &mut Vec<Step>) {
    if !literal.is_empty() {
        steps.push(Step::Literal(std::mem::take(literal)));
    }
}

/// What can follow a point in the pattern.
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four facts about what follows, each read alone"
)]
struct Follow {
    first: Set,
    nullable: bool,
    /// It's exactly the end of the input.
    end: bool,
    /// It can match once the input has ended.
    eoi: bool,
    /// `nullable` holds on some passes of a loop only: short of the loop's
    /// minimum, another pass has to follow.
    partly: bool,
    /// What it can start with when a word character comes just before it.
    /// Filled in only for a pattern with an atomic number, else empty.
    first_w: Set,
    /// The characters `w` may hold so that the rest matching `w` then `s`
    /// means it matches `s` alone. Filled in only for a pattern with an
    /// atomic number, else empty.
    sheds: Set,
}

/// What an atomic number reads of a step: [`Follow::first_w`] and
/// [`Follow::sheds`] for the step and what follows it.
struct Reach {
    first_w: Set,
    sheds: Set,
}

impl Follow {
    /// Nothing follows. `track` fills the sets an atomic number reads: the
    /// empty rest sheds every character.
    fn nothing(track: bool) -> Self {
        Self {
            first: Set::empty(),
            nullable: true,
            end: false,
            eoi: true,
            partly: false,
            first_w: Set::empty(),
            sheds: if track { anything() } else { Set::empty() },
        }
    }

    /// `first` and `nullable` of a step, then `self` when it can match nothing,
    /// with what the step makes of the sets an atomic number reads.
    fn after(&self, mut first: Set, nullable: bool, reach: Option<Reach>) -> Self {
        if nullable {
            first.union(&self.first);
        }
        let (first_w, sheds) =
            reach.map_or_else(|| (Set::empty(), Set::empty()), |r| (r.first_w, r.sheds));
        Self {
            first,
            nullable: nullable && self.nullable,
            end: false,
            eoi: nullable && self.eoi,
            partly: nullable && self.partly,
            first_w,
            sheds,
        }
    }

    /// What a step that starts with `first`, and matches nothing if
    /// `nullable`, makes of the sets an atomic number reads. A nullable step
    /// also starts with what `self` does, and sheds what `self` sheds apart
    /// from its own first characters.
    fn reach(&self, first: &Set, nullable: bool) -> Reach {
        let mut first_w = first.clone();
        let mut sheds = first.clone();
        sheds.negate();
        if nullable {
            first_w.union(&self.first_w);
            sheds.intersect(&self.sheds);
        }
        Reach { first_w, sheds }
    }
}

/// Settle each step against what follows it, back to front, and refuse a
/// boundary the steps can't decide. Returns what the steps can start with.
/// `track` is set for a pattern with an atomic number, which reads the two
/// sets of [`Follow`] that no other pattern needs.
fn check(
    steps: &mut [Step],
    after: &Follow,
    work: &mut Budget,
    track: bool,
    tables: fn(&Ends),
) -> Result<Follow, &'static str> {
    let mut f = after.clone();
    for step in steps.iter_mut().rev() {
        let kept = matches!(step, Step::Open(_) | Step::Close(_));
        spend(work, if kept { 0 } else { f.first.ranges().len() })?;
        f = match step {
            Step::Open(_) | Step::Close(_) => f,
            // A check can hold inside a field's characters, so every end of
            // what comes before it stays open, but a line ends at a newline.
            Step::Look(look) => Follow {
                first: if matches!(look, Look::EndLine) {
                    Set::new([regex_syntax::hir::ClassUnicodeRange::new('\n', '\n')])
                } else {
                    anything()
                },
                nullable: false,
                end: false,
                eoi: true,
                partly: false,
                first_w: if track {
                    look_first_w(*look, &f)
                } else {
                    Set::empty()
                },
                // No line ends in front of any other character.
                sheds: if track && matches!(look, Look::EndLine) {
                    all_but_newline()
                } else {
                    Set::empty()
                },
            },
            Step::Literal(l) => {
                let mut first = Set::empty();
                if let Some(c) = std::str::from_utf8(l).ok().and_then(|t| t.chars().next()) {
                    first.push(regex_syntax::hir::ClassUnicodeRange::new(c, c));
                }
                let reach = track.then(|| f.reach(&first, false));
                f.after(first, false, reach)
            }
            Step::LineEnd => {
                let mut first = Set::empty();
                first.push(regex_syntax::hir::ClassUnicodeRange::new('\n', '\n'));
                first.push(regex_syntax::hir::ClassUnicodeRange::new('\r', '\r'));
                let reach = track.then(|| f.reach(&first, false));
                Follow {
                    eoi: true,
                    ..f.after(first, false, reach)
                }
            }
            Step::End => Follow {
                first: Set::empty(),
                nullable: false,
                end: true,
                eoi: true,
                partly: false,
                first_w: Set::empty(),
                sheds: if track { anything() } else { Set::empty() },
            },
            Step::Field {
                field,
                alphabet,
                rest_nullable,
                then_end,
                ambiguous,
                atomic,
                ..
            } => {
                *rest_nullable = f.nullable && !f.partly;
                *then_end = f.end;
                let mut overlap = alphabet.set.clone();
                overlap.intersect(&f.first);
                let moves = !f.nullable || f.partly;
                if *atomic && moves && !keeps_longest(field, &f) {
                    return Err("a number the next step could make give back digits");
                }
                *ambiguous = if moves && !overlap.ranges().is_empty() {
                    let ends =
                        ends::of(field).ok_or("a field that can end where the next step starts")?;
                    tables(ends);
                    let follow = Chars::new(f.first.clone());
                    let other = class_of(&follow).other;
                    let unique = !f.nullable && ends.unique(follow.ascii, other, f.eoi, work);
                    Some(Box::new(Ambiguous {
                        ends,
                        gap: ByteClass::new(ends.plain & !follow.ascii),
                        follow,
                        eoi: f.eoi,
                        open: f.nullable,
                        unique,
                    }))
                } else {
                    None
                };
                let hir = field_hir(field)?;
                let mut first = Set::empty();
                let nullable = add_first(&hir, &mut first);
                let reach = track.then(|| field_reach(&hir, &first, nullable, &f));
                f.after(first, nullable, reach)
            }
            Step::Run {
                class,
                min,
                max,
                possessive,
                next,
                skip,
                next_nullable,
                next_eoi,
                ..
            } => {
                // A possessive run is the greedy one when a shorter end
                // never helps: what follows always matches, or can't start
                // with a character the run would give back.
                if *possessive {
                    let mut back = class.set.clone();
                    back.intersect(&f.first);
                    let always = f.nullable && !f.partly;
                    if !always && (f.nullable || !back.ranges().is_empty()) {
                        return Err("a possessive repetition that could give characters back");
                    }
                }
                **next = Chars::new(f.first.clone());
                *skip = (max.is_none() && !f.nullable)
                    .then(|| Box::new(ByteClass::new(class.ascii & !next.ascii)));
                *next_nullable = f.nullable;
                *next_eoi = f.eoi;
                let reach = track.then(|| run_reach(&class.set, *min, *possessive, &f));
                f.after(class.set.clone(), *min == 0, reach)
            }
            Step::Choice(branches) => {
                let mut union = Follow {
                    first: Set::empty(),
                    nullable: false,
                    end: true,
                    eoi: false,
                    partly: false,
                    first_w: Set::empty(),
                    sheds: if track { anything() } else { Set::empty() },
                };
                for b in branches.iter_mut() {
                    let bf = check(b, &f, work, track, tables)?;
                    union.first.union(&bf.first);
                    union.nullable |= bf.nullable;
                    union.end &= bf.end;
                    union.eoi |= bf.eoi;
                    union.partly |= bf.partly;
                    union.first_w.union(&bf.first_w);
                    if track {
                        union.sheds.intersect(&bf.sheds);
                    }
                }
                union
            }
            Step::Loop { .. } => check_loop(step, &f, work, track, tables)?,
        };
    }
    Ok(f)
}

/// [`check`] for a loop step, with `f` what follows it.
fn check_loop(
    step: &mut Step,
    f: &Follow,
    work: &mut Budget,
    track: bool,
    tables: fn(&Ends),
) -> Result<Follow, &'static str> {
    let Step::Loop {
        body,
        min,
        lazy,
        held,
        straight,
        recaptures,
        ..
    } = step
    else {
        unreachable!("invariant: check hands check_loop only a loop step");
    };
    if !*recaptures && captures(body) {
        // The regex keeps only the last iteration's capture.
        return Err("a repeated group with a capture");
    }
    let (own_first, _) = start_of(body, work)?;
    if !reads_text(body) {
        return Err("a repeated group that can match nothing");
    }
    let mut overlap = own_first.clone();
    overlap.intersect(&f.first);
    *held = !*lazy && overlap.ranges().is_empty();
    // After an iteration comes another, or what follows the loop. Short of
    // `min` it has to be another, so the rest is empty on some passes only.
    let mut inside = f.clone();
    inside.first.union(&own_first);
    inside.end = false;
    inside.partly |= f.nullable && *min >= 2;
    // Inside a loop an atomic number reads every first character as one
    // that may follow a word character, and sheds nothing.
    inside.first_w = if track {
        inside.first.clone()
    } else {
        Set::empty()
    };
    inside.sheds = Set::empty();
    check(body, &inside, work, track, tables)?;
    *straight = *held && one_end_steps(body, work)?;
    let reach = track.then(|| {
        let mut reach = f.reach(&own_first, *min == 0);
        reach.first_w = own_first.clone();
        if *min == 0 {
            reach.first_w.union(&f.first);
        }
        reach
    });
    Ok(f.after(own_first, *min == 0, reach))
}

/// What a run of `class`, at least `min` long, makes of the sets an atomic
/// number reads. A run that may be empty gives up a suffix of its own share,
/// so it sheds what the rest does. A possessive run gives up none, and takes
/// some of the rest's.
fn run_reach(class: &Set, min: usize, possessive: bool, f: &Follow) -> Reach {
    let mut reach = f.reach(class, min == 0);
    if min == 0 {
        reach.sheds = if possessive {
            Set::empty()
        } else {
            f.sheds.clone()
        };
    }
    reach
}

/// What a field's step makes of the sets an atomic number reads: the
/// characters it starts with after a word character, which `hir`'s looks
/// narrow, and what it sheds.
fn field_reach(hir: &Hir, first: &Set, nullable: bool, f: &Follow) -> Reach {
    let mut reach = f.reach(first, nullable);
    let mut first_w = Set::empty();
    let (_, gate) = add_first_after_word(hir, &anything(), &mut first_w);
    if nullable {
        let mut tail = f.first_w.clone();
        tail.intersect(&gate);
        first_w.union(&tail);
        // Its empty match may rest on a look, so it sheds nothing.
        reach.sheds = Set::empty();
    }
    reach.first_w = first_w;
    reach
}

/// Whether the regex could use no end of the atomic number `field` but its
/// longest, given what `f` follows it with.
///
/// A shorter end leaves digits and points, with a word character just before
/// them. It is no use when the rest can't start on one of them, or when the
/// rest matching from there means it matches from the longest end, which is
/// what `f.sheds` says.
fn keeps_longest(field: &Field, f: &Follow) -> bool {
    use regex_syntax::hir::ClassUnicodeRange as R;
    let mut left = Set::new([R::new('.', '.'), R::new('0', '9')]);
    let mut starts = left.clone();
    starts.intersect(if last_is_word(field) {
        &f.first_w
    } else {
        &f.first
    });
    if starts.ranges().is_empty() {
        return true;
    }
    left.difference(&f.sheds);
    left.ranges().is_empty()
}

/// What `look`, then the rest `f`, can start with when a word character comes
/// just before: a boundary lets a non-word character through, and a rest that
/// can match nothing lets in any character the boundary does.
fn look_first_w(look: Look, f: &Follow) -> Set {
    match look {
        Look::Word => {
            let mut first = if f.nullable {
                anything()
            } else {
                f.first_w.clone()
            };
            first.intersect(non_word());
            first
        }
        // Neither holds after a word character.
        Look::Start | Look::StartLine => Set::empty(),
        Look::EndLine | Look::Edge(_) => anything(),
    }
}

/// `true` when settled `steps` can end in one place only from a given start.
fn one_end_steps(steps: &[Step], work: &mut Budget) -> Result<bool, &'static str> {
    for step in steps {
        let one = match step {
            // A field is settled to one end, or the line goes to the regex.
            Step::Literal(_)
            | Step::Look(_)
            | Step::Open(_)
            | Step::Close(_)
            | Step::End
            | Step::LineEnd
            | Step::Field { .. } => true,
            Step::Run {
                class,
                min,
                max,
                lazy,
                possessive,
                next,
                next_nullable,
                ..
            } => {
                let mut overlap = class.set.clone();
                overlap.intersect(&next.set);
                *possessive
                    || *max == Some(*min)
                    || (!*lazy && !*next_nullable && overlap.ranges().is_empty())
            }
            Step::Choice(branches) => {
                let mut seen = Set::empty();
                let mut one = true;
                for b in branches {
                    let (first, nullable) = start_of(b, work)?;
                    let mut overlap = first.clone();
                    overlap.intersect(&seen);
                    if nullable || !overlap.ranges().is_empty() || !one_end_steps(b, work)? {
                        one = false;
                        break;
                    }
                    seen.union(&first);
                }
                one
            }
            Step::Loop { straight, .. } => *straight,
        };
        if !one {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The step visits [`check`] and [`start_of`] share, so a pattern that nests
/// loops stays on the regex before it costs more than this.
const MAX_CHECK_STEPS: usize = 1 << 22;

/// The ranges of a set [`spend`] charges nothing for, more than `\w` has.
const WIDE_SET: usize = 1024;

/// One step visit off `work`, and `ranges` for a set each step keeps a copy of, or why the
/// pattern is too much to check.
const fn spend(work: &mut Budget, ranges: usize) -> Result<(), &'static str> {
    if work.spend(1 + ranges.saturating_sub(WIDE_SET)) {
        Ok(())
    } else {
        Err("a pattern with too many steps to check")
    }
}

/// What `steps` can start with and whether they can match nothing, whatever
/// follows them: what [`check`] returns for steps with nothing after them,
/// without settling a step, so a loop's body is read once for it and once to
/// settle.
fn start_of(steps: &[Step], work: &mut Budget) -> Result<(Set, bool), &'static str> {
    let mut first = Set::empty();
    for step in steps {
        spend(work, 0)?;
        let (own, nullable) = match step {
            Step::Open(_) | Step::Close(_) => continue,
            Step::Look(_) => (anything(), false),
            Step::Literal(l) => {
                let mut own = Set::empty();
                if let Some(c) = std::str::from_utf8(l).ok().and_then(|t| t.chars().next()) {
                    own.push(regex_syntax::hir::ClassUnicodeRange::new(c, c));
                }
                (own, false)
            }
            Step::LineEnd => {
                let mut own = Set::empty();
                own.push(regex_syntax::hir::ClassUnicodeRange::new('\n', '\n'));
                own.push(regex_syntax::hir::ClassUnicodeRange::new('\r', '\r'));
                (own, false)
            }
            Step::End => (Set::empty(), false),
            Step::Field { field, .. } => {
                let hir = field_hir(field)?;
                let mut own = Set::empty();
                let nullable = add_first(&hir, &mut own);
                (own, nullable)
            }
            Step::Run { class, min, .. } => (class.set.clone(), *min == 0),
            Step::Choice(branches) => {
                let mut own = Set::empty();
                let mut nullable = false;
                for b in branches {
                    let (bf, bn) = start_of(b, work)?;
                    own.union(&bf);
                    nullable |= bn;
                }
                (own, nullable)
            }
            Step::Loop { body, min, .. } => {
                let (own, body_nullable) = start_of(body, work)?;
                if body_nullable {
                    return Err("a repeated group that can match nothing");
                }
                (own, *min == 0)
            }
        };
        first.union(&own);
        if !nullable {
            return Ok((first, false));
        }
    }
    Ok((first, true))
}

/// `true` when every match of `steps` reads text, which a look and an anchor
/// don't.
fn reads_text(steps: &[Step]) -> bool {
    steps.iter().any(|s| match s {
        Step::Literal(_) | Step::LineEnd => true,
        Step::Field { field, .. } => {
            field_hir(field).is_ok_and(|hir| hir.properties().minimum_len() > Some(0))
        }
        Step::Run { min, .. } => *min > 0,
        Step::Choice(branches) => branches.iter().all(|b| reads_text(b)),
        Step::Loop { body, min, .. } => *min > 0 && reads_text(body),
        Step::Look(_) | Step::Open(_) | Step::Close(_) | Step::End => false,
    })
}

/// `true` when any step is a number read as an atomic group.
fn reads_atomic(steps: &[Step]) -> bool {
    steps.iter().any(|s| match s {
        Step::Field { atomic, .. } => *atomic,
        Step::Choice(bs) => bs.iter().any(|b| reads_atomic(b)),
        Step::Loop { body, .. } => reads_atomic(body),
        Step::Literal(_)
        | Step::Look(_)
        | Step::Run { .. }
        | Step::Open(_)
        | Step::Close(_)
        | Step::End
        | Step::LineEnd => false,
    })
}

/// `true` when any step writes a field.
fn captures(steps: &[Step]) -> bool {
    steps.iter().any(|s| match s {
        Step::Field { capture, .. } | Step::Run { capture, .. } => capture.is_some(),
        Step::Open(_) | Step::Close(_) => true,
        Step::Choice(bs) => bs.iter().any(|b| captures(b)),
        Step::Loop { body, .. } => captures(body),
        Step::Literal(_) | Step::Look(_) | Step::End | Step::LineEnd => false,
    })
}

impl Plan {
    /// The steps as ops for generated code, or why they aren't in the
    /// subset where every op has one end the regex could pick.
    pub(super) fn ops(&self) -> Result<Vec<super::spec::Op>, &'static str> {
        if !self.starts_at_zero() {
            return Err("a pattern that doesn't start with ^");
        }
        // At the start a `\b` holds wherever a word byte follows it.
        let steps = match self.steps.as_slice() {
            [Step::Look(Look::Word), rest @ ..]
                if word_byte(rest.iter(), <[u8]>::first) == Some(true) =>
            {
                rest
            }
            all => all,
        };
        convert(steps, None)
    }
}

/// Whether the byte `end` takes from the first literal of `steps` is a word
/// byte, `None` where a literal doesn't come next or the byte isn't ASCII.
fn word_byte<'a>(
    mut steps: impl Iterator<Item = &'a Step>,
    end: fn(&[u8]) -> Option<&u8>,
) -> Option<bool> {
    match steps.find(|s| !matches!(s, Step::Open(_) | Step::Close(_))) {
        Some(Step::Literal(l)) => end(l)
            .filter(|b| b.is_ascii())
            .map(|&b| b.is_ascii_alphanumeric() || b == b'_'),
        _ => None,
    }
}

/// `steps`, then `after`, the step that must match next, as ops. A lazy run's
/// later miss is the regex's to settle, so the code it writes hands that line
/// over.
fn convert(steps: &[Step], after: Option<&Step>) -> Result<Vec<super::spec::Op>, &'static str> {
    use super::spec::Op;
    let mut ops = Vec::with_capacity(steps.len());
    let mut k = 0;
    while k < steps.len() {
        // A `\b` between a non-word byte and a word byte always holds.
        if matches!(steps[k], Step::Look(Look::Word))
            && word_byte(steps[..k].iter().rev(), <[u8]>::last) == Some(false)
            && word_byte(steps[k + 1..].iter(), <[u8]>::first) == Some(true)
        {
            k += 1;
            continue;
        }
        let (capture, step, width) = match (&steps[k], steps.get(k + 2)) {
            (Step::Open(c), Some(Step::Close(d))) if c == d => (Some(*c), &steps[k + 1], 3),
            // A group of several steps writes where it opened and closed.
            (Step::Open(c), _) => {
                ops.push(Op::Open(*c));
                k += 1;
                continue;
            }
            (Step::Close(c), _) => {
                ops.push(Op::Close(*c));
                k += 1;
                continue;
            }
            (step, _) => (None, step, 1),
        };
        let next = steps[k + width..]
            .iter()
            .find(|s| !matches!(s, Step::Open(_) | Step::Close(_)))
            .or(after);
        if let Step::Choice(branches) = step
            && let [taken, empty] = branches.as_slice()
            && empty.is_empty()
        {
            ops.push(optional(taken, capture, next)?);
        } else if let Step::Choice(branches) = step
            && op(step, capture, None).is_err()
        {
            // Branches tried in order, as the regex tries them.
            let mut each = Vec::with_capacity(branches.len());
            // Each branch runs with what follows the choice after it.
            for b in branches {
                each.push(convert(b, next)?);
            }
            if let Some(c) = capture {
                ops.push(Op::Open(c));
            }
            ops.push(Op::Choice(each));
            if let Some(c) = capture {
                ops.push(Op::Close(c));
            }
        } else {
            match (capture, step) {
                // A literal, the end or a held loop can't write a capture:
                // the group's ends mark it.
                (Some(c), Step::Literal(_) | Step::End | Step::Loop { held: true, .. }) => {
                    ops.push(Op::Open(c));
                    ops.push(op(step, None, next)?);
                    ops.push(Op::Close(c));
                }
                _ => ops.push(op(step, capture, next)?),
            }
        }
        k += width;
    }
    Ok(ops)
}

/// An optional group `taken`. The code tries the group first, as the
/// regex does, and keeps it when it matches. Should what follows then miss,
/// the regex would try without the group, so the code hands that line over.
fn optional(
    taken: &[Step],
    group: Option<usize>,
    next: Option<&Step>,
) -> Result<super::spec::Op, &'static str> {
    // Untaken, the regex leaves the group's capture unset.
    if group.is_some() {
        return Err("a named optional group");
    }
    Ok(super::spec::Op::Optional(convert(taken, next)?))
}

/// `step` as one op, writing `capture`, with `next` the step after it.
fn op(
    step: &Step,
    group: Option<usize>,
    next: Option<&Step>,
) -> Result<super::spec::Op, &'static str> {
    use super::spec::Op;
    let pick = |own: Option<usize>| match (own, group) {
        (Some(_), Some(_)) => Err("a field inside a named group"),
        (own, group) => Ok(own.or(group)),
    };
    Ok(match step {
        Step::Literal(l) if group.is_none() => Op::Literal(l.clone()),
        Step::End if group.is_none() => Op::End,
        Step::Field {
            field,
            capture,
            alphabet,
            rest_nullable,
            then_end,
            ambiguous: None,
            ..
        } => Op::Field {
            index: FIELDS
                .iter()
                .position(|f| std::ptr::eq(f, *field))
                .ok_or("a field not in the table")?,
            capture: pick(*capture)?,
            alphabet: class_of(alphabet),
            then_end: *then_end,
            rest_nullable: *rest_nullable,
        },
        Step::Field {
            field,
            capture,
            alphabet,
            ambiguous: Some(a),
            ..
        } => Op::Settle {
            index: FIELDS
                .iter()
                .position(|f| std::ptr::eq(f, *field))
                .ok_or("a field not in the table")?,
            capture: pick(*capture)?,
            alphabet: class_of(alphabet),
            follow: class_of(&a.follow),
            eoi: a.eoi,
            open: a.open,
            unique: a.unique,
        },
        Step::Run {
            capture,
            class,
            min,
            max,
            lazy: false,
            next: follow,
            next_nullable,
            next_eoi,
            ..
        } => {
            let mut c = class_of(class);
            // A counted run of any character counts each byte, so a byte past
            // ASCII hands the line over.
            c.line &= *min <= 1 && max.is_none();
            // A fixed count has one end whatever follows.
            let mut overlap = class.set.clone();
            overlap.intersect(&follow.set);
            if *max != Some(*min) && !overlap.ranges().is_empty() {
                Op::GiveBack {
                    capture: pick(*capture)?,
                    class: c,
                    min: *min,
                    max: *max,
                    lazy: false,
                    gate: gate_of(follow, *next_nullable, *next_eoi),
                }
            } else {
                Op::Span {
                    capture: pick(*capture)?,
                    class: c,
                    min: *min,
                    max: *max,
                }
            }
        }
        Step::Run {
            capture,
            class,
            min,
            max: None,
            lazy: true,
            next: follow,
            next_nullable,
            next_eoi,
            ..
        } if *min <= 1 => match next {
            Some(Step::Literal(l)) if !l.is_empty() => Op::Until {
                capture: pick(*capture)?,
                class: class_of(class),
                min: *min,
                literal: l.clone(),
            },
            // No literal to search for: each end tried from the shortest.
            _ => Op::GiveBack {
                capture: pick(*capture)?,
                class: class_of(class),
                min: *min,
                max: None,
                lazy: true,
                gate: gate_of(follow, *next_nullable, *next_eoi),
            },
        },
        Step::Choice(branches) => alt(branches, group)?,
        Step::Look(_) => return Err("a zero-width check such as \\b"),
        Step::Loop { .. } if group.is_none() => loop_op(step)?,
        Step::Loop { .. } => return Err("a repeated group"),
        Step::Literal(_) | Step::End => return Err("a literal or end inside a named group"),
        _ => return Err("a step outside the compiled subset"),
    })
}

/// A loop step as an op: a repeat when it's held and a pass has one end,
/// else a loop of plain steps. Another pass or what follows the loop comes
/// after a pass, so its last step has no step that must match next.
fn loop_op(step: &Step) -> Result<super::spec::Op, &'static str> {
    use super::spec::Op;
    let Step::Loop {
        body,
        min,
        max,
        lazy,
        held,
        ..
    } = step
    else {
        unreachable!("invariant: op hands loop_op only a loop step");
    };
    // A held loop's passes run straight through when each has one end.
    let straight = if *held {
        one_end(body)
    } else {
        Err("a repeated group that isn't held")
    };
    let unheld = match straight {
        Ok(body) => {
            return Ok(Op::Repeat {
                body,
                min: *min,
                max: *max,
            });
        }
        Err(e) => e,
    };
    let passes = convert(body, None).and_then(|ops| {
        let backtracks = ops.iter().any(|o| {
            matches!(
                o,
                Op::Choice(_)
                    | Op::Optional(_)
                    | Op::GiveBack { .. }
                    | Op::Loop { .. }
                    | Op::Repeat { .. }
            )
        });
        if backtracks {
            Err("a repeated group of choices")
        } else {
            Ok(ops)
        }
    });
    match passes {
        Ok(body) => Ok(Op::Loop {
            body,
            min: *min,
            max: *max,
            lazy: *lazy,
        }),
        Err(_) if *held => Err(unheld),
        Err(e) => Err(e),
    }
}

/// `steps` as ops that each have one end, for a pass of a held loop: a choice
/// is a switch and a held loop a repeat.
fn one_end(steps: &[Step]) -> Result<Vec<super::spec::Op>, &'static str> {
    use super::spec::Op;
    let mut ops = Vec::with_capacity(steps.len());
    for step in steps {
        ops.push(match step {
            Step::Choice(branches) => switch(branches).or_else(|_| alt(branches, None))?,
            Step::Loop {
                body,
                min,
                max,
                held: true,
                ..
            } => Op::Repeat {
                body: one_end(body)?,
                min: *min,
                max: *max,
            },
            _ => match op(step, None, None)? {
                o @ (Op::Literal(_) | Op::Alt { .. } | Op::Field { .. } | Op::Span { .. }) => o,
                _ => return Err("a repeated group with more than one end a pass"),
            },
        });
    }
    Ok(ops)
}

/// A choice the next character decides: no branch matches nothing and no
/// two start with one character, so one branch at most can match.
fn switch(branches: &[Vec<Step>]) -> Result<super::spec::Op, &'static str> {
    let mut seen = Set::empty();
    let mut each = Vec::with_capacity(branches.len());
    for b in branches {
        let (first, nullable) = start_of(b, &mut Budget::new(MAX_CHECK_STEPS))?;
        let mut overlap = first.clone();
        overlap.intersect(&seen);
        if nullable || !overlap.ranges().is_empty() {
            return Err("a repeated choice whose branches start alike");
        }
        seen.union(&first);
        each.push(one_end(b)?);
    }
    Ok(super::spec::Op::Switch(each))
}

/// A choice between literals as an op.
fn alt(branches: &[Vec<Step>], group: Option<usize>) -> Result<super::spec::Op, &'static str> {
    let mut literals = Vec::with_capacity(branches.len());
    for b in branches {
        match b.as_slice() {
            [Step::Literal(l)] if !l.is_empty() => literals.push(l.clone()),
            _ => return Err("a choice that isn't between literals"),
        }
    }
    // Sorted, a literal that starts another starts the one after it.
    let mut sorted: Vec<&Vec<u8>> = literals.iter().collect();
    sorted.sort_unstable();
    if sorted.array_windows().any(|[a, b]| b.starts_with(a)) {
        return Err("a choice where one literal starts another");
    }
    Ok(super::spec::Op::Alt {
        capture: group,
        literals,
    })
}

/// `chars` as the byte tests generated code makes.
fn class_of(chars: &Chars) -> super::spec::Class {
    super::spec::Class {
        ascii: chars.ascii,
        other: chars.set.ranges().last().is_some_and(|r| r.end() > '\x7f'),
        line: chars.line,
    }
}

/// Where what follows a run can start, as generated code tests it.
fn gate_of(follow: &Chars, nullable: bool, eoi: bool) -> super::spec::Gate {
    super::spec::Gate {
        first: class_of(follow),
        eoi,
        open: nullable,
    }
}

/// `true` when any step opens a group.
fn opens(steps: &[Step]) -> bool {
    steps.iter().any(|s| match s {
        Step::Open(_) => true,
        Step::Choice(bs) => bs.iter().any(|b| opens(b)),
        Step::Loop { body, .. } => opens(body),
        _ => false,
    })
}

/// The rest of a pattern once a sequence finishes: the steps left in each
/// enclosing sequence, and the loops to go round again.
enum Cont<'a> {
    Steps {
        steps: &'a [Step],
        next: Option<&'a Self>,
    },
    /// Iteration `n` of a loop that started at `start` has just ended.
    Again {
        body: &'a [Step],
        recaptures: bool,
        min: usize,
        max: Option<usize>,
        lazy: bool,
        n: usize,
        start: usize,
        next: Option<&'a Self>,
    },
    /// A pass of a straight loop has ended: its end goes in [`Ctx::pass_end`].
    Pass,
}

/// Run what's left once a sequence finishes at `i`.
fn resume(cont: Option<&Cont<'_>>, i: usize, ctx: &mut Ctx<'_, '_>) -> Outcome {
    match cont {
        None => Outcome::Matched,
        Some(Cont::Steps { steps, next }) => seq(steps, *next, i, ctx),
        Some(&Cont::Again {
            body,
            recaptures,
            min,
            max,
            lazy,
            n,
            start,
            next,
        }) => repeat((body, recaptures), (min, max, lazy), n, start, i, next, ctx),
        Some(Cont::Pass) => {
            ctx.pass_end = i;
            Outcome::Matched
        }
    }
}

/// A loop at iteration `n`, ended at `i`: go round again or stop, in the
/// regex's order. An iteration that matched nothing ends the loop.
fn repeat(
    (body, recaptures): (&[Step], bool),
    (min, max, lazy): (usize, Option<usize>, bool),
    n: usize,
    start: usize,
    i: usize,
    next: Option<&Cont<'_>>,
    ctx: &mut Ctx<'_, '_>,
) -> Outcome {
    let empty = n > 0 && i == start;
    let more = !empty && max.is_none_or(|m| n < m);
    let stop = n >= min || empty;
    for go_on in if lazy { [false, true] } else { [true, false] } {
        let mark = ctx.caps.len();
        let out = if go_on {
            if !more {
                continue;
            }
            // Each pass nests the rest of the match inside it, so passes
            // would make the stack as deep as the record is long.
            if ctx.passes == MAX_PASSES {
                ctx.spent = true;
                return Outcome::Unsure;
            }
            let again = Cont::Again {
                body,
                recaptures,
                min,
                max,
                lazy,
                n: n + 1,
                start: i,
                next,
            };
            // The pass before may yet close, at another end, the groups this one opens.
            let opens = (recaptures && n > 0).then(|| ctx.opens.clone());
            ctx.passes += 1;
            let out = seq(body, Some(&again), i, ctx);
            ctx.passes -= 1;
            if let Some(opens) = opens {
                *ctx.opens = opens;
            }
            out
        } else {
            if !stop {
                continue;
            }
            resume(next, i, ctx)
        };
        match out {
            Outcome::NoMatch => ctx.caps.truncate(mark),
            done => return done,
        }
    }
    Outcome::NoMatch
}

struct Ctx<'h, 'c> {
    h: &'h [u8],
    caps: &'c mut Vec<(usize, Range<usize>)>,
    opens: &'c mut Vec<usize>,
    budget: usize,
    /// The budget ran out.
    spent: bool,
    /// Loop passes open now, up to [`MAX_PASSES`].
    passes: usize,
    /// Where the last pass of a straight loop ended.
    pass_end: usize,
    /// In a pass of a straight loop, which the steps never go back into.
    straight: bool,
    /// [`seq`] calls open now, up to [`MAX_OPEN`].
    depth: usize,
}

/// The most [`seq`] calls open at once. Each choice, run and field ahead
/// nests the rest of the match inside it, so a flat list of thousands would
/// take the stack as deep as the pattern is long. Past this the steps are
/// unsure and the regex answers.
const MAX_OPEN: usize = 512;

/// Spend `n` of the budget: 1 for a byte scanned, [`STEP`] for a step run or
/// an end tried. `false` once it's gone.
const fn charge(ctx: &mut Ctx<'_, '_>, n: usize) -> bool {
    if let Some(left) = ctx.budget.checked_sub(n) {
        ctx.budget = left;
        true
    } else {
        ctx.spent = true;
        false
    }
}

/// Run `steps` from `i`, then `cont`, or [`Outcome::Unsure`] past [`MAX_OPEN`].
fn seq(steps: &[Step], cont: Option<&Cont<'_>>, i: usize, ctx: &mut Ctx<'_, '_>) -> Outcome {
    if ctx.depth == MAX_OPEN {
        return Outcome::Unsure;
    }
    ctx.depth += 1;
    let out = seq_in(steps, cont, i, ctx);
    ctx.depth -= 1;
    out
}

/// [`seq`] within its depth.
fn seq_in(steps: &[Step], cont: Option<&Cont<'_>>, mut i: usize, ctx: &mut Ctx<'_, '_>) -> Outcome {
    let h = ctx.h;
    for (k, step) in steps.iter().enumerate() {
        if !charge(ctx, STEP) {
            return Outcome::Unsure;
        }
        match step {
            Step::Literal(l) => {
                if !h[i..].starts_with(l) {
                    return Outcome::NoMatch;
                }
                i += l.len();
            }
            Step::Open(c) => ctx.opens[*c] = i,
            Step::Look(look) => {
                if !holds(*look, h, i) {
                    return Outcome::NoMatch;
                }
            }
            Step::Close(c) => ctx.caps.push((*c, ctx.opens[*c]..i)),
            Step::LineEnd => {
                let line_end = |j: usize| j == h.len() || h[j] == b'\n';
                let terminator = [&b"\r\n"[..], b"\n", b"\r"]
                    .iter()
                    .any(|t| h[i..].starts_with(t) && line_end(i + t.len()));
                if !(line_end(i) || terminator) {
                    return Outcome::NoMatch;
                }
            }
            Step::End => {
                if i != h.len() {
                    return Outcome::NoMatch;
                }
            }
            Step::Field {
                field,
                capture,
                alphabet,
                rest_nullable,
                then_end,
                ambiguous,
                custom,
                ..
            } => {
                if let Some(a) = ambiguous {
                    match settled(
                        a,
                        (field, alphabet),
                        *capture,
                        (&steps[k + 1..], cont),
                        i,
                        ctx,
                    ) {
                        Ok(end) => {
                            if let Some(c) = capture {
                                ctx.caps.push((*c, i..end));
                            }
                            i = end;
                            continue;
                        }
                        Err(out) => return out,
                    }
                }
                let end = match (field.scan)(h, i) {
                    Scan::Defer => return Outcome::Unsure,
                    Scan::Match(end) if *custom && !can_end(h, i, end) => return Outcome::Unsure,
                    Scan::NoMatch => {
                        // A branch that fails still pays for what it read.
                        let read = alphabet.run(&h[i..]);
                        return if charge(ctx, read) {
                            Outcome::NoMatch
                        } else {
                            Outcome::Unsure
                        };
                    }
                    Scan::Match(end) => end,
                };
                if !charge(ctx, end - i) {
                    return Outcome::Unsure;
                }
                // When what follows can match nothing it succeeds from the
                // scanner's end, so the regex never moves that end. Otherwise
                // the regex could move it unless the field's characters stop
                // there.
                if *then_end {
                    if end != h.len() {
                        let read = alphabet.run(&h[i..]);
                        let run = i + read;
                        return if !charge(ctx, read) {
                            Outcome::Unsure
                        } else if run < h.len() {
                            Outcome::NoMatch
                        } else {
                            Outcome::Unsure
                        };
                    }
                } else if !*rest_nullable && char_at(h, end).is_some_and(|(c, _)| alphabet.has(c)) {
                    return Outcome::Unsure;
                }
                if let Some(c) = capture {
                    ctx.caps.push((*c, i..end));
                }
                i = end;
            }
            Step::Choice(branches) => {
                let after = Cont::Steps {
                    steps: &steps[k + 1..],
                    next: cont,
                };
                for b in branches {
                    let mark = ctx.caps.len();
                    match seq(b, Some(&after), i, ctx) {
                        Outcome::NoMatch => ctx.caps.truncate(mark),
                        done => return done,
                    }
                }
                return Outcome::NoMatch;
            }
            Step::Loop { straight: true, .. } => match straight_loop(step, i, ctx) {
                Ok(end) => i = end,
                Err(out) => return out,
            },
            Step::Loop {
                body,
                min,
                max,
                lazy,
                recaptures,
                ..
            } => {
                let after = Cont::Steps {
                    steps: &steps[k + 1..],
                    next: cont,
                };
                let body = (&**body, *recaptures);
                return repeat(body, (*min, *max, *lazy), 0, i, i, Some(&after), ctx);
            }
            Step::Run {
                capture,
                class,
                min,
                max: Some(max),
                ..
            } if min == max => match counted(class, *min, i, ctx) {
                Ok(end) => {
                    if let Some(c) = capture {
                        ctx.caps.push((*c, i..end));
                    }
                    i = end;
                }
                Err(out) => return out,
            },
            Step::Run { .. } => return run_class_step(step, &steps[k + 1..], cont, i, ctx),
        }
    }
    resume(cont, i, ctx)
}

/// The one end from `i` of `n` characters of `class`, which nothing after it comes back to.
#[inline]
fn counted(class: &Chars, n: usize, i: usize, ctx: &mut Ctx<'_, '_>) -> Result<usize, Outcome> {
    let (mut end, mut taken) = (i, 0);
    while let Some(w) = run_step(ctx.h, end, class, taken, Some(n)) {
        (end, taken) = (end + w, taken + 1);
    }
    if !charge(ctx, taken + 1) {
        return Err(Outcome::Unsure);
    }
    if taken < n {
        return Err(Outcome::NoMatch);
    }
    Ok(end)
}

/// Sort a match's captures by number, and a repeat's by start.
#[inline]
fn in_order(caps: &mut [(usize, Range<usize>)]) {
    // Only a group around another field, or a repeat, writes them out of order.
    if !caps.is_sorted_by(|(a, _), (b, _)| a < b) {
        caps.sort_unstable_by_key(|(c, at)| (*c, at.start));
    }
}

/// Whether text of `h`, valid UTF-8, that starts at `i` can end at `end`.
fn can_end(h: &[u8], i: usize, end: usize) -> bool {
    end > i && h.get(end).map_or(end == h.len(), |b| b & 0xC0 != 0x80)
}

/// The captures a straight loop keeps before it drops all but the last of each.
const MAX_REPEATED: usize = 1024;

/// A straight loop's passes from `i`, in turn: each has one end and the most
/// passes is the only count that can work, so none nests in the one before.
fn straight_loop(step: &Step, mut i: usize, ctx: &mut Ctx<'_, '_>) -> Result<usize, Outcome> {
    let Step::Loop { body, min, max, .. } = step else {
        unreachable!("invariant: seq hands straight_loop only a loop step");
    };
    let mut n = 0;
    let first = ctx.caps.len();
    let mut most = first + MAX_REPEATED;
    while max.is_none_or(|m| n < m) {
        if ctx.caps.len() > most {
            let mut last = ctx.caps.split_off(first);
            last.sort_unstable_by_key(|(c, at)| (*c, Reverse(at.start)));
            last.dedup_by_key(|(c, _)| *c);
            ctx.caps.append(&mut last);
            most = ctx.caps.len() + MAX_REPEATED;
        }
        let mark = ctx.caps.len();
        let outer = std::mem::replace(&mut ctx.straight, true);
        let pass = seq(body, Some(&Cont::Pass), i, ctx);
        ctx.straight = outer;
        match pass {
            Outcome::Matched if ctx.pass_end > i => (i, n) = (ctx.pass_end, n + 1),
            Outcome::Matched | Outcome::NoMatch => {
                ctx.caps.truncate(mark);
                break;
            }
            Outcome::Unsure => return Err(Outcome::Unsure),
        }
    }
    if n < *min {
        return Err(Outcome::NoMatch);
    }
    Ok(i)
}

/// A run step from `i`, then `rest`: its ends tried in the regex's order,
/// shortest first when lazy, longest first otherwise.
fn run_class_step(
    step: &Step,
    rest: &[Step],
    cont: Option<&Cont<'_>>,
    i: usize,
    ctx: &mut Ctx<'_, '_>,
) -> Outcome {
    let Step::Run {
        capture,
        class,
        min,
        max,
        lazy,
        next,
        skip,
        next_nullable,
        next_eoi,
        ..
    } = step
    else {
        unreachable!("invariant: seq hands run_class_step only a run step");
    };
    let h = ctx.h;
    let viable =
        |end: usize| *next_nullable || char_at(h, end).map_or(*next_eoi, |(c, _)| next.has(c));
    let (mut at, mut taken) = (i, 0);
    // No byte of `skip` is ever an end, so the run steps over it without a try.
    if *lazy {
        loop {
            if let Some(skip) = skip {
                let from = at;
                at += skip.run(h.get(at..).unwrap_or_default());
                taken += at - from;
                if !charge(ctx, at - from) {
                    return Outcome::Unsure;
                }
            }
            if !charge(ctx, STEP) {
                return Outcome::Unsure;
            }
            if taken >= *min
                && viable(at)
                && let Some(done) = take_end(rest, cont, *capture, i..at, ctx)
            {
                return done;
            }
            match run_step(h, at, class, taken, *max) {
                Some(w) => (at, taken) = (at + w, taken + 1),
                None => return Outcome::NoMatch,
            }
        }
    }
    if max.is_none() && *min <= 1 {
        // No count to keep: any end past the minimum will do.
        at += class.run(&h[i..]);
        if !charge(ctx, at - i + 1) {
            return Outcome::Unsure;
        }
        loop {
            if (at > i || *min == 0)
                && viable(at)
                && let Some(done) = take_end(rest, cont, *capture, i..at, ctx)
            {
                return done;
            }
            if let Some(skip) = skip {
                at -= skip.run_back(&h[i..at]);
            }
            if at == i {
                return Outcome::NoMatch;
            }
            at = char_start_before(h, at);
        }
    }
    while let Some(w) = run_step(h, at, class, taken, *max) {
        (at, taken) = (at + w, taken + 1);
    }
    if !charge(ctx, taken + 1) {
        return Outcome::Unsure;
    }
    while taken >= *min {
        if viable(at)
            && let Some(done) = take_end(rest, cont, *capture, i..at, ctx)
        {
            return done;
        }
        if taken == 0 {
            break;
        }
        at = char_start_before(h, at);
        taken -= 1;
    }
    Outcome::NoMatch
}

/// The width of the character at `at` when a run of `class` already
/// `count` long can take it. A byte that isn't valid UTF-8 ends the run, as
/// it does for the regex.
fn run_step(h: &[u8], at: usize, class: &Chars, count: usize, max: Option<usize>) -> Option<usize> {
    if max == Some(count) {
        return None;
    }
    let (c, w) = char_at(h, at)?;
    class.has(c).then_some(w)
}

/// The start of the character that ends at `at`.
const fn char_start_before(h: &[u8], at: usize) -> usize {
    let mut start = at - 1;
    while start > 0 && h[start] & 0xC0 == 0x80 {
        start -= 1;
    }
    start
}

/// Write `capture` over `span` and run `rest` from its end: the outcome
/// unless it's no match, which leaves `caps` as it found them.
fn take_end(
    rest: &[Step],
    cont: Option<&Cont<'_>>,
    capture: Option<usize>,
    span: Range<usize>,
    ctx: &mut Ctx<'_, '_>,
) -> Option<Outcome> {
    let mark = ctx.caps.len();
    let end = span.end;
    if let Some(c) = capture {
        ctx.caps.push((c, span));
    }
    match seq(rest, cont, end, ctx) {
        Outcome::NoMatch => {
            ctx.caps.truncate(mark);
            None
        }
        done => Some(done),
    }
}

/// The one end from `i` of a field that shares characters with what follows it, or what the
/// line comes to.
///
/// Where only a walk of the field's regex would say, the rest runs from the end the scan gives
/// first. The regex tries that end first, so a match from it is the regex's.
fn settled(
    a: &Ambiguous,
    (field, alphabet): (&Field, &Chars),
    capture: Option<usize>,
    (rest, cont): (&[Step], Option<&Cont<'_>>),
    i: usize,
    ctx: &mut Ctx<'_, '_>,
) -> Result<usize, Outcome> {
    let mut missed = None;
    let found = if let Some(found) = a.end(field, ctx.h, i, &mut ctx.budget) {
        found
    } else {
        match (field.scan)(ctx.h, i) {
            Scan::NoMatch => {
                // A branch that fails still pays for what it read.
                let read = alphabet.run(&ctx.h[i..]);
                let paid = charge(ctx, read);
                return Err(if paid {
                    Outcome::NoMatch
                } else {
                    Outcome::Unsure
                });
            }
            // The steps never go back into a pass of a straight loop, so its field needs one end.
            Scan::Match(end) if !ctx.straight && a.viable(ctx.h, end) => {
                if !charge(ctx, end - i) {
                    return Err(Outcome::Unsure);
                }
                if let Some(done) = take_end(rest, cont, capture, i..end, ctx) {
                    #[cfg(test)]
                    FIRST_ENDS.with(|n| n.set(n.get() + usize::from(done == Outcome::Matched)));
                    return Err(done);
                }
                missed = Some(end);
            }
            _ => {}
        }
        a.walked(ctx.h, i, &mut ctx.budget)
    };
    match found {
        End::At(end) if missed != Some(end) => Ok(end),
        End::At(_) | End::Nowhere => Err(Outcome::NoMatch),
        End::Unsure => Err(Outcome::Unsure),
        End::Spent => {
            ctx.spent = true;
            Err(Outcome::Unsure)
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The matches [`settled`] took from a scan's end on this thread.
    pub(super) static FIRST_ENDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Every character.
fn anything() -> Set {
    Set::new([regex_syntax::hir::ClassUnicodeRange::new('\0', char::MAX)])
}

/// Whether `look` holds at `i`, as the regex reads it.
fn holds(look: Look, h: &[u8], i: usize) -> bool {
    let word = |c: Option<(char, usize)>| c.is_some_and(|(c, _)| WORD.has(c));
    match look {
        Look::Word => word(char_before(h, i)) != word(char_at(h, i)),
        Look::Start => i == 0,
        Look::StartLine => i == 0 || h[i - 1] == b'\n',
        Look::EndLine => i == h.len() || h[i] == b'\n',
        Look::Edge(edge) => edge.holds(h, i),
    }
}

/// The characters of Rust's `\w`, which `\b` reads.
static WORD: std::sync::LazyLock<Chars> =
    std::sync::LazyLock::new(|| match regex_syntax::parse(r"\w").map(Hir::into_kind) {
        Ok(HirKind::Class(Class::Unicode(c))) => Chars::new(c),
        _ => unreachable!("invariant: \\w is a Unicode class"),
    });

/// Every character that isn't one of [`WORD`].
fn non_word() -> &'static Set {
    static NON_WORD: std::sync::LazyLock<Set> = std::sync::LazyLock::new(|| {
        let mut set = WORD.set.clone();
        set.negate();
        set
    });
    &NON_WORD
}

/// The character that ends just before `i`.
fn char_before(h: &[u8], i: usize) -> Option<(char, usize)> {
    if i == 0 {
        return None;
    }
    char_at(h, char_start_before(h, i))
}

/// Add every character a match of `hir` can hold.
fn add_alphabet(hir: &Hir, out: &mut Set) {
    match hir.kind() {
        HirKind::Literal(l) => add_literal(&l.0, out, false),
        HirKind::Class(c) => add_class(c, out),
        HirKind::Repetition(r) => add_alphabet(&r.sub, out),
        HirKind::Capture(c) => add_alphabet(&c.sub, out),
        HirKind::Concat(hs) | HirKind::Alternation(hs) => {
            for h in hs {
                add_alphabet(h, out);
            }
        }
        HirKind::Empty | HirKind::Look(_) => {}
    }
}

/// The ASCII that a match of `field` can hold before its first `%`.
pub(super) fn plain_ascii(field: &Field) -> u128 {
    let mut set = Set::empty();
    if let Ok(hir) = field_hir(field) {
        add_plain(&hir, &mut set);
    }
    Chars::new(set).ascii & !(1 << b'%')
}

/// Add the characters a match of `hir` can hold before its first `%`, and
/// maybe others. `false` when every match has a `%`.
fn add_plain(hir: &Hir, out: &mut Set) -> bool {
    match hir.kind() {
        HirKind::Literal(l) => {
            add_literal(&l.0, out, false);
            !l.0.contains(&b'%')
        }
        HirKind::Class(c) => {
            add_class(c, out);
            true
        }
        HirKind::Repetition(r) => add_plain(&r.sub, out) || r.min == 0,
        HirKind::Capture(c) => add_plain(&c.sub, out),
        HirKind::Concat(hs) => hs.iter().all(|h| add_plain(h, out)),
        HirKind::Alternation(hs) => {
            // Every branch adds its characters, so no short circuit.
            let mut plain = false;
            for h in hs {
                plain |= add_plain(h, out);
            }
            plain
        }
        HirKind::Empty | HirKind::Look(_) => true,
    }
}

/// Add the characters a match of `hir` can start with. `true` when it can
/// match nothing, so what follows can start the match too.
pub(super) fn add_first(hir: &Hir, out: &mut Set) -> bool {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => true,
        HirKind::Literal(l) => {
            add_literal(&l.0, out, true);
            l.0.is_empty()
        }
        HirKind::Class(c) => {
            add_class(c, out);
            false
        }
        HirKind::Repetition(r) => add_first(&r.sub, out) || r.min == 0,
        HirKind::Capture(c) => add_first(&c.sub, out),
        HirKind::Concat(hs) => hs.iter().all(|h| add_first(h, out)),
        HirKind::Alternation(hs) => {
            // Every branch adds its characters, so no short circuit.
            let mut nullable = false;
            for h in hs {
                nullable |= add_first(h, out);
            }
            nullable
        }
    }
}

/// [`add_first`] for a match that comes just after a word character: only the
/// characters that `gate` and the looks `hir` passes allow are added. Returns
/// whether `hir` can match nothing, and the characters that may come next when
/// it does.
fn add_first_after_word(hir: &Hir, gate: &Set, out: &mut Set) -> (bool, Set) {
    match hir.kind() {
        HirKind::Empty => (true, gate.clone()),
        HirKind::Look(look) => (true, narrowed(*look, gate)),
        HirKind::Literal(l) => {
            let mut first = Set::empty();
            add_literal(&l.0, &mut first, true);
            first.intersect(gate);
            out.union(&first);
            (l.0.is_empty(), gate.clone())
        }
        HirKind::Class(c) => {
            let mut first = Set::empty();
            add_class(c, &mut first);
            first.intersect(gate);
            out.union(&first);
            (false, Set::empty())
        }
        HirKind::Repetition(r) => {
            let (nullable, after) = add_first_after_word(&r.sub, gate, out);
            if r.min == 0 {
                (true, gate.clone())
            } else {
                (nullable, after)
            }
        }
        HirKind::Capture(c) => add_first_after_word(&c.sub, gate, out),
        HirKind::Concat(hs) => {
            let mut gate = gate.clone();
            for h in hs {
                let (nullable, after) = add_first_after_word(h, &gate, out);
                if !nullable {
                    return (false, Set::empty());
                }
                gate = after;
            }
            (true, gate)
        }
        HirKind::Alternation(hs) => {
            let mut nullable = false;
            let mut after = Set::empty();
            for h in hs {
                let (empty, next) = add_first_after_word(h, gate, out);
                if empty {
                    nullable = true;
                    after.union(&next);
                }
            }
            (nullable, after)
        }
    }
}

/// `gate` narrowed to the characters `look` lets come next after a word
/// character.
fn narrowed(look: regex_syntax::hir::Look, gate: &Set) -> Set {
    use regex_syntax::hir::Look as L;
    let ascii = || {
        use regex_syntax::hir::ClassUnicodeRange as R;
        Set::new([
            R::new('0', '9'),
            R::new('A', 'Z'),
            R::new('_', '_'),
            R::new('a', 'z'),
        ])
    };
    let allowed = match look {
        L::WordUnicode | L::WordEndUnicode | L::WordEndHalfUnicode => non_word().clone(),
        L::WordAscii | L::WordEndAscii | L::WordEndHalfAscii => {
            let mut set = ascii();
            set.negate();
            set
        }
        L::WordUnicodeNegate => WORD.set.clone(),
        L::WordAsciiNegate => ascii(),
        // A start holds after a line end or at the input's start, never after a
        // word character, and a word's start after a non-word character only.
        L::Start
        | L::StartLF
        | L::StartCRLF
        | L::WordStartAscii
        | L::WordStartUnicode
        | L::WordStartHalfAscii
        | L::WordStartHalfUnicode => Set::empty(),
        L::End | L::EndLF | L::EndCRLF => anything(),
    };
    let mut gate = gate.clone();
    gate.intersect(&allowed);
    gate
}

/// Whether every match of the field `field` ends in a word character.
fn last_is_word(field: &Field) -> bool {
    let Ok(hir) = field_hir(field) else {
        return false;
    };
    let mut last = Set::empty();
    if add_last(&hir, &mut last) {
        return false;
    }
    last.difference(&WORD.set);
    last.ranges().is_empty()
}

/// Add the characters a match of `hir` can end with: [`add_first`] from the
/// back. `true` when it can match nothing.
fn add_last(hir: &Hir, out: &mut Set) -> bool {
    use regex_syntax::hir::ClassUnicodeRange as R;
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => true,
        HirKind::Literal(l) => {
            match std::str::from_utf8(&l.0) {
                Ok(t) => {
                    if let Some(c) = t.chars().next_back() {
                        out.push(R::new(c, c));
                    }
                }
                Err(_) => out.push(R::new('\u{80}', char::MAX)),
            }
            l.0.is_empty()
        }
        HirKind::Class(c) => {
            add_class(c, out);
            false
        }
        HirKind::Repetition(r) => add_last(&r.sub, out) || r.min == 0,
        HirKind::Capture(c) => add_last(&c.sub, out),
        HirKind::Concat(hs) => hs.iter().rev().all(|h| add_last(h, out)),
        HirKind::Alternation(hs) => {
            let mut nullable = false;
            for h in hs {
                nullable |= add_last(h, out);
            }
            nullable
        }
    }
}

/// A literal's characters, or only its first. Bytes that aren't UTF-8 stand
/// for every non-ASCII character.
fn add_literal(bytes: &[u8], out: &mut Set, first_only: bool) {
    use regex_syntax::hir::ClassUnicodeRange as R;
    match std::str::from_utf8(bytes) {
        Ok(t) => {
            for c in t.chars().take(if first_only { 1 } else { usize::MAX }) {
                out.push(R::new(c, c));
            }
        }
        Err(_) => out.push(R::new('\u{80}', char::MAX)),
    }
}

fn add_class(class: &Class, out: &mut Set) {
    use regex_syntax::hir::ClassUnicodeRange as R;
    match class {
        Class::Unicode(c) => out.union(c),
        Class::Bytes(c) => {
            for r in c.ranges() {
                if r.end() < 0x80 {
                    out.push(R::new(char::from(r.start()), char::from(r.end())));
                } else {
                    out.push(R::new(char::from(r.start().min(0x7F)), char::MAX));
                }
            }
        }
    }
}

/// `true` when `c` is in `set`.
fn contains(set: &Set, c: char) -> bool {
    set.ranges()
        .binary_search_by(|r| {
            if r.end() < c {
                std::cmp::Ordering::Less
            } else if r.start() > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}
