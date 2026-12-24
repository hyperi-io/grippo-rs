// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/spec.rs
// Purpose:   A lowered pattern as ops for generated code, and the parser around it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The build-time back end: `grippo_macros::grok!` turns a pattern into Rust
//! from the [`Op`] list here, and [`Compiled`] runs that code with the
//! regex behind it.
//!
//! Every op leaves at most one place the regex could end it, so the generated
//! code makes no choice the regex might make differently. A pattern outside
//! that subset isn't compiled: [`ops`] says why.

use std::ops::Range;

use super::ends::{self, End};
use super::plan::STEP as PLAN_STEP;
use super::{Capture, Dialect, Grok, GrokBuildError, Library, expand, inline_definitions};
use crate::sub::grok::cost::Cost;
use crate::sub::grok::parse::{FieldSink, ParseError, Parsed, Parser};
use crate::sub::grok::strmatch::Signature;
use crate::sub::grok::tier::Tier;

#[doc(hidden)]
pub use memchr::{memchr, memmem};

/// The most fields a compiled pattern writes.
pub const MAX_CAPTURES: usize = 64;

/// A capture no op wrote.
#[doc(hidden)]
pub const UNSET: (usize, usize) = (usize::MAX, usize::MAX);

/// The most passes of a repeated group open at once, in the steps and in
/// generated code. Each pass nests the rest of the match inside it, so this
/// bounds the stack and the record's length doesn't.
///
/// A held loop with one end a pass runs its passes in turn, with no bound.
pub const MAX_PASSES: usize = 128;

/// What a continuation entered or a try that failed costs generated code's
/// work budget, where a byte scanned costs 1: the steps' own unit.
pub const STEP: usize = PLAN_STEP;

/// A character class, for a byte test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    /// Its ASCII members, a bit each.
    pub ascii: u128,
    /// It holds characters past ASCII.
    pub other: bool,
    /// It's every character but a newline.
    pub line: bool,
}

/// What the rest of a pattern can start with, from one point. It admits a
/// position the rest then fails at, and never turns away one it could match
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate {
    /// Characters the rest can start with.
    pub first: Class,
    /// The rest can match once the input has ended.
    pub eoi: bool,
    /// The rest may match nothing, so every position is admitted.
    pub open: bool,
}

/// One step of a compiled pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Op {
    /// These bytes.
    Literal(Vec<u8>),
    /// One of these literals, none a prefix of another.
    Alt {
        /// The capture it writes.
        capture: Option<usize>,
        /// The literals, in the pattern's order.
        literals: Vec<Vec<u8>>,
    },
    /// A native field scanner.
    Field {
        /// Its place in [`crate::sub::grok::field::FIELDS`].
        index: usize,
        /// The capture it writes.
        capture: Option<usize>,
        /// Every character the field can hold.
        alphabet: Class,
        /// What follows is the end of the input.
        then_end: bool,
        /// What follows may match nothing.
        rest_nullable: bool,
    },
    /// A field whose characters overlap what follows, settled per line: of
    /// the ends its regex allows, the one where what follows can start.
    Settle {
        /// Its place in [`crate::sub::grok::field::FIELDS`].
        index: usize,
        /// The capture it writes.
        capture: Option<usize>,
        /// Every character the field can hold.
        alphabet: Class,
        /// Characters what follows can start with.
        follow: Class,
        /// What follows can match once the input has ended.
        eoi: bool,
        /// What follows may match nothing, so every end will do.
        open: bool,
        /// No input gives the field two ends where what follows can start:
        /// the scanner's end is the one when what follows admits it.
        unique: bool,
    },
    /// A greedy run of one class that what follows can't start with.
    Span {
        /// The capture it writes.
        capture: Option<usize>,
        /// The class.
        class: Class,
        /// Fewest characters.
        min: usize,
        /// Most characters.
        max: Option<usize>,
    },
    /// A run of one class that what follows can start with: the longest end
    /// where the rest of its sequence matches, or the shortest when lazy.
    GiveBack {
        /// The capture it writes.
        capture: Option<usize>,
        /// The class.
        class: Class,
        /// Fewest characters.
        min: usize,
        /// Most characters.
        max: Option<usize>,
        /// The shortest end first.
        lazy: bool,
        /// Where the rest can start: an end it turns away isn't tried.
        gate: Gate,
    },
    /// A lazy run of one class up to the first `literal`, which the next op
    /// reads.
    Until {
        /// The capture it writes.
        capture: Option<usize>,
        /// The class.
        class: Class,
        /// Fewest characters, 0 or 1.
        min: usize,
        /// The literal that ends it.
        literal: Vec<u8>,
    },
    /// An optional group: these ops when they match, else nothing. After a
    /// taken group a miss is the regex's to settle.
    Optional(Vec<Self>),
    /// Branches tried in order: the first that matches is kept, and after it
    /// a miss is the regex's to settle. An empty branch always matches.
    Choice(Vec<Vec<Self>>),
    /// A group of ops repeated `min` to `max` times, the most first unless
    /// lazy, each count tried with the rest of the sequence after it.
    Loop {
        /// The ops repeated, with no choice, group or run that gives back.
        body: Vec<Self>,
        /// Fewest passes.
        min: usize,
        /// Most passes.
        max: Option<usize>,
        /// The fewest passes first.
        lazy: bool,
    },
    /// A group repeated as often as it matches, up to `max`. What follows
    /// can't start where a pass starts and each pass has one end, so the most
    /// passes is the only count the regex keeps.
    Repeat {
        /// The ops of one pass, each with one end.
        body: Vec<Self>,
        /// Fewest passes.
        min: usize,
        /// Most passes.
        max: Option<usize>,
    },
    /// Branches no two of which start with one character, each with one
    /// end: the one that matches is the only one that could.
    Switch(Vec<Vec<Self>>),
    /// Where this capture starts, for a group of several ops.
    Open(usize),
    /// Where this capture ends.
    Close(usize),
    /// The end of the input.
    End,
}

/// What generated code made of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Steps {
    /// The regex's answer: the captures were written.
    Matched,
    /// The regex can't match either.
    NoMatch,
    /// Only the regex can say.
    Unsure,
    /// The code backtracked past its cap for a line this long, so the regex
    /// decides.
    Spent,
}

/// Where generated code is in a line.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Walk {
    /// The furthest byte read at a failure: a miss stands once the bytes before
    /// it are UTF-8.
    pub far: usize,
    /// Failed tries left before the code gives the line up.
    pub fuel: usize,
    /// Passes of repeated groups open now, up to [`MAX_PASSES`].
    pub open: usize,
}

impl Walk {
    /// The start of a line `len` bytes long, for a pattern of `size` ops, with a
    /// first try's budget in the steps' units.
    #[must_use]
    pub const fn new(len: usize, size: usize) -> Self {
        Self {
            far: 0,
            fuel: super::plan::fuel(len, size),
            open: 0,
        }
    }
}

/// Why generated code left a line to the regex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Undecided {
    /// It read characters or ends it can't judge.
    Unsure,
    /// It spent its backtracking cap.
    Spent,
}

/// The ops for `pattern`, and the fields its captures write, or why it
/// doesn't compile. The pattern is in the Rust dialect, against the stock
/// library.
///
/// # Errors
///
/// What kept the pattern from compiling.
pub fn ops(pattern: &str) -> Result<(Vec<Op>, Vec<Capture>), String> {
    let stock = Library::default();
    let (pattern, library) = inline_definitions(pattern, &stock, Dialect::Rust);
    let expanded = expand(&pattern, &library, Dialect::Rust).map_err(|e| e.to_string())?;
    if expanded.captures.len() > MAX_CAPTURES {
        return Err(format!("more than {MAX_CAPTURES} captures"));
    }
    let plan = super::plan::Plan::lower(&pattern, &library, Dialect::Rust, super::Span::Part)?;
    let ops = plan.ops()?;
    Ok((ops, expanded.captures))
}

/// Run `f` on `n` capture slots, all unset. Most patterns fit in 8, which
/// saves filling all 64 on every line.
fn with_caps<R>(n: usize, f: impl FnOnce(&mut [(usize, usize)]) -> R) -> R {
    if n <= 8 {
        f(&mut [UNSET; 8][..n])
    } else if n <= 32 {
        f(&mut [UNSET; 32][..n])
    } else {
        f(&mut [UNSET; MAX_CAPTURES][..n])
    }
}

/// What generated code `steps` makes of `input`, with each capture written
/// to `out` on a match. `Err` when only the regex can say.
pub(super) fn run_steps<'a>(
    steps: fn(&[u8], &mut [(usize, usize)]) -> Steps,
    captures: &[Capture],
    input: &'a [u8],
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, Undecided> {
    with_caps(captures.len(), |caps| match steps(input, caps) {
        Steps::Matched => {
            for (c, &(start, end)) in captures.iter().zip(caps.iter()) {
                // A capture in an optional group that wasn't taken.
                if start != usize::MAX {
                    c.write(&input[start..end], out);
                }
            }
            Ok(Parsed::Done)
        }
        Steps::NoMatch => Ok(Parsed::NoMatch),
        Steps::Spent => Err(Undecided::Spent),
        Steps::Unsure => Err(Undecided::Unsure),
    })
}

/// Generated code for one pattern, with the regex behind it for a line the
/// code can't settle.
pub struct Compiled {
    grok: Grok,
    captures: Vec<Capture>,
    steps: fn(&[u8], &mut [(usize, usize)]) -> Steps,
}

impl std::fmt::Debug for Compiled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiled")
            .field("grok", &self.grok)
            .finish_non_exhaustive()
    }
}

impl Compiled {
    /// Wrap `steps`, the code `grippo_macros::grok!` wrote for `pattern`.
    ///
    /// # Errors
    ///
    /// [`GrokBuildError`] when the pattern doesn't build as a [`Grok`].
    #[doc(hidden)]
    pub fn new(
        name: &str,
        pattern: &str,
        steps: fn(&[u8], &mut [(usize, usize)]) -> Steps,
    ) -> Result<Self, GrokBuildError> {
        let grok = Grok::builder(name).pattern(pattern).build()?;
        // The code was written for a pattern that lowers, which a lone one
        // on the stock library always does.
        let captures = grok
            .native_captures()
            .filter(|captures| captures.len() <= MAX_CAPTURES)
            .ok_or(GrokBuildError::NotNative {
                index: 0,
                reason: "a pattern that runs on the regex, or has more than 64 captures",
                hint: "Compile only a pattern that lowers",
            })?
            .to_vec();
        Ok(Self {
            grok,
            captures,
            steps,
        })
    }

    /// What the generated code alone makes of `input`, with no regex.
    #[must_use]
    pub fn steps(&self, input: &[u8]) -> Steps {
        with_caps(self.captures.len(), |caps| (self.steps)(input, caps))
    }

    /// The parser behind the generated code.
    #[must_use]
    pub const fn grok(&self) -> &Grok {
        &self.grok
    }
}

impl Parser for Compiled {
    fn name(&self) -> &str {
        self.grok.name()
    }

    fn tier(&self) -> Tier {
        self.grok.tier()
    }

    fn signature(&self) -> &Signature {
        self.grok.signature()
    }

    fn hands_on_body(&self) -> bool {
        false
    }

    fn cost(&self) -> Option<Cost> {
        self.grok.cost()
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        if let Ok(parsed) = run_steps(self.steps, &self.captures, input, out) {
            self.grok.count_field(None);
            return Ok(parsed);
        }
        self.grok.parse(input, out)
    }

    fn parse_counted<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        counts: &mut crate::sub::grok::parse::ParserCounts,
    ) -> Result<Parsed, ParseError> {
        if let Ok(parsed) = run_steps(self.steps, &self.captures, input, out) {
            self.grok.count_field(Some(counts));
            return Ok(parsed);
        }
        self.grok.parse_counted(input, out, counts)
    }
}

/// The one end of field `index` from `at` where what follows can start:
/// `Some(Ok(end))`, `Some(Err(()))` when there's none, `None` when only the
/// regex can say. The DFA's bytes come off `fuel`, the line's work budget, and
/// `None` with `fuel` at 0 means it ran out.
#[doc(hidden)]
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "what generated code knows at the op"
)]
pub fn settle(
    index: usize,
    h: &[u8],
    at: usize,
    alphabet: Class,
    follow: Class,
    eoi: bool,
    open: bool,
    unique: bool,
    fuel: &mut usize,
) -> Option<Result<usize, ()>> {
    let ends = ends::at(index)?;
    let unsure = std::cell::Cell::new(false);
    let viable = |p: usize| {
        if open {
            return true;
        }
        match h.get(p) {
            None => eoi,
            Some(&b) if b < 0x80 => (follow.ascii >> b) & 1 == 1,
            Some(_) => {
                unsure.set(unsure.get() || follow.other);
                false
            }
        }
    };
    let mut budget = *fuel;
    let end = if let Some(end) = ends.sole(h, at, &mut budget, viable) {
        end
    } else {
        // The scanner is exact to the field's regex, so a field it can't start
        // has no end to settle, and a miss skips the DFA walk. A miss pays for
        // what the scanner read.
        let scanned = match scan(index, h, at, alphabet) {
            crate::sub::grok::field::Scan::NoMatch => {
                return pay_read(h, at, alphabet, fuel).then_some(Err(()));
            }
            crate::sub::grok::field::Scan::Match(end) => Some(end),
            crate::sub::grok::field::Scan::Defer => None,
        };
        let gap = |h: &[u8]| {
            let gap = ends.plain & !follow.ascii;
            let held = |&&b: &&u8| b < 0x80 && gap >> b & 1 == 1;
            h.iter().take_while(held).count()
        };
        let known = if unique || open {
            Ok(scanned.filter(|_| unique))
        } else {
            match ends.lone_place(h, at, (follow.ascii, eoi), gap, &mut budget) {
                End::At(place) => Ok(scanned.filter(|&end| place == end)),
                End::Unsure => Ok(None),
                end => Err(end),
            }
        };
        known.map_or_else(
            |end| end,
            |known| ends.only(h, at, &mut budget, known, viable),
        )
    };
    *fuel = if matches!(end, End::Spent) { 0 } else { budget };
    if unsure.get() {
        return None;
    }
    match end {
        End::At(end) => Some(Ok(end)),
        End::Nowhere => Some(Err(())),
        End::Unsure | End::Spent => None,
    }
}

#[cfg(feature = "grok-meter")]
thread_local! {
    static READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static MATCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Field `index`'s scan from `at`.
#[cfg(not(feature = "grok-meter"))]
#[doc(hidden)]
#[must_use]
#[inline]
pub fn scan(index: usize, h: &[u8], at: usize, _alphabet: Class) -> crate::sub::grok::field::Scan {
    crate::sub::grok::field::FIELDS
        .get(index)
        .map_or(crate::sub::grok::field::Scan::Defer, |field| {
            (field.scan)(h, at)
        })
}

/// Field `index`'s scan from `at` on a slice cut one byte past the run of
/// `alphabet` bytes, so the scanner can't read what the charge for a miss
/// doesn't cover. The slice lengths are what [`meter_read`] sums.
#[cfg(feature = "grok-meter")]
#[doc(hidden)]
#[must_use]
pub fn scan(index: usize, h: &[u8], at: usize, alphabet: Class) -> crate::sub::grok::field::Scan {
    let Some(field) = crate::sub::grok::field::FIELDS.get(index) else {
        return crate::sub::grok::field::Scan::Defer;
    };
    let end = reach(h, at, alphabet);
    READ.with(|r| r.set(r.get() + end.saturating_sub(at)));
    let scanned = (field.scan)(h.get(..end).unwrap_or(h), at);
    if matches!(scanned, crate::sub::grok::field::Scan::Match(_)) {
        MATCHED.with(|m| m.set(m.get() + 1));
    }
    scanned
}

/// The scans that matched on this thread since [`meter_reset`].
#[cfg(feature = "grok-meter")]
#[doc(hidden)]
#[must_use]
pub fn meter_matched() -> usize {
    MATCHED.with(std::cell::Cell::get)
}

/// The end of the slice a scan from `at` may read: past the run of
/// `alphabet` bytes, the byte that stops it and the rest of that character.
#[cfg(any(test, feature = "grok-meter"))]
pub(super) fn reach(h: &[u8], at: usize, alphabet: Class) -> usize {
    let member = |b: u8| {
        if b < 0x80 {
            (alphabet.ascii >> b) & 1 == 1
        } else {
            alphabet.other
        }
    };
    let mut end = at;
    while h.get(end).is_some_and(|&b| member(b)) {
        end += 1;
    }
    end = (end + 1).min(h.len());
    while h.get(end).is_some_and(|&b| b & 0xC0 == 0x80) {
        end += 1;
    }
    end
}

/// The bytes the scanners were handed and [`pay_read`] read, on this thread
/// since [`meter_reset`].
#[cfg(feature = "grok-meter")]
#[doc(hidden)]
#[must_use]
pub fn meter_read() -> usize {
    READ.with(std::cell::Cell::get)
}

/// Start the count of [`meter_read`] from 0.
#[cfg(feature = "grok-meter")]
#[doc(hidden)]
pub fn meter_reset() {
    READ.with(|r| r.set(0));
    MATCHED.with(|m| m.set(0));
}

/// Take off `fuel` what a field scan that missed at `at` read: the run of
/// `alphabet` bytes from there and the byte that stopped it, since a scanner
/// can't read past the first byte no match holds. `false`, with `fuel` at 0,
/// when it is short. Reads no more than `fuel` bytes to find out.
#[doc(hidden)]
#[must_use]
#[inline]
pub fn pay_read(h: &[u8], at: usize, alphabet: Class, fuel: &mut usize) -> bool {
    let run = h.get(at..).unwrap_or_default();
    let room = run.len().min(fuel.saturating_add(1));
    let mut read = 0;
    while read < room {
        let Some(&b) = run.get(read) else { break };
        let member = if b < 0x80 {
            (alphabet.ascii >> b) & 1 == 1
        } else {
            alphabet.other
        };
        if !member {
            break;
        }
        read += 1;
    }
    #[cfg(feature = "grok-meter")]
    READ.with(|r| r.set(r.get() + read + 1));
    if let Some(left) = fuel.checked_sub(read + 1) {
        *fuel = left;
        true
    } else {
        *fuel = 0;
        false
    }
}

/// Where `literal` first starts in `h` from `from`, no further than `last`.
#[doc(hidden)]
#[must_use]
pub fn find(h: &[u8], from: usize, last: usize, literal: &[u8]) -> Option<usize> {
    let hay = h.get(from..last.saturating_add(literal.len()).min(h.len()))?;
    let at = match literal {
        [b] => memchr(*b, hay)?,
        _ => memmem::find(hay, literal)?,
    };
    Some(from + at)
}

/// `range` as the pair the generated code writes.
#[doc(hidden)]
#[must_use]
pub const fn pair(range: Range<usize>) -> (usize, usize) {
    (range.start, range.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LETTERS: Class = Class {
        ascii: ((1_u128 << 26) - 1) << b'a',
        other: false,
        line: false,
    };

    /// A missed scan pays the run it read and the byte that stopped it, and
    /// never reads past the fuel to say so.
    #[test]
    fn a_missed_scan_pays_for_its_run_within_the_fuel() {
        // (haystack, from, fuel, paid, fuel left)
        let rows: [(&[u8], usize, usize, bool, usize); 8] = [
            (b"abc!", 0, 10, true, 6),
            (b"abc!", 3, 10, true, 9),
            (b"abc", 0, 10, true, 6),
            (b"abc!", 0, 4, true, 0),
            (b"abc!", 0, 3, false, 0),
            (b"!", 0, 0, false, 0),
            (b"abc", 9, 5, true, 4),
            (b"", 0, 1, true, 0),
        ];
        for (h, from, fuel, paid, left) in rows {
            let mut f = fuel;
            assert_eq!(
                (pay_read(h, from, LETTERS, &mut f), f),
                (paid, left),
                "{h:?} from {from} on {fuel}"
            );
        }
        // A run longer than the fuel is not read to its end.
        let long = vec![b'a'; 1 << 20];
        let mut fuel = 100;
        assert!(!pay_read(&long, 0, LETTERS, &mut fuel));
        assert_eq!(fuel, 0);
    }
}
