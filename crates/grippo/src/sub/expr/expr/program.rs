// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/program.rs
// Purpose:   A lowered CEL predicate and its evaluation over raw JSON
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A parsed expression lowered to field slots and leaf checks, evaluated in
//! cel's three values: true, false and error.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;
use std::ops::{ControlFlow, Range};
use std::slice;

use crate::sub::core::{ErrorClass, Value};
use crate::sub::kernel::kernel::digits;
use indexmap::{IndexMap, IndexSet};
use memchr::memmem::Finder;

use crate::sub::expr::record::{
    Json, Kind, Miss, PlainLiteral, Reads, ReadsBuilder, Record, Slot as PathSlot, Stage,
};
use crate::sub::expr::strmatch::StrMatcher;

#[cfg(feature = "expr-cel")]
use super::fallback::CelProgram;
use super::lex::{self, Lexed};
use super::parse::{self, Ast, Cmp, Func, Lit, Method, Path, RefusalError};
use super::value::{EvalError, read_error};

/// The most distinct field paths, prefixes included, one program reads.
pub const MAX_FIELDS: usize = 16;

/// What an expression gives for one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The expression holds.
    True,
    /// The expression doesn't hold.
    False,
    /// cel would raise this error. A caller that only filters treats it as false.
    Error(EvalError),
}

/// How [`Program::compile_with`] lowers.
///
/// A later release can add an option, so outside grippo an `Options` is
/// built from [`Options::default`] and its setters, or by setting fields on
/// a default, never as a struct literal:
///
/// ```
/// use grippo::expr::{Fallback, Options};
///
/// let options = Options::default().with_allow_regex(true).with_fallback(Fallback::Cel);
/// let mut same = Options::default();
/// same.allow_regex = true;
/// same.fallback = Fallback::Cel;
/// assert_eq!(options.allow_regex, same.allow_regex);
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a separate choice a caller opts into"
)]
pub struct Options {
    /// Lower `matches()` onto strmatch. Off by default, since a regex in a
    /// filter is a policy a caller opts into.
    pub allow_regex: bool,
    /// Read `has(name)` on a bare name as "the record has this root field".
    /// Off by default, since cel refuses `has()` without a member. Both
    /// engines read it.
    pub root_presence: bool,
    /// Read `has(a.b)` as false when `a` is absent. Off by default, since cel
    /// raises an error for an absent parent. Both engines read it.
    pub missing_parent_false: bool,
    /// Read `a.b` as the root key `a.b` when the record has one, before the
    /// field `b` of `a`, as cel does. Off by default, since probing those keys
    /// costs a filter that reads several paths extra instructions. Both
    /// engines read it.
    pub dotted_root_keys: bool,
    /// What happens to text outside the lowered subset.
    pub fallback: Fallback,
    /// Check that a raw JSON record is one whole JSON value before reading
    /// it, so a stray comma or any fault after the value found is an
    /// [`EvalError::Malformed`] error, as a parser rejects the record. Off by
    /// default, since the scan costs 3 to 4 times a read of the record: 13,981
    /// instructions on a record of 15 fields, where a read of one key takes
    /// 4,928.
    ///
    /// With it off, a record that opens as an object is still refused when its
    /// last byte but white space isn't `}`. That passes a record cut short
    /// that ends in an inner value's `}`, text after the record that ends in
    /// `}`, two objects in a row, and a trailing comma.
    pub whole_record: bool,
    /// The developer's functions, which a text that calls one runs with.
    #[cfg(feature = "expr-cel")]
    pub(in crate::sub::expr) functions: super::own::Functions,
}

impl Options {
    /// Sets `whole_record`.
    #[must_use]
    pub const fn with_whole_record(mut self, on: bool) -> Self {
        self.whole_record = on;
        self
    }

    /// Sets `allow_regex`.
    #[must_use]
    pub const fn with_allow_regex(mut self, on: bool) -> Self {
        self.allow_regex = on;
        self
    }

    /// Sets `root_presence`.
    #[must_use]
    pub const fn with_root_presence(mut self, on: bool) -> Self {
        self.root_presence = on;
        self
    }

    /// Sets `missing_parent_false`.
    #[must_use]
    pub const fn with_missing_parent_false(mut self, on: bool) -> Self {
        self.missing_parent_false = on;
        self
    }

    /// Sets `dotted_root_keys`.
    #[must_use]
    pub const fn with_dotted_root_keys(mut self, on: bool) -> Self {
        self.dotted_root_keys = on;
        self
    }

    /// Sets `fallback`.
    #[must_use]
    pub const fn with_fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = fallback;
        self
    }
}

/// What [`Program::compile_with`] does with text outside the lowered subset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fallback {
    /// It's a [`RefusalError`].
    #[default]
    Refuse,
    /// It runs on cel-rust when its refusal is classed
    /// [`ErrorClass::Refused`], or it needs more field paths than one program
    /// holds, which cel has no limit on. A malformed text, or one past any other
    /// limit, stays the lowering's [`RefusalError`]. Without the `expr-cel` feature it's a
    /// [`RefusalError`] naming the feature. `matches()` still needs
    /// `Options::allow_regex`.
    ///
    /// Each field path the text reads, and each `has()` of one, is read as
    /// the lowering reads it under the other options, so text means the same
    /// on either engine. A field that doesn't read is an error only where
    /// cel uses it.
    Cel,
}

/// Which engine runs a compiled expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Engine {
    /// grippo's own checks, with no interpreter.
    Lowered,
    /// cel-rust's interpreter, for text outside the lowered subset, under
    /// [`Fallback::Cel`].
    Cel,
}

/// The refusal for text that needs [`Fallback::Cel`] in a build without the
/// `expr-cel` feature, or `lowered` when the text is malformed or too deep
/// for cel too.
#[cfg(not(feature = "expr-cel"))]
pub(super) fn no_cel(text: &str, lowered: RefusalError) -> RefusalError {
    if !matches!(lowered.kind, ErrorClass::Refused) {
        return lowered;
    }
    RefusalError::new(
        0..text.len(),
        Cow::Borrowed("Fallback::Cel, which runs only with the expr-cel feature"),
        ErrorClass::Refused,
    )
}

/// [`ErrorClass::Limit`] for text past cel's nesting limit, else
/// [`ErrorClass::Malformed`].
#[cfg(feature = "expr-cel")]
pub(super) fn parse_class(errors: &cel::ParseErrors) -> ErrorClass {
    if errors.errors.iter().any(past_depth) {
        ErrorClass::Limit
    } else {
        ErrorClass::Malformed
    }
}

/// Whether `error` is cel's for text past its nesting limit, which its grammar
/// reports as a syntax error. Any other message may quote the text.
#[cfg(feature = "expr-cel")]
pub(super) fn past_depth(error: &cel::ParseError) -> bool {
    ["Recursion limit of ", "Syntax error: OtherError("]
        .iter()
        .any(|start| error.msg.starts_with(start))
}

/// A CEL expression lowered to checks over a record's fields.
#[derive(Debug)]
pub struct Program {
    pub(super) slots: Vec<Slot>,
    root: Node,
    plan: Plan,
    /// Check a raw JSON record is whole before reading it.
    whole_record: bool,
    /// `root` is one leaf that reads one slot, the plan's one read.
    one_leaf: bool,
    /// The terms of a root `&&` or `||` each path of the plan gives an answer
    /// to, by position. Empty where [`Program::matches`] can't stop early.
    terms: Box<[Box<[u8]>]>,
    /// The frame places a record's reads use: the slots, then the probes
    /// from `reads.probe_base` when there are any.
    frame_len: usize,
    /// Each field path the text reads, as [`Program::reads`] lists them.
    inputs: Box<[Box<[String]>]>,
    /// The interpreter that runs the text in place of `root`.
    #[cfg(feature = "expr-cel")]
    pub(super) cel: Option<Box<CelProgram>>,
}

/// The slots leaves read and the root keys `has()` probes, as one compiled
/// set of paths.
#[derive(Debug)]
pub(super) struct Plan {
    reads: Reads,
    /// Each path's first place in the frame: a slot or a probe.
    places: Box<[usize]>,
    /// A path's second place and its first, where a root key is read and
    /// probed, copied once the first is filled.
    copies: Box<[(usize, usize)]>,
    /// The probes of root keys holding a dot, which outrank the nested
    /// reads of the same names.
    joined: Box<[usize]>,
    /// Each slot's probes of root keys holding a dot that outrank its nested
    /// read, one bit a probe from `probe_base`: its own and its parents'.
    guards: Box<[u64]>,
    /// Where the probes start in the frame, after the slots.
    probe_base: usize,
    /// Each frame place's path in `reads`, `None` for a place with none.
    path_of: Box<[Option<usize>]>,
    /// Each probe's root key, from `probe_base`. The frame holds the first
    /// [`MAX_PROBES`] alone.
    probe_keys: Box<[String]>,
    /// The slots a read reaches from the root: each a leaf reads, and each
    /// parent two reads share or a root key holding a dot names.
    roots: Box<[usize]>,
    /// Each path's slot in the set a caller shares, after `compile_in`.
    shared: Box<[PathSlot]>,
    /// Each frame place's slot in the set a caller shares, after
    /// `compile_in`: every slot a read reaches from the root and every probe,
    /// whether or not the one-pass plan holds it.
    stage_of: Box<[Option<PathSlot>]>,
}

/// Where a program reads a path from the record's root: the record, or a
/// [`Stage`] of it that keeps each read for every program sharing it.
pub(super) trait Roots<'a> {
    type Rec: Record<'a>;

    fn record(&self) -> Self::Rec;

    /// What [`Record::find`] gives for `keys`, the path at frame place `i`
    /// of `plan` if it has one.
    fn find(
        &mut self,
        plan: &Plan,
        i: Option<usize>,
        keys: &[String],
    ) -> Result<At<'a, Self>, Miss>;
}

pub(super) type At<'a, S> = <<S as Roots<'a>>::Rec as Record<'a>>::At;

impl<'a, R: Record<'a>> Roots<'a> for R {
    type Rec = R;

    #[inline]
    fn record(&self) -> R {
        *self
    }

    #[inline]
    fn find(&mut self, plan: &Plan, i: Option<usize>, keys: &[String]) -> Result<R::At, Miss> {
        plan.find(i, keys, *self)
    }
}

/// A [`Stage`] of the set a program was compiled into: each path in it read
/// once a record, for every program sharing it.
pub(super) struct Staged<'s, 'f, 'a, R: Record<'a>>(&'s mut Stage<'f, 'a, R>);

impl<'a, R: Record<'a>> Roots<'a> for Staged<'_, '_, 'a, R> {
    type Rec = R;

    #[inline]
    fn record(&self) -> R {
        self.0.record()
    }

    #[inline]
    fn find(&mut self, plan: &Plan, i: Option<usize>, keys: &[String]) -> Result<R::At, Miss> {
        match i.and_then(|i| plan.stage_of.get(i).copied().flatten()) {
            Some(slot) => self.0.at(slot),
            None => self.0.record().find(keys),
        }
    }
}

/// Whether `record` reads many paths in one pass for less than a find each:
/// raw JSON, or a source that sets [`Record::EAGER_MIN`]. Known when the
/// reader is compiled for any other source.
#[inline]
fn one_pass<'a, R: Record<'a>>(record: R) -> bool {
    R::EAGER_MIN != usize::MAX || record.raw_json().is_some()
}

/// Frame room for a program's slots and then its root probes.
pub(super) const FRAME: usize = 2 * MAX_FIELDS;

/// The most root probes a program takes: a slot's guards hold a bit each.
const MAX_PROBES: usize = u64::BITS as usize;

/// The string literals an `in` list has before they are hashed.
const HASH_IN_FROM: usize = 16;

impl Plan {
    /// Each slot in `read` once, in the order first read, then each probe at
    /// `probe_base` on. A root key holding a dot with no probe left for it
    /// leaves the set empty, since only a probe tells the one pass that the
    /// root key outranks the nested field: every path is then read alone.
    fn new(slots: &[Slot], read: &[usize], probes: Vec<String>, probe_base: usize) -> Self {
        let mut is_read = vec![false; slots.len()];
        let mut chosen: Vec<(usize, &[String])> = read
            .iter()
            .filter(|&&i| !std::mem::replace(&mut is_read[i], true) && !slots[i].path.0.is_empty())
            .map(|&i| (i, &*slots[i].path.0))
            .collect();
        let planned = probes.len().min(probe_base).min(MAX_PROBES);
        let joined: Vec<usize> = slots
            .iter()
            .filter_map(|s| s.joined.as_ref().map(|j| j.probe))
            .collect();
        if joined.iter().any(|&j| j >= probe_base + planned) {
            chosen.clear();
        } else {
            for (j, key) in probes[..planned].iter().enumerate() {
                chosen.push((probe_base + j, slice::from_ref(key)));
            }
        }
        let mut builder = Reads::builder();
        let mut places: Vec<usize> = Vec::new();
        let mut copies = Vec::new();
        let frame = if probes.is_empty() {
            slots.len()
        } else {
            probe_base + planned
        };
        let mut path_of = vec![None; frame];
        for &(at, path) in &chosen {
            let p = builder.path(path).index();
            if places.len() <= p {
                places.push(at);
            } else {
                copies.push((at, places[p]));
            }
            path_of[at] = Some(p);
        }
        let guards = (0..slots.len())
            .map(|i| {
                let mut guards = 0_u64;
                let mut at = Some(i);
                while let Some(s) = at {
                    if let Some(j) = &slots[s].joined
                        && j.probe < probe_base + planned
                    {
                        guards |= 1 << (j.probe - probe_base);
                    }
                    at = slots[s].parent;
                }
                guards
            })
            .collect();
        Self {
            reads: builder.build(),
            places: places.into(),
            copies: copies.into(),
            joined: joined
                .into_iter()
                .filter(|&j| j < probe_base + planned)
                .collect(),
            guards,
            probe_base,
            path_of: path_of.into(),
            probe_keys: probes.into(),
            roots: (0..slots.len())
                .filter(|&i| {
                    let s = &slots[i];
                    !s.path.0.is_empty() && (s.shared || s.joined.is_some() || is_read[i])
                })
                .collect(),
            shared: Box::new([]),
            stage_of: Box::new([]),
        }
    }

    /// The read at frame place `i`, else at the `has()` probe or one-key slot
    /// sharing its root key, so the two are read once. A slot sharing its path
    /// with another slot isn't taken from it: a dotted slot's root key outranks
    /// the nested field the other reads.
    fn read_at<A: Copy>(&self, frame: &Frame<A>, i: usize) -> Option<Result<A, Miss>> {
        frame.get(i).copied().flatten().or_else(|| {
            let other = self.probe_mate(i)?;
            frame.get(other).copied().flatten()
        })
    }

    /// The place sharing a root key with place `i`, where one of the two is a
    /// `has()` probe.
    fn probe_mate(&self, i: usize) -> Option<usize> {
        self.copies.iter().find_map(|&(to, from)| {
            let other = if to == i {
                from
            } else if from == i {
                to
            } else {
                return None;
            };
            (i.max(other) >= self.probe_base).then_some(other)
        })
    }

    /// What [`Record::find`] gives for `keys`, the path at frame place `i`
    /// if it has one, read through the set where the source compiles one.
    fn find<'a, R: Record<'a>>(
        &self,
        i: Option<usize>,
        keys: &[String],
        record: R,
    ) -> Result<R::At, Miss> {
        // A source that reads a path at a time compiles no set to read through.
        if !one_pass(record) {
            return record.find(keys);
        }
        i.and_then(|i| self.path_of.get(i).copied().flatten())
            .map_or_else(|| record.find(keys), |p| record.find_in(&self.reads, p))
    }

    /// Reads every slot's value and probe into `frame` in one pass, where
    /// `record` reads many paths at once.
    #[inline]
    fn fill<'a, R: Record<'a>>(&self, record: R, frame: &mut Frame<R::At>) {
        if !one_pass(record) || self.reads.is_empty() {
            return;
        }
        self.fill_all(record, frame);
    }

    fn fill_all<'a, R: Record<'a>>(&self, record: R, frame: &mut Frame<R::At>) {
        // One path at one place is one lookup, with no other slot for a dotted
        // root key's probe to clear.
        if let [at] = *self.places
            && self.copies.is_empty()
        {
            frame[at] = Some(record.find_in(&self.reads, 0));
            return;
        }
        record.find_all(&self.reads, |p, got| {
            frame[self.places[p]] = Some(got);
        });
        self.after_fill(frame);
    }

    /// Reads every slot's value and probe into `frame` from `stage`, in the
    /// stage's one pass, where the record reads many paths at once. A record
    /// that finds a path at a time is read through the stage as each slot is
    /// first needed.
    fn fill_from<'a, R: Record<'a>>(
        &self,
        stage: &mut Staged<'_, '_, 'a, R>,
        frame: &mut Frame<R::At>,
    ) {
        if !one_pass(stage.0.record()) {
            return;
        }
        stage.0.fill();
        for (p, &slot) in self.shared.iter().enumerate() {
            frame[self.places[p]] = Some(stage.0.at(slot));
        }
        self.after_fill(frame);
    }

    /// Copies each path's read to its second place, then, since a root key
    /// such as `a.b` changes what `a.b.c` reads, clears the slots outranked by a
    /// root key that isn't missing, so they resolve one by one in cel's order.
    fn after_fill<A: Copy>(&self, frame: &mut Frame<A>) {
        for &(to, from) in &self.copies {
            frame[to] = frame[from];
        }
        let mut found = 0_u64;
        for &j in &self.joined {
            if !matches!(frame[j], None | Some(Err(Miss::MissingRoot))) {
                found |= 1 << (j - self.probe_base);
            }
        }
        if found != 0 {
            for (cell, &guards) in frame.iter_mut().zip(&self.guards) {
                if guards & found != 0 {
                    *cell = None;
                }
            }
        }
    }

    /// Whether a stage of `reads` serves this plan: `reads` is the set its
    /// paths were added to. A program cel runs has no paths, so it shares no
    /// set.
    fn reads_through(&self, reads: &Reads) -> bool {
        self.stage_of
            .iter()
            .flatten()
            .next()
            .is_some_and(|&slot| reads.path(slot).is_some())
    }
}

/// One field path, with the slot of its parent path when it has one.
#[derive(Debug)]
pub(super) struct Slot {
    parent: Option<usize>,
    path: Path,
    /// Read on its own because two or more read paths run through it.
    shared: bool,
    /// The root key cel reads this path as before its nested field.
    joined: Option<Joined>,
}

/// The string literals of an `in` list, hashed with a seed of its own, as a
/// record's strings are looked up in it.
#[derive(Debug)]
pub(super) struct StringSet(HashSet<Box<str>, ahash::RandomState>);

/// A root key holding a dot, such as `a.b` for the path `a.b`.
#[derive(Debug)]
pub(super) struct Joined {
    key: String,
    probe: usize,
}

#[derive(Debug)]
pub(super) enum Node {
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    Const(bool),
    Leaf(Leaf),
}

#[derive(Debug)]
pub(super) enum Leaf {
    Has {
        parent: usize,
        key: String,
        /// An absent parent reads as false, not an error.
        missing_parent_false: bool,
    },
    /// `has(a.b)`, from one read of the whole path in `slot`.
    HasPath {
        slot: usize,
        /// An absent `a` reads as false, not an error.
        missing_parent_false: bool,
    },
    /// A root field is there, whatever its value.
    HasRoot {
        key: String,
        probe: usize,
    },
    Cmp {
        slot: usize,
        op: Cmp,
        lit: Lit,
        /// `lit` where it's a string holding no `"` or `\`, so a JSON string
        /// spelling it byte for byte between its quotes equals it with no
        /// decode.
        plain: Option<PlainLiteral>,
    },
    /// `size()` or `int()` of the slot's value, compared as an int.
    Call(usize, Func, Cmp, Lit),
    In {
        slot: usize,
        lits: Vec<Lit>,
        /// The string literals, hashed, for a list long enough that a hash
        /// beats comparing each. Only a string value can equal one.
        strings: Option<Box<StringSet>>,
    },
    StartsWith(usize, String),
    EndsWith(usize, String),
    Contains(usize, String, Find),
    /// The pattern, and `None` for an empty one, which every string matches.
    Matches(usize, String, Option<Box<StrMatcher>>),
}

impl Leaf {
    /// The frame place of the one read that answers this leaf, `None` for a
    /// `has()` that reads below its parent.
    const fn place(&self) -> Option<usize> {
        match self {
            Self::Has { .. } => None,
            Self::HasRoot { probe, .. } => Some(*probe),
            Self::HasPath { slot, .. }
            | Self::Cmp { slot, .. }
            | Self::Call(slot, ..)
            | Self::In { slot, .. }
            | Self::StartsWith(slot, ..)
            | Self::EndsWith(slot, ..)
            | Self::Contains(slot, ..)
            | Self::Matches(slot, ..) => Some(*slot),
        }
    }
}

#[derive(Debug)]
pub(super) enum Find {
    Byte(u8),
    Bytes(Box<Finder<'static>>),
}

/// Each slot's read for one record, filled as leaves first need it.
pub(super) type Frame<A> = [Option<Result<A, Miss>>];

impl Program {
    /// Lowers `text`, or returns the first form outside the lowered subset.
    ///
    /// # Errors
    ///
    /// A [`RefusalError`] naming the form, so the caller can run its interpreter.
    pub fn compile(text: &str) -> Result<Self, RefusalError> {
        Self::compile_with(text, &Options::default())
    }

    /// [`Program::compile`] with `options`. Under [`Fallback::Cel`], text
    /// outside the lowered subset runs on cel, and [`Program::engine`] says so.
    ///
    /// # Errors
    ///
    /// A [`RefusalError`] naming the form, so the caller can run its interpreter.
    /// Under [`Fallback::Cel`] it means the text is malformed or over a
    /// limit, cel can't compile it either, it calls `matches()` without
    /// `Options::allow_regex`, or the `expr-cel` feature is off.
    pub fn compile_with(text: &str, options: &Options) -> Result<Self, RefusalError> {
        Self::compile_capped(text, options, MAX_FIELDS)
    }

    /// [`Program::compile_with`] with room for `max_fields` slots, which a set
    /// gives each text it took in alongside the others.
    pub(super) fn compile_capped(
        text: &str,
        options: &Options,
        max_fields: usize,
    ) -> Result<Self, RefusalError> {
        let lexed = lex::lex(text);
        match (options.fallback, Self::lower(&lexed, options, max_fields)) {
            (Fallback::Cel, Err(lowered)) if lowered.cel_runs() => {
                Self::cel(&lexed, options, lowered)
            }
            (_, lowered) => lowered.map_err(|r| r.checked_by_cel(text, options)),
        }
    }

    #[cfg(feature = "expr-cel")]
    pub(super) fn cel(
        lexed: &Lexed<'_>,
        options: &Options,
        _: RefusalError,
    ) -> Result<Self, RefusalError> {
        CelProgram::compile(lexed, options).map(|cel| Self::from_cel(cel, options))
    }

    #[cfg(not(feature = "expr-cel"))]
    pub(super) fn cel(
        lexed: &Lexed<'_>,
        _: &Options,
        lowered: RefusalError,
    ) -> Result<Self, RefusalError> {
        Err(no_cel(lexed.text, lowered))
    }

    fn lower(
        lexed: &Lexed<'_>,
        options: &Options,
        max_fields: usize,
    ) -> Result<Self, RefusalError> {
        #[cfg(feature = "expr-cel")]
        super::own::lowers(lexed, options)?;
        let ast = parse::parse(lexed)?;
        let mut lower = Lower::new(options, lexed.text.len(), max_fields);
        let root = lower.node(ast)?;
        let mut program = Self::from_lower(lower);
        // One read in the plan is the leaf's slot, with no dotted root key
        // probed before it.
        program.one_leaf = program.plan.reads.len() == 1
            && matches!(&root, Node::Leaf(leaf) if !matches!(leaf, Leaf::Has { .. } | Leaf::HasRoot { .. }));
        program.terms = program.terms_of(&root);
        program.root = root;
        Ok(program)
    }

    /// [`Program`]'s `terms` for `root`. Empty where no path answers a
    /// term, or a dotted root key or a shared place may change what a read gives.
    fn terms_of(&self, root: &Node) -> Box<[Box<[u8]>]> {
        let (Node::And(terms) | Node::Or(terms)) = root else {
            return Box::default();
        };
        let plan = &self.plan;
        if plan.places.len() < 2 || !plan.copies.is_empty() || !plan.joined.is_empty() {
            return Box::default();
        }
        let mut of_path = Vec::new();
        // A bit each says which terms are answered, and probes past the plan have no path.
        for (t, term) in (0..64).zip(terms) {
            if let Node::Leaf(leaf) = term
                && let Some(place) = leaf.place()
                && let Some(&Some(p)) = plan.path_of.get(place)
            {
                of_path.resize(plan.places.len(), Vec::new());
                of_path[p].push(t);
            }
        }
        of_path.into_iter().map(Vec::into_boxed_slice).collect()
    }

    /// A program that only reads what `lower` gathered, for a value
    /// expression's or a set's filters.
    pub(super) fn from_lower(lower: Lower) -> Self {
        let Lower {
            slots,
            read,
            probes,
            inputs,
            max_fields,
            options,
            ..
        } = lower;
        let mut slots: Vec<Slot> = slots
            .into_iter()
            .map(|(path, (parent, joined))| Slot {
                parent,
                path,
                shared: false,
                joined,
            })
            .collect();
        mark_shared(&mut slots, &read);
        let plan = Plan::new(&slots, &read, probes.into_iter().collect(), max_fields);
        Self {
            frame_len: plan.path_of.len(),
            plan,
            whole_record: options.whole_record,
            one_leaf: false,
            terms: Box::default(),
            slots,
            inputs: inputs.into_iter().collect(),
            root: Node::Const(true),
            #[cfg(feature = "expr-cel")]
            cel: None,
        }
    }

    #[cfg(feature = "expr-cel")]
    fn from_cel(cel: CelProgram, options: &Options) -> Self {
        let mut program = Self::from_lower(Lower::new(options, 0, MAX_FIELDS));
        program.cel = Some(Box::new(cel));
        program
    }

    /// Text cel runs whole, never lowered, so a test holds both engines to
    /// one answer.
    #[cfg(all(test, feature = "expr-cel"))]
    pub(super) fn compile_cel(text: &str, options: &Options) -> Result<Self, RefusalError> {
        CelProgram::compile(&lex::lex(text), options).map(|cel| Self::from_cel(cel, options))
    }

    /// The functions of your own that the text calls, in the order they were
    /// added.
    #[must_use]
    pub const fn custom_parts(&self) -> &[crate::sub::core::CustomPart] {
        #[cfg(feature = "expr-cel")]
        if let Some(cel) = &self.cel {
            return cel.custom_parts();
        }
        &[]
    }

    /// Which engine runs this program.
    #[must_use]
    pub const fn engine(&self) -> Engine {
        #[cfg(feature = "expr-cel")]
        if self.cel.is_some() {
            return Engine::Cel;
        }
        Engine::Lowered
    }

    /// Each field path the expression reads, as its keys from the record's
    /// root, once each, in the order the text first reads it, whichever
    /// engine runs it. A `has()` reads its whole path, so `has(a.b)` lists
    /// `["a", "b"]`. A computed index ends the path before it: `a[x]` lists
    /// `["a"]` and `["x"]`, and `a[0]` lists `["a"]`. A name a comprehension
    /// binds is no field. With [`Options::dotted_root_keys`], `a.b` lists the
    /// root key `["a.b"]` before `["a", "b"]`, as it is tried first.
    pub fn reads(&self) -> impl ExactSizeIterator<Item = &[String]> {
        #[cfg(feature = "expr-cel")]
        let inputs = self
            .cel
            .as_ref()
            .map_or(&self.inputs, |cel| &cel.reads.inputs);
        #[cfg(not(feature = "expr-cel"))]
        let inputs = &self.inputs;
        inputs.iter().map(|p| &**p)
    }

    /// The expression's result on the JSON record `json`, every field it
    /// reads found in one pass.
    #[must_use]
    pub fn eval(&self, json: &[u8]) -> Outcome {
        self.eval_record(Json::new(Json::without_bom(json)))
    }

    /// Whether `record` is raw JSON that isn't closed, or under
    /// [`Options::whole_record`] isn't one whole value.
    #[allow(
        clippy::inline_always,
        reason = "called from two places it was out of line, 26 instructions a record"
    )]
    #[inline(always)]
    pub(super) fn torn<'a, R: Record<'a>>(&self, record: R) -> bool {
        record.raw_json().is_some_and(|(bytes, _)| {
            if self.whole_record {
                broken(bytes)
            } else {
                !Json::is_closed(bytes)
            }
        })
    }

    /// Whether `record` may answer a filter otherwise than that filter reading its
    /// own paths alone: a read in `frame` came back malformed, or a broken record
    /// had each path read on its own, which sees less of it than one pass does.
    pub(super) fn doubtful<'a, R: Record<'a>>(&self, record: R, frame: &Frame<R::At>) -> bool {
        if self.untraced(record) {
            return record.raw_json().is_some_and(|(bytes, _)| broken(bytes));
        }
        // Between the slots and the probes the frame is empty.
        let probes = frame.get(self.plan.probe_base..self.frame_len);
        let mut read = frame[..self.slots.len()]
            .iter()
            .chain(probes.unwrap_or_default());
        read.any(|cell| matches!(cell, Some(Err(Miss::Malformed))))
    }

    /// Whether `record` is raw JSON read with no plan, so a frame can't say
    /// which filters a broken record changes.
    pub(super) fn untraced<'a, R: Record<'a>>(&self, record: R) -> bool {
        self.plan.reads.is_empty() && !self.plan.roots.is_empty() && record.raw_json().is_some()
    }

    /// Whether a value `node` reads failed to read, going by `frame`.
    pub(super) fn used_failed<A: Copy>(&self, node: &Node, frame: &Frame<A>) -> bool {
        match node {
            Node::And(all) | Node::Or(all) => all.iter().any(|n| self.used_failed(n, frame)),
            Node::Not(inner) => self.used_failed(inner, frame),
            Node::Const(_) => false,
            Node::Leaf(Leaf::Has { parent, .. }) => self.failed_at(*parent, frame),
            Node::Leaf(leaf) => leaf.place().is_some_and(|i| self.failed_at(i, frame)),
        }
    }

    /// Whether the read at frame place `i`, or of a slot above it, is malformed.
    pub(super) fn failed_at<A: Copy>(&self, i: usize, frame: &Frame<A>) -> bool {
        let mut up = std::iter::successors(Some(i), |&i| self.slots.get(i)?.parent);
        up.any(|i| matches!(self.plan.read_at(frame, i), Some(Err(Miss::Malformed))))
    }

    /// Fills `frame` with every field the program reads, in one pass, where
    /// `record` reads its paths at once.
    pub(super) fn prefill<'a, R: Record<'a>>(&self, record: R, frame: &mut Frame<R::At>) {
        self.plan.fill(record, frame);
    }

    /// Each path's slot, where the frame adds nothing to the one-pass read:
    /// no place is copied, no root key outranks a read, and no slot is read
    /// below another.
    pub(super) fn plain_places(&self) -> Option<&[usize]> {
        let plan = &self.plan;
        (plan.copies.is_empty()
            && plan.joined.is_empty()
            && plan.places.len() > 1
            && self.slots.iter().all(|s| s.joined.is_none() && !s.shared))
        .then_some(&*plan.places)
    }

    /// Every path the plan reads, in one pass, each with its place in the plan.
    #[inline]
    pub(super) fn read_all<'a, R: Record<'a>>(
        &self,
        record: R,
        out: impl FnMut(usize, Result<R::At, Miss>),
    ) {
        record.find_all(&self.plan.reads, out);
    }

    #[inline]
    pub(super) fn reads_at_once<'a, R: Record<'a>>(record: R) -> bool {
        one_pass(record)
    }

    /// Adds every path the program reads to `builder`, so a [`Stage`] of
    /// the set it builds serves [`Program::eval_in`].
    pub(super) fn share(&mut self, builder: &mut ReadsBuilder) {
        let plan = &mut self.plan;
        plan.shared = plan.reads.paths().map(|path| builder.path(path)).collect();
        let mut stage_of: Vec<Option<PathSlot>> = plan
            .path_of
            .iter()
            .map(|p| p.map(|p| plan.shared[p]))
            .collect();
        // Every read from the root registers, whether or not the one-pass
        // plan holds it, so probes running out never takes a read off the stage.
        for &i in &plan.roots {
            if stage_of[i].is_none() {
                stage_of[i] = Some(builder.path(&self.slots[i].path.0));
            }
        }
        if !plan.probe_keys.is_empty() {
            stage_of.truncate(plan.probe_base);
            let probes = plan.probe_keys.iter();
            stage_of.extend(probes.map(|key| Some(builder.path(slice::from_ref(key)))));
        }
        plan.stage_of = stage_of.into();
    }

    /// `stage` as this program's reads, when it reads the set the program
    /// was compiled into.
    pub(super) fn staged<'s, 'f, 'a, R: Record<'a>>(
        &self,
        stage: &'s mut Stage<'f, 'a, R>,
    ) -> Option<Staged<'s, 'f, 'a, R>> {
        self.plan
            .reads_through(stage.reads())
            .then_some(Staged(stage))
    }

    /// Fills `frame` from `stage` where its record reads the stage's paths
    /// at once. Any other record is read through the stage on demand.
    pub(super) fn fill_staged<'a, R: Record<'a>>(
        &self,
        stage: &mut Staged<'_, '_, 'a, R>,
        frame: &mut Frame<R::At>,
    ) {
        self.plan.fill_from(stage, frame);
    }

    /// [`Program::compile_with`], with every path it reads added to `builder`.
    /// The set `builder` builds serves [`Program::eval_in`], and any number of
    /// programs, value programs and sets compiled into it read each path once
    /// a record.
    ///
    /// # Errors
    ///
    /// As [`Program::compile_with`].
    pub fn compile_in(
        text: &str,
        options: &Options,
        builder: &mut ReadsBuilder,
    ) -> Result<Self, RefusalError> {
        let mut program = Self::compile_with(text, options)?;
        program.share(builder);
        Ok(program)
    }

    /// The expression's result on the record `stage` reads, its fields read
    /// through the stage. A stage of a set this program wasn't compiled into
    /// with [`Program::compile_in`], or a program cel runs, reads the record
    /// as [`Program::eval_record`] does. The stage is read for every path the
    /// program reads, so programs that share it read each path once.
    #[must_use]
    pub fn eval_in<'a, R: Record<'a>>(&self, stage: &mut Stage<'_, 'a, R>) -> Outcome {
        let record = stage.record();
        let Some(mut stage) = self.staged(stage) else {
            return self.eval_record(record);
        };
        if self.torn(record) {
            return Outcome::Error(EvalError::Malformed);
        }
        self.in_frame::<R, _>(|frame| {
            self.plan.fill_from(&mut stage, frame);
            self.node(&self.root, &mut stage, frame)
        })
    }

    /// Whether the expression is true on `json`. An error counts as false. The
    /// read stops at the first field that settles it.
    #[must_use]
    pub fn matches(&self, json: &[u8]) -> bool {
        self.matches_record(Json::new(Json::without_bom(json)))
    }

    /// The expression's result on `record`: raw JSON, a raw line or the
    /// fields a parser chain wrote.
    #[must_use]
    pub fn eval_record<'a, R: Record<'a>>(&self, record: R) -> Outcome {
        if self.torn(record) {
            return Outcome::Error(EvalError::Malformed);
        }
        #[cfg(feature = "expr-cel")]
        if let Some(cel) = &self.cel {
            return cel.outcome(record);
        }
        if self.one_leaf
            && let Node::Leaf(leaf) = &self.root
        {
            return self.one_leaf(leaf, record);
        }
        self.in_frame::<R, _>(|frame| {
            self.prefill(record, frame);
            self.node(&self.root, &mut { record }, frame)
        })
    }

    /// The outcome of a program that is one `leaf` reading the plan's one
    /// read, with no frame.
    fn one_leaf<'a, R: Record<'a>>(&self, leaf: &Leaf, record: R) -> Outcome {
        let got = record.find_in(&self.plan.reads, 0);
        let passed = match leaf {
            Leaf::Cmp {
                op: op @ (Cmp::Eq | Cmp::Ne),
                lit: lit @ Lit::Str(_),
                plain,
                ..
            } => {
                let at = match got {
                    Ok(at) => at,
                    Err(e) => return Outcome::Error(read_error(e)),
                };
                if let Some(plain) = plain
                    && let Some(same) = record.is_plain_str(at, plain)
                {
                    return outcome(same == (*op == Cmp::Eq));
                }
                record
                    .scalar(at)
                    .map_err(read_error)
                    .and_then(|v| compare(v.as_ref(), *op, lit))
            }
            Leaf::HasPath {
                missing_parent_false,
                ..
            } => has_of(got, *missing_parent_false),
            _ => got
                .map_err(read_error)
                .and_then(|at| Self::test(leaf, record, at)),
        };
        passed.map_or_else(Outcome::Error, outcome)
    }

    /// `run` on an empty frame no shorter than this program's reads use. A
    /// short frame is set to empty in fewer writes.
    #[inline]
    pub(super) fn in_frame<'a, R: Record<'a>, T>(
        &self,
        run: impl FnOnce(&mut Frame<R::At>) -> T,
    ) -> T {
        match self.frame_len {
            0..=4 => run(&mut [None; 4]),
            5..=FRAME => run(&mut [None; FRAME]),
            _ => run(&mut [None; 2 * super::MAX_SET_FIELDS]),
        }
    }

    /// The value a lowered compare of one field reads from `record`.
    pub(super) fn compared<'a, R: Record<'a>>(
        &self,
        record: R,
    ) -> Result<Option<Value<'a>>, EvalError> {
        let Node::Leaf(Leaf::Cmp { slot, .. }) = self.root else {
            return Err(EvalError::Other);
        };
        self.in_frame::<R, _>(|frame| {
            self.prefill(record, frame);
            self.scalar(slot, &mut { record }, frame)
        })
    }

    /// Whether the expression is true on `record`. An error counts as false.
    #[must_use]
    pub fn matches_record<'a, R: Record<'a>>(&self, record: R) -> bool {
        if self.terms.is_empty() || record.raw_json().is_none() {
            return self.eval_record(record) == Outcome::True;
        }
        self.settles(record)
    }

    /// Whether `record` makes a root `&&` or `||` true, read no further than
    /// the first value that settles it.
    // Out of line, so a filter of one field keeps its own path short.
    #[inline(never)]
    fn settles<'a, R: Record<'a>>(&self, record: R) -> bool {
        // `any` is whether one true term settles it, where one that isn't does for `&&`.
        let (terms, any) = match &self.root {
            Node::And(terms) => (terms, false),
            Node::Or(terms) => (terms, true),
            _ => unreachable!("invariant: only a root `&&` or `||` has terms"),
        };
        if self.torn(record) {
            return false;
        }
        self.in_frame::<R, _>(|frame| {
            let (mut answered, mut settled) = (0_u64, false);
            record.find_until(&self.plan.reads, |p, got| {
                if settled {
                    return ControlFlow::Break(());
                }
                frame[self.plan.places[p]] = Some(got);
                for &t in &self.terms[p] {
                    if let Node::Leaf(leaf) = &terms[usize::from(t)]
                        && got.is_ok_and(|at| Self::test(leaf, record, at) == Ok(true)) == any
                    {
                        settled = true;
                        return ControlFlow::Break(());
                    }
                    answered |= 1 << t;
                }
                ControlFlow::Continue(())
            });
            if settled {
                return any;
            }
            let mut left = terms
                .iter()
                .enumerate()
                .filter(|&(t, _)| t >= 64 || answered >> t & 1 == 0);
            left.any(|(_, term)| (self.node(term, &mut { record }, frame) == Outcome::True) == any)
                == any
        })
    }

    pub(super) fn node<'a, S: Roots<'a>>(
        &self,
        node: &Node,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Outcome {
        // Of two errors cel raises the right-hand one, so the last one wins.
        match node {
            Node::And(children) => {
                let mut error = None;
                for child in children {
                    match self.node(child, record, frame) {
                        Outcome::False => return Outcome::False,
                        Outcome::Error(kind) => error = Some(kind),
                        Outcome::True => {}
                    }
                }
                error.map_or(Outcome::True, Outcome::Error)
            }
            Node::Or(children) => {
                let mut error = None;
                for child in children {
                    match self.node(child, record, frame) {
                        Outcome::True => return Outcome::True,
                        Outcome::Error(kind) => error = Some(kind),
                        Outcome::False => {}
                    }
                }
                error.map_or(Outcome::False, Outcome::Error)
            }
            Node::Not(inner) => match self.node(inner, record, frame) {
                Outcome::True => Outcome::False,
                Outcome::False => Outcome::True,
                error @ Outcome::Error(_) => error,
            },
            Node::Const(v) => outcome(*v),
            Node::Leaf(leaf) => self
                .leaf(leaf, record, frame)
                .map_or_else(Outcome::Error, outcome),
        }
    }

    fn leaf<'a, S: Roots<'a>>(
        &self,
        leaf: &Leaf,
        src: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Result<bool, EvalError> {
        let record = src.record();
        match leaf {
            Leaf::Has {
                parent,
                key,
                missing_parent_false,
            } => {
                let obj = match self.resolve(*parent, src, frame) {
                    Ok(obj) => obj,
                    Err(EvalError::MissingRoot | EvalError::MissingField)
                        if *missing_parent_false =>
                    {
                        return Ok(false);
                    }
                    Err(e) => return Err(e),
                };
                match record.find_below(obj, slice::from_ref(key)) {
                    Ok(_) => Ok(true),
                    Err(Miss::MissingField | Miss::MissingRoot) => Ok(false),
                    Err(Miss::WrongParentType) => Err(EvalError::TypeMismatch),
                    // Malformed, and a miss the core crate adds later.
                    Err(_) => Err(EvalError::Malformed),
                }
            }
            Leaf::HasRoot { key, probe } => {
                let read = self.plan.read_at(frame, *probe);
                let read = read.unwrap_or_else(|| {
                    let got = src.find(&self.plan, Some(*probe), slice::from_ref(key));
                    if let Some(cell) = frame.get_mut(*probe) {
                        *cell = Some(got);
                    }
                    got
                });
                match read {
                    Ok(_) => Ok(true),
                    Err(Miss::MissingRoot) => Ok(false),
                    Err(e) => Err(read_error(e)),
                }
            }
            Leaf::HasPath {
                slot,
                missing_parent_false,
            } => {
                let Slot { path, joined, .. } = &self.slots[*slot];
                // Where a dotted root key is read too the frame may hold its
                // value, which `has()` never reads.
                let got = if joined.is_none() {
                    self.locate(*slot, src, frame)
                } else {
                    src.find(&self.plan, Some(*slot), &path.0)
                };
                has_of(got, *missing_parent_false)
            }
            Leaf::Cmp { slot, .. }
            | Leaf::Call(slot, ..)
            | Leaf::In { slot, .. }
            | Leaf::StartsWith(slot, _)
            | Leaf::EndsWith(slot, _)
            | Leaf::Contains(slot, ..)
            | Leaf::Matches(slot, ..) => {
                let at = self.resolve(*slot, src, frame)?;
                Self::test(leaf, record, at)
            }
        }
    }

    #[allow(
        clippy::inline_always,
        reason = "out of line, a set of twelve `int()` filters took 6% more instructions"
    )]
    #[inline(always)]
    fn test<'a, R: Record<'a>>(leaf: &Leaf, record: R, at: R::At) -> Result<bool, EvalError> {
        match leaf {
            Leaf::Has { .. } => {
                unreachable!("invariant: a has() on a parent reads its own way")
            }
            Leaf::HasPath { .. } | Leaf::HasRoot { .. } => Ok(true),
            Leaf::Cmp { op, lit, plain, .. } => {
                if let (Some(plain), Cmp::Eq | Cmp::Ne) = (plain, op)
                    && let Some(same) = record.is_plain_str(at, plain)
                {
                    return Ok(same == (*op == Cmp::Eq));
                }
                compare(record.scalar(at).map_err(read_error)?.as_ref(), *op, lit)
            }
            Leaf::Call(_, func, op, lit) => {
                let n = match func {
                    Func::Size | Func::SizeMethod => size(record, at)?,
                    Func::Int => int(record.scalar(at).map_err(read_error)?)?,
                };
                compare(Some(&Value::Int(n)), *op, lit)
            }
            Leaf::In { lits, strings, .. } => {
                if let Some(s) = record.plain_str(at) {
                    return Ok(strings.as_ref().map_or_else(
                        || {
                            lits.iter()
                                .any(|lit| matches!(lit, Lit::Str(l) if l.as_str() == s))
                        },
                        |set| set.0.contains(s),
                    ));
                }
                let v = record.scalar(at).map_err(read_error)?;
                if let (Some(set), Some(Value::Str(s))) = (strings, v.as_ref()) {
                    return Ok(set.0.contains(s.as_ref()));
                }
                Ok(lits.iter().any(|lit| equal(v.as_ref(), lit)))
            }
            Leaf::StartsWith(_, prefix) => Ok(str_of(record, at)?.starts_with(prefix.as_str())),
            Leaf::EndsWith(_, suffix) => Ok(str_of(record, at)?.ends_with(suffix.as_str())),
            Leaf::Matches(_, _, matcher) => {
                let s = str_of(record, at)?;
                Ok(matcher.as_ref().is_none_or(|m| m.is_match_str(&s)))
            }
            Leaf::Contains(_, _, find) => {
                let s = str_of(record, at)?;
                Ok(match find {
                    Find::Byte(b) => memchr::memchr(*b, s.as_bytes()).is_some(),
                    Find::Bytes(f) => f.find(s.as_bytes()).is_some(),
                })
            }
        }
    }

    /// The value in slot `i`, `None` for a list or an object, whose text a
    /// check never needs.
    pub(super) fn scalar<'a, S: Roots<'a>>(
        &self,
        i: usize,
        src: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Result<Option<Value<'a>>, EvalError> {
        let at = self.resolve(i, src, frame)?;
        src.record().scalar(at).map_err(read_error)
    }

    /// Where slot `i` sits in the record, found once per record.
    #[inline]
    pub(super) fn resolve<'a, S: Roots<'a>>(
        &self,
        i: usize,
        src: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Result<At<'a, S>, EvalError> {
        self.locate(i, src, frame).map_err(read_error)
    }

    fn locate<'a, S: Roots<'a>>(
        &self,
        i: usize,
        src: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Result<At<'a, S>, Miss> {
        if let Some(done) = self.plan.read_at(frame, i) {
            frame[i] = Some(done);
            return done;
        }
        let slot = &self.slots[i];
        if let Some(joined) = &slot.joined {
            let read = frame.get(joined.probe).copied().flatten();
            let read = read.unwrap_or_else(|| {
                src.find(&self.plan, Some(joined.probe), slice::from_ref(&joined.key))
            });
            if !matches!(read, Err(Miss::MissingRoot)) {
                frame[i] = Some(read);
                return read;
            }
        }
        let mut base = slot.parent;
        while let Some(p) = base {
            if self.slots[p].shared || self.slots[p].joined.is_some() {
                break;
            }
            base = self.slots[p].parent;
        }
        let got = match base {
            Some(p) => {
                let obj = self.locate(p, src, frame)?;
                src.record()
                    .find_below(obj, &slot.path.0[self.slots[p].path.0.len()..])
            }
            None => src.find(&self.plan, Some(i), &slot.path.0),
        };
        frame[i] = Some(got);
        got
    }
}

/// Whether raw JSON, any byte order mark dropped, isn't one whole value.
fn broken(bytes: &[u8]) -> bool {
    // `is_valid` would drop a second mark.
    bytes.starts_with(b"\xEF\xBB\xBF") || !Json::is_valid(bytes)
}

const fn outcome(v: bool) -> Outcome {
    if v { Outcome::True } else { Outcome::False }
}

/// The string at `at`, decoded only where it holds an escape.
fn str_of<'a, R: Record<'a>>(record: R, at: R::At) -> Result<Cow<'a, str>, EvalError> {
    if let Some(s) = record.plain_str(at) {
        return Ok(Cow::Borrowed(s));
    }
    match record.scalar(at).map_err(read_error)? {
        Some(Value::Str(s)) => Ok(s),
        _ => Err(EvalError::TypeMismatch),
    }
}

/// `has(a.b)` from the read of the whole path `a.b`: `a` missing is false
/// only under `missing_parent_false`, and `a` not an object is a type error.
const fn has_of<A: Copy>(
    got: Result<A, Miss>,
    missing_parent_false: bool,
) -> Result<bool, EvalError> {
    match got {
        Ok(_) => Ok(true),
        Err(Miss::MissingField) => Ok(false),
        Err(Miss::MissingRoot) if missing_parent_false => Ok(false),
        Err(Miss::MissingRoot) => Err(EvalError::MissingRoot),
        Err(Miss::WrongParentType) => Err(EvalError::TypeMismatch),
        Err(miss) => Err(read_error(miss)),
    }
}

/// `v` against `lit` by `op`, `None` standing for a list or an object.
fn compare(v: Option<&Value<'_>>, op: Cmp, lit: &Lit) -> Result<bool, EvalError> {
    Ok(match op {
        Cmp::Eq => equal(v, lit),
        Cmp::Ne => !equal(v, lit),
        Cmp::Lt => order(v, lit)? == Some(Ordering::Less),
        Cmp::Le => matches!(order(v, lit)?, Some(Ordering::Less | Ordering::Equal)),
        Cmp::Gt => order(v, lit)? == Some(Ordering::Greater),
        Cmp::Ge => matches!(order(v, lit)?, Some(Ordering::Greater | Ordering::Equal)),
    })
}

/// cel's `size()`: a string's code points, a list's elements, a map's distinct
/// keys.
fn size<'a, R: Record<'a>>(record: R, at: R::At) -> Result<i64, EvalError> {
    let n = match record.scalar(at).map_err(read_error)? {
        Some(Value::Str(s)) => s.chars().count(),
        Some(_) => return Err(EvalError::TypeMismatch),
        // A list is counted from its text, an object by the keys its record reads.
        None => {
            if record.kind(at).map_err(read_error)? == Kind::List {
                list_len(&record.text(at).map_err(read_error)?)?
            } else {
                let mut keys: usize = 0;
                record
                    .visit_keys(at, &mut |_| keys += 1)
                    .map_err(read_error)?;
                keys
            }
        }
    };
    i64::try_from(n).map_err(|_| EvalError::Overflow)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn list_len(text: &str) -> Result<usize, EvalError> {
    sonic_rs::to_array_iter(text).try_fold(0, |n, item| {
        item.map(|_| n + 1).map_err(|_| EvalError::Malformed)
    })
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn list_len(text: &str) -> Result<usize, EvalError> {
    serde_json::from_str::<Vec<&serde_json::value::RawValue>>(text)
        .map(|items| items.len())
        .map_err(|_| EvalError::Malformed)
}

/// cel's `int()`: a double inside i64's range, bounds excluded,
/// truncated toward zero, and a string as Rust's `i64` parse reads it.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "cel bounds a double by i64's range through f64, then truncates"
)]
fn int(v: Option<Value<'_>>) -> Result<i64, EvalError> {
    match v {
        Some(Value::Int(n)) => Ok(n),
        Some(Value::UInt(n)) => i64::try_from(n).map_err(|_| EvalError::Overflow),
        Some(Value::Float(d)) if d > i64::MIN as f64 && d < i64::MAX as f64 => Ok(d as i64),
        Some(Value::Float(_)) => Err(EvalError::Overflow),
        // `parse` is an out-of-line call, so it reads only what `signed` can't.
        Some(Value::Str(s)) => digits::signed(s.as_bytes())
            .or_else(|| s.parse().ok())
            .ok_or(EvalError::Conversion),
        _ => Err(EvalError::TypeMismatch),
    }
}

/// cel's `==`: numbers across int, uint and double by value, any other mix
/// false.
fn equal(v: Option<&Value<'_>>, lit: &Lit) -> bool {
    match (v, lit) {
        (Some(Value::Str(a)), Lit::Str(b)) => a == b,
        (Some(Value::Int(a)), Lit::Int(b)) => a == b,
        (Some(Value::Bool(a)), Lit::Bool(b)) => a == b,
        (Some(Value::Null), Lit::Null) => true,
        _ => order(v, lit) == Ok(Some(Ordering::Equal)),
    }
}

/// cel's ordering: an error where the types don't compare, and `None` where
/// a NaN meets a number, which makes every ordering false.
#[allow(
    clippy::cast_precision_loss,
    reason = "cel orders an int against a double through f64"
)]
fn order(v: Option<&Value<'_>>, lit: &Lit) -> Result<Option<Ordering>, EvalError> {
    Ok(match (v, lit) {
        (Some(Value::Int(a)), Lit::Int(b)) => Some(a.cmp(b)),
        (Some(Value::UInt(a)), Lit::Uint(b)) => Some(a.cmp(b)),
        (Some(Value::Int(a)), Lit::Uint(b)) => {
            Some(u64::try_from(*a).map_or(Ordering::Less, |a| a.cmp(b)))
        }
        (Some(Value::UInt(a)), Lit::Int(b)) => {
            Some(i64::try_from(*a).map_or(Ordering::Greater, |a| a.cmp(b)))
        }
        (Some(Value::Int(a)), Lit::Double(b)) => (*a as f64).partial_cmp(b),
        (Some(Value::UInt(a)), Lit::Double(b)) => (*a as f64).partial_cmp(b),
        (Some(Value::Float(a)), Lit::Int(b)) => a.partial_cmp(&(*b as f64)),
        (Some(Value::Float(a)), Lit::Uint(b)) => a.partial_cmp(&(*b as f64)),
        (Some(Value::Float(a)), Lit::Double(b)) => a.partial_cmp(b),
        (Some(Value::Str(a)), Lit::Str(b)) => Some(a.as_ref().cmp(b.as_str())),
        _ => return Err(EvalError::TypeMismatch),
    })
}

pub(super) struct Lower {
    /// Each path's parent slot, and the root key it reads first.
    pub(super) slots: IndexMap<Path, (Option<usize>, Option<Joined>), ahash::RandomState>,
    /// The slots leaves read directly, one entry per leaf.
    pub(super) read: Vec<usize>,
    /// The root keys `has()` and dotted paths read, in probe order.
    pub(super) probes: IndexSet<String, ahash::RandomState>,
    /// Each field path the text reads, once, in the order first read.
    pub(super) inputs: IndexSet<Box<[String]>, ahash::RandomState>,
    pub(super) len: usize,
    options: Options,
    max_fields: usize,
    /// The last refusal was for want of a slot, which other texts of a set may hold.
    pub(super) full: bool,
}

/// Marks each slot that two or more leaf reads pass through or stop at.
fn mark_shared(slots: &mut [Slot], read: &[usize]) {
    let mut through = vec![0_u32; slots.len()];
    let mut seen = vec![false; slots.len()];
    for &leaf in read {
        if std::mem::replace(&mut seen[leaf], true) {
            continue;
        }
        let mut at = Some(leaf);
        while let Some(i) = at {
            through[i] += 1;
            at = slots[i].parent;
        }
    }
    for (slot, n) in slots.iter_mut().zip(through) {
        slot.shared = n > 1;
    }
}

impl Lower {
    pub(super) fn new(options: &Options, len: usize, max_fields: usize) -> Self {
        Self {
            slots: IndexMap::default(),
            read: Vec::new(),
            len,
            options: options.clone(),
            max_fields,
            probes: IndexSet::default(),
            inputs: IndexSet::default(),
            full: false,
        }
    }

    fn nodes(&mut self, terms: Vec<Ast>) -> Result<Vec<Node>, RefusalError> {
        terms.into_iter().map(|t| self.node(t)).collect()
    }

    pub(super) fn node(&mut self, ast: Ast) -> Result<Node, RefusalError> {
        Ok(match ast {
            Ast::Or(terms) => Node::Or(self.nodes(terms)?),
            Ast::And(terms) => Node::And(self.nodes(terms)?),
            Ast::Not(inner) => Node::Not(Box::new(self.node(*inner)?)),
            Ast::Const(v) => Node::Const(v),
            Ast::Has(path, at) => {
                let Some((key, parent)) = path.0.split_last() else {
                    return Err(self.refuse("has() with no field"));
                };
                if parent.is_empty() {
                    if !self.options.root_presence {
                        return Err(RefusalError::new(
                            at,
                            Cow::Borrowed(
                                "has() on a bare name, which runs only with Options::root_presence",
                            ),
                            ErrorClass::Refused,
                        ));
                    }
                    let probe = self.probe(key.clone());
                    self.input(&path.0);
                    return Ok(Node::Leaf(Leaf::HasRoot {
                        key: key.clone(),
                        probe,
                    }));
                }
                // Below a root key, `find` of the whole path names which key
                // is missing, so one read settles it.
                if parent.len() == 1 {
                    let slot = self.slot(&path)?;
                    self.read.push(slot);
                    self.input(&path.0);
                    return Ok(Node::Leaf(Leaf::HasPath {
                        slot,
                        missing_parent_false: self.options.missing_parent_false,
                    }));
                }
                let parent = self.slot(&path.prefix(parent.len()))?;
                self.read.push(parent);
                self.inputs_at(parent, &path.0);
                Node::Leaf(Leaf::Has {
                    parent,
                    key: key.clone(),
                    missing_parent_false: self.options.missing_parent_false,
                })
            }
            Ast::Cmp(path, op, lit) => {
                self.ordered(op, &lit)?;
                let plain = match &lit {
                    Lit::Str(s) => PlainLiteral::new(s),
                    _ => None,
                };
                let slot = self.read(&path)?;
                Node::Leaf(Leaf::Cmp {
                    slot,
                    op,
                    lit,
                    plain,
                })
            }
            Ast::Call(func, path, op, lit) => {
                self.ordered(op, &lit)?;
                Node::Leaf(Leaf::Call(self.read(&path)?, func, op, lit))
            }
            Ast::In(path, lits) => {
                let strings = lits.iter().filter(|l| matches!(l, Lit::Str(_))).count();
                let strings = (strings >= HASH_IN_FROM).then(|| {
                    Box::new(StringSet(
                        lits.iter()
                            .filter_map(|l| match l {
                                Lit::Str(s) => Some(s.as_str().into()),
                                _ => None,
                            })
                            .collect(),
                    ))
                });
                let slot = self.read(&path)?;
                Node::Leaf(Leaf::In {
                    slot,
                    lits,
                    strings,
                })
            }
            Ast::Method(path, method, arg, at) => {
                let slot = self.read(&path)?;
                Node::Leaf(match method {
                    Method::StartsWith => Leaf::StartsWith(slot, arg),
                    Method::EndsWith => Leaf::EndsWith(slot, arg),
                    Method::Contains => {
                        let find = match arg.as_bytes() {
                            [b] => Find::Byte(*b),
                            bytes => Find::Bytes(Box::new(Finder::new(bytes).into_owned())),
                        };
                        Leaf::Contains(slot, arg, find)
                    }
                    Method::Matches | Method::GlobalMatches => self.matches(slot, arg, at)?,
                })
            }
        })
    }

    /// Refuses an ordering against a bool or null, which cel has none for.
    const fn ordered(&self, op: Cmp, lit: &Lit) -> Result<(), RefusalError> {
        if !matches!(op, Cmp::Eq | Cmp::Ne) && matches!(lit, Lit::Bool(_) | Lit::Null) {
            return Err(self.refuse("an ordering against a bool or null"));
        }
        Ok(())
    }

    /// A `matches()` leaf: refused unless the caller allows regex, or when
    /// cel's string regex wouldn't compile the pattern. `at` is the span of its name.
    fn matches(
        &self,
        slot: usize,
        pattern: String,
        at: Range<usize>,
    ) -> Result<Leaf, RefusalError> {
        let refuse = |why| RefusalError {
            at: at.clone(),
            ..self.refuse(why)
        };
        if !self.options.allow_regex {
            return Err(refuse(
                "matches(), which runs only with Options::allow_regex",
            ));
        }
        // cel compiles the text and builds the pattern only on a branch it takes.
        if regex_syntax::Parser::new().parse(&pattern).is_err() {
            return Err(refuse("a matches() pattern cel's regex refuses"));
        }
        let matcher = if pattern.is_empty() {
            None
        } else {
            let m = StrMatcher::new(&pattern)
                .map_err(|_| refuse("a matches() pattern strmatch can't build"))?;
            Some(Box::new(m))
        };
        Ok(Leaf::Matches(slot, pattern, matcher))
    }

    /// The slot for `path`, adding it and its prefixes when new.
    fn slot(&mut self, path: &Path) -> Result<usize, RefusalError> {
        // Each prefix takes a slot, so this bounds the recursion below.
        if path.0.len() > self.max_fields {
            return Err(parse::too_many_fields(self.len));
        }
        // Without dotted root keys, `a.b` and `a["b"]` read the same field.
        let unnamed;
        let path = if self.options.dotted_root_keys {
            path
        } else {
            unnamed = Path(path.0.clone(), 0);
            &unnamed
        };
        if let Some(i) = self.slots.get_index_of(path) {
            return Ok(i);
        }
        let Some((_, prefix)) = path.0.split_last() else {
            return Err(self.refuse("an empty field path"));
        };
        let parent = if prefix.is_empty() {
            None
        } else {
            Some(self.slot(&path.prefix(prefix.len()))?)
        };
        if self.slots.len() == self.max_fields {
            self.full = true;
            return Err(parse::too_many_fields(self.len));
        }
        Ok(self.slots.insert_full(path.clone(), (parent, None)).0)
    }

    fn probe(&mut self, key: String) -> usize {
        self.max_fields + self.probes.insert_full(key).0
    }

    /// Drops what a refused text added past the counts `kept` took.
    pub(super) fn undo(&mut self, [slots, read, probes, inputs]: [usize; 4]) {
        self.slots.truncate(slots);
        self.read.truncate(read);
        self.probes.truncate(probes);
        self.inputs.truncate(inputs);
        let end = self.max_fields + probes;
        for (_, joined) in self.slots.values_mut() {
            joined.take_if(|j| j.probe >= end);
        }
    }

    /// The slots, reads, probes and paths so far, for [`Lower::undo`].
    pub(super) fn kept(&self) -> [usize; 4] {
        [
            self.slots.len(),
            self.read.len(),
            self.probes.len(),
            self.inputs.len(),
        ]
    }

    /// The slot for `path`, recorded as read by one leaf.
    pub(super) fn read(&mut self, path: &Path) -> Result<usize, RefusalError> {
        let i = self.slot(path)?;
        self.read.push(i);
        self.inputs_at(i, &path.0);
        Ok(i)
    }

    /// Records the root key each dotted path at `slot` and above tries
    /// first, then `keys`.
    fn inputs_at(&mut self, slot: usize, keys: &[String]) {
        let mut at = Some(slot);
        while let Some(i) = at {
            if let Some(key) = self.slots.get_index(i).and_then(|(path, _)| path.joined()) {
                self.input(slice::from_ref(&key));
                let probe = self.probe(key.clone());
                self.slots[i].1 = Some(Joined { key, probe });
            }
            at = self.slots[i].0;
        }
        self.input(keys);
    }

    pub(super) fn input(&mut self, keys: &[String]) {
        if !self.inputs.contains(keys) {
            self.inputs.insert(keys.into());
        }
    }

    pub(super) const fn refuse(&self, why: &'static str) -> RefusalError {
        RefusalError::new(0..self.len, Cow::Borrowed(why), ErrorClass::Refused)
    }
}

impl fmt::Display for Program {
    /// One line: the tree, each leaf named by the check it runs, or `cel(...)`
    /// around the text the fallback runs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "expr-cel")]
        if let Some(cel) = &self.cel {
            return write!(f, "{cel}");
        }
        self.write_node(&self.root, f)
    }
}

impl Program {
    pub(super) fn path(&self, i: usize) -> String {
        self.slots[i].path.0.join(".")
    }

    pub(super) fn keys(&self, i: usize) -> &[String] {
        &self.slots[i].path.0
    }

    pub(super) fn write_node(&self, node: &Node, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match node {
            Node::And(c) => self.write_list("and", c, f),
            Node::Or(c) => self.write_list("or", c, f),
            Node::Not(inner) => {
                f.write_str("not(")?;
                self.write_node(inner, f)?;
                f.write_str(")")
            }
            Node::Const(v) => write!(f, "{v}"),
            Node::Leaf(leaf) => self.write_leaf(leaf, f),
        }
    }

    fn write_list(&self, name: &str, children: &[Node], f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{name}(")?;
        for (i, c) in children.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            self.write_node(c, f)?;
        }
        f.write_str(")")
    }

    fn write_leaf(&self, leaf: &Leaf, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = |slot: &usize| self.path(*slot);
        match leaf {
            Leaf::Has { parent, key, .. } => write!(f, "has({}.{key})", path(parent)),
            Leaf::HasRoot { key, .. } => write!(f, "has({key})"),
            Leaf::HasPath { slot, .. } => write!(f, "has({})", path(slot)),
            Leaf::Cmp { slot, op, lit, .. } => write!(f, "{op:?}({}, {lit:?})", path(slot)),
            Leaf::Call(slot, func, op, lit) => {
                let name = match func {
                    Func::Size | Func::SizeMethod => "size",
                    Func::Int => "int",
                };
                write!(f, "{op:?}({name}({}), {lit:?})", path(slot))
            }
            Leaf::In { slot, lits, .. } => write!(f, "in({}, {} values)", path(slot), lits.len()),
            Leaf::StartsWith(slot, prefix) => write!(f, "prefix({}, {prefix:?})", path(slot)),
            Leaf::EndsWith(slot, suffix) => write!(f, "suffix({}, {suffix:?})", path(slot)),
            Leaf::Matches(slot, pattern, _) => write!(f, "matches({}, {pattern:?})", path(slot)),
            Leaf::Contains(slot, needle, find) => {
                let how = match find {
                    Find::Byte(_) => "memchr",
                    Find::Bytes(_) => "memmem",
                };
                write!(f, "{how}({}, {needle:?})", path(slot))
            }
        }
    }
}
