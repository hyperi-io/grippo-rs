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
use std::slice;

use crate::sub::core::{ErrorClass, Value};
use memchr::memmem::Finder;

use crate::sub::expr::record::{
    Json, Kind, Miss, PlainLiteral, Reads, ReadsBuilder, Record, Slot as PathSlot, Stage,
    object_keys,
};
use crate::sub::expr::strmatch::StrMatcher;

#[cfg(feature = "expr-cel")]
use super::fallback::CelProgram;
use super::lex::{self, Lexed};
use super::parse::{self, Ast, Cmp, Func, Lit, Method, Path, Refusal};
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
/// let options = Options::default().allow_regex(true).fallback(Fallback::Cel);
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
}

impl Options {
    /// Sets `whole_record`.
    #[must_use]
    pub const fn whole_record(mut self, on: bool) -> Self {
        self.whole_record = on;
        self
    }

    /// Sets `allow_regex`.
    #[must_use]
    pub const fn allow_regex(mut self, on: bool) -> Self {
        self.allow_regex = on;
        self
    }

    /// Sets `root_presence`.
    #[must_use]
    pub const fn root_presence(mut self, on: bool) -> Self {
        self.root_presence = on;
        self
    }

    /// Sets `missing_parent_false`.
    #[must_use]
    pub const fn missing_parent_false(mut self, on: bool) -> Self {
        self.missing_parent_false = on;
        self
    }

    /// Sets `dotted_root_keys`.
    #[must_use]
    pub const fn dotted_root_keys(mut self, on: bool) -> Self {
        self.dotted_root_keys = on;
        self
    }

    /// Sets `fallback`.
    #[must_use]
    pub const fn fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = fallback;
        self
    }
}

/// What [`Program::compile_with`] does with text outside the lowered subset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fallback {
    /// It's a [`Refusal`].
    #[default]
    Refuse,
    /// It runs on cel-rust when its refusal is classed
    /// [`ErrorClass::Refused`]. A malformed or over-limit text stays the
    /// lowering's [`Refusal`]. Without the `expr-cel` feature it's a
    /// [`Refusal`] naming the feature. `matches()` still needs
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
pub(super) fn no_cel(text: &str, lowered: Refusal) -> Refusal {
    if !matches!(lowered.kind, ErrorClass::Refused) {
        return lowered;
    }
    Refusal::new(
        0..text.len(),
        Cow::Borrowed("Fallback::Cel, which runs only with the expr-cel feature"),
        ErrorClass::Refused,
    )
}

/// `refusal`, the lowering's of `text`, with cel's parse errors in its place
/// when it's read and cel's parser rejects the text.
#[cfg(feature = "expr-cel")]
pub(super) fn with_parse_errors(text: &str, options: &Options, refusal: Refusal) -> Refusal {
    refusal.checked_by_cel(text, options.root_presence)
}

/// `refusal` as it is: without the `expr-cel` feature there's no cel parser.
#[cfg(not(feature = "expr-cel"))]
pub(super) const fn with_parse_errors(_: &str, _: &Options, refusal: Refusal) -> Refusal {
    refusal
}

/// [`ErrorClass::Limit`] for text past cel's nesting limit, else
/// [`ErrorClass::Malformed`].
#[cfg(feature = "expr-cel")]
pub(super) fn parse_class(errors: &cel::ParseErrors) -> ErrorClass {
    // cel reports the limit inside a syntax error's message.
    if errors
        .errors
        .iter()
        .any(|e| e.msg.contains("Recursion limit"))
    {
        ErrorClass::Limit
    } else {
        ErrorClass::Malformed
    }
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
    /// The frame places a record's reads use: the slots, then the probes
    /// from `reads.probe_base` when there are any.
    frame_len: usize,
    /// Each field path the text reads, as [`Program::reads`] lists them.
    inputs: Box<[Box<[String]>]>,
    /// The interpreter that runs the text in place of `root`.
    #[cfg(feature = "expr-cel")]
    cel: Option<Box<CelProgram>>,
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
    /// Each probe's root key, from `probe_base`.
    probe_keys: Box<[String]>,
    /// The root keys `has()` and a dotted path read with no probe left for
    /// them, each once.
    unprobed: Box<[String]>,
    /// The slots a read reaches from the root: each a leaf reads, and each
    /// parent two reads share or a root key holding a dot names.
    roots: Box<[usize]>,
    /// Each path's slot in the set a caller shares, after `compile_in`.
    shared: Box<[PathSlot]>,
    /// Each frame place's slot in the set a caller shares, after
    /// `compile_in`: every slot a read reaches from the root and every probe,
    /// whether or not the one-pass plan holds it.
    stage_of: Box<[Option<PathSlot>]>,
    /// Each of `unprobed`'s slots in the set a caller shares.
    unprobed_at: Box<[PathSlot]>,
}

/// Where a program reads a path from the record's root: the record, or a
/// [`Stage`] of it that keeps each read for every program sharing it.
pub(super) trait Roots<'a> {
    /// The record read.
    type Rec: Record<'a>;

    /// The record read.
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

/// Where a value sits in the record `S` reads.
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
        let slot = i.map_or_else(
            || plan.unprobed_slot(keys),
            |i| plan.stage_of.get(i).copied().flatten(),
        );
        match slot {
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

/// The string literals an `in` list has before they are hashed.
const HASH_IN_FROM: usize = 16;

impl Plan {
    /// Each slot in `read` once, in the order first read, then each probe at
    /// `probe_base` on. A root key holding a dot with no probe left for it
    /// leaves the set empty, since only a probe tells the one pass that the
    /// root key outranks the nested field: every path is then read alone.
    fn new(
        slots: &[Slot],
        read: &[usize],
        probes: &[Vec<String>],
        unprobed: &[String],
        probe_base: usize,
    ) -> Self {
        let mut chosen: Vec<(usize, &[String])> = Vec::new();
        let no_probe = slots
            .iter()
            .any(|s| s.joined.as_ref().is_some_and(|j| j.probe.is_none()));
        if !no_probe {
            for &i in read {
                if chosen.iter().all(|&(at, _)| at != i) && !slots[i].path.0.is_empty() {
                    chosen.push((i, &slots[i].path.0));
                }
            }
            for (j, key) in probes.iter().enumerate() {
                chosen.push((probe_base + j, key));
            }
        }
        let mut builder = Reads::builder();
        let mut places: Vec<usize> = Vec::new();
        let mut copies = Vec::new();
        let frame = if probes.is_empty() {
            slots.len()
        } else {
            probe_base + probes.len()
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
                    if let Some(j) = slots[s].joined.as_ref().and_then(|j| j.probe) {
                        guards |= 1 << (j - probe_base);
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
            joined: slots
                .iter()
                .filter_map(|s| s.joined.as_ref().and_then(|j| j.probe))
                .collect(),
            guards,
            probe_base,
            path_of: path_of.into(),
            probe_keys: probes.iter().map(|p| p[0].clone()).collect(),
            unprobed: unprobed.into(),
            roots: (0..slots.len())
                .filter(|&i| {
                    let s = &slots[i];
                    !s.path.0.is_empty() && (s.shared || s.joined.is_some() || read.contains(&i))
                })
                .collect(),
            shared: Box::new([]),
            stage_of: Box::new([]),
            unprobed_at: Box::new([]),
        }
    }

    /// The read at frame place `i`, else at the `has()` probe or one-key slot
    /// sharing its root key, so the two are read once. A slot sharing its path
    /// with another slot isn't taken from it: a dotted slot's root key outranks
    /// the nested field the other reads.
    fn read_at<A: Copy>(&self, frame: &Frame<A>, i: usize) -> Option<Result<A, EvalError>> {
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

    /// The stage slot of `keys`, a root key read with no probe left for it.
    fn unprobed_slot(&self, keys: &[String]) -> Option<PathSlot> {
        let [key] = keys else {
            return None;
        };
        let at = self.unprobed.iter().position(|k| k == key)?;
        self.unprobed_at.get(at).copied()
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

    /// [`Plan::fill`] once it has paths to read in one pass.
    fn fill_all<'a, R: Record<'a>>(&self, record: R, frame: &mut Frame<R::At>) {
        // One path at one place is one lookup, with no other slot for a dotted
        // root key's probe to clear.
        if let [at] = *self.places
            && self.copies.is_empty()
        {
            frame[at] = Some(record.find_in(&self.reads, 0).map_err(read_error));
            return;
        }
        record.find_all(&self.reads, |p, got| {
            frame[self.places[p]] = Some(got.map_err(read_error));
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
            frame[self.places[p]] = Some(stage.0.at(slot).map_err(read_error));
        }
        self.after_fill(frame);
    }

    /// Copies each path's read to its second place, then, since a root key
    /// such as `a.b` changes what `a.b.c` reads, clears the slots a root key
    /// that is there outranks, so they resolve one by one in cel's order.
    fn after_fill<A: Copy>(&self, frame: &mut Frame<A>) {
        for &(to, from) in &self.copies {
            frame[to] = frame[from];
        }
        let mut found = 0_u64;
        for &j in &self.joined {
            if matches!(frame[j], Some(Ok(_))) {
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
            .chain(&self.unprobed_at)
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

/// The string literals of an `in` list, hashed.
#[derive(Debug)]
pub(super) struct StringSet(HashSet<Box<str>>);

/// A root key holding a dot, such as `a.b` for the path `a.b`.
#[derive(Debug)]
struct Joined {
    key: String,
    /// Where the frame holds the one-pass read of the key, if it does.
    probe: Option<usize>,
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
        /// Where the frame holds the one-pass read of the key, if it does.
        probe: Option<usize>,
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
    Call {
        func: Func,
        slot: usize,
        op: Cmp,
        lit: Lit,
    },
    In {
        slot: usize,
        lits: Vec<Lit>,
        /// The string literals, hashed, for a list long enough that a hash
        /// beats comparing each. Only a string value can equal one.
        strings: Option<Box<StringSet>>,
    },
    StartsWith {
        slot: usize,
        prefix: String,
    },
    EndsWith {
        slot: usize,
        suffix: String,
    },
    Contains {
        slot: usize,
        needle: String,
        find: Find,
    },
    /// `None` for an empty pattern, which every string matches.
    Matches {
        slot: usize,
        pattern: String,
        matcher: Option<Box<StrMatcher>>,
    },
}

/// How `contains` searches a string value.
#[derive(Debug)]
pub(super) enum Find {
    Byte(u8),
    Bytes(Box<Finder<'static>>),
}

/// Each slot's read for one record, filled as leaves first need it.
pub(super) type Frame<A> = [Option<Result<A, EvalError>>];

impl Program {
    /// Lowers `text`, or returns the first form outside the lowered subset.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the form, so the caller can run its interpreter.
    pub fn compile(text: &str) -> Result<Self, Refusal> {
        Self::compile_with(text, &Options::default())
    }

    /// [`Program::compile`] with `options`. Under [`Fallback::Cel`], text
    /// outside the lowered subset runs on cel, and [`Program::engine`] says so.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the form, so the caller can run its interpreter.
    /// Under [`Fallback::Cel`] it means the text is malformed or over a
    /// limit, cel can't compile it either, it calls `matches()` without
    /// `Options::allow_regex`, or the `expr-cel` feature is off.
    pub fn compile_with(text: &str, options: &Options) -> Result<Self, Refusal> {
        Self::compile_capped(text, options, MAX_FIELDS)
    }

    /// [`Program::compile_with`] with room for `max_fields` slots, which a set
    /// gives each text it took in alongside the others.
    pub(super) fn compile_capped(
        text: &str,
        options: &Options,
        max_fields: usize,
    ) -> Result<Self, Refusal> {
        let lexed = lex::lex(text);
        match (options.fallback, Self::lower(&lexed, options, max_fields)) {
            (Fallback::Cel, Err(lowered)) if lowered.cel_runs() => {
                Self::cel(&lexed, options, lowered)
            }
            (_, lowered) => lowered.map_err(|r| with_parse_errors(text, options, r)),
        }
    }

    #[cfg(feature = "expr-cel")]
    fn cel(lexed: &Lexed<'_>, options: &Options, _: Refusal) -> Result<Self, Refusal> {
        CelProgram::compile(lexed, options).map(|cel| Self::from_cel(cel, options))
    }

    #[cfg(not(feature = "expr-cel"))]
    fn cel(lexed: &Lexed<'_>, _: &Options, lowered: Refusal) -> Result<Self, Refusal> {
        Err(no_cel(lexed.text, lowered))
    }

    fn lower(lexed: &Lexed<'_>, options: &Options, max_fields: usize) -> Result<Self, Refusal> {
        let ast = parse::parse(lexed)?;
        let mut lower = Lower::new(options, lexed.text.len(), max_fields);
        let root = lower.node(ast)?;
        let mut program = Self::from_lower(lower);
        // One read in the plan is the leaf's slot, with no dotted root key
        // probed before it.
        program.one_leaf = program.plan.reads.len() == 1
            && matches!(
                root,
                Node::Leaf(
                    Leaf::HasPath { .. }
                        | Leaf::Cmp { .. }
                        | Leaf::Call { .. }
                        | Leaf::In { .. }
                        | Leaf::StartsWith { .. }
                        | Leaf::EndsWith { .. }
                        | Leaf::Matches { .. }
                        | Leaf::Contains { .. }
                )
            );
        program.root = root;
        Ok(program)
    }

    /// A program that only reads what `lower` gathered, for a value
    /// expression's or a set's filters.
    pub(super) fn from_lower(lower: Lower) -> Self {
        let Lower {
            mut slots,
            read,
            probes,
            unprobed,
            inputs,
            max_fields,
            options,
            ..
        } = lower;
        mark_shared(&mut slots, &read);
        let plan = Plan::new(&slots, &read, &probes, &unprobed, max_fields);
        Self {
            frame_len: plan.path_of.len(),
            plan,
            whole_record: options.whole_record,
            one_leaf: false,
            slots,
            inputs: inputs.into(),
            root: Node::Const(true),
            #[cfg(feature = "expr-cel")]
            cel: None,
        }
    }

    /// A program cel runs whole.
    #[cfg(feature = "expr-cel")]
    fn from_cel(cel: CelProgram, options: &Options) -> Self {
        let mut program = Self::from_lower(Lower::new(options, 0, MAX_FIELDS));
        program.cel = Some(Box::new(cel));
        program
    }

    /// Text cel runs whole, never lowered, so a test holds both engines to
    /// one answer.
    #[cfg(all(test, feature = "expr-cel"))]
    pub(super) fn compile_cel(text: &str, options: &Options) -> Result<Self, Refusal> {
        CelProgram::compile(&lex::lex(text), options).map(|cel| Self::from_cel(cel, options))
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
    pub(super) fn torn<'a, R: Record<'a>>(&self, record: R) -> bool {
        record.raw_json().is_some_and(|(bytes, _)| {
            if self.whole_record {
                !Json::is_valid(bytes)
            } else {
                !Json::is_closed(bytes)
            }
        })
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
            && plan.unprobed.is_empty()
            && plan.places.len() > 1
            && self.slots.iter().all(|s| s.joined.is_none() && !s.shared))
        .then_some(&*plan.places)
    }

    /// Whether a root key holding a dot has no probe left, so every path is
    /// read alone, as its own lookup, and not in one pass.
    pub(super) fn reads_each_path_alone(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.joined.as_ref().is_some_and(|j| j.probe.is_none()))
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

    /// Whether `record` reads the plan's paths in one pass.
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
        for (j, key) in plan.probe_keys.iter().enumerate() {
            let place = plan.probe_base + j;
            if stage_of[place].is_none() {
                stage_of[place] = Some(builder.path(slice::from_ref(key)));
            }
        }
        plan.unprobed_at = plan
            .unprobed
            .iter()
            .map(|key| builder.path(slice::from_ref(key)))
            .collect();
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
    ) -> Result<Self, Refusal> {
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

    /// Whether the expression is true on `json`. An error counts as false.
    #[must_use]
    pub fn matches(&self, json: &[u8]) -> bool {
        self.eval(json) == Outcome::True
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

    /// Whether the expression is true on `record`. An error counts as false.
    #[must_use]
    pub fn matches_record<'a, R: Record<'a>>(&self, record: R) -> bool {
        self.eval_record(record) == Outcome::True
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
                let read = probe.and_then(|i| self.plan.read_at(frame, i));
                let read = read.unwrap_or_else(|| {
                    let got = src
                        .find(&self.plan, *probe, slice::from_ref(key))
                        .map_err(read_error);
                    if let Some(cell) = probe.and_then(|i| frame.get_mut(i)) {
                        *cell = Some(got);
                    }
                    got
                });
                match read {
                    Ok(_) => Ok(true),
                    Err(EvalError::MissingRoot) => Ok(false),
                    Err(e) => Err(e),
                }
            }
            Leaf::HasPath {
                slot,
                missing_parent_false,
            } => {
                // The frame's read may be a dotted root key's, which `has()`
                // never reads.
                let got = src.find(&self.plan, Some(*slot), &self.slots[*slot].path.0);
                has_of(got, *missing_parent_false)
            }
            Leaf::Cmp { slot, .. }
            | Leaf::Call { slot, .. }
            | Leaf::In { slot, .. }
            | Leaf::StartsWith { slot, .. }
            | Leaf::EndsWith { slot, .. }
            | Leaf::Matches { slot, .. }
            | Leaf::Contains { slot, .. } => {
                let at = self.resolve(*slot, src, frame)?;
                Self::test(leaf, record, at)
            }
        }
    }

    /// Whether the value at `at` passes `leaf`, a leaf that reads one slot.
    #[allow(
        clippy::inline_always,
        reason = "out of line, a set of twelve `int()` filters took 6% more instructions"
    )]
    #[inline(always)]
    fn test<'a, R: Record<'a>>(leaf: &Leaf, record: R, at: R::At) -> Result<bool, EvalError> {
        match leaf {
            Leaf::Has { .. } | Leaf::HasRoot { .. } => {
                unreachable!("invariant: a has() on a parent or a root reads its own way")
            }
            Leaf::HasPath { .. } => Ok(true),
            Leaf::Cmp { op, lit, plain, .. } => {
                if let (Some(plain), Cmp::Eq | Cmp::Ne) = (plain, op)
                    && let Some(same) = record.is_plain_str(at, plain)
                {
                    return Ok(same == (*op == Cmp::Eq));
                }
                compare(record.scalar(at).map_err(read_error)?.as_ref(), *op, lit)
            }
            Leaf::Call { func, op, lit, .. } => {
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
            Leaf::StartsWith { prefix, .. } => Ok(str_of(record, at)?.starts_with(prefix.as_str())),
            Leaf::EndsWith { suffix, .. } => Ok(str_of(record, at)?.ends_with(suffix.as_str())),
            Leaf::Matches { matcher, .. } => {
                let s = str_of(record, at)?;
                Ok(matcher.as_ref().is_none_or(|m| m.is_match(s.as_bytes())))
            }
            Leaf::Contains { find, .. } => {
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
    pub(super) fn resolve<'a, S: Roots<'a>>(
        &self,
        i: usize,
        src: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Result<At<'a, S>, EvalError> {
        if let Some(done) = self.plan.read_at(frame, i) {
            frame[i] = Some(done);
            return done;
        }
        let slot = &self.slots[i];
        if let Some(joined) = &slot.joined {
            let read = joined.probe.and_then(|j| frame.get(j).copied().flatten());
            let read = read.unwrap_or_else(|| {
                src.find(&self.plan, joined.probe, slice::from_ref(&joined.key))
                    .map_err(read_error)
            });
            if let Ok(at) = read {
                frame[i] = Some(Ok(at));
                return Ok(at);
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
                let obj = self.resolve(p, src, frame)?;
                src.record()
                    .find_below(obj, &slot.path.0[self.slots[p].path.0.len()..])
            }
            None => src.find(&self.plan, Some(i), &slot.path.0),
        }
        .map_err(read_error);
        frame[i] = Some(got);
        got
    }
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
        // A list or an object is counted from its text.
        None => {
            let text = record.text(at).map_err(read_error)?;
            if record.kind(at).map_err(read_error)? == Kind::List {
                list_len(&text)?
            } else {
                let mut keys = object_keys(&text).map_err(read_error)?;
                keys.sort_unstable();
                keys.dedup();
                keys.len()
            }
        }
    };
    i64::try_from(n).map_err(|_| EvalError::Overflow)
}

/// A JSON array's element count.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn list_len(text: &str) -> Result<usize, EvalError> {
    sonic_rs::to_array_iter(text).try_fold(0, |n, item| {
        item.map(|_| n + 1).map_err(|_| EvalError::Malformed)
    })
}

/// A JSON array's element count.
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
        Some(Value::Str(s)) => parse_i64(&s),
        _ => Err(EvalError::TypeMismatch),
    }
}

/// `s` as `str::parse::<i64>` reads it: an optional sign and decimal digits.
/// Up to 18 digits can't pass i64, so they're summed here, eight at a time,
/// where `parse` is an out-of-line call. Other text goes to `parse`.
fn parse_i64(s: &str) -> Result<i64, EvalError> {
    let (negative, digits) = match s.as_bytes() {
        [b'-', digits @ ..] => (true, digits),
        [b'+', digits @ ..] | digits => (false, digits),
    };
    if digits.is_empty() || digits.len() > 18 {
        return s.parse::<i64>().map_err(|_| EvalError::Conversion);
    }
    let mut n: u64 = 0;
    let mut rest = digits;
    while let Some((chunk, tail)) = rest.split_first_chunk::<8>() {
        let eight = eight_digits(u64::from_le_bytes(*chunk)).ok_or(EvalError::Conversion)?;
        n = n * 100_000_000 + eight;
        rest = tail;
    }
    for &byte in rest {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return Err(EvalError::Conversion);
        }
        n = n * 10 + u64::from(digit);
    }
    let n = i64::try_from(n).map_err(|_| EvalError::Conversion)?;
    Ok(if negative { -n } else { n })
}

/// Eight ASCII digits, the first in the low byte, as a number, or `None` when
/// a byte isn't a digit.
const fn eight_digits(word: u64) -> Option<u64> {
    const HIGH: u64 = 0xF0F0_F0F0_F0F0_F0F0;
    // A digit's high nibble is 3, and adding 6 keeps it 3 while the low nibble is 0 to 9.
    let nibbles = (word & HIGH) | ((word.wrapping_add(0x0606_0606_0606_0606) & HIGH) >> 4);
    if nibbles != 0x3333_3333_3333_3333 {
        return None;
    }
    let pairs = (word & 0x0F0F_0F0F_0F0F_0F0F).wrapping_mul(2561) >> 8;
    let quads = (pairs & 0x00FF_00FF_00FF_00FF).wrapping_mul(6_553_601) >> 16;
    Some((quads & 0x0000_FFFF_0000_FFFF).wrapping_mul(42_949_672_960_001) >> 32)
}

/// cel's `==`: numbers across int, uint and double by value, an int
/// against a double through `f64`, any other mix false.
#[allow(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    reason = "cel compares an int with a double through f64, exactly"
)]
fn equal(v: Option<&Value<'_>>, lit: &Lit) -> bool {
    let Some(v) = v else {
        return false;
    };
    match (v, lit) {
        (Value::Str(a), Lit::Str(b)) => a == b,
        (Value::Int(a), Lit::Int(b)) => a == b,
        (Value::UInt(a), Lit::Uint(b)) => a == b,
        (Value::Float(a), Lit::Double(b)) => a == b,
        (Value::Int(a), Lit::Uint(b)) => u64::try_from(*a).is_ok_and(|a| a == *b),
        (Value::UInt(a), Lit::Int(b)) => i64::try_from(*a).is_ok_and(|a| a == *b),
        (Value::Int(a), Lit::Double(b)) => *a as f64 == *b,
        (Value::UInt(a), Lit::Double(b)) => *a as f64 == *b,
        (Value::Float(a), Lit::Int(b)) => *a == *b as f64,
        (Value::Float(a), Lit::Uint(b)) => *a == *b as f64,
        (Value::Bool(a), Lit::Bool(b)) => a == b,
        (Value::Null, Lit::Null) => true,
        _ => false,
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

/// Builds slots and leaves from the parsed tree.
pub(super) struct Lower {
    pub(super) slots: Vec<Slot>,
    /// The slots leaves read directly, one entry per leaf.
    pub(super) read: Vec<usize>,
    /// The root keys `has()` reads, each one key long, in probe order.
    pub(super) probes: Vec<Vec<String>>,
    /// The root keys read with no probe left for them, each once.
    pub(super) unprobed: Vec<String>,
    /// Each field path the text reads, once, in the order first read.
    pub(super) inputs: Vec<Box<[String]>>,
    pub(super) len: usize,
    options: Options,
    /// The most slots this lowering may add.
    max_fields: usize,
    /// The last refusal was for want of a slot, which a set can't recover from.
    pub(super) full: bool,
}

/// Marks each slot that two or more leaf reads pass through or stop at.
fn mark_shared(slots: &mut [Slot], read: &[usize]) {
    let mut through = vec![0_u32; slots.len()];
    let mut seen = Vec::new();
    for &leaf in read {
        if seen.contains(&leaf) {
            continue;
        }
        seen.push(leaf);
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
            slots: Vec::new(),
            read: Vec::new(),
            len,
            options: options.clone(),
            max_fields,
            probes: Vec::new(),
            unprobed: Vec::new(),
            inputs: Vec::new(),
            full: false,
        }
    }

    fn nodes(&mut self, terms: Vec<Ast>) -> Result<Vec<Node>, Refusal> {
        terms.into_iter().map(|t| self.node(t)).collect()
    }

    pub(super) fn node(&mut self, ast: Ast) -> Result<Node, Refusal> {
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
                        return Err(Refusal::new(
                            at,
                            Cow::Borrowed(
                                "has() on a bare name, which runs only with Options::root_presence",
                            ),
                            ErrorClass::Refused,
                        ));
                    }
                    let probe = self.probe(key);
                    self.input(&path.0);
                    return Ok(Node::Leaf(Leaf::HasRoot {
                        key: key.clone(),
                        probe,
                    }));
                }
                // Below a root key, `find` of the whole path names which key
                // is missing, so one read settles it.
                if parent.len() == 1 {
                    return Ok(Node::Leaf(Leaf::HasPath {
                        slot: self.read(&path)?,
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
                if !matches!(op, Cmp::Eq | Cmp::Ne) && matches!(lit, Lit::Bool(_) | Lit::Null) {
                    return Err(self.refuse("an ordering against a bool or null"));
                }
                let plain = match &lit {
                    Lit::Str(s) => PlainLiteral::new(s),
                    _ => None,
                };
                Node::Leaf(Leaf::Cmp {
                    slot: self.read(&path)?,
                    op,
                    lit,
                    plain,
                })
            }
            Ast::Call(func, path, op, lit) => {
                if !matches!(op, Cmp::Eq | Cmp::Ne) && matches!(lit, Lit::Bool(_) | Lit::Null) {
                    return Err(self.refuse("an ordering against a bool or null"));
                }
                Node::Leaf(Leaf::Call {
                    func,
                    slot: self.read(&path)?,
                    op,
                    lit,
                })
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
                Node::Leaf(Leaf::In {
                    slot: self.read(&path)?,
                    lits,
                    strings,
                })
            }
            Ast::Method(path, method, arg) => {
                let slot = self.read(&path)?;
                Node::Leaf(match method {
                    Method::StartsWith => Leaf::StartsWith { slot, prefix: arg },
                    Method::EndsWith => Leaf::EndsWith { slot, suffix: arg },
                    Method::Contains => {
                        let find = match arg.as_bytes() {
                            [b] => Find::Byte(*b),
                            bytes => Find::Bytes(Box::new(Finder::new(bytes).into_owned())),
                        };
                        Leaf::Contains {
                            slot,
                            needle: arg,
                            find,
                        }
                    }
                    Method::Matches => self.matches(slot, arg)?,
                })
            }
        })
    }

    /// A `matches()` leaf: refused unless the caller allows regex, or when
    /// cel's string regex wouldn't compile the pattern.
    fn matches(&self, slot: usize, pattern: String) -> Result<Leaf, Refusal> {
        if !self.options.allow_regex {
            return Err(self.refuse("matches(), which runs only with Options::allow_regex"));
        }
        // cel compiles the text and builds the pattern only on a branch it takes.
        if regex_syntax::Parser::new().parse(&pattern).is_err() {
            return Err(self.refuse("a matches() pattern cel's regex refuses"));
        }
        let matcher = if pattern.is_empty() {
            None
        } else {
            let m = StrMatcher::new(&pattern)
                .map_err(|_| self.refuse("a matches() pattern strmatch can't build"))?;
            Some(Box::new(m))
        };
        Ok(Leaf::Matches {
            slot,
            pattern,
            matcher,
        })
    }

    /// The slot for `path`, adding it and its prefixes when new.
    fn slot(&mut self, path: &Path) -> Result<usize, Refusal> {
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
        if let Some(i) = self.slots.iter().position(|s| &s.path == path) {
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
        let joined = path.joined().map(|key| Joined {
            probe: self.probe(&key),
            key,
        });
        self.slots.push(Slot {
            parent,
            path: path.clone(),
            shared: false,
            joined,
        });
        Ok(self.slots.len() - 1)
    }

    /// The frame place for a `has()` of the root key `key`, `None` once
    /// `max_fields` probes are taken, when the key is listed in `unprobed`.
    fn probe(&mut self, key: &str) -> Option<usize> {
        let j = match self.probes.iter().position(|p| p[0] == key) {
            Some(j) => j,
            None if self.probes.len() < self.max_fields => {
                self.probes.push(vec![key.to_owned()]);
                self.probes.len() - 1
            }
            None => {
                if !self.unprobed.iter().any(|k| k == key) {
                    self.unprobed.push(key.to_owned());
                }
                return None;
            }
        };
        Some(self.max_fields + j)
    }

    /// The slot for `path`, recorded as read by one leaf.
    pub(super) fn read(&mut self, path: &Path) -> Result<usize, Refusal> {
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
            if let Some(key) = self.slots[i].joined.as_ref().map(|j| j.key.clone()) {
                self.input(&[key]);
            }
            at = self.slots[i].parent;
        }
        self.input(keys);
    }

    /// Records `keys` as a path the text reads, unless it already is one.
    fn input(&mut self, keys: &[String]) {
        if !self.inputs.iter().any(|p| **p == *keys) {
            self.inputs.push(keys.into());
        }
    }

    pub(super) const fn refuse(&self, why: &'static str) -> Refusal {
        Refusal::new(0..self.len, Cow::Borrowed(why), ErrorClass::Refused)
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
    /// Slot `i`'s path, its keys joined by dots.
    pub(super) fn path(&self, i: usize) -> String {
        self.slots[i].path.0.join(".")
    }

    /// Slot `i`'s keys.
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
        let path = |i: usize| self.path(i);
        match leaf {
            Leaf::Has { parent, key, .. } => write!(f, "has({}.{key})", path(*parent)),
            Leaf::HasRoot { key, .. } => write!(f, "has({key})"),
            Leaf::HasPath { slot, .. } => write!(f, "has({})", path(*slot)),
            Leaf::Cmp { slot, op, lit, .. } => write!(f, "{op:?}({}, {lit:?})", path(*slot)),
            Leaf::Call {
                func,
                slot,
                op,
                lit,
            } => {
                let name = match func {
                    Func::Size | Func::SizeMethod => "size",
                    Func::Int => "int",
                };
                write!(f, "{op:?}({name}({}), {lit:?})", path(*slot))
            }
            Leaf::In { slot, lits, .. } => {
                write!(f, "in({}, {} values)", path(*slot), lits.len())
            }
            Leaf::StartsWith { slot, prefix } => write!(f, "prefix({}, {prefix:?})", path(*slot)),
            Leaf::EndsWith { slot, suffix } => write!(f, "suffix({}, {suffix:?})", path(*slot)),
            Leaf::Matches { slot, pattern, .. } => {
                write!(f, "matches({}, {pattern:?})", path(*slot))
            }
            Leaf::Contains { slot, needle, find } => {
                let how = match find {
                    Find::Byte(_) => "memchr",
                    Find::Bytes(_) => "memmem",
                };
                write!(f, "{how}({}, {needle:?})", path(*slot))
            }
        }
    }
}
