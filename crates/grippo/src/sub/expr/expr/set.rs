// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/set.rs
// Purpose:   Many CEL filters over one record, sharing field reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Many lowered filters run over one record at once: each field the set reads
//! is read once, and every `field == "literal"` on one field is one hash
//! lookup.

use std::fmt;
use std::sync::OnceLock;

use crate::sub::core::{Classify, Value};

use crate::sub::expr::json::{Compare, LiteralRowSet, Path as JsonPath, Scalar};
use crate::sub::expr::record::{Json, ReadsBuilder, Record, Stage};

#[cfg(feature = "expr-cel")]
use super::fallback::CelProgram;
use super::lex;
use super::parse::{self, Cmp, Lit, RefusalError};
#[cfg(not(feature = "expr-cel"))]
use super::program::no_cel;
use super::program::{
    At, Fallback, Frame, Leaf, Lower, Node, Options, Outcome, Program, Roots, with_parse_errors,
};
use super::value::EvalError;

/// The most distinct field paths, prefixes included, one set reads.
pub const MAX_SET_FIELDS: usize = 64;

/// The text that took a [`ProgramSet`] past [`MAX_SET_FIELDS`] field paths.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetError {
    /// The text's place in the texts.
    pub index: usize,
    /// The refusal, its span in that text.
    pub refusal: RefusalError,
}

impl Classify for SetError {
    fn class(&self) -> crate::sub::core::ErrorClass {
        self.refusal.class()
    }
}

impl fmt::Display for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal.fmt(f)
    }
}

impl std::error::Error for SetError {}

/// Many CEL filters lowered together over one table of field reads.
#[derive(Debug)]
pub struct ProgramSet {
    filter: Program,
    /// The filters no index answers, by position, in order.
    residual: Vec<(usize, Node)>,
    /// The slot each path of `literals` is read from, in its order.
    index: Vec<usize>,
    /// The filters of each path of `index`, ascending.
    index_filters: Vec<Vec<usize>>,
    /// The `field == "literal"` filters, a row each in position order.
    literals: LiteralRowSet,
    /// The filter each row of `literals` stands for, ascending.
    row_filter: Vec<usize>,
    /// Every index and filter [`ProgramSet::first`] may ask, lowest
    /// position first, each with the lowest filter it can give.
    sources: Vec<(usize, Source)>,
    /// The index each path of the one-pass read feeds, where every filter
    /// is an index row and the frame adds nothing to the read.
    plain: Option<Box<[(usize, usize)]>>,
    /// The filters that refused, by position, and why.
    refused: Vec<(usize, RefusalError)>,
    /// Whether a root key holding a dot had no probe left, so the set reads
    /// each path as its own lookup.
    starved: bool,
    /// The texts the set was compiled from, for [`ProgramSet::outcomes`].
    texts: Box<[Box<str>]>,
    /// The options they were compiled with.
    options: Options,
    /// Each text compiled by itself, built when a record's shared read
    /// faults, since a read of every path at once can differ from a read of one
    /// on a record with a fault inside it.
    alone: OnceLock<Vec<Option<Program>>>,
    /// The filters cel runs, by position.
    #[cfg(feature = "expr-cel")]
    cel: Vec<(usize, CelProgram)>,
}

/// Where [`ProgramSet::first`] takes a filter's answer from.
#[derive(Debug, Clone, Copy)]
enum Source {
    Index(usize),
    Residual(usize),
    #[cfg(feature = "expr-cel")]
    Cel(usize),
}

/// The refusal `text` gets in an empty set, when it's refused for anything
/// but the set's field paths.
fn refused_alone(text: &str, options: &Options) -> Option<RefusalError> {
    let mut lower = Lower::new(options, text.len(), MAX_SET_FIELDS);
    let refusal = parse::parse(&lex::lex(text))
        .and_then(|ast| lower.node(ast))
        .err()?;
    (!lower.full).then_some(refusal)
}

impl ProgramSet {
    /// Lowers each of `texts` into one set. A text that refuses is left out
    /// and listed by [`ProgramSet::refused`], so the caller runs its
    /// interpreter for that one. Under [`Fallback::Cel`] cel runs it
    /// instead, and only a text cel can't compile is listed.
    ///
    /// # Errors
    ///
    /// A [`SetError`] naming the text that took the set past
    /// [`MAX_SET_FIELDS`] paths, when that text alone lowers.
    pub fn compile<S: AsRef<str>>(texts: &[S], options: &Options) -> Result<Self, SetError> {
        let mut lower = Lower::new(options, 0, MAX_SET_FIELDS);
        let mut roots = Vec::with_capacity(texts.len());
        let mut refused = Vec::new();
        #[cfg(feature = "expr-cel")]
        let mut cel = Vec::new();
        for (i, text) in texts.iter().enumerate() {
            let text = text.as_ref();
            lower.len = text.len();
            let slots_before = lower.slots.len();
            let reads_before = lower.read.len();
            let probes_before = lower.probes.len();
            let unprobed_before = lower.unprobed.len();
            let lexed = lex::lex(text);
            let lowered = match parse::parse(&lexed).and_then(|ast| lower.node(ast)) {
                Err(refusal) if lower.full => {
                    lower.full = false;
                    match refused_alone(text, options) {
                        Some(other) => Err(other),
                        None => return Err(SetError { index: i, refusal }),
                    }
                }
                lowered => lowered,
            };
            match lowered {
                Ok(node) => roots.push(Some(node)),
                Err(r) => {
                    lower.slots.truncate(slots_before);
                    lower.read.truncate(reads_before);
                    lower.probes.truncate(probes_before);
                    lower.unprobed.truncate(unprobed_before);
                    roots.push(None);
                    #[cfg(feature = "expr-cel")]
                    let r = match options.fallback {
                        Fallback::Cel if r.cel_runs() => match CelProgram::compile(&lexed, options)
                        {
                            Ok(program) => {
                                cel.push((i, program));
                                continue;
                            }
                            Err(r) => r,
                        },
                        _ => with_parse_errors(text, options, r),
                    };
                    #[cfg(not(feature = "expr-cel"))]
                    let r = match options.fallback {
                        Fallback::Cel => no_cel(text, r),
                        _ => with_parse_errors(text, options, r),
                    };
                    refused.push((i, r));
                }
            }
        }
        let filter = Program::from_lower(lower);
        let starved = filter.reads_each_path_alone();
        let mut index: Vec<usize> = Vec::new();
        let mut index_filters: Vec<Vec<usize>> = Vec::new();
        let mut rows: Vec<(JsonPath, String, Compare)> = Vec::new();
        let mut row_filter = Vec::new();
        let mut residual = Vec::new();
        let mut sources = Vec::new();
        for (id, root) in roots.into_iter().enumerate() {
            match root {
                // The index finds rows by key path, so it holds one slot a path:
                // a second slot of that path, `a["b"]` beside a dotted `a.b`,
                // is residual.
                Some(Node::Leaf(Leaf::Cmp {
                    slot,
                    op: Cmp::Eq,
                    lit: Lit::Str(want),
                    ..
                })) if let Ok(path) = JsonPath::from_keys(filter.keys(slot).iter().cloned())
                    && index
                        .iter()
                        .all(|&s| s == slot || filter.keys(s) != filter.keys(slot)) =>
                {
                    let at = index.iter().position(|&s| s == slot).unwrap_or_else(|| {
                        sources.push((id, Source::Index(index.len())));
                        index.push(slot);
                        index_filters.push(Vec::new());
                        index.len() - 1
                    });
                    rows.push((path, want, Compare::Str));
                    row_filter.push(id);
                    index_filters[at].push(id);
                }
                Some(node) => {
                    sources.push((id, Source::Residual(residual.len())));
                    residual.push((id, node));
                }
                None => {}
            }
        }
        #[cfg(feature = "expr-cel")]
        sources.extend(
            cel.iter()
                .enumerate()
                .map(|(i, (id, _))| (*id, Source::Cel(i))),
        );
        sources.sort_by_key(|&(low, _)| low);
        #[cfg(feature = "expr-cel")]
        let no_cel = cel.is_empty();
        #[cfg(not(feature = "expr-cel"))]
        let no_cel = true;
        let plain = filter
            .plain_places()
            .filter(|places| residual.is_empty() && no_cel && places.len() == index.len())
            .and_then(|places| {
                places
                    .iter()
                    .map(|slot| {
                        let at = index.iter().position(|s| s == slot)?;
                        let low = sources.iter().find_map(|&(low, source)| {
                            matches!(source, Source::Index(i) if i == at).then_some(low)
                        })?;
                        Some((at, low))
                    })
                    .collect::<Option<Box<[(usize, usize)]>>>()
            });
        Ok(Self {
            plain,
            filter,
            residual,
            index,
            index_filters,
            literals: LiteralRowSet::new(rows),
            row_filter,
            sources,
            refused,
            starved,
            texts: texts.iter().map(|t| Box::from(t.as_ref())).collect(),
            options: options.clone(),
            alone: OnceLock::new(),
            #[cfg(feature = "expr-cel")]
            cel,
        })
    }

    /// The filters that refused, by their position in the texts, and why.
    #[must_use]
    pub fn refused(&self) -> &[(usize, RefusalError)] {
        &self.refused
    }

    /// Whether raw JSON is read for the indexes with no frame.
    #[cfg(all(test, feature = "expr-cel"))]
    pub(super) const fn reads_plain(&self) -> bool {
        self.plain.is_some()
    }

    /// Every filter true on `json`, by position, in order, into `out`.
    /// `out` is cleared first. A refused filter is never listed. Every field
    /// the set reads is found in one pass.
    pub fn matching(&self, json: &[u8], out: &mut Vec<usize>) {
        self.matching_record(Json::new(Json::without_bom(json)), out);
    }

    /// [`ProgramSet::matching`] over `record`: raw JSON, a raw line or the
    /// fields a parser chain wrote.
    pub fn matching_record<'a, R: Record<'a>>(&self, record: R, out: &mut Vec<usize>) {
        if self.filter.torn(record) {
            out.clear();
            return;
        }
        if let Some(index_of) = &self.plain
            && Program::reads_at_once(record)
        {
            return self.matching_plain(record, index_of, out);
        }
        self.filter.in_frame::<R, _>(|frame| {
            self.filter.prefill(record, frame);
            self.collect(&mut { record }, frame, out);
        });
    }

    /// [`ProgramSet::matching_record`] with each index asked from the
    /// one-pass read, `index_of` giving each path's index.
    fn matching_plain<'a, R: Record<'a>>(
        &self,
        record: R,
        index_of: &[(usize, usize)],
        out: &mut Vec<usize>,
    ) {
        out.clear();
        let mut lists = 0;
        self.filter.read_all(record, |p, got| {
            if let Ok(at) = got
                && let Ok(Some(Value::Str(s))) = record.scalar(at)
            {
                self.literals
                    .rows_for(index_of[p].0, Scalar::Str(&s), |rows| {
                        if let [row] = *rows {
                            out.push(self.row_filter[row]);
                        } else {
                            out.extend(rows.iter().map(|&row| self.row_filter[row]));
                        }
                        lists += 1;
                    });
            }
        });
        match (lists, &mut out[..]) {
            (0 | 1, _) => {}
            (_, [a, b]) => {
                if *a > *b {
                    std::mem::swap(a, b);
                }
            }
            _ => out.sort_unstable(),
        }
    }

    /// [`ProgramSet::compile`], with every path the set reads added to
    /// `builder`, so a [`Stage`] of the set it builds serves
    /// [`ProgramSet::matching_in`] and reads each path once for every
    /// consumer compiled into it.
    ///
    /// # Errors
    ///
    /// As [`ProgramSet::compile`].
    pub fn compile_in<S: AsRef<str>>(
        texts: &[S],
        options: &Options,
        builder: &mut ReadsBuilder,
    ) -> Result<Self, SetError> {
        let mut set = Self::compile(texts, options)?;
        set.filter.share(builder);
        Ok(set)
    }

    /// [`ProgramSet::matching`] over the record `stage` reads, its fields
    /// read through the stage. A stage of a set this one wasn't compiled into
    /// with [`ProgramSet::compile_in`] reads the record as
    /// [`ProgramSet::matching_record`] does.
    pub fn matching_in<'a, R: Record<'a>>(
        &self,
        stage: &mut Stage<'_, 'a, R>,
        out: &mut Vec<usize>,
    ) {
        let record = stage.record();
        if self.filter.torn(record) {
            out.clear();
            return;
        }
        self.filter.in_frame::<R, _>(|frame| {
            if let Some(mut stage) = self.filter.staged(stage) {
                self.filter.fill_staged(&mut stage, frame);
                self.collect(&mut stage, frame, out);
            } else {
                self.filter.prefill(record, frame);
                self.collect(&mut { record }, frame, out);
            }
        });
    }

    /// Each filter's [`Outcome`] on `json`, by position, into `out`, which is
    /// cleared first and holds one entry per text. A filter the set runs gives
    /// `Some` of what [`Program::eval`] gives for that text alone, and a
    /// filter listed by [`ProgramSet::refused`] gives `None`, for the caller
    /// to run itself. A record that isn't closed gives every filter run
    /// [`EvalError::Malformed`]. Every field the set reads is found in one
    /// pass. Where a read in it is `Malformed`, or a root key holding a dot
    /// has no probe left, each filter runs on its own instead, reading only
    /// its own paths as [`Program::eval`] does.
    pub fn outcomes(&self, json: &[u8], out: &mut Vec<Option<Outcome>>) {
        self.outcomes_record(Json::new(Json::without_bom(json)), out);
    }

    /// [`ProgramSet::outcomes`] over `record`: raw JSON, a raw line or the
    /// fields a parser chain wrote.
    pub fn outcomes_record<'a, R: Record<'a>>(&self, record: R, out: &mut Vec<Option<Outcome>>) {
        if self.filter.torn(record) {
            self.blank(Outcome::Error(EvalError::Malformed), out);
            return;
        }
        self.blank(Outcome::False, out);
        if self.starved {
            self.fill_alone(record, out);
            return;
        }
        let faulted = self.filter.in_frame::<R, _>(|frame| {
            self.filter.prefill(record, frame);
            self.fill_outcomes(&mut { record }, frame, out)
        });
        if faulted {
            self.fill_alone(record, out);
        }
    }

    /// `out` holding `fill` for each filter the set runs and `None` for each
    /// it refused.
    fn blank(&self, fill: Outcome, out: &mut Vec<Option<Outcome>>) {
        out.clear();
        out.resize(self.texts.len(), Some(fill));
        for &(id, _) in &self.refused {
            out[id] = None;
        }
    }

    /// The outcome of each filter the set runs, into `out` filled with
    /// `False`, which is what a string no row names gives an index row.
    /// Whether any read came back [`EvalError::Malformed`], which a read of
    /// every path at once and a read of one can differ on.
    fn fill_outcomes<'a, S: Roots<'a>>(
        &self,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
        out: &mut [Option<Outcome>],
    ) -> bool {
        let malformed = Outcome::Error(EvalError::Malformed);
        let mut faulted = false;
        for (at, filters) in self.index_filters.iter().enumerate() {
            match self.filter.scalar(self.index[at], record, frame) {
                Ok(Some(Value::Str(s))) => self.literals.rows_for(at, Scalar::Str(&s), |rows| {
                    for &row in rows {
                        out[self.row_filter[row]] = Some(Outcome::True);
                    }
                }),
                // A value that reads and isn't a string equals no literal.
                Ok(_) => {}
                Err(EvalError::Malformed) => faulted = true,
                // A path that can't be read fails every row on it alike.
                Err(error) => {
                    for &id in filters {
                        out[id] = Some(Outcome::Error(error));
                    }
                }
            }
        }
        for (id, node) in &self.residual {
            let outcome = self.filter.node(node, record, frame);
            faulted |= outcome == malformed;
            out[*id] = Some(outcome);
        }
        #[cfg(feature = "expr-cel")]
        for (id, program) in &self.cel {
            out[*id] = Some(program.outcome(record.record()));
        }
        faulted
    }

    /// Each filter again as its text gives it alone, [`Program::eval_record`]'s
    /// own read of its own paths, for a filter the set runs. Each is built
    /// with the set's room for paths, as a text past `MAX_FIELDS` needs. A
    /// text the set took in lowers alone, so [`EvalError::Other`] is for a
    /// program that doesn't build, never a stale outcome.
    fn fill_alone<'a, R: Record<'a>>(&self, record: R, out: &mut [Option<Outcome>]) {
        let alone = self.alone.get_or_init(|| {
            let texts = self.texts.iter();
            texts
                .map(|t| Program::compile_capped(t, &self.options, MAX_SET_FIELDS).ok())
                .collect()
        });
        for (slot, program) in out.iter_mut().zip(alone) {
            if slot.is_some() {
                *slot = Some(
                    program
                        .as_ref()
                        .map_or(Outcome::Error(EvalError::Other), |program| {
                            program.eval_record(record)
                        }),
                );
            }
        }
    }

    fn collect<'a, S: Roots<'a>>(
        &self,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        // Each list below is ascending, so one list alone needs no sort.
        let mut lists = 0;
        for at in 0..self.index.len() {
            self.hits(at, record, frame, |rows| {
                out.extend(rows.iter().map(|&row| self.row_filter[row]));
                lists += 1;
            });
        }
        let before = out.len();
        for (id, node) in &self.residual {
            if self.filter.node(node, record, frame) == Outcome::True {
                out.push(*id);
            }
        }
        lists += usize::from(out.len() > before);
        #[cfg(feature = "expr-cel")]
        {
            let before = out.len();
            for (id, program) in &self.cel {
                if program.outcome(record.record()) == Outcome::True {
                    out.push(*id);
                }
            }
            lists += usize::from(out.len() > before);
        }
        if lists > 1 {
            out.sort_unstable();
        }
    }

    /// The filters `index` gives for the value in its slot, if any.
    fn hits<'a, 's, S: Roots<'a>>(
        &'s self,
        at: usize,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
        rows: impl FnMut(&'s [usize]),
    ) {
        if let Ok(Some(Value::Str(s))) = self.filter.scalar(self.index[at], record, frame) {
            self.literals.rows_for(at, Scalar::Str(&s), rows);
        }
    }

    /// The first filter true on `json`, by position: what
    /// [`ProgramSet::matching`] lists first, `None` when it lists none.
    ///
    /// The indexes and filters run lowest position first, and the run stops
    /// once no later one can give a lower position. That saves filter work,
    /// not reads: raw JSON has every field the set reads filled in one pass
    /// before the first filter runs. A record read a field at a time reads
    /// only the fields the run reaches.
    #[must_use]
    pub fn first(&self, json: &[u8]) -> Option<usize> {
        self.first_record(Json::new(Json::without_bom(json)))
    }

    /// [`ProgramSet::first`] over `record`: raw JSON, a raw line or the
    /// fields a parser chain wrote.
    #[must_use]
    pub fn first_record<'a, R: Record<'a>>(&self, record: R) -> Option<usize> {
        if self.filter.torn(record) {
            return None;
        }
        if let Some(index_of) = &self.plain
            && Program::reads_at_once(record)
        {
            return self.first_plain(record, index_of);
        }
        self.filter.in_frame::<R, _>(|frame| {
            // Raw JSON is read in the one pass `matching` reads, since a
            // field read alone can differ from it on a broken record.
            self.filter.prefill(record, frame);
            self.first_in(&mut { record }, frame)
        })
    }

    /// [`ProgramSet::first_record`] with each index asked from the one-pass
    /// read, `index_of` giving each path's index and its lowest filter.
    fn first_plain<'a, R: Record<'a>>(
        &self,
        record: R,
        index_of: &[(usize, usize)],
    ) -> Option<usize> {
        let mut best: Option<usize> = None;
        self.filter.read_all(record, |p, got| {
            let (index, low) = index_of[p];
            // An index whose lowest filter can't beat the best so far isn't asked.
            if best.is_none_or(|b| b > low)
                && let Ok(at) = got
                && let Ok(Some(Value::Str(s))) = record.scalar(at)
            {
                self.literals.rows_for(index, Scalar::Str(&s), |rows| {
                    if let Some(&row) = rows.first() {
                        let id = self.row_filter[row];
                        best = Some(best.map_or(id, |b| b.min(id)));
                    }
                });
            }
        });
        best
    }

    fn first_in<'a, S: Roots<'a>>(
        &self,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
    ) -> Option<usize> {
        let mut best: Option<usize> = None;
        for &(low, source) in &self.sources {
            if best.is_some_and(|b| b <= low) {
                break;
            }
            // A filter run on its own is `low`, the lowest any later source
            // gives, so a true one ends the run.
            match source {
                Source::Index(i) => self.hits(i, record, frame, |rows| {
                    if let Some(&row) = rows.first() {
                        let id = self.row_filter[row];
                        best = Some(best.map_or(id, |b| b.min(id)));
                    }
                }),
                Source::Residual(i) => {
                    if self.filter.node(&self.residual[i].1, record, frame) == Outcome::True {
                        return Some(low);
                    }
                }
                #[cfg(feature = "expr-cel")]
                Source::Cel(i) => {
                    if self.cel[i].1.outcome(record.record()) == Outcome::True {
                        return Some(low);
                    }
                }
            }
        }
        best
    }
}
