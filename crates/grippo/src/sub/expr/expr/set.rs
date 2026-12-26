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
    At, Engine, Fallback, Frame, Leaf, Lower, Node, Options, Outcome, Program, Roots,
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
    /// The texts the set was compiled from, for [`ProgramSet::outcomes`].
    texts: Box<[Box<str>]>,
    options: Options,
    /// Each text compiled by itself, built when a value it uses first fails
    /// to read, since a read of every path at once can differ from a read of
    /// one on a record with a fault inside it.
    alone: Box<[OnceLock<Option<Box<Program>>>]>,
    /// The filters cel runs, by position.
    #[cfg(feature = "expr-cel")]
    cel: Vec<(usize, CelProgram)>,
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Index(usize),
    Residual(usize),
    #[cfg(feature = "expr-cel")]
    Cel(usize),
}

fn refused_alone(text: &str, options: &Options) -> Option<RefusalError> {
    let mut lower = Lower::new(options, text.len(), MAX_SET_FIELDS);
    parse::parse(&lex::lex(text))
        .and_then(|ast| lower.node(ast))
        .err()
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
            let kept = lower.kept();
            let lexed = lex::lex(text);
            let parsed = parse::parse(&lexed);
            #[cfg(feature = "expr-cel")]
            let parsed = super::own::lowers(&lexed, options).and(parsed);
            let lowered = match parsed.and_then(|ast| lower.node(ast)) {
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
                    lower.undo(kept);
                    roots.push(None);
                    #[cfg(feature = "expr-cel")]
                    let r = match options.fallback {
                        Fallback::Cel if r.cel_runs() => match CelProgram::compile(&lexed, options)
                        {
                            Ok(program) => {
                                program.reads.reads().for_each(|path| lower.input(path));
                                cel.push((i, program));
                                continue;
                            }
                            Err(r) => r,
                        },
                        _ => r.checked_by_cel(text, options),
                    };
                    #[cfg(not(feature = "expr-cel"))]
                    let r = match options.fallback {
                        Fallback::Cel => no_cel(text, r),
                        _ => r.checked_by_cel(text, options),
                    };
                    refused.push((i, r));
                }
            }
        }
        let filter = Program::from_lower(lower);
        let mut index: Vec<usize> = Vec::new();
        let mut index_filters: Vec<Vec<usize>> = Vec::new();
        let mut paths: Vec<JsonPath> = Vec::new();
        let mut rows: Vec<(usize, String, Compare)> = Vec::new();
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
                })) if let Some(at) = index.iter().position(|&s| s == slot).or_else(|| {
                    let keys = filter.keys(slot);
                    if index.iter().any(|&s| filter.keys(s) == keys) {
                        return None;
                    }
                    paths.push(JsonPath::from_keys(keys.iter().cloned()).ok()?);
                    sources.push((id, Source::Index(index.len())));
                    index.push(slot);
                    index_filters.push(Vec::new());
                    Some(index.len() - 1)
                }) =>
                {
                    rows.push((at, want, Compare::Str));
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
            literals: LiteralRowSet::placed(paths, rows),
            row_filter,
            sources,
            refused,
            texts: texts.iter().map(|t| Box::from(t.as_ref())).collect(),
            options: options.clone(),
            alone: texts.iter().map(|_| OnceLock::new()).collect(),
            #[cfg(feature = "expr-cel")]
            cel,
        })
    }

    /// The filters built on their own so far.
    #[cfg(all(test, feature = "expr-cel"))]
    pub(super) fn built(&self) -> Vec<usize> {
        let built = |&i: &usize| self.alone[i].get().is_some_and(Option::is_some);
        (0..self.alone.len()).filter(built).collect()
    }

    /// The filters that refused, by their position in the texts, and why.
    #[must_use]
    pub fn refused(&self) -> &[(usize, RefusalError)] {
        &self.refused
    }

    /// Each field path the set's filters read, as its keys, once, in the order the texts first
    /// read it, as [`Program::reads`] gives one filter's. A refused filter adds none.
    pub fn reads(&self) -> impl ExactSizeIterator<Item = &[String]> {
        self.filter.reads()
    }

    /// [`Engine::Cel`] where cel runs any of the filters.
    #[must_use]
    pub const fn engine(&self) -> Engine {
        #[cfg(feature = "expr-cel")]
        if !self.cel.is_empty() {
            return Engine::Cel;
        }
        Engine::Lowered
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
    /// one-pass read, `index_of` giving each path's index. [`Record::find_all`]
    /// gives a path what a read of it alone gives, on a broken record too.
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
    /// pass. A filter that used a `Malformed` read runs again on its own,
    /// reading only its own paths as [`Program::eval`] does.
    pub fn outcomes(&self, json: &[u8], out: &mut Vec<Option<Outcome>>) {
        self.outcomes_record(Json::new(Json::without_bom(json)), out);
    }

    /// [`ProgramSet::outcomes`] over `record`: raw JSON, a raw line or the
    /// fields a parser chain wrote. A layered record whose JSON layer isn't
    /// UTF-8 may give a miss where that text alone gives `Malformed`.
    pub fn outcomes_record<'a, R: Record<'a>>(&self, record: R, out: &mut Vec<Option<Outcome>>) {
        if self.filter.torn(record) {
            self.blank(Outcome::Error(EvalError::Malformed), out);
            return;
        }
        self.blank(Outcome::False, out);
        self.filter.in_frame::<R, _>(|frame| {
            self.filter.prefill(record, frame);
            self.fill_outcomes(&mut { record }, frame, out);
        });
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

    /// The outcome of each filter the set runs, into `out` filled with `False`.
    fn fill_outcomes<'a, S: Roots<'a>>(
        &self,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
        out: &mut [Option<Outcome>],
    ) {
        self.each_index(
            |at| self.filter.scalar(self.index[at], record, frame),
            |id, outcome| out[id] = Some(outcome),
        );
        for (id, node) in &self.residual {
            out[*id] = Some(self.filter.node(node, record, frame));
        }
        #[cfg(feature = "expr-cel")]
        for (id, program) in &self.cel {
            out[*id] = Some(program.outcome(record.record()));
        }
        let record = record.record();
        if self.doubtful(record, frame) {
            self.each_again(record, frame, |id, outcome| out[id] = Some(outcome));
        }
    }

    /// Whether [`Program::doubtful`] says a filter may differ on its own. Never
    /// where the frame adds nothing to the one-pass read, as
    /// [`ProgramSet::matching_plain`] says.
    fn doubtful<'a, R: Record<'a>>(&self, record: R, frame: &Frame<R::At>) -> bool {
        self.plain.is_none() && self.filter.doubtful(record, frame)
    }

    /// Gives `found` each index filter whose outcome isn't `False`. `read` gives
    /// an index's value.
    fn each_index<'a>(
        &self,
        mut read: impl FnMut(usize) -> Result<Option<Value<'a>>, EvalError>,
        mut found: impl FnMut(usize, Outcome),
    ) {
        for (at, filters) in self.index_filters.iter().enumerate() {
            match read(at) {
                Ok(Some(Value::Str(s))) => self.literals.rows_for(at, Scalar::Str(&s), |rows| {
                    for &row in rows {
                        found(self.row_filter[row], Outcome::True);
                    }
                }),
                // A value that reads and isn't a string equals no literal.
                Ok(_) => {}
                // A path that can't be read fails every row on it alike.
                Err(error) => {
                    for &id in filters {
                        found(id, Outcome::Error(error));
                    }
                }
            }
        }
    }

    /// Gives `found` every index filter's outcome afresh, and each other
    /// lowered filter's alone where it used a value `frame` failed to read.
    /// cel reads each of its filters on its own as it is.
    #[cold]
    fn each_again<'a, R: Record<'a>>(
        &self,
        record: R,
        frame: &mut Frame<R::At>,
        mut found: impl FnMut(usize, Outcome),
    ) {
        let indexed = self.index_filters.iter().flatten();
        indexed.for_each(|&id| found(id, Outcome::False));
        self.each_index(|at| self.value_again(at, record, frame), &mut found);
        for (id, node) in &self.residual {
            if self.reruns(node, record, frame) {
                found(*id, self.run_alone(*id, record));
            }
        }
    }

    /// Whether the lowered filter `node` may differ read on its own.
    fn reruns<'a, R: Record<'a>>(&self, node: &Node, record: R, frame: &Frame<R::At>) -> bool {
        self.filter.untraced(record) || self.filter.used_failed(node, frame)
    }

    /// Index `at`'s value from `frame`, or where that read failed, as its
    /// filters read it alone, one read for them all.
    fn value_again<'a, R: Record<'a>>(
        &self,
        at: usize,
        record: R,
        frame: &mut Frame<R::At>,
    ) -> Result<Option<Value<'a>>, EvalError> {
        let shared = self.filter.scalar(self.index[at], &mut { record }, frame);
        if !(self.filter.untraced(record) || self.filter.failed_at(self.index[at], frame)) {
            return shared;
        }
        let program = self.alone(self.index_filters[at][0]);
        program.map_or(Err(EvalError::Other), |p| p.compared(record))
    }

    /// The filter `id` compiled by itself, built with the set's room for paths,
    /// as a text past `MAX_FIELDS` needs.
    fn alone(&self, id: usize) -> Option<&Program> {
        let built = self.alone[id].get_or_init(|| {
            let program = Program::compile_capped(&self.texts[id], &self.options, MAX_SET_FIELDS);
            program.ok().map(Box::new)
        });
        built.as_deref()
    }

    /// A text the set took in lowers alone, so [`EvalError::Other`] is for a
    /// program that doesn't build.
    fn run_alone<'a, R: Record<'a>>(&self, id: usize, record: R) -> Outcome {
        let program = self.alone(id);
        program.map_or(Outcome::Error(EvalError::Other), |p| p.eval_record(record))
    }

    /// Each filter true on `record` into `out`.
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
        let record = record.record();
        if self.doubtful(record, frame) {
            let mut again = vec![None; self.texts.len()];
            self.each_again(record, frame, |id, outcome| again[id] = Some(outcome));
            out.retain(|&id| again[id].is_none());
            out.extend((0..again.len()).filter(|&id| again[id] == Some(Outcome::True)));
            out.sort_unstable();
        }
    }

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
            self.filter.prefill(record, frame);
            let best = self.first_in::<false, _>(&mut { record }, frame, None);
            if self.doubtful(record, frame) {
                return self.first_in::<true, _>(&mut { record }, frame, best);
            }
            best
        })
    }

    /// [`ProgramSet::first_record`] with each index asked from the one-pass
    /// read, `index_of` giving each path's index and its lowest filter.
    fn first_plain<'a, R: Record<'a>>(
        &self,
        record: R,
        index_of: &[(usize, usize)],
    ) -> Option<usize> {
        let mut best = None::<usize>;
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

    /// With `AGAIN`, a lowered filter that used a failed value runs on its own,
    /// and `shared`, the first walk's answer, says what cel gave up to there.
    #[cfg_attr(
        not(feature = "expr-cel"),
        expect(unused_variables, reason = "only a cel filter reads `shared`")
    )]
    fn first_in<'a, const AGAIN: bool, S: Roots<'a>>(
        &self,
        record: &mut S,
        frame: &mut Frame<At<'a, S>>,
        shared: Option<usize>,
    ) -> Option<usize> {
        let mut best: Option<usize> = None;
        for &(low, source) in &self.sources {
            if best.is_some_and(|b| b <= low) {
                break;
            }
            // A filter run on its own is `low`, the lowest any later source
            // gives, so a true one ends the run.
            match source {
                Source::Index(i) => {
                    let lowest = |rows: &[usize]| {
                        if let Some(&row) = rows.first() {
                            let id = self.row_filter[row];
                            best = Some(best.map_or(id, |b| b.min(id)));
                        }
                    };
                    if !AGAIN {
                        self.hits(i, record, frame, lowest);
                    } else if let Ok(Some(Value::Str(s))) =
                        self.value_again(i, record.record(), frame)
                    {
                        self.literals.rows_for(i, Scalar::Str(&s), lowest);
                    }
                }
                Source::Residual(i) => {
                    let (id, node) = &self.residual[i];
                    let shared = self.filter.node(node, record, frame);
                    let got = if AGAIN && self.reruns(node, record.record(), frame) {
                        self.run_alone(*id, record.record())
                    } else {
                        shared
                    };
                    if got == Outcome::True {
                        return Some(low);
                    }
                }
                #[cfg(feature = "expr-cel")]
                Source::Cel(i) => {
                    let ran = AGAIN && shared.is_none_or(|b| b >= low);
                    if (ran && shared == Some(low))
                        || (!ran && self.cel[i].1.outcome(record.record()) == Outcome::True)
                    {
                        return Some(low);
                    }
                }
            }
        }
        best
    }
}
