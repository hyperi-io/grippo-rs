// Project:   grippo
// File:      crates/grippo/src/sub/record/record/literal_rows.rs
// Purpose:   A json::LiteralRowSet answered on any record through one set of paths
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `path equals literal` rows answered on any [`Record`]: raw JSON, a raw
//! line, the fields a parser chain wrote or raw XML. Each path is read as
//! [`Record::find`] reads it, through one compiled [`Reads`], and the rows of
//! each value are one hash lookup in a [`json::LiteralRowSet`].
//!
//! [`json::LiteralRowSet`]: JsonLiteralRowSet

use super::{Kind, Reads, ReadsBuilder, Record, Slot, Stage};
use crate::sub::record::json::{Compare, LiteralRowSet as JsonLiteralRowSet, Scalar};
use crate::sub::record::path::{Path, Step};

/// Rows of `path equals literal` over any record.
///
/// A path is read as its key lists: a dotted path read whole key first is
/// tried as each of its readings in order, and the first that finds a value
/// wins, as [`json::LiteralRowSet`] reads raw JSON. A reading with an array
/// index finds nothing, since [`Record::find`] takes keys alone. A value
/// matches as [`json::LiteralRowSet::rows_for`] matches it: a string decoded, a
/// number as the record writes it, `true` or `false`.
///
/// On raw JSON, [`json::LiteralRowSet::matching_with`] on [`json()`](Self::json)
/// reads every path in one pass.
///
/// [`json::LiteralRowSet`]: JsonLiteralRowSet
/// [`json::LiteralRowSet::rows_for`]: JsonLiteralRowSet::rows_for
/// [`json::LiteralRowSet::matching_with`]: JsonLiteralRowSet::matching_with
#[derive(Debug)]
pub struct LiteralRowSet {
    index: JsonLiteralRowSet,
    reads: Reads,
    /// Each index path's readings, as positions in `reads`, in the order tried.
    readings: Box<[Box<[usize]>]>,
    /// The same readings as slots of a set a caller shares, after `new_in`.
    shared: Box<[Box<[Slot]>]>,
    /// Each index path with the lowest row it can give, lowest first.
    by_row: Box<[(usize, usize)]>,
}

impl LiteralRowSet {
    /// Indexes `rows`, each a path, a literal and how they compare, as
    /// [`json::LiteralRowSet::new`](JsonLiteralRowSet::new) does. A row's id is
    /// its position in `rows`.
    #[must_use]
    pub fn new<I, L>(rows: I) -> Self
    where
        I: IntoIterator<Item = (Path, L, Compare)>,
        L: Into<Box<str>>,
    {
        let rows: Vec<(Path, Box<str>, Compare)> = rows
            .into_iter()
            .map(|(path, literal, compare)| (path, literal.into(), compare))
            .collect();
        // The index numbers its paths in the order they first appear.
        let mut by_row: Vec<(usize, usize)> = Vec::new();
        let mut seen: Vec<&Path> = Vec::new();
        for (id, (path, _, _)) in rows.iter().enumerate() {
            if !seen.contains(&path) {
                by_row.push((id, seen.len()));
                seen.push(path);
            }
        }
        let index = JsonLiteralRowSet::new(rows.iter().cloned());
        let mut builder = Reads::builder();
        let readings: Box<[Box<[usize]>]> = index
            .paths()
            .iter()
            .map(|path| {
                let keys = path.readings().0.into_iter().filter_map(|s| key_list(&s));
                keys.map(|keys| builder.path(&keys).index()).collect()
            })
            .collect();
        Self {
            index,
            reads: builder.build(),
            readings,
            shared: Box::new([]),
            by_row: by_row.into_boxed_slice(),
        }
    }

    /// [`LiteralRowSet::new`], with every path it reads added to `builder`, so
    /// a [`Stage`] of the set it builds serves [`LiteralRowSet::matching_in`]
    /// along with every other consumer added to it.
    #[must_use]
    pub fn new_in<I, L>(rows: I, builder: &mut ReadsBuilder) -> Self
    where
        I: IntoIterator<Item = (Path, L, Compare)>,
        L: Into<Box<str>>,
    {
        let mut rows = Self::new(rows);
        let paths: Vec<&[String]> = rows.reads.paths().collect();
        let shared = rows
            .readings
            .iter()
            .map(|at| at.iter().map(|&i| builder.path(paths[i])).collect())
            .collect();
        rows.shared = shared;
        rows
    }

    /// The set the rows are answered from on raw JSON.
    #[must_use]
    pub const fn json(&self) -> &JsonLiteralRowSet {
        &self.index
    }

    /// Every row true on `record`, by id, in order, into `out`, which is
    /// cleared first. A path that's missing, null, an object or an array, or
    /// malformed where it was read, matches no row.
    pub fn matching_record<'a, R: Record<'a>>(&self, record: R, out: &mut Vec<usize>) {
        out.clear();
        let mut lists = 0;
        for p in 0..self.readings.len() {
            if let Some(at) = self.find(record, p) {
                self.hits(record, p, at, |ids| {
                    out.extend_from_slice(ids);
                    lists += 1;
                });
            }
        }
        if lists > 1 {
            out.sort_unstable();
        }
    }

    /// The first row true on `record`: what [`LiteralRowSet::matching_record`] lists
    /// first. The paths are read lowest row first, and the read stops once no
    /// path left can give a lower row.
    #[must_use]
    pub fn first_record<'a, R: Record<'a>>(&self, record: R) -> Option<usize> {
        let mut best: Option<usize> = None;
        for &(low, p) in &self.by_row {
            if best.is_some_and(|b| b <= low) {
                break;
            }
            if let Some(at) = self.find(record, p) {
                self.hits(record, p, at, |ids| {
                    if let Some(&id) = ids.first() {
                        best = Some(best.map_or(id, |b| b.min(id)));
                    }
                });
            }
        }
        best
    }

    /// [`LiteralRowSet::matching_record`] over the record `stage` reads, each path
    /// read through the stage and kept for the other consumers of its set.
    /// Over raw JSON, or a source that sets [`Record::EAGER_MIN`], the stage
    /// reads its whole set with [`Stage::fill`] first, as a program on the
    /// stage does. A stage of a set these rows weren't added to with
    /// [`LiteralRowSet::new_in`] reads the record as `matching_record` does.
    pub fn matching_in<'a, R: Record<'a>>(
        &self,
        stage: &mut Stage<'_, 'a, R>,
        out: &mut Vec<usize>,
    ) {
        let record = stage.record();
        let ours = self.shared.iter().flatten().next();
        if ours.is_none_or(|&slot| stage.reads().path(slot).is_none()) {
            self.matching_record(record, out);
            return;
        }
        if R::EAGER_MIN != usize::MAX || record.raw_json().is_some() {
            stage.fill();
        }
        out.clear();
        let mut lists = 0;
        for (p, slots) in self.shared.iter().enumerate() {
            if let Some(at) = slots.iter().find_map(|&slot| stage.at_alone(slot).ok()) {
                self.hits(record, p, at, |ids| {
                    out.extend_from_slice(ids);
                    lists += 1;
                });
            }
        }
        if lists > 1 {
            out.sort_unstable();
        }
    }

    /// Where path `p` sits in `record`: its first reading that finds a value.
    fn find<'a, R: Record<'a>>(&self, record: R, p: usize) -> Option<R::At> {
        self.readings[p]
            .iter()
            .find_map(|&i| record.find_in(&self.reads, i).ok())
    }

    /// The rows of path `p` that the value at `at` matches, handed to `rows`.
    fn hits<'a, 's, R: Record<'a>>(
        &'s self,
        record: R,
        p: usize,
        at: R::At,
        rows: impl FnMut(&'s [usize]),
    ) {
        let (Ok(kind), Ok(text)) = (record.kind(at), record.text(at)) else {
            return;
        };
        let value = match kind {
            Kind::Str => Scalar::Str(&text),
            Kind::Number => Scalar::Number(&text),
            Kind::Bool => Scalar::Bool(&*text == "true"),
            _ => return,
        };
        self.index.rows_for(p, value, rows);
    }
}

/// A reading's steps as keys, `None` when one is an array index.
fn key_list(steps: &[Step]) -> Option<Vec<String>> {
    steps
        .iter()
        .map(|step| match step {
            Step::Key(key) | Step::Either(key, _) => Some(key.clone()),
            Step::Index(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests;
