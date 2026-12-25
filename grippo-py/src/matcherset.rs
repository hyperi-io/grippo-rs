// Project:   grippo
// File:      grippo-py/src/matcherset.rs
// Purpose:   Many patterns searched together, and a glob that matches a whole text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `StrMatcherSet` and `GlobMatcher`, answering in the text's own indices.

use std::sync::OnceLock;

use grippo::strmatch::{
    BuildError, GlobMatcher as RustGlob, StrMatcher as RustMatcher, StrMatcherSet as RustSet,
};
use pyo3::exceptions::PyValueError;
use pyo3::types::{PyAnyMethods, PyDict, PyDictMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};

use crate::arguments::strings;
use crate::errors::guarded;
use crate::gil::detached;
use crate::indices::Indices;
use crate::strmatch::{Hay, Options, build_error, with_hay};

/// Add `StrMatcherSet` and `GlobMatcher` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<StrMatcherSet>()?;
    m.add_class::<GlobMatcher>()
}

/// Patterns searched in one pass where they allow it.
#[pyclass(frozen, module = "grippo")]
struct StrMatcherSet {
    // The set holds 32-byte aligned scanners, past the 16 bytes Python gives an object.
    inner: Box<RustSet>,
    options: Options,
    patterns: Vec<String>,
    /// Each pattern on its own, built the first time one matches part of a character.
    alone: OnceLock<Vec<RustMatcher>>,
}

/// A match as its start, its end and its pattern's place.
type Hit = (usize, usize, usize);

impl StrMatcherSet {
    /// The first of [`Self::all`].
    fn first(&self, hay: &Hay<'_>) -> Result<Option<Hit>, BuildError> {
        match self.inner.find(hay.bytes()) {
            Some(m) if !hay.whole_chars(m.start, m.end) => Ok(self.all(hay)?.first().copied()),
            found => Ok(found.map(|m| (m.start, m.end, m.index))),
        }
    }

    /// The matches in byte offsets, for a `str` those of whole characters.
    ///
    /// A match that splits a character may hide one of whole characters that starts inside it,
    /// so a pattern with such a start is read alone.
    fn all(&self, hay: &Hay<'_>) -> Result<Vec<Hit>, BuildError> {
        let found = self.inner.find_iter(hay.bytes());
        let mut found: Vec<Hit> = found.map(|m| (m.start, m.end, m.index)).collect();
        if let Hay::Str(s) = hay
            && !found.iter().all(|m| hay.whole_chars(m.0, m.1))
        {
            if self.alone.get().is_none() {
                let builder = self.options.builder();
                let built = self.patterns.iter().map(|p| builder.build(p));
                let _ = self.alone.set(built.collect::<Result<_, _>>()?);
            }
            let split = found.extract_if(.., |m| !hay.whole_chars(m.0, m.1));
            let mut split: Vec<Hit> = split.collect();
            // Each end becomes the furthest so far, for the search below.
            let mut furthest = 0;
            for m in &mut split {
                furthest = furthest.max(m.1);
                m.1 = furthest;
            }
            let inside = |h: &Hit| {
                let before = split.partition_point(|m| m.0 <= h.0);
                before > 0 && h.0 < split[before - 1].1
            };
            let mut mended = vec![false; self.patterns.len()];
            let mut own = Vec::new();
            for (index, one) in self.alone.get().into_iter().flatten().enumerate() {
                let from = own.len();
                own.extend(one.find_iter_str(s).map(|m| (m.start, m.end, index)));
                mended[index] = own[from..].iter().any(inside);
                if !mended[index] {
                    own.truncate(from);
                }
            }
            // All of a mended pattern's matches, as its own never overlap.
            found.retain(|m| !mended[m.2]);
            found.append(&mut own);
            found.sort_by_key(|&(start, _, index)| (start, index));
        }
        Ok(found)
    }
}

#[pymethods]
impl StrMatcherSet {
    /// Each pattern is built as `StrMatcher` builds one, and `index` in a
    /// match is its place in `patterns`.
    #[new]
    #[pyo3(signature = (
        patterns, *, dialect="rust", ignore_case=false, ascii_classes=None,
        java_line_end=None, java_dot=None, java_empty_matches=None, crlf=false,
        backtracking=false, min_tier=None, on_below_min="allow"
    ))]
    #[allow(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "Python's keyword arguments, one for one"
    )]
    fn new(
        py: Python<'_>,
        patterns: &Bound<'_, PyAny>,
        dialect: &str,
        ignore_case: bool,
        ascii_classes: Option<bool>,
        java_line_end: Option<bool>,
        java_dot: Option<bool>,
        java_empty_matches: Option<bool>,
        crlf: bool,
        backtracking: bool,
        min_tier: Option<&str>,
        on_below_min: &str,
    ) -> PyResult<Self> {
        guarded(|| {
            let all = strings(patterns, "patterns is an iterable of str, not one str")?;
            let options = Options::new(
                dialect,
                ignore_case,
                ascii_classes,
                java_line_end,
                java_dot,
                java_empty_matches,
                crlf,
                backtracking,
                min_tier,
                on_below_min,
            )?;
            detached(py, || options.builder().build_set(&all))
                .map(|inner| Self {
                    inner: Box::new(inner),
                    options,
                    patterns: all,
                    alone: OnceLock::new(),
                })
                .map_err(|e| build_error(&e))
        })
    }

    const fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// `True` when any pattern matches anywhere in `text`.
    fn is_match(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| {
            // A `str` subclass may report any length.
            let units = text
                .cast_exact::<PyString>()
                .ok()
                .and_then(|t| t.len().ok());
            with_hay(text, |hay| {
                // No match splits a character of `bytes` or of ASCII, one byte a character.
                let found = self.inner.is_match(hay.bytes());
                if !found || matches!(hay, Hay::Bytes(_)) || units == Some(hay.bytes().len()) {
                    return Ok(found);
                }
                Ok(self.first(&hay)?.is_some())
            })?
            .map_err(|e| build_error(&e))
        })
    }

    /// `(start, end, index)` of the earliest match, or `None`.
    fn find(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<(usize, usize, usize)>> {
        guarded(|| {
            with_hay(text, |hay| {
                Ok(self.first(&hay)?.map(|(start, end, index)| {
                    let at = indices(&hay, &[start, end]);
                    (at[0], at[1], index)
                }))
            })?
            .map_err(|e| build_error(&e))
        })
    }

    /// `(start, end, index)` of each match, leftmost first. Those of one pattern never overlap,
    /// and those of two may.
    fn findall(&self, text: &Bound<'_, PyAny>) -> PyResult<Vec<(usize, usize, usize)>> {
        guarded(|| {
            with_hay(text, |hay| {
                let mut found = self.all(&hay)?;
                let offsets: Vec<usize> = found.iter().flat_map(|m| [m.0, m.1]).collect();
                for (hit, at) in found.iter_mut().zip(indices(&hay, &offsets).chunks(2)) {
                    (hit.0, hit.1) = (at[0], at[1]);
                }
                Ok(found)
            })?
            .map_err(|e| build_error(&e))
        })
    }

    /// How many patterns run on each tier, fastest first.
    fn tier_counts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        guarded(|| {
            let counts = PyDict::new(py);
            for (tier, count) in self.inner.tier_counts().iter() {
                counts.set_item(tier.to_string(), count)?;
            }
            Ok(counts)
        })
    }
}

/// `offsets`, ascending byte offsets into `hay`, as its own indices.
fn indices(hay: &Hay<'_>, offsets: &[usize]) -> Vec<usize> {
    match hay {
        Hay::Str(s) => {
            let mut index = Indices::new(s.as_bytes());
            offsets.iter().map(|&byte| index.of(byte)).collect()
        }
        Hay::Bytes(_) => offsets.to_vec(),
    }
}

/// A glob that matches a whole text.
#[pyclass(frozen, module = "grippo")]
struct GlobMatcher {
    inner: RustGlob,
}

#[pymethods]
impl GlobMatcher {
    /// `literal_separator` stops `*` and `?` at `/`. `ignore_case` folds
    /// `A-Z` and `a-z`.
    #[new]
    #[pyo3(signature = (
        glob, *, literal_separator=false, ignore_case=false, literal_leading_dot=false,
        backslash_literal=false, either_separator=false
    ))]
    fn new(
        py: Python<'_>,
        glob: &str,
        literal_separator: bool,
        ignore_case: bool,
        literal_leading_dot: bool,
        backslash_literal: bool,
        either_separator: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            let builder = RustGlob::builder()
                .literal_separator(literal_separator)
                .ascii_case_insensitive(ignore_case)
                .literal_leading_dot(literal_leading_dot)
                .backslash_literal(backslash_literal)
                .either_separator(either_separator);
            detached(py, || builder.build(glob))
                .map(|inner| Self { inner })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    /// `True` when the whole of `text` matches the glob.
    fn is_match(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| with_hay(text, |hay| self.inner.is_match(hay.bytes())))
    }

    /// The glob as given.
    #[getter]
    fn pattern(&self) -> &str {
        self.inner.pattern()
    }

    /// The check a match runs.
    #[getter]
    fn tier(&self) -> String {
        self.inner.tier().to_string()
    }

    /// Why the glob landed on its tier.
    #[getter]
    const fn reason(&self) -> &'static str {
        self.inner.reason()
    }

    /// What to change to reach a faster tier, empty when there's nothing to change.
    #[getter]
    fn hint(&self) -> &'static str {
        self.inner.hint()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let glob = PyString::new(py, self.inner.pattern()).repr()?;
        Ok(format!("GlobMatcher({glob})"))
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<StrMatcherSet>() <= 16);
const _: () = assert!(std::mem::align_of::<GlobMatcher>() <= 16);
