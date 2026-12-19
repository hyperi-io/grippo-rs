// Project:   grippo
// File:      grippo-py/src/matcherset.rs
// Purpose:   Many patterns searched together, and a glob that matches a whole text
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `StrMatcherSet` and `GlobMatcher`, answering in the text's own indices.

use grippo::strmatch::{GlobMatcher as RustGlob, StrMatcherSet as RustSet};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{PyAnyMethods, PyDict, PyDictMethods, PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};

use crate::errors::guarded;
use crate::gil::detached;
use crate::indices::Indices;
use crate::strmatch::{Hay, Options, with_hay};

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
            if patterns.is_instance_of::<PyString>() {
                return Err(PyTypeError::new_err(
                    "patterns is an iterable of str, not one str",
                ));
            }
            let all = patterns
                .try_iter()?
                .map(|p| p?.extract::<String>())
                .collect::<PyResult<Vec<_>>>()?;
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
                })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    const fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// `True` when any pattern matches anywhere in `text`.
    fn is_match(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| with_hay(text, |hay| self.inner.is_match(hay.bytes())))
    }

    /// `(start, end, index)` of the earliest match, or `None`.
    fn find(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<(usize, usize, usize)>> {
        guarded(|| {
            with_hay(text, |hay| {
                let m = self.inner.find(hay.bytes())?;
                let at = indices(&hay, &[m.start, m.end]);
                Some((at[0], at[1], m.index))
            })
        })
    }

    /// `(start, end, index)` of each match, leftmost first, none overlapping.
    fn findall(&self, text: &Bound<'_, PyAny>) -> PyResult<Vec<(usize, usize, usize)>> {
        guarded(|| {
            with_hay(text, |hay| {
                let found: Vec<_> = self.inner.find_iter(hay.bytes()).collect();
                let offsets: Vec<usize> = found.iter().flat_map(|m| [m.start, m.end]).collect();
                let mut at = indices(&hay, &offsets).into_iter();
                found
                    .iter()
                    .filter_map(|m| Some((at.next()?, at.next()?, m.index)))
                    .collect()
            })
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
            let mut index = Indices::new(s);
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
