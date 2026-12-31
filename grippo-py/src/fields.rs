// Project:   grippo
// File:      grippo-py/src/fields.rs
// Purpose:   grippo's field scanners and a literal set, by Python string index
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! grippo's field scanners and a literal-set search, each answering in
//! Python string indices.

use std::borrow::Cow;
use std::sync::OnceLock;

use grippo::__private::Brief;
use grippo::LiteralSet as RustLiteralSet;
use grippo::field::{Edge, FIELDS, Field as GrokField, SEMVER, Scan, checked, field, validator};
use grippo::strmatch::{BacktrackLimitError, Hold, Match, StrMatcher as RustMatcher};
use pyo3::exceptions::PyValueError;
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyModule, PyModuleMethods,
    PyString, PyStringMethods, PyTuple,
};
use pyo3::{Bound, PyAny, PyResult, Python, intern, pyclass, pymethods};

use crate::arguments::{HINTS, strings, word_for};
use crate::errors::guarded;
use crate::gil::{DETACH_MIN, detached, detached_over};
use crate::indices::{Indices, byte_of, len_of, starts};
use crate::tables::{FpEstimate, Score};

/// Add `Field`, `LiteralSet` and `FIELD_NAMES` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Field>()?;
    m.add_class::<LiteralSet>()?;
    let fields = || FIELDS.iter().chain([&SEMVER]);
    let names: Vec<&str> = fields().map(|f| f.name).collect();
    m.add("FIELD_NAMES", PyTuple::new(m.py(), names)?)?;
    let table = PyDict::new(m.py());
    for grok in fields() {
        table.set_item(grok.name, Field::plain(grok))?;
    }
    m.add("FIELDS", table)?;
    Ok(())
}

/// One of grippo's field parsers, by the grok pattern it reads.
#[pyclass(frozen, module = "grippo")]
struct Field {
    grok: &'static GrokField,
    /// The stricter check a match must pass, with `validate=True`, for a
    /// field that has no checked form of its own.
    check: Option<fn(&[u8]) -> bool>,
    /// Built the first time a scan needs the regex's own answer.
    regex: OnceLock<Result<RustMatcher, String>>,
}

impl Field {
    /// The field as `FIELDS` holds it, with no `validate`.
    fn plain(grok: &'static GrokField) -> Self {
        Self {
            grok,
            check: None,
            regex: OnceLock::new(),
        }
    }
}

#[pymethods]
impl Field {
    /// `validate` reads the field as grok's `validate` option does: an
    /// `IPV6` address taken whole and standing alone, and a `PORT` that fits
    /// 16 bits. Each `IPV4` octet is 255 or less either way.
    #[new]
    #[pyo3(signature = (name, *, validate=false))]
    fn new(name: &str, validate: bool) -> PyResult<Self> {
        guarded(|| {
            let field = field(name).ok_or_else(|| {
                PyValueError::new_err(format!("no field named {:?}", Brief(name)))
            })?;
            let own = validate.then(|| checked(name)).flatten();
            Ok(Self {
                grok: own.unwrap_or(field),
                check: validate
                    .then(|| validator(name))
                    .flatten()
                    .filter(|_| own.is_none()),
                regex: OnceLock::new(),
            })
        })
    }

    /// The grok pattern name, such as `IPV4`.
    #[getter]
    const fn name(&self) -> &'static str {
        self.grok.name
    }

    /// The regex the field reads exactly as.
    #[getter]
    const fn regex(&self) -> &'static str {
        self.grok.regex
    }

    /// How a captured value reads: `text`, `int`, `float`, `bool`, `ip`,
    /// `timestamp` or `json`.
    #[getter]
    fn hint(&self) -> &'static str {
        word_for(&HINTS, &self.grok.hint)
    }

    /// The lookarounds the field's regex writes beside a match, as regex text
    /// in the order they appear: `(?<![0-9])` for `IPV4`'s start.
    #[getter]
    fn edges(&self) -> Vec<&'static str> {
        self.grok
            .edges()
            .into_iter()
            .map(Edge::lookaround)
            .collect()
    }

    /// The score of the job the field does, three marks out of 10.
    #[getter]
    fn score(&self) -> Option<Score> {
        self.grok.score().map(|inner| Score { inner })
    }

    /// How often the field is wrong when it takes a value, on grippo's
    /// corpus, as an `FpEstimate`. `None` when the table has no figure for it.
    fn fp_estimate(&self) -> Option<FpEstimate> {
        self.grok.fp_estimate().map(|inner| FpEstimate { inner })
    }

    /// `True` when the field, read from the start of `text`, takes all of it.
    fn fullmatch(&self, text: &Bound<'_, PyString>) -> PyResult<bool> {
        guarded(|| {
            let raw = hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            detached_over(text.py(), bytes.len(), || {
                let hay = resolve(valid, bytes)?;
                Ok(self.end(&hay, 0)? == Some(hay.len()))
            })
        })
    }

    /// Where the field read from index `at` ends, or `None` where it doesn't
    /// match there.
    #[pyo3(signature = (text, at=0))]
    fn scan(&self, text: &Bound<'_, PyString>, at: usize) -> PyResult<Option<usize>> {
        guarded(|| {
            let raw = hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            let len = len_of(text, bytes)?;
            if at > len {
                return Ok(None);
            }
            let start = byte_of(text, bytes, len, at);
            detached_over(text.py(), bytes.len(), || {
                let hay = resolve(valid, bytes)?;
                Ok(self.end(&hay, start)?.map(|end| {
                    if len == bytes.len() {
                        end
                    } else {
                        at + starts(&bytes[start..end])
                    }
                }))
            })
        })
    }

    /// `(start, end)` of each match in `text`, leftmost first, none
    /// overlapping and none empty.
    ///
    /// Turning the result into Python objects holds the GIL for time in
    /// proportion to the number of matches.
    fn find_all(&self, text: &Bound<'_, PyString>) -> PyResult<Vec<(usize, usize)>> {
        guarded(|| {
            let raw = hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            detached_over(text.py(), bytes.len(), || {
                let hay = resolve(valid, bytes)?;
                let mut spans = Vec::new();
                let mut next = Ok(None);
                let mut at = 0;
                while at < hay.len() {
                    match self.raw_end(&hay, at)? {
                        Some(end) if end > at => {
                            // A span the check rejects consumes its text too, so no
                            // start inside a rejected number finds a shorter one.
                            if self.accepts(&hay, at, end) {
                                spans.push((at, end));
                            }
                            at = end;
                        }
                        _ => {
                            at += hay[at..].chars().next().map_or(1, char::len_utf8);
                            // The next place a match of the regex covers, found in one linear
                            // pass, rather than a scan at every byte of a run none covers.
                            // Past the regex's limit every position is left to the hand scan.
                            if let (Ok(last), Ok(regex)) = (&next, self.compiled()) {
                                next = covering(regex, &hay, *last, at);
                                match &next {
                                    Ok(Some(m)) => at = at.max(m.start),
                                    Ok(None) => break,
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
                let mut index = Indices::new(hay.as_bytes());
                Ok(spans
                    .into_iter()
                    .map(|(start, end)| (index.of(start), index.of(end)))
                    .collect())
            })
        })
    }

    fn __repr__(&self) -> String {
        format!("Field('{}')", self.grok.name)
    }
}

impl Field {
    /// The regex the field reads exactly as, built the first time it is needed,
    /// or the error that stopped it compiling. The error is borrowed, so a scan
    /// that asks at every position builds no exception for it.
    fn compiled(&self) -> Result<&RustMatcher, &str> {
        self.regex
            .get_or_init(|| {
                RustMatcher::builder()
                    .backtracking(true)
                    .build(self.grok.regex)
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(String::as_str)
    }

    /// Where the field's own scan ends from byte `at`, before the stricter check.
    fn raw_end(&self, hay: &str, at: usize) -> PyResult<Option<usize>> {
        match (self.grok.scan)(hay.as_bytes(), at) {
            Scan::Match(end) => Ok(Some(end)),
            Scan::NoMatch => Ok(None),
            // Defer, or an answer a later grippo adds: the regex says.
            _ => {
                let regex = self
                    .compiled()
                    .map_err(|e| PyValueError::new_err(e.to_owned()))?;
                let mut found = [None];
                regex
                    .try_spans_at(hay.as_bytes(), at, Hold::Start, &mut found)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
                Ok(found[0].map(|m| m.end))
            }
        }
    }

    /// Whether the span from `at` to `end` passes the stricter check.
    fn accepts(&self, hay: &str, at: usize, end: usize) -> bool {
        self.check
            .is_none_or(|check| check(&hay.as_bytes()[at..end]))
    }

    /// The scan from byte `at`, or `None` where it doesn't match or the check rejects it.
    fn end(&self, hay: &str, at: usize) -> PyResult<Option<usize>> {
        Ok(self
            .raw_end(hay, at)?
            .filter(|&end| self.accepts(hay, at, end)))
    }
}

/// The first of `regex`'s matches after `last` that ends past `at` or starts there. Each search is
/// one call, which costs a line less than an iterator does.
fn covering(
    regex: &RustMatcher,
    hay: &str,
    last: Option<Match>,
    at: usize,
) -> Result<Option<Match>, BacktrackLimitError> {
    let (mut found, mut from) = (last, last.map_or(at, |m| m.end));
    while found.is_none_or(|m| m.start < at && m.end <= at) {
        found = regex.try_find_from_str(hay, from)?;
        let Some(m) = found else { break };
        from = m.end.max(m.start + 1);
    }
    Ok(found)
}

/// Candidates a short text may give a boundary set with the GIL held: about the cost of a 4 KiB scan.
const CANDIDATE_BUDGET: usize = 128;

/// Literal strings found in one pass over a text.
#[pyclass(frozen, module = "grippo")]
struct LiteralSet {
    // The scanner is 32-byte aligned, past the 16 bytes Python gives an object.
    inner: Box<RustLiteralSet>,
    boundary: bool,
}

#[pymethods]
impl LiteralSet {
    /// `ascii_case_insensitive` folds `A-Z` to `a-z` and nothing else, so
    /// `"error"` finds `ERROR` and `"strasse"` doesn't find `STRASSE` spelt
    /// with a sharp s.
    #[new]
    #[pyo3(signature = (literals, *, boundary=false, ascii_case_insensitive=false))]
    fn new(
        py: Python<'_>,
        literals: &Bound<'_, PyAny>,
        boundary: bool,
        ascii_case_insensitive: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            let all = strings(literals, "literals is an iterable of str, not one str")?;
            let builder = RustLiteralSet::builder()
                .boundary(boundary)
                .ascii_case_insensitive(ascii_case_insensitive);
            detached(py, || builder.build(&all))
                .map(|inner| Self {
                    inner: Box::new(inner),
                    boundary,
                })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    const fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// `(start, end, index)` of each literal in `text`, `index` its place in
    /// the set: leftmost first, the longest at a start, none overlapping. Of
    /// two literals that match the same text, the first in the set.
    ///
    /// The GIL stays held while the work is cheap. A text of `DETACH_MIN` bytes
    /// or more releases it at once. A boundary reads every overlapping
    /// candidate, so a short text releases it too once its most candidates
    /// pass `CANDIDATE_BUDGET`.
    /// Turning the result into Python objects holds the GIL for time in
    /// proportion to the number of matches.
    fn find_all(&self, text: &Bound<'_, PyString>) -> PyResult<Vec<(usize, usize, usize)>> {
        guarded(|| {
            let raw = hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            let work = || {
                let hay = resolve(valid, bytes)?;
                let mut index = Indices::new(hay.as_bytes());
                Ok(self
                    .inner
                    .find_iter(hay.as_bytes())
                    .map(|m| (index.of(m.start), index.of(m.end), m.index))
                    .collect())
            };
            // A start holds a candidate for each distinct literal length at most.
            let candidates = bytes
                .len()
                .saturating_mul(self.inner.len().min(bytes.len()));
            if bytes.len() >= DETACH_MIN || (self.boundary && candidates > CANDIDATE_BUDGET) {
                detached(text.py(), work)
            } else {
                work()
            }
        })
    }
}

/// What Python hands over for a text: its UTF-8 when it is valid, else the one
/// `surrogatepass` encoding. Nothing is copied or checked, so it costs what the
/// Python API needs and no more.
pub enum Handover<'a, 'py> {
    Utf8(&'a str),
    Encoded(Bound<'py, PyBytes>),
}

impl Handover<'_, '_> {
    /// The text's bytes. A lone surrogate is still in them as `surrogatepass` wrote it.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Utf8(s) => s.as_bytes(),
            Self::Encoded(b) => b.as_bytes(),
        }
    }

    /// The text as `str` when Python already had it valid, which needs no check.
    pub const fn valid(&self) -> Option<&str> {
        match self {
            Self::Utf8(s) => Some(s),
            Self::Encoded(_) => None,
        }
    }
}

/// `text`'s bytes as Python gives them, the only part of reading a text that needs the GIL.
pub fn hand_over<'a, 'py>(text: &'a Bound<'py, PyString>) -> PyResult<Handover<'a, 'py>> {
    if let Ok(s) = text.to_str() {
        return Ok(Handover::Utf8(s));
    }
    // `str.encode` itself, so a subclass that overrides `encode` can't hand over other bytes.
    let encoded = text.py().get_type::<PyString>().call_method1(
        intern!(text.py(), "encode"),
        (text, "utf-8", "surrogatepass"),
    )?;
    Ok(Handover::Encoded(encoded.cast_into::<PyBytes>()?))
}

/// The text of `bytes` as `str` with each lone surrogate as U+FFFD, which is as
/// many bytes, so every index still names the same character. `valid` is the
/// text when [`Handover::valid`] had it, and then nothing is checked. Pure Rust,
/// so it can run with the GIL released.
pub fn resolve<'a>(valid: Option<&'a str>, bytes: &'a [u8]) -> PyResult<Cow<'a, str>> {
    if let Some(s) = valid {
        return Ok(Cow::Borrowed(s));
    }
    let mut owned = bytes.to_vec();
    for i in 0..owned.len().saturating_sub(2) {
        if owned[i] == 0xED && owned[i + 1] >= 0xA0 {
            owned[i..i + 3].copy_from_slice("\u{FFFD}".as_bytes());
        }
    }
    String::from_utf8(owned)
        .map(Cow::Owned)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// `text` as `str` with the GIL held throughout, for a call that never releases it.
pub fn readable<'a>(text: &'a Bound<'_, PyString>) -> PyResult<Cow<'a, str>> {
    match hand_over(text)? {
        Handover::Utf8(s) => Ok(Cow::Borrowed(s)),
        Handover::Encoded(bytes) => Ok(Cow::Owned(resolve(None, bytes.as_bytes())?.into_owned())),
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Field>() <= 16);
const _: () = assert!(std::mem::align_of::<LiteralSet>() <= 16);
