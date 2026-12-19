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
use std::cmp::Reverse;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use grippo::Hint;
use grippo::field::{FIELDS, Field as GrokField, Scan, checked, field, validator};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyModule, PyModuleMethods,
    PyString, PyStringMethods, PyTuple,
};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};
use regex_automata::meta::Regex;
use regex_automata::{Anchored, Input};

use crate::errors::guarded;
use crate::gil::{DETACH_MIN, detached, detached_over};

/// Add `Field`, `LiteralSet` and `FIELD_NAMES` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Field>()?;
    m.add_class::<LiteralSet>()?;
    let names: Vec<&str> = FIELDS.iter().map(|f| f.name).collect();
    m.add("FIELD_NAMES", PyTuple::new(m.py(), names)?)?;
    let table = PyDict::new(m.py());
    for grok in FIELDS {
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
    regex: OnceLock<Result<Regex, String>>,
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

/// How a captured value reads: `text`, `int`, `float`, `bool`, `ip`, `timestamp` or `json`.
const fn hint_name(hint: Hint) -> &'static str {
    match hint {
        Hint::Text => "text",
        Hint::Int => "int",
        Hint::Float => "float",
        Hint::Bool => "bool",
        Hint::Ip => "ip",
        Hint::Timestamp => "timestamp",
        Hint::Json => "json",
        _ => "other",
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
            let field = field(name)
                .ok_or_else(|| PyValueError::new_err(format!("no field named {name:?}")))?;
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
    const fn hint(&self) -> &'static str {
        hint_name(self.grok.hint)
    }

    /// How often the field is wrong when it takes a value, on grippo's
    /// corpus, as a dict of `value` (0 to 100), `method`, `basis` (a tuple
    /// of what the check relies on), `wrong`, `counted`, `corpus`, `date` and
    /// `note`. `None` when the table has no figure for the field.
    fn fp_estimate<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        guarded(|| {
            let Some(estimate) = self.grok.fp_estimate() else {
                return Ok(None);
            };
            let out = PyDict::new(py);
            out.set_item("value", estimate.value)?;
            out.set_item("method", estimate.method.name())?;
            out.set_item(
                "basis",
                PyTuple::new(py, estimate.basis.names().collect::<Vec<_>>())?,
            )?;
            out.set_item("wrong", estimate.wrong)?;
            out.set_item("counted", estimate.counted)?;
            out.set_item("corpus", estimate.corpus)?;
            out.set_item("date", estimate.date)?;
            out.set_item("note", estimate.note)?;
            Ok(Some(out))
        })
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
            detached_over(text.py(), bytes.len(), || {
                let hay = resolve(valid, bytes)?;
                // An ASCII text's indices are its byte offsets.
                let start = if hay.is_ascii() {
                    (at <= hay.len()).then_some(at)
                } else {
                    hay.char_indices()
                        .chain(std::iter::once((hay.len(), ' ')))
                        .nth(at)
                        .map(|(start, _)| start)
                };
                let Some(start) = start else {
                    return Ok(None);
                };
                Ok(self
                    .end(&hay, start)?
                    .map(|end| at + hay[start..end].chars().count()))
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
                            let step = hay[at..].chars().next().map_or(1, char::len_utf8);
                            // The next start the regex can match at, found in one linear
                            // pass, rather than a scan at every byte of a run no match starts in.
                            match self.next_start(&hay, at + step) {
                                Some(next) => at = next,
                                None => break,
                            }
                        }
                    }
                }
                let mut index = Indices::new(&hay);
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
    fn compiled(&self) -> Result<&Regex, &str> {
        self.regex
            .get_or_init(|| Regex::new(self.grok.regex).map_err(|e| e.to_string()))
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
                let input = Input::new(hay).range(at..).anchored(Anchored::Yes);
                let regex = self
                    .compiled()
                    .map_err(|e| PyValueError::new_err(e.to_owned()))?;
                Ok(regex.find(input).map(|m| m.end()))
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

    /// The first start at or after `from` where the field's regex matches, or `None`.
    /// A regex that does not compile keeps every position a candidate, as the hand
    /// scan needs.
    fn next_start(&self, hay: &str, from: usize) -> Option<usize> {
        match self.compiled() {
            Ok(regex) => regex.find(Input::new(hay).range(from..)).map(|m| m.start()),
            Err(_) => Some(from),
        }
    }
}

/// Candidate matches, accepted or not, a short text may give with the GIL held: about the cost of a 4 KiB scan.
const CANDIDATE_BUDGET: usize = 128;

/// Literal strings found in one pass over a text.
#[pyclass(frozen, module = "grippo")]
struct LiteralSet {
    search: AhoCorasick,
    count: usize,
    /// A match needs no ASCII letter or digit on either side.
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
            if literals.is_instance_of::<PyString>() {
                return Err(PyTypeError::new_err(
                    "literals is an iterable of str, not one str",
                ));
            }
            let mut all: Vec<String> = Vec::new();
            for literal in literals.try_iter()? {
                let literal: String = literal?.extract()?;
                if literal.is_empty() {
                    return Err(PyValueError::new_err(
                        "a literal is empty, so it would match everywhere",
                    ));
                }
                all.push(literal);
            }
            // Without `boundary` no match is rejected, so the leftmost-longest walk is the
            // answer. A boundary can reject the longest, so every overlapping candidate is read.
            let kind = if boundary {
                MatchKind::Standard
            } else {
                MatchKind::LeftmostLongest
            };
            let search = detached(py, || {
                AhoCorasick::builder()
                    .match_kind(kind)
                    .ascii_case_insensitive(ascii_case_insensitive)
                    .build(&all)
            })
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(Self {
                search,
                count: all.len(),
                boundary,
            })
        })
    }

    const fn __len__(&self) -> usize {
        self.count
    }

    /// `(start, end, index)` of each literal in `text`, `index` its place in
    /// the set: leftmost first, the longest at a start, none overlapping. Of
    /// two literals that match the same text, the first in the set.
    ///
    /// The GIL stays held while the work is cheap. A text of `DETACH_MIN` bytes
    /// or more releases it at once. With `boundary`, a short text releases it once the
    /// candidates the scan yields pass `CANDIDATE_BUDGET`, then finishes the scan released.
    /// Turning the result into Python objects holds the GIL for time in
    /// proportion to the number of matches.
    fn find_all(&self, text: &Bound<'_, PyString>) -> PyResult<Vec<(usize, usize, usize)>> {
        guarded(|| {
            let raw = hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            let py = text.py();
            if !self.boundary {
                return detached_over(py, bytes.len(), || self.leftmost(valid, bytes));
            }
            if bytes.len() >= DETACH_MIN {
                return detached(py, || {
                    let hay = resolve(valid, bytes)?;
                    let rest = self.search.find_overlapping_iter(hay.as_bytes());
                    Ok(self.assemble(&hay, rest, Vec::new()))
                });
            }
            let hay = resolve(valid, bytes)?;
            let mut rest = self.search.find_overlapping_iter(hay.as_bytes());
            let mut hits = Vec::new();
            let mut candidates = 0_usize;
            while let Some(m) = rest.next() {
                if self.keeps(hay.as_bytes(), &m) {
                    hits.push((m.start(), m.end(), m.pattern().as_usize()));
                }
                candidates += 1;
                if candidates > CANDIDATE_BUDGET {
                    let held = &hay;
                    return Ok(detached(py, move || self.assemble(held, rest, hits)));
                }
            }
            Ok(self.assemble(&hay, rest, hits))
        })
    }
}

impl LiteralSet {
    /// The leftmost-longest matches, the answer when no boundary rejects one. They number
    /// at most the text's bytes, so the text's length bounds the work.
    fn leftmost(&self, valid: Option<&str>, bytes: &[u8]) -> PyResult<Vec<(usize, usize, usize)>> {
        let hay = resolve(valid, bytes)?;
        let mut index = Indices::new(&hay);
        Ok(self
            .search
            .find_iter(hay.as_bytes())
            .map(|m| {
                (
                    index.of(m.start()),
                    index.of(m.end()),
                    m.pattern().as_usize(),
                )
            })
            .collect())
    }

    /// Whether `m` passes the boundary check: no ASCII letter or digit beside it.
    fn keeps(&self, bytes: &[u8], m: &aho_corasick::Match) -> bool {
        let alnum = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_alphanumeric);
        !self.boundary || !(m.start().checked_sub(1).is_some_and(alnum) || alnum(m.end()))
    }

    /// `hits` and what `rest` still finds, read as `find_all` returns them.
    fn assemble(
        &self,
        hay: &str,
        rest: impl Iterator<Item = aho_corasick::Match>,
        mut hits: Vec<(usize, usize, usize)>,
    ) -> Vec<(usize, usize, usize)> {
        let bytes = hay.as_bytes();
        hits.extend(
            rest.filter(|m| self.keeps(bytes, m))
                .map(|m| (m.start(), m.end(), m.pattern().as_usize())),
        );
        hits.sort_unstable_by_key(|&(start, end, index)| (start, Reverse(end), index));
        let mut index = Indices::new(hay);
        let mut found = Vec::new();
        let mut from = 0;
        for (start, end, literal) in hits {
            if start >= from {
                found.push((index.of(start), index.of(end), literal));
                from = end;
            }
        }
        found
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
    let encoded = text
        .py()
        .get_type::<PyString>()
        .call_method1("encode", (text, "utf-8", "surrogatepass"))?;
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

/// Python string indices for ascending byte offsets into one text.
struct Indices<'a> {
    text: &'a str,
    ascii: bool,
    byte: usize,
    char: usize,
}

impl<'a> Indices<'a> {
    const fn new(text: &'a str) -> Self {
        Self {
            text,
            ascii: text.is_ascii(),
            byte: 0,
            char: 0,
        }
    }

    fn of(&mut self, byte: usize) -> usize {
        if self.ascii {
            return byte;
        }
        self.char += self.text[self.byte..byte].chars().count();
        self.byte = byte;
        self.char
    }
}
