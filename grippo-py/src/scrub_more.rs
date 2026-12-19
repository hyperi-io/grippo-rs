// Project:   grippo
// File:      grippo-py/src/scrub_more.rs
// Purpose:   The Scrubber's JSON, XML, field, argument and find calls, and the credential matcher
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What `Scrubber` offers beyond `scrub_text` and `scrub_value`: each call
//! takes `str` or `bytes` and gives the same type back, and `CredentialMatcher`
//! holds the credential terms a caller builds once.

use std::borrow::Cow;

use grippo::scrub::field::{self, CredentialMatcher as RustMatcher, Spellings};
use grippo::scrub::{
    BUNDLED, GITLEAKS, Layer, MIN_HASH_KEY, Report as RustReport, ScrubScratch,
    Scrubber as RustScrubber,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyModule, PyModuleMethods, PyString, PyTypeMethods,
};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};

use crate::errors::guarded;
use crate::fields::readable;
use crate::{MASK_VALUE, Report, gil, row_type, text_bytes, text_from_bytes};

/// Add the credential matcher and the config constants to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CredentialMatcher>()?;
    m.add("BUNDLED_CONFIG", BUNDLED)?;
    m.add("GITLEAKS_CONFIG", GITLEAKS)?;
    m.add("MIN_HASH_KEY", MIN_HASH_KEY)
}

/// A caller's text: a `str` or `bytes`, answered in kind.
pub enum Text<'py> {
    Str(Bound<'py, PyString>),
    Bytes(Bound<'py, PyBytes>),
}

impl<'py> Text<'py> {
    /// `value` as text, or a `TypeError` naming what is taken.
    pub fn of(value: &Bound<'py, PyAny>) -> PyResult<Self> {
        if let Ok(text) = value.cast::<PyString>() {
            return Ok(Self::Str(text.clone()));
        }
        if let Ok(bytes) = value.cast::<PyBytes>() {
            return Ok(Self::Bytes(bytes.clone()));
        }
        Err(PyTypeError::new_err(format!(
            "text is str or bytes, not {}",
            value.get_type().name()?
        )))
    }

    /// The text as UTF-8, a lone surrogate written as `surrogatepass` writes it.
    pub fn bytes(&self) -> PyResult<Cow<'_, [u8]>> {
        match self {
            Self::Str(text) => text_bytes(text),
            Self::Bytes(bytes) => Ok(Cow::Borrowed(bytes.as_bytes())),
        }
    }

    /// `out` as this text's own type, or the text itself when nothing changed.
    fn answer(&self, out: Option<Vec<u8>>) -> PyResult<Bound<'py, PyAny>> {
        match (self, out) {
            (Self::Str(text), None) => Ok(text.clone().into_any()),
            (Self::Bytes(bytes), None) => Ok(bytes.clone().into_any()),
            (Self::Str(text), Some(out)) => Ok(text_from_bytes(text.py(), &out)?.into_any()),
            (Self::Bytes(bytes), Some(out)) => Ok(PyBytes::new(bytes.py(), &out).into_any()),
        }
    }

    /// Whether the text is a `str`, so spans count characters.
    fn is_str(&self) -> bool {
        matches!(self, Self::Str(_))
    }
}

/// The scrubbed text, or the text itself when nothing changed, and the report.
pub fn scrub_with<'py>(
    scrubber: &RustScrubber,
    text: &Text<'py>,
    run: impl FnOnce(&[u8], &mut ScrubScratch, &mut RustReport) -> Option<Vec<u8>> + Send,
) -> PyResult<(Bound<'py, PyAny>, Report)> {
    let bytes = text.bytes()?;
    let py = match text {
        Text::Str(text) => text.py(),
        Text::Bytes(bytes) => bytes.py(),
    };
    let (out, report) = gil::detached(py, || {
        scrubber.with_buffers(|scratch, report| {
            let out = run(&bytes, scratch, report);
            (out, Report::from(report))
        })
    });
    Ok((text.answer(out)?, report))
}

/// Every secret in `text`, as `Finding(rule, matched, secret)`, spans in the
/// text's own units: `str` indices, or byte offsets for `bytes`.
pub fn find<'py>(
    py: Python<'py>,
    scrubber: &RustScrubber,
    text: &Text<'py>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let bytes = text.bytes()?;
    let found: Vec<(String, (usize, usize), (usize, usize))> = gil::detached(py, || {
        scrubber.with_buffers(|scratch, _| {
            scrubber
                .find_with(&bytes, scratch)
                .into_iter()
                .map(|f| {
                    (
                        f.rule.to_owned(),
                        (f.matched.start, f.matched.end),
                        (f.secret.start, f.secret.end),
                    )
                })
                .collect()
        })
    });
    let places = if text.is_str() {
        let marks = found.iter().flat_map(|(_, m, s)| [m.0, m.1, s.0, s.1]);
        Some(Places::new(&bytes, marks))
    } else {
        None
    };
    let at = |offset: usize| places.as_ref().map_or(offset, |p| p.of(offset));
    let row = row_type(py, "Finding")?;
    found
        .iter()
        .map(|(rule, matched, secret)| {
            row.call1((
                rule.as_str(),
                (at(matched.0), at(matched.1)),
                (at(secret.0), at(secret.1)),
            ))
        })
        .collect()
}

/// The `str` index of each byte offset asked for, counted in one pass.
struct Places {
    marks: Vec<(usize, usize)>,
}

impl Places {
    fn new(bytes: &[u8], offsets: impl Iterator<Item = usize>) -> Self {
        let mut offsets: Vec<usize> = offsets.collect();
        offsets.sort_unstable();
        offsets.dedup();
        let mut marks = Vec::with_capacity(offsets.len());
        let (mut seen, mut chars) = (0, 0);
        for offset in offsets {
            let end = offset.min(bytes.len());
            chars += bytes[seen..end]
                .iter()
                .filter(|&&b| b & 0xC0 != 0x80)
                .count();
            seen = end;
            marks.push((offset, chars));
        }
        Self { marks }
    }

    fn of(&self, offset: usize) -> usize {
        self.marks
            .binary_search_by_key(&offset, |&(at, _)| at)
            .map_or(offset, |i| self.marks[i].1)
    }
}

/// The names of the layers `scrubber` runs, in the order `secret`, `field`,
/// `pii`, `text`.
pub fn layers(scrubber: &RustScrubber) -> Vec<&'static str> {
    [Layer::Secret, Layer::Field, Layer::Pii, Layer::Text]
        .into_iter()
        .filter(|&layer| scrubber.layers().runs(layer))
        .map(Layer::as_str)
        .collect()
}

/// Credential terms built once: `matches` says whether a field name holds a
/// credential, and `mask_text` masks the values after one in free text.
#[pyclass(frozen, module = "grippo")]
struct CredentialMatcher {
    inner: RustMatcher,
}

#[pymethods]
impl CredentialMatcher {
    /// A matcher over `terms` alone, each read word by word so `api_key`,
    /// `apikey` and `api-key` are one term. The default terms for `None`.
    /// A term with no letter or digit is a `ValueError`.
    #[new]
    #[pyo3(signature = (terms=None))]
    fn new(terms: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        guarded(|| {
            let Some(terms) = terms else {
                return Ok(Self {
                    inner: RustMatcher::default_terms().clone(),
                });
            };
            // One `str` would read as its characters, each a term.
            if terms.is_instance_of::<PyString>() {
                return Err(PyTypeError::new_err(
                    "terms is an iterable of str, not one str",
                ));
            }
            let mut list: Vec<String> = Vec::new();
            for term in terms.try_iter()? {
                list.push(term?.extract()?);
            }
            RustMatcher::new(list)
                .map(|inner| Self { inner })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    /// Whether a field called `name`, held under `parent`, holds a credential.
    /// `parent` counts only for a bare `key`, `keys`, `value` or `values`.
    #[pyo3(signature = (name, parent=None))]
    fn matches(
        &self,
        name: &Bound<'_, PyString>,
        parent: Option<&Bound<'_, PyString>>,
    ) -> PyResult<bool> {
        guarded(|| {
            let name = readable(name)?;
            let parent = parent.map(readable).transpose()?.unwrap_or_default();
            Ok(self.inner.matches(&name, &parent))
        })
    }

    /// As `matches`, given the value too: a name that is only a short term's
    /// plural, such as `max_tokens`, doesn't match a value that is a number.
    #[pyo3(signature = (name, value, parent=None))]
    fn matches_value(
        &self,
        name: &Bound<'_, PyString>,
        value: &Bound<'_, PyAny>,
        parent: Option<&Bound<'_, PyString>>,
    ) -> PyResult<bool> {
        guarded(|| {
            let name = readable(name)?;
            let parent = parent.map(readable).transpose()?.unwrap_or_default();
            let value = Text::of(value)?;
            let value = value.bytes()?;
            Ok(self
                .inner
                .matches_value(&name, &parent, &value, &mut Spellings::default()))
        })
    }

    /// The term `name`, a command's parameter less its dashes, starts when it
    /// isn't one itself: `Passw` is `password`, as PowerShell reads a
    /// parameter's unique prefix. `None` when it starts none.
    fn parameter_term(&self, name: &Bound<'_, PyString>) -> PyResult<Option<String>> {
        guarded(|| {
            let name = readable(name)?;
            Ok(self.inner.parameter_term(&name).map(str::to_owned))
        })
    }

    /// `text` with every credential value masked as `mask`.
    #[pyo3(signature = (text, mask=MASK_VALUE))]
    fn mask_text(&self, text: &Bound<'_, PyString>, mask: &str) -> PyResult<String> {
        guarded(|| {
            let raw = crate::fields::hand_over(text)?;
            let (valid, bytes) = (raw.valid(), raw.bytes());
            gil::detached_over(text.py(), bytes.len(), || {
                let hay = crate::fields::resolve(valid, bytes)?;
                Ok(field::mask_text(&hay, &self.inner, mask).into_owned())
            })
        })
    }

    fn __repr__(&self) -> String {
        "CredentialMatcher()".to_owned()
    }
}
