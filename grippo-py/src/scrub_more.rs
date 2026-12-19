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

use grippo::parse::{FieldSink, Fields};
use grippo::scrub::field::{self, CredentialMatcher as RustMatcher, Spellings};
use grippo::scrub::{
    BUNDLED, GITLEAKS, Layer, MIN_HASH_KEY, Report as RustReport, ScrubScratch,
    Scrubber as RustScrubber,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyList, PyListMethods, PyMapping,
    PyModule, PyModuleMethods, PyString, PyTuple, PyTypeMethods,
};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};

use crate::errors::guarded;
use crate::fields::readable;
use crate::formats::{field_value, value};
use crate::indices::Marks;
use crate::records::LayerPlan;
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
    pub fn answer(&self, out: Option<Vec<u8>>) -> PyResult<Bound<'py, PyAny>> {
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

/// A record read through the layers of `plan`, scrubbed in the layer that holds each value.
pub fn scrub_layered<'py>(
    scrubber: &RustScrubber,
    plan: &LayerPlan,
    record: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, Report)> {
    let record = Text::of(record)?;
    scrub_with(scrubber, &record, |bytes, scratch, report| {
        scrubber.scrub_layered_with(&plan.inner, bytes, scratch, report)
    })
}

/// The `(name, value)` pairs of `fields`: a `Mapping`'s items, or an iterable of pairs.
fn field_pairs<'py>(
    fields: &Bound<'py, PyAny>,
) -> PyResult<(bool, Vec<(String, Bound<'py, PyAny>)>)> {
    if fields.is_instance_of::<PyString>() || fields.is_instance_of::<PyBytes>() {
        return Err(PyTypeError::new_err(
            "fields is a Mapping or an iterable of (name, value) pairs",
        ));
    }
    let mapped = fields.cast::<PyMapping>().is_ok();
    let items = if mapped {
        fields.call_method0("items")?
    } else {
        fields.clone()
    };
    let mut pairs = Vec::new();
    for item in items.try_iter()? {
        let (name, value): (Bound<'py, PyString>, Bound<'py, PyAny>) = item?
            .extract()
            .map_err(|_| PyTypeError::new_err("each field is a (name, value) pair"))?;
        pairs.push((readable(&name)?.into_owned(), value));
    }
    Ok((mapped, pairs))
}

/// The fields of `fields`, a `Mapping` or an iterable of `(name, value)` pairs, scrubbed as a
/// parser chain's fields are, and returned as the same kind.
pub fn scrub_fields<'py>(
    py: Python<'py>,
    scrubber: &RustScrubber,
    fields: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, Report)> {
    let (mapped, pairs) = field_pairs(fields)?;
    let mut held = Fields::new();
    let mut written = Vec::with_capacity(pairs.len());
    for (name, item) in &pairs {
        let kept = field_value(item)?;
        if let Some((bytes, hint)) = &kept {
            held.field_copy(name, bytes, *hint);
        }
        written.push(kept.is_some());
    }
    let report = gil::detached(py, || {
        scrubber.with_buffers(|scratch, report| {
            scrubber.scrub_fields_with(&mut held, scratch, report);
            Report::from(report)
        })
    });
    let mut at = 0;
    let mut rows: Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>)> = Vec::with_capacity(pairs.len());
    for ((name, _), present) in pairs.iter().zip(written) {
        if !present {
            rows.push((PyString::new(py, name).into_any(), py.None().into_bound(py)));
            continue;
        }
        let renamed = held.name_at(at).unwrap_or(name);
        rows.push((PyString::new(py, renamed).into_any(), value(py, &held, at)?));
        at += 1;
    }
    let out: Bound<'py, PyAny> = if mapped {
        let dict = PyDict::new(py);
        for (name, item) in rows {
            dict.set_item(name, item)?;
        }
        dict.into_any()
    } else {
        let list = PyList::empty(py);
        for (name, item) in rows {
            list.append(PyTuple::new(py, [name, item])?)?;
        }
        list.into_any()
    };
    Ok((out, report))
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
        Some(Marks::new(&bytes, marks))
    } else {
        None
    };
    let at = |offset: usize| places.as_ref().map_or(offset, |p| p.up(offset));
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

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<CredentialMatcher>() <= 16);
