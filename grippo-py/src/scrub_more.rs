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

use grippo::parse::{FieldSink, Fields, Hint};
use grippo::scrub::field::{self, CredentialMatcher as RustMatcher, Spellings};
use grippo::scrub::{
    BUNDLED, GITLEAKS, Layer, MIN_HASH_KEY, Report as RustReport, ScrubScratch,
    Scrubber as RustScrubber,
};
use pyo3::exceptions::PyTypeError;
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyList, PyListMethods, PyMapping,
    PyMappingMethods, PyModule, PyModuleMethods, PyString,
};
use pyo3::{Bound, PyAny, PyResult, Python, pyclass, pymethods};

use crate::arguments::{Row, items_of, strings, wrong_type};
use crate::errors::guarded;
use crate::fields::readable;
use crate::formats::{field_value, value};
use crate::indices::Marks;
use crate::records::LayerPlan;
use crate::{MASK_VALUE, Report, gil, released_text, terms_matcher, text_bytes, text_from_bytes};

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
        Err(wrong_type(value, "text is str or bytes"))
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
    let mapping = fields.cast::<PyMapping>();
    let mapped = mapping.is_ok();
    let items = match mapping {
        Ok(mapping) => mapping.items()?.try_iter()?,
        Err(_) => items_of(fields)?,
    };
    let mut pairs = Vec::new();
    for item in items {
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
    for (name, item) in &pairs {
        // A `None` is held as empty text, so a secret its name holds is still read.
        let (bytes, hint) = field_value(item)?.unwrap_or((Vec::new(), Hint::Text));
        held.field_copy(name, &bytes, hint);
    }
    let report = gil::detached(py, || {
        scrubber.with_buffers(|scratch, report| {
            scrubber.scrub_fields_with(&mut held, scratch, report);
            Report::from(report)
        })
    });
    let rows = pairs.iter().enumerate().map(|(at, (name, item))| {
        let name = held.name_at(at).unwrap_or(name);
        let item = if item.is_none() {
            item.clone()
        } else {
            value(py, &held, at)?
        };
        PyResult::Ok((name, item))
    });
    let out: Bound<'py, PyAny> = if mapped {
        let dict = PyDict::new(py);
        for row in rows {
            let (name, item) = row?;
            dict.set_item(name, item)?;
        }
        dict.into_any()
    } else {
        let list = PyList::empty(py);
        for row in rows {
            list.append(row?)?;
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
    static FINDING: Row = Row::new("grippo._rows", "Finding");
    found
        .iter()
        .map(|(rule, matched, secret)| {
            let fields = (
                rule.as_str(),
                (at(matched.0), at(matched.1)),
                (at(secret.0), at(secret.1)),
            );
            FINDING.of(py, fields)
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
            let terms = terms
                .map(|terms| strings(terms, "terms is an iterable of str, not one str"))
                .transpose()?;
            Ok(Self {
                inner: terms_matcher(terms)?,
            })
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
            released_text(text, |hay| {
                field::mask_text(hay, &self.inner, mask).into_owned()
            })
        })
    }

    fn __repr__(&self) -> String {
        "CredentialMatcher()".to_owned()
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<CredentialMatcher>() <= 16);
