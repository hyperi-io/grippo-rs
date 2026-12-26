// Project:   grippo
// File:      grippo-py/src/signature.rs
// Purpose:   Literal prefilters, many of them searched together in one pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Signature` and `SignatureSet`: which of many literal conditions a text meets.

use std::borrow::Cow;

use grippo::strmatch::{Signature as RustSignature, SignatureSet as RustSet, Specificity};
use pyo3::exceptions::PyValueError;
use pyo3::types::{
    PyAnyMethods, PyByteArray, PyByteArrayMethods, PyModule, PyModuleMethods, PyString,
    PyStringMethods,
};
use pyo3::{Bound, Py, PyAny, PyResult, Python, pyclass, pymethods};

use crate::arguments::{each, items_of, named, read_each, text, wrong_type};
use crate::errors::guarded;
use crate::gil::detached;
use crate::indices::Indices;
use crate::strmatch::{Hay, with_hay};

/// Add `Signature` and `SignatureSet` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Signature>()?;
    m.add_class::<SignatureSet>()
}

/// Each `str` or `bytes` literal of `arg`, as the bytes searched for.
pub fn literals(arg: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<Vec<u8>>> {
    let Some(arg) = arg else {
        return Ok(Vec::new());
    };
    let wanted = "literals is an iterable of str or bytes, not one str";
    read_each(each(arg, wanted)?, |item| {
        if let Ok(array) = item.cast::<PyByteArray>() {
            return Ok(array.to_vec());
        }
        // Not through `text`, which reads a lone surrogate as U+FFFD, a character never written.
        if let Ok(word) = item.cast::<PyString>() {
            return Ok(word.to_str()?.as_bytes().to_vec());
        }
        let literal = text(&item)?.ok_or_else(|| wrong_type(&item, "a literal is str or bytes"));
        literal.map(Cow::into_owned)
    })
}

/// The literals a text must meet.
#[pyclass(frozen, module = "grippo")]
pub struct Signature {
    pub(crate) inner: RustSignature,
}

#[pymethods]
impl Signature {
    /// `anchored`: one of these starts the text. `all_of`: all of these appear.
    /// `json_keys`: each of these is an object key somewhere in it. `any_of`:
    /// one of these appears. `within` bounds where `all_of` and `any_of` look,
    /// in bytes. `specificity` (`specific` or `generic`) and `priority` pick the
    /// winner between signatures that fire.
    #[new]
    #[pyo3(signature = (
        *, anchored=None, all_of=None, json_keys=None, any_of=None, within=None,
        ignore_case=false, specificity="specific", priority=0
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "Python's keyword arguments, one for one"
    )]
    fn new(
        anchored: Option<&Bound<'_, PyAny>>,
        all_of: Option<&Bound<'_, PyAny>>,
        json_keys: Option<&Bound<'_, PyAny>>,
        any_of: Option<&Bound<'_, PyAny>>,
        within: Option<usize>,
        ignore_case: bool,
        specificity: &str,
        priority: u8,
    ) -> PyResult<Self> {
        guarded(|| {
            let words = [
                ("specific", Specificity::Specific),
                ("generic", Specificity::Generic),
            ];
            let specificity = named(&words, "specificity", specificity)?;
            let mut builder = RustSignature::builder()
                .anchored(literals(anchored)?)
                .all_of(literals(all_of)?)
                .json_keys(literals(json_keys)?)
                .any_of(literals(any_of)?)
                .ascii_case_insensitive(ignore_case)
                .specificity(specificity)
                .priority(priority);
            if let Some(bytes) = within {
                builder = builder.within(bytes);
            }
            builder
                .build()
                .map(|inner| Self { inner })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    /// `True` when the signature needs no literal and fires on any text.
    #[getter]
    const fn literal_free(&self) -> bool {
        self.inner.is_literal_free()
    }

    /// `True` when the signature has an anchored literal.
    #[getter]
    const fn anchored(&self) -> bool {
        self.inner.is_anchored()
    }

    /// The signature's priority.
    #[getter]
    const fn priority(&self) -> u8 {
        self.inner.priority()
    }

    /// `True` when `text` meets the signature's literals.
    fn may_match(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| with_hay(text, |hay| self.inner.may_match(hay.bytes())))
    }
}

/// Many signatures, searched together.
#[pyclass(frozen, module = "grippo")]
struct SignatureSet {
    // The set holds 32-byte aligned scanners, past the 16 bytes Python gives an object.
    inner: Box<RustSet>,
}

#[pymethods]
impl SignatureSet {
    #[new]
    fn new(py: Python<'_>, signatures: &Bound<'_, PyAny>) -> PyResult<Self> {
        guarded(|| {
            let held = read_each(items_of(signatures)?, |one| {
                Ok(one.extract::<Py<Signature>>()?)
            })?;
            let all: Vec<&RustSignature> = held.iter().map(|s| &s.get().inner).collect();
            detached(py, || RustSet::new(all))
                .map(|inner| Self {
                    inner: Box::new(inner),
                })
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    const fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// `False` only when no signature can fire on `text`: a cheap rule-out.
    fn could_fire(&self, text: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| with_hay(text, |hay| self.inner.could_fire(hay.bytes())))
    }

    /// `(index, at)` of the winning signature, or `None`. `index` is its place
    /// in the set and `at` where its triggering `any_of` literal starts, 0
    /// with none. Specific beats generic, then the higher priority, then the
    /// earlier index.
    fn best(&self, text: &Bound<'_, PyAny>) -> PyResult<Option<(usize, usize)>> {
        guarded(|| {
            with_hay(text, |hay| {
                let mut scratch = self.inner.scratch();
                let found = self.inner.best(hay.bytes(), &mut scratch)?;
                let at = match &hay {
                    Hay::Str(s) => Indices::new(s.as_bytes()).of(found.at),
                    Hay::Bytes(_) => found.at,
                };
                Some((found.index, at))
            })
        })
    }
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Signature>() <= 16);
const _: () = assert!(std::mem::align_of::<SignatureSet>() <= 16);
