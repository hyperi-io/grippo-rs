// Project:   grippo
// File:      grippo-py/src/tables.rs
// Purpose:   grippo's cost, false-positive and score tables, and its number readings
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.cost`, `grippo.fp`, `grippo.score` and `grippo.number`: what a
//! primitive costs, how often a check is wrong, the score of the job it does, and
//! a number's text read as a value.

use grippo::Value;
use grippo::cost::{self, Cost as RustCost, Linear as RustLinear};
use grippo::fp::{self, FpEstimate as RustFp};
use grippo::number::{Number, number_from_hint};
use grippo::score::{self, Score as RustScore};
use pyo3::types::{PyFloat, PyModule, PyModuleMethods, PyString, PyTuple};
use pyo3::{
    Bound, IntoPyObject, PyAny, PyResult, Python, pyclass, pyfunction, pymethods, wrap_pyfunction,
};

use crate::arguments::{self, HINTS, READINGS, named, wrong_type};
use crate::errors::guarded;
use crate::fields::readable;

/// Add the table classes and functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Linear>()?;
    m.add_class::<Cost>()?;
    m.add_class::<FpEstimate>()?;
    m.add_class::<Score>()?;
    m.add_function(wrap_pyfunction!(score_of, m)?)?;
    m.add_function(wrap_pyfunction!(score_all, m)?)?;
    m.add(
        "SCORE_FLOOR",
        Score {
            inner: score::FLOOR,
        },
    )?;
    m.add("SCORE_PASS", score::PASS)?;
    m.add_function(wrap_pyfunction!(cost_of, m)?)?;
    m.add_function(wrap_pyfunction!(cost_primitives, m)?)?;
    m.add_function(wrap_pyfunction!(fp_of, m)?)?;
    m.add_function(wrap_pyfunction!(fp_of_in, m)?)?;
    m.add_function(wrap_pyfunction!(fp_all, m)?)?;
    m.add_function(wrap_pyfunction!(fp_definition_hash, m)?)?;
    m.add_function(wrap_pyfunction!(number_read, m)?)?;
    m.add_function(wrap_pyfunction!(number_value, m)?)?;
    m.add_function(wrap_pyfunction!(number_from_hint_py, m)?)?;
    m.add("REFERENCE_BYTES", cost::REFERENCE_BYTES)?;
    m.add("NO_THRESHOLD", fp::NO_THRESHOLD)
}

/// A cost that grows with the input: ns fixed, and ns per byte.
#[pyclass(frozen, eq, module = "grippo.cost")]
#[derive(PartialEq)]
struct Linear {
    inner: RustLinear,
}

#[pymethods]
impl Linear {
    #[new]
    const fn new(fixed_ns: f32, ns_per_byte: f32) -> Self {
        Self {
            inner: RustLinear::new(fixed_ns, ns_per_byte),
        }
    }

    /// Paid whatever the length.
    #[getter]
    const fn fixed_ns(&self) -> f32 {
        self.inner.fixed_ns
    }

    /// Paid per byte of input.
    #[getter]
    const fn ns_per_byte(&self) -> f32 {
        self.inner.ns_per_byte
    }

    /// The cost of an input `bytes` long, in ns.
    fn ns(&self, bytes: usize) -> f32 {
        self.inner.ns(bytes)
    }

    fn __repr__(&self) -> String {
        format!(
            "Linear(fixed_ns={}, ns_per_byte={})",
            self.inner.fixed_ns, self.inner.ns_per_byte
        )
    }
}

/// What a primitive costs on an input it matches and on one it doesn't.
#[pyclass(frozen, eq, module = "grippo.cost")]
#[derive(PartialEq)]
pub struct Cost {
    pub(crate) inner: RustCost,
}

#[pymethods]
impl Cost {
    #[new]
    fn new(hit: &Bound<'_, Linear>, miss: &Bound<'_, Linear>) -> Self {
        Self {
            inner: RustCost::new(hit.get().inner, miss.get().inner),
        }
    }

    /// The cost on an input it matches.
    #[getter]
    const fn hit(&self) -> Linear {
        Linear {
            inner: self.inner.hit,
        }
    }

    /// The cost on an input it doesn't.
    #[getter]
    const fn miss(&self) -> Linear {
        Linear {
            inner: self.inner.miss,
        }
    }

    /// The label: ns for a `REFERENCE_BYTES` line that matches.
    fn label(&self) -> f32 {
        self.inner.label()
    }

    /// The cost in ns of a `bytes` line when `hit_rate` of lines match, from 0.0 to 1.0.
    fn ns(&self, bytes: usize, hit_rate: f32) -> f32 {
        self.inner.ns(bytes, hit_rate)
    }

    /// The label's 2x band: 0 under 2 ns, 1 from 2 ns, 2 from 4 ns, and so on.
    fn band(&self) -> u8 {
        self.inner.band()
    }

    fn __repr__(&self) -> String {
        format!(
            "Cost(hit={}, miss={})",
            self.hit().__repr__(),
            self.miss().__repr__()
        )
    }
}

/// The measured cost of the primitive `name`, `None` for a name the table doesn't hold.
#[pyfunction]
#[pyo3(name = "cost_of")]
fn cost_of(name: &str) -> Option<Cost> {
    cost::of(name).map(|inner| Cost { inner })
}

/// Every primitive the cost table holds, sorted.
#[pyfunction]
#[pyo3(name = "cost_primitives")]
fn cost_primitives() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = cost::primitives().collect();
    names.sort_unstable();
    names
}

/// How often one check is wrong when it accepts.
#[pyclass(frozen, eq, module = "grippo.fp")]
#[derive(PartialEq)]
pub struct FpEstimate {
    pub(crate) inner: RustFp,
}

#[pymethods]
impl FpEstimate {
    /// From 0 to 100: of 100 things the check accepts, how many aren't the thing it names.
    #[getter]
    const fn value(&self) -> u8 {
        self.inner.value
    }

    /// How the figure was found: `labelled`, `reviewed`, `worked` or `judged`.
    #[getter]
    const fn method(&self) -> &'static str {
        self.inner.method.name()
    }

    /// What the check relies on, from `checksum`, `format`, `keyword` and `entropy`.
    #[getter]
    fn basis<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.inner.basis.names().collect::<Vec<_>>())
    }

    /// What was counted: how many were wrong.
    #[getter]
    const fn wrong(&self) -> u32 {
        self.inner.wrong
    }

    /// What was counted: how many were counted.
    #[getter]
    const fn counted(&self) -> u32 {
        self.inner.counted
    }

    /// The corpus it was counted on, empty for a worked or judged figure.
    #[getter]
    const fn corpus(&self) -> &'static str {
        self.inner.corpus
    }

    /// The date of the count, as `2026-12-06`.
    #[getter]
    const fn date(&self) -> &'static str {
        self.inner.date
    }

    /// The worst confusion, or the reason for a worked or judged figure.
    #[getter]
    const fn note(&self) -> &'static str {
        self.inner.note
    }

    /// Whether the estimate is higher than `threshold`.
    const fn over_estimate(&self, threshold: u8) -> bool {
        self.inner.over_estimate(threshold)
    }

    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    fn __repr__(&self) -> String {
        format!("FpEstimate({:?})", self.inner.to_string())
    }
}

/// The estimate of the check `name`, a kind, a dot and the check as `field.IPV4`, or
/// `None` where it isn't estimated.
#[pyfunction]
#[pyo3(name = "fp_of")]
fn fp_of(name: &str) -> Option<FpEstimate> {
    fp::of(name).map(|inner| FpEstimate { inner })
}

/// The estimate of the check `name` of the kind `kind`, as `of_in("field", "IPV4")`.
#[pyfunction]
#[pyo3(name = "fp_of_in")]
fn fp_of_in(kind: &str, name: &str) -> Option<FpEstimate> {
    fp::of_in(kind, name).map(|inner| FpEstimate { inner })
}

/// Every check the table holds with its estimate, fields then parsers then scrub rules.
#[pyfunction]
#[pyo3(name = "fp_all")]
fn fp_all() -> Vec<(&'static str, FpEstimate)> {
    fp::all()
        .map(|(name, inner)| (name, FpEstimate { inner }))
        .collect()
}

/// The hash a table row keeps of the definition it was counted on.
#[pyfunction]
#[pyo3(name = "fp_definition_hash")]
const fn fp_definition_hash(text: &str) -> u64 {
    fp::definition_hash(text)
}

/// Three marks from 0 to 10 for the job a primitive does, `None` for one not counted.
#[pyclass(frozen, eq, module = "grippo.score")]
#[derive(PartialEq)]
pub struct Score {
    pub(crate) inner: RustScore,
}

#[pymethods]
impl Score {
    /// How many public projects that match text do the job.
    #[getter]
    const fn common(&self) -> Option<u8> {
        self.inner.common
    }

    /// How much less work it is than the fastest of what people use today.
    #[getter]
    const fn faster(&self) -> Option<u8> {
        self.inner.faster
    }

    /// How few lines the job adds.
    #[getter]
    const fn small(&self) -> Option<u8> {
        self.inner.small
    }

    /// The average of the marks that were counted, to the nearest whole mark.
    #[getter]
    fn overall(&self) -> Option<u8> {
        self.inner.overall()
    }

    /// Whether each mark reaches `FLOOR`'s and the overall `PASS`, `None` where a
    /// mark that isn't counted leaves it open.
    #[getter]
    fn passes(&self) -> Option<bool> {
        self.inner.passes()
    }

    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    fn __repr__(&self) -> String {
        format!("Score({:?})", self.inner.to_string())
    }
}

/// The score of the job the reader `name` does, a module and a name as `field.IPV4`.
#[pyfunction]
fn score_of(name: &str) -> Option<Score> {
    score::of(name).map(|inner| Score { inner })
}

/// Every job grippo does, with its readers and its score.
#[pyfunction]
fn score_all() -> Vec<(&'static str, Vec<&'static str>, Score)> {
    score::all()
        .map(|job| (job.name, job.readers.clone(), Score { inner: job.score }))
        .collect()
}

/// `number` as the Python `int` or `float` it is.
fn number_object<'py>(py: Python<'py>, number: Number) -> PyResult<Bound<'py, PyAny>> {
    Ok(match number {
        Number::Int(n) => n.into_pyobject(py)?.into_any(),
        Number::UInt(n) => n.into_pyobject(py)?.into_any(),
        Number::Float(f) => PyFloat::new(py, f).into_any(),
        _ => py.None().into_bound(py),
    })
}

/// `text` as an `int` or `float`, or `None` when it isn't a number in the form read.
///
/// `exact` gives `None` for a whole number past 64 bits. `cel` reads it as the nearest
/// double, as cel reads a JSON number.
#[pyfunction]
#[pyo3(name = "number_read", signature = (text, reading="exact"))]
fn number_read<'py>(
    text: &Bound<'py, PyString>,
    reading: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let reading = named(&READINGS, "reading", reading)?;
        reading
            .read(&readable(text)?)
            .map(|number| number_object(text.py(), number))
            .transpose()
    })
}

/// `text` as `number_read` reads it. Under `exact`, a number it has no value for, a whole
/// number past 64 bits or a float past `f64`, comes back as the `str` that was given, so
/// the digits are kept. `None` when `text` isn't a number.
#[pyfunction]
#[pyo3(name = "number_value", signature = (text, reading="exact"))]
fn number_value<'py>(
    text: &Bound<'py, PyString>,
    reading: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let py = text.py();
        let reading = named(&READINGS, "reading", reading)?;
        let held = readable(text)?;
        Ok(match reading.value(&held) {
            Some(Value::Int(n)) => Some(n.into_pyobject(py)?.into_any()),
            Some(Value::UInt(n)) => Some(n.into_pyobject(py)?.into_any()),
            Some(Value::Float(f)) => Some(PyFloat::new(py, f).into_any()),
            Some(_) => Some(PyString::new(py, &held).into_any()),
            None => None,
        })
    })
}

/// The `int` or `float` the parser hint `hint` says `text` holds, read exactly. `int` reads
/// a sign and digits and `float` digits with an optional point and exponent. `None` past
/// either end, for text that isn't that number and under any other hint, so the caller
/// keeps the text.
#[pyfunction]
#[pyo3(name = "number_from_hint", signature = (text, hint))]
fn number_from_hint_py<'py>(
    text: &Bound<'py, PyAny>,
    hint: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let hint = named(&HINTS, "hint", hint)?;
        let bytes =
            arguments::text(text)?.ok_or_else(|| wrong_type(text, "text is str or bytes"))?;
        number_from_hint(&bytes, hint)
            .map(|number| number_object(text.py(), number))
            .transpose()
    })
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Linear>() <= 16);
const _: () = assert!(std::mem::align_of::<Cost>() <= 16);
const _: () = assert!(std::mem::align_of::<FpEstimate>() <= 16);
const _: () = assert!(std::mem::align_of::<Score>() <= 16);
