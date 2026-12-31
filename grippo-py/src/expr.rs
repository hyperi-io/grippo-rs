// Project:   grippo
// File:      grippo-py/src/expr.rs
// Purpose:   CEL filters lowered to grippo's checks over raw JSON, or the form that refused
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Program`, `ValueProgram` and `ProgramSet`: a CEL filter, value expression
//! or set of filters run as grippo's own checks over raw JSON, or on cel with
//! `fallback`. A text outside what grippo runs raises `Refusal`.

use std::borrow::Cow;
use std::fmt;

use grippo::__private::{Brief, brief_message};
use grippo::expr::{
    Engine, EvalError, Fallback, MAX_FIELDS, MAX_SET_FIELDS, Options, Outcome as RustOutcome,
    Program as RustProgram, ProgramSet as RustProgramSet, RefusalError as RustRefusal, Value,
    ValueProgram as RustValueProgram, names as rust_names,
};
use pyo3::exceptions::PyValueError;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBool, PyDict, PyDictMethods, PyFloat, PyList, PyListMethods, PyModule,
    PyModuleMethods, PyString, PyStringMethods, PyTuple, PyTypeMethods,
};
use pyo3::{
    Bound, IntoPyObject, PyAny, PyErr, PyResult, Python, pyclass, pyfunction, pymethods,
    wrap_pyfunction,
};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::arguments::{text, wrong_type};
use crate::errors::{Refusal, guarded};
use crate::gil::{detached, detached_over};
use crate::indices::Marks;
use crate::mapping::{InPlace, Keys, in_place, is_mapping, mapping_json};

/// Add `Program`, `ValueProgram`, `ProgramSet` and `Outcome` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Program>()?;
    m.add_class::<ValueProgram>()?;
    m.add_class::<ProgramSet>()?;
    m.add_class::<Outcome>()?;
    m.add_class::<Names>()?;
    m.add_class::<Call>()?;
    m.add_function(wrap_pyfunction!(names, m)?)?;
    m.add_function(wrap_pyfunction!(_brief_message, m)?)?;
    m.add("MAX_FIELDS", MAX_FIELDS)?;
    m.add("MAX_SET_FIELDS", MAX_SET_FIELDS)?;
    let names: Vec<&str> = ERROR_NAMES.iter().map(|&(_, name)| name).collect();
    m.add("_ERROR_NAMES", PyTuple::new(m.py(), names)?)?;
    Ok(())
}

/// A CEL filter lowered to grippo's checks over raw JSON, or run on cel.
#[pyclass(frozen, module = "grippo")]
struct Program {
    inner: RustProgram,
    keys: Lookup,
}

/// A CEL expression that gives a value, lowered or run on cel.
#[pyclass(frozen, module = "grippo")]
struct ValueProgram {
    inner: RustValueProgram,
    keys: Lookup,
}

/// Many CEL filters lowered together, each field they read found once a
/// record.
#[pyclass(frozen, module = "grippo")]
struct ProgramSet {
    inner: RustProgramSet,
    keys: Lookup,
    /// Each refused filter's place in the texts, and its `Refusal`'s parts.
    refused: Vec<(usize, RefusalParts)>,
}

/// What a filter gives for one record: true, false, or the error cel would
/// raise.
#[pyclass(frozen, eq, hash, module = "grippo")]
#[derive(PartialEq, Eq, Hash)]
struct Outcome {
    holds: bool,
    /// The error's name, `None` for true or false.
    error: Option<&'static str>,
}

impl From<RustOutcome> for Outcome {
    fn from(outcome: RustOutcome) -> Self {
        match outcome {
            RustOutcome::True => Self {
                holds: true,
                error: None,
            },
            RustOutcome::False => Self {
                holds: false,
                error: None,
            },
            RustOutcome::Error(kind) => Self {
                holds: false,
                error: Some(error_name(kind)),
            },
        }
    }
}

/// Python's `Refusal(why, span, error_class, index)`, its span in `str`
/// indices and `index` the text's place in a set's texts.
type RefusalParts = (String, (usize, usize), &'static str, Option<usize>);

/// The parts of `refusal`, a refusal of `text`, the text at `index` of a set.
pub(crate) fn refusal_parts(
    text: &str,
    refusal: &RustRefusal,
    index: Option<usize>,
) -> RefusalParts {
    (
        refusal.why().to_owned(),
        char_span(text, &refusal.span()),
        refusal.class().as_str(),
        index,
    )
}

/// `part` of an error as its text shows it, a long name in it cut.
#[pyfunction]
fn _brief_message(part: &Bound<'_, PyAny>) -> PyResult<String> {
    guarded(|| match part.str() {
        Ok(text) => Ok(brief_message(text.to_string_lossy())),
        Err(_) => {
            let kind = part.get_type().name()?;
            Ok(format!(
                "<unprintable {} object>",
                Brief(kind.to_string_lossy())
            ))
        }
    })
}

/// `refusal`, a refusal of `text`, raised as Python's `Refusal`.
pub(crate) fn refusal_error(text: &str, refusal: &RustRefusal, index: Option<usize>) -> PyErr {
    Refusal::new_err(refusal_parts(text, refusal, index))
}

/// The compile keywords every program type takes.
pub(crate) fn options(
    allow_regex: bool,
    root_presence: bool,
    missing_parent_false: bool,
    dotted_root_keys: bool,
    fallback: bool,
) -> Options {
    let mut options = Options::default();
    options.allow_regex = allow_regex;
    options.root_presence = root_presence;
    options.missing_parent_false = missing_parent_false;
    options.dotted_root_keys = dotted_root_keys;
    options.fallback = if fallback {
        Fallback::Cel
    } else {
        Fallback::Refuse
    };
    options
}

/// The keys a program reads a `Mapping` by, made for the first one. `None` where it reads the
/// whole record: it runs on cel, or was compiled with `whole_record`.
struct Lookup(Option<PyOnceLock<Keys>>);

impl Lookup {
    fn new(engine: Engine, whole_record: bool) -> Self {
        Self((engine == Engine::Lowered && !whole_record).then(PyOnceLock::new))
    }

    fn keys<'k>(&self, py: Python<'_>, reads: impl Iterator<Item = &'k [String]>) -> Option<&Keys> {
        let held = self.0.as_ref()?;
        Some(held.get_or_init(py, || Keys::of(py, reads)))
    }
}

/// `f` with the GIL released: always when `unbounded`, as a run on cel is, else once `len`
/// bytes repay it.
fn released<T: Send>(
    py: Python<'_>,
    unbounded: bool,
    len: usize,
    f: impl FnOnce() -> T + Send,
) -> T {
    if unbounded {
        detached(py, f)
    } else {
        detached_over(py, len, f)
    }
}

/// `"lowered"` or `"cel"`.
const fn engine_name(engine: Engine) -> &'static str {
    match engine {
        Engine::Lowered => "lowered",
        Engine::Cel => "cel",
        _ => "other",
    }
}

/// The field paths and calls in a CEL text.
#[pyclass(frozen, module = "grippo")]
struct Names {
    #[pyo3(get)]
    fields: Vec<String>,
    #[pyo3(get)]
    calls: Vec<Call>,
}

/// A function or method call in a CEL text.
#[pyclass(frozen, module = "grippo")]
#[derive(Clone)]
struct Call {
    #[pyo3(get)]
    name: String,
    /// The function the call resolves to, `optional.of` for `optional.of(1)`.
    #[pyo3(get)]
    function: String,
    /// `str` indices into the text, end exclusive.
    #[pyo3(get)]
    span: (usize, usize),
    #[pyo3(get)]
    method: bool,
}

/// The field paths `text` reads and the calls it makes. Text cel's lexer
/// rejects, which neither engine compiles, raises `Refusal`, its span in
/// `str` indices.
#[pyfunction]
fn names(py: Python<'_>, text: &str) -> PyResult<Names> {
    guarded(|| {
        let found = detached(py, || rust_names(text))
            .map_err(|refusal| refusal_error(text, &refusal, None))?;
        let spans = found.calls.iter().map(|call| &call.span);
        let index = Marks::new(
            text.as_bytes(),
            spans.flat_map(|span| [span.start, span.end]),
        );
        Ok(Names {
            fields: found.fields.iter().map(ToString::to_string).collect(),
            calls: found
                .calls
                .iter()
                .map(|call| Call {
                    name: call.name.to_owned(),
                    function: call.function.clone(),
                    span: index.span(&call.span),
                    method: call.method,
                })
                .collect(),
        })
    })
}

#[pymethods]
impl Program {
    /// The lowered `text`. `matches()` lowers only with `allow_regex`,
    /// `has(name)` on a bare name reads as root presence with
    /// `root_presence`, `missing_parent_false` reads `has(a.b)` as false when
    /// `a` is absent, and `dotted_root_keys` reads `a.b` as a root key `a.b`
    /// first, as cel does. `fallback` runs text outside the lowered subset on
    /// cel-rust instead of refusing it. Raises `Refusal` naming the first
    /// form it can't run.
    #[staticmethod]
    #[pyo3(signature = (text, *, allow_regex=false, root_presence=false, missing_parent_false=false, dotted_root_keys=false, fallback=false, whole_record=false))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn compile(
        py: Python<'_>,
        text: &str,
        allow_regex: bool,
        root_presence: bool,
        missing_parent_false: bool,
        dotted_root_keys: bool,
        fallback: bool,
        whole_record: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            let options = options(
                allow_regex,
                root_presence,
                missing_parent_false,
                dotted_root_keys,
                fallback,
            )
            .with_whole_record(whole_record);
            detached(py, || RustProgram::compile_with(text, &options))
                .map(|inner| Self {
                    keys: Lookup::new(inner.engine(), whole_record),
                    inner,
                })
                .map_err(|refusal| refusal_error(text, &refusal, None))
        })
    }

    /// The filter's `Outcome` on the record: JSON as `bytes` or `str`, or a
    /// parsed `Mapping`, whose named fields alone are looked up, as
    /// `PathSet.read_mapping` looks them up.
    fn eval(&self, record: &Bound<'_, PyAny>) -> PyResult<Outcome> {
        guarded(|| {
            let py = record.py();
            let unbounded = self.inner.engine() != Engine::Lowered;
            let json = |bytes: &[u8]| {
                Ok(released(py, unbounded, bytes.len(), || {
                    self.inner.eval(bytes)
                }))
            };
            let outcome = on_record(
                record,
                || self.keys.keys(py, self.inner.reads()),
                json,
                |mapping| Ok(self.inner.eval_record(mapping)),
            )?;
            Ok(outcome.into())
        })
    }

    /// `True` only when the filter holds on the record, as `eval` takes it. An
    /// error counts as false.
    fn matches(&self, record: &Bound<'_, PyAny>) -> PyResult<bool> {
        guarded(|| {
            let py = record.py();
            let unbounded = self.inner.engine() != Engine::Lowered;
            let json = |bytes: &[u8]| {
                Ok(released(py, unbounded, bytes.len(), || {
                    self.inner.matches(bytes)
                }))
            };
            on_record(
                record,
                || self.keys.keys(py, self.inner.reads()),
                json,
                |mapping| Ok(self.inner.matches_record(mapping)),
            )
        })
    }

    /// One line naming each check the filter runs, as
    /// `and(Eq(a, Str("x")), prefix(b, "y"))`, or `cel(...)` around the text
    /// cel runs.
    fn explain(&self) -> PyResult<String> {
        guarded(|| Ok(self.inner.to_string()))
    }

    /// `"lowered"` for grippo's own checks, `"cel"` for the fallback.
    #[getter]
    const fn engine(&self) -> &'static str {
        engine_name(self.inner.engine())
    }

    /// Each field path the expression reads, as its keys, once, in the order
    /// the text first reads it.
    fn reads(&self) -> Vec<Vec<String>> {
        self.inner.reads().map(<[String]>::to_vec).collect()
    }

    fn __repr__(&self) -> PyResult<String> {
        guarded(|| Ok(format!("Program({})", self.inner)))
    }
}

#[pymethods]
impl ValueProgram {
    /// The lowered `text`, with the keywords `Program.compile` takes.
    /// Lowered, `text` is a ternary over a filter, `+` over fields and
    /// literals, a field or a literal. `fallback` runs any other text on
    /// cel-rust. Raises `Refusal` naming the first form it can't run.
    #[staticmethod]
    #[pyo3(signature = (text, *, allow_regex=false, root_presence=false, missing_parent_false=false, dotted_root_keys=false, fallback=false, whole_record=false))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn compile(
        py: Python<'_>,
        text: &str,
        allow_regex: bool,
        root_presence: bool,
        missing_parent_false: bool,
        dotted_root_keys: bool,
        fallback: bool,
        whole_record: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            let options = options(
                allow_regex,
                root_presence,
                missing_parent_false,
                dotted_root_keys,
                fallback,
            )
            .with_whole_record(whole_record);
            detached(py, || RustValueProgram::compile_with(text, &options))
                .map(|inner| Self {
                    keys: Lookup::new(inner.engine(), whole_record),
                    inner,
                })
                .map_err(|refusal| refusal_error(text, &refusal, None))
        })
    }

    /// The expression's value on the record, JSON as `bytes` or `str` or a
    /// parsed `Mapping` as `Program.eval` takes it: `str`, `int`, `float`,
    /// `bool`, `None`, or a `list` or `dict` for an array or object.
    ///
    /// Raises `ValueError` with the name of the error cel would raise, the
    /// names `Outcome.error` gives, and `TypeError` for a record that is
    /// none of those.
    fn eval<'py>(&self, record: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| {
            let py = record.py();
            let unbounded = self.inner.engine() != Engine::Lowered;
            let json = |bytes: &[u8]| {
                evaluated(
                    py,
                    released(py, unbounded, bytes.len(), || self.inner.eval(bytes)),
                )
            };
            on_record(
                record,
                || self.keys.keys(py, self.inner.reads()),
                json,
                |mapping| evaluated(py, self.inner.eval_record(mapping)),
            )
        })
    }

    /// `"lowered"` for grippo's own checks, `"cel"` for the fallback.
    #[getter]
    const fn engine(&self) -> &'static str {
        engine_name(self.inner.engine())
    }

    /// Each field path the expression reads, as its keys, once, in the order
    /// the text first reads it.
    fn reads(&self) -> Vec<Vec<String>> {
        self.inner.reads().map(<[String]>::to_vec).collect()
    }

    fn __repr__(&self) -> String {
        format!("ValueProgram(engine={})", engine_name(self.inner.engine()))
    }
}

impl ProgramSet {
    /// Whether a filter runs on cel, whose work the record's length doesn't bound.
    fn unbounded(&self) -> bool {
        self.inner.engine() != Engine::Lowered
    }
}

#[pymethods]
impl ProgramSet {
    /// Each of `texts` lowered into one set, with the keywords
    /// `Program.compile` takes. A text that refuses is left out and listed
    /// by `refused()`. Raises `Refusal`, its `index` the text's place, for
    /// the text that needs a field path past the 64 one set holds.
    #[staticmethod]
    #[pyo3(signature = (texts, *, allow_regex=false, root_presence=false, missing_parent_false=false, dotted_root_keys=false, fallback=false, whole_record=false))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword argument a setting, as Python callers write them"
    )]
    fn compile(
        py: Python<'_>,
        texts: Vec<String>,
        allow_regex: bool,
        root_presence: bool,
        missing_parent_false: bool,
        dotted_root_keys: bool,
        fallback: bool,
        whole_record: bool,
    ) -> PyResult<Self> {
        guarded(|| {
            let options = options(
                allow_regex,
                root_presence,
                missing_parent_false,
                dotted_root_keys,
                fallback,
            )
            .with_whole_record(whole_record);
            let compiled = detached(py, || RustProgramSet::compile(&texts, &options));
            let inner = compiled.map_err(|error| {
                let text = texts.get(error.index).map_or("", String::as_str);
                refusal_error(text, &error.refusal, Some(error.index))
            })?;
            let refused = inner
                .refused()
                .iter()
                .map(|(at, refusal)| (*at, refusal_parts(&texts[*at], refusal, Some(*at))))
                .collect();
            Ok(Self {
                keys: Lookup::new(inner.engine(), whole_record),
                inner,
                refused,
            })
        })
    }

    /// `(index, Refusal)` for each text left out, by its place in the texts.
    fn refused<'py>(&self, py: Python<'py>) -> PyResult<Vec<(usize, Bound<'py, PyAny>)>> {
        guarded(|| {
            let class = py.get_type::<Refusal>();
            self.refused
                .iter()
                .map(|(at, parts)| Ok((*at, class.call1(parts.clone())?)))
                .collect()
        })
    }

    /// Each filter's `Outcome` on the record, by place, as `Program.eval`
    /// takes it. `None` stands for a refused filter, which the caller runs
    /// itself.
    fn outcomes<'py>(
        &self,
        py: Python<'py>,
        record: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<Option<Outcome>>> {
        guarded(|| {
            let json = |bytes: &[u8]| {
                let mut out = Vec::new();
                released(py, self.unbounded(), bytes.len(), || {
                    self.inner.outcomes(bytes, &mut out);
                });
                Ok(out)
            };
            let out = on_record(
                record,
                || self.keys.keys(py, self.inner.reads()),
                json,
                |mapping| {
                    let mut out = Vec::new();
                    self.inner.outcomes_record(mapping, &mut out);
                    Ok(out)
                },
            )?;
            Ok(out.into_iter().map(|o| o.map(Outcome::from)).collect())
        })
    }

    /// The place of the first filter true on the record, `None` when none is.
    /// A refused filter is never first.
    fn first(&self, record: &Bound<'_, PyAny>) -> PyResult<Option<usize>> {
        guarded(|| {
            let json = |bytes: &[u8]| {
                Ok(released(record.py(), self.unbounded(), bytes.len(), || {
                    self.inner.first(bytes)
                }))
            };
            on_record(
                record,
                || self.keys.keys(record.py(), self.inner.reads()),
                json,
                |mapping| Ok(self.inner.first_record(mapping)),
            )
        })
    }

    /// The place of every filter true on the record, in order, as
    /// `Program.eval` takes it. A refused filter is never listed.
    fn matching(&self, record: &Bound<'_, PyAny>) -> PyResult<Vec<usize>> {
        guarded(|| {
            let json = |bytes: &[u8]| {
                let mut out = Vec::new();
                released(record.py(), self.unbounded(), bytes.len(), || {
                    self.inner.matching(bytes, &mut out);
                });
                Ok(out)
            };
            on_record(
                record,
                || self.keys.keys(record.py(), self.inner.reads()),
                json,
                |mapping| {
                    let mut out = Vec::new();
                    self.inner.matching_record(mapping, &mut out);
                    Ok(out)
                },
            )
        })
    }
}

#[pymethods]
impl Outcome {
    /// The name of the error cel would raise, `None` for true or false.
    #[getter]
    const fn error(&self) -> Option<&'static str> {
        self.error
    }

    /// `True` only when the filter holds.
    const fn __bool__(&self) -> bool {
        self.holds
    }

    fn __repr__(&self) -> String {
        match self.error {
            Some(name) => format!("Outcome(error='{name}')"),
            None if self.holds => "Outcome(True)".to_owned(),
            None => "Outcome(False)".to_owned(),
        }
    }
}

/// An expression's value as Python has it, or `ValueError` with the name of its error.
fn evaluated<'py>(
    py: Python<'py>,
    value: Result<Value<'_>, EvalError>,
) -> PyResult<Bound<'py, PyAny>> {
    match value {
        Ok(value) => to_python(py, value),
        Err(kind) => Err(PyValueError::new_err(error_name(kind))),
    }
}

/// A value as Python has it: a uint past `i64` is still an `int`, a NaN or an
/// infinity a `float`, and an array or object is read from its JSON text by
/// [`PyJson`], the first of two equal keys kept. One nested past 128 levels,
/// `serde_json`'s recursion limit, is a `ValueError`.
fn to_python<'py>(py: Python<'py>, value: Value<'_>) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Str(s) => PyString::new(py, &s).into_any(),
        Value::Int(n) => n.into_pyobject(py)?.into_any(),
        Value::UInt(n) => n.into_pyobject(py)?.into_any(),
        Value::Float(n) => PyFloat::new(py, n).into_any(),
        Value::Bool(b) => PyBool::new(py, b).to_owned().into_any(),
        Value::Null => py.None().into_bound(py),
        Value::List(text) | Value::Map(text) => {
            json_value(py, serde_json::Deserializer::from_str(&text)).map_err(|e| {
                PyValueError::new_err(format!(
                    "an array or object that isn't JSON or nests past 128 levels: {e}"
                ))
            })?
        }
        other => {
            return Err(PyValueError::new_err(format!(
                "a value of a kind this binding can't convert: {other:?}"
            )));
        }
    })
}

/// The one JSON value `json` holds, as [`PyJson`] reads it.
pub fn json_value<'de, 'py>(
    py: Python<'py>,
    mut json: serde_json::Deserializer<impl serde_json::de::Read<'de>>,
) -> serde_json::Result<Bound<'py, PyAny>> {
    let value = PyJson(py).deserialize(&mut json)?;
    json.end().map(|()| value)
}

/// JSON read into Python objects as grippo reads a record: the first of two
/// equal keys kept, and a number an int when it fits 64 bits, else a float.
struct PyJson<'py>(Python<'py>);

impl<'de, 'py> DeserializeSeed<'de> for PyJson<'py> {
    type Value = Bound<'py, PyAny>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de, 'py> Visitor<'de> for PyJson<'py> {
    type Value = Bound<'py, PyAny>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(PyBool::new(self.0, v).to_owned().into_any())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(v.into_pyobject(self.0).map_err(E::custom)?.into_any())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(v.into_pyobject(self.0).map_err(E::custom)?.into_any())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(PyFloat::new(self.0, v).into_any())
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(PyString::new(self.0, v).into_any())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(self.0.None().into_bound(self.0))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let list = PyList::empty(self.0);
        while let Some(item) = seq.next_element_seed(PyJson(self.0))? {
            list.append(item).map_err(de::Error::custom)?;
        }
        Ok(list.into_any())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let dict = PyDict::new(self.0);
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(PyJson(self.0))?;
            // One key object, so it is hashed once.
            let key = PyString::new(self.0, &key);
            if !dict.contains(&key).map_err(de::Error::custom)? {
                dict.set_item(key, value).map_err(de::Error::custom)?;
            }
        }
        Ok(dict.into_any())
    }
}

/// The record's bytes: `bytes` as given, a `str` as UTF-8.
pub fn json_bytes<'a>(record: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    text(record)?.ok_or_else(|| wrong_type(record, "a record is bytes or str"))
}

/// What `json` gives on a record's bytes as [`json_bytes`] reads them, or `mapping` on a
/// `Mapping` read by `keys`. With no `keys`, `json` gets it as [`mapping_json`] writes it.
fn on_record<'k, 'py, T>(
    record: &Bound<'py, PyAny>,
    keys: impl FnOnce() -> Option<&'k Keys>,
    json: impl FnOnce(&[u8]) -> PyResult<T>,
    mapping: impl FnOnce(InPlace<'_, 'py>) -> PyResult<T>,
) -> PyResult<T> {
    if !record.is_exact_instance_of::<PyDict>() {
        if let Some(bytes) = text(record)? {
            return json(&bytes);
        }
        if !is_mapping(record) {
            return Err(wrong_type(record, "a record is bytes or str, or a Mapping"));
        }
    }
    match keys() {
        Some(keys) => in_place(record, keys, mapping),
        None => json(&mapping_json(record)?),
    }
}

/// Each error a filter can give, by the name Python sees, in the order the docs list them.
const ERROR_NAMES: [(EvalError, &str); 11] = [
    (EvalError::MissingRoot, "missing_root"),
    (EvalError::MissingField, "missing_field"),
    (EvalError::TypeMismatch, "type_mismatch"),
    (EvalError::Malformed, "malformed"),
    (EvalError::Overflow, "overflow"),
    (EvalError::Conversion, "conversion"),
    (EvalError::OutOfRange, "out_of_range"),
    (EvalError::DuplicateKey, "duplicate_key"),
    (EvalError::Undeclared, "undeclared"),
    (EvalError::Function, "function"),
    (EvalError::Other, "other"),
];

/// The name Python sees for an error cel would raise, `other` for one grippo adds later.
fn error_name(kind: EvalError) -> &'static str {
    ERROR_NAMES
        .iter()
        .find(|(each, _)| *each == kind)
        .map_or("other", |&(_, name)| name)
}

/// The `str` indices of a byte range of `text`, widened to character edges.
fn char_span(text: &str, bytes: &std::ops::Range<usize>) -> (usize, usize) {
    Marks::new(text.as_bytes(), [bytes.start, bytes.end]).span(bytes)
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Program>() <= 16);
const _: () = assert!(std::mem::align_of::<ValueProgram>() <= 16);
const _: () = assert!(std::mem::align_of::<ProgramSet>() <= 16);
const _: () = assert!(std::mem::align_of::<Outcome>() <= 16);
const _: () = assert!(std::mem::align_of::<Names>() <= 16);
const _: () = assert!(std::mem::align_of::<Call>() <= 16);
