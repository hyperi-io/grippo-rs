// Project:   grippo
// File:      grippo-py/src/formats.rs
// Purpose:   ParsePlan, Formats and the stock format parsers, read through grippo's parser registry
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `ParsePlan` runs a chain such as `syslog > cef` over one record. `Formats`
//! names the parsers a plan can resolve, `FormatParser` is one of them on its
//! own, and `CsvReader` and `PrometheusReader` hold the state one stream needs.

use std::borrow::Cow;
use std::cell::RefCell;
use std::ops::Range;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};

use grippo::format::prometheus::{PrometheusLine, PrometheusReader as RustPrometheus};
use grippo::format::w3c::{W3c, W3cConfig, W3cLine};
use grippo::format::{
    Factory, Formats as RustFormats, access, csv, http, kv, missing_feature, msgpack, syslog, toml,
    yaml,
};
use grippo::number::Number;
use grippo::parse::{
    ChainError as RustChainError, DECODE_MAX_BYTES, FallbackConfig, FieldSink, FieldValue, Fields,
    Hint, ParseConfig, ParseError, ParseOutcome, ParsePlan as RustPlan, ParseStatus, Parsed,
    Parser, PlanError as RustPlanError, Resolve, ResolveError as RustResolveError, Settings, Trace,
    TraceEvent, TraceFailure, TraceInput, TraceStep as RustStep,
    valid_parser_name as rust_valid_parser_name,
};
use grippo::strmatch::Signature;
use grippo::{Classify, ErrorClass, Tier};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::pyclass::{PyTraverseError, PyVisit};
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyFloat,
    PyInt, PyList, PyListMethods, PyModule, PyModuleMethods, PyString, PyTuple, PyType,
};
use pyo3::{
    Bound, IntoPyObject, Py, PyAny, PyErr, PyResult, Python, intern, pyclass, pyfunction,
    pymethods, wrap_pyfunction,
};
use serde_json::Value;

use crate::arguments::{
    READINGS, Row, as_kind, class, each, named, text, whole_number, wrong_type,
};
use crate::buffers::{give_back, take_buffers};
use crate::errors::{classed, guarded, set_class};
use crate::expr::json_value;
use crate::fields::readable;
use crate::framing::{FrameState, framed, frames_or_error, instant, released};
use crate::gil::{Serial, detached, detached_over};
use crate::indices::Marks;
use crate::mapping::{mapping_json, own_text};
use crate::signature::literals;
use crate::walk::{Numbered, to_python};

pyo3::import_exception!(grippo._formats, PlanError);
pyo3::import_exception!(grippo._formats, ChainError);
pyo3::import_exception!(grippo._formats, ResolveError);

/// Add the format classes and functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Formats>()?;
    m.add_class::<ParsePlan>()?;
    m.add_class::<ParseResult>()?;
    m.add_class::<FormatParser>()?;
    m.add_class::<CsvReader>()?;
    m.add_class::<PrometheusReader>()?;
    m.add_class::<W3cReader>()?;
    m.add("DECODE_MAX_BYTES", DECODE_MAX_BYTES)?;
    m.add(
        "SYSLOG_FACILITIES",
        PyTuple::new(m.py(), syslog::FACILITIES)?,
    )?;
    m.add(
        "SYSLOG_SEVERITIES",
        PyTuple::new(m.py(), syslog::SEVERITIES)?,
    )?;
    m.add("SYSLOG_MAX_PRI", syslog::MAX_PRI)?;
    m.add_function(wrap_pyfunction!(py_missing_feature, m)?)?;
    m.add_function(wrap_pyfunction!(py_valid_parser_name, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_facility_name, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_severity_name, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_severity_word, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_facility_code, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_severity_code, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_split_pri, m)?)?;
    m.add_function(wrap_pyfunction!(syslog_join_pri, m)?)?;
    m.add_function(wrap_pyfunction!(access_nginx, m)?)?;
    m.add_function(wrap_pyfunction!(access_apache, m)?)?;
    m.add_function(wrap_pyfunction!(format_parser, m)?)?;
    m.add_function(wrap_pyfunction!(http_body_format, m)?)?;
    m.add_function(wrap_pyfunction!(kv_pairs, m)?)?;
    m.add_function(wrap_pyfunction!(msgpack_looks_like, m)?)?;
    Ok(())
}

/// The field lists a parser keeps a ready-made dict for. A CSV stream with no header names its
/// columns by count, so its field lists differ by length and one record in a dozen has a new one.
const LAYOUTS: usize = 16;

type Layouts = crate::layout::Layouts<LAYOUTS>;

/// The stock registry, built once: a plan built with no `formats` shares it.
static STOCK: LazyLock<Registry> = LazyLock::new(|| Registry {
    formats: stock_formats(),
    calls: Calls::default(),
});

/// grippo's stock parsers, and the yaml, toml and msgpack ones its registry leaves to the caller.
fn stock_formats() -> RustFormats {
    let mut formats = RustFormats::stock();
    let extra: [Arc<dyn Parser>; 3] = [
        Arc::new(yaml::Yaml::new()),
        Arc::new(toml::Toml::new()),
        Arc::new(msgpack::Msgpack::new()),
    ];
    for parser in extra {
        // A name the registry already holds keeps its own parser.
        formats.register(parser).ok();
    }
    formats
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A plan error as the exception that carries what it names.
fn plan_error(error: RustPlanError) -> PyErr {
    match error {
        RustPlanError::Chain(chain) => chain_error(&chain),
        RustPlanError::Resolve(resolve) => resolve_error(&resolve),
        other => classed(PlanError::new_err(other.to_string()), &other),
    }
}

fn chain_error(chain: &RustChainError) -> PyErr {
    classed(
        ChainError::new_err((chain.to_string(), chain.offset)),
        chain,
    )
}

/// A registry error as `ResolveError(message, name, kind)`.
fn resolve_error(error: &RustResolveError) -> PyErr {
    let (kind, name) = match error {
        RustResolveError::Unknown(name) => ("unknown", name.as_str()),
        RustResolveError::NotRegistered(name) => ("not_registered", name.as_str()),
        RustResolveError::FeatureOff { name, .. } => ("feature_off", name.as_str()),
        RustResolveError::BadName(name) => ("bad_name", name.as_str()),
        RustResolveError::DottedInstance(name) => ("dotted_instance", name.as_str()),
        RustResolveError::Undetectable(name) => ("undetectable", name.as_str()),
        RustResolveError::Settings { name, .. } => ("settings", name.as_str()),
        _ => ("other", ""),
    };
    classed(
        ResolveError::new_err((error.to_string(), name.to_owned(), kind)),
        error,
    )
}

/// The three parts of a parse error: its kind, the byte offset into the
/// failing parser's own input where it has one, and the reason.
fn error_parts(error: &ParseError) -> (&'static str, Option<usize>, String) {
    match error {
        ParseError::Malformed { offset, reason } => {
            ("malformed", Some(*offset), (*reason).to_owned())
        }
        ParseError::Incomplete { len } => (
            "incomplete",
            Some(*len),
            "the record ends before it closes".to_owned(),
        ),
        ParseError::Limit { what } => ("limit", None, (*what).to_owned()),
        ParseError::Frame(_) => ("frame", None, error.to_string()),
        _ => ("other", None, error.to_string()),
    }
}

/// A Python `ParseError` object for the parts, to hold or to raise, classed as `source` is.
fn parse_error_from<'py>(
    py: Python<'py>,
    (kind, offset, reason): (&str, Option<usize>, String),
    source: &dyn Classify,
) -> PyResult<Bound<'py, PyAny>> {
    static PARSE_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    let class = class(&PARSE_ERROR, py, "grippo._formats", "ParseError")?;
    let error = class.call1((kind, offset, reason))?;
    set_class(&error, source)?;
    Ok(error)
}

fn parse_error_object<'py>(py: Python<'py>, error: &ParseError) -> PyResult<Bound<'py, PyAny>> {
    parse_error_from(py, error_parts(error), error)
}

/// `error` as the exception to raise.
fn raised(py: Python<'_>, error: &ParseError) -> PyErr {
    match parse_error_object(py, error) {
        Ok(object) => PyErr::from_value(object),
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------
// Input and values
// ---------------------------------------------------------------------------

/// A record: `bytes` as given, or a `str` as UTF-8.
enum Input<'a> {
    Bytes(&'a [u8]),
    Text(Cow<'a, str>),
}

impl<'a> Input<'a> {
    fn of(data: &'a Bound<'_, PyAny>) -> PyResult<Self> {
        if let Some(bytes) = as_kind::<PyBytes>(data) {
            return Ok(Self::Bytes(bytes.as_bytes()));
        }
        if let Ok(text) = data.cast::<PyString>() {
            return Ok(Self::Text(readable(text)?));
        }
        Err(wrong_type(data, "a record is bytes or str"))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Text(text) => text.as_bytes(),
        }
    }

    /// The indices of `bytes` in the record, each end inside a character rounded down.
    fn indices(&self, bytes: &Range<usize>) -> (usize, usize) {
        let Self::Text(text) = self else {
            return (bytes.start, bytes.end);
        };
        if text.is_ascii() {
            return (bytes.start, bytes.end);
        }
        let index = Marks::new(text.as_bytes(), [bytes.start, bytes.end]);
        (index.down(bytes.start), index.down(bytes.end))
    }
}

/// The buffers opened over the input.
fn open<'a>(input: &'a Input<'_>) -> Fields<'a> {
    match input {
        Input::Bytes(bytes) => take_buffers().open(bytes),
        Input::Text(text) => take_buffers().open_str(text),
    }
}

/// Field `i` as the Python value its hint names. A number that doesn't fit
/// its kind, text that isn't UTF-8 and a bool or JSON value that doesn't read
/// stay as written, so nothing is lost.
pub fn value<'py>(py: Python<'py>, fields: &Fields<'_>, i: usize) -> PyResult<Bound<'py, PyAny>> {
    let Some(field) = fields.value_at(i) else {
        return Ok(py.None().into_bound(py));
    };
    let bytes: &[u8] = &field.bytes;
    match field.hint {
        Hint::Int | Hint::Float => {
            match field.number() {
                Some(Number::Int(n)) => return Ok(n.into_pyobject(py)?.into_any()),
                Some(Number::UInt(n)) => return Ok(n.into_pyobject(py)?.into_any()),
                Some(Number::Float(n)) => return Ok(PyFloat::new(py, n).into_any()),
                _ => {}
            }
            if field.hint == Hint::Int
                && let Some(big) = whole_number(py, bytes)
            {
                return Ok(big);
            }
        }
        Hint::Bool => match bytes {
            b"true" => return Ok(PyBool::new(py, true).to_owned().into_any()),
            b"false" => return Ok(PyBool::new(py, false).to_owned().into_any()),
            _ => {}
        },
        Hint::Json => {
            if let Ok(json) = json_value(py, serde_json::Deserializer::from_slice(bytes)) {
                return Ok(json);
            }
        }
        _ => {}
    }
    Ok(match std::str::from_utf8(bytes) {
        Ok(text) => PyString::new(py, text).into_any(),
        Err(_) => PyBytes::new(py, bytes).into_any(),
    })
}

/// A record's fields as a dict, the first of a repeated name kept, and the
/// whole list in write order when a name repeats. `layouts` is the owner's
/// kept field lists, which build a dict that has one of them from a template.
fn field_rows<'py>(
    py: Python<'py>,
    fields: &Fields<'_>,
    layouts: &Layouts,
) -> PyResult<(Bound<'py, PyDict>, Option<Bound<'py, PyList>>)> {
    if let Some(dict) = layouts.dict_of(py, fields, |i| value(py, fields, i).map(Some))? {
        return Ok((dict, None));
    }
    let dict = PyDict::new(py);
    let mut repeats = false;
    for i in 0..fields.len() {
        let Some(name) = fields.name_at(i) else {
            continue;
        };
        // One key object, so the name is built and hashed once.
        let key = PyString::new(py, name);
        if dict.contains(&key)? {
            repeats = true;
        } else {
            dict.set_item(&key, value(py, fields, i)?)?;
        }
    }
    if !repeats {
        return Ok((dict, None));
    }
    let list = PyList::empty(py);
    for i in 0..fields.len() {
        let Some(name) = fields.name_at(i) else {
            continue;
        };
        list.append(PyTuple::new(
            py,
            [PyString::new(py, name).into_any(), value(py, fields, i)?],
        )?)?;
    }
    Ok((dict, Some(list)))
}

// ---------------------------------------------------------------------------
// ParseResult
// ---------------------------------------------------------------------------

/// What one record parsed to.
#[pyclass(frozen, module = "grippo")]
struct ParseResult {
    status: &'static str,
    fields: Py<PyDict>,
    items: Option<Py<PyList>>,
    error: Option<Py<PyAny>>,
    layers: usize,
    rest: Option<(usize, usize)>,
    format: Option<&'static str>,
    instance: Option<String>,
}

#[pymethods]
impl ParseResult {
    /// Shows the garbage collector a result put in its own fields.
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.fields)?;
        visit.call(&self.items)?;
        visit.call(&self.error)
    }

    /// How the parse ended: `parsed`, `fallback`, `depth_limit`, `truncated` or `rejected`.
    #[getter]
    const fn status(&self) -> &'static str {
        self.status
    }

    /// Every field by its full name, the first value of a name written twice.
    #[getter]
    fn fields<'py>(&self, py: Python<'py>) -> Bound<'py, PyDict> {
        self.fields.bind(py).clone()
    }

    /// The parser error behind the status, or `None`.
    #[getter]
    fn error<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyAny>> {
        self.error.as_ref().map(|e| e.bind(py).clone())
    }

    /// How many parsers took an input and kept their fields.
    #[getter]
    const fn layers(&self) -> usize {
        self.layers
    }

    /// `(start, end)` in the record of the input left unparsed, or `None`.
    #[getter]
    const fn rest(&self) -> Option<(usize, usize)> {
        self.rest
    }

    /// The stock name of the parser that took the record, or `None`.
    #[getter]
    const fn format(&self) -> Option<&'static str> {
        self.format
    }

    /// The name that parser was configured under in the plan, or `None`.
    #[getter]
    fn instance(&self) -> Option<&str> {
        self.instance.as_deref()
    }

    /// `True` when no parser took the record and it was left as written.
    #[getter]
    fn missed(&self) -> bool {
        self.status == "fallback" && self.layers == 0
    }

    /// Every field in write order, a repeated name once for each value.
    fn items<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        match &self.items {
            Some(list) => PyList::new(py, list.bind(py).iter()),
            None => Ok(self.fields.bind(py).items()),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        format!(
            "ParseResult(status={:?}, fields={}, layers={})",
            self.status,
            self.fields.bind(py).len(),
            self.layers
        )
    }
}

const fn status_name(status: ParseStatus) -> &'static str {
    match status {
        ParseStatus::Parsed => "parsed",
        ParseStatus::Fallback => "fallback",
        ParseStatus::DepthLimit => "depth_limit",
        ParseStatus::Truncated => "truncated",
        ParseStatus::Rejected => "rejected",
        _ => "other",
    }
}

fn result_of(
    py: Python<'_>,
    input: &Input<'_>,
    fields: &Fields<'_>,
    outcome: &ParseOutcome,
    plan: &ParsePlan,
) -> PyResult<ParseResult> {
    let (dict, items) = field_rows(py, fields, &plan.layouts)?;
    let error = outcome
        .error()
        .map(|e| parse_error_object(py, e).map(Bound::unbind))
        .transpose()?;
    Ok(ParseResult {
        status: status_name(outcome.status()),
        fields: dict.unbind(),
        items: items.map(Bound::unbind),
        error,
        layers: outcome.layers(),
        rest: outcome.rest().map(|range| input.indices(&range)),
        format: outcome.format(),
        instance: outcome.instance(&plan.plan).map(str::to_owned),
    })
}

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

/// A registered parser or factory, whose callable only this shows to the garbage collector.
///
/// Several objects can share one parser, and each would show the callable's one reference again.
/// So each holds one of these for every callable it can run, and shows that.
#[pyclass(frozen, module = "grippo")]
pub struct Registered(Arc<PyParser>);

#[pymethods]
impl Registered {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.0.call)
    }
}

/// The callables an object can run.
pub type Calls = Box<[Py<Registered>]>;

thread_local! {
    /// The callables behind the parsers this thread's innermost [`calls_of`] has resolved.
    static USED: RefCell<Vec<Py<Registered>>> = const { RefCell::new(Vec::new()) };
}

fn mark_used(call: &Py<Registered>, py: Python<'_>) {
    USED.with_borrow_mut(|used| used.push(call.clone_ref(py)));
}

/// What `run` returns, and the callables behind the parsers it resolved.
fn calls_of<T>(run: impl FnOnce() -> T) -> (T, Calls) {
    let outer = USED.take();
    let out = run();
    (out, USED.replace(outer).into())
}

/// The formats, and every callable in them.
pub struct Registry {
    formats: RustFormats,
    calls: Calls,
}

impl Registry {
    fn mark_used(&self, parser: &Arc<dyn Parser>) {
        let parser = Arc::as_ptr(parser);
        let is_it = |call: &&Py<Registered>| std::ptr::addr_eq(Arc::as_ptr(&call.get().0), parser);
        if let Some(call) = self.calls.iter().find(is_it) {
            Python::attach(|py| mark_used(call, py));
        }
    }
}

impl Resolve for Registry {
    fn resolve(
        &self,
        name: &str,
        settings: Option<&Value>,
    ) -> Result<Arc<dyn Parser>, RustResolveError> {
        let parser = self.formats.resolve(name, settings)?;
        self.mark_used(&parser);
        Ok(parser)
    }

    fn candidates(&self) -> Vec<Arc<dyn Parser>> {
        let all = self.formats.candidates();
        let used = all.iter().filter(|parser| parser.detectable());
        used.for_each(|parser| self.mark_used(parser));
        all
    }
}

/// The parsers a plan resolves a chain's names to.
#[pyclass(frozen, module = "grippo")]
pub struct Formats {
    /// Replaced whole by each change, so no lock is held while Python runs.
    inner: Mutex<Arc<Registry>>,
}

impl Formats {
    fn of(formats: RustFormats) -> Self {
        let calls = Calls::default();
        let inner = Mutex::new(Arc::new(Registry { formats, calls }));
        Self { inner }
    }

    /// The formats, locked by a thread attached to Python that runs none until it lets go. A
    /// collection stops every such thread first, so the formats stay as they are throughout it.
    fn lock(&self) -> MutexGuard<'_, Arc<Registry>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The formats as they are now.
    fn now(&self, _attached: Python<'_>) -> Arc<Registry> {
        Arc::clone(&self.lock())
    }

    /// Makes `change` to what `name` holds on a copy, and again on a newer one where the formats
    /// changed meanwhile.
    fn change(
        &self,
        py: Python<'_>,
        name: &str,
        change: impl Fn(&mut RustFormats) -> Result<(), RustResolveError>,
    ) -> PyResult<()> {
        loop {
            let before = self.now(py);
            let mut formats = before.formats.clone();
            let (changed, new) = calls_of(|| change(&mut formats));
            changed.map_err(|e| resolve_error(&e))?;
            let kept = before.calls.iter().filter(|call| call.get().0.name != name);
            let calls = kept.map(|call| call.clone_ref(py)).chain(new).collect();
            let after = Arc::new(Registry { formats, calls });
            // A parser the change drops can run Python. `before` holds it until the lock is let go.
            let mut held = self.lock();
            if Arc::ptr_eq(&held, &before) {
                *held = after;
                return Ok(());
            }
        }
    }
}

/// `run` over `formats` as they are now, or over the stock registry for `None`, and the callables
/// behind the parsers it resolved. What keeps the parsers keeps those, and traverses them.
pub fn with_formats<T>(
    formats: Option<&Bound<'_, Formats>>,
    run: impl FnOnce(&Registry) -> T,
) -> (T, Calls) {
    calls_of(|| match formats {
        Some(formats) => run(&formats.get().now(formats.py())),
        None => run(&STOCK),
    })
}

#[pymethods]
impl Formats {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        self.lock().calls.iter().try_for_each(|c| visit.call(c))
    }

    /// Every parser this build has, `auto` choosing from them in grippo's order.
    #[staticmethod]
    fn stock() -> Self {
        Self::of(stock_formats())
    }

    /// No parsers.
    #[staticmethod]
    fn empty() -> Self {
        Self::of(RustFormats::empty())
    }

    /// Every format name held, sorted.
    fn formats(&self, py: Python<'_>) -> Vec<String> {
        let held = self.now(py);
        let names = held.formats.formats().into_iter();
        names.map(str::to_owned).collect()
    }

    /// The parser named `name`, built with `settings` when it takes any.
    #[pyo3(signature = (name, settings=None))]
    fn parser(
        slf: &Bound<'_, Self>,
        name: &str,
        settings: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<FormatParser> {
        format_parser(name, settings, Some(slf))
    }

    /// Add a parser written in Python under `name`, replacing what the name held.
    ///
    /// `parse` takes the record as `bytes` and returns a mapping of field name
    /// to `str`, `bytes`, `int`, `float`, `bool`, `list` or `dict`, or `None`
    /// where the record isn't its format. A `None` value writes no field, and
    /// an exception becomes a `ParseError` of kind `other`. `detect` lists
    /// the literals a record starts with: a record that opens with none is
    /// skipped without calling `parse`, and `auto` picks the parser by them.
    /// With none the parser runs only where a chain names it.
    ///
    /// Every call takes the GIL, so a chain that runs it is as slow as the
    /// callable and runs one record at a time. That cost is the caller's choice.
    ///
    /// Raises `ResolveError` for a bad name, or one `auto` detects that the
    /// parser can't replace, and `TypeError` for a `parse` that isn't callable.
    #[pyo3(signature = (name, parse, *, detect=None))]
    fn register(
        &self,
        name: &str,
        parse: &Bound<'_, PyAny>,
        detect: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        guarded(|| {
            let py = parse.py();
            let signature = Signature::builder().anchored(literals(detect)?).build();
            let signature = signature.map_err(|e| PyValueError::new_err(e.to_string()))?;
            let parser = Arc::new(PyParser::new(name, callable(parse)?, signature));
            let call = Py::new(py, Registered(Arc::clone(&parser)))?;
            self.change(py, name, |formats| {
                mark_used(&call, py);
                formats.register(Arc::<PyParser>::clone(&parser))
            })
        })
    }

    /// Build every parser of `format` with `factory`, replacing what it held.
    ///
    /// `factory` takes the settings as a `dict`, or `None` for a name with no
    /// settings, and returns a callable as `register` takes. Every call of the
    /// parsers it builds takes the GIL.
    fn register_factory(&self, format: &str, factory: &Bound<'_, PyAny>) -> PyResult<()> {
        guarded(|| {
            let py = factory.py();
            let none = Signature::builder().build();
            let none = none.map_err(|e| PyValueError::new_err(e.to_string()))?;
            let factory = Arc::new(PyParser::new(format, callable(factory)?, none.clone()));
            let call = Py::new(py, Registered(Arc::clone(&factory)))?;
            // Held until this call ends, so a second change takes the parser the first one built.
            let first: Arc<OnceLock<Py<Registered>>> = Arc::default();
            let (built, of) = (Arc::downgrade(&first), format.to_owned());
            let build: Factory = Arc::new(move |name, settings| {
                let first = built.upgrade();
                let first = first.filter(|_| settings.is_none() && *name == *of);
                Python::attach(|py| -> Result<Arc<dyn Parser>, _> {
                    if let Some(made) = first.as_ref().and_then(|first| first.get()) {
                        mark_used(made, py);
                        return Ok(Arc::<PyParser>::clone(&made.get().0));
                    }
                    let reason = |why: String| RustResolveError::Settings {
                        name: name.to_owned(),
                        reason: why,
                    };
                    let given = match settings {
                        Some(value) => to_python(py, value.clone(), &Numbered::default())
                            .map_err(|e| reason(e.to_string()))?,
                        None => py.None().into_bound(py),
                    };
                    let made = factory
                        .call
                        .bind(py)
                        .call1((given,))
                        .map_err(|e| reason(e.to_string()))?;
                    if !made.is_callable() {
                        return Err(reason(
                            "the factory returned a value that isn't callable".to_owned(),
                        ));
                    }
                    let parser = Arc::new(PyParser::new(name, made.unbind(), none.clone()));
                    let made = Py::new(py, Registered(Arc::clone(&parser)));
                    let made = made.map_err(|e| reason(e.to_string()))?;
                    mark_used(&made, py);
                    if let Some(first) = first {
                        let _ = first.set(made);
                    }
                    Ok(parser)
                })
            });
            self.change(py, format, |formats| {
                mark_used(&call, py);
                formats.register_factory(format, Arc::clone(&build))
            })
        })
    }

    fn __contains__(&self, py: Python<'_>, name: &str) -> bool {
        self.now(py).formats.formats().contains(&name)
    }

    fn __len__(&self, py: Python<'_>) -> usize {
        self.now(py).formats.formats().len()
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        format!("Formats({} formats)", self.__len__(py))
    }
}

fn callable(object: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if object.is_callable() {
        Ok(object.clone().unbind())
    } else {
        Err(PyTypeError::new_err("a parser is a callable"))
    }
}

/// A parser written in Python: each call takes the GIL.
struct PyParser {
    name: String,
    call: Py<PyAny>,
    signature: Signature,
}

impl PyParser {
    fn new(name: &str, call: Py<PyAny>, signature: Signature) -> Self {
        Self {
            name: name.to_owned(),
            call,
            signature,
        }
    }
}

/// A Python value as the bytes and hint a field holds, or `None` for none.
pub fn field_value(value: &Bound<'_, PyAny>) -> PyResult<Option<(Vec<u8>, Hint)>> {
    if value.is_none() {
        return Ok(None);
    }
    if let Some(flag) = as_kind::<PyBool>(value) {
        let text = if flag.is_true() { "true" } else { "false" };
        return Ok(Some((text.as_bytes().to_vec(), Hint::Bool)));
    }
    if let Some(number) = own_text(value)? {
        let int = value.is_instance_of::<PyInt>();
        let hint = if int { Hint::Int } else { Hint::Float };
        return Ok(Some((number.into_bytes(), hint)));
    }
    if let Some(text) = text(value)? {
        return Ok(Some((text.into_owned(), Hint::Text)));
    }
    let json = value
        .py()
        .import("json")?
        .call_method1(intern!(value.py(), "dumps"), (value,))?
        .to_string();
    Ok(Some((json.into_bytes(), Hint::Json)))
}

impl Parser for PyParser {
    fn name(&self) -> &str {
        &self.name
    }

    fn tier(&self) -> Tier {
        Tier::Regex
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        Python::attach(|py| {
            let failed = |e: PyErr| ParseError::Other {
                class: ErrorClass::Malformed,
                source: Box::new(e),
            };
            let got = self
                .call
                .bind(py)
                .call1((PyBytes::new(py, input),))
                .map_err(failed)?;
            if got.is_none() {
                return Ok(Parsed::NoMatch);
            }
            let mark = out.mark();
            let written = (|| -> PyResult<()> {
                // A dict's own list, as another thread may change one the parser kept.
                let items = match got.cast_exact::<PyDict>() {
                    Ok(dict) => dict.items().into_any(),
                    Err(_) => got.call_method0(intern!(py, "items"))?,
                };
                for pair in items.try_iter()? {
                    let (key, value) = pair?.extract::<(String, Bound<'_, PyAny>)>()?;
                    if let Some((bytes, hint)) = field_value(&value)? {
                        out.field(&key, FieldValue::owned(bytes, hint));
                    }
                }
                Ok(())
            })();
            written.map_err(|e| {
                out.rollback(mark);
                failed(e)
            })?;
            Ok(Parsed::Done)
        })
    }
}

/// The feature a build left out that `name` needs, or `None`.
#[pyfunction]
#[pyo3(name = "missing_feature")]
fn py_missing_feature(name: &str) -> Option<&'static str> {
    missing_feature(name)
}

/// `True` for `format` or `format:instance`, in lower case.
#[pyfunction]
#[pyo3(name = "valid_parser_name")]
fn py_valid_parser_name(name: &str) -> bool {
    rust_valid_parser_name(name)
}

/// A JSON value from a Python `Mapping`.
fn json_object(mapping: &Bound<'_, PyAny>) -> PyResult<Value> {
    let bytes = mapping_json(mapping)?;
    serde_json::from_slice(&bytes).map_err(|e| PyValueError::new_err(e.to_string()))
}

// ---------------------------------------------------------------------------
// ParsePlan
// ---------------------------------------------------------------------------

/// A chain of parsers compiled once, such as `syslog > cef > field("msg"):xml`.
#[pyclass(frozen, module = "grippo")]
struct ParsePlan {
    // The plan holds 32-byte aligned scanners, past the 16 bytes Python gives an object.
    plan: Box<RustPlan>,
    calls: Calls,
    layouts: Layouts,
}

/// One record's parse: the fields it wrote and how it ended.
struct Parse<'a> {
    fields: Fields<'a>,
    outcome: ParseOutcome,
    trace: Option<Trace>,
}

fn run<'a>(plan: &RustPlan, input: &'a Input<'_>, traced: bool) -> Parse<'a> {
    let bytes = input.bytes();
    let mut fields = open(input);
    if traced {
        let mut trace = Trace::new();
        let outcome = plan.parse_traced(bytes, &mut fields, &mut trace);
        Parse {
            fields,
            outcome,
            trace: Some(trace),
        }
    } else {
        let outcome = plan.parse(bytes, &mut fields);
        Parse {
            fields,
            outcome,
            trace: None,
        }
    }
}

fn step_row<'py>(py: Python<'py>, step: &RustStep) -> PyResult<Bound<'py, PyAny>> {
    let (input, field) = match &step.input {
        TraceInput::Record => ("record", None),
        TraceInput::Body => ("body", None),
        TraceInput::Field(name) => ("field", Some(name.as_str())),
        _ => ("other", None),
    };
    let event = match step.event {
        TraceEvent::Parsed => "parsed",
        TraceEvent::FallbackParsed => "fallback_parsed",
        TraceEvent::Error(_) => "error",
        TraceEvent::Unparsed => "unparsed",
        TraceEvent::Rejected => "rejected",
        TraceEvent::NoBody => "no_body",
        TraceEvent::NoField => "no_field",
        TraceEvent::Truncated => "truncated",
        TraceEvent::DepthLimit => "depth_limit",
        TraceEvent::DetectionDropped => "detection_dropped",
        _ => "other",
    };
    let error = match step.event {
        TraceEvent::Error(failure) => {
            let parts = match failure {
                TraceFailure::Malformed { offset, reason } => {
                    error_parts(&ParseError::Malformed { offset, reason })
                }
                TraceFailure::Incomplete { len } => error_parts(&ParseError::Incomplete { len }),
                TraceFailure::Limit { what } => error_parts(&ParseError::Limit { what }),
                other => ("other", None, format!("{other:?}")),
            };
            Some(parse_error_from(py, parts, &failure)?)
        }
        _ => None,
    };
    static TRACE_STEP: Row = Row::new("grippo._formats", "TraceStep");
    let fields = (
        step.hop,
        step.parent,
        input,
        field,
        step.parser.as_deref(),
        event,
        error,
        step.kept,
    );
    TRACE_STEP.of(py, fields)
}

#[pymethods]
impl ParsePlan {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        self.calls.iter().try_for_each(|call| visit.call(call))
    }

    /// `settings` is each parser's settings by the parser's exact name. The
    /// keywords are `ParseConfig`'s other keys, left at grippo's defaults
    /// when `None`.
    #[new]
    #[pyo3(signature = (
        chain, settings=None, *, formats=None, fallback=None, max_depth=None,
        max_invocations=None, detect_bodies=None, name=None, candidates=None
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "ParseConfig's keys, one keyword each"
    )]
    fn new(
        py: Python<'_>,
        chain: &str,
        settings: Option<&Bound<'_, PyAny>>,
        formats: Option<&Bound<'_, Formats>>,
        fallback: Option<String>,
        max_depth: Option<usize>,
        max_invocations: Option<usize>,
        detect_bodies: Option<bool>,
        name: Option<String>,
        candidates: Option<Vec<String>>,
    ) -> PyResult<Self> {
        guarded(|| {
            let mut config = ParseConfig::from_chain(chain).map_err(|e| chain_error(&e))?;
            if let Some(settings) = settings {
                let map: Settings = serde_json::from_value(json_object(settings)?)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
                config.settings = map;
            }
            if let Some(fallback) = fallback {
                config.fallback = FallbackConfig::from(fallback);
            }
            if let Some(max_depth) = max_depth {
                config.max_depth = max_depth;
            }
            if let Some(max_invocations) = max_invocations {
                config.max_invocations = max_invocations;
            }
            if let Some(detect_bodies) = detect_bodies {
                config.detect_bodies = detect_bodies;
            }
            config.name = name;
            config.candidates = candidates;
            compile(py, &config, formats)
        })
    }

    /// A plan from a `ParseConfig` as a `dict`, such as one loaded from YAML:
    /// `chain` is required, and the framing keys are read too.
    #[staticmethod]
    #[pyo3(signature = (config, *, formats=None))]
    fn from_config(
        py: Python<'_>,
        config: &Bound<'_, PyAny>,
        formats: Option<&Bound<'_, Formats>>,
    ) -> PyResult<Self> {
        guarded(|| {
            let config: ParseConfig = serde_json::from_value(json_object(config)?)
                .map_err(|e| PlanError::new_err(e.to_string()))?;
            compile(py, &config, formats)
        })
    }

    /// `True` when a hop detects its parser with `auto` or `auto*`.
    #[getter]
    fn detects(&self) -> bool {
        self.plan.detects()
    }

    /// Parse one record, `bytes` or `str`. A record no parser takes is
    /// `status="fallback"` with no fields, so a miss is a result.
    fn parse(&self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<ParseResult> {
        guarded(|| self.one(py, data))
    }

    /// Parse each record of `records`, in order.
    fn parse_many(&self, py: Python<'_>, records: &Bound<'_, PyAny>) -> PyResult<Vec<ParseResult>> {
        guarded(|| {
            let mut out = Vec::new();
            for record in each(records, "records is an iterable of records, not one str")? {
                out.push(self.one(py, &record?)?);
            }
            Ok(out)
        })
    }

    /// The records `input` finishes under the plan's framing, as `Frame`s to hand to `parse`.
    ///
    /// `state` is what the framing keeps between one source's inputs, and `None` frames the
    /// input alone. `now` is when the input arrived, in seconds on a clock that never goes back.
    ///
    /// Raises `FrameError` for input the framing can't split, with the records made before it.
    #[pyo3(signature = (input, state=None, *, now=None))]
    fn frame<'py>(
        &self,
        input: &Bound<'py, PyAny>,
        state: Option<&Bound<'py, FrameState>>,
        now: Option<f64>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            framed(
                input,
                state,
                now,
                |data, held, at, out| self.plan.frame(data, held, at, out),
                frames_or_error,
            )
        })
    }

    /// The records held past their wait, when `now` is `timeout_ms` after their last line.
    #[pyo3(signature = (state, *, now=None))]
    fn flush<'py>(
        &self,
        py: Python<'py>,
        state: &Bound<'py, FrameState>,
        now: Option<f64>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let at = instant(now)?;
            released(py, state, |held, out| {
                self.plan.flush(held, at, out);
                Ok(())
            })
        })
    }

    /// Every record the framing holds, at the end of a stream, and `state` ready for a new one.
    ///
    /// Raises `FrameError` for a stream that ended inside a frame, with the records released.
    fn finish<'py>(
        &self,
        py: Python<'py>,
        state: &Bound<'py, FrameState>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| released(py, state, |held, out| self.plan.finish(held, out)))
    }

    /// Parse one record and say what each hop did with it.
    ///
    /// Tracing allocates, so use `parse` to parse and this to find out why a
    /// chain read a record the way it did.
    fn parse_traced<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<(ParseResult, Vec<Bound<'py, PyAny>>)> {
        guarded(|| {
            let input = Input::of(data)?;
            let parsed = detached_over(py, input.bytes().len(), || run(&self.plan, &input, true));
            let result = result_of(py, &input, &parsed.fields, &parsed.outcome, self);
            let steps = parsed
                .trace
                .as_ref()
                .map(|trace| {
                    trace
                        .steps()
                        .iter()
                        .map(|step| step_row(py, step))
                        .collect::<PyResult<Vec<_>>>()
                })
                .transpose();
            give_back(parsed.fields);
            Ok((result?, steps?.unwrap_or_default()))
        })
    }

    /// Parse one record and write its fields as nested JSON text.
    ///
    /// A name with dots nests, a name written twice is a list, and a number
    /// is written under `reading`: `exact` keeps a long integer's digits and
    /// `-0` as spelled, `cel` writes the double CEL reads.
    ///
    /// Raises `ValueError` for names that can't make one JSON record.
    #[pyo3(signature = (data, *, reading="exact"))]
    fn parse_json(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        reading: &str,
    ) -> PyResult<String> {
        guarded(|| {
            let reading = named(&READINGS, "reading", reading)?;
            let input = Input::of(data)?;
            let (json, fields) = detached_over(py, input.bytes().len(), || {
                let parsed = run(&self.plan, &input, false);
                let mut out = String::new();
                let written = parsed.fields.write_json(reading, &mut out).map(|()| out);
                (written, parsed.fields)
            });
            give_back(fields);
            json.map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    fn __repr__(&self) -> String {
        "ParsePlan(...)".to_owned()
    }
}

impl ParsePlan {
    fn one(&self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<ParseResult> {
        let input = Input::of(data)?;
        let parsed = detached_over(py, input.bytes().len(), || run(&self.plan, &input, false));
        let result = result_of(py, &input, &parsed.fields, &parsed.outcome, self);
        give_back(parsed.fields);
        result
    }
}

fn compile(
    py: Python<'_>,
    config: &ParseConfig,
    formats: Option<&Bound<'_, Formats>>,
) -> PyResult<ParsePlan> {
    let (plan, calls) = with_formats(formats, |registry| {
        detached(py, || RustPlan::compile(config, registry))
    });
    Ok(ParsePlan {
        plan: Box::new(plan.map_err(plan_error)?),
        calls,
        layouts: Layouts::new(),
    })
}

// ---------------------------------------------------------------------------
// One parser on its own
// ---------------------------------------------------------------------------

/// One format parser, run on its own with no chain.
#[pyclass(frozen, module = "grippo")]
struct FormatParser {
    parser: Arc<dyn Parser>,
    calls: Calls,
    layouts: Layouts,
}

impl FormatParser {
    const fn of(parser: Arc<dyn Parser>, calls: Calls) -> Self {
        let layouts = Layouts::new();
        Self {
            parser,
            calls,
            layouts,
        }
    }
}

#[pymethods]
impl FormatParser {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        self.calls.iter().try_for_each(|call| visit.call(call))
    }

    /// The parser's registry name, such as `syslog` or `kv:app`.
    #[getter]
    fn name(&self) -> &str {
        self.parser.name()
    }

    /// The slowest tier anything in this parser runs on.
    #[getter]
    fn tier(&self) -> String {
        self.parser.tier().to_string()
    }

    /// The fields of `data`, or `None` where it isn't this parser's format.
    ///
    /// Raises `ParseError` for a record that is this format and broken, and
    /// `ValueError` for a decoder, which hands on bytes and writes no field.
    fn parse<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        guarded(|| {
            let input = Input::of(data)?;
            let (read, fields) = detached_over(py, input.bytes().len(), || {
                let mut fields = open(&input);
                let read = self.parser.parse(input.bytes(), &mut fields);
                (read, fields)
            });
            let out = match read {
                Ok(Parsed::NoMatch) => Ok(None),
                Ok(Parsed::Decoded(_)) if self.parser.decodes() => {
                    Err(PyValueError::new_err(format!(
                        "{} is a decoder: run it in a ParsePlan chain",
                        self.parser.name()
                    )))
                }
                Ok(_) => field_rows(py, &fields, &self.layouts).map(|(dict, _)| Some(dict)),
                Err(e) => Err(raised(py, &e)),
            };
            give_back(fields);
            out
        })
    }

    fn __repr__(&self) -> String {
        format!("FormatParser({:?})", self.parser.name())
    }
}

/// The stock parser `name`, built with `settings` when it takes any.
#[pyfunction]
#[pyo3(signature = (name, settings=None, *, formats=None))]
fn format_parser(
    name: &str,
    settings: Option<&Bound<'_, PyAny>>,
    formats: Option<&Bound<'_, Formats>>,
) -> PyResult<FormatParser> {
    guarded(|| {
        let settings = settings.map(json_object).transpose()?;
        let (parser, calls) = with_formats(formats, |registry| {
            registry.resolve(name, settings.as_ref())
        });
        let parser = parser.map_err(|e| resolve_error(&e))?;
        Ok(FormatParser::of(parser, calls))
    })
}

/// The pairs of `line` as `kv` reads it under `settings`, grippo's `KvConfig`
/// as a `dict`, each a key and a value with the quotes and escapes undone.
///
/// Raises `ValueError` for settings that don't build, and `ParseError` for a
/// line that doesn't read.
#[pyfunction]
#[pyo3(signature = (line, settings=None))]
fn kv_pairs(
    py: Python<'_>,
    line: &str,
    settings: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<(String, String)>> {
    guarded(|| {
        let config: kv::KvConfig = match settings {
            Some(settings) => serde_json::from_value(json_object(settings)?)
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
            None => kv::KvConfig::default(),
        };
        let parser =
            kv::Kv::from_config(&config).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let pairs = parser.pairs(line).map_err(|e| raised(py, &e))?;
        Ok(pairs
            .map(|(key, value)| (key, value.into_owned()))
            .collect())
    })
}

/// A parser for an nginx `log_format` such as `$remote_addr [$time_local] "$request"`.
#[pyfunction]
fn access_nginx(format: &str) -> PyResult<FormatParser> {
    guarded(|| {
        let parser = access::nginx(format).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(FormatParser::of(Arc::new(parser), Calls::default()))
    })
}

/// A parser for an Apache `LogFormat` such as `%h %l %u %t "%r" %>s %b`.
#[pyfunction]
fn access_apache(format: &str) -> PyResult<FormatParser> {
    guarded(|| {
        let parser = access::apache(format).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(FormatParser::of(Arc::new(parser), Calls::default()))
    })
}

// ---------------------------------------------------------------------------
// Syslog helpers
// ---------------------------------------------------------------------------

/// The facility name for a code, or `None` past 23.
#[pyfunction]
fn syslog_facility_name(code: u8) -> Option<&'static str> {
    syslog::facility_name(code)
}

/// The severity name for a code, or `None` past 7.
#[pyfunction]
fn syslog_severity_name(code: u8) -> Option<&'static str> {
    syslog::severity_name(code)
}

/// The long severity word for a code, such as `informational`, or `None` past 7.
#[pyfunction]
fn syslog_severity_word(code: u8) -> Option<&'static str> {
    syslog::severity_word(code)
}

/// The code for a facility name, exact and lower case, or `None`.
#[pyfunction]
fn syslog_facility_code(name: &str) -> Option<u8> {
    syslog::facility_code(name)
}

/// The code for a severity name, exact and lower case, or `None`.
#[pyfunction]
fn syslog_severity_code(name: &str) -> Option<u8> {
    syslog::severity_code(name)
}

/// The `(facility, severity)` a PRI holds. Raises `ValueError` past 191.
#[pyfunction]
fn syslog_split_pri(pri: u16) -> PyResult<(u8, u8)> {
    syslog::split_pri(pri).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// The PRI for a facility and a severity. Raises `ValueError` past 23 or 7.
#[pyfunction]
fn syslog_join_pri(facility: u8, severity: u8) -> PyResult<u16> {
    syslog::join_pri(facility, severity).map_err(|e| PyValueError::new_err(e.to_string()))
}

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

/// One stream of CSV fed in chunks, a record held across a chunk end.
#[pyclass(frozen, module = "grippo")]
struct CsvReader {
    inner: Serial<csv::CsvReader>,
    layouts: Layouts,
}

#[pymethods]
impl CsvReader {
    /// `config` is grippo's `CsvConfig` as a `dict`: `delimiter`, `quote`,
    /// `header`, `header_row` and the rest. `None` is every default.
    ///
    /// Raises `ValueError` for a config that doesn't build.
    #[new]
    #[pyo3(signature = (config=None))]
    fn new(config: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        guarded(|| {
            let config: csv::CsvConfig = match config {
                Some(config) => serde_json::from_value(json_object(config)?)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?,
                None => csv::CsvConfig::default(),
            };
            let reader = csv::CsvReader::from_config(&config)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(Self {
                inner: Serial::new(reader),
                layouts: Layouts::new(),
            })
        })
    }

    /// The records `chunk` finishes, each a `dict` named by the header. A
    /// record begun in an earlier chunk finishes in this one, and a quoted
    /// field may hold line ends. With `last` the record held at the end of
    /// the stream is read too, and the next chunk starts a new stream.
    ///
    /// Raises `ParseError` for a record over `max_bytes` or one that doesn't
    /// read. The records read before it are dropped.
    #[pyo3(signature = (chunk, *, last=false))]
    fn feed<'py>(
        &self,
        py: Python<'py>,
        chunk: &Bound<'py, PyBytes>,
        last: bool,
    ) -> PyResult<Vec<Bound<'py, PyDict>>> {
        guarded(|| {
            let (bytes, mut frames) = (chunk.as_bytes(), Vec::new());
            let read = self.inner.with(py, bytes.len(), |reader| {
                let cut = reader.frame(bytes, &mut frames);
                let ended = if last {
                    reader.finish(&mut frames)
                } else {
                    Ok(())
                };
                // The records are read by the header in force now, with the lock let go.
                let read = cut.and(ended);
                read.map(|()| (!frames.is_empty()).then(|| reader.clone()))
            });
            let Some(reader) = read.map_err(|e| raised(py, &e))? else {
                return Ok(Vec::new());
            };
            // The most bytes of column names `CsvReader::read_all` lets a stream's rows take.
            let read: usize = frames.iter().map(|frame| frame.bytes.len()).sum();
            let (mut names, most) = (0, read.saturating_mul(1 << 10).max(1 << 20));
            let mut out = Vec::with_capacity(frames.len());
            for frame in &frames {
                let mut fields = take_buffers().open(&frame.bytes);
                let read = reader.parse(&frame.bytes, &mut fields);
                names += fields.names().map(str::len).sum::<usize>();
                let row = match read {
                    Ok(_) if names > most => Err(raised(
                        py,
                        &ParseError::Limit {
                            what: "column names longer in total than the stream allows",
                        },
                    )),
                    Ok(_) => field_rows(py, &fields, &self.layouts).map(|(dict, _)| dict),
                    Err(e) => Err(raised(py, &e)),
                };
                give_back(fields);
                out.push(row?);
            }
            Ok(out)
        })
    }
}

/// One Prometheus text stream, which remembers the `# HELP`, `# TYPE` and
/// `# UNIT` lines of the family it is in.
#[pyclass(frozen, module = "grippo")]
struct PrometheusReader {
    inner: Serial<RustPrometheus>,
    layouts: Layouts,
}

#[pymethods]
impl PrometheusReader {
    #[new]
    fn new() -> Self {
        Self {
            inner: Serial::new(RustPrometheus::new()),
            layouts: Layouts::new(),
        }
    }

    /// Read one line, without its line end. A sample is its fields, with
    /// `type` when it belongs to the family the last `# TYPE` named. A
    /// comment or directive is `None`, and a directive updates `family`.
    ///
    /// Raises `ParseError` for a broken line.
    fn line<'py>(
        &self,
        py: Python<'py>,
        line: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        guarded(|| {
            let input = Input::of(line)?;
            let mut fields = open(&input);
            let bytes = input.bytes();
            let line = |reader: &mut RustPrometheus| reader.line(bytes, &mut fields);
            let read = self.inner.with(py, bytes.len(), line);
            let out = match read {
                Ok(PrometheusLine::Sample(_)) => {
                    field_rows(py, &fields, &self.layouts).map(|(d, _)| Some(d))
                }
                Ok(_) => Ok(None),
                Err(e) => Err(raised(py, &e)),
            };
            give_back(fields);
            out
        })
    }

    /// Read one line, without its line end, as a `PrometheusSample`. A comment
    /// or directive is `None`, and a directive updates `family`. The labels
    /// keep the line's order and a repeated label repeats.
    ///
    /// Raises `ParseError` for a broken line.
    fn sample<'py>(
        &self,
        py: Python<'py>,
        line: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        guarded(|| {
            let input = Input::of(line)?;
            let bytes = input.bytes();
            let read = self
                .inner
                .with(py, bytes.len(), |reader| reader.sample(bytes));
            match read {
                Ok(Some(s)) => {
                    static SAMPLE: Row = Row::new("grippo._rows", "PrometheusSample");
                    let fields = (s.name, s.labels, s.value, s.timestamp, s.kind);
                    SAMPLE.of(py, fields).map(Some)
                }
                Ok(None) => Ok(None),
                Err(e) => Err(raised(py, &e)),
            }
        })
    }

    /// The family the last directive named, as `name`, `type`, `help` and
    /// `unit`, or `None` before any.
    #[getter]
    fn family<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        let family = self.inner.with(py, 0, |reader| reader.family().cloned());
        let Some(family) = family else {
            return Ok(None);
        };
        let dict = PyDict::new(py);
        dict.set_item(intern!(py, "name"), &family.name)?;
        dict.set_item(intern!(py, "type"), family.kind)?;
        dict.set_item(intern!(py, "help"), family.help.as_deref())?;
        dict.set_item(intern!(py, "unit"), family.unit.as_deref())?;
        Ok(Some(dict))
    }
}

/// One W3C extended log file: the names its last `#Fields:` line gave.
#[pyclass(frozen, module = "grippo")]
struct W3cReader {
    inner: Serial<W3c>,
    layouts: Layouts,
}

#[pymethods]
impl W3cReader {
    /// `names` are the field names a record reads by until a `#Fields:` line
    /// replaces them. With none, a record before one raises `ParseError`.
    #[new]
    #[pyo3(signature = (names=None))]
    fn new(names: Option<Vec<String>>) -> PyResult<Self> {
        guarded(|| {
            let config: W3cConfig = serde_json::from_value(serde_json::json!({ "names": names }))
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(Self {
                inner: Serial::new(W3c::from_config(&config)),
                layouts: Layouts::new(),
            })
        })
    }

    /// The names the last `#Fields:` line gave, or `None` before one.
    #[getter]
    fn names(&self, py: Python<'_>) -> Option<Vec<String>> {
        let names = |reader: &mut W3c| reader.names().map(<[String]>::to_vec);
        self.inner.with(py, 0, names)
    }

    /// Read one line, without its line end. A record is its fields, and a
    /// directive is `None`, a `#Fields:` one setting `names`.
    ///
    /// Raises `ParseError` for a record before any names or with the wrong
    /// number of values.
    fn line<'py>(
        &self,
        py: Python<'py>,
        line: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        guarded(|| {
            let input = Input::of(line)?;
            let mut fields = open(&input);
            let bytes = input.bytes();
            let line = |reader: &mut W3c| reader.line(bytes, &mut fields);
            let read = self.inner.with(py, bytes.len(), line);
            let out = match read {
                Ok(W3cLine::Record(_)) => {
                    field_rows(py, &fields, &self.layouts).map(|(d, _)| Some(d))
                }
                Ok(_) => Ok(None),
                Err(e) => Err(PyErr::from_value(parse_error_from(
                    py,
                    ("malformed", None, e.to_string()),
                    &e,
                )?)),
            };
            give_back(fields);
            out
        })
    }
}

/// The stock format that reads a body of media type `content_type`, such as
/// `ndjson` for `application/json; charset=utf-8`, or `None`.
#[pyfunction]
fn http_body_format(content_type: &Bound<'_, PyAny>) -> PyResult<Option<&'static str>> {
    let input = Input::of(content_type)?;
    Ok(http::body_format(input.bytes()))
}

/// Whether `data` opens as a `MessagePack` map or array and isn't UTF-8 text.
#[pyfunction]
fn msgpack_looks_like(data: &[u8]) -> bool {
    msgpack::Msgpack::looks_like(data)
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<ParseResult>() <= 16);
const _: () = assert!(std::mem::align_of::<Formats>() <= 16);
const _: () = assert!(std::mem::align_of::<ParsePlan>() <= 16);
const _: () = assert!(std::mem::align_of::<FormatParser>() <= 16);
const _: () = assert!(std::mem::align_of::<CsvReader>() <= 16);
const _: () = assert!(std::mem::align_of::<PrometheusReader>() <= 16);
const _: () = assert!(std::mem::align_of::<W3cReader>() <= 16);

// A parser that grows back to its old 8.8 KiB fails here. The bounds leave room for the size of
// std's sync types on each platform: twice `Layouts` and the Linux size plus 512 bytes.
const _: () = assert!(std::mem::size_of::<Layouts>() <= 1024);
const _: () = assert!(std::mem::size_of::<ParsePlan>() <= 1032);
const _: () = assert!(std::mem::size_of::<FormatParser>() <= 1040);
const _: () = assert!(std::mem::size_of::<CsvReader>() <= 1328);
const _: () = assert!(std::mem::size_of::<PrometheusReader>() <= 1120);
const _: () = assert!(std::mem::size_of::<W3cReader>() <= 1096);
