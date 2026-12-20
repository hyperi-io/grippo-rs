// Project:   grippo
// File:      grippo-py/src/grok.rs
// Purpose:   Grok parsers, the pattern library, and a grok pattern as a regex
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.grok`: a grok list built once and run on `bytes` or `str`, each
//! match a `dict` of the fields it captured.

use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

use grippo::Hint;
use grippo::grok::{
    Capture as RustCapture, Dialect, Expanded as RustExpanded, Filter, Grok as RustGrok,
    GrokBuildError as RustBuildError, GrokBuilder, GrokConfig, GrokError as RustGrokError,
    Library as RustLibrary, MAX_CAPTURES, Span, chrono_date_pattern as chrono_pattern,
    date_pattern as date_format, expand as expand_pattern,
};
use grippo::number::{Number, number_from_hint};
use grippo::parse::{FieldBuffers, Fields, ParseError, Parser};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyFloat, PyInt, PyList,
    PyListMethods, PyMapping, PyMappingMethods, PyModule, PyModuleMethods, PyString,
    PyStringMethods, PyTypeMethods,
};
use pyo3::{
    Bound, IntoPyObject, Py, PyAny, PyErr, PyRef, PyResult, Python, pyclass, pyfunction, pymethods,
    wrap_pyfunction,
};

use crate::buffers::{give_back, take_buffers};
use crate::errors::{classed, guarded};
use crate::fields::readable;
use crate::gil::{detached, detached_over};
use crate::mapping::mapping_json;
use crate::signature::Signature;
use crate::tables::Cost;

pyo3::import_exception!(grippo._grok, GrokError);
pyo3::import_exception!(grippo._grok, GrokBuildError);
pyo3::import_exception!(grippo._grok, GrokParseError);

/// Add `Grok`, `Library`, `expand`, `date_pattern` and `chrono_date_pattern` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Grok>()?;
    m.add_class::<Library>()?;
    m.add_function(wrap_pyfunction!(expand, m)?)?;
    m.add_function(wrap_pyfunction!(date_pattern, m)?)?;
    m.add_function(wrap_pyfunction!(chrono_date_pattern, m)?)?;
    m.add("GROK_MAX_CAPTURES", MAX_CAPTURES)
}

/// `bytes` as given and a `str` as UTF-8, with a lone surrogate read as U+FFFD.
fn line_bytes<'a>(line: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    if let Ok(bytes) = line.cast::<PyBytes>() {
        return Ok(Cow::Borrowed(bytes.as_bytes()));
    }
    if let Ok(text) = line.cast::<PyString>() {
        return Ok(match readable(text)? {
            Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
            Cow::Owned(s) => Cow::Owned(s.into_bytes()),
        });
    }
    let name = line
        .get_type()
        .name()
        .map_or_else(|_| "?".to_owned(), |name| name.to_string());
    Err(PyTypeError::new_err(format!(
        "a line is bytes or str, not {name}"
    )))
}

/// The name Python sees for a hint.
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

/// The hint Python names.
pub fn hint_of(name: &str) -> PyResult<Hint> {
    Ok(match name {
        "text" => Hint::Text,
        "int" => Hint::Int,
        "float" => Hint::Float,
        "bool" => Hint::Bool,
        "ip" => Hint::Ip,
        "timestamp" => Hint::Timestamp,
        "json" => Hint::Json,
        _ => {
            return Err(PyValueError::new_err(format!(
                "no hint named {name:?}: text, int, float, bool, ip, timestamp or json"
            )));
        }
    })
}

fn dialect_of(name: &str) -> PyResult<Dialect> {
    Ok(match name {
        "rust" => Dialect::Rust,
        "java" => Dialect::Java,
        "oniguruma" => Dialect::Oniguruma,
        "javascript" => Dialect::JavaScript,
        "python" => Dialect::Python,
        "pcre" => Dialect::Pcre,
        _ => {
            return Err(PyValueError::new_err(format!(
                "no dialect named {name:?}: rust, java, oniguruma, javascript, python or pcre"
            )));
        }
    })
}

fn span_of(name: &str) -> PyResult<Span> {
    match name {
        "part" => Ok(Span::Part),
        "whole" => Ok(Span::Whole),
        _ => Err(PyValueError::new_err(format!(
            "no span named {name:?}: part or whole"
        ))),
    }
}

fn grok_error(e: &RustGrokError) -> PyErr {
    classed(GrokError::new_err(e.to_string()), e)
}

/// A build error, with the `GrokError` of a pattern that didn't expand as its cause.
pub fn build_error(py: Python<'_>, e: &RustBuildError) -> PyErr {
    let err = classed(GrokBuildError::new_err(e.to_string()), e);
    if let RustBuildError::Expand { source, .. } = e {
        err.set_cause(py, Some(grok_error(source)));
    }
    err
}

fn parse_error(e: &ParseError) -> PyErr {
    classed(GrokParseError::new_err(e.to_string()), e)
}

/// A `Capture(field, hint, filter)` row.
fn capture_row<'py>(py: Python<'py>, c: &RustCapture) -> PyResult<Bound<'py, PyAny>> {
    let filter = c.filter.as_ref().map(|f| match f {
        Filter::Lowercase => "lowercase".to_owned(),
        Filter::Uppercase => "uppercase".to_owned(),
        Filter::NullIf(value) => format!("nullif({value})"),
        other => format!("{other:?}"),
    });
    py.import("grippo._grok")?.getattr("Capture")?.call1((
        c.field.as_str(),
        hint_name(c.hint),
        filter,
    ))
}

/// One value as Python holds it: a number or bool where the hint says one and the text reads as
/// it, else the text, with each invalid UTF-8 sequence as U+FFFD.
fn value_object<'py>(
    py: Python<'py>,
    bytes: &[u8],
    hint: Hint,
    number: Option<Number>,
) -> PyResult<Bound<'py, PyAny>> {
    match number.or_else(|| number_from_hint(bytes, hint)) {
        Some(Number::Int(i)) => return Ok(i.into_pyobject(py)?.into_any()),
        Some(Number::UInt(u)) => return Ok(u.into_pyobject(py)?.into_any()),
        Some(Number::Float(f)) => return Ok(PyFloat::new(py, f).into_any()),
        _ => {}
    }
    let text = String::from_utf8_lossy(bytes);
    match hint {
        Hint::Bool if bytes == b"true" => Ok(true.into_pyobject(py)?.to_owned().into_any()),
        Hint::Bool if bytes == b"false" => Ok(false.into_pyobject(py)?.to_owned().into_any()),
        // A whole number past 64 bits is exact in a Python int.
        Hint::Int => py
            .get_type::<PyInt>()
            .call1((&*text,))
            .or_else(|_| Ok(PyString::new(py, &text).into_any())),
        _ => Ok(PyString::new(py, &text).into_any()),
    }
}

/// The fields of a record as a `dict` by full name, a name written twice a `list` of its values.
fn fields_dict<'py>(py: Python<'py>, fields: &Fields<'_>) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for i in 0..fields.len() {
        let (Some(name), Some(hint), Some(bytes)) =
            (fields.name_at(i), fields.hint_at(i), fields.bytes_at(i))
        else {
            continue;
        };
        let value = value_object(py, bytes, hint, fields.number_at(i))?;
        let key = PyString::new(py, name);
        match dict.get_item(&key)? {
            None => dict.set_item(&key, value)?,
            Some(first) => match first.cast::<PyList>() {
                Ok(list) => list.append(value)?,
                Err(_) => dict.set_item(&key, PyList::new(py, [first, value])?)?,
            },
        }
    }
    Ok(dict)
}

/// The most field lists a `Grok` keeps a ready-made dict for.
const LAYOUTS: usize = 4;

/// The field lists a `Grok` keeps, and how many it turned down.
struct Kept {
    lists: Vec<Layout>,
    /// Lists with a repeated name, which a [`Layout`] can't hold. Past [`LAYOUTS`] of them the
    /// parser stops asking, so a pattern that repeats a name pays nothing per line.
    declined: usize,
}

/// The names of one field list, kept with their key objects and a dict sized for them.
///
/// A line whose fields have these names, in this order, builds its dict by copying `template`
/// and setting each value in place, so no key is built or hashed again and the dict never grows.
struct Layout {
    names: Vec<Box<str>>,
    keys: Vec<Py<PyString>>,
    /// Each key mapped to `None`.
    template: Py<PyDict>,
}

impl Layout {
    /// The layout of `fields`, or `None` when a name repeats, which the plain build joins in a list.
    fn of(py: Python<'_>, fields: &Fields<'_>) -> PyResult<Option<Self>> {
        let template = PyDict::new(py);
        let mut names = Vec::with_capacity(fields.len());
        let mut keys = Vec::with_capacity(fields.len());
        for i in 0..fields.len() {
            let Some(name) = fields.name_at(i) else {
                return Ok(None);
            };
            let key = PyString::new(py, name);
            template.set_item(&key, py.None())?;
            names.push(Box::from(name));
            keys.push(key.unbind());
        }
        Ok((template.len() == names.len()).then(|| Self {
            names,
            keys,
            template: template.unbind(),
        }))
    }

    /// Whether `fields` has these names, in this order.
    fn fits(&self, fields: &Fields<'_>) -> bool {
        fields.len() == self.names.len()
            && self
                .names
                .iter()
                .enumerate()
                .all(|(i, name)| fields.name_at(i) == Some(&**name))
    }

    /// The dict of `fields`, which `fits`.
    fn fill<'py>(&self, py: Python<'py>, fields: &Fields<'_>) -> PyResult<Bound<'py, PyDict>> {
        let dict = self.template.bind(py).copy()?;
        for (i, key) in self.keys.iter().enumerate() {
            let (Some(hint), Some(bytes)) = (fields.hint_at(i), fields.bytes_at(i)) else {
                return fields_dict(py, fields);
            };
            dict.set_item(key, value_object(py, bytes, hint, fields.number_at(i))?)?;
        }
        Ok(dict)
    }
}

/// Named grok definitions: the stock ones, or only what is added.
#[pyclass(frozen, module = "grippo.grok")]
pub struct Library {
    inner: Mutex<RustLibrary>,
}

impl Library {
    fn held(&self) -> MutexGuard<'_, RustLibrary> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The definitions as they are now.
    fn snapshot(&self) -> RustLibrary {
        self.held().clone()
    }
}

#[pymethods]
impl Library {
    /// The stock definitions, which `add` and `add_file` shadow.
    #[new]
    fn new() -> Self {
        Self {
            inner: Mutex::new(RustLibrary::default()),
        }
    }

    /// A library with no definitions.
    #[staticmethod]
    fn empty() -> Self {
        Self {
            inner: Mutex::new(RustLibrary::empty()),
        }
    }

    /// Define `name`, replacing any definition it had.
    fn add(&self, name: String, definition: String) {
        self.held().add(name, definition);
    }

    /// Add every `NAME definition` line of a pattern file. Blank lines and `#` comments are skipped.
    fn add_file(&self, text: &str) {
        self.held().add_file(text);
    }

    /// Add every `"NAME": "definition"` pair of a JSON object. A name defined twice keeps the later
    /// definition, and nothing is added when the text isn't an object of strings.
    fn add_json(&self, text: &str) -> PyResult<()> {
        guarded(|| self.held().add_json(text).map_err(|e| grok_error(&e)))
    }

    /// The definition of `name`, or `None`.
    fn get(&self, name: &str) -> Option<String> {
        self.held().get(name).map(str::to_owned)
    }

    /// Every definition's name, in order.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.held().names().map(str::to_owned).collect();
        names.sort_unstable();
        names
    }

    fn __repr__(&self) -> String {
        format!("Library({} definitions)", self.held().names().count())
    }
}

/// A list of grok patterns run as one, built once.
#[pyclass(frozen, module = "grippo.grok")]
pub struct Grok {
    inner: RustGrok,
    /// The first field lists a line gave, up to [`LAYOUTS`] of them.
    layouts: Mutex<Kept>,
}

impl Grok {
    /// A parser a `compose` part built.
    pub const fn of(inner: RustGrok) -> Self {
        Self {
            inner,
            layouts: Mutex::new(Kept {
                lists: Vec::new(),
                declined: 0,
            }),
        }
    }

    /// The fields of a record as a `dict`, built from a kept layout where one fits.
    fn dict_of<'py>(&self, py: Python<'py>, fields: &Fields<'_>) -> PyResult<Bound<'py, PyDict>> {
        // A busy lock means another thread is filling a dict, so this line takes the plain path.
        // A poisoned one still holds whole layouts, since a layout is pushed only once it is built.
        let kept = match self.layouts.try_lock() {
            Ok(kept) => Some(kept),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        if let Some(mut kept) = kept {
            if let Some(layout) = kept.lists.iter().find(|layout| layout.fits(fields)) {
                return layout.fill(py, fields);
            }
            if kept.lists.len() < LAYOUTS && kept.declined < LAYOUTS {
                match Layout::of(py, fields)? {
                    Some(layout) => {
                        let dict = layout.fill(py, fields)?;
                        kept.lists.push(layout);
                        return Ok(dict);
                    }
                    None => kept.declined += 1,
                }
            }
        }
        fields_dict(py, fields)
    }

    /// One line parsed over `buffers`: the pattern that matched, and the fields it wrote.
    fn run<'b>(
        &self,
        py: Python<'_>,
        bytes: &'b [u8],
        buffers: FieldBuffers,
    ) -> PyResult<(Option<usize>, Fields<'b>)> {
        detached_over(py, bytes.len(), || {
            let mut out = buffers.open(bytes);
            self.inner
                .parse_indexed(bytes, &mut out)
                .map(|won| (won, out))
        })
        .map_err(|e| parse_error(&e))
    }
}

/// The patterns of `patterns`, one `str` or an iterable of them.
fn pattern_list(patterns: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    if let Ok(one) = patterns.cast::<PyString>() {
        return Ok(vec![one.to_str()?.to_owned()]);
    }
    let mut all = Vec::new();
    for pattern in patterns.try_iter()? {
        all.push(pattern?.extract::<String>()?);
    }
    Ok(all)
}

/// A library of `aliases`: a `Library`, or a mapping of name to definition.
fn alias_library(aliases: &Bound<'_, PyAny>) -> PyResult<RustLibrary> {
    if let Ok(library) = aliases.extract::<PyRef<'_, Library>>() {
        return Ok(library.snapshot());
    }
    let mapping = aliases
        .cast::<PyMapping>()
        .map_err(|_| PyTypeError::new_err("aliases is a Library or a Mapping of str to str"))?;
    let mut library = RustLibrary::empty();
    for item in mapping.items()?.try_iter()? {
        let (name, definition): (String, String) = item?.extract()?;
        library.add(name, definition);
    }
    Ok(library)
}

#[pymethods]
impl Grok {
    /// Build the parser registered as `name`.
    ///
    /// `patterns` is one pattern or a list, tried as one: the match that starts earliest wins and a
    /// tie goes to the pattern listed first. `library` replaces the stock definitions and `aliases`
    /// adds definitions for these patterns alone. `backtracking` is the places in `patterns` of
    /// those that may run on fancy-regex where the linear engine refuses them.
    #[new]
    #[pyo3(signature = (
        name,
        patterns,
        *,
        library=None,
        aliases=None,
        unknown=None,
        dialect="rust",
        span="part",
        strict=false,
        validate=false,
        wide_ipv6_zone=false,
        atomic_number=false,
        ascii_classes=None,
        drop_empty=false,
        lossy_utf8=false,
        backtracking=None,
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the builder's options, as keywords"
    )]
    fn new(
        py: Python<'_>,
        name: String,
        patterns: &Bound<'_, PyAny>,
        library: Option<PyRef<'_, Library>>,
        aliases: Option<&Bound<'_, PyAny>>,
        unknown: Option<String>,
        dialect: &str,
        span: &str,
        strict: bool,
        validate: bool,
        wide_ipv6_zone: bool,
        atomic_number: bool,
        ascii_classes: Option<bool>,
        drop_empty: bool,
        lossy_utf8: bool,
        backtracking: Option<Vec<usize>>,
    ) -> PyResult<Self> {
        guarded(|| {
            let patterns = pattern_list(patterns)?;
            let backtracking = backtracking.unwrap_or_default();
            if let Some(&at) = backtracking.iter().find(|&&at| at >= patterns.len()) {
                return Err(PyValueError::new_err(format!(
                    "backtracking names pattern {at}, and there are {}",
                    patterns.len()
                )));
            }
            let mut builder: GrokBuilder = patterns.into_iter().enumerate().fold(
                RustGrok::builder(name),
                |builder, (at, pattern)| {
                    if backtracking.contains(&at) {
                        builder.backtracking_pattern(pattern)
                    } else {
                        builder.pattern(pattern)
                    }
                },
            );
            builder = builder
                .dialect(dialect_of(dialect)?)
                .span(span_of(span)?)
                .strict(strict)
                .validate(validate)
                .wide_ipv6_zone(wide_ipv6_zone)
                .atomic_number(atomic_number)
                .drop_empty(drop_empty)
                .lossy_utf8(lossy_utf8);
            if let Some(ascii) = ascii_classes {
                builder = builder.ascii_classes(ascii);
            }
            if let Some(library) = library {
                builder = builder.library(library.snapshot());
            }
            if let Some(aliases) = aliases {
                builder = builder.aliases(alias_library(aliases)?);
            }
            if let Some(definition) = unknown {
                builder = builder.unknown(definition);
            }
            detached(py, || builder.build())
                .map(Self::of)
                .map_err(|e| build_error(py, &e))
        })
    }

    /// The parser `config` describes, a `dict` with the keys of grippo's grok config: `patterns`,
    /// `library`, `dialect`, `strict`, `validate`, `span` and `drop_empty`.
    #[staticmethod]
    fn from_config(py: Python<'_>, name: String, config: &Bound<'_, PyAny>) -> PyResult<Self> {
        guarded(|| {
            let json = mapping_json(config)?;
            let config: GrokConfig = serde_json::from_slice(&json)
                .map_err(|e| PyValueError::new_err(format!("the grok config: {e}")))?;
            detached(py, || RustGrok::from_config(name, &config))
                .map(Self::of)
                .map_err(|e| build_error(py, &e))
        })
    }

    /// The fields `line` holds as a `dict`, or `None` when no pattern matches.
    ///
    /// A capture typed `:int`, `:float` or `:boolean` is an `int`, `float` or `bool` where its text
    /// reads as one, and any other is a `str`. A name captured twice is a `list` of its values. A
    /// nested name is written `a.b`, as grok's `[a][b]` is.
    fn parse<'py>(&self, line: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyDict>>> {
        guarded(|| {
            let py = line.py();
            let bytes = line_bytes(line)?;
            let (won, fields) = self.run(py, &bytes, take_buffers())?;
            let dict = won.map(|_| self.dict_of(py, &fields)).transpose();
            give_back(fields);
            dict
        })
    }

    /// `parse`, with the place in the list of the pattern that matched: `(index, fields)`.
    fn parse_indexed<'py>(
        &self,
        line: &Bound<'py, PyAny>,
    ) -> PyResult<Option<(usize, Bound<'py, PyDict>)>> {
        guarded(|| {
            let py = line.py();
            let bytes = line_bytes(line)?;
            let (won, fields) = self.run(py, &bytes, take_buffers())?;
            let dict = won
                .map(|at| self.dict_of(py, &fields).map(|d| (at, d)))
                .transpose();
            give_back(fields);
            dict
        })
    }

    /// `parse` of each of `lines`, in order, one buffer reused across them.
    fn parse_many<'py>(&self, lines: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let py = lines.py();
            if lines.is_instance_of::<PyString>() || lines.is_instance_of::<PyBytes>() {
                return Err(PyTypeError::new_err(
                    "lines is an iterable of bytes or str, not one",
                ));
            }
            let out = PyList::empty(py);
            let mut buffers = FieldBuffers::new();
            for line in lines.try_iter()? {
                let line = line?;
                let bytes = line_bytes(&line)?;
                let (won, fields) = self.run(py, &bytes, buffers)?;
                match won {
                    Some(_) => out.append(self.dict_of(py, &fields)?)?,
                    None => out.append(py.None())?,
                }
                buffers = fields.close();
            }
            Ok(out)
        })
    }

    /// The registered name.
    #[getter]
    fn name(&self) -> &str {
        self.inner.name()
    }

    /// The slowest tier any pattern runs on: `Field`, `Regex` or `Backtracking`.
    #[getter]
    fn tier(&self) -> String {
        self.inner.tier().to_string()
    }

    /// Per pattern, what kept it on the regex, `None` for one that lowered. A pattern that lowered
    /// still runs on the regex when another in its list doesn't, and `explain` says so.
    #[getter]
    fn blocked(&self) -> Vec<Option<&'static str>> {
        self.inner.blocked().to_vec()
    }

    /// What a line costs the parser, as a `Cost`, or `None` for a list of
    /// patterns or one on the backtracking engine.
    fn cost(&self) -> Option<Cost> {
        self.inner.cost().map(|inner| Cost { inner })
    }

    /// The literals a line must meet for the parser to take it.
    fn signature(&self) -> Signature {
        Signature {
            inner: self.inner.signature().clone(),
        }
    }

    /// Each pattern's plan, one line apiece: lowered, or what kept it on the regex with a rewrite
    /// that would lower it, then its expanded regex.
    fn explain(&self) -> String {
        self.inner.explain()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let name = PyString::new(py, self.inner.name()).repr()?;
        Ok(format!("Grok({name})"))
    }
}

/// `pattern` as a regex with one numbered group a capture: an `Expanded(regex, captures)`.
///
/// The regex is grok's exact reading, a field's lookarounds and a PCRE possessive repeat as written,
/// so it runs on an engine that has them. `library` is the stock definitions by default.
#[pyfunction]
#[pyo3(signature = (pattern, *, library=None, dialect="rust"))]
fn expand<'py>(
    py: Python<'py>,
    pattern: &str,
    library: Option<PyRef<'_, Library>>,
    dialect: &str,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let library = library.map_or_else(RustLibrary::default, |library| library.snapshot());
        let dialect = dialect_of(dialect)?;
        let RustExpanded {
            regex, captures, ..
        } = expand_pattern(pattern, &library, dialect).map_err(|e| grok_error(&e))?;
        let rows = captures
            .iter()
            .map(|c| capture_row(py, c))
            .collect::<PyResult<Vec<_>>>()?;
        py.import("grippo._grok")?
            .getattr("Expanded")?
            .call1((regex, PyList::new(py, rows)?))
    })
}

/// The grok regex for a `strptime` layout such as `%Y-%m-%d %H:%M:%S`.
#[pyfunction]
fn date_pattern(format: &str) -> PyResult<String> {
    guarded(|| date_format(format).map_err(|e| grok_error(&e)))
}

/// The grok regex for a chrono layout such as `%Y-%m-%dT%H:%M:%S%.f%:z`.
#[pyfunction]
fn chrono_date_pattern(format: &str) -> PyResult<String> {
    guarded(|| chrono_pattern(format).map_err(|e| grok_error(&e)))
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Library>() <= 16);
const _: () = assert!(std::mem::align_of::<Grok>() <= 16);
