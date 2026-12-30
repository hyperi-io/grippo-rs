// Project:   grippo
// File:      grippo-py/src/arguments.rs
// Purpose:   The readings of an argument every module shares, and the rows a call gives back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An iterable of texts, a `str` or `bytes`, a word for a setting, and the
//! package's named tuples.

use std::borrow::Cow;

use grippo::__private::Brief;
use grippo::Hint;
use grippo::number::NumberReading;
use grippo::strmatch::Dialect;
use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::sync::PyOnceLock;
use pyo3::sync::critical_section::with_critical_section;
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyInt, PyIterator, PyList, PySet,
    PyString, PyStringMethods, PyTuple, PyType, PyTypeMethods,
};
use pyo3::{Bound, IntoPyObject, Py, PyAny, PyErr, PyResult, PyTypeInfo, Python};

use crate::fields::readable;

/// A `TypeError` saying `wanted` where `given` is one `str`, which would read as its characters.
pub fn not_one_str(given: &Bound<'_, PyAny>, wanted: &'static str) -> PyResult<()> {
    if given.is_instance_of::<PyString>() {
        return Err(PyTypeError::new_err(wanted));
    }
    Ok(())
}

/// The items of `given`, which is [`not_one_str`].
pub fn each<'py>(
    given: &Bound<'py, PyAny>,
    wanted: &'static str,
) -> PyResult<Bound<'py, PyIterator>> {
    not_one_str(given, wanted)?;
    items_of(given)
}

/// The items of `given`, a dict's keys or a set's members copied first, as another thread that
/// changes one ends a walk of it on free-threaded Python.
pub fn items_of<'py>(given: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyIterator>> {
    if let Ok(dict) = given.cast_exact::<PyDict>() {
        return dict.keys().try_iter();
    }
    if given.is_exact_instance_of::<PySet>() {
        // `list` locks the set and keeps its order, which `set.copy` may not.
        return given.py().get_type::<PyList>().call1((given,))?.try_iter();
    }
    given.try_iter()
}

/// A key and its value, as Python holds them.
pub type Entry<'py> = (Bound<'py, PyAny>, Bound<'py, PyAny>);

/// The first `most` entries of `dict` and its length, both read before another thread can change
/// it. No Python code runs here, as that could let another thread in.
pub fn entries<'py>(dict: &Bound<'py, PyDict>, most: usize) -> (Vec<Entry<'py>>, usize) {
    with_critical_section(dict, || (dict.iter().take(most).collect(), dict.len()))
}

/// The `str`s of `given`, as [`each`] reads it.
pub fn strings(given: &Bound<'_, PyAny>, wanted: &'static str) -> PyResult<Vec<String>> {
    read_each(each(given, wanted)?, |item| item.extract())
}

/// What `read` makes of each of `items`, in order.
///
/// A `collect` asks Python for a length first, which costs more than reading a few items.
pub fn read_each<'py, T>(
    items: Bound<'py, PyIterator>,
    mut read: impl FnMut(Bound<'py, PyAny>) -> PyResult<T>,
) -> PyResult<Vec<T>> {
    let mut out = Vec::new();
    for item in items {
        out.push(read(item?)?);
    }
    Ok(out)
}

/// `given` as a `T`, for a kind it may well not be: a `cast` that fails builds its error first.
#[inline]
pub fn as_kind<'a, 'py, T: PyTypeInfo>(given: &'a Bound<'py, PyAny>) -> Option<&'a Bound<'py, T>> {
    if given.is_instance_of::<T>() {
        given.cast().ok()
    } else {
        None
    }
}

/// `given` as UTF-8, a lone surrogate read as U+FFFD, or `None` where it is no `str` or `bytes`.
#[inline]
pub fn text<'a>(given: &'a Bound<'_, PyAny>) -> PyResult<Option<Cow<'a, [u8]>>> {
    if let Some(bytes) = as_kind::<PyBytes>(given) {
        return Ok(Some(Cow::Borrowed(bytes.as_bytes())));
    }
    let Ok(text) = given.cast::<PyString>() else {
        return Ok(None);
    };
    if let Ok(utf8) = text.to_str() {
        return Ok(Some(Cow::Borrowed(utf8.as_bytes())));
    }
    Ok(Some(Cow::Owned(readable(text)?.into_owned().into_bytes())))
}

/// `text` as an `int` of any size where it is a sign and ASCII digits alone. `int` itself also
/// takes spaces, `_` and the digits of other scripts.
pub fn whole_number<'py>(py: Python<'py>, text: &[u8]) -> Option<Bound<'py, PyAny>> {
    let digits = text.strip_prefix(b"-").or_else(|| text.strip_prefix(b"+"));
    if !digits.unwrap_or(text).iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?;
    py.get_type::<PyInt>().call1((text,)).ok()
}

/// An `int` argument, any past an `i64` read as `i64::MAX`, which the caller's range refuses.
pub fn whole(given: &Bound<'_, PyAny>) -> PyResult<i64> {
    given.extract().or_else(|e: PyErr| {
        if e.is_instance_of::<PyOverflowError>(given.py()) {
            Ok(i64::MAX)
        } else {
            Err(e)
        }
    })
}

/// The `TypeError` for `given`, `wanted` saying what is taken: `a line is bytes or str`.
pub fn wrong_type(given: &Bound<'_, PyAny>, wanted: &str) -> PyErr {
    match given.get_type().name() {
        Ok(name) => {
            PyTypeError::new_err(format!("{wanted}, not {}", Brief(name.to_string_lossy())))
        }
        Err(e) => e,
    }
}

pub static HINTS: [(&str, Hint); 7] = [
    ("text", Hint::Text),
    ("int", Hint::Int),
    ("float", Hint::Float),
    ("bool", Hint::Bool),
    ("ip", Hint::Ip),
    ("timestamp", Hint::Timestamp),
    ("json", Hint::Json),
];

pub static DIALECTS: [(&str, Dialect); 6] = [
    ("rust", Dialect::Rust),
    ("java", Dialect::Java),
    ("oniguruma", Dialect::Oniguruma),
    ("javascript", Dialect::JavaScript),
    ("python", Dialect::Python),
    ("pcre", Dialect::Pcre),
];

pub static READINGS: [(&str, NumberReading); 2] =
    [("exact", NumberReading::Exact), ("cel", NumberReading::Cel)];

/// The value `word` stands for in `table`, or a `ValueError` listing the words `setting` takes.
#[inline]
pub fn named<T: Copy>(table: &[(&str, T)], setting: &str, word: &str) -> PyResult<T> {
    for &(known, value) in table {
        // A default is most often the table's own literal. Any other word is compared a byte at a
        // time, as a call to compare a short one costs more.
        if std::ptr::eq(known, word)
            || (known.len() == word.len() && known.bytes().eq(word.bytes()))
        {
            return Ok(value);
        }
    }
    let known: Vec<&str> = table.iter().map(|&(known, _)| known).collect();
    Err(unknown(&known, setting, word))
}

#[cold]
#[inline(never)]
fn unknown(known: &[&str], setting: &str, word: &str) -> PyErr {
    let known = known.join(", ");
    PyValueError::new_err(format!(
        "{setting} is one of {known}, not {:?}",
        Brief(word)
    ))
}

/// The word `value` has in `table`, `other` for one a later grippo adds.
pub fn word_for<T: PartialEq>(table: &[(&'static str, T)], value: &T) -> &'static str {
    table
        .iter()
        .find(|(_, known)| known == value)
        .map_or("other", |&(word, _)| word)
}

/// What `known` holds, which `find` gives the first time.
///
/// `find` may run an import hook that calls back into grippo, so it runs with no lock held.
#[inline]
pub fn once<'a, T>(
    known: &'a PyOnceLock<T>,
    py: Python<'_>,
    find: impl FnOnce() -> PyResult<T>,
) -> PyResult<&'a T> {
    if let Some(found) = known.get(py) {
        return Ok(found);
    }
    let found = find()?;
    Ok(known.get_or_init(py, || found))
}

/// The class `name` of `module`, looked up [`once`].
#[inline]
pub fn class<'a, 'py>(
    known: &'a PyOnceLock<Py<PyType>>,
    py: Python<'py>,
    module: &str,
    name: &str,
) -> PyResult<&'a Bound<'py, PyType>> {
    once(known, py, || find_class(py, module, name)).map(|class| class.bind(py))
}

#[cold]
#[inline(never)]
fn find_class(py: Python<'_>, module: &str, name: &str) -> PyResult<Py<PyType>> {
    Ok(py.import(module)?.getattr(name)?.cast_into()?.unbind())
}

/// A named tuple of the package, looked up once.
pub struct Row {
    module: &'static str,
    name: &'static str,
    /// The class, and the `tuple.__new__` its own `__new__` calls.
    class: PyOnceLock<(Py<PyType>, Py<PyAny>)>,
}

impl Row {
    pub const fn new(module: &'static str, name: &'static str) -> Self {
        Self {
            module,
            name,
            class: PyOnceLock::new(),
        }
    }

    /// The row of `fields`, one for each of the class's own.
    pub fn of<'py, F>(&self, py: Python<'py>, fields: F) -> PyResult<Bound<'py, PyAny>>
    where
        F: IntoPyObject<'py, Target = PyTuple, Output = Bound<'py, PyTuple>, Error = PyErr>,
    {
        self.made(&fields.into_pyobject(py)?)
    }

    fn made<'py>(&self, fields: &Bound<'py, PyTuple>) -> PyResult<Bound<'py, PyAny>> {
        let py = fields.py();
        let (class, new) = once(&self.class, py, || self.find(py))?;
        // The named tuple's own `__new__` is Python code that makes this call.
        new.bind(py).call1((class, fields))
    }

    #[cold]
    #[inline(never)]
    fn find(&self, py: Python<'_>) -> PyResult<(Py<PyType>, Py<PyAny>)> {
        let new = py.get_type::<PyTuple>().getattr("__new__")?;
        Ok((find_class(py, self.module, self.name)?, new.unbind()))
    }
}
