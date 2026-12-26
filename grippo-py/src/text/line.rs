// Project:   grippo
// File:      grippo-py/src/text/line.rs
// Purpose:   Text cleaned and filled in: white space, line breaks and `${NAME}`
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.text`: `escape_line_breaks`, `collapse_whitespace`, `expand_vars` and the code names.

use std::borrow::Cow;

use pyo3::types::{
    PyAny, PyAnyMethods, PyList, PyModule, PyModuleMethods, PyString, PyStringMethods,
};
use pyo3::{Bound, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::errors::guarded;
use crate::fields::readable;
use crate::gil::detached_over;
use crate::scrub_more::Text;

/// Add the text functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(escape_line_breaks, m)?)?;
    m.add_function(wrap_pyfunction!(collapse_whitespace, m)?)?;
    m.add_function(wrap_pyfunction!(expand_vars, m)?)?;
    m.add_function(wrap_pyfunction!(name_words, m)?)?;
    m.add_function(wrap_pyfunction!(to_camel_case, m)?)?;
    m.add_function(wrap_pyfunction!(to_kebab_case, m)?)?;
    m.add_function(wrap_pyfunction!(to_pascal_case, m)?)?;
    m.add_function(wrap_pyfunction!(to_snake_case, m)?)
}

/// `line` with each C1 control and each U+2028 or U+2029 written as a `\uXXXX` escape, in the
/// type it came in.
#[pyfunction(name = "text_escape_line_breaks")]
fn escape_line_breaks<'py>(
    py: Python<'py>,
    line: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let text = Text::of(line)?;
        let bytes = text.bytes()?;
        let escaped = detached_over(py, bytes.len(), || {
            match grippo::text::escape_line_breaks(&bytes) {
                Cow::Borrowed(_) => None,
                Cow::Owned(out) => Some(out),
            }
        });
        text.answer(escaped)
    })
}

/// `new` as a `str`, or `text` itself where nothing in it changed, which a lone surrogate read as
/// U+FFFD did.
pub fn or_same<'py>(text: &Bound<'py, PyString>, hay: &str, new: &str) -> Bound<'py, PyString> {
    // Text left alone is mostly `hay` itself.
    if (std::ptr::eq(new, hay) || new == hay) && text.to_str().is_ok() {
        return text.clone();
    }
    PyString::new(text.py(), new)
}

/// `text` with each run of white space as one space and none at either end.
#[pyfunction(name = "text_collapse_whitespace")]
fn collapse_whitespace<'py>(text: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
    guarded(|| {
        let hay = readable(text)?;
        let work = || grippo::text::collapse_whitespace(&hay);
        let new = detached_over(text.py(), hay.len(), work);
        Ok(or_same(text, &hay, &new))
    })
}

/// `text` with each `$NAME` and `${NAME}` replaced by what `value` returns for the name.
#[pyfunction(name = "text_expand_vars")]
fn expand_vars<'py>(
    text: &Bound<'py, PyString>,
    value: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyString>> {
    guarded(|| {
        let hay = readable(text)?;
        let mut failed = None;
        let new = grippo::text::expand_vars(&hay, |name| {
            if failed.is_some() {
                return None;
            }
            let answer = value
                .call1((name,))
                .and_then(|v| v.extract::<Option<String>>());
            answer.unwrap_or_else(|error| {
                failed = Some(error);
                None
            })
        });
        failed.map_or_else(|| Ok(or_same(text, &hay, &new)), Err)
    })
}

/// The words of `name`, as written.
#[pyfunction(name = "text_name_words")]
fn name_words<'py>(name: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyList>> {
    guarded(|| {
        let hay = readable(name)?;
        let words: Vec<_> = grippo::text::name_words(&hay).collect();
        PyList::new(name.py(), words)
    })
}

/// `name` in camel case.
#[pyfunction(name = "text_to_camel_case")]
fn to_camel_case<'py>(name: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
    in_case(name, grippo::text::to_camel_case)
}

/// `name` in kebab case.
#[pyfunction(name = "text_to_kebab_case")]
fn to_kebab_case<'py>(name: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
    in_case(name, grippo::text::to_kebab_case)
}

/// `name` in pascal case.
#[pyfunction(name = "text_to_pascal_case")]
fn to_pascal_case<'py>(name: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
    in_case(name, grippo::text::to_pascal_case)
}

/// `name` in snake case.
#[pyfunction(name = "text_to_snake_case")]
fn to_snake_case<'py>(name: &Bound<'py, PyString>) -> PyResult<Bound<'py, PyString>> {
    in_case(name, grippo::text::to_snake_case)
}

fn in_case<'py>(
    name: &Bound<'py, PyString>,
    case: fn(&str) -> Cow<'_, str>,
) -> PyResult<Bound<'py, PyString>> {
    guarded(|| {
        let hay = readable(name)?;
        Ok(or_same(name, &hay, &case(&hay)))
    })
}
