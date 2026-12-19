// Project:   grippo
// File:      grippo-py/src/text/convert.rs
// Purpose:   Field text and Python values read as an integer, a float, a boolean or an IP address
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.convert`: the readings of grippo's `convert`, Rust's and Java's.

use std::borrow::Cow;

use grippo::convert::{
    self, ConvertError as RustError, IntSyntax, IpText, Width, java as java_convert,
};
use grippo::expr::Value;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyDict, PyFloat, PyFloatMethods, PyInt, PyList, PyModule,
    PyModuleMethods, PyString, PyTuple, PyTypeMethods,
};
use pyo3::{Bound, PyAny, PyErr, PyResult, Python, pyfunction, wrap_pyfunction};

use super::{ConvertError, choice, row};
use crate::errors::{classed, guarded};
use crate::fields::readable;

/// Add the conversions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_int, m)?)?;
    m.add_function(wrap_pyfunction!(parse_float, m)?)?;
    m.add_function(wrap_pyfunction!(parse_bool, m)?)?;
    m.add_function(wrap_pyfunction!(parse_ip, m)?)?;
    m.add_function(wrap_pyfunction!(to_int, m)?)?;
    m.add_function(wrap_pyfunction!(to_float, m)?)?;
    m.add_function(wrap_pyfunction!(to_bool, m)?)?;
    m.add_function(wrap_pyfunction!(to_ip, m)?)?;
    m.add_function(wrap_pyfunction!(truncate, m)?)?;
    m.add_function(wrap_pyfunction!(java_format_double, m)?)?;
    m.add_function(wrap_pyfunction!(java_trim, m)?)?;
    m.add_function(wrap_pyfunction!(narrow, m)?)
}

/// The exception for a conversion that failed: its message and a `kind`.
fn convert_error(error: RustError) -> PyErr {
    let kind = match error {
        RustError::NotInteger => "not_integer",
        RustError::OutOfRange => "out_of_range",
        RustError::NotFloat => "not_float",
        RustError::NotBoolean => "not_boolean",
        RustError::NotIp => "not_ip",
        _ => "other",
    };
    classed(ConvertError::new_err((error.to_string(), kind)), &error)
}

/// `width` bits as a [`Width`].
fn width_of(bits: u32) -> PyResult<Width> {
    match bits {
        32 => Ok(Width::Single),
        64 => Ok(Width::Double),
        other => Err(PyValueError::new_err(format!(
            "width is 32 or 64, not {other}"
        ))),
    }
}

/// An `IpText(text, addr)` row.
fn ip_row<'py>(py: Python<'py>, found: &IpText<'_>) -> PyResult<Bound<'py, PyAny>> {
    row(py, "IpText")?.call1((found.text, found.addr.to_string()))
}

const SYNTAX_INT: &[&str] = &[
    "hex_or_decimal",
    "auto_radix",
    "decimal",
    "java",
    "java_decode",
];
const SYNTAX_PLAIN: &[&str] = &["rust", "java"];

/// `text` as an `int`: `hex_or_decimal` reads `0x` hex or decimal after trimming, `auto_radix`
/// reads the base from its prefix, `decimal` reads decimal only, `java` reads the
/// `0x` and `-0x` forms of `Long.decode` and the rest as `Long.parseLong`, and `java_decode`
/// reads `Long.decode` whole. Only `hex_or_decimal` trims.
#[pyfunction(name = "convert_parse_int")]
#[pyo3(signature = (text, *, syntax="hex_or_decimal"))]
fn parse_int(text: &Bound<'_, PyString>, syntax: &str) -> PyResult<i64> {
    guarded(|| {
        let which = choice("syntax", syntax, SYNTAX_INT)?;
        let text = readable(text)?;
        match which {
            0 => convert::parse_int(&text),
            1 => convert::parse_int_as(&text, IntSyntax::AutoRadix),
            2 => convert::parse_int_as(&text, IntSyntax::DecimalOnly),
            3 => java_convert::parse_int(&text),
            _ => java_convert::decode(&text),
        }
        .map_err(convert_error)
    })
}

/// `value` as Java's `Double.toString` writes it.
#[pyfunction(name = "convert_java_format_double")]
fn java_format_double(value: f64) -> String {
    java_convert::format_double(value)
}

/// `text` without the characters up to U+0020 at both ends, as Java's `String.trim` removes them.
#[pyfunction(name = "convert_java_trim")]
fn java_trim(text: &Bound<'_, PyString>) -> PyResult<String> {
    guarded(|| Ok(java_convert::trim(&readable(text)?).to_owned()))
}

/// `text` as a `float` held at `width` bits, 32 or 64, in `rust` or `java` syntax.
#[pyfunction(name = "convert_parse_float")]
#[pyo3(signature = (text, *, width=64, syntax="rust"))]
fn parse_float(text: &Bound<'_, PyString>, width: u32, syntax: &str) -> PyResult<f64> {
    guarded(|| {
        let which = choice("syntax", syntax, SYNTAX_PLAIN)?;
        let width = width_of(width)?;
        let text = readable(text)?;
        if which == 0 {
            convert::parse_float(&text, width)
        } else {
            java_convert::parse_float(&text, width)
        }
        .map_err(convert_error)
    })
}

/// `text` as a `bool`, `true` or `false` in any ASCII case.
#[pyfunction(name = "convert_parse_bool")]
#[pyo3(signature = (text, *, syntax="rust"))]
fn parse_bool(text: &Bound<'_, PyString>, syntax: &str) -> PyResult<bool> {
    guarded(|| {
        let which = choice("syntax", syntax, SYNTAX_PLAIN)?;
        let text = readable(text)?;
        if which == 0 {
            convert::parse_bool(&text)
        } else {
            java_convert::parse_bool(&text)
        }
        .map_err(convert_error)
    })
}

/// `text` as an IP address: an `IpText(text, addr)`.
#[pyfunction(name = "convert_parse_ip")]
#[pyo3(signature = (text, *, syntax="rust"))]
fn parse_ip<'py>(
    py: Python<'py>,
    text: &Bound<'py, PyString>,
    syntax: &str,
) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let which = choice("syntax", syntax, SYNTAX_PLAIN)?;
        let text = readable(text)?;
        let found = if which == 0 {
            convert::parse_ip(&text)
        } else {
            java_convert::parse_ip(&text)
        }
        .map_err(convert_error)?;
        ip_row(py, &found)
    })
}

/// A Python value as the `Value` grippo converts, or the error a kind of conversion gives it.
fn value_of<'a>(value: &'a Bound<'_, PyAny>) -> PyResult<Value<'a>> {
    if value.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(flag) = value.cast::<PyBool>() {
        return Ok(Value::Bool(flag.is_true()));
    }
    if value.is_instance_of::<PyInt>() {
        if let Ok(n) = value.extract::<i64>() {
            return Ok(Value::Int(n));
        }
        return value
            .extract::<u64>()
            .map(Value::UInt)
            .map_err(|_| convert_error(RustError::OutOfRange));
    }
    if let Ok(x) = value.cast::<PyFloat>() {
        return Ok(Value::Float(x.value()));
    }
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(Value::Str(readable(text)?));
    }
    if value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>() {
        return Ok(Value::List(Cow::Borrowed("[]")));
    }
    if value.is_instance_of::<PyDict>() {
        return Ok(Value::Map(Cow::Borrowed("{}")));
    }
    Err(PyTypeError::new_err(format!(
        "a {} is not a value grippo converts",
        value.get_type().name()?
    )))
}

/// `value` as an `int`: an `int`, or a `str` read as `parse_int` reads it. A float is never
/// whole here, so use `truncate`.
#[pyfunction(name = "convert_to_int")]
fn to_int(value: &Bound<'_, PyAny>) -> PyResult<i64> {
    guarded(|| {
        let value = value_of(value)?;
        convert::int(&value).map_err(convert_error)
    })
}

/// `value` as a `float` held at `width` bits.
#[pyfunction(name = "convert_to_float")]
#[pyo3(signature = (value, *, width=64))]
fn to_float(value: &Bound<'_, PyAny>, width: u32) -> PyResult<f64> {
    guarded(|| {
        let width = width_of(width)?;
        let value = value_of(value)?;
        convert::float(&value, width).map_err(convert_error)
    })
}

/// `value` as a `bool`: a `bool`, or a `str` read as `parse_bool` reads it.
#[pyfunction(name = "convert_to_bool")]
fn to_bool(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    guarded(|| {
        let value = value_of(value)?;
        convert::bool(&value).map_err(convert_error)
    })
}

/// `value` as an IP address: an `IpText(text, addr)`, for a `str` only.
#[pyfunction(name = "convert_to_ip")]
fn to_ip<'py>(py: Python<'py>, value: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    guarded(|| {
        let value = value_of(value)?;
        let found = convert::ip(&value).map_err(convert_error)?;
        ip_row(py, &found)
    })
}

/// `value` cut toward zero to an `int`.
#[pyfunction(name = "convert_truncate")]
fn truncate(value: f64) -> PyResult<i64> {
    guarded(|| convert::truncate(value).map_err(convert_error))
}

/// `value` held at `width` bits: 32 gives the `float` nearest the shortest decimal of the
/// single, so `0.1` stays `0.1`.
#[pyfunction(name = "convert_narrow")]
#[pyo3(signature = (value, *, width=64))]
fn narrow(value: f64, width: u32) -> PyResult<f64> {
    guarded(|| Ok(convert::narrow(value, width_of(width)?)))
}
