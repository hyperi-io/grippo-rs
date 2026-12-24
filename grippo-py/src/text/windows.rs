// Project:   grippo
// File:      grippo-py/src/text/windows.rs
// Purpose:   A Windows command line split into arguments as the C runtime and PowerShell read it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.windows`: the spans and values of a command line's arguments.

use std::ops::Range;

use grippo::windows::{self, Arg, Crt, PairCloses, powershell};
use pyo3::types::{PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::arguments::{Row, named};
use crate::errors::guarded;
use crate::fields::readable;
use crate::gil::detached_over;
use crate::indices::Indices;

/// Add the command-line readers to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(argv, m)?)?;
    m.add_function(wrap_pyfunction!(normalized, m)?)?;
    m.add_function(wrap_pyfunction!(powershell_args, m)?)?;
    m.add_function(wrap_pyfunction!(powershell_normalized, m)?)
}

/// Whether `""` closes a quoted run under each rule.
const RULES: [(&str, bool); 2] = [("crt", false), ("pair_closes", true)];

/// `(start, end)` spans as `str` indices.
fn spans(text: &str, spans: &[Range<usize>]) -> Vec<(usize, usize)> {
    let mut index = Indices::new(text.as_bytes());
    spans
        .iter()
        .map(|span| (index.of(span.start), index.of(span.end)))
        .collect()
}

/// An `Arg(span, value)` for each of `args`, spans in `str` indices.
fn arg_rows<'py>(
    py: Python<'py>,
    text: &str,
    args: &[Arg<'_>],
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    static ARG: Row = Row::new("grippo._text_types", "Arg");
    let mut index = Indices::new(text.as_bytes());
    args.iter()
        .map(|a| {
            let span = (index.of(a.span.start), index.of(a.span.end));
            ARG.of(py, (span, &*a.value))
        })
        .collect()
}

/// The spans of `line`'s arguments as the Microsoft C runtime reads them, the program name
/// first, each `(start, end)` in `str` indices. `rule` says what `""` inside a quoted run
/// reads as: `crt` (one literal quote, the run stays open) or `pair_closes` (the pair closes
/// the run, as Go reads it).
#[pyfunction(name = "windows_argv")]
#[pyo3(signature = (line, *, rule="crt"))]
fn argv(line: &Bound<'_, PyString>, rule: &str) -> PyResult<Vec<(usize, usize)>> {
    guarded(|| {
        let pair = named(&RULES, "rule", rule)?;
        let hay = readable(line)?;
        let found: Vec<Range<usize>> = detached_over(line.py(), hay.len(), || {
            if pair {
                windows::argv_as::<PairCloses>(&hay).collect()
            } else {
                windows::argv_as::<Crt>(&hay).collect()
            }
        });
        Ok(spans(&hay, &found))
    })
}

/// `line`'s arguments with the values the program receives: an `Arg(span, value)` each, read
/// by `rule` as `argv` reads it.
#[pyfunction(name = "windows_normalized")]
#[pyo3(signature = (line, *, rule="crt"))]
fn normalized<'py>(
    py: Python<'py>,
    line: &Bound<'py, PyString>,
    rule: &str,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    guarded(|| {
        let pair = named(&RULES, "rule", rule)?;
        let hay = readable(line)?;
        let found: Vec<Arg<'_>> = detached_over(py, hay.len(), || {
            if pair {
                windows::normalized_as::<PairCloses>(&hay).collect()
            } else {
                windows::normalized_as::<Crt>(&hay).collect()
            }
        });
        arg_rows(py, &hay, &found)
    })
}

/// The spans of the words of `text`, a PowerShell command text, each `(start, end)` in `str`
/// indices.
#[pyfunction(name = "windows_powershell_args")]
fn powershell_args(text: &Bound<'_, PyString>) -> PyResult<Vec<(usize, usize)>> {
    guarded(|| {
        let hay = readable(text)?;
        let found: Vec<Range<usize>> =
            detached_over(text.py(), hay.len(), || powershell::args(&hay).collect());
        Ok(spans(&hay, &found))
    })
}

/// The words of `text` with the values PowerShell reads from them: an `Arg(span, value)` each.
#[pyfunction(name = "windows_powershell_normalized")]
fn powershell_normalized<'py>(
    py: Python<'py>,
    text: &Bound<'py, PyString>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    guarded(|| {
        let hay = readable(text)?;
        let found: Vec<Arg<'_>> =
            detached_over(py, hay.len(), || powershell::normalized(&hay).collect());
        arg_rows(py, &hay, &found)
    })
}
