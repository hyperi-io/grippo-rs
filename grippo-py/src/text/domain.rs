// Project:   grippo
// File:      grippo-py/src/text/domain.rs
// Purpose:   A host name split at its public suffix
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.domain`: a host name split into suffix, registrable domain and subdomain.

use grippo::domain::{self, Case, DomainRules, DomainSplit, NameIsSuffix, SuffixKind, TrailingDot};
use pyo3::types::{PyModule, PyModuleMethods, PyString};
use pyo3::{Bound, PyAny, PyResult, Python, pyfunction, wrap_pyfunction};

use crate::arguments::{Row, named};
use crate::errors::guarded;
use crate::fields::readable;

/// Add `split` and `split_with` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(split, m)?)?;
    m.add_function(wrap_pyfunction!(split_with, m)?)
}

/// A `DomainSplit(suffix, registrable, subdomain, kind)` row.
fn split_row<'py>(py: Python<'py>, found: &DomainSplit<'_>) -> PyResult<Bound<'py, PyAny>> {
    let kind = match found.kind {
        SuffixKind::Icann => "icann",
        SuffixKind::Private => "private",
        _ => "unlisted",
    };
    static SPLIT: Row = Row::new("grippo._text_types", "DomainSplit");
    let fields = (found.suffix, found.registrable, found.subdomain, kind);
    SPLIT.of(py, fields)
}

/// `name` split at its public suffix, `case` `fold` to fold ASCII letters for the lookup or
/// `as_given` to look the bytes up as written. `None` for an empty name, one past 253 bytes
/// or one that starts with a dot.
#[pyfunction(name = "domain_split")]
#[pyo3(signature = (name, *, case="fold"))]
fn split<'py>(
    py: Python<'py>,
    name: &Bound<'py, PyString>,
    case: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let cases = [("fold", Case::Fold), ("as_given", Case::AsGiven)];
        let case = named(&cases, "case", case)?;
        let name = readable(name)?;
        domain::split(&name, case)
            .map(|found| split_row(py, &found))
            .transpose()
    })
}

/// `name` split under rules: `name_is_suffix` is what a name that is itself a suffix gives
/// (`suffix_only`, `whole` or `error`), and `trailing_dot` what one trailing dot does
/// (`strip`, `keep` or `error`). ASCII letters are folded for the lookup.
#[pyfunction(name = "domain_split_with")]
#[pyo3(signature = (name, *, name_is_suffix="suffix_only", trailing_dot="strip"))]
fn split_with<'py>(
    py: Python<'py>,
    name: &Bound<'py, PyString>,
    name_is_suffix: &str,
    trailing_dot: &str,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    guarded(|| {
        let suffixes = [
            ("suffix_only", NameIsSuffix::SuffixOnly),
            ("whole", NameIsSuffix::Whole),
            ("error", NameIsSuffix::Error),
        ];
        let dots = [
            ("strip", TrailingDot::Strip),
            ("keep", TrailingDot::Keep),
            ("error", TrailingDot::Error),
        ];
        let name_is_suffix = named(&suffixes, "name_is_suffix", name_is_suffix)?;
        let trailing_dot = named(&dots, "trailing_dot", trailing_dot)?;
        let rules = DomainRules::DEFAULT
            .with_name_is_suffix(name_is_suffix)
            .with_trailing_dot(trailing_dot);
        let name = readable(name)?;
        domain::split_with(&name, rules)
            .map(|found| split_row(py, &found))
            .transpose()
    })
}
