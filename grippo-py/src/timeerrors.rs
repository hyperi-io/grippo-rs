// Project:   grippo
// File:      grippo-py/src/timeerrors.rs
// Purpose:   A time read or format failure raised as grippo.time's exceptions
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `TimeError`, `RangeError`, `ZoneError` and `FormatError` from
//! `grippo._errors`, raised with the kind and detail grippo gives.

use grippo::time::{FormatError as RustFormat, RangeError as RustRange, TimeError as RustTime};
use grippo::time::{Resolution, ZoneError as RustZone};
use pyo3::PyErr;

use crate::errors::classed;

pyo3::import_exception!(grippo._errors, TimeError);
pyo3::import_exception!(grippo._errors, RangeError);
pyo3::import_exception!(grippo._errors, ZoneError);
pyo3::import_exception!(grippo._errors, FormatError);

/// `error` as the exception of its kind, with `kind` and a `detail` where it has one.
pub fn time_error(error: &RustTime) -> PyErr {
    classed(time_raised(error), error)
}

fn time_raised(error: &RustTime) -> PyErr {
    let message = error.to_string();
    match error {
        RustTime::Shape(_) => TimeError::new_err((message, "shape", None::<&str>)),
        RustTime::NoYear => TimeError::new_err((message, "no_year", None::<&str>)),
        RustTime::Syntax(_) => TimeError::new_err((message, "syntax", None::<&str>)),
        RustTime::Range(range) => RangeError::new_err((message, "range", Some(range_name(*range)))),
        RustTime::Never => TimeError::new_err((message, "never", None::<&str>)),
        RustTime::UnitNeeded => TimeError::new_err((message, "unit_needed", None::<&str>)),
        RustTime::Dst(found) => TimeError::new_err((message, "dst", Some(resolution_name(*found)))),
        RustTime::Zone(zone) => ZoneError::new_err((message, "zone", Some(zone_name(zone)))),
        _ => TimeError::new_err((message, "other", None::<&str>)),
    }
}

/// A format that didn't build, as `FormatError`.
pub fn format_error(error: &RustFormat) -> PyErr {
    let kind = match error {
        RustFormat::Directive(_) => "directive",
        RustFormat::Pattern { .. } => "pattern",
        _ => "other",
    };
    classed(FormatError::new_err((error.to_string(), kind)), error)
}

const fn range_name(range: RustRange) -> &'static str {
    match range {
        RustRange::Year => "year",
        RustRange::Month => "month",
        RustRange::Day => "day",
        RustRange::Hour => "hour",
        RustRange::Minute => "minute",
        RustRange::Second => "second",
        RustRange::Offset => "offset",
        RustRange::Instant => "instant",
        RustRange::Field => "field",
        RustRange::Impossible => "impossible",
        RustRange::Incomplete => "incomplete",
        _ => "other",
    }
}

fn resolution_name(found: Resolution) -> &'static str {
    match found {
        Resolution::Unique => "unique",
        Resolution::Fold => "fold",
        Resolution::Gap => "gap",
        _ => "other",
    }
}

const fn zone_name(zone: &RustZone) -> &'static str {
    match zone {
        RustZone::Unknown => "unknown",
        RustZone::NoSystemZone => "no_system_zone",
        RustZone::Ambiguous { .. } => "ambiguous",
        _ => "other",
    }
}
