// Project:   grippo
// File:      grippo-py/src/zones.rs
// Purpose:   Time zones and instants as Python holds them: Zone, ZoneNames, datetime and timedelta
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Zone` and `ZoneNames`, and the conversions between jiff's instants and
//! zones and Python's `datetime`, `timedelta` and `zoneinfo.ZoneInfo`.

use std::borrow::Cow;

use grippo::time::{ZoneError, ZoneNames as RustNames};
use jiff::civil::{Date, DateTime};
use jiff::tz::{Offset, TimeZone};
use jiff::{SignedDuration, Timestamp};
use pyo3::exceptions::PyValueError;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyMapping, PyMappingMethods, PyModule, PyModuleMethods, PyString, PyType,
};
use pyo3::{Bound, Py, PyAny, PyErr, PyResult, Python, intern, pyclass, pymethods};

use crate::arguments::{as_kind, once, text, wrong_type};
use crate::errors::guarded;
use crate::fields::readable;
use crate::timeerrors::time_error;

/// Add `Zone` and `ZoneNames` to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Zone>()?;
    m.add_class::<ZoneNames>()
}

/// A time zone: a database zone, a fixed offset or a POSIX rule.
#[pyclass(frozen, module = "grippo.time")]
pub struct Zone {
    pub(crate) inner: TimeZone,
}

#[pymethods]
impl Zone {
    /// `text` read as `names` reads a zone setting: an alias, `UTC` or an offset such
    /// as `+10:00`, a database id such as `Australia/Sydney`, or a POSIX TZ string.
    #[new]
    #[pyo3(signature = (text, *, names=None))]
    fn new(text: &Bound<'_, PyAny>, names: Option<&Bound<'_, ZoneNames>>) -> PyResult<Self> {
        guarded(|| {
            let default = RustNames::new();
            let names = names.map_or(&default, |n| &n.get().inner);
            Ok(Self {
                inner: zone_of(text, names)?,
            })
        })
    }

    /// The database id, or `None` for a fixed offset or a POSIX rule.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.iana_name()
    }

    /// The offset in force at `at`, an aware `datetime`, a `Stamp` or an integer
    /// count of nanoseconds since 1970 UTC.
    fn offset_at<'py>(&self, at: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| {
            let ts = crate::time::instant_of(at)?;
            timedelta(at.py(), self.inner.to_offset(ts).seconds())
        })
    }

    fn __repr__(&self) -> String {
        match self.inner.iana_name() {
            Some(name) => format!("Zone('{name}')"),
            None => match self.inner.to_fixed_offset() {
                Ok(offset) => format!("Zone('{}')", offset_text(offset.seconds())),
                Err(_) => "Zone(<POSIX rule>)".to_owned(),
            },
        }
    }
}

/// How zone text reads: aliases ahead of the built-in names, and Windows zone names.
#[pyclass(frozen, module = "grippo.time")]
pub struct ZoneNames {
    pub(crate) inner: RustNames,
}

#[pymethods]
impl ZoneNames {
    /// `aliases` maps a name, in any ASCII case, to the zone it reads as.
    /// `windows` also reads a Windows zone name such as `AUS Eastern Standard Time`.
    #[new]
    #[pyo3(signature = (*, aliases=None, windows=false))]
    fn new(aliases: Option<&Bound<'_, PyMapping>>, windows: bool) -> PyResult<Self> {
        guarded(|| {
            let mut names = RustNames::new();
            if windows {
                names = names.with_windows_names();
            }
            if let Some(aliases) = aliases {
                let base = names.clone();
                for item in aliases.items()? {
                    let (name, zone): (Bound<'_, PyString>, Bound<'_, PyAny>) = item.extract()?;
                    names = names.alias(&readable(&name)?, zone_of(&zone, &base)?);
                }
            }
            Ok(Self { inner: names })
        })
    }

    /// The zone a setting or a record field names: an alias, `UTC` or an offset, a database
    /// id or link such as `US/Eastern`, then a POSIX TZ string. `EDT` and `PST` fail unless
    /// an alias names them.
    fn zone(&self, text: &Bound<'_, PyAny>) -> PyResult<Zone> {
        guarded(|| {
            Ok(Zone {
                inner: zone_of(text, &self.inner)?,
            })
        })
    }

    /// The zone text inside a stamp names, where `CET` is the fixed +01:00 that was in
    /// force when the stamp was written, and an ambiguous name such as `IST` is an error.
    fn abbreviation(&self, text: &Bound<'_, PyAny>) -> PyResult<Zone> {
        guarded(|| {
            let inner = match zone_held(text)? {
                Some(held) => held,
                None => {
                    let named = self.inner.abbreviation(&text_of(text)?);
                    named.map_err(zone_error)?
                }
            };
            Ok(Zone { inner })
        })
    }

    fn __repr__(&self) -> &'static str {
        "ZoneNames()"
    }
}

/// `+hh:mm`, or `+hh:mm:ss` where the offset has seconds.
pub fn offset_text(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let abs = seconds.unsigned_abs();
    let (h, m, s) = (abs / 3600, abs / 60 % 60, abs % 60);
    if s == 0 {
        format!("{sign}{h:02}:{m:02}")
    } else {
        format!("{sign}{h:02}:{m:02}:{s:02}")
    }
}

/// The classes Python hands a zone over as: `zoneinfo.ZoneInfo` and `datetime.timezone`.
struct Kinds {
    zone_info: Py<PyType>,
    timezone: Py<PyType>,
}

fn kinds(py: Python<'_>) -> PyResult<&'static Kinds> {
    static KINDS: PyOnceLock<Kinds> = PyOnceLock::new();
    once(&KINDS, py, || {
        Ok(Kinds {
            zone_info: py
                .import("zoneinfo")?
                .getattr("ZoneInfo")?
                .cast_into::<PyType>()?
                .unbind(),
            timezone: py
                .import("datetime")?
                .getattr("timezone")?
                .cast_into::<PyType>()?
                .unbind(),
        })
    })
}

/// A fixed-offset `timezone` as the seconds east of UTC.
fn timezone_seconds(zone: &Bound<'_, PyAny>) -> PyResult<i32> {
    let off = zone.call_method1(intern!(zone.py(), "utcoffset"), (zone.py().None(),))?;
    match delta_parts(&off)? {
        (seconds, 0) => Ok(seconds),
        _ => Err(PyValueError::new_err("a zone's offset is whole seconds")),
    }
}

/// A `timedelta` as whole seconds, rounded down, and the microseconds past them.
fn delta_parts(delta: &Bound<'_, PyAny>) -> PyResult<(i32, i64)> {
    let part = |name: &Bound<'_, PyString>| delta.getattr(name)?.extract::<i64>();
    let days = i128::from(part(intern!(delta.py(), "days"))?);
    let seconds = days * 86_400 + i128::from(part(intern!(delta.py(), "seconds"))?);
    let seconds = i32::try_from(seconds)
        .map_err(|_| PyValueError::new_err("an offset beyond 25:59:59 either side of UTC"))?;
    Ok((seconds, part(intern!(delta.py(), "microseconds"))?))
}

/// The text a zone setting is read from: `str` or `bytes` as given, or a `ZoneInfo`'s key.
pub fn text_of<'a>(zone: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    if let Some(text) = text(zone)? {
        return Ok(text);
    }
    let py = zone.py();
    if zone.is_instance(kinds(py)?.zone_info.bind(py))? {
        let key: Option<String> = zone.getattr(intern!(py, "key"))?.extract()?;
        return key
            .map(|k| Cow::Owned(k.into_bytes()))
            .ok_or_else(|| PyValueError::new_err("a ZoneInfo with no key has no name to read"));
    }
    let wanted = "a zone is a str, bytes, Zone, ZoneInfo or timezone";
    Err(wrong_type(zone, wanted))
}

/// The zone a `Zone` or a `timezone` is, with no text to read.
pub fn zone_held(zone: &Bound<'_, PyAny>) -> PyResult<Option<TimeZone>> {
    if zone.is_instance_of::<PyString>() {
        return Ok(None);
    }
    if let Some(held) = as_kind::<Zone>(zone) {
        return Ok(Some(held.get().inner.clone()));
    }
    let py = zone.py();
    if !zone.is_instance(kinds(py)?.timezone.bind(py))? {
        return Ok(None);
    }
    Offset::from_seconds(timezone_seconds(zone)?)
        .map(|offset| Some(TimeZone::fixed(offset)))
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// A zone from [`zone_held`] or the text [`text_of`] gives, read through `names`.
pub fn zone_of(zone: &Bound<'_, PyAny>, names: &RustNames) -> PyResult<TimeZone> {
    if let Some(held) = zone_held(zone)? {
        return Ok(held);
    }
    let text = text_of(zone)?;
    names.zone(&text).map_err(zone_error)
}

/// A zone read failure as `ZoneError`.
pub fn zone_error(error: ZoneError) -> PyErr {
    time_error(&grippo::time::TimeError::from(error))
}

/// The cached `datetime` classes and the UTC `timezone`.
struct Datetimes {
    datetime: Py<PyType>,
    date: Py<PyType>,
    timedelta: Py<PyType>,
    utc: Py<PyAny>,
}

fn datetimes(py: Python<'_>) -> PyResult<&'static Datetimes> {
    static DATETIMES: PyOnceLock<Datetimes> = PyOnceLock::new();
    once(&DATETIMES, py, || {
        let module = py.import("datetime")?;
        let class = |name: &str| -> PyResult<Py<PyType>> {
            Ok(module.getattr(name)?.cast_into::<PyType>()?.unbind())
        };
        Ok(Datetimes {
            datetime: class("datetime")?,
            date: class("date")?,
            timedelta: class("timedelta")?,
            utc: module.getattr("timezone")?.getattr("utc")?.unbind(),
        })
    })
}

/// A `timedelta` of `seconds`.
pub fn timedelta<'py>(py: Python<'py>, seconds: i32) -> PyResult<Bound<'py, PyAny>> {
    datetimes(py)?.timedelta.bind(py).call1((0, seconds))
}

/// An aware UTC `datetime` of `ts`, its microseconds cut from the nanoseconds.
/// Python holds years 1 to 9999 only.
pub fn datetime<'py>(py: Python<'py>, ts: Timestamp) -> PyResult<Bound<'py, PyAny>> {
    let civil = TimeZone::UTC.to_datetime(ts);
    let classes = datetimes(py)?;
    classes.datetime.bind(py).call1((
        civil.year(),
        civil.month(),
        civil.day(),
        civil.hour(),
        civil.minute(),
        civil.second(),
        civil.subsec_nanosecond() / 1_000,
        classes.utc.bind(py),
    ))
}

/// The instant of an aware `datetime`.
pub fn instant_of_datetime(value: &Bound<'_, PyAny>) -> PyResult<Timestamp> {
    let py = value.py();
    let offset = value.call_method0(intern!(py, "utcoffset"))?;
    if offset.is_none() {
        return Err(PyValueError::new_err(
            "a naive datetime names no instant: give it a tzinfo",
        ));
    }
    let field = |name: &Bound<'_, PyString>| value.getattr(name)?.extract::<i32>();
    let civil = DateTime::new(
        i16::try_from(field(intern!(py, "year"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "month"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "day"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "hour"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "minute"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "second"))?).map_err(range)?,
        field(intern!(py, "microsecond"))?.saturating_mul(1_000),
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let (seconds, micros) = delta_parts(&offset)?;
    Offset::from_seconds(seconds)
        .and_then(|o| {
            o.to_timestamp(civil)?
                .checked_sub(SignedDuration::from_micros(micros))
        })
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// A civil date from a `datetime.date`.
pub fn date_of(value: &Bound<'_, PyAny>) -> PyResult<Date> {
    let py = value.py();
    if !value.is_instance(datetimes(py)?.date.bind(py))? {
        return Err(wrong_type(value, "a date is a datetime.date"));
    }
    let field = |name: &Bound<'_, PyString>| value.getattr(name)?.extract::<i32>();
    Date::new(
        i16::try_from(field(intern!(py, "year"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "month"))?).map_err(range)?,
        i8::try_from(field(intern!(py, "day"))?).map_err(range)?,
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Whether `value` is a `datetime.datetime`.
pub fn is_datetime(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    let py = value.py();
    value.is_instance(datetimes(py)?.datetime.bind(py))
}

fn range(_: std::num::TryFromIntError) -> PyErr {
    PyValueError::new_err("a date or time field out of range")
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<Zone>() <= 16);
const _: () = assert!(std::mem::align_of::<ZoneNames>() <= 16);
