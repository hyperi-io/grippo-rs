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
use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use jiff::tz::{Offset, TimeZone};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyAnyMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyModule, PyModuleMethods,
    PyString, PyType, PyTypeMethods,
};
use pyo3::{Bound, Py, PyAny, PyErr, PyResult, Python, pyclass, pymethods};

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
    fn new(aliases: Option<&Bound<'_, PyDict>>, windows: bool) -> PyResult<Self> {
        guarded(|| {
            let mut names = RustNames::new();
            if windows {
                names = names.with_windows_names();
            }
            if let Some(aliases) = aliases {
                let base = RustNames::new();
                for (name, zone) in aliases.iter() {
                    let name = readable(name.cast::<PyString>()?)?.into_owned();
                    names = names.alias(&name, zone_of(&zone, &base)?);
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
            let bytes = text_of(text)?;
            let inner = self.inner.abbreviation(&bytes).map_err(zone_error)?;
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
    KINDS.get_or_try_init(py, || {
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
    let off = zone.call_method1("utcoffset", (zone.py().None(),))?;
    delta_seconds(&off)
}

/// The whole seconds of a `timedelta`.
fn delta_seconds(delta: &Bound<'_, PyAny>) -> PyResult<i32> {
    let days: i64 = delta.getattr("days")?.extract()?;
    let seconds: i64 = delta.getattr("seconds")?.extract()?;
    i32::try_from(days * 86_400 + seconds)
        .map_err(|_| PyValueError::new_err("an offset beyond 25:59:59 either side of UTC"))
}

/// The text a zone setting is read from: `str` or `bytes` as given, a `ZoneInfo`'s key,
/// a `Zone`'s id or offset, or a `timezone`'s offset.
pub fn text_of<'a>(zone: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    if let Ok(text) = zone.cast::<PyString>() {
        return Ok(match readable(text)? {
            Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
            Cow::Owned(s) => Cow::Owned(s.into_bytes()),
        });
    }
    if let Ok(bytes) = zone.cast::<PyBytes>() {
        return Ok(Cow::Borrowed(bytes.as_bytes()));
    }
    let py = zone.py();
    if let Ok(held) = zone.cast::<Zone>() {
        let inner = &held.get().inner;
        if let Some(name) = inner.iana_name() {
            return Ok(Cow::Owned(name.as_bytes().to_vec()));
        }
        return inner
            .to_fixed_offset()
            .map(|o| Cow::Owned(offset_text(o.seconds()).into_bytes()))
            .map_err(|_| PyValueError::new_err("a POSIX-rule zone has no text to read again"));
    }
    let kinds = kinds(py)?;
    if zone.is_instance(kinds.zone_info.bind(py))? {
        let key: Option<String> = zone.getattr("key")?.extract()?;
        return key
            .map(|k| Cow::Owned(k.into_bytes()))
            .ok_or_else(|| PyValueError::new_err("a ZoneInfo with no key has no name to read"));
    }
    if zone.is_instance(kinds.timezone.bind(py))? {
        return Ok(Cow::Owned(
            offset_text(timezone_seconds(zone)?).into_bytes(),
        ));
    }
    Err(PyTypeError::new_err(format!(
        "a zone is a str, bytes, Zone, ZoneInfo or timezone, not {}",
        zone.get_type().name()?
    )))
}

/// A zone from any of the forms [`text_of`] takes, read through `names`.
pub fn zone_of(zone: &Bound<'_, PyAny>, names: &RustNames) -> PyResult<TimeZone> {
    if let Ok(held) = zone.cast::<Zone>() {
        return Ok(held.get().inner.clone());
    }
    let py = zone.py();
    if zone.is_instance(kinds(py)?.timezone.bind(py))? {
        let offset = Offset::from_seconds(timezone_seconds(zone)?)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        return Ok(TimeZone::fixed(offset));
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
    DATETIMES.get_or_try_init(py, || {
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
    let offset = value.call_method0("utcoffset")?;
    if offset.is_none() {
        return Err(PyValueError::new_err(
            "a naive datetime names no instant: give it a tzinfo",
        ));
    }
    let field = |name: &str| value.getattr(name)?.extract::<i32>();
    let civil = DateTime::new(
        i16::try_from(field("year")?).map_err(range)?,
        i8::try_from(field("month")?).map_err(range)?,
        i8::try_from(field("day")?).map_err(range)?,
        i8::try_from(field("hour")?).map_err(range)?,
        i8::try_from(field("minute")?).map_err(range)?,
        i8::try_from(field("second")?).map_err(range)?,
        field("microsecond")? * 1_000,
    )
    .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Offset::from_seconds(delta_seconds(&offset)?)
        .and_then(|o| o.to_timestamp(civil))
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// A civil date from a `datetime.date`.
pub fn date_of(value: &Bound<'_, PyAny>) -> PyResult<Date> {
    let py = value.py();
    if !value.is_instance(datetimes(py)?.date.bind(py))? {
        return Err(PyTypeError::new_err(format!(
            "a date is a datetime.date, not {}",
            value.get_type().name()?
        )));
    }
    let field = |name: &str| value.getattr(name)?.extract::<i32>();
    Date::new(
        i16::try_from(field("year")?).map_err(range)?,
        i8::try_from(field("month")?).map_err(range)?,
        i8::try_from(field("day")?).map_err(range)?,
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
