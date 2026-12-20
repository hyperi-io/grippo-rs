// Project:   grippo
// File:      grippo-py/src/time.rs
// Purpose:   grippo's timestamp formats, readers and writers: TimeFormat, TimeReader, Stamp, render
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo.time`: a timestamp read in a named format into an instant, and an
//! instant written out.

use std::borrow::Cow;

use grippo::Value;
use grippo::number::Number;
use grippo::time::{
    BatchContext, BatchReader, DstRule, EpochUnit, Fraction, IsoProfile, ReadOptions,
    RecordContext, RenderFormat as RustRender, Resolution, Stamp as RustStamp, StrptimeDialect,
    TimeDefaults, TimeError as RustError, TimeFormat as RustFormat, TimeReader as RustReader,
    YearRule, ZoneFallback, ZoneFrom, ZoneNames as RustNames, parse, parse_any, parse_value,
    render, render_parts,
};
use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyBytes, PyBytesMethods, PyDict, PyFloat, PyInt, PyList,
    PyModule, PyModuleMethods, PyString, PyTuple, PyTypeMethods,
};
use pyo3::{
    Bound, IntoPyObject, PyAny, PyResult, Python, pyclass, pyfunction, pymethods, wrap_pyfunction,
};

use crate::errors::guarded;
use crate::fields::{Handover, hand_over};
use crate::gil::{DETACH_MIN, detached};
use crate::timeerrors::{format_error, time_error};
use crate::zones::{
    ZoneNames, date_of, datetime, instant_of_datetime, is_datetime, text_of, timedelta, zone_error,
    zone_of,
};

/// Add the time classes and functions to the module.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<TimeFormat>()?;
    m.add_class::<RenderFormat>()?;
    m.add_class::<Stamp>()?;
    m.add_class::<TimeReader>()?;
    m.add_function(wrap_pyfunction!(time_parse, m)?)?;
    m.add_function(wrap_pyfunction!(time_parse_any, m)?)?;
    m.add_function(wrap_pyfunction!(time_parse_value, m)?)?;
    m.add_function(wrap_pyfunction!(time_render, m)?)?;
    m.add_function(wrap_pyfunction!(time_render_parts, m)?)
}

/// How a timestamp is written.
#[pyclass(frozen, eq, module = "grippo.time")]
#[derive(PartialEq)]
struct TimeFormat {
    inner: RustFormat,
}

/// The units an epoch format counts in.
const UNITS: [(&str, EpochUnit); 14] = [
    ("seconds", EpochUnit::Seconds),
    ("millis", EpochUnit::Millis),
    ("micros", EpochUnit::Micros),
    ("nanos", EpochUnit::Nanos),
    ("auto", EpochUnit::Auto),
    ("filetime", EpochUnit::FileTime),
    ("dotnet_ticks", EpochUnit::DotNetTicks),
    ("webkit", EpochUnit::WebKit),
    ("cocoa", EpochUnit::Cocoa),
    ("hfs_plus", EpochUnit::HfsPlus),
    ("excel1904", EpochUnit::Excel1904),
    ("julian_day", EpochUnit::JulianDay),
    ("modified_julian_day", EpochUnit::ModifiedJulianDay),
    ("ole_date", EpochUnit::OleDate),
];

/// The dialects a strptime or strftime format is written in.
const DIALECTS: [(&str, StrptimeDialect); 7] = [
    ("jiff", StrptimeDialect::Jiff),
    ("percent_l", StrptimeDialect::PercentL),
    ("ctime", StrptimeDialect::Ctime),
    ("percent_n", StrptimeDialect::PercentN),
    ("java", StrptimeDialect::Java),
    ("java_strict", StrptimeDialect::JavaStrict),
    ("chrono", StrptimeDialect::Chrono),
];

/// The value `name` stands for in `table`, or a `ValueError` listing the names.
fn named<T: Copy>(table: &[(&str, T)], what: &str, name: &str) -> PyResult<T> {
    table
        .iter()
        .find(|(known, _)| *known == name)
        .map(|&(_, value)| value)
        .ok_or_else(|| {
            let known: Vec<&str> = table.iter().map(|&(known, _)| known).collect();
            PyValueError::new_err(format!(
                "{what} is one of {}, not {name:?}",
                known.join(", ")
            ))
        })
}

#[pymethods]
impl TimeFormat {
    /// An ISO 8601 date and time, read as `profile` says: `grok` reads what grok's
    /// `TIMESTAMP_ISO8601` matches, `java_strict` what the Java reference's `ISO8601` reads
    /// and `strict` seconds and a `.` fraction only. A keyword turns one rule of the profile
    /// on or off.
    #[staticmethod]
    #[pyo3(signature = (
        profile="grok", *, loose_separator=None, seconds_optional=None, leap_second=None,
        any_fraction_mark=None, lower_z=None, spaced_offset=None, one_digit_second=None,
        time_optional=None,
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword for each rule of the profile"
    )]
    fn iso(
        profile: &str,
        loose_separator: Option<bool>,
        seconds_optional: Option<bool>,
        leap_second: Option<bool>,
        any_fraction_mark: Option<bool>,
        lower_z: Option<bool>,
        spaced_offset: Option<bool>,
        one_digit_second: Option<bool>,
        time_optional: Option<bool>,
    ) -> PyResult<Self> {
        let mut base = match profile {
            "grok" => IsoProfile::GROK,
            "java_strict" => IsoProfile::JAVA_STRICT,
            "strict" => IsoProfile::STRICT,
            other => {
                return Err(PyValueError::new_err(format!(
                    "profile is one of grok, java_strict, strict, not {other:?}"
                )));
            }
        };
        let set = |field: &mut bool, over: Option<bool>| {
            if let Some(on) = over {
                *field = on;
            }
        };
        set(&mut base.loose_separator, loose_separator);
        set(&mut base.seconds_optional, seconds_optional);
        set(&mut base.leap_second, leap_second);
        set(&mut base.any_fraction_mark, any_fraction_mark);
        set(&mut base.lower_z, lower_z);
        set(&mut base.spaced_offset, spaced_offset);
        set(&mut base.one_digit_second, one_digit_second);
        set(&mut base.time_optional, time_optional);
        Ok(Self {
            inner: RustFormat::Iso(base),
        })
    }

    /// What grok's `HTTPDATE` matches: `26/Nov/2026:11:22:33 +1100`.
    #[staticmethod]
    const fn http_date() -> Self {
        Self {
            inner: RustFormat::HttpDate,
        }
    }

    /// What grok's `SYSLOGTIMESTAMP` matches. The year comes from the reader's `year`,
    /// or from `now` through `year_rule`.
    #[staticmethod]
    const fn syslog() -> Self {
        Self {
            inner: RustFormat::Syslog,
        }
    }

    /// A number since 1970-01-01 UTC, or a Windows tick count, in `unit`: `seconds`,
    /// `millis`, `micros`, `nanos`, `auto`, `filetime`, `dotnet_ticks`, `webkit`,
    /// `cocoa`, `hfs_plus`, `excel1904`, `julian_day`, `modified_julian_day` or `ole_date`.
    #[staticmethod]
    #[pyo3(signature = (unit="auto"))]
    fn epoch(unit: &str) -> PyResult<Self> {
        Ok(Self {
            inner: RustFormat::Epoch(named(&UNITS, "unit", unit)?),
        })
    }

    /// The JSON date of .NET's `JavaScriptSerializer`: `/Date(ms)/` or `/Date(ms+hhmm)/`.
    #[staticmethod]
    const fn ms_json_date() -> Self {
        Self {
            inner: RustFormat::MsJsonDate,
        }
    }

    /// RFC 2822, as mail and HTTP headers write it.
    #[staticmethod]
    const fn rfc2822() -> Self {
        Self {
            inner: RustFormat::Rfc2822,
        }
    }

    /// A TAI64N label, `@` and 24 hex digits.
    #[staticmethod]
    const fn tai64n() -> Self {
        Self {
            inner: RustFormat::Tai64n,
        }
    }

    /// A strptime-style `format` written in `dialect`: `jiff`, `percent_l`, `ctime`,
    /// `percent_n`, `java`, `java_strict` or `chrono`.
    #[staticmethod]
    #[pyo3(signature = (format, dialect="jiff"))]
    fn strptime(format: &str, dialect: &str) -> PyResult<Self> {
        let dialect = named(&DIALECTS, "dialect", dialect)?;
        guarded(|| {
            RustFormat::strptime(dialect, format)
                .map(|inner| Self { inner })
                .map_err(|e| format_error(&e))
        })
    }

    /// A Java-style date pattern such as `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`. `strict` reads each
    /// `S` run as exactly that many digits.
    #[staticmethod]
    #[pyo3(signature = (pattern, *, strict=false))]
    fn java(pattern: &str, strict: bool) -> PyResult<Self> {
        let dialect = if strict {
            StrptimeDialect::JavaStrict
        } else {
            StrptimeDialect::Java
        };
        guarded(|| {
            RustFormat::strptime(dialect, pattern)
                .map(|inner| Self { inner })
                .map_err(|e| format_error(&e))
        })
    }

    /// A strftime `format` read as chrono reads it, quirks included.
    #[staticmethod]
    fn chrono(format: &str) -> PyResult<Self> {
        guarded(|| {
            RustFormat::strptime(StrptimeDialect::Chrono, format)
                .map(|inner| Self { inner })
                .map_err(|e| format_error(&e))
        })
    }

    /// `iso`, `http_date`, `syslog`, `epoch`, `ms_json_date`, `rfc2822`, `strptime`,
    /// `java`, `chrono` or `tai64n`.
    #[getter]
    const fn kind(&self) -> &'static str {
        match &self.inner {
            RustFormat::Iso(_) => "iso",
            RustFormat::HttpDate => "http_date",
            RustFormat::Syslog => "syslog",
            RustFormat::Epoch(_) => "epoch",
            RustFormat::MsJsonDate => "ms_json_date",
            RustFormat::Rfc2822 => "rfc2822",
            RustFormat::Strptime(_) => "strptime",
            RustFormat::Java(_) => "java",
            RustFormat::Chrono(_) => "chrono",
            RustFormat::Tai64n => "tai64n",
            _ => "other",
        }
    }

    /// The format text of a `strptime`, `java` or `chrono` format, in jiff's dialect for
    /// the first. `None` for any other kind.
    #[getter]
    fn text(&self) -> Option<&str> {
        match &self.inner {
            RustFormat::Strptime(f) => Some(f.as_str()),
            RustFormat::Java(p) => Some(p.pattern()),
            RustFormat::Chrono(c) => Some(c.format()),
            _ => None,
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(match self.text() {
            Some(text) => format!(
                "TimeFormat({}, {})",
                self.kind(),
                PyString::new(py, text).repr()?
            ),
            None => format!("TimeFormat({})", self.kind()),
        })
    }
}

/// How an instant is written.
#[pyclass(frozen, eq, module = "grippo.time")]
#[derive(PartialEq)]
struct RenderFormat {
    inner: RustRender,
}

/// `digits:N`, `trimmed:N` or `groups:N` as a fraction rule.
fn fraction_of(text: &str) -> PyResult<Fraction> {
    let bad = || {
        PyValueError::new_err(format!(
            "fraction is digits:N, trimmed:N or groups:N with N from 0 to 9, not {text:?}"
        ))
    };
    let (rule, count) = text.split_once(':').ok_or_else(bad)?;
    let count: u8 = count.parse().ok().filter(|n| *n <= 9).ok_or_else(bad)?;
    match rule {
        "digits" => Ok(Fraction::Digits(count)),
        "trimmed" => Ok(Fraction::Trimmed(count)),
        "groups" => Ok(Fraction::Groups(count)),
        _ => Err(bad()),
    }
}

#[pymethods]
impl RenderFormat {
    /// RFC 3339 in the zone's offset, `Z` where it is zero. `fraction` is `digits:N`
    /// (exactly N digits, cut), `trimmed:N` (trailing zeros dropped, N kept at least) or
    /// `groups:N` (0, 3, 6 or 9 digits, N at least).
    #[staticmethod]
    #[pyo3(signature = (fraction="trimmed:0"))]
    fn rfc3339(fraction: &str) -> PyResult<Self> {
        Ok(Self {
            inner: RustRender::Rfc3339(fraction_of(fraction)?),
        })
    }

    /// Seconds since 1970-01-01 UTC with the fraction the instant has.
    #[staticmethod]
    const fn epoch_seconds() -> Self {
        Self {
            inner: RustRender::EpochSeconds,
        }
    }

    /// Whole milliseconds since 1970, rounded down.
    #[staticmethod]
    const fn epoch_millis() -> Self {
        Self {
            inner: RustRender::EpochMillis,
        }
    }

    /// Whole microseconds since 1970, rounded down.
    #[staticmethod]
    const fn epoch_micros() -> Self {
        Self {
            inner: RustRender::EpochMicros,
        }
    }

    /// Nanoseconds since 1970.
    #[staticmethod]
    const fn epoch_nanos() -> Self {
        Self {
            inner: RustRender::EpochNanos,
        }
    }

    /// The date in the zone: `2026-11-30`.
    #[staticmethod]
    const fn date() -> Self {
        Self {
            inner: RustRender::Date,
        }
    }

    /// A strftime `format` written in `dialect`. A directive that can't be written fails
    /// here, and `chrono` only reads.
    #[staticmethod]
    #[pyo3(signature = (format, dialect="jiff"))]
    fn strftime(format: &str, dialect: &str) -> PyResult<Self> {
        let dialect = named(&DIALECTS, "dialect", dialect)?;
        guarded(|| {
            RustRender::strftime(dialect, format)
                .map(|inner| Self { inner })
                .map_err(|e| format_error(&e))
        })
    }

    /// A Java-style date pattern such as `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`, printed as Java
    /// prints it.
    #[staticmethod]
    fn java(pattern: &str) -> PyResult<Self> {
        guarded(|| {
            RustRender::strftime(StrptimeDialect::Java, pattern)
                .map(|inner| Self { inner })
                .map_err(|e| format_error(&e))
        })
    }

    /// `rfc3339`, `epoch_seconds`, `epoch_millis`, `epoch_micros`, `epoch_nanos`, `date`,
    /// `strftime` or `java`.
    #[getter]
    const fn kind(&self) -> &'static str {
        match &self.inner {
            RustRender::Rfc3339(_) => "rfc3339",
            RustRender::EpochSeconds => "epoch_seconds",
            RustRender::EpochMillis => "epoch_millis",
            RustRender::EpochMicros => "epoch_micros",
            RustRender::EpochNanos => "epoch_nanos",
            RustRender::Date => "date",
            RustRender::Strftime(_) => "strftime",
            RustRender::Java(_) => "java",
            _ => "other",
        }
    }

    fn __repr__(&self) -> String {
        format!("RenderFormat({})", self.kind())
    }
}

/// Where the zone that placed a `Stamp` came from, as one byte a stamp holds.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    Text,
    Format,
    Record,
    Batch,
    Reader,
    Fallback,
    Other,
}

impl Source {
    const fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Format => "format",
            Self::Record => "record",
            Self::Batch => "batch",
            Self::Reader => "reader",
            Self::Fallback => "fallback",
            Self::Other => "other",
        }
    }
}

/// How a `Stamp`'s local time in a daylight saving gap or fold resolved, as one byte.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Resolved {
    Unique,
    Fold,
    Gap,
    Other,
}

impl Resolved {
    const fn name(self) -> &'static str {
        match self {
            Self::Unique => "unique",
            Self::Fold => "fold",
            Self::Gap => "gap",
            Self::Other => "other",
        }
    }
}

/// An instant read from a timestamp, the offset its text named, and the offset that placed it.
///
/// The fields total 32 bytes, so a `Stamp` is one 48-byte allocation.
#[pyclass(frozen, eq, hash, module = "grippo.time")]
#[derive(PartialEq, Eq, Hash)]
struct Stamp {
    ns: i128,
    offset: Option<i32>,
    effective: i32,
    zone_from: Source,
    resolution: Resolved,
}

impl From<RustStamp> for Stamp {
    fn from(stamp: RustStamp) -> Self {
        Self {
            ns: stamp.timestamp.as_nanosecond(),
            offset: stamp.offset.map(Offset::seconds),
            effective: stamp.effective.seconds(),
            zone_from: match stamp.from {
                ZoneFrom::Text => Source::Text,
                ZoneFrom::Format => Source::Format,
                ZoneFrom::Record => Source::Record,
                ZoneFrom::Batch => Source::Batch,
                ZoneFrom::Reader => Source::Reader,
                ZoneFrom::Fallback => Source::Fallback,
                _ => Source::Other,
            },
            resolution: match stamp.resolution {
                Resolution::Unique => Resolved::Unique,
                Resolution::Fold => Resolved::Fold,
                Resolution::Gap => Resolved::Gap,
                _ => Resolved::Other,
            },
        }
    }
}

const _: () = assert!(std::mem::size_of::<Stamp>() == 32);

#[pymethods]
impl Stamp {
    /// The instant as nanoseconds since 1970-01-01 UTC.
    #[getter]
    fn ns<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        // An `i64` covers 1677 to 2262 and converts without the slow wide-integer path.
        match i64::try_from(self.ns) {
            Ok(narrow) => Ok(narrow.into_pyobject(py)?.into_any()),
            Err(_) => Ok(self.ns.into_pyobject(py)?.into_any()),
        }
    }

    /// The instant as an aware UTC `datetime`, its microseconds cut from the nanoseconds.
    /// Python holds years 1 to 9999, so an instant outside raises `ValueError`.
    #[getter]
    fn timestamp<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        guarded(|| datetime(py, instant(self.ns)?))
    }

    /// The offset the text gave, as a `timedelta`: a numeric offset or `Z`, a zone name's
    /// offset at that instant, or zero for a count or a label. `None` where the text named
    /// none and the zone placed it.
    #[getter]
    fn offset<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.offset
            .map(|seconds| timedelta(py, seconds))
            .transpose()
    }

    /// The offset in force at the instant, whichever zone placed it.
    #[getter]
    fn effective<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        timedelta(py, self.effective)
    }

    /// Where the zone that placed the instant came from: `text`, `format`, `record`,
    /// `batch`, `reader` or `fallback`.
    #[getter]
    const fn zone_from(&self) -> &'static str {
        self.zone_from.name()
    }

    /// How a local time in a daylight saving gap or fold resolved: `unique`, `fold`
    /// (the earlier instant) or `gap`.
    #[getter]
    const fn resolution(&self) -> &'static str {
        self.resolution.name()
    }

    fn __repr__(&self) -> String {
        let written = instant(self.ns).ok().and_then(|ts| {
            let zone = Offset::from_seconds(self.effective)
                .map(TimeZone::fixed)
                .ok()?;
            render(ts, &RustRender::Rfc3339(Fraction::Trimmed(0)), &zone).ok()
        });
        match written {
            Some(text) => format!(
                "Stamp('{text}', zone_from='{}', resolution='{}')",
                self.zone_from.name(),
                self.resolution.name()
            ),
            None => format!("Stamp(ns={})", self.ns),
        }
    }
}

/// The instant of `ns` nanoseconds since 1970.
fn instant(ns: i128) -> PyResult<Timestamp> {
    Timestamp::from_nanosecond(ns).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// The instant of a `Stamp`, an aware `datetime` or an integer count of nanoseconds.
pub fn instant_of(at: &Bound<'_, PyAny>) -> PyResult<Timestamp> {
    if let Ok(stamp) = at.cast::<Stamp>() {
        return instant(stamp.get().ns);
    }
    if is_datetime(at)? {
        return instant_of_datetime(at);
    }
    if at.cast::<PyInt>().is_ok() && at.cast::<PyBool>().is_err() {
        return instant(at.extract::<i128>()?);
    }
    Err(PyTypeError::new_err(format!(
        "an instant is a Stamp, an aware datetime or an int of nanoseconds, not {}",
        at.get_type().name()?
    )))
}

/// A value to read as a timestamp, held for the call.
enum Item<'a, 'py> {
    /// A `str`, as the bytes Python gives.
    Text(Handover<'a, 'py>),
    /// A `bytes`.
    Raw(&'a [u8]),
    /// An `int` or a `float`.
    Number(Number),
    /// A `bool`, `None`, list or mapping, which no format reads.
    Other(Value<'static>),
}

impl Item<'_, '_> {
    /// The text a reader reads, `None` for a number or a kind no format reads.
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Text(held) => Some(held.bytes()),
            Self::Raw(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The value for `parse_value`: a number or a kind no format reads. Text is read as text.
    fn value(&self) -> Option<Value<'static>> {
        match self {
            Self::Number(n) => Some(Value::from(*n)),
            Self::Other(v) => Some(v.clone()),
            _ => None,
        }
    }
}

/// What kind of value `value` is, for a reader.
fn classify<'a, 'py>(value: &'a Bound<'py, PyAny>) -> PyResult<Item<'a, 'py>> {
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(Item::Text(hand_over(text)?));
    }
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(Item::Raw(bytes.as_bytes()));
    }
    if value.is_none() {
        return Ok(Item::Other(Value::Null));
    }
    if let Ok(flag) = value.cast::<PyBool>() {
        return Ok(Item::Other(Value::Bool(flag.is_true())));
    }
    if value.cast::<PyInt>().is_ok() {
        if let Ok(n) = value.extract::<i64>() {
            return Ok(Item::Number(Number::Int(n)));
        }
        if let Ok(n) = value.extract::<u64>() {
            return Ok(Item::Number(Number::UInt(n)));
        }
        return value
            .extract::<f64>()
            .map(|f| Item::Number(Number::Float(f)))
            .map_err(|_| PyOverflowError::new_err("an int too large to read as a timestamp"));
    }
    if value.cast::<PyFloat>().is_ok() {
        return Ok(Item::Number(Number::Float(value.extract()?)));
    }
    if value.cast::<PyList>().is_ok() || value.cast::<PyTuple>().is_ok() {
        return Ok(Item::Other(Value::List(Cow::Borrowed("[]"))));
    }
    if value.cast::<PyDict>().is_ok() {
        return Ok(Item::Other(Value::Map(Cow::Borrowed("{}"))));
    }
    Err(PyTypeError::new_err(format!(
        "a timestamp is a str, bytes, int or float, not {}",
        value.get_type().name()?
    )))
}

/// The formats of `formats`, an iterable of `TimeFormat`.
fn formats_of(formats: &Bound<'_, PyAny>) -> PyResult<Vec<RustFormat>> {
    formats
        .try_iter()?
        .map(|each| Ok(each?.cast::<TimeFormat>()?.get().inner.clone()))
        .collect()
}

fn dst_of(name: &str) -> PyResult<DstRule> {
    named(
        &[
            ("compatible", DstRule::Compatible),
            ("earlier", DstRule::Earlier),
            ("later", DstRule::Later),
            ("reject", DstRule::Reject),
        ],
        "dst",
        name,
    )
}

fn year_rule_of(name: &str) -> PyResult<YearRule> {
    named(
        &[
            ("nearest", YearRule::Nearest),
            ("this_year", YearRule::ThisYear),
        ],
        "year_rule",
        name,
    )
}

/// The defaults a stateless read takes.
fn defaults_of(
    zone: Option<&Bound<'_, PyAny>>,
    year: Option<i16>,
    now: Option<&Bound<'_, PyAny>>,
    year_rule: &str,
) -> PyResult<TimeDefaults> {
    let mut defaults = TimeDefaults::default().with_year_rule(year_rule_of(year_rule)?);
    if let Some(zone) = zone {
        defaults = defaults.with_zone(zone_of(zone, &RustNames::new())?);
    }
    if let Some(year) = year {
        defaults = defaults.with_year(year);
    }
    if let Some(now) = now {
        defaults = defaults.with_now(instant_of(now)?);
    }
    Ok(defaults)
}

/// `text` read in `format`, as an instant and the offset it named.
///
/// `zone` places a text with no offset (UTC by default), `year` and `now` give the year of
/// one with none, as `year_rule` (`nearest` or `this_year`) says.
#[pyfunction]
#[pyo3(name = "time_parse", signature = (format, text, *, zone=None, year=None, now=None, year_rule="nearest"))]
fn time_parse(
    format: &Bound<'_, TimeFormat>,
    text: &Bound<'_, PyAny>,
    zone: Option<&Bound<'_, PyAny>>,
    year: Option<i16>,
    now: Option<&Bound<'_, PyAny>>,
    year_rule: &str,
) -> PyResult<Stamp> {
    guarded(|| {
        let defaults = defaults_of(zone, year, now, year_rule)?;
        let item = classify(text)?;
        let format = &format.get().inner;
        let read = match item.bytes() {
            Some(bytes) => parse(format, bytes, &defaults),
            None => match item.value() {
                Some(value) => parse_value(format, &value, &defaults),
                None => Err(RustError::Shape("a string or a number")),
            },
        };
        read.map(Stamp::from).map_err(|e| time_error(&e))
    })
}

/// `text` read with the first of `formats` that reads it, as `parse` reads one.
#[pyfunction]
#[pyo3(name = "time_parse_any", signature = (formats, text, *, zone=None, year=None, now=None, year_rule="nearest"))]
fn time_parse_any(
    formats: &Bound<'_, PyAny>,
    text: &Bound<'_, PyAny>,
    zone: Option<&Bound<'_, PyAny>>,
    year: Option<i16>,
    now: Option<&Bound<'_, PyAny>>,
    year_rule: &str,
) -> PyResult<Stamp> {
    guarded(|| {
        let defaults = defaults_of(zone, year, now, year_rule)?;
        let formats = formats_of(formats)?;
        let item = classify(text)?;
        let read = match item.bytes() {
            Some(bytes) => parse_any(&formats, bytes, &defaults),
            None => {
                // Each format reads a number as `parse_value` reads it, and the first that
                // reads wins.
                let value = item.value().ok_or(RustError::Shape("a string or a number"));
                value.and_then(|value| first_value(&formats, &value, &defaults))
            }
        };
        read.map(Stamp::from).map_err(|e| time_error(&e))
    })
}

/// `parse_value` over `formats`, stopping at an error that reading another format can't fix.
fn first_value(
    formats: &[RustFormat],
    value: &Value<'_>,
    defaults: &TimeDefaults,
) -> Result<RustStamp, RustError> {
    let mut last = RustError::Shape("a string or a number");
    for format in formats {
        match parse_value(format, value, defaults) {
            Ok(stamp) => return Ok(stamp),
            Err(error @ (RustError::Zone(_) | RustError::Dst(_) | RustError::NoYear)) => {
                return Err(error);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// `value` (a `str`, `bytes`, `int` or `float`) read in `format`, as `parse` reads it. An
/// `int` or `float` is read as the digits it prints.
#[pyfunction]
#[pyo3(name = "time_parse_value", signature = (format, value, *, zone=None, year=None, now=None, year_rule="nearest"))]
fn time_parse_value(
    format: &Bound<'_, TimeFormat>,
    value: &Bound<'_, PyAny>,
    zone: Option<&Bound<'_, PyAny>>,
    year: Option<i16>,
    now: Option<&Bound<'_, PyAny>>,
    year_rule: &str,
) -> PyResult<Stamp> {
    time_parse(format, value, zone, year, now, year_rule)
}

/// `at` (a `Stamp`, an aware `datetime` or an int of nanoseconds since 1970) written as
/// `format` writes it, in `zone` (UTC by default).
#[pyfunction]
#[pyo3(name = "time_render", signature = (at, format, zone=None))]
fn time_render(
    at: &Bound<'_, PyAny>,
    format: &Bound<'_, RenderFormat>,
    zone: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    guarded(|| {
        let ts = instant_of(at)?;
        let zone = match zone {
            Some(zone) => zone_of(zone, &RustNames::new())?,
            None => TimeZone::UTC,
        };
        render(ts, &format.get().inner, &zone).map_err(|e| time_error(&e))
    })
}

/// The instant `secs` seconds and `nanos` nanoseconds after 1970-01-01 UTC written as `format`
/// writes it, in `zone` (UTC by default). A `nanos` of a second to under two is a leap second,
/// which `RenderFormat.rfc3339` writes as second 60.
#[pyfunction]
#[pyo3(name = "time_render_parts", signature = (secs, nanos, format, zone=None))]
fn time_render_parts(
    secs: i64,
    nanos: u32,
    format: &Bound<'_, RenderFormat>,
    zone: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    guarded(|| {
        let zone = match zone {
            Some(zone) => zone_of(zone, &RustNames::new())?,
            None => TimeZone::UTC,
        };
        render_parts(secs, nanos, &format.get().inner, &zone).map_err(|e| time_error(&e))
    })
}

/// A list of formats read under one chain of zones: a text names its own, else the
/// record's, the batch's, the reader's and last the fallback's.
#[pyclass(frozen, module = "grippo.time")]
struct TimeReader {
    inner: RustReader,
    names: RustNames,
}

/// A reader of a text or a number: the whole reader, or one batch of it.
trait Reads {
    fn text(&self, bytes: &[u8], record: &RecordContext<'_>) -> Result<RustStamp, RustError>;
    fn number(&self, n: Number, record: &RecordContext<'_>) -> Result<RustStamp, RustError>;
    fn value(&self, v: &Value<'_>, record: &RecordContext<'_>) -> Result<RustStamp, RustError>;
}

impl Reads for RustReader {
    fn text(&self, bytes: &[u8], record: &RecordContext<'_>) -> Result<RustStamp, RustError> {
        self.read(bytes, record)
    }
    fn number(&self, n: Number, record: &RecordContext<'_>) -> Result<RustStamp, RustError> {
        self.read_number(n, record)
    }
    fn value(&self, v: &Value<'_>, record: &RecordContext<'_>) -> Result<RustStamp, RustError> {
        self.read_value(v, record)
    }
}

impl Reads for BatchReader<'_> {
    fn text(&self, bytes: &[u8], record: &RecordContext<'_>) -> Result<RustStamp, RustError> {
        self.read(bytes, record)
    }
    fn number(&self, n: Number, record: &RecordContext<'_>) -> Result<RustStamp, RustError> {
        self.read_number(n, record)
    }
    fn value(&self, v: &Value<'_>, record: &RecordContext<'_>) -> Result<RustStamp, RustError> {
        self.read_value(v, record)
    }
}

/// What a read holds, apart from Python: text, a number or a value no format reads.
///
/// The rare kinds are boxed, so a `Plain` is 24 bytes and a batch of them stays small.
enum Plain<'a> {
    Text(&'a [u8]),
    /// A text Python had to encode, so no `str` holds its bytes.
    Encoded(Box<[u8]>),
    Number(Number),
    Other(Box<Value<'static>>),
}

impl Plain<'_> {
    /// The bytes of a text, 0 for any other value.
    fn len(&self) -> usize {
        match self {
            Self::Text(bytes) => bytes.len(),
            Self::Encoded(bytes) => bytes.len(),
            Self::Number(_) | Self::Other(_) => 0,
        }
    }
}

/// `value` as a [`Plain`] in one step, a `str` borrowed where Python holds it as UTF-8.
fn plain_of<'a>(value: &'a Bound<'_, PyAny>) -> PyResult<Plain<'a>> {
    if let Ok(text) = value.cast::<PyString>() {
        return Ok(match hand_over(text)? {
            Handover::Utf8(text) => Plain::Text(text.as_bytes()),
            Handover::Encoded(bytes) => Plain::Encoded(bytes.as_bytes().into()),
        });
    }
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(Plain::Text(bytes.as_bytes()));
    }
    Ok(match classify(value)? {
        Item::Number(n) => Plain::Number(n),
        Item::Other(v) => Plain::Other(Box::new(v)),
        // A `str` or `bytes` returned above.
        Item::Text(held) => Plain::Encoded(held.bytes().into()),
        Item::Raw(bytes) => Plain::Encoded(bytes.into()),
    })
}

fn read_plain(
    reader: &impl Reads,
    plain: &Plain<'_>,
    record: &RecordContext<'_>,
) -> Result<RustStamp, RustError> {
    match plain {
        Plain::Text(bytes) => reader.text(bytes, record),
        Plain::Encoded(bytes) => reader.text(bytes, record),
        Plain::Number(n) => reader.number(*n, record),
        Plain::Other(v) => reader.value(v, record),
    }
}

impl<'a> From<&'a Item<'_, '_>> for Plain<'a> {
    fn from(item: &'a Item<'_, '_>) -> Self {
        match item {
            Item::Text(held) => Plain::Text(held.bytes()),
            Item::Raw(bytes) => Plain::Text(bytes),
            Item::Number(n) => Plain::Number(*n),
            Item::Other(v) => Plain::Other(Box::new(v.clone())),
        }
    }
}

const _: () = assert!(std::mem::size_of::<Plain<'_>>() == 24);

#[pymethods]
impl TimeReader {
    /// A reader of `formats`, the first that reads a text winning.
    ///
    /// `zone` is the reader's zone and `fallback` (`utc` or `system`) the zone where there
    /// is none. `now` and `year_rule` (`nearest` or `this_year`) give a year to a stamp with
    /// none. `dst` (`compatible`, `earlier`, `later` or `reject`) says how a local time in a
    /// gap or fold picks its instant. `names` reads zone names.
    #[new]
    #[pyo3(signature = (
        formats, *, zone=None, fallback="utc", now=None, year_rule="nearest",
        dst="compatible", names=None,
    ))]
    fn new(
        formats: &Bound<'_, PyAny>,
        zone: Option<&Bound<'_, PyAny>>,
        fallback: &str,
        now: Option<&Bound<'_, PyAny>>,
        year_rule: &str,
        dst: &str,
        names: Option<&Bound<'_, ZoneNames>>,
    ) -> PyResult<Self> {
        guarded(|| {
            let names = names.map_or_else(RustNames::new, |n| n.get().inner.clone());
            let mut options = ReadOptions::default()
                .with_fallback(named(
                    &[("utc", ZoneFallback::Utc), ("system", ZoneFallback::System)],
                    "fallback",
                    fallback,
                )?)
                .with_year_rule(year_rule_of(year_rule)?)
                .with_dst(dst_of(dst)?)
                .with_names(names.clone());
            if let Some(zone) = zone {
                options = options.with_zone(zone_of(zone, &names)?);
            }
            if let Some(now) = now {
                options = options.with_now(instant_of(now)?);
            }
            let inner = RustReader::new(formats_of(formats)?, options).map_err(zone_error)?;
            Ok(Self { inner, names })
        })
    }

    /// `value` (a `str`, `bytes`, `int` or `float`) read under the record's own context.
    ///
    /// `zone` places a text that names none, ahead of the reader's. It is a zone name or
    /// offset text, a `ZoneInfo` or a `Zone`, and text that names no zone is an error.
    /// `year` and `date` fill a stamp with no year and a time of day with no date.
    #[pyo3(signature = (value, *, zone=None, year=None, date=None))]
    fn read(
        &self,
        value: &Bound<'_, PyAny>,
        zone: Option<&Bound<'_, PyAny>>,
        year: Option<i16>,
        date: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Stamp> {
        guarded(|| {
            let zone = zone.map(text_of).transpose()?;
            let date = date.map(date_of).transpose()?;
            let record = record_of(zone.as_deref(), year, date);
            let item = classify(value)?;
            read_plain(&self.inner, &Plain::from(&item), &record)
                .map(Stamp::from)
                .map_err(|e| time_error(&e))
        })
    }

    /// Each of `values` read as `read` reads one, in a batch that shares `zone`, `now`,
    /// `year` and `date`: a `Stamp`, or `None` for one no format reads.
    ///
    /// The GIL is released while a batch of 4096 bytes or more is read.
    #[pyo3(signature = (values, *, zone=None, now=None, year=None, date=None))]
    fn read_many<'py>(
        &self,
        values: &Bound<'py, PyAny>,
        zone: Option<&Bound<'_, PyAny>>,
        now: Option<&Bound<'_, PyAny>>,
        year: Option<i16>,
        date: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let py = values.py();
            let mut batch = BatchContext::default();
            if let Some(zone) = zone {
                batch = batch.with_zone(zone_of(zone, &self.names)?);
            }
            if let Some(now) = now {
                batch = batch.with_now(instant_of(now)?);
            }
            if let Some(year) = year {
                batch = batch.with_year(year);
            }
            if let Some(date) = date {
                batch = batch.with_date(date_of(date)?);
            }
            // One `str` would read as its characters, each a text no format reads.
            if values.is_instance_of::<PyString>() || values.is_instance_of::<PyBytes>() {
                return Err(PyTypeError::new_err(
                    "values is an iterable of timestamps, not one str or bytes",
                ));
            }
            // The values stay held while the GIL may be released, so no other thread can free a
            // text the reads borrow.
            let iterator = values.try_iter()?;
            let mut held: Vec<Bound<'py, PyAny>> = Vec::with_capacity(iterator.size_hint().0);
            for value in iterator {
                held.push(value?);
            }
            let mut size = 0;
            let mut plain: Vec<Plain<'_>> = Vec::with_capacity(held.len());
            for value in &held {
                let one = plain_of(value)?;
                size += one.len();
                plain.push(one);
            }
            if size >= DETACH_MIN {
                let stamps: Vec<Option<Stamp>> = detached(py, || {
                    let reader = self.inner.batch(&batch);
                    let record = RecordContext::default();
                    plain
                        .iter()
                        .map(|each| read_plain(&reader, each, &record).ok().map(Stamp::from))
                        .collect()
                });
                PyList::new(py, stamps)
            } else {
                let reader = self.inner.batch(&batch);
                let record = RecordContext::default();
                PyList::new(
                    py,
                    plain
                        .iter()
                        .map(|each| read_plain(&reader, each, &record).ok().map(Stamp::from)),
                )
            }
        })
    }

    fn __repr__(&self) -> &'static str {
        "TimeReader(...)"
    }
}

/// A record's context from what Python passed.
fn record_of<'a>(
    zone: Option<&'a [u8]>,
    year: Option<i16>,
    date: Option<jiff::civil::Date>,
) -> RecordContext<'a> {
    let mut record = RecordContext::default();
    if let Some(zone) = zone {
        record = record.with_zone(zone);
    }
    if let Some(year) = year {
        record = record.with_year(year);
    }
    if let Some(date) = date {
        record = record.with_date(date);
    }
    record
}

// Python allocates objects 16-byte aligned, so a pyclass can't need more.
const _: () = assert!(std::mem::align_of::<TimeFormat>() <= 16);
const _: () = assert!(std::mem::align_of::<RenderFormat>() <= 16);
const _: () = assert!(std::mem::align_of::<Stamp>() <= 16);
const _: () = assert!(std::mem::align_of::<TimeReader>() <= 16);
