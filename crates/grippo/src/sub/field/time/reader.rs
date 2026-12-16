// Project:   grippo
// File:      crates/grippo/src/sub/field/time/reader.rs
// Purpose:   TimeReader: formats read under a record, batch, reader and fallback zone
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A list of formats read under one chain of zones.
//!
//! A civil stamp takes the zone its text names, else the record's, the batch's, the
//! reader's and last the fallback's. Epoch counts, TAI64N labels and FILETIMEs are UTC by
//! definition and skip the chain. [`TimeReader`] is shared by every worker, a
//! [`BatchReader`] lasts one batch on one worker, and nothing from one batch reaches
//! another.

use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use super::kernel::{Count, gate_float, gate_int, gate_uint};
use super::{
    DstRule, Scope, ScopeGuard, Stamp, TimeDefaults, TimeError, TimeFormat, YearRule, ZoneError,
    ZoneFrom, ZoneNames, count_of, first_reading, parse_at, read_value, rfc2822_with,
};
use crate::sub::core::Value;
use crate::sub::core::number::Number;

/// The zone a stamp takes where its text and no scope names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ZoneFallback {
    /// UTC.
    #[default]
    Utc,
    /// The host's zone, read once by [`TimeReader::new`]. With no host zone to read, and on
    /// wasm32, that is [`ZoneError::NoSystemZone`].
    System,
}

/// What a [`TimeReader`] reads under, set once.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadOptions {
    /// The zone for a stamp that neither its text, its record nor its batch zone places.
    /// `None` takes [`ReadOptions::fallback`].
    pub zone: Option<TimeZone>,
    /// The zone where `zone` is `None`.
    pub fallback: ZoneFallback,
    /// When a record was read, for a stamp with no year. A batch's own wins.
    pub now: Option<Timestamp>,
    /// How `now` gives the year of a stamp with none.
    pub year_rule: YearRule,
    /// How a local time in a daylight saving gap or fold picks its instant.
    pub dst: DstRule,
    /// How zone names read: in a record's zone, and in an RFC 2822 stamp.
    pub names: ZoneNames,
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self {
            zone: None,
            fallback: ZoneFallback::Utc,
            now: None,
            year_rule: YearRule::Nearest,
            dst: DstRule::Compatible,
            names: ZoneNames::new(),
        }
    }
}

impl ReadOptions {
    /// These options with `zone` for a stamp that nothing else places.
    #[must_use]
    pub fn with_zone(mut self, zone: TimeZone) -> Self {
        self.zone = Some(zone);
        self
    }

    /// These options with `fallback` where there is no zone.
    #[must_use]
    pub const fn with_fallback(mut self, fallback: ZoneFallback) -> Self {
        self.fallback = fallback;
        self
    }

    /// These options with `now` for a stamp with no year.
    #[must_use]
    pub const fn with_now(mut self, now: Timestamp) -> Self {
        self.now = Some(now);
        self
    }

    /// These options with `rule` for the year of a stamp with none.
    #[must_use]
    pub const fn with_year_rule(mut self, rule: YearRule) -> Self {
        self.year_rule = rule;
        self
    }

    /// These options with `rule` for a local time in a gap or fold.
    #[must_use]
    pub const fn with_dst(mut self, rule: DstRule) -> Self {
        self.dst = rule;
        self
    }

    /// These options with `names` to read zone names.
    #[must_use]
    pub fn with_names(mut self, names: ZoneNames) -> Self {
        self.names = names;
        self
    }
}

/// What one batch of records shares, for [`TimeReader::batch`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct BatchContext {
    /// The zone for a stamp that neither its text nor its record places.
    pub zone: Option<TimeZone>,
    /// When the batch was read, ahead of [`ReadOptions::now`].
    pub now: Option<Timestamp>,
    /// The year for a stamp with none.
    pub year: Option<i16>,
    /// The date for a time of day with no date.
    pub date: Option<Date>,
}

impl BatchContext {
    /// This batch with `zone`.
    #[must_use]
    pub fn with_zone(mut self, zone: TimeZone) -> Self {
        self.zone = Some(zone);
        self
    }

    /// This batch with `now`.
    #[must_use]
    pub const fn with_now(mut self, now: Timestamp) -> Self {
        self.now = Some(now);
        self
    }

    /// This batch with `year`.
    #[must_use]
    pub const fn with_year(mut self, year: i16) -> Self {
        self.year = Some(year);
        self
    }

    /// This batch with `date`.
    #[must_use]
    pub const fn with_date(mut self, date: Date) -> Self {
        self.date = Some(date);
        self
    }
}

/// What one record carries beside its timestamp.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct RecordContext<'a> {
    /// The text of a zone field, read through [`ReadOptions::names`] only where the stamp's
    /// text names no zone. Empty is unset. Text that names no zone is
    /// [`TimeError::Zone`], and never a step down the chain.
    pub zone: Option<&'a [u8]>,
    /// The year for a stamp with none, ahead of the batch's.
    pub year: Option<i16>,
    /// The date for a time of day with no date, ahead of the batch's.
    pub date: Option<Date>,
}

impl<'a> RecordContext<'a> {
    /// This record with `zone` text.
    #[must_use]
    pub const fn with_zone(mut self, zone: &'a [u8]) -> Self {
        self.zone = Some(zone);
        self
    }

    /// This record with `year`.
    #[must_use]
    pub const fn with_year(mut self, year: i16) -> Self {
        self.year = Some(year);
        self
    }

    /// This record with `date`.
    #[must_use]
    pub const fn with_date(mut self, date: Date) -> Self {
        self.date = Some(date);
        self
    }
}

/// The defaults a record reads under before its own context, and the scope that gave the zone.
#[derive(Debug, Clone)]
struct Chain {
    defaults: TimeDefaults,
    from: ZoneFrom,
    date: Option<Date>,
}

#[derive(Debug)]
struct Inner {
    formats: Box<[TimeFormat]>,
    options: ReadOptions,
    /// The chain with no batch.
    base: Chain,
}

/// A list of formats and the options they read under, shared by every worker. A clone is a
/// count on the same reader.
#[derive(Debug, Clone)]
pub struct TimeReader {
    inner: Arc<Inner>,
    /// How a number is read where the first format is a count, held beside the pointer so a read
    /// tests it with no load through it. A count is UTC whatever the record, batch or reader
    /// says, so a number the count settles meets no zone, scope or list.
    count: Count,
}

/// What a gate leaves to the walk of the formats. Each is one call that takes the number itself,
/// so a caller whose gate settles the number keeps no value in memory and works out no argument.
/// A walk of a number is cold, so the gate's caller lays out its own path first.
trait Walk {
    /// The reader's shared state and the chain it reads under.
    fn parts(&self) -> (&Inner, &Chain);

    #[cold]
    #[inline(never)]
    fn walk_int(&self, n: i64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        let (inner, chain) = self.parts();
        inner.read_value(chain, &Value::Int(n), record)
    }

    #[cold]
    #[inline(never)]
    fn walk_uint(&self, n: u64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        let (inner, chain) = self.parts();
        inner.read_value(chain, &Value::UInt(n), record)
    }

    // Not `#[cold]`: that adds an instruction to the float reads in a build that unwinds.
    #[inline(never)]
    fn walk_float(&self, f: f64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        let (inner, chain) = self.parts();
        inner.read_value(chain, &Value::Float(f), record)
    }

    #[inline(never)]
    fn walk_value(
        &self,
        value: &Value<'_>,
        record: &RecordContext<'_>,
    ) -> Result<Stamp, TimeError> {
        let (inner, chain) = self.parts();
        inner.read_value(chain, value, record)
    }

    #[inline(never)]
    fn walk_text(&self, input: &[u8], record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        let (inner, chain) = self.parts();
        inner.read(chain, input, record)
    }
}

impl Walk for TimeReader {
    fn parts(&self) -> (&Inner, &Chain) {
        (&self.inner, &self.inner.base)
    }
}

impl Walk for BatchReader<'_> {
    fn parts(&self) -> (&Inner, &Chain) {
        (&self.reader.inner, &self.chain)
    }
}

/// The digits of a count as text, by the number they spell and the gate of a number.
#[allow(
    clippy::inline_always,
    reason = "a call and the gate of a number, and a second call around them costs more than both"
)]
#[inline(always)]
fn gate_digits(count: Count, input: &[u8]) -> Option<Timestamp> {
    if matches!(count, Count::None) {
        return None;
    }
    gate_uint(count, count_of(input)?)
}

/// A number read under `count`: the gate settles it by a test and a constructor, and the walk of the
/// formats is one call that takes the number itself.
#[allow(
    clippy::inline_always,
    reason = "a count is a test and a constructor, and a call that stays costs more than both"
)]
#[inline(always)]
fn numbered<R: Walk>(
    count: Count,
    reader: &R,
    number: Number,
    record: &RecordContext<'_>,
) -> Result<Stamp, TimeError> {
    match number {
        Number::Int(n) => {
            if let Some(at) = gate_int(count, n) {
                return Ok(Stamp::counted(at));
            }
            reader.walk_int(n, record)
        }
        Number::UInt(n) => {
            if let Some(at) = gate_uint(count, n) {
                return Ok(Stamp::counted(at));
            }
            reader.walk_uint(n, record)
        }
        Number::Float(f) => {
            if let Some(at) = gate_float(count, f) {
                return Ok(Stamp::counted(at));
            }
            reader.walk_float(f, record)
        }
    }
}

/// A value read under `count`: a number or the digits of one are settled here by a test and a
/// constructor, and anything else is one call.
#[allow(
    clippy::inline_always,
    reason = "a count is a test and a constructor, and a call that stays costs more than both"
)]
#[inline(always)]
fn gated<R: Walk>(
    count: Count,
    reader: &R,
    value: &Value<'_>,
    record: &RecordContext<'_>,
) -> Result<Stamp, TimeError> {
    match *value {
        Value::Int(n) => numbered(count, reader, Number::Int(n), record),
        Value::UInt(n) => numbered(count, reader, Number::UInt(n), record),
        Value::Float(f) => numbered(count, reader, Number::Float(f), record),
        Value::Str(ref text) => {
            if let Some(at) = gate_digits(count, text.as_bytes()) {
                return Ok(Stamp::counted(at));
            }
            reader.walk_value(value, record)
        }
        _ => reader.walk_value(value, record),
    }
}

/// [`gated`] for text.
#[allow(
    clippy::inline_always,
    reason = "a count is a call and a test, and a second call around them costs more than both"
)]
#[inline(always)]
fn gated_text<R: Walk>(
    count: Count,
    reader: &R,
    input: &[u8],
    record: &RecordContext<'_>,
) -> Result<Stamp, TimeError> {
    if let Some(at) = gate_digits(count, input) {
        return Ok(Stamp::counted(at));
    }
    reader.walk_text(input, record)
}

impl TimeReader {
    /// A reader of `formats`, the first that reads a text winning.
    ///
    /// # Errors
    ///
    /// [`ZoneError::NoSystemZone`] where `options` take [`ZoneFallback::System`] and the host
    /// has no zone to read, which is every wasm32 host.
    pub fn new(
        formats: impl IntoIterator<Item = TimeFormat>,
        options: ReadOptions,
    ) -> Result<Self, ZoneError> {
        let (zone, from) = match &options.zone {
            Some(zone) => (zone.clone(), ZoneFrom::Reader),
            None => (
                match options.fallback {
                    ZoneFallback::Utc => TimeZone::UTC,
                    ZoneFallback::System => system_zone()?,
                },
                ZoneFrom::Fallback,
            ),
        };
        let base = Chain {
            defaults: TimeDefaults {
                zone,
                year: None,
                now: options.now,
                year_rule: options.year_rule,
            },
            from,
            date: None,
        };
        let formats: Box<[TimeFormat]> = formats.into_iter().collect();
        let count = match formats.first() {
            Some(&TimeFormat::Epoch(unit)) => Count::of(unit),
            _ => Count::None,
        };
        Ok(Self {
            inner: Arc::new(Inner {
                formats,
                options,
                base,
            }),
            count,
        })
    }

    /// `input` read under `record`.
    ///
    /// # Errors
    ///
    /// The first format's [`TimeError::Zone`], [`TimeError::Dst`] or [`TimeError::NoYear`]
    /// where its reading fit and a zone, daylight saving or year rule then rejected it,
    /// else the last format's error, and [`TimeError::Shape`] for no formats. A record zone
    /// that names none is [`TimeError::Zone`] where the text names no zone itself.
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read(&self, input: &[u8], record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        gated_text(self.count, self, input, record)
    }

    /// [`TimeReader::read`] of a [`Value`], which reads as the text it prints.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_value(
        &self,
        value: &Value<'_>,
        record: &RecordContext<'_>,
    ) -> Result<Stamp, TimeError> {
        gated(self.count, self, value, record)
    }

    /// [`TimeReader::read_value`] of a [`Value::Int`] holding `n`, for a caller that holds the
    /// integer and builds no value.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_int(&self, n: i64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        numbered(self.count, self, Number::Int(n), record)
    }

    /// [`TimeReader::read_value`] of a [`Value::UInt`] holding `n`, for a caller that holds the
    /// integer and builds no value.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_uint(&self, n: u64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        numbered(self.count, self, Number::UInt(n), record)
    }

    /// [`TimeReader::read_value`] of a [`Value::Float`] holding `f`, for a caller that holds the
    /// float and builds no value.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_float(&self, f: f64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        numbered(self.count, self, Number::Float(f), record)
    }

    /// A reader for one batch on one worker, which ends with the batch.
    #[must_use]
    pub fn batch(&self, batch: &BatchContext) -> BatchReader<'_> {
        let base = &self.inner.base;
        let (zone, from) = batch.zone.as_ref().map_or_else(
            || (base.defaults.zone.clone(), base.from),
            |zone| (zone.clone(), ZoneFrom::Batch),
        );
        BatchReader {
            reader: self,
            chain: Chain {
                defaults: TimeDefaults {
                    zone,
                    year: batch.year,
                    now: batch.now.or(base.defaults.now),
                    year_rule: base.defaults.year_rule,
                },
                from,
                date: batch.date,
            },
        }
    }
}

/// A [`TimeReader`] for one batch: its zone, time, year and date.
#[derive(Debug)]
pub struct BatchReader<'r> {
    reader: &'r TimeReader,
    chain: Chain,
}

impl BatchReader<'_> {
    /// [`TimeReader::read`] in this batch.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read(&self, input: &[u8], record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        gated_text(self.reader.count, self, input, record)
    }

    /// [`TimeReader::read_value`] in this batch.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_value(
        &self,
        value: &Value<'_>,
        record: &RecordContext<'_>,
    ) -> Result<Stamp, TimeError> {
        gated(self.reader.count, self, value, record)
    }

    /// [`TimeReader::read_int`] in this batch.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_int(&self, n: i64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        numbered(self.reader.count, self, Number::Int(n), record)
    }

    /// [`TimeReader::read_uint`] in this batch.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_uint(&self, n: u64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        numbered(self.reader.count, self, Number::UInt(n), record)
    }

    /// [`TimeReader::read_float`] in this batch.
    ///
    /// # Errors
    ///
    /// As [`TimeReader::read`].
    #[allow(clippy::inline_always, reason = "the body is a test and a call")]
    #[inline(always)]
    pub fn read_float(&self, f: f64, record: &RecordContext<'_>) -> Result<Stamp, TimeError> {
        numbered(self.reader.count, self, Number::Float(f), record)
    }
}

impl Inner {
    fn read(
        &self,
        chain: &Chain,
        input: &[u8],
        record: &RecordContext<'_>,
    ) -> Result<Stamp, TimeError> {
        self.run(chain, record, |format, defaults| {
            self.parse_one(format, input, defaults)
        })
    }

    fn read_value(
        &self,
        chain: &Chain,
        value: &Value<'_>,
        record: &RecordContext<'_>,
    ) -> Result<Stamp, TimeError> {
        self.run(chain, record, |format, defaults| {
            read_value(format, value, defaults, |text| {
                self.parse_one(format, text, defaults)
            })
        })
    }

    /// [`parse_at`], where an RFC 2822 stamp reads its zone name through this reader's names.
    fn parse_one(
        &self,
        format: &TimeFormat,
        input: &[u8],
        defaults: &TimeDefaults,
    ) -> Result<Stamp, TimeError> {
        match format {
            TimeFormat::Rfc2822 => rfc2822_with(input, Some(&self.options.names)),
            _ => parse_at(format, input, defaults),
        }
    }

    /// The formats read under `chain` and `record`, with the scope held while they do.
    fn run(
        &self,
        chain: &Chain,
        record: &RecordContext<'_>,
        mut read: impl FnMut(&TimeFormat, &TimeDefaults) -> Result<Stamp, TimeError>,
    ) -> Result<Stamp, TimeError> {
        let _scope = ScopeGuard::enter(Scope {
            rule: self.options.dst,
            date: record.date.or(chain.date),
        });
        let (zone, bad) = record_zone_of(record, &self.options.names);
        let from = if zone.is_some() {
            ZoneFrom::Record
        } else {
            chain.from
        };
        let own;
        let defaults = if zone.is_some() || record.year.is_some() {
            own = TimeDefaults {
                zone: zone.unwrap_or_else(|| chain.defaults.zone.clone()),
                year: record.year.or(chain.defaults.year),
                now: chain.defaults.now,
                year_rule: chain.defaults.year_rule,
            };
            &own
        } else {
            &chain.defaults
        };
        let mut stamp = first_reading(&self.formats, |format| read(format, defaults))?;
        if stamp.from == ZoneFrom::Reader {
            if let Some(error) = bad {
                return Err(TimeError::Zone(error));
            }
            stamp.from = from;
        }
        Ok(stamp)
    }
}

/// The zone `record` names, and the error of a zone text that names none. UTC stands in for
/// that zone: it has no gap or fold, so only what the stamp's text says can fail the read, and
/// the error is reported where the text names no zone.
fn record_zone_of(
    record: &RecordContext<'_>,
    names: &ZoneNames,
) -> (Option<TimeZone>, Option<ZoneError>) {
    let Some(text) = record.zone.filter(|text| !text.is_empty()) else {
        return (None, None);
    };
    match names.zone(text) {
        Ok(zone) => (Some(zone), None),
        Err(error) => (Some(TimeZone::UTC), Some(error)),
    }
}

fn system_zone() -> Result<TimeZone, ZoneError> {
    if cfg!(target_arch = "wasm32") {
        return Err(ZoneError::NoSystemZone);
    }
    TimeZone::try_system().map_err(|_| ZoneError::NoSystemZone)
}
