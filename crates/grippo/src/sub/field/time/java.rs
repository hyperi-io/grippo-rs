// Project:   grippo
// File:      crates/grippo/src/sub/field/time/java.rs
// Purpose:   Java-style date patterns, read in one pass with their optional sections
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Java-style date pattern dialect, as in `yyyy-MM-dd'T'HH:mm:ss.SSSXXX`.
//!
//! A pattern is translated when it is built into one step per letter or
//! literal. A step reads the text the way jiff's strtime reads the directive
//! for that letter, except `yy`, which reads 2000 to 2099 as java.time does.
//! The rest are pieces strtime has no directive for: a
//! zone name or an offset that may be `Z`, digits read and dropped, and `n`'s
//! nanosecond count. jiff then resolves the date and time. An optional section
//! `[...]` is tried where it stands and skipped when the rest of the text
//! doesn't read, so `[ yyyy]` takes a year the text has before it falls back
//! to the default one, and the fullest reading wins.

use jiff::Timestamp;
use jiff::civil::{Date, DateTime, Time};
use jiff::fmt::strtime::{BrokenDownTime, Meridiem};
use jiff::tz::{Offset, TimeZone};

use super::kernel::{Digits, Elem, Kernel};
use super::render::number as write_number;
use super::zone::{JAVA_OFFSET_LIMIT, checked_offset, fixed_abbreviation};
use super::{
    FormatError, RangeError, Stamp, TextZone, TimeDefaults, TimeError, ZoneError, ZoneRead,
    check_date, nanos, num, place, resolve_named, run_of, scope, today, year_for,
};
use crate::sub::field::field::{MONTHS, WEEKDAYS};
use crate::sub::field::steps::{Field, Names, read_number, word};
use crate::sub::tzdb::Spelling;

#[cfg(test)]
pub(super) mod reference;

/// The most readings a pattern's optional sections may give it: a miss can
/// try every one.
const MAX_READINGS: usize = 1024;
const TOO_MANY_READINGS: &str = "more than 1024 optional readings";

/// Java's short zone ids, `ZoneId.SHORT_IDS`, that name a zone rather than an offset.
/// They need the `time-tz` feature's database, and they read ahead of the
/// abbreviation table, so `CST` is `America/Chicago` here.
const SHARED_ZONES: &[(&str, &str)] = &[
    ("ACT", "Australia/Darwin"),
    ("AET", "Australia/Sydney"),
    ("AGT", "America/Argentina/Buenos_Aires"),
    ("ART", "Africa/Cairo"),
    ("AST", "America/Anchorage"),
    ("BET", "America/Sao_Paulo"),
    ("CAT", "Africa/Harare"),
    ("CNT", "America/St_Johns"),
    ("CST", "America/Chicago"),
    ("CTT", "Asia/Shanghai"),
    ("EAT", "Africa/Addis_Ababa"),
    ("ECT", "Europe/Paris"),
    ("IET", "America/Indiana/Indianapolis"),
    ("IST", "Asia/Kolkata"),
    ("MIT", "Pacific/Apia"),
    ("NET", "Asia/Yerevan"),
    ("NST", "Pacific/Auckland"),
    ("PLT", "Asia/Karachi"),
    ("PNT", "America/Phoenix"),
    ("PRT", "America/Puerto_Rico"),
    ("SST", "Pacific/Guadalcanal"),
    ("VST", "Asia/Ho_Chi_Minh"),
];

/// A Java-style date pattern, built by [`TimeFormat::strptime`] with
/// [`StrptimeDialect::Java`].
///
/// [`TimeFormat::strptime`]: super::TimeFormat::strptime
/// [`StrptimeDialect::Java`]: super::StrptimeDialect::Java
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaPattern {
    pattern: String,
    ops: Vec<Op>,
    /// Every token, sections taken, as the pattern prints.
    print: Vec<Tok>,
    /// The letters outside every section.
    base: Facts,
    split: Option<Split>,
    /// The fixed layout the pattern reads as, where it is one.
    kernel: Option<Kernel>,
}

/// A letter whose presence changes how another letter reads, such as `h`
/// beside an optional `a`, and each step's reading on a path without it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Split {
    letter: Facts,
    /// One for each op, at its index.
    without: Vec<Step>,
}

impl JavaPattern {
    /// The pattern as written.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub(super) const fn kernel(&self) -> Option<Kernel> {
        self.kernel
    }

    #[cfg(test)]
    pub(super) fn readings_len(&self) -> usize {
        reference::build(&self.pattern).map_or(0, |readings| readings.len())
    }

    /// `exact` reads each `S` run as exactly that many digits.
    pub(super) fn build(pattern: &str, exact: bool) -> Result<Self, FormatError> {
        let refuse = |part: String| FormatError::Pattern {
            pattern: pattern.to_owned(),
            part,
        };
        let nodes = tree(pattern).map_err(|part| refuse(part.to_owned()))?;
        if readings(&nodes).is_none() {
            return Err(refuse(TOO_MANY_READINGS.to_owned()));
        }
        // Every reading is part of the fullest, and one without `Y` part of the second, so
        // these two fail where any reading would, with the same message.
        let mut fullest = Vec::new();
        tokens(&nodes, None, &mut fullest);
        check(&fullest).map_err(refuse)?;
        let mut without_week = Vec::new();
        tokens(&nodes, Some('Y'), &mut without_week);
        check(&without_week).map_err(refuse)?;

        let all = facts(fullest.iter().copied());
        let base = direct(&nodes);
        let letter = if all.has(Facts::WEEK_YEAR) {
            Facts::WEEK_YEAR
        } else {
            Facts::MERIDIEM
        };
        let without = Ctx {
            exact,
            ..Ctx::default()
        };
        let with = Ctx {
            week: letter == Facts::WEEK_YEAR,
            meridiem: letter == Facts::MERIDIEM,
            exact,
        };
        let ctx = if base.has(letter) {
            [with; 2]
        } else if all.has(letter) {
            [with, without]
        } else {
            [without; 2]
        };
        let (mut ops, mut without) = (Vec::new(), Vec::new());
        compile(&nodes, ctx, &mut ops, &mut without);
        let differs = ops
            .iter()
            .zip(&without)
            .any(|(op, other)| matches!(op, Op::Step(step) if step != other));
        let split = differs.then_some(Split { letter, without });
        Ok(Self {
            pattern: pattern.to_owned(),
            kernel: kernel_of(&ops, base, split.is_some()),
            ops,
            print: fullest,
            base,
            split,
        })
    }

    /// Write `ts` in `zone` as Java prints the pattern, each optional section
    /// included, since an instant in a zone has every field a section needs.
    pub(super) fn print(&self, ts: Timestamp, zone: &TimeZone, out: &mut String) {
        let info = zone.to_offset_info(ts);
        let at = Printed {
            dt: info.offset().to_datetime(ts),
            offset: info.offset(),
            zone,
            abbreviation: info.abbreviation(),
        };
        for tok in &self.print {
            match *tok {
                Tok::Lit(c) => out.push(c),
                Tok::Letter(c, n) => at.letter(c, n, out),
            }
        }
    }

    /// The fullest reading that takes the whole of `input`.
    #[inline(never)]
    pub(super) fn general(&self, input: &[u8], d: &TimeDefaults) -> Result<Stamp, TimeError> {
        let start = Path::default();
        self.split.as_ref().map_or_else(
            || self.walk(input, d, 0, start, self.base),
            |split| self.walk_split(split, input, d, 0, [Some(start); 2], self.base),
        )
    }

    /// Read from op `i` to the end, each section taken before it is skipped.
    fn walk<'i>(
        &self,
        input: &'i [u8],
        d: &TimeDefaults,
        mut i: usize,
        mut path: Path<'i>,
        seen: Facts,
    ) -> Result<Stamp, TimeError> {
        while let Some(op) = self.ops.get(i) {
            match op {
                Op::Section { end, facts } => {
                    match self.walk(input, d, i + 1, path, seen.with(*facts)) {
                        Ok(ts) => return Ok(ts),
                        Err(e) if e.is_context() => {
                            return self
                                .walk(input, d, *end, path, seen)
                                .map_err(|skipped| context_or(skipped, e));
                        }
                        Err(_) => {}
                    }
                    i = *end;
                }
                Op::Step(step) => {
                    path.read(*step, input)?;
                    i += 1;
                }
            }
        }
        path.finish(input, d, seen)
    }

    /// [`Self::walk`] with a path for each reading of the split letter, the
    /// second dropped once the letter is read.
    fn walk_split<'i>(
        &self,
        split: &Split,
        input: &'i [u8],
        d: &TimeDefaults,
        mut i: usize,
        mut paths: [Option<Path<'i>>; 2],
        seen: Facts,
    ) -> Result<Stamp, TimeError> {
        while let Some(op) = self.ops.get(i) {
            match op {
                Op::Section { end, facts } => {
                    let inner = seen.with(*facts);
                    let mut taken = paths;
                    if inner.has(split.letter) {
                        taken[1] = None;
                    }
                    if taken.iter().any(Option::is_some) {
                        match self.walk_split(split, input, d, i + 1, taken, inner) {
                            Ok(ts) => return Ok(ts),
                            Err(e) if e.is_context() => {
                                return self
                                    .walk_split(split, input, d, *end, paths, seen)
                                    .map_err(|skipped| context_or(skipped, e));
                            }
                            Err(_) => {}
                        }
                    }
                    i = *end;
                }
                Op::Step(step) => {
                    let mut failed = None;
                    let other = split.without.get(i).copied().unwrap_or(Step::Never);
                    for (slot, step) in paths.iter_mut().zip([*step, other]) {
                        if let Some(path) = slot
                            && let Err(e) = path.read(step, input)
                        {
                            failed = Some(e);
                            *slot = None;
                        }
                    }
                    if paths.iter().all(Option::is_none) {
                        return Err(failed.map_or_else(miss, TimeError::from));
                    }
                    i += 1;
                }
            }
        }
        paths[usize::from(!seen.has(split.letter))]
            .ok_or_else(miss)?
            .finish(input, d, seen)
    }
}

/// The kernel for a pattern whose whole reading is a fixed layout: no split letter, a year that
/// is plain or absent and a clock that is kept. A section of white space after white space reads
/// the same taken or skipped, so it is no part of the layout.
fn kernel_of(ops: &[Op], base: Facts, split: bool) -> Option<Kernel> {
    if split
        || !matches!(base.year(), Year::Plain | Year::Absent)
        || !matches!(base.clock(), Clock::Kept)
    {
        return None;
    }
    let mut elems = Vec::with_capacity(ops.len());
    let mut at = 0;
    while let Some(op) = ops.get(at) {
        at += 1;
        let elem = match op {
            Op::Step(Step::Year { .. }) => Elem::Year,
            Op::Step(Step::Month) => Elem::Month,
            Op::Step(Step::MonthAbbrev) => Elem::MonthName,
            Op::Step(Step::Day) => Elem::Day,
            Op::Step(Step::Hour(_)) => Elem::Hour,
            Op::Step(Step::Minute) => Elem::Minute,
            Op::Step(Step::Second) => Elem::Second,
            Op::Step(Step::Space) => Elem::Space,
            Op::Step(Step::Byte(b)) => Elem::Lit(*b),
            Op::Step(Step::Zone(ZoneText::Name)) => Elem::ZoneName,
            Op::Step(Step::Fraction(digits)) => Elem::Fraction(
                digits.map_or(Digits::Any, |n| Digits::Exact(u8::try_from(n).unwrap_or(0))),
            ),
            Op::Section { end, .. }
                if elems.last() == Some(&Elem::Space)
                    && ops
                        .get(at..*end)?
                        .iter()
                        .all(|op| matches!(op, Op::Step(Step::Space))) =>
            {
                at = *end;
                continue;
            }
            _ => return None,
        };
        elems.push(elem);
    }
    Kernel::for_elems(&elems)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// An optional section, whose steps run up to `end` or not at all, and
    /// the letters outside its own inner sections.
    Section {
        end: usize,
        facts: Facts,
    },
    Step(Step),
}

/// One letter or literal, read as strtime reads its directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Literal whitespace, which takes any run of it or none.
    Space,
    Byte(u8),
    Text(char),
    /// `G`, written `AD`.
    Era,
    /// `%Y`: a sign, then up to 4 digits, all 4 where `wide`, so `23` under `yyyy` falls through
    /// to a `yy` format.
    Year {
        wide: bool,
        /// A `y`, which counts within its era.
        of_era: bool,
    },
    /// `yy`: 2000 to 2099, java.time's two-digit year with base 2000.
    Year2 {
        of_era: bool,
    },
    Month,
    MonthAbbrev,
    MonthName,
    Day,
    DayOfYear,
    WeekdayAbbrev,
    WeekdayName,
    AmPm,
    /// `H`, or with `true` an `h` that has no `a`.
    Hour(bool),
    /// `k`: the clock hour, 1 to 24.
    ClockHour,
    Hour12,
    Minute,
    Second,
    /// `%f`: up to 9 digits, or with `Some(n)` exactly `n`.
    Fraction(Option<usize>),
    Zone(ZoneText),
    /// Digits read and dropped: a week-based year's month and day.
    Skip {
        min: usize,
        max: usize,
    },
    /// `n`: nanoseconds written as a count, so `.9196243` is 9,196,243 ns.
    Nanos,
    /// `N`: nanoseconds since midnight.
    DayNanos,
    /// A letter only readings with the split letter hold.
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZoneText {
    /// A numeric offset, and `Z` for zero where the letter allows it.
    Offset(Zulu),
    /// A zone name, an IANA id, `UTC+01:00`, or a numeric offset.
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Zulu {
    Accepted,
    Refused,
}

/// The letters a reading holds that decide how its year and clock resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Facts(u16);

impl Facts {
    const NONE: Self = Self(0);
    /// `y` or `u`.
    const YEAR: Self = Self(1);
    const WEEK_YEAR: Self = Self(1 << 2);
    const MERIDIEM: Self = Self(1 << 3);
    /// `H`, `k` or `h`.
    const HOUR: Self = Self(1 << 4);
    /// `h`.
    const TWELVE: Self = Self(1 << 5);
    const MINUTE: Self = Self(1 << 6);
    const SECOND: Self = Self(1 << 7);
    /// `S` or `n`.
    const FRACTION: Self = Self(1 << 8);
    /// `H` or `k`.
    const HOUR_OF_DAY: Self = Self(1 << 9);

    const fn of(tok: Tok) -> Self {
        let Tok::Letter(c, _) = tok else {
            return Self::NONE;
        };
        match c {
            'y' | 'u' => Self::YEAR,
            'Y' => Self::WEEK_YEAR,
            'a' => Self::MERIDIEM,
            'H' | 'k' => Self::HOUR.with(Self::HOUR_OF_DAY),
            'h' => Self::HOUR.with(Self::TWELVE),
            'm' => Self::MINUTE,
            's' => Self::SECOND,
            'S' | 'n' => Self::FRACTION,
            'N' => Self(Self::HOUR.0 | Self::MINUTE.0 | Self::SECOND.0),
            _ => Self::NONE,
        }
    }

    const fn has(self, bit: Self) -> bool {
        self.0 & bit.0 != 0
    }

    const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn year(self) -> Year {
        if self.has(Self::WEEK_YEAR) {
            Year::WeekBased
        } else if self.has(Self::YEAR) {
            Year::Plain
        } else {
            Year::Absent
        }
    }

    const fn clock(self) -> Clock {
        let timed = self.has(Self::SECOND) || self.has(Self::FRACTION);
        let gap =
            self.has(Self::HOUR) && timed && !(self.has(Self::MINUTE) && self.has(Self::SECOND));
        let half_day =
            self.has(Self::TWELVE) && !self.has(Self::MERIDIEM) && !self.has(Self::HOUR_OF_DAY);
        if gap || half_day {
            Clock::Dropped
        } else {
            Clock::Kept
        }
    }
}

fn facts(toks: impl Iterator<Item = Tok>) -> Facts {
    toks.fold(Facts::NONE, |seen, tok| seen.with(Facts::of(tok)))
}

/// What a reading's other letters change about how one letter reads.
#[derive(Debug, Clone, Copy, Default)]
struct Ctx {
    /// A `Y`: the month and day letters are digits read and dropped.
    week: bool,
    /// An `a`: `h` is the 12-hour clock.
    meridiem: bool,
    /// An `S` run reads exactly as many digits as it has letters.
    exact: bool,
}

/// How far one reading of the pattern has got through the text.
#[derive(Debug, Clone, Copy, Default)]
struct Path<'i> {
    at: usize,
    fields: Fields,
    zone: Option<ZoneRead<'i>>,
    /// What an offset letter read, which a zone name after it may replace in `zone`.
    offset: Option<Offset>,
    /// A zone name another zone replaced isn't one the database holds.
    unknown_zone: bool,
}

/// What the steps have read, held as jiff's broken-down time holds it.
#[derive(Debug, Clone, Copy, Default)]
struct Fields {
    /// The year `u` or `Y` read.
    year: Option<i16>,
    /// The year `y` read, counted within its era.
    year_of_era: Option<i16>,
    /// Whether `G` read `BC`: the year read is the year of that era.
    bc: Option<bool>,
    month: Option<i8>,
    day: Option<i8>,
    day_of_year: Option<i16>,
    meridiem: Option<Meridiem>,
    /// The hour of the day, which `H`, `k` or `N` reads and an `h` gives where none of them does.
    hour: Option<i8>,
    /// What `h` read.
    twelve: Option<i8>,
    minute: Option<i8>,
    second: Option<i8>,
    nanos: Option<i32>,
    /// What `N` read: the hour, minute, second and nanoseconds of the day.
    of_day: Option<(i8, i8, i8, i32)>,
}

impl Fields {
    fn set_year(&mut self, of_era: bool, year: i16) -> Result<(), Miss> {
        let slot = if of_era {
            &mut self.year_of_era
        } else {
            &mut self.year
        };
        agree(slot, year)
    }

    /// The year `u`, `y` and `G` read, or says two of them disagree, whatever their order.
    fn settled_year(&self) -> Result<Option<i16>, TimeError> {
        let bc = self.bc.unwrap_or(false);
        let of_era = |year: i16, bc: bool| if bc { 1 - year } else { year };
        match (self.year, self.year_of_era) {
            (Some(year), Some(y)) if of_era(y, self.bc.unwrap_or(year <= 0)) != year => Err(miss()),
            (Some(year), Some(_)) => Ok(Some(year)),
            (year, y) => Ok(year.or(y).map(|year| of_era(year, bc))),
        }
    }

    /// The clock `count` nanoseconds after midnight, which every other `N` has to read too.
    fn set_nano_of_day(&mut self, count: i64) -> Result<(), Miss> {
        let secs = count / 1_000_000_000;
        let read = (
            bound(Field::Hour, secs / 3600)?,
            bound(Field::Minute, secs / 60 % 60)?,
            bound(Field::Second, secs % 60)?,
            i32::try_from(count % 1_000_000_000).map_err(|_| Miss::Shape)?,
        );
        agree(&mut self.of_day, read)
    }

    /// Gives the clock the time `N`, `H`, `h` and `a` read, or says two of them disagree,
    /// whatever their order, as java.time does.
    fn settle_clock(&mut self) -> Result<(), TimeError> {
        if let Some((h, m, s, ns)) = self.of_day {
            if self.meridiem.is_some_and(|half| noon_side(half, h) != h) {
                return Err(miss());
            }
            agree(&mut self.hour, h)?;
            agree(&mut self.minute, m)?;
            agree(&mut self.second, s)?;
            agree(&mut self.nanos, ns)?;
        }
        match (self.hour, self.twelve) {
            (Some(hour), Some(h)) if h != hour && (h > 12 || h % 12 != hour % 12) => {
                return Err(miss());
            }
            (None, Some(h)) => self.hour = Some(self.meridiem.map_or(h, |m| noon_side(m, h))),
            _ => {}
        }
        match (self.hour, self.meridiem) {
            // `14:30 AM`
            (Some(hour), Some(m)) if noon_side(m, hour) != hour => {
                Err(TimeError::Range(RangeError::Impossible))
            }
            _ => Ok(()),
        }
    }

    fn broken_down(&self, year: Option<i16>) -> Result<BrokenDownTime, jiff::Error> {
        let mut tm = BrokenDownTime::default();
        tm.set_year(year)?;
        tm.set_month(self.month)?;
        tm.set_day(self.day)?;
        tm.set_day_of_year(self.day_of_year)?;
        tm.set_meridiem(self.meridiem);
        tm.set_hour(self.hour)?;
        tm.set_minute(self.minute)?;
        tm.set_second(self.second)?;
        tm.set_subsec_nanosecond(self.nanos)?;
        Ok(tm)
    }
}

/// Holds `read` in `slot`, or says the field was read before as another value.
#[inline]
fn agree<T: Copy + PartialEq>(slot: &mut Option<T>, read: T) -> Result<(), Miss> {
    match *slot {
        Some(held) if held != read => Err(Miss::Shape),
        _ => {
            *slot = Some(read);
            Ok(())
        }
    }
}

const fn noon_side(m: Meridiem, hour: i8) -> i8 {
    match m {
        Meridiem::AM => hour % 12,
        Meridiem::PM => hour % 12 + 12,
    }
}

impl<'i> Path<'i> {
    /// The instant this path read, where it took the whole of `input` and
    /// `seen` holds its letters.
    fn finish(mut self, input: &[u8], d: &TimeDefaults, seen: Facts) -> Result<Stamp, TimeError> {
        if self.at != input.len() {
            return Err(miss());
        }
        if self.unknown_zone {
            return Err(TimeError::Zone(ZoneError::Unknown));
        }
        self.fields.settle_clock()?;
        let year = self.fields.settled_year()?;
        let mut tm = self.fields.broken_down(year).map_err(TimeError::read)?;
        let named;
        let zone = match self.zone {
            None => None,
            Some(ZoneRead::Fixed(off)) => Some(TextZone::Fixed(off)),
            Some(ZoneRead::Named(name)) => {
                named = resolve_named(name, Spelling::Exact)?;
                Some(TextZone::Named(&named))
            }
        };
        // java.time takes an offset before the zone beside it.
        let zone = self.offset.map(TextZone::Fixed).or(zone);
        // `hh` with no `a` drops the clock, but not the time `N` gave.
        let clock = match self.fields.of_day {
            Some(_) => Clock::Kept,
            None => seen.clock(),
        };
        let dt = civil(&mut tm, (d, zone), seen.year(), clock)?;
        let date = dt.date();
        let Fields { month, day, .. } = self.fields;
        // jiff reads `D` alone where the month or the day beside it is missing.
        if let Some(n) = self.fields.day_of_year
            && (n != date.day_of_year()
                || month.is_some_and(|m| m != date.month())
                || day.is_some_and(|d| d != date.day()))
        {
            return Err(miss());
        }
        place(dt, zone, d)
    }

    /// Holds the last zone read, and a name before it still has to be a zone's.
    fn set_zone(&mut self, kind: ZoneText, zone: ZoneRead<'i>) -> Result<(), Miss> {
        if let (ZoneText::Offset(_), ZoneRead::Fixed(offset)) = (kind, zone) {
            agree(&mut self.offset, offset)?;
        }
        if let Some(ZoneRead::Named(name)) = self.zone.replace(zone) {
            self.unknown_zone |= resolve_named(name, Spelling::Exact).is_err();
        }
        Ok(())
    }

    fn read(&mut self, step: Step, input: &'i [u8]) -> Result<(), Miss> {
        let rest = input.get(self.at..).unwrap_or_default();
        let f = &mut self.fields;
        let used = match step {
            Step::Space => rest.iter().take_while(|b| b.is_ascii_whitespace()).count(),
            Step::Byte(b) if rest.first() == Some(&b) => 1,
            Step::Text(c) => {
                let mut buf = [0; 4];
                let text = c.encode_utf8(&mut buf).as_bytes();
                if !rest.starts_with(text) {
                    return Err(Miss::Shape);
                }
                text.len()
            }
            Step::Era if rest.starts_with(b"AD") => {
                agree(&mut f.bc, false)?;
                2
            }
            Step::Era if rest.starts_with(b"BC") => {
                agree(&mut f.bc, true)?;
                2
            }
            Step::Year { wide, of_era } => {
                let sign = usize::from(matches!(rest.first(), Some(b'+' | b'-')));
                let (n, used) = number(&rest[sign..], 4)?;
                if wide && rest[sign..sign + used].trim_ascii_start().len() < 4 {
                    return Err(Miss::ShortYear);
                }
                let year: i16 = bound(Field::Year, n)?;
                let negative = rest.first() == Some(&b'-');
                f.set_year(of_era, if negative { -year } else { year })?;
                sign + used
            }
            Step::Year2 { of_era } => {
                let (n, used) = number(rest, 2)?;
                f.set_year(of_era, bound(Field::Year, n + 2000)?)?;
                used
            }
            Step::Month => {
                let (n, used) = number(rest, 2)?;
                agree(&mut f.month, bound(Field::Month, n)?)?;
                used
            }
            Step::MonthAbbrev => {
                agree(&mut f.month, name(rest, Names::Month { full: false })?.0)?;
                3
            }
            Step::MonthName => {
                let (i, used) = name(rest, Names::Month { full: true })?;
                agree(&mut f.month, i)?;
                used
            }
            Step::Day => {
                let (n, used) = number(rest, 2)?;
                agree(&mut f.day, bound(Field::Day, n)?)?;
                used
            }
            Step::DayOfYear => {
                let (n, used) = number(rest, 3)?;
                agree(&mut f.day_of_year, bound(Field::DayOfYear, n)?)?;
                used
            }
            Step::WeekdayAbbrev => {
                name(rest, Names::Weekday { full: false })?;
                3
            }
            Step::WeekdayName => name(rest, Names::Weekday { full: true })?.1,
            Step::AmPm => {
                let half = rest.get(..2).ok_or(Miss::Shape)?;
                let half = if half.eq_ignore_ascii_case(b"am") {
                    Meridiem::AM
                } else if half.eq_ignore_ascii_case(b"pm") {
                    Meridiem::PM
                } else {
                    return Err(Miss::Shape);
                };
                agree(&mut f.meridiem, half)?;
                2
            }
            Step::Hour(twelve) => {
                let (n, used) = number(rest, 2)?;
                let slot = if twelve { &mut f.twelve } else { &mut f.hour };
                agree(slot, bound(Field::Hour, n)?)?;
                used
            }
            Step::ClockHour => {
                let (n, used) = number(rest, 2)?;
                // The clock hour of the day runs 1 to 24, and 24 is hour 0.
                let hour: i8 = bound(Field::ClockHour, n)?;
                agree(&mut f.hour, hour % 24)?;
                used
            }
            Step::Hour12 => {
                let (n, used) = number(rest, 2)?;
                agree(&mut f.twelve, bound(Field::Hour12, n)?)?;
                used
            }
            Step::Minute => {
                let (n, used) = number(rest, 2)?;
                agree(&mut f.minute, bound(Field::Minute, n)?)?;
                used
            }
            Step::Second => {
                let (n, used) = number(rest, 2)?;
                // strtime reads a leap second as 59.
                agree(&mut f.second, bound::<i8>(Field::Second, n)?.min(59))?;
                used
            }
            Step::Fraction(exact) => {
                let n = run_of(rest, 0, exact.unwrap_or(9));
                if n == 0 || exact.is_some_and(|exact| n < exact) {
                    return Err(Miss::Shape);
                }
                agree(&mut f.nanos, nanos(&rest[..n]))?;
                n
            }
            Step::Zone(kind) => {
                let (zone, used) = text_zone(rest, kind).ok_or(Miss::Zone)?;
                self.set_zone(kind, zone)?;
                used
            }
            Step::Skip { min, max } => {
                let n = run_of(rest, 0, max);
                if n < min {
                    return Err(Miss::Shape);
                }
                n
            }
            Step::Nanos => {
                let n = run_of(rest, 0, 9);
                if n == 0 {
                    return Err(Miss::Shape);
                }
                let count = i32::try_from(num(&rest[..n])).map_err(|_| Miss::Shape)?;
                agree(&mut f.nanos, count)?;
                n
            }
            Step::DayNanos => {
                let n = run_of(rest, 0, 18);
                if n == 0 {
                    return Err(Miss::Shape);
                }
                f.set_nano_of_day(num(&rest[..n]))?;
                n
            }
            Step::Byte(_) | Step::Era | Step::Never => return Err(Miss::Shape),
        };
        self.at += used;
        Ok(())
    }
}

const fn miss() -> TimeError {
    TimeError::Shape("a timestamp in the Java pattern")
}

/// The error for a section that read to a context error and whose skip didn't read either:
/// the skip's own context error, else the section's.
const fn context_or(skipped: TimeError, taken: TimeError) -> TimeError {
    if skipped.is_context() { skipped } else { taken }
}

/// Why a step didn't read, kept to a few bytes so a step's result needn't
/// go through memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Miss {
    Shape,
    Zone,
    /// Fewer than four digits under `yyyy`.
    ShortYear,
    /// A number outside the range strtime holds the unit to.
    Range(Field),
}

impl From<Miss> for TimeError {
    fn from(miss: Miss) -> Self {
        match miss {
            Miss::Shape => Self::Shape("a timestamp in the Java pattern"),
            Miss::Zone => Self::Shape("a zone the Java pattern reads"),
            Miss::ShortYear => Self::Shape("a 4-digit year"),
            Miss::Range(field) => Self::Range(RangeError::of(field)),
        }
    }
}

/// `n` where it lies in the values of `field`.
#[inline]
fn bound<T: TryFrom<i64>>(field: Field, n: i64) -> Result<T, Miss> {
    field.check(n).ok_or(Miss::Range(field))
}

/// Up to `width` digits after any ASCII whitespace, as strtime reads a number,
/// and the bytes they took.
fn number(rest: &[u8], width: usize) -> Result<(i64, usize), Miss> {
    read_number(rest, width).map_err(|_| Miss::Shape)
}

/// January or Sunday = 1, from the name at the head of `rest` in any case, and its length.
fn name(rest: &[u8], names: Names) -> Result<(i8, usize), Miss> {
    let (i, len) = word(rest, names).ok_or(Miss::Shape)?;
    Ok((i8::try_from(i + 1).map_err(|_| Miss::Shape)?, len))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Year {
    /// `y` or `u`.
    Plain,
    /// `Y`: the week-based year, which names no month or day, so the date is
    /// the Sunday on or before 1 January.
    WeekBased,
    /// No year letter: from the defaults.
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clock {
    Kept,
    /// Java resolves no time from `h` alone with no `a`, or from a second or fraction
    /// with no unit above it, so the date is read at midnight.
    Dropped,
}

/// `tm`'s date, its month and day checked against its year first.
fn to_date(tm: &BrokenDownTime) -> Result<Date, TimeError> {
    if let (Some(y), Some(mo), Some(d)) = (tm.year(), tm.month(), tm.day()) {
        check_date(i64::from(y), i64::from(mo), i64::from(d))?;
    }
    tm.to_date().map_err(TimeError::read)
}

/// The date and time `tm` gives, as Java resolves a reading with these letters.
fn civil(
    tm: &mut BrokenDownTime,
    (d, zone): (&TimeDefaults, Option<TextZone<'_>>),
    year: Year,
    clock: Clock,
) -> Result<DateTime, TimeError> {
    // Java resolves the date from its numbers and ignores a day name that disagrees.
    tm.set_weekday(None);
    let date = match year {
        Year::WeekBased => week_start(tm.year().ok_or_else(miss)?).map_err(TimeError::read)?,
        Year::Plain => {
            first_of_year(tm).map_err(TimeError::read)?;
            to_date(tm)?
        }
        Year::Absent => {
            if let Some(month) = tm.month() {
                tm.set_year(Some(year_for(d, zone, month, tm.day().unwrap_or(1))?))
                    .map_err(TimeError::read)?;
            } else if let Some(date) = scope().date
                && tm.day().is_none()
                && tm.day_of_year().is_none()
            {
                tm.set_year(Some(date.year())).map_err(TimeError::read)?;
                tm.set_month(Some(date.month())).map_err(TimeError::read)?;
                tm.set_day(Some(date.day())).map_err(TimeError::read)?;
            } else {
                tm.set_year(Some(this_year(d, zone)?))
                    .map_err(TimeError::read)?;
                first_of_year(tm).map_err(TimeError::read)?;
            }
            to_date(tm)?
        }
    };
    let time = match clock {
        Clock::Kept => tm.to_time().map_err(TimeError::read)?,
        Clock::Dropped => Time::midnight(),
    };
    Ok(DateTime::from_parts(date, time))
}

/// A year with no month or day of the year is 1 January, as Java resolves it.
fn first_of_year(tm: &mut BrokenDownTime) -> Result<(), jiff::Error> {
    if tm.month().is_none() && tm.day_of_year().is_none() {
        tm.set_month(Some(1))?;
        if tm.day().is_none() {
            tm.set_day(Some(1))?;
        }
    }
    Ok(())
}

/// The year for a text with no date at all: Java's is 1 January this year, in the zone that
/// places the text.
pub(super) fn this_year(d: &TimeDefaults, zone: Option<TextZone<'_>>) -> Result<i16, TimeError> {
    match (d.year, d.now) {
        (Some(year), _) => Ok(year),
        (None, Some(now)) => Ok(today(d, zone, now).year()),
        (None, None) => Err(TimeError::NoYear),
    }
}

/// The zone at the front of `rest`, after any whitespace, and the bytes it took.
fn text_zone(rest: &[u8], kind: ZoneText) -> Option<(ZoneRead<'_>, usize)> {
    let text = std::str::from_utf8(rest).ok()?;
    let trimmed = text.trim_start();
    let lead = text.len() - trimmed.len();
    let b = trimmed.as_bytes();
    if matches!(b.first(), Some(b'+' | b'-')) {
        let (off, used) = numeric_offset(b)?;
        return Some((ZoneRead::Fixed(off), lead + used));
    }
    match kind {
        ZoneText::Offset(Zulu::Accepted) if b.first() == Some(&b'Z') => {
            return Some((ZoneRead::Fixed(Offset::UTC), lead + 1));
        }
        ZoneText::Offset(_) => return None,
        ZoneText::Name => {}
    }
    // As Java reads them: `UTC`, `GMT` or `UT` takes an offset or nothing, so
    // `GMT0` reads `GMT` and leaves `0`, and `UTC-x` leaves `-x`.
    if let Some(prefix) = ["UTC", "GMT", "UT"]
        .into_iter()
        .find(|p| trimmed.starts_with(p))
    {
        let len = prefix.len();
        let (off, used) = numeric_offset(&b[len..]).unwrap_or((Offset::UTC, 0));
        return Some((ZoneRead::Fixed(off), lead + len + used));
    }
    let letters = zone_id_len(b);
    let whole = letters
        + b[letters..]
            .iter()
            .take(MAX_ZONE_TEXT)
            .take_while(|c| c.is_ascii_alphanumeric())
            .count();
    // The longest id the zone tables or database hold, cut where letters
    // meet digits: `EST5EDT1200` reads `EST5EDT` and leaves `1200`.
    let boundary = |i: usize| i == whole || b[i - 1].is_ascii_digit() != b[i].is_ascii_digit();
    let len = (letters + 1..=whole)
        .rev()
        .filter(|&i| letters > 0 && boundary(i))
        .find(|&i| trimmed.get(..i).and_then(named_zone).is_some())
        .unwrap_or(letters);
    let name = trimmed.get(..len).filter(|n| !n.is_empty())?;
    Some((named_zone(name)?, lead + len))
}

/// The most bytes of zone text read past its letters, so a long run of
/// letters and digits costs a bounded number of lookups.
const MAX_ZONE_TEXT: usize = 64;

/// The length of a zone name or IANA id at the front of `b`.
fn zone_id_len(b: &[u8]) -> usize {
    if !b.first().is_some_and(u8::is_ascii_alphabetic) {
        return 0;
    }
    let mut region = false;
    b.iter()
        .take_while(|&&c| {
            region |= c == b'/';
            c.is_ascii_alphabetic()
                || matches!(c, b'_' | b'/')
                || (region && (c.is_ascii_digit() || matches!(c, b'-' | b'+')))
        })
        .count()
}

/// `+HH`, `+HHMM`, `+HH:MM`, and seconds after either, as an offset and its
/// length. Java's offsets stop at 18 hours either way, and minutes and
/// seconds at 59.
fn numeric_offset(b: &[u8]) -> Option<(Offset, usize)> {
    let neg = match b.first()? {
        b'+' => false,
        b'-' => true,
        _ => return None,
    };
    let two = |at: usize| (run_of(b, at, 2) == 2).then(|| num(&b[at..at + 2]));
    let hours = two(1)?;
    let mut rest = [0, 0];
    let mut end = 3;
    for part in &mut rest {
        let at = if b.get(end) == Some(&b':') {
            end + 1
        } else {
            end
        };
        let Some(v) = two(at) else { break };
        *part = v;
        end = at + 2;
    }
    let [minutes, seconds] = rest;
    Some((
        checked_offset(neg, hours, minutes, seconds, JAVA_OFFSET_LIMIT)?,
        end,
    ))
}

/// The offset of the zone `name` names, where it is one offset the whole year.
pub(super) fn fixed_zone(name: &[u8]) -> Option<Offset> {
    match named_zone(std::str::from_utf8(name).ok()?)? {
        ZoneRead::Fixed(off) => Some(off),
        ZoneRead::Named(_) => None,
    }
}

fn named_zone(name: &str) -> Option<ZoneRead<'_>> {
    // No short id or abbreviation has a `/`, so a region id skips both tables.
    if name.contains('/') {
        return Some(ZoneRead::Named(name));
    }
    if matches!(name, "UTC" | "GMT" | "UT" | "Z" | "Zulu") {
        return Some(ZoneRead::Fixed(Offset::UTC));
    }
    if let Some(&(_, zone)) = SHARED_ZONES.iter().find(|(n, _)| *n == name) {
        return Some(ZoneRead::Named(zone));
    }
    if let Some(offset) = fixed_abbreviation(name) {
        return Some(ZoneRead::Fixed(offset));
    }
    // Java reads zone ids case-sensitively, and the database ignores case.
    crate::sub::tzdb::zone(name)
        .is_ok_and(|tz| tz.iana_name() == Some(name))
        .then_some(ZoneRead::Named(name))
}

/// An instant in a zone, as the printer reads its fields.
struct Printed<'z> {
    dt: DateTime,
    offset: Offset,
    zone: &'z TimeZone,
    abbreviation: &'z str,
}

impl Printed<'_> {
    /// Write the letter `c` repeated `n` times, which the build has checked.
    fn letter(&self, c: char, n: usize, out: &mut String) {
        let (date, time) = (self.dt.date(), self.dt.time());
        match (c, n) {
            ('G', _) => out.push_str(if date.year() > 0 { "AD" } else { "BC" }),
            ('u', _) => year(out, i64::from(date.year()), n),
            ('y', _) => year(out, i64::from(year_of_era(date.year())), n),
            ('Y', _) => year(out, i64::from(week_year(date)), n),
            ('M' | 'L', 3) => out.push_str(&MONTHS[month_index(date)][..3]),
            ('M' | 'L', 4) => out.push_str(MONTHS[month_index(date)]),
            ('M' | 'L', _) => pad(out, date.month().into(), n),
            ('d', _) => pad(out, date.day().into(), n),
            ('D', _) => pad(out, date.day_of_year().into(), n),
            ('E', 4) => out.push_str(WEEKDAYS[weekday_index(date)]),
            ('E', _) => out.push_str(&WEEKDAYS[weekday_index(date)][..3]),
            ('w', _) => pad(out, week_of_week_year(date), n),
            ('W', _) => {
                let lead = i64::from(date.first_of_month().weekday().to_sunday_zero_offset());
                pad(out, (i64::from(date.day()) - 1 + lead) / 7 + 1, n);
            }
            ('F', _) => pad(out, (i64::from(date.day()) - 1) / 7 + 1, n),
            ('a', _) => out.push_str(if time.hour() < 12 { "AM" } else { "PM" }),
            ('H', _) => pad(out, time.hour().into(), n),
            ('k', _) => pad(
                out,
                if time.hour() == 0 {
                    24
                } else {
                    time.hour().into()
                },
                n,
            ),
            ('h', _) => pad(out, (i64::from(time.hour()) + 11) % 12 + 1, n),
            ('m', _) => pad(out, time.minute().into(), n),
            ('s', _) => pad(out, time.second().into(), n),
            ('S', _) => {
                // The first `n` of the nine digits of the nanoseconds.
                let mut nanos = String::with_capacity(9);
                write_number(&mut nanos, i128::from(time.subsec_nanosecond()), 9);
                out.push_str(&nanos[..n.min(9)]);
            }
            ('n', _) => pad(out, time.subsec_nanosecond().into(), n),
            ('N', _) => {
                let secs = (i64::from(time.hour()) * 60 + i64::from(time.minute())) * 60
                    + i64::from(time.second());
                pad(
                    out,
                    secs * 1_000_000_000 + i64::from(time.subsec_nanosecond()),
                    n,
                );
            }
            ('X', _) => offset_text(out, self.offset, n, Some("Z")),
            ('x', _) => offset_text(out, self.offset, n, None),
            ('Z', 1..=3) => offset_text(out, self.offset, 2, None),
            ('Z', 4) => {
                out.push_str("GMT");
                if self.offset != Offset::UTC {
                    offset_text(out, self.offset, 5, None);
                }
            }
            ('Z', _) => offset_text(out, self.offset, 5, Some("Z")),
            ('V', _) => match self.zone.iana_name() {
                Some(name) => out.push_str(name),
                None => offset_text(out, self.offset, 5, Some("Z")),
            },
            // `z` and `v` write the zone's abbreviation, or a fixed zone's offset.
            _ if self.zone.iana_name().is_some() || *self.zone == TimeZone::UTC => {
                out.push_str(self.abbreviation);
            }
            _ => offset_text(out, self.offset, 5, Some("Z")),
        }
    }
}

fn month_index(date: Date) -> usize {
    date.month().unsigned_abs() as usize - 1
}

fn weekday_index(date: Date) -> usize {
    date.weekday().to_sunday_zero_offset().unsigned_abs() as usize
}

/// Java's year of era: 1 BC is year 0.
const fn year_of_era(year: i16) -> i16 {
    if year > 0 { year } else { 1 - year }
}

/// The Sunday on or before 1 January of `year`, where its week-based year
/// starts, as the reader takes it.
fn week_start(year: i16) -> Result<Date, jiff::Error> {
    let first = Date::new(year, 1, 1)?;
    let back = first.weekday().to_sunday_zero_offset();
    first.checked_sub(jiff::Span::new().days(back))
}

/// The week-based year `date` is in: the next year from its starting Sunday on.
fn week_year(date: Date) -> i16 {
    let next = date.year().saturating_add(1);
    match week_start(next) {
        Ok(start) if date >= start => next,
        _ => date.year(),
    }
}

/// The week of the week-based year, 1 for the week holding 1 January.
fn week_of_week_year(date: Date) -> i64 {
    week_start(week_year(date))
        .and_then(|start| start.until(date))
        .map_or(1, |span| i64::from(span.get_days()) / 7 + 1)
}

/// A year at Java's widths: two letters its last two digits, otherwise
/// zero-padded to the letter count, so `yyyy` writes year 23 as `0023`.
fn year(out: &mut String, year: i64, n: usize) {
    if n == 2 {
        pad(out, year.rem_euclid(100), 2);
    } else {
        pad(out, year, n);
    }
}

fn pad(out: &mut String, value: i64, width: usize) {
    write_number(out, i128::from(value), width);
}

/// An offset as Java's `X` and `x` widths print it: 1 `+HH` with `MM` where
/// the minutes aren't zero, 2 `+HHMM`, 3 `+HH:MM`, 4 and 5 those with seconds
/// where they aren't zero. `zero` is the text for UTC, else the digits.
fn offset_text(out: &mut String, offset: Offset, width: usize, zero: Option<&str>) {
    if let (Some(text), true) = (zero, offset == Offset::UTC) {
        out.push_str(text);
        return;
    }
    let secs = offset.seconds();
    out.push(if secs < 0 { '-' } else { '+' });
    let abs = i64::from(secs.unsigned_abs());
    let (h, m, s) = (abs / 3600, abs / 60 % 60, abs % 60);
    let colon = matches!(width, 3 | 5);
    pad(out, h, 2);
    if width == 1 && m == 0 {
        return;
    }
    if colon {
        out.push(':');
    }
    pad(out, m, 2);
    if width >= 4 && s != 0 {
        if colon {
            out.push(':');
        }
        pad(out, s, 2);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Lit(char),
    /// A pattern letter and how many times it repeats.
    Letter(char, usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Tok(Tok),
    Optional(Vec<Self>),
}

/// The pattern as tokens and optional sections. A section left open closes at
/// the end, as Java's does.
fn tree(pattern: &str) -> Result<Vec<Node>, &'static str> {
    let mut stack: Vec<Vec<Node>> = vec![Vec::new()];
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        // Each open section is a reading more, and the walks below recurse into it.
        let full = stack.len() >= MAX_READINGS;
        let mut tok = |t: Tok| {
            if let Some(top) = stack.last_mut() {
                top.push(Node::Tok(t));
            }
        };
        match c {
            '\'' if chars.next_if_eq(&'\'').is_some() => tok(Tok::Lit('\'')),
            '\'' => loop {
                match chars.next() {
                    None => return Err("an unclosed quote"),
                    Some('\'') if chars.next_if_eq(&'\'').is_some() => tok(Tok::Lit('\'')),
                    Some('\'') => break,
                    Some(quoted) => tok(Tok::Lit(quoted)),
                }
            },
            '[' if full => return Err(TOO_MANY_READINGS),
            '[' => stack.push(Vec::new()),
            ']' => {
                let body = stack
                    .pop()
                    .filter(|_| !stack.is_empty())
                    .ok_or("a ] with no [")?;
                if let Some(top) = stack.last_mut() {
                    top.push(Node::Optional(body));
                }
            }
            c if c.is_ascii_alphabetic() => {
                let mut n = 1;
                while chars.next_if_eq(&c).is_some() {
                    n += 1;
                }
                tok(Tok::Letter(c, n));
            }
            other => tok(Tok::Lit(other)),
        }
    }
    while stack.len() > 1 {
        if let Some(body) = stack.pop()
            && let Some(top) = stack.last_mut()
        {
            top.push(Node::Optional(body));
        }
    }
    Ok(stack.pop().unwrap_or_default())
}

/// How many readings `nodes` has, each section present or absent, or `None`
/// past [`MAX_READINGS`].
fn readings(nodes: &[Node]) -> Option<usize> {
    nodes.iter().try_fold(1_usize, |n, node| match node {
        Node::Tok(_) => Some(n),
        Node::Optional(body) => n
            .checked_mul(readings(body)? + 1)
            .filter(|&total| total <= MAX_READINGS),
    })
}

/// Every token of `nodes` with its sections taken, but for a section that
/// holds the letter `left_out` itself.
fn tokens(nodes: &[Node], left_out: Option<char>, out: &mut Vec<Tok>) {
    for node in nodes {
        match node {
            Node::Tok(tok) => out.push(*tok),
            Node::Optional(body) => {
                let holds = |c: char| {
                    body.iter()
                        .any(|n| matches!(n, Node::Tok(Tok::Letter(l, _)) if *l == c))
                };
                if !left_out.is_some_and(holds) {
                    tokens(body, left_out, out);
                }
            }
        }
    }
}

/// The first part of one reading that can't be read, in the order Java's
/// checks find it.
fn check(toks: &[Tok]) -> Result<(), String> {
    let seen = facts(toks.iter().copied());
    let week = seen.has(Facts::WEEK_YEAR);
    if week && seen.has(Facts::YEAR) {
        return Err("letter Y beside y or u".to_owned());
    }
    // A week-based year reads only numbers, which Java resolves without a date.
    let week_only = |c: char| "YMLdDwWFHkmsS".contains(c);
    if week
        && let Some(Tok::Letter(c, n)) = toks
            .iter()
            .find(|t| matches!(t, Tok::Letter(c, _) if !week_only(*c)))
    {
        return Err(format!("letter {} beside Y", c.to_string().repeat(*n)));
    }
    let ctx = Ctx {
        week,
        meridiem: seen.has(Facts::MERIDIEM),
        exact: false,
    };
    for tok in toks {
        lower(*tok, ctx)?;
    }
    Ok(())
}

/// Append the ops of `nodes` read the first way, and each op's second reading
/// to `without`, leaving out a section with no steps.
fn compile(nodes: &[Node], ctx: [Ctx; 2], ops: &mut Vec<Op>, without: &mut Vec<Step>) {
    for node in nodes {
        match node {
            Node::Tok(tok) => {
                let [first, second] = ctx.map(|c| lower(*tok, c).unwrap_or(Step::Never));
                ops.push(Op::Step(first));
                without.push(second);
            }
            Node::Optional(body) => {
                let at = ops.len();
                ops.push(Op::Section {
                    end: at,
                    facts: direct(body),
                });
                without.push(Step::Never);
                compile(body, ctx, ops, without);
                let len = ops.len();
                if len == at + 1 {
                    ops.truncate(at);
                    without.truncate(at);
                } else if let Some(Op::Section { end, .. }) = ops.get_mut(at) {
                    *end = len;
                }
            }
        }
    }
}

/// The letters of `nodes` outside their sections.
fn direct(nodes: &[Node]) -> Facts {
    facts(nodes.iter().filter_map(|node| match node {
        Node::Tok(tok) => Some(*tok),
        Node::Optional(_) => None,
    }))
}

/// The step `tok` is in a reading with `ctx`'s letters, or the part it can't
/// read.
fn lower(tok: Tok, ctx: Ctx) -> Result<Step, String> {
    let (c, n) = match tok {
        Tok::Lit(c) if c.is_ascii_whitespace() => return Ok(Step::Space),
        Tok::Lit(c) => {
            return Ok(match u8::try_from(c) {
                Ok(b) if b.is_ascii() => Step::Byte(b),
                _ => Step::Text(c),
            });
        }
        Tok::Letter(c, n) => (c, n),
    };
    Ok(match (c, n) {
        ('M' | 'L' | 'd' | 'D' | 'w' | 'W' | 'F', _) if ctx.week => {
            if n == 1 {
                Step::Skip { min: 1, max: 10 }
            } else {
                Step::Skip { min: n, max: n }
            }
        }
        ('n', _) => Step::Nanos,
        ('N', _) => Step::DayNanos,
        ('z' | 'v' | 'V', _) | ('Z', 4) => Step::Zone(ZoneText::Name),
        ('X', 1..=5) | ('Z', 5) => Step::Zone(ZoneText::Offset(Zulu::Accepted)),
        ('x', 1..=5) | ('Z', 1..=3) => Step::Zone(ZoneText::Offset(Zulu::Refused)),
        ('G', 1..=3) => Step::Era,
        ('y' | 'u' | 'Y', 2) => Step::Year2 { of_era: c == 'y' },
        ('y' | 'u' | 'Y', _) => Step::Year {
            wide: c != 'Y' && n >= 4,
            of_era: c == 'y',
        },
        ('M' | 'L', 1 | 2) => Step::Month,
        ('M' | 'L', 3) => Step::MonthAbbrev,
        ('M' | 'L', 4) => Step::MonthName,
        ('d', 1 | 2) => Step::Day,
        ('D', 1..=3) => Step::DayOfYear,
        ('E', 1..=3) => Step::WeekdayAbbrev,
        ('E', 4) => Step::WeekdayName,
        ('a', 1) => Step::AmPm,
        ('h', 1 | 2) if ctx.meridiem => Step::Hour12,
        ('k', 1 | 2) => Step::ClockHour,
        ('H' | 'h', 1 | 2) => Step::Hour(c == 'h'),
        ('m', 1 | 2) => Step::Minute,
        ('s', 1 | 2) => Step::Second,
        ('S', 1..=9) => Step::Fraction(ctx.exact.then_some(n)),
        _ => return Err(format!("letter {}", c.to_string().repeat(n))),
    })
}
