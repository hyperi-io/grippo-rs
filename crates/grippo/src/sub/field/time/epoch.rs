// Project:   grippo
// File:      crates/grippo/src/sub/field/time/epoch.rs
// Purpose:   Counts of units from an epoch, and the decimal text a count is written in
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A count of units from an origin: 1970, `WebKit`, Cocoa, HFS+, Excel 1904, Julian day, Modified
//! Julian day and the OLE date. Every count is read as decimal digits in 128-bit nanoseconds, so
//! no step passes through a float or a [`Timestamp`]. [`plain`] rewrites a leading `+` and an
//! exponent into the plain decimal the reader takes.

use jiff::Timestamp;

use super::kernel::second_digits;
use super::{EpochUnit, POW10, TimeError, run};
use crate::sub::field::steps::decimal;

const NS: i128 = 1_000_000_000;
const DAY: i128 = 86_400 * NS;

/// The fraction digits [`plain`] keeps: a nanosecond is 14 places into a day.
const FRACTION: usize = 32;

/// The most bytes [`plain`] writes: a sign, 30 whole digits, a point, the fraction and the digit
/// that stands for the rest of it.
const PLAIN_MAX: usize = 33 + FRACTION;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// A sign and a fraction.
    Signed,
    /// A sign and whole units only.
    Whole,
    /// No sign and a fraction.
    Unsigned,
    /// A sign on the days, and a fraction that is the time of day whatever the sign.
    Ole,
}

/// A count of `unit` nanoseconds from `origin` nanoseconds after 1970-01-01T00:00:00Z.
struct Linear {
    origin: i128,
    unit: i128,
    rule: Rule,
    label: &'static str,
}

/// How `unit` counts, which [`EpochUnit::Auto`] takes from the `whole` units counted.
fn linear_of(unit: EpochUnit, neg: bool, whole: i128) -> Result<Linear, TimeError> {
    Ok(match unit {
        EpochUnit::Seconds
        | EpochUnit::Millis
        | EpochUnit::Micros
        | EpochUnit::Nanos
        | EpochUnit::Auto => {
            let whole = u64::try_from(whole).unwrap_or(u64::MAX);
            let digits = second_digits(unit, neg, whole).ok_or(TimeError::UnitNeeded)?;
            Linear {
                origin: 0,
                unit: i128::from(POW10[9 - digits]),
                rule: Rule::Signed,
                label: "an epoch timestamp",
            }
        }
        EpochUnit::WebKit => Linear {
            origin: -11_644_473_600 * NS,
            unit: 1_000,
            rule: Rule::Whole,
            label: "a WebKit microsecond count",
        },
        EpochUnit::Cocoa => Linear {
            origin: 978_307_200 * NS,
            unit: NS,
            rule: Rule::Signed,
            label: "a Cocoa time",
        },
        EpochUnit::HfsPlus => Linear {
            origin: -2_082_844_800 * NS,
            unit: NS,
            rule: Rule::Whole,
            label: "an HFS+ second count",
        },
        EpochUnit::Excel1904 => Linear {
            origin: -2_082_844_800 * NS,
            unit: DAY,
            rule: Rule::Unsigned,
            label: "an Excel 1904 serial",
        },
        EpochUnit::JulianDay => Linear {
            origin: -210_866_760_000 * NS,
            unit: DAY,
            rule: Rule::Signed,
            label: "a Julian day",
        },
        EpochUnit::ModifiedJulianDay => Linear {
            origin: -3_506_716_800 * NS,
            unit: DAY,
            rule: Rule::Signed,
            label: "a Modified Julian day",
        },
        EpochUnit::OleDate => Linear {
            origin: -2_209_161_600 * NS,
            unit: DAY,
            rule: Rule::Ole,
            label: "an OLE date",
        },
        EpochUnit::FileTime | EpochUnit::DotNetTicks => {
            unreachable!("invariant: parse reads a tick count apart")
        }
    })
}

impl Linear {
    /// `whole` units and the decimal digits `frac` of one, negative when `neg`.
    fn read(&self, neg: bool, whole: i128, frac: &[u8]) -> Result<Timestamp, TimeError> {
        let fraction = frac.iter().any(|&b| b != b'0');
        if (self.rule == Rule::Whole && fraction)
            || (self.rule == Rule::Unsigned && neg && (whole != 0 || fraction))
        {
            return Err(TimeError::Shape(self.label));
        }
        // From the last digit up, so no product passes ten units.
        let sub = frac.iter().rev().fold(0, |below, &b| {
            (i128::from(b - b'0') * self.unit + below) / 10
        });
        let days = whole.saturating_mul(self.unit);
        let offset = match (self.rule, neg) {
            (Rule::Ole, true) => sub - days,
            (_, true) => -days.saturating_add(sub),
            (_, false) => days.saturating_add(sub),
        };
        Timestamp::from_nanosecond(self.origin.saturating_add(offset)).map_err(TimeError::instant)
    }
}

pub(super) fn linear(h: &[u8], unit: EpochUnit) -> Result<Timestamp, TimeError> {
    let mut buf = [0; PLAIN_MAX];
    let Some(text) = plain(h, &mut buf) else {
        return Err(TimeError::Shape(linear_of(unit, false, 0)?.label));
    };
    let (neg, text) = match text {
        [b'-', rest @ ..] => (true, rest),
        _ => (false, text),
    };
    let whole = run(text, 0);
    let count = decimal(&text[..whole]);
    linear_of(unit, neg, count)?.read(neg, count, text.get(whole + 1..).unwrap_or(&[]))
}

/// The whole count `mag`, negative when `neg`, in `unit`.
pub(super) fn linear_count(neg: bool, mag: u64, unit: EpochUnit) -> Result<Timestamp, TimeError> {
    let whole = i128::from(mag);
    linear_of(unit, neg, whole)?.read(neg, whole, &[])
}

/// `h` as a decimal epoch count with no `+` and no exponent: `+1.5e3` is `1500` and `1e-2` is
/// `0.01`. A fraction keeps its first [`FRACTION`] digits, and a 1 after them where one it drops
/// isn't 0. None where `h` is no decimal number or holds more than 30 whole digits.
fn plain<'b>(h: &[u8], out: &'b mut [u8; PLAIN_MAX]) -> Option<&'b [u8]> {
    let (neg, rest) = match h {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, h),
    };
    let whole = run(rest, 0);
    if whole == 0 {
        return None;
    }
    let (frac, tail) = if rest.get(whole) == Some(&b'.') {
        let frac = run(rest, whole + 1);
        (frac, &rest[whole + 1 + frac..])
    } else {
        (0, &rest[whole..])
    };
    let exp = match tail {
        [] => 0,
        [b'e' | b'E', exp @ ..] => exponent(exp)?,
        _ => return None,
    };
    // The digits with the point left out, and how many of them sit left of the point.
    let digits = whole + frac;
    let digit = |i: usize| if i < whole { rest[i] } else { rest[i + 1] };
    let point = i32::try_from(whole).ok()?.saturating_add(exp);
    let left = usize::try_from(point.max(0)).ok()?;
    let first = (0..left.min(digits)).find(|&i| digit(i) != b'0');
    if first.map_or(0, |at| left - at) > 30 {
        return None;
    }
    let mut len = 0;
    let mut put = |b: u8| {
        out[len] = b;
        len += 1;
    };
    if neg {
        put(b'-');
    }
    match first {
        None => put(b'0'),
        Some(at) => {
            (at..left).for_each(|i| put(if i < digits { digit(i) } else { b'0' }));
        }
    }
    let zeros = usize::try_from(-point.min(0)).ok()?;
    let after = (left..digits).map(digit);
    let mut fraction = std::iter::repeat_n(b'0', zeros).chain(after).peekable();
    if fraction.peek().is_some() {
        put(b'.');
        fraction.by_ref().take(FRACTION).for_each(&mut put);
        if fraction.any(|b| b != b'0') {
            put(b'1');
        }
    }
    Some(&out[..len])
}

/// A signed exponent of one to three digits.
fn exponent(t: &[u8]) -> Option<i32> {
    let (neg, digits) = match t {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, t),
    };
    if digits.is_empty() || digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = digits
        .iter()
        .fold(0_i32, |n, &b| n * 10 + i32::from(b - b'0'));
    Some(if neg { -n } else { n })
}
