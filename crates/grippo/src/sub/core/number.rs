// Project:   grippo
// File:      crates/grippo/src/sub/core/number.rs
// Purpose:   A number's text read as a value, by one of two stated readings
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A number's text read as a value, by one of two stated readings.
//!
//! [`NumberReading::Exact`] never rounds an integer: a whole number past `u64`
//! has no value, and the text is the truth. [`NumberReading::Cel`] reads as a
//! cel context built from JSON does, so a whole number past `u64` is the
//! nearest double. A typed column wants `Exact`, and anything compared with
//! cel's answers wants `Cel`.
//!
//! The conversions, `convert::parse_int`, `convert::java::parse_int`,
//! `parse_float` and cel's `int()` and `double()`, aren't readings. Each takes
//! its own forms, and `docs/convert.md` has them in one table beside these two.
//!
//! ```
//! use grippo::Value;
//! use grippo::number::{Number, NumberReading};
//!
//! let past_u64 = "18446744073709551616";
//! assert_eq!(NumberReading::Exact.read(past_u64), None);
//! assert_eq!(NumberReading::Exact.value(past_u64), Some(Value::from(past_u64)));
//! assert_eq!(
//!     NumberReading::Cel.read(past_u64),
//!     Some(Number::Float(18_446_744_073_709_551_616.0))
//! );
//! assert_eq!(NumberReading::Exact.read("-7"), NumberReading::Cel.read("-7"));
//! ```

use std::borrow::Cow;
use std::fmt::{self, NumBuffer, Write as _};

use crate::sub::core::{Hint, Value};

/// A number's value, read by a [`NumberReading`] or by [`number_from_hint`].
/// [`Value`] holds it beside every other kind.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Number {
    /// A whole number that fits `i64`.
    Int(i64),
    /// A whole number past `i64::MAX` that fits `u64`.
    UInt(u64),
    /// A number read as the nearest `f64`.
    Float(f64),
}

impl Number {
    /// `n` as the narrowest kind: `Int` when it fits `i64`, else `UInt`.
    #[must_use]
    pub fn from_u64(n: u64) -> Self {
        i64::try_from(n).map_or(Self::UInt(n), Self::Int)
    }

    /// The hint a parser gives this number's text: `Int` for a whole number,
    /// `Float` for a float.
    #[must_use]
    pub const fn hint(self) -> Hint {
        match self {
            Self::Int(_) | Self::UInt(_) => Hint::Int,
            Self::Float(_) => Hint::Float,
        }
    }
}

/// The text of a [`Number`], written into a buffer on the stack.
///
/// A whole number is written in decimal and a float in the shortest form that
/// reads back as the same `f64`, as `{:?}` writes it, so `1.0` stays `1.0`.
/// A float that isn't finite has no number text: a parser writes it as text.
#[derive(Debug)]
pub struct NumberText {
    int: NumBuffer<i64>,
    uint: NumBuffer<u64>,
    float: FloatText,
}

impl NumberText {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            int: NumBuffer::new(),
            uint: NumBuffer::new(),
            float: FloatText::new(),
        }
    }

    /// `number` as text, in place of whatever was written before.
    pub fn write(&mut self, number: Number) -> &[u8] {
        match number {
            Number::Int(n) => n.format_into(&mut self.int).as_bytes(),
            Number::UInt(n) => n.format_into(&mut self.uint).as_bytes(),
            Number::Float(n) => {
                self.float.len = 0;
                // Every finite float fits, so a failed write is a non-finite
                // float that wrote a part, and the text stops there.
                let _ = write!(self.float, "{n:?}");
                &self.float.bytes[..self.float.len]
            }
        }
    }
}

impl Clone for NumberText {
    /// An empty buffer, because `NumBuffer` isn't `Clone` and a text lasts only
    /// until the next `write`.
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl Default for NumberText {
    fn default() -> Self {
        Self::new()
    }
}

/// A float's `{:?}` text. Floats have no `format_into`.
#[derive(Debug)]
struct FloatText {
    bytes: [u8; Self::CAPACITY],
    len: usize,
}

impl FloatText {
    /// Room for the longest text a finite float has: `-2.2250738585072014e-308`
    /// is 24 bytes.
    const CAPACITY: usize = 32;

    const fn new() -> Self {
        Self {
            bytes: [0; Self::CAPACITY],
            len: 0,
        }
    }
}

impl fmt::Write for FloatText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let room = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// How number text becomes a [`Number`].
///
/// Both readings take the same text: an optional `+` or `-`, digits with an
/// optional point, and an optional `e` or `E` exponent. Leading zeros are
/// read. Spaces, `inf`, `nan`, hex and a digit separator aren't, and give
/// `None`. The kind comes from the spelling: a `.`, `e` or `E` makes a float,
/// and anything else is whole. They differ on a whole number outside `i64` and
/// `u64`, and on `-0`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NumberReading {
    /// Whole text is `Int`, then `UInt`, and past `u64` or below `i64::MIN`
    /// it has no value, so the caller keeps the text. A float is `Float`,
    /// and none when it rounds to an infinity.
    Exact,
    /// As cel 0.16.1 reads a JSON number: `Int` when it fits `i64`, then
    /// `UInt`, then `Float`. A whole number past both is the nearest double,
    /// and none when that is an infinity. `-0` is `Float(-0.0)`, as
    /// `serde_json` gives it to cel. A decimal is the nearest double, as
    /// `f64::from_str` gives it: the workspace builds `serde_json` with
    /// `float_roundtrip`, so cel's number, this reading and a validity check
    /// that parses the text all agree on `9007199254740993.0` and on
    /// `1.7976931348623158e308`.
    Cel,
}

impl NumberReading {
    /// `text` as a number, or `None` when it isn't a number in the form read.
    ///
    /// `None` never means a bad record. Under `Exact` it also means a number
    /// wider than 64 bits, whose text a store that must be exact keeps.
    #[must_use]
    pub fn read(self, text: &str) -> Option<Number> {
        let text = text.as_bytes();
        if spelled_float(text) {
            return float(text).map(Number::Float);
        }
        match (whole(text), self) {
            // serde_json reads `-0` as a negative zero double, so cel is given one.
            (Ok(Number::Int(0)), Self::Cel) if text.first() == Some(&b'-') => {
                Some(Number::Float(-0.0))
            }
            (Ok(number), _) => Some(number),
            (Err(Whole::Past), Self::Cel) => float(text).map(Number::Float),
            (Err(Whole::Past | Whole::Not), _) => None,
        }
    }

    /// `text` as a [`Value`]: the number [`NumberReading::read`] gives.
    /// Under `Exact`, a number it has no value for, a whole number past
    /// 64 bits or a float past `f64`, is a [`Value::Str`] holding `text`, so
    /// the digits are kept. `None` when `text` isn't a number.
    #[must_use]
    pub fn value(self, text: &str) -> Option<Value<'_>> {
        match (self.read(text), self) {
            (Some(number), _) => Some(number.into()),
            (None, Self::Exact) if decimal(text.as_bytes()).is_some() => {
                Some(Value::Str(Cow::Borrowed(text)))
            }
            (None, _) => None,
        }
    }
}

/// The number a parser's `hint` says `bytes` holds, read exactly.
///
/// Under [`Hint::Int`] a sign and digits are `Int` when they fit `i64`, then
/// `UInt` when they fit `u64`. Under [`Hint::Float`] digits with an optional
/// point and exponent are `Float`. `None` past either end, past `f64`, for
/// text that isn't that number, and under every other hint, so the caller
/// keeps the text. The hint says whole or float, never the spelling.
#[must_use]
pub fn number_from_hint(bytes: &[u8], hint: Hint) -> Option<Number> {
    match hint {
        Hint::Int => whole(bytes).ok(),
        Hint::Float => float(bytes).map(Number::Float),
        _ => None,
    }
}

/// Why a sign and digits gave no `i64` or `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Whole {
    /// A sign and digits, past `u64` or below `i64::MIN`.
    Past,
    Not,
}

/// A sign and digits, as the widest of `Int` and `UInt` that holds them.
#[doc(hidden)]
pub fn whole(text: &[u8]) -> Result<Number, Whole> {
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    if digits.is_empty() {
        return Err(Whole::Not);
    }
    let mut value: u64 = 0;
    for (at, &byte) in digits.iter().enumerate() {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return Err(Whole::Not);
        }
        let Some(next) = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(digit)))
        else {
            let rest = digits.get(at..).unwrap_or_default();
            return Err(if rest.iter().all(u8::is_ascii_digit) {
                Whole::Past
            } else {
                Whole::Not
            });
        };
        value = next;
    }
    if negative {
        0_i64
            .checked_sub_unsigned(value)
            .map(Number::Int)
            .ok_or(Whole::Past)
    } else {
        Ok(Number::from_u64(value))
    }
}

/// The end of the number that starts at `at` in `text` by JSON's grammar (RFC 8259, section 6),
/// `None` when none does. What follows the number isn't read.
#[inline]
pub(crate) fn number_end(text: &[u8], at: usize) -> Option<usize> {
    let digits = |from: usize| {
        let mut end = from;
        while text.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
        (end > from).then_some(end)
    };
    let mut end = at + usize::from(text.get(at) == Some(&b'-'));
    end = if text.get(end) == Some(&b'0') {
        end + 1
    } else {
        digits(end)?
    };
    if text.get(end) == Some(&b'.') {
        end = digits(end + 1)?;
    }
    if matches!(text.get(end), Some(b'e' | b'E')) {
        end += 1 + usize::from(matches!(text.get(end + 1), Some(b'+' | b'-')));
        end = digits(end)?;
    }
    Some(end)
}

#[inline]
pub(crate) fn is_json_number(text: &[u8]) -> bool {
    number_end(text, 0) == Some(text.len())
}

/// A number's text as `serde_json` prints it, the form a
/// [`Compare::Number`](crate::json::Compare::Number) row compares in.
///
/// `1.50` is `1.5`, `1e2` is `100.0`, `-0` is `-0.0`, and a whole number that
/// fits `i64` or `u64` is as written. A whole number past both prints as the
/// nearest `f64`. Text that isn't a JSON number, or reads past `f64`, stays as
/// written.
///
/// ```
/// # #[cfg(feature = "json-compare-number")] {
/// use grippo::json::number_form;
///
/// assert_eq!(number_form("1.50"), "1.5");
/// assert_eq!(number_form("1e2"), "100.0");
/// assert_eq!(number_form("-0"), "-0.0");
/// assert_eq!(number_form("42"), "42");
/// assert_eq!(number_form("1e400"), "1e400");
/// # }
/// ```
#[cfg(any(feature = "json-compare-number", feature = "record"))]
#[must_use]
pub fn number_form(text: &str) -> Cow<'_, str> {
    if is_plain_int(text.as_bytes()) {
        return Cow::Borrowed(text);
    }
    text.parse::<serde_json::Number>()
        .map_or(Cow::Borrowed(text), |number| Cow::Owned(number.to_string()))
}

/// Whether `text` is an optional `-` and up to 18 digits with no leading zero,
/// and not `-0`: a whole number `i64` holds, written as it is spelled.
#[inline]
pub(crate) fn is_plain_int(text: &[u8]) -> bool {
    let digits = text.strip_prefix(b"-").unwrap_or(text);
    (1..=18).contains(&digits.len())
        && digits.iter().all(u8::is_ascii_digit)
        && (digits[0] != b'0' || text.len() == 1)
}

fn spelled_float(text: &[u8]) -> bool {
    text.iter().any(|b| matches!(b, b'.' | b'e' | b'E'))
}

/// Decimal text as an `f64`, an infinity where it is past `f64`.
fn decimal(text: &[u8]) -> Option<f64> {
    // `f64::from_str` reads `inf`, `infinity` and `nan` too.
    let digits = |byte: &u8| matches!(byte, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-');
    if !text.iter().all(digits) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

fn float(text: &[u8]) -> Option<f64> {
    decimal(text).filter(|value| value.is_finite())
}

#[cfg(test)]
mod tests;
