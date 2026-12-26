// Project:   grippo
// File:      crates/grippo/src/sub/text/convert.rs
// Purpose:   Field text converted to a typed integer, float, boolean or IP address
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Field text converted to a typed value: an integer, a float at single or
//! double precision, a boolean or an IP address.
//!
//! Integers read `0x` hex or decimal, never octal, so a port written `0080`
//! is 80. Nothing allocates.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::num::{IntErrorKind, ParseIntError};

use crate::sub::core::Value;
use crate::sub::core::address::ipv4;
use crate::sub::kernel::kernel::digits;
use thiserror::Error;

pub mod java;

/// Why text didn't convert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConvertError {
    /// The text isn't a whole number in the form read.
    #[error("not an integer")]
    NotInteger,
    /// A whole number, or a float truncated to one, outside `i64`.
    #[error("outside the 64-bit integer range")]
    OutOfRange,
    /// The text isn't a decimal number.
    #[error("not a number")]
    NotFloat,
    /// The text isn't `true` or `false`.
    #[error("not true or false")]
    NotBoolean,
    /// The text isn't an IPv4 or IPv6 address.
    #[error("not an IP address")]
    NotIp,
}

/// The precision a float is held at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Width {
    /// 32-bit: the value keeps the digits an `f32` holds.
    Single,
    /// 64-bit: the value as `f64` reads it.
    Double,
}

/// An IP address and the trimmed text it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IpText<'a> {
    /// The text with surrounding whitespace removed, as written.
    pub text: &'a str,
    /// The address.
    pub addr: IpAddr,
}

/// `text` as an `i64`.
///
/// Whitespace around the number is dropped. A `0x` prefix reads the rest as
/// hex digits in either case, with no sign. Anything else is an optional `+`
/// or `-` and decimal digits, leading zeros included, so `010` is 10.
///
/// # Errors
///
/// [`ConvertError::OutOfRange`] for a number past `i64`, and
/// [`ConvertError::NotInteger`] for anything else that isn't that form.
#[inline]
pub fn parse_int(text: &str) -> Result<i64, ConvertError> {
    digits::signed(text.as_bytes()).map_or_else(|| other_int(text), Ok)
}

/// [`parse_int`] for text [`digits::signed`] doesn't read, out of line so digits alone save no
/// registers for it.
#[cold]
#[inline(never)]
fn other_int(text: &str) -> Result<i64, ConvertError> {
    parse_int_as(text.trim(), IntSyntax::HexOrDecimal)
}

/// The integer forms [`parse_int_as`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IntSyntax {
    /// [`parse_int`]'s form: `0x` then hex digits with no sign, else an
    /// optional sign and decimal digits.
    HexOrDecimal,
    /// The base from the prefix: `0b`, `0o` or `0x` in lower case reads the
    /// rest in base 2, 8 or 16, another leading `0` reads the whole text in
    /// base 8, and anything else is base 10. A sign may only lead the digits
    /// read, so `0x-1F` is -31, `-0x1F` is refused and `010` is 8.
    AutoRadix,
    /// An optional sign and decimal digits.
    DecimalOnly,
}

/// `text` as an `i64` in `syntax`.
///
/// Nothing is trimmed: pass `text.trim()` to drop surrounding whitespace.
///
/// # Errors
///
/// [`ConvertError::OutOfRange`] for a number past `i64`, and
/// [`ConvertError::NotInteger`] for anything else that isn't that form.
#[inline]
pub fn parse_int_as(text: &str, syntax: IntSyntax) -> Result<i64, ConvertError> {
    let (digits, base) = match (syntax, text.as_bytes()) {
        (IntSyntax::HexOrDecimal, [b'0', b'x', b'+' | b'-', ..]) => {
            return Err(ConvertError::NotInteger);
        }
        (IntSyntax::HexOrDecimal | IntSyntax::AutoRadix, [b'0', b'x', ..]) => (&text[2..], 16),
        (IntSyntax::AutoRadix, [b'0', b'b', ..]) => (&text[2..], 2),
        (IntSyntax::AutoRadix, [b'0', b'o', ..]) => (&text[2..], 8),
        (IntSyntax::AutoRadix, [b'0', ..]) => (text, 8),
        _ => (text, 10),
    };
    radix(digits, base)
}

/// `digits` as an `i64` in `base`, with an optional leading sign.
fn radix(digits: &str, base: u32) -> Result<i64, ConvertError> {
    i64::from_str_radix(digits, base).map_err(|error| int_error(&error, digits, base))
}

/// The error for text `std` failed to read as an integer in `radix`.
///
/// `std` reports an overflow as soon as the digits so far pass the type, before it
/// reads a later bad character, so `OutOfRange` is for text that is all digits.
fn int_error(error: &ParseIntError, text: &str, radix: u32) -> ConvertError {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    match error.kind() {
        IntErrorKind::PosOverflow | IntErrorKind::NegOverflow
            if digits.chars().all(|c| c.is_digit(radix)) =>
        {
            ConvertError::OutOfRange
        }
        _ => ConvertError::NotInteger,
    }
}

/// `text` as a float at `width`, widened to `f64`.
///
/// Whitespace around the number is dropped, and the rest is read as
/// `str::parse` reads a float, so `1e3`, `.5`, `inf` and `NaN` are numbers.
/// [`Width::Single`] rounds the text to an `f32` once, then widens it as
/// [`narrow`] does.
///
/// # Errors
///
/// [`ConvertError::NotFloat`] when the text isn't a number.
#[inline]
pub fn parse_float(text: &str, width: Width) -> Result<f64, ConvertError> {
    let text = text.trim();
    match width {
        Width::Double => text.parse::<f64>().map_err(|_| ConvertError::NotFloat),
        Width::Single => text
            .parse::<f32>()
            .map(widen)
            .map_err(|_| ConvertError::NotFloat),
    }
}

/// `value` held at `width`.
///
/// [`Width::Single`] gives the `f64` nearest the shortest decimal that names
/// the `f32` nearest `value`, so `0.1` stays `0.1` where widening the `f32`
/// bits gives `0.10000000149011612`.
#[must_use]
#[inline]
pub fn narrow(value: f64, width: Width) -> f64 {
    match width {
        Width::Double => value,
        #[allow(
            clippy::cast_possible_truncation,
            reason = "rounding to f32 is the point"
        )]
        Width::Single => widen(value as f32),
    }
}

/// `text` as a boolean: `true` or `false` in any ASCII case.
///
/// Whitespace around the word is dropped, as [`parse_int`] drops it.
///
/// # Errors
///
/// [`ConvertError::NotBoolean`] for any other text.
#[inline]
pub fn parse_bool(text: &str) -> Result<bool, ConvertError> {
    bool_word(text.trim())
}

/// `text` as a boolean: `true`, `yes`, `on` or `1`, or `false`, `no`, `off` or
/// `0`, in any ASCII case.
///
/// These are the words settings files and environment variables use. Whitespace
/// around the word is dropped, as [`parse_bool`] drops it.
///
/// # Errors
///
/// [`ConvertError::NotBoolean`] for any other text, `y` and `t` included.
#[inline]
pub fn parse_bool_words(text: &str) -> Result<bool, ConvertError> {
    let word = text.trim();
    match word.as_bytes() {
        [b'1'] | [b'o' | b'O', b'n' | b'N'] => Ok(true),
        [b'0'] | [b'n' | b'N', b'o' | b'O'] => Ok(false),
        _ if word.eq_ignore_ascii_case("yes") => Ok(true),
        _ if word.eq_ignore_ascii_case("off") => Ok(false),
        _ => bool_word(word),
    }
}

/// `word` as a boolean, with nothing dropped.
const fn bool_word(word: &str) -> Result<bool, ConvertError> {
    if word.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if word.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(ConvertError::NotBoolean)
    }
}

/// `text` as an IP address, with the trimmed text it was read from.
///
/// Whitespace around the address is dropped. The rest is read as
/// `str::parse` reads an [`IpAddr`]: dotted IPv4 with no leading zeros, or
/// IPv6 with no zone.
///
/// # Errors
///
/// [`ConvertError::NotIp`] when the text isn't an address.
#[inline]
pub fn parse_ip(text: &str) -> Result<IpText<'_>, ConvertError> {
    if let Some(addr) = ipv4(text.as_bytes()) {
        let addr = IpAddr::V4(addr);
        return Ok(IpText { text, addr });
    }
    let text = text.trim();
    let addr: IpAddr = text.parse().map_err(|_| ConvertError::NotIp)?;
    Ok(IpText { text, addr })
}

/// `value` as an `i64`.
///
/// A [`Value::Int`] is itself, and a [`Value::UInt`] is itself when it fits.
/// A [`Value::Str`] is read as [`parse_int`] reads it. A float is never a
/// whole number here, as the spelling `1.0` isn't, and [`truncate`] is the
/// call that cuts one.
///
/// # Errors
///
/// [`ConvertError::OutOfRange`] for a `UInt` past `i64`, and
/// [`ConvertError::NotInteger`] for a float, a bool, a null, a list, a map
/// or text that isn't an integer.
pub fn int(value: &Value<'_>) -> Result<i64, ConvertError> {
    match value {
        Value::Int(n) => Ok(*n),
        Value::UInt(n) => i64::try_from(*n).map_err(|_| ConvertError::OutOfRange),
        Value::Str(text) => parse_int(text),
        _ => Err(ConvertError::NotInteger),
    }
}

/// `value` as a float at `width`.
///
/// A number is itself held at `width`, and a [`Value::Str`] is read as
/// [`parse_float`] reads it.
///
/// # Errors
///
/// [`ConvertError::NotFloat`] for a bool, a null, a list, a map or text that
/// isn't a number.
#[allow(
    clippy::cast_precision_loss,
    reason = "a whole number past 2^53 reads as the nearest double"
)]
pub fn float(value: &Value<'_>, width: Width) -> Result<f64, ConvertError> {
    match value {
        // A whole number is rounded once, straight to `width`, so a single
        // is never a double rounded again.
        Value::Int(n) => Ok(match width {
            Width::Double => *n as f64,
            Width::Single => widen(*n as f32),
        }),
        Value::UInt(n) => Ok(match width {
            Width::Double => *n as f64,
            Width::Single => widen(*n as f32),
        }),
        Value::Float(n) => Ok(narrow(*n, width)),
        Value::Str(text) => parse_float(text, width),
        _ => Err(ConvertError::NotFloat),
    }
}

/// `value` as a boolean.
///
/// A [`Value::Bool`] is itself, and a [`Value::Str`] is read as
/// [`parse_bool`] reads it.
///
/// # Errors
///
/// [`ConvertError::NotBoolean`] for anything else, a number included.
pub fn bool(value: &Value<'_>) -> Result<bool, ConvertError> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Str(text) => parse_bool(text),
        _ => Err(ConvertError::NotBoolean),
    }
}

/// `value` as an IP address, with the trimmed text it was read from.
///
/// Only a [`Value::Str`] holds one, read as [`parse_ip`] reads it.
///
/// # Errors
///
/// [`ConvertError::NotIp`] for anything else.
pub fn ip<'a>(value: &'a Value<'_>) -> Result<IpText<'a>, ConvertError> {
    match value {
        Value::Str(text) => parse_ip(text),
        _ => Err(ConvertError::NotIp),
    }
}

/// `value` truncated toward zero to an `i64`.
///
/// # Errors
///
/// [`ConvertError::OutOfRange`] for a value outside `i64`, an infinity
/// included, where a cast would clamp to the bound, and
/// [`ConvertError::NotInteger`] for `NaN`.
#[inline]
pub fn truncate(value: f64) -> Result<i64, ConvertError> {
    // 2^63: i64::MIN is -2^63 exactly, and every f64 below 2^63 truncates into range.
    const BOUND: f64 = 9_223_372_036_854_775_808.0;
    if value.is_nan() {
        return Err(ConvertError::NotInteger);
    }
    if !(-BOUND..BOUND).contains(&value) {
        return Err(ConvertError::OutOfRange);
    }
    #[allow(clippy::cast_possible_truncation, reason = "range checked above")]
    Ok(value as i64)
}

/// An `f32` widened through its shortest decimal.
fn widen(single: f32) -> f64 {
    // A whole number under 2^24 is its own shortest decimal.
    const EXACT: f32 = 16_777_216.0;
    if !single.is_finite() || (single.abs() < EXACT && single.fract() == 0.0) {
        return f64::from(single);
    }
    let mut digits = Digits::default();
    if write!(digits, "{single:e}").is_err() {
        return f64::from(single);
    }
    std::str::from_utf8(digits.as_bytes())
        .ok()
        .and_then(|text| text.parse::<f64>().ok())
        .unwrap_or_else(|| f64::from(single))
}

/// A stack buffer for one `f32` written in exponent form, at most 15 bytes.
#[derive(Default)]
struct Digits {
    bytes: [u8; 32],
    len: usize,
}

impl Digits {
    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl std::fmt::Write for Digits {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let end = self.len + text.len();
        let slot = self.bytes.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        slot.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
