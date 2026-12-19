// Project:   grippo
// File:      crates/grippo/src/sub/text/convert/java.rs
// Purpose:   Field text converted as a Java convert step reads it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The readings of a Java pipeline's `convert` step.
//!
//! It calls Java's `Long.parseLong`, `Long.decode`, `Double.parseDouble`,
//! `Float.parseFloat`, `String.equalsIgnoreCase` for a boolean and its own IP
//! check. Only ASCII digits are read, where Java takes any Unicode decimal
//! digit, and a hex float such as `0x1p3` is refused. [`decode`] reads
//! `Long.decode` whole, [`format_double`] writes `Double.toString` and
//! [`trim`] is `String.trim`.

use std::net::IpAddr;

use super::{ConvertError, IpText, Width, bool_word, int_error, radix, widen};

/// `text` as an `i64`, as `Long.decode` reads text starting `0x` or `-0x`
/// and `Long.parseLong` reads the rest.
///
/// Nothing is trimmed, so ` 443 ` is refused. `-0x1F` is -31, and `0X1F`,
/// `+0x1F` and `0x-1F` are refused. A leading `0` is decimal, so `010` is
/// 10. A JSON number with a fraction or exponent reaches here as its text,
/// such as `1.9` or `-9.223372036854776E18`, and is refused, as `Long.parseLong`
/// refuses it.
///
/// # Errors
///
/// [`ConvertError::OutOfRange`] for a number past `i64`, and
/// [`ConvertError::NotInteger`] for anything else that isn't that form.
pub fn parse_int(text: &str) -> Result<i64, ConvertError> {
    let (negative, hex) = match (text.strip_prefix("0x"), text.strip_prefix("-0x")) {
        (Some(hex), _) => (false, hex),
        (_, Some(hex)) => (true, hex),
        _ => return radix(text, 10),
    };
    if hex.starts_with(['+', '-']) {
        return Err(ConvertError::NotInteger);
    }
    let magnitude = u64::from_str_radix(hex, 16).map_err(|error| int_error(&error, hex, 16))?;
    if negative {
        0_i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    }
    .ok_or(ConvertError::OutOfRange)
}

/// `text` as an `i64`, as `Long.decode` reads it.
///
/// An optional `+` or `-` comes first, then `0x`, `0X` or `#` for hex, or a `0` with more
/// digits after it for octal, else decimal. `-0x1F` is -31, `#ff` is 255, `010` is 8 and
/// `-9223372036854775808` and `-0x8000000000000000` are `i64::MIN`. Nothing is trimmed, so
/// ` 443` is refused, and a sign after the prefix, as in `0x-1F`, is refused.
///
/// # Errors
///
/// [`ConvertError::OutOfRange`] for a number past `i64`, and
/// [`ConvertError::NotInteger`] for anything else that isn't that form.
pub fn decode(text: &str) -> Result<i64, ConvertError> {
    let (negative, unsigned) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (digits, base) = match unsigned.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&unsigned[2..], 16),
        [b'#', ..] => (&unsigned[1..], 16),
        [b'0', _, ..] => (&unsigned[1..], 8),
        _ => (unsigned, 10),
    };
    if digits.starts_with(['+', '-']) {
        return Err(ConvertError::NotInteger);
    }
    let magnitude = u64::from_str_radix(digits, base).map_err(|e| int_error(&e, digits, base))?;
    if negative {
        0_i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    }
    .ok_or(ConvertError::OutOfRange)
}

/// `text` without the characters up to U+0020 at both ends, as `String.trim` removes them.
///
/// A no-break space stays, where [`str::trim`] drops it.
#[must_use]
pub fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

/// `text` as a float at `width`, widened to `f64`, as `Double.parseDouble`
/// and `Float.parseFloat` read it.
///
/// Characters up to U+0020 are trimmed from both ends, as [`trim`] does, so a no-break space
/// stays. `NaN` and `Infinity` are read in that case only, with an optional sign, so `inf` and
/// `nan` are refused. A decimal may end in one `f`, `F`, `d` or `D`.
///
/// # Errors
///
/// [`ConvertError::NotFloat`] when the text isn't a number.
pub fn parse_float(text: &str, width: Width) -> Result<f64, ConvertError> {
    let text = trim(text);
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    let infinity = if text.starts_with('-') {
        f64::NEG_INFINITY
    } else {
        f64::INFINITY
    };
    match body {
        "NaN" => Ok(f64::NAN),
        "Infinity" => Ok(infinity),
        _ if body.starts_with(|c: char| c.is_ascii_alphabetic()) => Err(ConvertError::NotFloat),
        _ => {
            let number = text.strip_suffix(['f', 'F', 'd', 'D']).unwrap_or(text);
            match width {
                Width::Double => number.parse::<f64>(),
                Width::Single => number.parse::<f32>().map(widen),
            }
            .map_err(|_| ConvertError::NotFloat)
        }
    }
}

/// `value` as `Double.toString` writes it: the shortest decimal that reads back as the same
/// `f64`, in plain form from `0.001` up to but not including `10000000.0` and otherwise as
/// `1.0E7` or `1.234E-5`.
///
/// There is always a digit after the point, `NaN` is `NaN`, the infinities are `Infinity` and
/// `-Infinity`, and zero is `0.0` or `-0.0`. A value the shortest decimal holds in one digit
/// takes the closest of the one- and two-digit decimals that read back as it, as Java 19 and
/// later write it, so the smallest subnormal is `4.9E-324` where Rust writes `5e-324`.
#[must_use]
pub fn format_double(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value.is_infinite() {
        return format!("{sign}Infinity");
    }
    if value == 0.0 {
        return format!("{sign}0.0");
    }
    let (digits, exponent) = shortest_digits(value.abs());
    let mut out = String::with_capacity(digits.len() + 8);
    out.push_str(sign);
    match usize::try_from(exponent) {
        Ok(power) if power < 7 => {
            let whole = power + 1;
            if digits.len() > whole {
                out.push_str(&digits[..whole]);
                out.push('.');
                out.push_str(&digits[whole..]);
            } else {
                out.push_str(&digits);
                out.extend(std::iter::repeat_n('0', whole - digits.len()));
                out.push_str(".0");
            }
        }
        Err(_) if exponent >= -3 => {
            out.push_str("0.");
            out.extend(std::iter::repeat_n(
                '0',
                usize::try_from(-exponent - 1).unwrap_or_default(),
            ));
            out.push_str(&digits);
        }
        _ => {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(
                digits
                    .get(1..)
                    .filter(|rest| !rest.is_empty())
                    .unwrap_or("0"),
            );
            out.push('E');
            out.push_str(&exponent.to_string());
        }
    }
    out
}

/// The decimal digits of positive finite `value` as Java picks them, with no trailing zero,
/// and the power of ten of the first.
fn shortest_digits(value: f64) -> (String, i32) {
    let split = |text: &str| -> (String, i32) {
        let (mantissa, exponent) = text.split_once('e').unwrap_or((text, "0"));
        (
            mantissa.replace('.', ""),
            exponent.parse::<i32>().unwrap_or(0),
        )
    };
    let (shortest, exponent) = split(&format!("{value:e}"));
    if shortest.len() == 1 {
        let two = format!("{value:.1e}");
        if two
            .parse::<f64>()
            .is_ok_and(|read| read.to_bits() == value.to_bits())
        {
            let (digits, exponent) = split(&two);
            return (digits.trim_end_matches('0').to_owned(), exponent);
        }
    }
    (shortest, exponent)
}

/// `text` as an IP address, as a Java pipeline's own address check reads it.
///
/// Nothing is trimmed. An IPv6 address may carry a zone after `%`, such as
/// `fe80::1%eth0`, which [`IpText::text`] keeps and [`IpText::addr`] leaves
/// out. An IPv4 address with a zone is refused.
///
/// # Errors
///
/// [`ConvertError::NotIp`] when the text isn't an address.
pub fn parse_ip(text: &str) -> Result<IpText<'_>, ConvertError> {
    let address = match text.split_once('%') {
        Some((address, zone)) if address.contains(':') && !zone.is_empty() => address,
        Some(_) => return Err(ConvertError::NotIp),
        None => text,
    };
    let addr: IpAddr = address.parse().map_err(|_| ConvertError::NotIp)?;
    Ok(IpText { text, addr })
}

/// `text` as a boolean, as Java's `String.equalsIgnoreCase` reads one: `true`
/// or `false` in any ASCII case.
///
/// Nothing is trimmed, so ` true` is refused.
///
/// # Errors
///
/// [`ConvertError::NotBoolean`] for any other text.
pub const fn parse_bool(text: &str) -> Result<bool, ConvertError> {
    bool_word(text)
}
