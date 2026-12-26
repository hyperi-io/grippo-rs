// Project:   grippo
// File:      crates/grippo/src/sub/core/value.rs
// Purpose:   The one value type a record read or an expression gives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The one value type: what a record read gives, and what a value expression
//! evaluates to.
//!
//! ```
//! use grippo::{Kind, Value};
//!
//! let v = Value::from("query");
//! assert_eq!(v.kind(), Kind::Str);
//! assert_eq!(v.as_str(), Some("query"));
//! assert_eq!(Value::from(7_i64).as_u64(), Some(7));
//! assert_eq!(Value::Map(r#"{"a":1}"#.into()).kind(), Kind::Map);
//! ```

use std::borrow::Cow;

use crate::sub::core::number::Number;

/// What a value is.
///
/// A record's `kind` reads it from the source, so a number past every
/// reading is still a [`Kind::Number`]. The set is open: a later release can
/// add a kind, so a match on it needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// A string.
    Str,
    /// A number.
    Number,
    /// A bool.
    Bool,
    /// A null.
    Null,
    /// A list.
    List,
    /// An object.
    Map,
}

/// The type of the JSON value starting with `byte`, if any.
#[cfg(any(
    feature = "format-ndjson",
    feature = "framing",
    feature = "json",
    feature = "record"
))]
#[inline]
pub(crate) const fn kind_of(byte: u8) -> Option<Kind> {
    match byte {
        b'{' => Some(Kind::Map),
        b'[' => Some(Kind::List),
        b'"' => Some(Kind::Str),
        b't' | b'f' => Some(Kind::Bool),
        b'n' => Some(Kind::Null),
        b'-' | b'0'..=b'9' => Some(Kind::Number),
        _ => None,
    }
}

/// A value read from a record or given by an expression: JSON's data model,
/// with a whole number an `Int` when it fits `i64` and a `UInt` past that, as
/// cel splits them.
///
/// A list or an object is its JSON text. The text is valid JSON, but its
/// spacing and key order aren't fixed: a record read keeps the record's, and
/// cel's fallback writes compact JSON with its keys sorted. Equality on a
/// list or an object compares the text, so one object written two ways is
/// two values, and an expression a later release lowers instead of running
/// on cel can give a list or an object in another form.
///
/// A `Float` can be a NaN or an infinity, as cel's double arithmetic gives
/// them. JSON text holds neither, so one inside a list or an object is an
/// error instead. A cel result JSON has no form for (bytes, a timestamp, a
/// duration, a map whose keys spell one JSON key twice) is an error too.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Value<'a> {
    /// A null.
    Null,
    /// A bool.
    Bool(bool),
    /// A whole number that fits `i64`.
    Int(i64),
    /// A whole number that fits `u64`.
    UInt(u64),
    /// A double.
    Float(f64),
    /// A string, decoded, borrowed where it can be.
    Str(Cow<'a, str>),
    /// A list, as its JSON text.
    List(Cow<'a, str>),
    /// An object, as its JSON text.
    Map(Cow<'a, str>),
}

impl Value<'_> {
    /// What the value is: `Int`, `UInt` and `Float` are each a
    /// [`Kind::Number`].
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Null => Kind::Null,
            Self::Bool(_) => Kind::Bool,
            Self::Int(_) | Self::UInt(_) | Self::Float(_) => Kind::Number,
            Self::Str(_) => Kind::Str,
            Self::List(_) => Kind::List,
            Self::Map(_) => Kind::Map,
        }
    }

    /// The bool, or `None` for any other kind.
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The whole number when it fits `i64`, or `None`. A `Float` is `None`.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::UInt(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    /// The whole number when it fits `u64`, or `None`. A `Float` is `None`.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => u64::try_from(*n).ok(),
            Self::UInt(n) => Some(*n),
            _ => None,
        }
    }

    /// Any number as the nearest `f64`, or `None` for any other kind.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        reason = "the nearest double is what this gives"
    )]
    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(n) => Some(*n as f64),
            Self::UInt(n) => Some(*n as f64),
            Self::Float(n) => Some(*n),
            _ => None,
        }
    }

    /// The string, or `None` for any other kind, a list's or an object's
    /// text included.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Whether it is a null.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// The value with every borrow copied, so it outlives what it was read
    /// from.
    #[must_use]
    pub fn into_owned(self) -> Value<'static> {
        let owned = |text: Cow<'_, str>| Cow::Owned(text.into_owned());
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(b),
            Self::Int(n) => Value::Int(n),
            Self::UInt(n) => Value::UInt(n),
            Self::Float(n) => Value::Float(n),
            Self::Str(s) => Value::Str(owned(s)),
            Self::List(text) => Value::List(owned(text)),
            Self::Map(text) => Value::Map(owned(text)),
        }
    }
}

impl From<bool> for Value<'_> {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<i64> for Value<'_> {
    fn from(n: i64) -> Self {
        Self::Int(n)
    }
}

/// A whole number is an `Int` when it fits `i64`, so the same number is one
/// value however it was typed.
impl From<u64> for Value<'_> {
    fn from(n: u64) -> Self {
        Number::from_u64(n).into()
    }
}

impl From<f64> for Value<'_> {
    fn from(n: f64) -> Self {
        Self::Float(n)
    }
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(s: &'a str) -> Self {
        Self::Str(Cow::Borrowed(s))
    }
}

impl From<String> for Value<'_> {
    fn from(s: String) -> Self {
        Self::Str(Cow::Owned(s))
    }
}

impl From<Number> for Value<'_> {
    fn from(number: Number) -> Self {
        match number {
            Number::Int(n) => Self::Int(n),
            Number::UInt(n) => Self::UInt(n),
            Number::Float(n) => Self::Float(n),
        }
    }
}

#[cfg(test)]
mod tests;
