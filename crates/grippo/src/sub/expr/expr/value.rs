// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/value.rs
// Purpose:   Why an expression's result is an error, and how a record miss reads in cel
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! cel's errors, and a [`Miss`] from a record read as the error cel raises.

use crate::sub::core::{Classify, ErrorClass};

use crate::sub::expr::record::Miss;

/// Why an expression's result is an error rather than true or false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum EvalError {
    /// A root field is absent, an undeclared variable in cel.
    #[error("a root field is absent")]
    MissingRoot,
    /// A key below the root is absent, or a step reads into a non-object.
    #[error("a key is absent, or a step reads into a non-object")]
    MissingField,
    /// An operator or method met a value of a type it doesn't take.
    #[error("an operator or method met a value of a type it doesn't take")]
    TypeMismatch,
    /// The record is malformed where a field was read.
    #[error("the record is malformed where a field was read")]
    Malformed,
    /// Arithmetic or a conversion whose result is past its type's range: an int,
    /// a uint, and on the cel fallback a timestamp or a duration.
    #[error("a result is past its type's range")]
    Overflow,
    /// `int()` met a string that isn't an int, or on the cel fallback `uint()` or
    /// `double()` one that isn't its number.
    #[error("a conversion met a string that isn't its number")]
    Conversion,
    /// A division or remainder by zero, an index past a list's end, or a
    /// double with no JSON number, raised by the cel fallback.
    #[error("a division by zero, an index past a list's end or a double with no JSON number")]
    OutOfRange,
    /// A function or variable cel's environment doesn't declare, raised by
    /// the cel fallback.
    #[error("a function or variable cel's environment doesn't declare")]
    Undeclared,
    /// A function's own failure, such as a bad regex, raised by the cel
    /// fallback.
    #[error("a function failed")]
    Function,
    /// A map with two keys that are one key: equal in cel, such as `1` and
    /// `1u`, or spelling one JSON key in a value result, such as `1` and `"1"`.
    #[error("a map holds two keys that are one key")]
    DuplicateKey,
    /// Any other error cel raises.
    #[error("cel raised an error grippo reads no further")]
    Other,
}

impl Classify for EvalError {
    /// [`ErrorClass::Missing`] for a field the record doesn't hold, which
    /// cel reports for a step into a non-object too, and
    /// [`ErrorClass::External`] for an error cel raised that grippo reads no
    /// further.
    fn class(&self) -> ErrorClass {
        match self {
            Self::MissingRoot | Self::MissingField => ErrorClass::Missing,
            Self::TypeMismatch => ErrorClass::Type,
            Self::Malformed | Self::Conversion | Self::Function => ErrorClass::Malformed,
            Self::Overflow | Self::OutOfRange => ErrorClass::Range,
            Self::Undeclared | Self::DuplicateKey => ErrorClass::Refused,
            Self::Other => ErrorClass::External,
        }
    }
}

/// The error cel raises for a field read that missed: a step into a
/// non-object is a missing field, as cel finds no key there, and a value with
/// none, a layer's whole record, is one of a type the expression can't take.
pub(super) const fn read_error(miss: Miss) -> EvalError {
    match miss {
        Miss::MissingRoot => EvalError::MissingRoot,
        Miss::MissingField | Miss::WrongParentType => EvalError::MissingField,
        Miss::Refused => EvalError::TypeMismatch,
        // Malformed, and a miss the core crate adds later.
        _ => EvalError::Malformed,
    }
}
