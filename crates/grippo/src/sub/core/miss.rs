// Project:   grippo
// File:      crates/grippo/src/sub/core/miss.rs
// Purpose:   Why a field path found no value
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// Why a path found no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
// A word, because `?` copies a payload beside a one-byte error as a byte and the rest, and the
// next read of that word waits on both stores.
#[repr(usize)]
pub enum Miss {
    /// The path's first key isn't in the record.
    #[error("the path's first key isn't in the record")]
    MissingRoot,
    /// A key below the first isn't in its parent.
    #[error("a key below the first isn't in its parent")]
    MissingField,
    /// A step reads into a value that isn't an object: a string, a number, a
    /// list or null.
    #[error("a step reads into a value that isn't an object")]
    WrongParentType,
    /// The record is malformed where the path was read.
    #[error("the record is malformed where the path was read")]
    Malformed,
    /// The value there has no [`crate::sub::core::Value`], as a layer's whole record
    /// has none. Its `kind` and `text` still read.
    #[error("the value has no Value of its own")]
    Refused,
}
