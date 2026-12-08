// Project:   grippo
// File:      crates/grippo/src/sub/core/hint.rs
// Purpose:   How a parser saw a value
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// How a parser saw a value. The sink decides what to store it as.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hint {
    /// Text, kept as written.
    Text,
    /// A whole number.
    Int,
    /// A number with a fraction or exponent.
    Float,
    /// `true` or `false`.
    Bool,
    /// An IPv4 or IPv6 address.
    Ip,
    /// A timestamp, kept as written.
    Timestamp,
    /// A JSON value, kept as written.
    Json,
}
