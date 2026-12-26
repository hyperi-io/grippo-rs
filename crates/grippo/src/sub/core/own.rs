// Project:   grippo
// File:      crates/grippo/src/sub/core/own.rs
// Purpose:   A developer's own part, as a parser or a program lists it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

/// A field or a CEL function of your own that a parser or a program uses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CustomPart {
    /// Its name.
    pub name: String,
    /// It stands in for one of the same name that comes with grippo.
    pub replaced: bool,
}
