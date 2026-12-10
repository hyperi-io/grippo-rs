// Project:   grippo
// File:      crates/grippo/examples/common/bounds.rs
// Purpose:   The limits grippo's tree walker holds a document to, for walks over another crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A hand-written walk does the checks grippo's tree walker does: 64
//! containers deep, the root counted, and name bytes of at most 16 a document
//! byte, 1 MiB at least.

/// One document's depth, open prefix and name budget.
pub struct Bounds {
    depth: usize,
    prefix: usize,
    used: usize,
    max: usize,
}

impl Bounds {
    /// The bounds of a document of `len` bytes.
    pub fn new(len: usize) -> Self {
        Self {
            depth: 0,
            prefix: 0,
            used: 0,
            max: len.saturating_mul(16).max(1 << 20),
        }
    }

    /// Opens a container, which pushes `name` and `.` when it has a name.
    pub fn open(&mut self, name: Option<&str>) {
        assert!(self.depth < 64, "a document nested deeper than 64 levels");
        self.depth += 1;
        self.prefix += name.map_or(0, |name| name.len() + 1);
    }

    /// Closes the container `open` opened with `name`.
    pub fn close(&mut self, name: Option<&str>) {
        self.depth -= 1;
        self.prefix -= name.map_or(0, |name| name.len() + 1);
    }

    /// Charges the whole name of a value written under `name`.
    pub fn charge(&mut self, name: &str) {
        self.used = self.used.saturating_add(self.prefix + name.len());
        assert!(
            self.used <= self.max,
            "field names past the document's budget"
        );
    }
}
