// Project:   grippo
// File:      crates/grippo/examples/common/answers.rs
// Purpose:   A digest of an arm's answers in order, held to a frozen figure before timing
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(dead_code, reason = "each workload uses its own part")]

/// FNV-1a over each part behind its length, so a byte that moves to the next part,
/// an answer of the same length and a change of order each give another figure.
#[derive(Clone, Copy)]
pub struct Answers(u64);

impl Default for Answers {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Answers {
    pub fn add(&mut self, part: &[u8]) {
        let len = (part.len() as u64).to_le_bytes();
        for &b in len.iter().chain(part) {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    pub const fn figure(self) -> u64 {
        self.0
    }

    /// Panics unless the answers added give `want`.
    pub fn held(self, name: &str, want: u64) {
        assert!(
            self.0 == want,
            "{name}: the answers moved, this tree gives {:#018x} and {want:#018x} is frozen",
            self.0
        );
    }
}
