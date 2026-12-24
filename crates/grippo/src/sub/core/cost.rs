// Project:   grippo
// File:      crates/grippo/src/sub/core/cost.rs
// Purpose:   The measured cost each primitive is labelled with
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a primitive costs, beside the [`Tier`](crate::sub::core::Tier) it
//! runs on.
//!
//! The tier is a guarantee: the worst case a hostile line can force. The cost
//! is a price: nanoseconds on the reference host, an `x86_64` desktop, for an
//! ordinary line. `crates/grippo/benches/costs.rs` measures each primitive on a hit and a
//! miss of 64, 256 and 1,024 bytes and writes the table this module reads.
//! The data moves the figures, so compare costs in 2x [bands], not to the
//! nanosecond.
//!
//! [bands]: Cost::band

use std::collections::HashMap;
use std::sync::LazyLock;

/// The line length a cost label is quoted for.
pub const REFERENCE_BYTES: usize = 256;

/// A cost that grows with the input: ns fixed, and ns per byte.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Linear {
    /// Paid whatever the length.
    pub fixed_ns: f32,
    /// Paid per byte of input.
    pub ns_per_byte: f32,
}

impl Linear {
    /// A cost of `fixed_ns` and `ns_per_byte`.
    #[must_use]
    pub const fn new(fixed_ns: f32, ns_per_byte: f32) -> Self {
        Self {
            fixed_ns,
            ns_per_byte,
        }
    }

    /// The cost of an input `bytes` long, in ns.
    #[must_use]
    #[allow(clippy::cast_precision_loss, reason = "a line length far below 2^24")]
    pub const fn ns(self, bytes: usize) -> f32 {
        self.ns_per_byte.mul_add(bytes as f32, self.fixed_ns)
    }
}

/// What a primitive costs on an input it matches and on one it doesn't.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Cost {
    /// On an input it matches.
    pub hit: Linear,
    /// On an input it doesn't.
    pub miss: Linear,
}

impl Cost {
    /// The cost `hit` on a match and `miss` on none.
    #[must_use]
    pub const fn new(hit: Linear, miss: Linear) -> Self {
        Self { hit, miss }
    }

    /// The label: ns for a [`REFERENCE_BYTES`] line that matches.
    #[must_use]
    pub const fn label(self) -> f32 {
        self.hit.ns(REFERENCE_BYTES)
    }

    /// The cost in ns of a `bytes` line when `hit_rate` of lines match, from
    /// 0.0 to 1.0.
    #[must_use]
    pub fn ns(self, bytes: usize, hit_rate: f32) -> f32 {
        let rate = hit_rate.clamp(0.0, 1.0);
        rate.mul_add(self.hit.ns(bytes), (1.0 - rate) * self.miss.ns(bytes))
    }

    /// The label's 2x band: 0 under 2 ns, 1 from 2 ns, 2 from 4 ns, and so on.
    /// Two costs in one band are too close to rank. A label a rounding step
    /// under a band's edge may read as past it.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the log2 of a positive ns figure is a small non-negative number"
    )]
    pub fn band(self) -> u8 {
        self.label().max(1.0).log2() as u8
    }
}

/// The table `crates/grippo/benches/costs.rs` wrote on the reference host. It is the `x86_64`
/// table, so any other target holds no rows and every price is `None`.
static TABLE: LazyLock<HashMap<&'static str, Cost>> = LazyLock::new(|| {
    if !cfg!(target_arch = "x86_64") {
        return HashMap::new();
    }
    include_str!("cost/x86_64.tsv")
        .lines()
        .skip(1)
        .filter_map(|row| {
            let mut cells = row.split('\t');
            let name = cells.next()?;
            // The second cell is the arch the row was measured on.
            cells.next()?;
            let mut number = || cells.next()?.parse::<f32>().ok();
            let hit = Linear {
                fixed_ns: number()?,
                ns_per_byte: number()?,
            };
            let miss = Linear {
                fixed_ns: number()?,
                ns_per_byte: number()?,
            };
            Some((name, Cost { hit, miss }))
        })
        .collect()
});

/// The measured cost of the primitive `name`.
///
/// A name is an engine such as `memchr` or `lazy_dfa_find`, a field scanner as
/// `field.IPV4`, or a stock parser as `parser.syslog`. `None` for a name the
/// table doesn't hold, and for every name off `x86_64`, where a plan leaves
/// each signature gate on.
#[must_use]
pub fn of(name: &str) -> Option<Cost> {
    TABLE.get(name).copied()
}

/// Every primitive the table holds, in no order.
pub fn primitives() -> impl Iterator<Item = &'static str> {
    TABLE.keys().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "x86_64"))]
    #[test]
    fn a_target_off_x86_64_holds_no_price() {
        assert!(of("memchr").is_none());
        assert_eq!(primitives().count(), 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn every_row_of_the_table_parses() {
        // The header and nothing else is left out.
        let rows = include_str!("cost/x86_64.tsv").lines().count() - 1;
        assert_eq!(primitives().count(), rows);
    }

    #[test]
    fn a_cost_reads_as_a_label_and_a_band() {
        let cost = Cost {
            hit: Linear {
                fixed_ns: 62.0,
                ns_per_byte: 0.5,
            },
            miss: Linear {
                fixed_ns: 10.0,
                ns_per_byte: 0.0,
            },
        };
        assert!((cost.label() - 190.0).abs() < 0.01);
        assert_eq!(cost.band(), 7);
        assert!((cost.ns(256, 0.5) - 100.0).abs() < 0.01);
        assert!((cost.ns(256, 2.0) - 190.0).abs() < 0.01);
    }
}
