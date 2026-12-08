// Project:   grippo
// File:      crates/grippo/tests/macros_stock.rs
// Purpose:   The grok module's stock.rs matches what the generator writes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The generated stock code against a fresh run of its generator.

#[path = "../examples/grok_stock.rs"]
#[allow(dead_code, reason = "the test calls the generator, not its main")]
mod generator;

/// Regenerate with `cargo run -p grippo --example grok_stock --features
/// grok > stock.rs`, then copy it over `src/sub/grok/grok/stock.rs`: the
/// generator builds against the file it replaces.
#[test]
fn the_stock_code_is_current() {
    let checked_in = include_str!("../src/sub/grok/grok/stock.rs");
    assert!(
        generator::stock() == checked_in,
        "the grok module's stock.rs is stale: regenerate it"
    );
}
