// Project:   grippo
// File:      fuzz/fuzz_targets/parsers.rs
// Purpose:   Fuzz every stock parser, seeded from the real-world corpus
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks a parser and the rest is its input. A parse must not
//! panic, and an input it takes must pass its signature. Seed it from the
//! committed corpus with `python3 fuzz/seed_from_corpus.py`, then run
//! `cargo +nightly fuzz run parsers`.

#![no_main]

use std::sync::{Arc, LazyLock};

use grippo::format::Formats;
use grippo::parse::{Fields, Parsed, Parser, Resolve};
use libfuzzer_sys::fuzz_target;

/// The stock parsers in their stock order, which the seeds' first byte picks by.
static PARSERS: LazyLock<Vec<Arc<dyn Parser>>> = LazyLock::new(|| Formats::stock().candidates());

fuzz_target!(|data: &[u8]| {
    let Some((&pick, input)) = data.split_first() else {
        return;
    };
    let parser = &PARSERS[usize::from(pick) % PARSERS.len()];
    // Repeated-key checks take untrusted records, so they must not panic on any bytes.
    let _ = grippo::json::repeated_key(input);
    let mut out = Fields::new();
    let took = !matches!(parser.parse(input, &mut out), Ok(Parsed::NoMatch) | Err(_));
    assert!(
        !took || parser.signature().may_match(input),
        "{} took {input:?}, which its signature rules out",
        parser.name()
    );
});
