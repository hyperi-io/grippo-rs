// Project:   grippo
// File:      fuzz/stock_parsers.rs
// Purpose:   Print the number of stock parsers the parsers fuzz target picks from
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `seed_from_corpus.py` runs this, so its seeds pick every parser the target holds.

use grippo::format::Formats;
use grippo::parse::Resolve;

fn main() {
    println!("{}", Formats::stock().candidates().len());
}
