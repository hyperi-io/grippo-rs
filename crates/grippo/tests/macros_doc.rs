// Project:   grippo
// File:      crates/grippo/tests/macros_doc.rs
// Purpose:   The grippo-macros crate example, run where ::grippo resolves
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The example in grippo-macros' crate docs. The code the macros write names
//! `::grippo`, which only a crate depending on grippo can resolve.

#[test]
fn the_crate_example_runs() {
    let tokens = grippo_macros::pattern!("AKIA|ghp_|sk_live_");
    assert!(tokens.is_match(b"key ghp_abc"));

    let logs = grippo_macros::glob!("*.log");
    assert!(logs.is_match(b"app.log"));

    let words = grippo_macros::pattern!(regex_ok, r"\bfoo\b");
    assert!(words.is_match(b"a foo b"));
}
