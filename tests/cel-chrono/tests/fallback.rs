// Project:   grippo
// File:      tests/cel-chrono/tests/fallback.rs
// Purpose:   The fallback refuses all text when cel's chrono feature is on in the build
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! cel's chrono feature declares its own `timestamp()` and `duration()`,
//! which answer some text differently from grippo's. With it on, the
//! fallback refuses every text, naming the feature, and lowered text runs.

use grippo::expr::{Fallback, Options, Outcome, Program};

#[test]
fn cels_chrono_feature_makes_the_fallback_refuse() {
    let mut options = Options::default();
    options.fallback = Fallback::Cel;
    for text in [
        "timestamp('2026-01-01T23:30:00+05:00').getHours() == 18",
        "[1, 2].exists(x, x == 2)",
    ] {
        let refusal = Program::compile_with(text, &options).expect_err(text);
        assert!(refusal.why().contains("cel's chrono feature"), "{refusal}");
    }
    let lowered = Program::compile_with("a == 1", &options).expect("lowers");
    assert_eq!(lowered.eval(br#"{"a":1}"#), Outcome::True);
}
