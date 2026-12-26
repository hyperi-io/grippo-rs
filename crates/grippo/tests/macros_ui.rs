// Project:   grippo
// File:      crates/grippo/tests/macros_ui.rs
// Purpose:   Compile-pass and compile-fail cases for the macros and grippo::regex
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `pattern!`, `glob!` and `grok!` compile where they should and fail, or warn, where they should.
//! `grippo::regex` takes and refuses the borrows the regex crate does.

#[test]
fn ui() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/pass/*.rs");
    t.compile_fail("tests/ui/fail/*.rs");
}
