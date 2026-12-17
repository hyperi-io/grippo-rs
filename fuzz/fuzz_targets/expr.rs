// Project:   grippo
// File:      fuzz/fuzz_targets/expr.rs
// Purpose:   Fuzz CEL source through compile and evaluation over JSON and XML records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The input up to its first newline is a CEL expression and the rest a
//! record. A compile and every evaluation must not panic: each gives `Ok` or
//! `Err`. Run `cargo +nightly fuzz run expr`.

#![no_main]

use grippo::expr::{Options, Program, ValueProgram};
use grippo::record::{Json, Xml};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let (text, record) = (&data[..at], data.get(at + 1..).unwrap_or_default());
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let options = Options::default().with_root_presence(true);
    if let Ok(program) = Program::compile_with(text, &options) {
        let _ = program.eval(record);
        let _ = program.eval_record(Json::new(record));
        let _ = program.eval_record(Xml::new(record));
    }
    if let Ok(program) = ValueProgram::compile_with(text, &options) {
        let _ = program.eval(record);
        let _ = program.eval_record(Xml::new(record));
    }
});
