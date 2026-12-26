// Project:   grippo
// File:      crates/grippo/examples/instr_ini.rs
// Purpose:   The INI parser against configparser, the crate it wraps, over the corpus files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every corpus file tagged `ini` and sums the bytes of
//! its values:
//!
//! - `grippo`: `Ini` reading a file as one document.
//! - `configparser`: the crate alone writing the same fields to the same
//!   sink, each key under its section's prefix.
//!
//! Before either arm runs, the two are held to the same fields, file by
//! file. Run `instr_ini grippo 2000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_ini --features format-ini`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::process::ExitCode;

use configparser::ini::Ini as Configparser;
use count::{Collect, Count};
use grippo::format::ini::{Ini, IniConfig};
use grippo::parse::{FieldSink, FieldValue, Hint, Parser};
use grippo::path::key_part;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

/// configparser's section for keys before any header, one no header can name.
const NO_SECTION: &str = "\n";

fn files() -> Vec<Vec<u8>> {
    corpus::files("ini").map(|(_, _, bytes)| bytes).collect()
}

fn parser() -> Ini {
    Ini::from_config("ini", &IniConfig::default()).unwrap()
}

/// One file through configparser alone, into `out`.
fn configparser_read(bytes: &[u8], out: &mut dyn FieldSink<'_>) {
    let text = std::str::from_utf8(bytes).unwrap();
    let mut reader = Configparser::new_cs();
    reader.set_default_section(NO_SECTION);
    for (section, pairs) in reader.read(text.to_owned()).unwrap() {
        let named = section != NO_SECTION;
        if named {
            out.push_prefix(&key_part(Cow::Borrowed(&section)));
            out.push_prefix(".");
        }
        for (key, value) in pairs {
            if let Some(value) = value {
                out.field(
                    &key_part(Cow::Borrowed(&key)),
                    FieldValue::owned(value.into_bytes(), Hint::Text),
                );
            }
        }
        if named {
            out.pop_prefix();
            out.pop_prefix();
        }
    }
}

/// Holds configparser alone to grippo's fields before either arm is counted.
fn same_fields() {
    let (ini, files) = (parser(), files());
    assert_ne!(files.len(), 0, "the corpus has no input");
    for file in &files {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        ini.parse(file, &mut ours).unwrap();
        configparser_read(file, &mut theirs);
        assert_ne!(ours.0.len(), 0, "grippo wrote no field");
        assert_eq!(ours, theirs);
    }
}

fn main() -> ExitCode {
    corpus::committed_only();
    same_fields();
    let arms = vec![
        Arm::new("grippo", || {
            let (ini, files) = (parser(), files());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for file in &files {
                    ini.parse(file, &mut out).unwrap();
                }
                out.0
            });
            iteration
        }),
        Arm::new("configparser", || {
            let files = files();
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for file in &files {
                    configparser_read(file, &mut out);
                }
                out.0
            });
            iteration
        }),
    ];
    instr::run("instr_ini", &arms)
}
