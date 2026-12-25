// Project:   grippo
// File:      crates/grippo/examples/instr_extend.rs
// Purpose:   What a field or a CEL function of your own costs beside grippo's
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each pair runs one job on grippo's own part, then on a developer's that does
//! the same work.
//!
//! - `address` and `address-own`: a pattern that starts with an `IPV4`, and
//!   the same with `IPV4` replaced by a field with grippo's scan.
//! - `apache` and `apache-own`: the stock Apache line, which has generated
//!   code, and the same with its `IPORHOST` replaced that way, which runs on
//!   native steps.
//! - `suffix` and `suffix-own`: a CEL filter on the end of a string, which
//!   runs natively, and a function that does the same on the CEL interpreter.
//! - `version` and `version-crate`, with the `semver` feature: two versions
//!   compared in CEL, and by the semver crate alone.
//!
//! Run `scripts/bench_optimised.py instr_extend --instructions --features grok,expr-cel`.

#![allow(
    clippy::unwrap_used,
    clippy::literal_string_with_formatting_args,
    reason = "a workload that fails to build is a bench bug, and a grok pattern names its captures in braces"
)]

use std::process::ExitCode;

use grippo::Value;
use grippo::expr::{CallError, Fallback, Options, Program};
use grippo::field::{Field, field};
use grippo::grok::{Grok, Library};
use grippo::parse::Parser;

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use count::{Collect, Count};
use instr::{Arm, Iteration};

const ADDRESS: (&str, &[u8]) = (
    "^%{IPV4:client} %{WORD:verb} %{INT:port}$",
    b"10.1.2.3 accepted 443",
);
const APACHE: (&str, &[u8]) = (
    "^%{COMMONAPACHELOG}$",
    br#"10.1.2.3 - - [27/Nov/2026:13:55:36 +1100] "GET /index.html HTTP/1.1" 200 2326"#,
);

/// The stock library with the fields of the same scans in place of two.
fn own() -> Library {
    let mut library = Library::default();
    for name in ["IPV4", "IPORHOST"] {
        let stock = field(name).unwrap();
        let same = Field::new(stock.name, stock.regex, stock.scan);
        library.replace_field(Box::leak(Box::new(same))).unwrap();
    }
    library
}

fn grok((pattern, line): (&'static str, &'static [u8]), library: Option<Library>) -> Iteration {
    let in_force = usize::from(library.is_some());
    let start = || Grok::builder("instr").pattern(pattern);
    // A stock pattern has generated code only with no library given.
    let stock = start().build().unwrap();
    let own = library.map(|library| start().library(library).build().unwrap());
    let read = |grok: &Grok| {
        let mut out = Collect::default();
        grok.parse(line, &mut out).unwrap();
        out
    };
    assert_eq!(
        read(own.as_ref().unwrap_or(&stock)),
        read(&stock),
        "{pattern}"
    );
    let grok = own.unwrap_or(stock);
    assert_eq!(grok.custom_parts().len(), in_force);
    Box::new(move |_| {
        let mut out = Count::default();
        grok.parse(line, &mut out).unwrap();
        assert!(out.0 > 0, "the line doesn't match");
        out.0
    })
}

fn cel(text: &str) -> Iteration {
    let mut options = Options::default().with_fallback(Fallback::Cel);
    let internal = |args: &[Value<'_>]| match args {
        [Value::Str(host)] => Ok(Value::Bool(host.ends_with(".corp"))),
        _ => Err(CallError::Type),
    };
    options.add_function("internal", internal).unwrap();
    let program = Program::compile_with(text, &options).unwrap();
    Box::new(move |_| {
        let hit = program.matches(br#"{"host":"db1.corp","port":443}"#);
        assert!(hit, "the record doesn't match");
        u64::from(hit)
    })
}

#[cfg(feature = "semver")]
fn by_crate() -> Iteration {
    let read = |text| semver::Version::parse(std::hint::black_box(text)).unwrap();
    Box::new(move |_| u64::from(read("8.9.0").cmp_precedence(&read("8.15.0")).is_lt()))
}

fn main() -> ExitCode {
    let arms = [
        Arm::new("address", || grok(ADDRESS, None)),
        Arm::new("address-own", || grok(ADDRESS, Some(own()))),
        Arm::new("apache", || grok(APACHE, None)),
        Arm::new("apache-own", || grok(APACHE, Some(own()))),
        Arm::new("suffix", || cel(r#"host.endsWith(".corp")"#)),
        Arm::new("suffix-own", || cel("internal(host)")),
        #[cfg(feature = "semver")]
        Arm::new("version", || {
            cel(r#"semver("8.9.0").isLessThan(semver("8.15.0"))"#)
        }),
        #[cfg(feature = "semver")]
        Arm::new("version-crate", by_crate),
    ];
    instr::run("instr_extend", &arms)
}
