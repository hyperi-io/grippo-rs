// Project:   grippo
// File:      crates/grippo/benches/compose.rs
// Purpose:   Criterion benchmarks of composed parsers against their grok forms
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A hand-composed access log and syslog line against the library patterns
//! they mirror, on the lines `benches/grok.rs` uses: a hit, a line that fails
//! late and one that shares nothing with either.
//!
//! Run with `cargo bench --bench compose --features compose`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench parser that fails to build is a bench bug"
)]

#[path = "common/grok_cases.rs"]
mod grok_cases;
#[path = "common/sinks.rs"]
mod sinks;

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grok_cases::{CASES, OTHER};

use grippo::compose::{Chars, Part, field, literal, run, until_next};
use grippo::grok::Grok;
use grippo::parse::{Fields, Parser};
use sinks::Count;

fn access_log() -> Part {
    let user = || field("EMAILADDRESS").or(field("USERNAME"));
    let letters = Chars::range('A', 'Z').or(&Chars::range('a', 'z'));
    let verb = run(letters.clone())
        .at_most(1)
        .then(run(letters.or(&Chars::of("-"))).at_least(0))
        .named("verb");
    let request = verb
        .then(literal(" "))
        .then(field("NOTSPACE").named("request"))
        .then(
            literal(" HTTP/")
                .then(field("NUMBER").named("httpversion"))
                .optional(),
        );
    let count = |name| literal("-").or(field("NONNEGINT").named(name));
    field("IPORHOST")
        .named("clientip")
        .then(literal(" "))
        .then(user().named("ident"))
        .then(literal(" "))
        .then(user().named("auth"))
        .then(literal(" ["))
        .then(field("HTTPDATE").named("timestamp"))
        .then(literal("] \""))
        .then(request.or(until_next().named("rawrequest")))
        .then(literal("\" "))
        .then(count("response"))
        .then(literal(" "))
        .then(count("bytes"))
        .then(literal(" "))
        .then(field("QUOTEDSTRING").named("referrer"))
        .then(literal(" "))
        .then(field("QUOTEDSTRING").named("agent"))
}

fn syslog_line() -> Part {
    let prog = Chars::range('\x21', '\x5a')
        .or(&Chars::of("\\"))
        .or(&Chars::range('\x5e', '\x7e'));
    let facility = literal("<")
        .then(field("NONNEGINT").named("facility"))
        .then(literal("."))
        .then(field("NONNEGINT").named("priority"))
        .then(literal("> "));
    let program = literal(" ")
        .then(run(prog).named("program"))
        .then(
            literal("[")
                .then(field("NONNEGINT").named("pid"))
                .then(literal("]"))
                .optional(),
        )
        .then(literal(":"));
    field("SYSLOGTIMESTAMP")
        .named("timestamp")
        .or(field("TIMESTAMP_ISO8601").named("timestamp8601"))
        .then(literal(" "))
        .then(facility.optional())
        .then(field("IPORHOST").named("logsource"))
        .then(program.optional())
        .then(literal(" "))
        .then(field("GREEDYDATA").named("message"))
}

/// What [`CASES`] holds of these names, composed by hand.
const COMPOSED: [(&str, fn() -> Part); 2] = [
    ("combined_apache", access_log),
    ("syslog_line", syslog_line),
];

fn bench_composed(c: &mut Criterion) {
    for (name, part) in COMPOSED {
        let case = CASES.iter().find(|case| case.name == name).unwrap();
        let composed = part().build("compose:bench").unwrap();
        let grok = Grok::builder(case.name)
            .pattern(case.pattern)
            .build()
            .unwrap();
        let mut g = c.benchmark_group(format!("compose_{}", case.name));
        for (line, input) in [
            ("hit", case.hit),
            ("late_miss", case.late_miss),
            ("other", OTHER),
        ] {
            let (mut a, mut b) = (Fields::new(), Fields::new());
            assert_eq!(
                composed.parse(input, &mut a).unwrap(),
                grok.parse(input, &mut b).unwrap(),
                "{} {line}: composed and grok disagree",
                case.name
            );
            assert_eq!(a, b, "{} {line}: fields differ", case.name);
            g.throughput(Throughput::Bytes(input.len() as u64));
            for (arm, parser) in [("composed", &composed), ("grok", &grok)] {
                g.bench_function(format!("{line}/{arm}"), |bench| {
                    bench.iter(|| {
                        let mut out = Count::default();
                        black_box(parser.parse(black_box(input), &mut out).unwrap());
                        black_box(out.0)
                    });
                });
            }
        }
        g.finish();
    }
}

criterion_group!(benches, bench_composed);
criterion_main!(benches);
