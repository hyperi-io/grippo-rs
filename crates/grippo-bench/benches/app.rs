// Project:   grippo
// File:      crates/grippo-bench/benches/app.rs
// Purpose:   The app group: W1 to W7 under Gungraun, one bench id an arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `cargo bench -p grippo-bench --bench app -- --default-tool=perf` counts each
//! arm's N records. Ids are written by name, so a new arm never moves another's
//! baseline.
//!
//! W1 a loader, W2 a transform, W3 a receiver, W4 an agent, W5 hostile records,
//! W6 binary sources, W7 the filter and size arms the others lack.

#![allow(missing_docs, reason = "the bench macros generate the items")]
#![allow(
    clippy::significant_drop_tightening,
    reason = "Gungraun's library_benchmark macro holds a lock to its end"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "a case that fails to build is a bench bug"
)]

#[path = "../../grippo/benches/common/sinks.rs"]
mod sinks;
mod cases {
    pub mod w1;
    pub mod w2;
    pub mod w3;
    pub mod w4;
    pub mod w5;
    pub mod w6;
    pub mod w7;
}

use std::hint::black_box;

use cases::{w1, w2, w3, w4, w5, w6, w7};
use grippo_bench::{Iteration, case, config, run};
use gungraun::{library_benchmark, library_benchmark_group, main};

fn setup_w1(name: &str) -> Iteration {
    case(&w1::arms(), name)
}
fn setup_w2(name: &str) -> Iteration {
    case(&w2::arms(), name)
}
fn setup_w3(name: &str) -> Iteration {
    case(&w3::arms(), name)
}
fn setup_w4(name: &str) -> Iteration {
    case(&w4::arms(), name)
}
fn setup_w5(name: &str) -> Iteration {
    case(&w5::arms(), name)
}
fn setup_w6(name: &str) -> Iteration {
    case(&w6::arms(), name)
}
fn setup_w7(name: &str) -> Iteration {
    case(&w7::arms(), name)
}

#[library_benchmark(setup = setup_w1)]
#[bench::flat15_count("flat15-count")]
#[bench::flat15_fields("flat15-fields")]
#[bench::flat15_typed("flat15-typed")]
#[bench::flat15_store("flat15-store")]
#[bench::flat30_count("flat30-count")]
#[bench::flat30_fields("flat30-fields")]
#[bench::flat30_typed("flat30-typed")]
#[bench::flat30_store("flat30-store")]
#[bench::nested15_count("nested15-count")]
#[bench::nested15_fields("nested15-fields")]
#[bench::nested15_typed("nested15-typed")]
#[bench::nested15_store("nested15-store")]
fn loader(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 200_000))
}

#[library_benchmark(setup = setup_w2)]
#[bench::grok("grok")]
#[bench::gsub("gsub")]
#[bench::convert("convert")]
#[bench::date("date")]
#[bench::conditions("conditions")]
#[bench::all("all")]
fn transform(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 200_000))
}

#[library_benchmark(setup = setup_w3)]
#[bench::frame("frame")]
#[bench::parse("parse")]
#[bench::literals("literals")]
#[bench::has("has")]
#[bench::scrub("scrub")]
fn receiver(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 200_000))
}

#[library_benchmark(setup = setup_w4)]
#[bench::copy("copy")]
#[bench::filters("filters")]
#[bench::mask("mask")]
#[bench::scrub("scrub")]
#[bench::scoped("scoped")]
#[bench::all("all")]
fn agent(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 200_000))
}

#[library_benchmark(setup = setup_w5)]
#[bench::numbers_count("numbers-count")]
#[bench::numbers_typed("numbers-typed")]
#[bench::wide_fields("wide-fields")]
#[bench::wide_json("wide-json")]
#[bench::held_store("held-store")]
fn hostile(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 100_000))
}

#[library_benchmark(setup = setup_w6)]
#[bench::msgpack_typed("msgpack-typed")]
#[bench::msgpack_fields("msgpack-fields")]
#[bench::otlp_typed("otlp-typed")]
#[bench::otlp_fields("otlp-fields")]
fn binary(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 20_000))
}

#[library_benchmark(setup = setup_w7)]
#[bench::firstset_json("firstset-json")]
#[bench::firstset_xml("firstset-xml")]
#[bench::firstset_fields("firstset-fields")]
#[bench::firstcall_json("firstcall-json")]
#[bench::firstcall_xml("firstcall-xml")]
#[bench::firstcall_fields("firstcall-fields")]
#[bench::firstloop_json("firstloop-json")]
#[bench::firstloop_xml("firstloop-xml")]
#[bench::firstloop_fields("firstloop-fields")]
#[bench::numeric12_json("numeric12-json")]
#[bench::numeric12_xml("numeric12-xml")]
#[bench::numeric12_fields("numeric12-fields")]
#[bench::sep1_json("sep1-json")]
#[bench::sep1_xml("sep1-xml")]
#[bench::sep1_fields("sep1-fields")]
#[bench::sep2_json("sep2-json")]
#[bench::sep2_xml("sep2-xml")]
#[bench::sep2_fields("sep2-fields")]
#[bench::sep4_json("sep4-json")]
#[bench::sep4_xml("sep4-xml")]
#[bench::sep4_fields("sep4-fields")]
#[bench::sep8_json("sep8-json")]
#[bench::sep8_xml("sep8-xml")]
#[bench::sep8_fields("sep8-fields")]
#[bench::rowsfirst_json("rowsfirst-json")]
#[bench::rowsfirst_fields("rowsfirst-fields")]
#[bench::rowslast_json("rowslast-json")]
#[bench::rowslast_fields("rowslast-fields")]
#[bench::big_syslog("big-syslog")]
#[bench::gzip_ndjson30("gzip-ndjson30")]
#[bench::short_count("short-count")]
#[bench::short_fields("short-fields")]
fn filters(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 200_000))
}

#[library_benchmark(setup = setup_w7)]
#[bench::compile_routing("compile-routing")]
fn compile(one: Iteration) -> (u64, Iteration) {
    black_box(run(one, 5))
}

library_benchmark_group!(
    name = app,
    benchmarks = [
        loader, transform, receiver, agent, hostile, binary, filters, compile
    ]
);
main!(config = config(), library_benchmark_groups = app);
