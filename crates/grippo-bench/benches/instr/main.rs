// Project:   grippo
// File:      crates/grippo-bench/benches/instr/main.rs
// Purpose:   The instr target: W1 to W7 under Gungraun, one bench id an arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `cargo bench -p grippo-bench --bench instr -- --default-tool=perf` counts each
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
    clippy::panic,
    reason = "a case that fails to build is a bench bug"
)]

#[cfg(target_os = "linux")]
mod control;
#[cfg(target_os = "linux")]
mod pending;
#[cfg(target_os = "linux")]
#[path = "../../../grippo/benches/common/sinks.rs"]
mod sinks;
#[cfg(target_os = "linux")]
mod sizes;
#[cfg(target_os = "linux")]
mod w1;
#[cfg(target_os = "linux")]
mod w2;
#[cfg(target_os = "linux")]
mod w3;
#[cfg(target_os = "linux")]
mod w4;
#[cfg(target_os = "linux")]
mod w5;
#[cfg(target_os = "linux")]
mod w6;
#[cfg(target_os = "linux")]
mod w7;

#[cfg(target_os = "linux")]
use std::hint::black_box;

#[cfg(target_os = "linux")]
use grippo_bench_harness::{
    Allocator, Arm, Case, Done, Workload, case, corpus_root, gungraun, row_id, run, teardown,
};
#[cfg(target_os = "linux")]
use grippo_testkit::corpus;
#[cfg(target_os = "linux")]
use gungraun::{LibraryBenchmarkConfig, library_benchmark, library_benchmark_group, main};

/// Names the local corpus tier, which a run that sets it reads whole or not at all.
#[cfg(target_os = "linux")]
const LOCAL_VAR: &str = "GRIPPO_CORPUS";

/// The target and group names as Gungraun prints them, the front of each arm's `bench_key`.
#[cfg(target_os = "linux")]
const MODULE: &str = "instr::app";

/// Each bench function below, the workload its arms belong to, and those arms. A workload's control
/// arm joins the first function it names, which is the one that lists `#[bench::control]`.
#[cfg(target_os = "linux")]
const WORKLOADS: [(&str, &str, fn() -> Vec<Arm>); 8] = [
    ("W1", "loader", w1::arms),
    ("W2", "transform", w2::arms),
    ("W3", "receiver", w3::arms),
    ("W4", "agent", w4::arms),
    ("W5", "hostile", w5::arms),
    ("W6", "binary", w6::arms),
    ("W7", "filters", w7::filters),
    ("W7", "compile", w7::compile),
];

/// Every bench function with its arms, each workload's control arm on its first function.
#[cfg(target_os = "linux")]
fn workloads() -> Vec<Workload<'static>> {
    let mut seen: Vec<&str> = Vec::new();
    let mut table = Vec::new();
    for (label, function, make) in WORKLOADS {
        let mut arms = make();
        if !seen.contains(&label) {
            seen.push(label);
            arms.push(control::arm());
        }
        let arms = arms.into_iter().map(|arm| {
            let listed = pending::PENDING_DIGEST.contains(&row_id(label, arm.name()).as_str());
            if listed { arm.digest_pending() } else { arm }
        });
        table.push((label, function, arms.collect()));
    }
    table
}

/// Every id on the pending list and in the size table names an arm, so a renamed or dropped arm
/// can't leave a stale entry.
#[cfg(target_os = "linux")]
fn check_ids(table: &[Workload<'_>]) {
    let ids: Vec<String> = table
        .iter()
        .flat_map(|(label, _, arms)| arms.iter().map(|arm| row_id(label, arm.name())))
        .collect();
    for id in pending::PENDING_DIGEST {
        assert!(
            ids.iter().any(|have| have == id),
            "{id} is on the pending list but names no arm"
        );
    }
    sizes::check(&ids);
}

/// A workload's arms and the control every workload carries.
#[cfg(target_os = "linux")]
fn arms(workload: &str) -> Vec<Arm> {
    let in_workload = workloads()
        .into_iter()
        .filter(|(label, _, _)| *label == workload);
    in_workload.flat_map(|(_, _, arms)| arms).collect()
}

/// Build an arm with the corpus read from `corpus_root()`, not the checkout the bench was built in.
#[cfg(target_os = "linux")]
fn setup(workload: &str, name: &str) -> Case {
    corpus::set_root(&corpus_root());
    if std::env::var_os(LOCAL_VAR).is_some() {
        corpus::require_local();
    }
    case(workload, &arms(workload), name)
}

#[cfg(target_os = "linux")]
fn setup_w1(name: &str) -> Case {
    setup("W1", name)
}

#[cfg(target_os = "linux")]
fn setup_w2(name: &str) -> Case {
    setup("W2", name)
}

#[cfg(target_os = "linux")]
fn setup_w3(name: &str) -> Case {
    setup("W3", name)
}

#[cfg(target_os = "linux")]
fn setup_w4(name: &str) -> Case {
    setup("W4", name)
}

#[cfg(target_os = "linux")]
fn setup_w5(name: &str) -> Case {
    setup("W5", name)
}

#[cfg(target_os = "linux")]
fn setup_w6(name: &str) -> Case {
    setup("W6", name)
}

#[cfg(target_os = "linux")]
fn setup_w7(name: &str) -> Case {
    setup("W7", name)
}

/// The harness's config, and the local corpus tier `grippo-testkit` reads from `GRIPPO_CORPUS`.
///
/// The harness resolves the committed tier, with this checkout's `tests/corpus` as the cargo fallback.
#[cfg(target_os = "linux")]
fn config() -> LibraryBenchmarkConfig {
    let checkout = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/corpus"));
    let table = workloads();
    check_ids(&table);
    let mut config = grippo_bench_harness::config(Allocator::Glibc, MODULE, &table, checkout);
    config.pass_through_env(LOCAL_VAR);
    config
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w1, teardown = teardown)]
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
#[bench::control("control")]
fn loader(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w2, teardown = teardown)]
#[bench::grok("grok")]
#[bench::gsub("gsub")]
#[bench::convert("convert")]
#[bench::date("date")]
#[bench::conditions("conditions")]
#[bench::all("all")]
#[bench::control("control")]
fn transform(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w3, teardown = teardown)]
#[bench::frame("frame")]
#[bench::parse("parse")]
#[bench::literals("literals")]
#[bench::has("has")]
#[bench::scrub("scrub")]
#[bench::control("control")]
fn receiver(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w4, teardown = teardown)]
#[bench::copy("copy")]
#[bench::filters("filters")]
#[bench::mask("mask")]
#[bench::scrub("scrub")]
#[bench::scoped("scoped")]
#[bench::all("all")]
#[bench::control("control")]
fn agent(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w5, teardown = teardown)]
#[bench::numbers_count("numbers-count")]
#[bench::numbers_typed("numbers-typed")]
#[bench::wide_fields("wide-fields")]
#[bench::wide_json("wide-json")]
#[bench::held_store("held-store")]
#[bench::control("control")]
fn hostile(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w6, teardown = teardown)]
#[bench::msgpack_typed("msgpack-typed")]
#[bench::msgpack_fields("msgpack-fields")]
#[bench::otlp_typed("otlp-typed")]
#[bench::otlp_fields("otlp-fields")]
#[bench::control("control")]
fn binary(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w7, teardown = teardown)]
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
#[bench::control("control")]
fn filters(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
#[library_benchmark(setup = setup_w7, teardown = teardown)]
#[bench::compile_routing("compile-routing")]
fn compile(arm: Case) -> Done {
    black_box(run(arm))
}

#[cfg(target_os = "linux")]
library_benchmark_group!(
    name = app,
    benchmarks = [
        loader, transform, receiver, agent, hostile, binary, filters, compile
    ]
);
#[cfg(target_os = "linux")]
main!(config = config(), library_benchmark_groups = app);

#[cfg(not(target_os = "linux"))]
fn main() {}
