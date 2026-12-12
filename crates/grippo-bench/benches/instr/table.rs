// Project:   grippo
// File:      crates/grippo-bench/benches/instr/table.rs
// Purpose:   The instr bench functions with their arms, and the checks on the tables that name arms
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use grippo_bench_harness::{Arm, Workload, row_id};

use crate::{control, pending, sizes, w1, w2, w3, w4, w5, w6, w7};

/// Each bench function below, the workload its arms belong to, and those arms. A workload's control
/// arm joins the first function it names, which is the one that lists `#[bench::control]`.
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
#[must_use]
pub fn workloads() -> Vec<Workload<'static>> {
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

/// Each arm's row id and declared count.
#[must_use]
pub fn counts(table: &[Workload<'_>]) -> Vec<(String, usize)> {
    table
        .iter()
        .flat_map(|(label, _, arms)| arms.iter().map(|arm| (row_id(label, arm.name()), arm.n())))
        .collect()
}

/// The first id that appears twice.
#[must_use]
pub fn repeated<'a>(ids: &[&'a str]) -> Option<&'a str> {
    ids.iter()
        .enumerate()
        .find(|(at, id)| ids[..*at].contains(id))
        .map(|(_, id)| *id)
}

/// No row id or pending entry repeats, every id on the pending list names an arm, and the size
/// table matches the arms' counts both ways, so a renamed or dropped arm can't leave a stale entry
/// and an arm can't skip its count.
///
/// # Panics
///
/// When an id repeats, an entry names no arm, or an arm's count differs from its entry.
pub fn check(table: &[Workload<'_>]) {
    let arms = counts(table);
    let arm_ids: Vec<&str> = arms.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(repeated(&arm_ids), None, "two arms share a row id");
    assert_eq!(
        repeated(&pending::PENDING_DIGEST),
        None,
        "the pending list names an arm twice"
    );
    for id in pending::PENDING_DIGEST {
        assert!(
            arms.iter().any(|(have, _)| have == id),
            "{id} is on the pending list but names no arm"
        );
    }
    sizes::check(&arms);
}
