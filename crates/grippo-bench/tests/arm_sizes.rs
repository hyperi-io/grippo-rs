// Project:   grippo
// File:      crates/grippo-bench/tests/arm_sizes.rs
// Purpose:   Every instr arm counts its entry in the size table, and every entry names an arm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The instr bench runs these checks when it starts. This target runs them under `cargo test`, so
//! a stale, repeated or missing entry fails the gate before any bench does.

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    missing_docs,
    reason = "the arm modules are the bench's, and this target reads only the table"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::panic,
    reason = "a case that fails to build is a bench bug"
)]

#[path = "../benches/instr/control.rs"]
mod control;
#[path = "../../grippo/benches/common/sinks.rs"]
mod sinks;
#[path = "../benches/instr/sizes.rs"]
mod sizes;
#[path = "../benches/instr/table.rs"]
mod table;
#[path = "../benches/instr/w1.rs"]
mod w1;
#[path = "../benches/instr/w2.rs"]
mod w2;
#[path = "../benches/instr/w3.rs"]
mod w3;
#[path = "../benches/instr/w4.rs"]
mod w4;
#[path = "../benches/instr/w5.rs"]
mod w5;
#[path = "../benches/instr/w6.rs"]
mod w6;
#[path = "../benches/instr/w7.rs"]
mod w7;

#[test]
fn every_arm_counts_its_entry_and_every_entry_names_an_arm() {
    table::check(&table::workloads());
}

#[test]
fn a_pass_runs_each_record_in_order_and_folds_what_they_return() {
    let order = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = std::rc::Rc::clone(&order);
    let mut one = sizes::pass(4, move |i| {
        seen.borrow_mut().push(i);
        (i as u64 + 1) * 10
    });
    let digest = sizes::digest([10, 20, 30, 40]);
    assert_eq!(one(0), (digest, 4));
    assert_eq!(one(7), (digest, 4), "the iteration number changes nothing");
    assert_eq!(*order.borrow(), [0, 1, 2, 3, 0, 1, 2, 3]);
}

/// The digest a pass returns when its records return `outcomes` in order.
fn passed(outcomes: [u64; 4]) -> u64 {
    let mut one = sizes::pass(outcomes.len(), move |i| outcomes[i]);
    one(0).0
}

#[test]
fn a_swap_or_an_offset_between_two_records_changes_what_a_pass_returns() {
    let straight = [10, 20, 30, 40];
    let cases = [
        ("a swap", [10, 30, 20, 40]),
        ("an offset", [11, 19, 30, 40]),
    ];
    for (name, other) in cases {
        assert_eq!(
            other.iter().sum::<u64>(),
            straight.iter().sum::<u64>(),
            "a sum passes {name}"
        );
        assert_ne!(passed(other), passed(straight), "the digest fails {name}");
    }
}

#[test]
fn a_record_short_or_of_zero_or_a_wrapped_sum_changes_the_digest() {
    let digest = sizes::digest([10, 20, 30]);
    assert_ne!(sizes::digest([10, 20]), digest, "a record short");
    assert_ne!(
        sizes::digest([0]),
        sizes::digest([0, 0]),
        "a record of zero"
    );
    assert_ne!(
        sizes::digest([u64::MAX, 1]),
        sizes::digest([0, 0]),
        "a sum that wraps"
    );
}

/// A record's array of one element is taken back when the reader finds it isn't several, and the
/// count must lose what it added for the elements, so it agrees with the fields the record keeps.
#[test]
fn count_takes_back_what_a_rolled_back_array_added() {
    use grippo::format::ndjson::Ndjson;
    use grippo::parse::{Fields, Parser};

    let records: [&[u8]; 4] = [
        br#"{"a":["one"],"b":"two"}"#,
        br#"{"a":[{"x":"1","y":"22"}],"b":"two"}"#,
        br#"{"a":["one","two"],"b":"three"}"#,
        br#"{"a":{"b":["four"]},"c":[[5]]}"#,
    ];
    let ndjson = Ndjson::new();
    for record in records {
        let mut fields = Fields::new();
        ndjson.parse(record, &mut fields).unwrap();
        let kept: u64 = fields
            .iter()
            .map(|(_, value)| value.bytes.len() as u64)
            .sum();
        let mut count = sinks::Count::default();
        ndjson.parse(record, &mut count).unwrap();
        assert_eq!(count.0, kept, "{}", String::from_utf8_lossy(record));
    }
}

#[test]
fn a_repeated_id_is_found() {
    assert_eq!(table::repeated(&["W1/a", "W1/b", "W1/a"]), Some("W1/a"));
    assert_eq!(table::repeated(&["W1/a", "W2/a"]), None);
}

#[test]
fn a_missing_stale_or_different_count_stops_the_check() {
    let message = |edit: &dyn Fn(&mut Vec<(String, usize)>)| -> String {
        let mut arms = table::counts(&table::workloads());
        edit(&mut arms);
        let stopped = std::panic::catch_unwind(|| sizes::check(&arms)).expect_err("a bad table");
        stopped
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    };
    let dropped = message(&|arms| arms.retain(|(id, _)| id != "W2/grok"));
    assert!(
        dropped.contains("W2/grok has an iteration count but names no arm"),
        "{dropped}"
    );
    let extra = message(&|arms| arms.push(("W9/extra".into(), 5)));
    assert!(extra.contains("W9/extra has no iteration count"), "{extra}");
    let moved = message(&|arms| {
        if let Some((_, n)) = arms.iter_mut().find(|(id, _)| id == "W2/grok") {
            *n += 1;
        }
    });
    assert!(moved.contains("W2/grok counts"), "{moved}");
}
