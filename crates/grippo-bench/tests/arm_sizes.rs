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
fn a_swap_an_offset_a_short_pass_or_a_zero_changes_the_digest() {
    let cases: [(&str, &[u64], &[u64]); 5] = [
        ("a swap", &[10, 30, 20], &[10, 20, 30]),
        ("an offset", &[11, 19, 30], &[10, 20, 30]),
        ("a record short", &[10, 20], &[10, 20, 30]),
        ("a record of zero", &[0], &[0, 0]),
        ("a sum that wraps", &[u64::MAX, 1], &[0, 0]),
    ];
    for (name, one, other) in cases {
        let [one, other] = [one, other].map(|pass| sizes::digest(pass.iter().copied()));
        assert_ne!(one, other, "{name}");
    }
}

#[test]
fn the_shown_hash_moves_with_a_value_and_with_where_one_ends() {
    let shown = |items: &[&str]| {
        let mut out = sizes::Shown::default();
        for item in items {
            out.text(item);
        }
        out.0
    };
    for other in [["ab", "d"], ["a", "bc"], ["c", "ab"], ["zz", "c"]] {
        assert_ne!(shown(&["ab", "c"]), shown(&other), "{other:?}");
    }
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
