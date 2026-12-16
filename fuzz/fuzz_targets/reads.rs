// Project:   grippo
// File:      fuzz/fuzz_targets/reads.rs
// Purpose:   Fuzz the JSON readers: Paths, KeyIndex and Record over JSON and XML
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The input up to its first newline is field paths, one a space, and the
//! rest a record. Every read must not panic: each gives a value or an error.
//! Run `cargo +nightly fuzz run reads`.

#![no_main]

use grippo::json::{KeyIndex, Path, Paths, Slots};
use grippo::record::{Json, Walk, Xml};
use libfuzzer_sys::fuzz_target;

/// Every value `record` holds at `keys`, and every value it walks to.
fn read<'a, R: Walk<'a>>(record: R, keys: &[Vec<String>]) {
    for path in keys {
        if let Ok(at) = record.find(path) {
            let _ = record.kind(at);
            let _ = record.value(at);
        }
    }
    let _ = record.walk(|node| {
        let _ = record.value(node.at);
    });
}

fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let (head, json) = (&data[..at], data.get(at + 1..).unwrap_or_default());
    let head = String::from_utf8_lossy(head);
    let paths: Vec<Path> = head
        .split(' ')
        .filter_map(|p| Path::parse(p).ok())
        .collect();
    let keys: Vec<Vec<String>> = head
        .split(' ')
        .map(|p| p.split('.').map(str::to_owned).collect())
        .collect();
    let set = Paths::new(paths);
    let mut slots = Slots::default();
    for slot in set.read_with(json, &mut slots).iter() {
        let _ = slot.found().map(|raw| raw.to_str());
    }
    let mut index = KeyIndex::new();
    if let Ok(members) = index.read(json) {
        for member in members.iter() {
            let _ = member.name();
            let _ = member.value();
        }
    }
    read(Json::new(json), &keys);
    read(Xml::new(json), &keys);
});
