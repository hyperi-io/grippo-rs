// Project:   grippo
// File:      fuzz/fuzz_targets/xml_paths.rs
// Purpose:   Fuzz XML path parsing and reading every path from a document
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The input up to its first newline is XML paths, one a space, and the rest
//! a document. Parsing a path and reading the set must not panic. Run
//! `cargo +nightly fuzz run xml_paths`.

#![no_main]

use grippo::xml::{Paths, Slots, XmlPath};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let (head, xml) = (&data[..at], data.get(at + 1..).unwrap_or_default());
    let head = String::from_utf8_lossy(head);
    let paths: Vec<XmlPath> = head
        .split(' ')
        .filter_map(|p| XmlPath::parse(p).ok())
        .collect();
    let set = Paths::new(paths);
    let mut slots = Slots::default();
    for slot in set.read_with(xml, &mut slots).iter() {
        let _ = slot.found().map(|raw| raw.to_str());
    }
});
