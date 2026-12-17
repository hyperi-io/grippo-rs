// Project:   grippo
// File:      crates/grippo/tests/xml_retained.rs
// Purpose:   Bytes an XML stream holds after a large record, read through a counting allocator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A stream keeps one record's buffers for the next. After a large record
//! it keeps room for an ordinary one only, so a single hostile record can't
//! pin its size for the rest of the stream.

#![cfg(feature = "xml")]
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::fmt::Write as _;
use std::sync::Arc;

use grippo::xml::{RecordSpec, XmlConfig, XmlRecords};
use grippo_testkit::alloc::{self, Counting, live};

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn a_large_record_leaves_room_for_an_ordinary_one_only() {
    let mut cfg = XmlConfig::default();
    cfg.record = RecordSpec::try_from("/r/a".to_owned()).unwrap();
    let mut huge = String::from("<r><a>");
    for i in 0..20_000 {
        write!(huge, r#"<b{} k="v">text {i}</b{}>"#, i % 40, i % 40).unwrap();
    }
    huge.push_str("</a>");
    let small = "<a><b>x</b><c y=\"1\">z</c></a>".repeat(50) + "</r>";

    let mut reader = XmlRecords::new(Arc::new(cfg));
    let before = live();
    let mut out = Vec::new();
    let ((), peak) = alloc::peak_of(|| reader.feed(huge.as_bytes(), &mut out).unwrap());
    assert_eq!(out.len(), 1);
    out.clear();
    reader.feed(small.as_bytes(), &mut out).unwrap();
    reader.finish(&mut out).unwrap();
    assert_eq!(out.len(), 50);
    drop(out);
    let held = live() - before;
    assert!(peak > 2 << 20, "the large record took {peak} bytes");
    assert!(
        held < 1 << 20,
        "{held} bytes held after the large record, {peak} at its peak"
    );
}
