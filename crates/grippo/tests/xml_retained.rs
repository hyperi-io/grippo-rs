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
#![allow(unsafe_code, reason = "a counting global allocator over System")]
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt::Write as _;
use std::sync::Arc;

use grippo::xml::{RecordSpec, XmlConfig, XmlRecords};

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

/// [`System`], counting the bytes each thread holds.
struct Counting;

fn count(bytes: isize) {
    let _ = LIVE.try_with(|n| {
        n.set(n.get() + bytes);
        let _ = PEAK.try_with(|p| p.set(p.get().max(n.get())));
    });
}

#[allow(
    clippy::cast_possible_wrap,
    reason = "an allocation is under isize::MAX"
)]
const fn signed(n: usize) -> isize {
    n as isize
}

// SAFETY: every call goes to `System` unchanged, and counting allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(signed(layout.size()));
        // SAFETY: the caller's contract for `alloc` is passed on as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-signed(layout.size()));
        // SAFETY: `ptr` came from `System`, as every allocation here does.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(signed(new_size) - signed(layout.size()));
        // SAFETY: the caller's contract for `realloc` is passed on as it came.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

fn live() -> isize {
    LIVE.with(Cell::get)
}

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
    PEAK.with(|p| p.set(before));
    let mut out = Vec::new();
    reader.feed(huge.as_bytes(), &mut out).unwrap();
    assert_eq!(out.len(), 1);
    let peak = PEAK.with(Cell::get) - before;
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
