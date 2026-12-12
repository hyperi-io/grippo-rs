// Project:   grippo
// File:      crates/grippo/tests/scrub_alloc_bound.rs
// Purpose:   Bytes a fields scrub allocates, read through a counting allocator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A scrub of fields allocates in proportion to the names it reads, however
//! deep they nest.

#![allow(unsafe_code, reason = "a counting global allocator over System")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use grippo::parse::{FieldSink, FieldValue, Fields, Hint};
use grippo::scrub::{FindKind, RuleConfig, Scrubber};

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

/// [`System`], counting the bytes each thread asks it for.
struct Counting;

fn count(bytes: usize) {
    let _ = ALLOCATED.try_with(|n| n.set(n.get() + bytes));
}

// SAFETY: every call goes to `System` unchanged, and counting allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract for `alloc` is passed on as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System`, as every allocation here does.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: the caller's contract for `realloc` is passed on as it came.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// A name nested past the limit that a rename would change fails the fields
/// closed, allocating a bounded multiple of its length, where comparing
/// every prefix of it takes the square.
#[test]
fn an_over_deep_name_to_rename_allocates_in_proportion_to_it() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let deep = format!(r#"["alice@example.com"]{}"#, ".a".repeat(20_000));
    let mut fields = Fields::new();
    fields.field(&deep, FieldValue::borrowed(b"1", Hint::Text));
    let before = ALLOCATED.with(Cell::get);
    assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    let used = ALLOCATED.with(Cell::get) - before;
    assert!(report.count("credential-field", FindKind::Malformed) > 0);
    assert!(
        used < 200 * deep.len(),
        "{used} bytes for a {} byte name",
        deep.len()
    );
}

/// A clean record's second scrub in one scratch builds no plan of its own:
/// what it allocates is the grouping of its names the walk makes.
#[test]
fn a_clean_fields_scrub_keeps_its_plan_in_the_scratch() {
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut fields = Fields::new();
    for (name, value) in [
        ("ts", "2026-12-01T10:00:00.123Z"),
        ("level", "INFO"),
        ("target", "dfe_receiver::sink"),
        ("rows", "4096"),
        ("bytes", "1048576"),
        ("msg", "flushed batch to the sink ok"),
    ] {
        fields.field(name, FieldValue::borrowed(value.as_bytes(), Hint::Text));
    }
    assert!(!s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    let before = ALLOCATED.with(Cell::get);
    assert!(!s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    let used = ALLOCATED.with(Cell::get) - before;
    assert!(used < 1000, "{used} bytes for six clean fields");
}
