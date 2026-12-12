// Project:   grippo
// File:      crates/grippo/tests/scrub_clean_allocs.rs
// Purpose:   A clean log-line scrub allocates nothing once its scratch is warm
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A scrub over a value or line with nothing to find allocates nothing once
//! the scratch is warm, read through a counting allocator.

#![allow(unsafe_code, reason = "a counting global allocator over System")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use grippo::scrub::{JsonBytes, Scrubber, TextBytes};
use grippo_testkit::corpus;

thread_local! {
    static CALLS: Cell<usize> = const { Cell::new(0) };
}

/// [`System`], counting the calls each thread makes to it.
struct Counting;

fn count() {
    let _ = CALLS.try_with(|n| n.set(n.get() + 1));
}

// SAFETY: every call goes to `System` unchanged, and counting allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's contract for `alloc` is passed on as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System`, as every allocation here does.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: the caller's contract for `realloc` is passed on as it came.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Allocator calls `f` makes.
fn calls(f: impl FnOnce()) -> usize {
    let before = CALLS.with(Cell::get);
    f();
    CALLS.with(Cell::get) - before
}

const FIELDS: [(&str, &str); 6] = [
    ("ts", "2026-12-01T10:00:00.123Z"),
    ("level", "INFO"),
    ("target", "dfe_receiver::sink"),
    ("rows", "4096"),
    ("bytes", "1048576"),
    ("message", "flushed batch to the sink ok"),
];

/// A service log line with a nested key path, which the secret layer reads
/// joined as `fields_message`.
const LINE: &str = r#"{"timestamp":"2026-12-01T10:00:00.123Z","level":"INFO","target":"dfe_receiver::sink","fields":{"rows":4096,"bytes":1048576,"message":"flushed batch to the sink ok"},"service":"dfe-receiver","host":"node-7"}"#;

#[test]
fn clean_scrubs_allocate_nothing_once_warm() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (name, value) in FIELDS {
        let mut field = || {
            assert!(
                s.scrub_field_with(&[name], value.as_bytes(), &mut scratch, &mut report)
                    .is_none()
            );
        };
        (0..3).for_each(|_| field());
        assert_eq!(calls(field), 0, "scrub_field_with {name}");
    }
    let mut text = TextBytes(b"flushed batch to the sink ok rows=4096".to_vec());
    for _ in 0..3 {
        assert!(!s.scrub_in_place_with(&mut text, &mut scratch, &mut report));
    }
    let n = calls(|| assert!(!s.scrub_in_place_with(&mut text, &mut scratch, &mut report)));
    assert_eq!(n, 0, "scrub_in_place_with TextBytes");
    let mut line = JsonBytes(LINE.as_bytes().to_vec());
    for _ in 0..3 {
        assert!(!s.scrub_in_place_with(&mut line, &mut scratch, &mut report));
    }
    let n = calls(|| assert!(!s.scrub_in_place_with(&mut line, &mut scratch, &mut report)));
    assert_eq!(n, 0, "scrub_in_place_with JsonBytes");
    for _ in 0..3 {
        s.with_buffers(|sc, r| assert!(!s.scrub_in_place_with(&mut line, sc, r)));
    }
    let n = calls(|| s.with_buffers(|sc, r| assert!(!s.scrub_in_place_with(&mut line, sc, r))));
    assert_eq!(n, 0, "with_buffers + scrub_in_place_with JsonBytes");
}

/// Shipper log lines with nested objects: each line the scrub leaves as it is
/// allocates nothing on its second pass, unless it holds an escaped string,
/// which the reader decodes into a new String, at up to four allocator calls a
/// decode, where it checks the string and again where it reads it.
#[test]
fn clean_shipper_lines_allocate_nothing_once_warm() {
    let s = Scrubber::bundled().unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let mut clean = 0;
    for file in [
        "filebeat-run1-default.ndjson",
        "filebeat-run2-multiline-fields.ndjson",
    ] {
        let log = corpus::file_bytes("lab-beats", file);
        for (at, bytes) in corpus::lines(&log).take(200) {
            let mut line = JsonBytes(bytes.to_vec());
            if s.scrub_in_place_with(&mut line, &mut scratch, &mut report) {
                continue;
            }
            let escapes = memchr::memchr_iter(b'\\', bytes).count();
            let n = calls(|| assert!(!s.scrub_in_place_with(&mut line, &mut scratch, &mut report)));
            if escapes == 0 {
                clean += 1;
                assert_eq!(n, 0, "{file} line {at}");
            } else {
                assert!(
                    n <= 8 * escapes,
                    "{file} line {at}: {n} for {escapes} escapes"
                );
            }
        }
    }
    assert!(clean > 0, "no clean line without an escape read");
}
