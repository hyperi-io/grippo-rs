// Project:   grippo
// File:      crates/grippo/tests/grok_lowering_budget.rs
// Purpose:   A pattern past the size limit is refused before lowering builds its steps
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A pattern of many small definitions is past the expansion's size limit.
//! Lowering takes that limit too, so the memory a build allocates stops growing
//! once the limit is reached, however many references follow.

#![allow(
    unsafe_code,
    reason = "a counting allocator wraps the system one to read what a build allocates"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use grippo::grok::{Grok, GrokBuildError, GrokError, Library};

struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is the system allocator's, with the same layout.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's layout, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `alloc` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Bytes allocated while a build of `refs` references to one 450-byte
/// definition is refused.
fn allocated_by(refs: usize) -> usize {
    let mut library = Library::empty();
    library.add("SMALL", "(?:ab|cd|ef|gh)".repeat(30));
    let pattern = format!("^{}", "%{SMALL}".repeat(refs));
    let before = ALLOCATED.load(Ordering::Relaxed);
    let built = Grok::builder("lowering:budget")
        .pattern(pattern)
        .library(library)
        .build();
    let after = ALLOCATED.load(Ordering::Relaxed);
    assert!(
        matches!(
            built,
            Err(GrokBuildError::Expand {
                source: GrokError::TooLarge(_),
                ..
            })
        ),
        "{refs} references: {:?}",
        built.err()
    );
    after - before
}

#[test]
fn a_build_past_the_size_limit_allocates_no_more_for_more_references() {
    let (half, full) = (allocated_by(4096), allocated_by(8192));
    // Twice the references lower to twice the steps without a budget.
    assert!(
        full * 10 < half * 13,
        "4,096 references allocated {half} bytes and 8,192 allocated {full}"
    );
}
