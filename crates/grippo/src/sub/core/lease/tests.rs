// Project:   grippo
// File:      crates/grippo/src/sub/core/lease/tests.rs
// Purpose:   A lent buffer comes back empty, never grows past its cap, and never panics
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use super::*;

thread_local! {
    static BYTES: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

fn bytes() -> Lease<Vec<u8>> {
    Lease::take(&BYTES)
}

#[test]
fn a_buffer_comes_back_empty_with_its_room() {
    {
        let mut first = bytes();
        first.extend_from_slice(&[7; 40]);
    }
    let again = bytes();
    assert_eq!(again.len(), 0);
    assert!(again.capacity() >= 40);
}

#[test]
fn a_second_lease_while_one_is_out_is_its_own() {
    let mut outer = bytes();
    outer.extend_from_slice(&[1; 8]);
    let mut inner = bytes();
    assert!(inner.is_empty());
    inner.push(9);
    assert_eq!((outer.len(), inner.len()), (8, 1));
    drop(inner);
    assert_eq!(outer[0], 1);
}

#[test]
fn the_larger_of_two_buffers_is_the_one_kept() {
    let mut outer = bytes();
    outer.reserve(100);
    let mut inner = bytes();
    inner.reserve(5_000);
    let room = inner.capacity();
    drop(inner);
    drop(outer);
    assert_eq!(bytes().capacity(), room);
}

#[test]
fn an_oversized_buffer_is_not_kept() {
    {
        let mut big = bytes();
        big.reserve(KEEP_BYTES + 1);
    }
    assert!(bytes().capacity() <= KEEP_BYTES);
}

#[test]
fn a_lease_dropped_on_an_ending_thread_does_not_panic() {
    struct Late;
    impl Drop for Late {
        fn drop(&mut self) {
            drop(bytes());
        }
    }
    thread_local! {
        static LATE: Late = const { Late };
    }
    std::thread::spawn(|| {
        drop(bytes());
        LATE.with(|_| {});
    })
    .join()
    .unwrap();
}
