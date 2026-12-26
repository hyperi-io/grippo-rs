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

#[test]
fn a_recycled_buffer_is_empty_on_the_same_allocation() {
    let text = String::from("lent");
    let mut lent: Vec<&str> = Vec::with_capacity(100);
    lent.extend([text.as_str(), "b"]);
    let (at, room) = (lent.as_ptr().addr(), lent.capacity());
    let kept: Vec<&'static str> = recycle(lent);
    drop(text);
    assert_eq!(kept, [] as [&str; 0]);
    assert_eq!((kept.as_ptr().addr(), kept.capacity()), (at, room));
}

/// A write as wide as the last keeps its room, and a narrow one after a wide
/// one gives it back down to the ceiling. Each row: the writes' lengths, then
/// whether the last kept the room the first grew.
#[test]
fn a_settled_buffer_keeps_room_for_wide_writes_only() {
    for (writes, kept) in [
        (&[4096, 4096, 4096][..], true),
        (&[4096, 1100][..], true),
        (&[4096, 10][..], false),
        (&[20_000, 0][..], false),
        (&[10, 10][..], true),
    ] {
        let mut buf: Vec<u32> = Vec::new();
        let mut room = 0;
        for (i, &n) in writes.iter().enumerate() {
            buf.extend(0..n);
            if i == 0 {
                room = buf.capacity();
            }
            settle(&mut buf, 2048);
            assert_eq!(buf.len(), 0);
        }
        assert_eq!(buf.capacity() == room, kept, "{writes:?}");
        if !kept {
            assert!(buf.capacity() <= 2048, "{writes:?}: {}", buf.capacity());
        }
    }
}
