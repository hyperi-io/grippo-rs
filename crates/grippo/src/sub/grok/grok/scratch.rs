// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/scratch.rs
// Purpose:   A thread's own buffers for a grok parse, lent for one call
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One steps buffer, one capture-slot buffer and one group-start buffer a
//! thread, shared by every `Grok`. A pool inside each parser would make every
//! thread but its first user take a lock for each record. These hold offsets
//! only, nothing of a parser.

use std::cell::Cell;
use std::ops::Range;

use crate::sub::core::lease::Lease;
use regex_automata::util::primitives::NonMaxUsize;

thread_local! {
    static STEPS: Cell<Vec<(usize, Range<usize>)>> = const { Cell::new(Vec::new()) };
    static SLOTS: Cell<Vec<Option<NonMaxUsize>>> = const { Cell::new(Vec::new()) };
    static OPENS: Cell<Vec<usize>> = const { Cell::new(Vec::new()) };
}

/// The thread's steps buffer, empty.
pub(super) fn steps() -> Lease<Vec<(usize, Range<usize>)>> {
    Lease::take(&STEPS)
}

/// The thread's slot buffer, as `len` empty slots.
pub(super) fn slots(len: usize) -> Lease<Vec<Option<NonMaxUsize>>> {
    let mut lease = Lease::take(&SLOTS);
    lease.resize(len, None);
    lease
}

/// The thread's buffer of group-start offsets, as `len` zeros.
pub(super) fn opens(len: usize) -> Lease<Vec<usize>> {
    let mut lease = Lease::take(&OPENS);
    lease.resize(len, 0);
    lease
}

#[cfg(test)]
mod tests {
    use crate::sub::core::lease::KEEP_BYTES;

    use super::*;

    #[test]
    fn a_buffer_comes_back_empty_with_its_allocation() {
        {
            let mut first = steps();
            first.extend((0..40).map(|i| (i, i..i + 1)));
        }
        let again = steps();
        assert_eq!(again.len(), 0);
        assert!(again.capacity() >= 40);
    }

    #[test]
    fn a_second_lease_while_one_is_out_is_its_own() {
        let mut outer = slots(8);
        let inner = slots(4);
        assert_eq!((outer.len(), inner.len()), (8, 4));
        outer[0] = NonMaxUsize::new(7);
        assert!(inner.iter().all(Option::is_none));
        drop(inner);
        assert_eq!(outer[0], NonMaxUsize::new(7));
    }

    #[test]
    fn an_oversized_buffer_is_not_kept() {
        {
            let mut big = slots(0);
            big.reserve(KEEP_BYTES);
        }
        assert!(slots(0).capacity() * size_of::<Option<NonMaxUsize>>() <= KEEP_BYTES);
    }

    #[test]
    fn a_lease_dropped_on_an_ending_thread_does_not_panic() {
        struct Late;
        impl Drop for Late {
            fn drop(&mut self) {
                drop(steps());
                drop(slots(3));
            }
        }
        thread_local! {
            static LATE: Late = const { Late };
        }
        std::thread::spawn(|| {
            drop(steps());
            LATE.with(|_| {});
        })
        .join()
        .unwrap();
    }
}
