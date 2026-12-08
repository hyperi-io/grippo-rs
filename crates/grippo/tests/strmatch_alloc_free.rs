// Project:   grippo
// File:      crates/grippo/tests/strmatch_alloc_free.rs
// Purpose:   Bytes find_iter and split allocate, read through a counting allocator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `find_iter` and `split` find each match as the iterator is advanced. They
//! allocate nothing on any tier but backtracking, except a regex search cache
//! for each Regex-tier iterator part way through beside another, and the first
//! span read on a thread whose searches only counted.

#![allow(unsafe_code, reason = "a counting global allocator over System")]
#![allow(
    clippy::unwrap_used,
    reason = "a pattern that fails to build is a test bug"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use grippo::strmatch::{StrMatcher, Tier};
use grippo_testkit::corpus;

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

/// The bytes `run` allocates on this thread.
fn allocated(run: impl FnOnce()) -> usize {
    let before = ALLOCATED.with(Cell::get);
    run();
    ALLOCATED.with(Cell::get) - before
}

#[test]
fn find_iter_and_split_allocate_nothing_on_real_lines() {
    // (pattern, tier)
    let rows: &[(&str, Tier)] = &[
        ("[ =]", Tier::Byte),
        ("=", Tier::Byte),
        ("srcip=", Tier::Literal),
        ("^Jan ", Tier::Literal),
        ("action=|sshd|GET ", Tier::LiteralSet),
        (r"\d+", Tier::Regex),
        ("a*", Tier::Regex),
    ];
    let files: Vec<Vec<u8>> = [
        ("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
        ("logtriage", "samples/cisco-asa/benign/cisco_asa_normal.log"),
        ("own-syslog", "3164/sshd.log"),
        ("own-syslog", "3164/postfix.log"),
        ("own-nginx", "access.log"),
    ]
    .iter()
    .map(|(source, path)| corpus::file_bytes(source, path))
    .collect();
    let lines: Vec<&[u8]> = files
        .iter()
        .flat_map(|f| corpus::lines(f).map(|(_, l)| l).take(40))
        .filter(|l| std::str::from_utf8(l).is_ok())
        .collect();
    assert!(lines.len() >= 50, "{} lines", lines.len());
    let mut matched = 0_usize;
    for (pattern, tier) in rows {
        let m = StrMatcher::new(pattern).unwrap();
        assert_eq!(m.tier(), *tier, "{pattern}");
        for line in &lines {
            let text = std::str::from_utf8(line).unwrap();
            // The regex engine's first search on a thread fills its cache. A
            // count reads only match ends, so the loop reads each span too.
            for _ in m.find_iter(line) {}
            let used = allocated(|| {
                matched += m.find_iter(line).count();
                let _ = m.split(line).count();
                let _ = m.splitn(line, 3).count();
                let _ = m.find_iter_str(text).count();
                let _ = m.split_str(text).count();
                let _ = m.splitn_str(text, 2).count();
            });
            assert_eq!(used, 0, "{pattern} on {text:?}");
        }
    }
    assert!(matched >= 1000, "{matched} matches");
}

/// A count reads only match ends, so the first span read after a count-only
/// warm-up fills the rest of the regex's cache, and the next allocates nothing.
#[test]
fn a_span_read_after_a_count_warm_up_allocates_once() {
    let log = corpus::file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
    let lines: Vec<&[u8]> = corpus::lines(&log).map(|(_, l)| l).take(40).collect();
    // (pattern, never empty): the run path, then the empty-match rule's path.
    for (pattern, non_empty) in [(r"\d+", true), (r"\d*", false)] {
        let m = StrMatcher::new(pattern).unwrap();
        assert_eq!(
            (m.tier(), m.never_empty()),
            (Tier::Regex, non_empty),
            "{pattern}"
        );
        let count = |m: &StrMatcher| lines.iter().map(|l| m.find_iter(l).count()).sum::<usize>();
        let spans = |m: &StrMatcher| {
            for line in &lines {
                for _ in m.find_iter(line) {}
                for _ in m.split(line) {}
            }
        };
        let found = count(&m);
        let counted = allocated(|| assert_eq!(count(&m), found));
        let first = allocated(|| spans(&m));
        let second = allocated(|| spans(&m));
        assert_eq!(counted, 0, "{pattern}");
        assert!(first > 0, "{pattern}: a count warmed the whole cache");
        assert_eq!(second, 0, "{pattern}");
    }
}

/// A split that needs no search takes no regex cache, and one that has given
/// its last piece gives its cache back, so they can stay alive beside a
/// search without it taking a second cache from the regex's pool.
#[test]
fn finished_and_searchless_splits_hold_no_regex_cache() {
    let log = corpus::file_bytes("own-syslog", "3164/sshd.log");
    let (_, line) = corpus::lines(&log).next().unwrap();
    let m = StrMatcher::new(r"\d+").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    // The regex's first search on this thread makes the cache it keeps, and
    // reading each span fills the part a count of match ends leaves out.
    for _ in m.find_iter(line) {}
    let used = allocated(|| {
        let mut finished = m.splitn(line, 2);
        assert_eq!(finished.by_ref().count(), 2);
        let mut none = m.splitn(line, 0);
        let mut whole = m.splitn(line, 1);
        let found = m.find_iter(line).count();
        assert!(found > 1, "{found} matches");
        assert_eq!(none.next(), None);
        assert_eq!(whole.next(), Some(line));
        assert_eq!(finished.next(), None);
    });
    assert_eq!(used, 0);
}

/// A Regex-tier iterator takes a cache from the matcher's pool at its first
/// `next`, never when made, and gives it back when it drops, so a second
/// round of iterators part way through at once takes the first round's. This
/// thread searched first, so one takes its owner cache and the other a slot,
/// which a 1-core host has too.
#[test]
fn regex_iterators_take_a_cache_only_once_advanced() {
    let log = corpus::file_bytes("own-syslog", "3164/sshd.log");
    let (_, line) = corpus::lines(&log).next().unwrap();
    let m = StrMatcher::new(r"\d+").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    let _ = m.find_iter(line).count();
    let idle = allocated(|| {
        let finds = [m.find_iter(line), m.find_iter(line), m.find_iter(line)];
        let splits = [m.split(line), m.split(line), m.split(line)];
        drop((finds, splits));
    });
    assert_eq!(idle, 0, "iterators never advanced");
    let part_way = || {
        let mut find = m.find_iter(line);
        let mut split = m.split(line);
        assert!(find.next().is_some());
        assert!(split.next().is_some());
    };
    let first = allocated(part_way);
    assert!(
        first > 0,
        "two iterators part way through at once hold two caches"
    );
    assert_eq!(
        allocated(part_way),
        0,
        "the second round takes the first's caches"
    );
}
