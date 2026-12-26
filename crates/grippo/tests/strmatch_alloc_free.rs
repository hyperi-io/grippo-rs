// Project:   grippo
// File:      crates/grippo/tests/strmatch_alloc_free.rs
// Purpose:   Bytes find_iter and split allocate, read through a counting allocator
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `find_iter` and `split` find each match as the iterator is advanced. They
//! allocate nothing on any tier but backtracking, except a regex search cache
//! for each Regex-tier iterator alive beside another, and the first
//! span read on a thread whose searches only counted.

#![allow(
    clippy::unwrap_used,
    reason = "a pattern that fails to build is a test bug"
)]

use std::fmt::Write;

use grippo::strmatch::{ReplaceSyntax, StrMatcher, StrMatcherSet, Tier};
use grippo_testkit::alloc::{self, Counting};
use grippo_testkit::corpus;

#[global_allocator]
static COUNTING: Counting = Counting;

/// The bytes `run` allocates on this thread.
fn allocated(run: impl FnOnce()) -> usize {
    alloc::requested_by(run).1
}

#[test]
fn find_iter_and_split_allocate_nothing_on_log_lines() {
    // (pattern, tier)
    let rows: &[(&str, Tier)] = &[
        ("[ =]", Tier::Byte),
        ("=", Tier::Byte),
        ("srcip=", Tier::Literal),
        ("^Jan ", Tier::Literal),
        ("action=|sshd|GET ", Tier::LiteralSet),
        (r"\d+", Tier::Regex),
        (r"\d+(?:\.\d+)?", Tier::Regex),
        ("a*", Tier::Regex),
        // Its NFA is past the dense state limit, so it upgrades to the lazy DFA.
        (r"\p{L}+(?:-\p{L}+)?", Tier::Regex),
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
        // A matcher's upgrade, bought once its searches pay for it, may
        // allocate in one line's searches.
        let mut bought = false;
        for line in &lines {
            let text = std::str::from_utf8(line).unwrap();
            // The regex engine's first search on a thread fills its cache. A
            // count reads only match ends, so the loop reads each span too.
            for _ in m.find_iter(line) {}
            let mut search = || {
                allocated(|| {
                    matched += m.find_iter(line).count();
                    let _ = m.split(line).count();
                    let _ = m.splitn(line, 3).count();
                    let _ = m.find_iter_str(text).count();
                    let _ = m.split_str(text).count();
                    let _ = m.splitn_str(text, 2).count();
                })
            };
            let mut used = search();
            if used > 0 && !bought {
                bought = true;
                for _ in m.find_iter(line) {}
                used = search();
            }
            assert_eq!(used, 0, "{pattern} on {text:?}");
        }
    }
    assert!(matched >= 1000, "{matched} matches");
}

/// A replacement that names a group makes the groups' slots once it has a match.
#[test]
fn a_replacement_that_matches_nothing_allocates_nothing() {
    // (pattern, backtracks)
    let rows: &[(&str, bool)] = &[
        ("(xyzzy)=", false),
        #[cfg(feature = "backtracking")]
        (r"(?<=q)(xyzzy)", true),
    ];
    for &(pattern, backtracks) in rows {
        let builder = StrMatcher::builder();
        #[cfg(feature = "backtracking")]
        let builder = builder.backtracking(true);
        let m = builder.build(pattern).unwrap();
        assert_eq!(m.tier() == Tier::Backtracking, backtracks, "{pattern}");
        let rep = m.replacement("<$1>", ReplaceSyntax::Rust);
        let hay = b"sshd[42]: ann logged in";
        assert_eq!(&*m.replace_all(hay, &rep), hay);
        let used = allocated(|| assert_eq!(&*m.replace_all(hay, &rep), hay));
        assert_eq!(used, 0, "{pattern}");
    }
}

/// A set of many regexes holds a bounded cache a thread, however much text that
/// makes new states it reads.
#[test]
fn a_set_holds_a_bounded_cache_a_thread() {
    const THREADS: usize = 4;
    let patterns: Vec<String> = (0..200).map(|i| format!("k{i}=.*v{i}!")).collect();
    let set = StrMatcherSet::new(&patterns).unwrap();
    let held = |thread: usize| {
        let before = alloc::live();
        let mut seed = thread;
        for _ in 0..1000 {
            let mut line = String::from("k0= v0! ");
            for _ in 0..40 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                write!(line, "k{}=x ", (seed >> 33) % 200).unwrap();
            }
            assert!(set.is_match(line.as_bytes()));
            assert!(set.find_iter(&line.as_bytes()[8..]).next().is_none());
            assert_eq!(set.find_iter(line.as_bytes()).count(), 1);
        }
        alloc::live() - before
    };
    let total: isize = std::thread::scope(|scope| {
        let threads: [_; THREADS] = std::array::from_fn(|t| scope.spawn(move || held(t)));
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    // Three lazy DFAs of 2 MB, whose vectors may be twice what they hold.
    let most = (THREADS * 3 * 2 * (2 << 20)).cast_signed();
    assert!(total < most, "{total} bytes held, {most} allowed");
}

/// `grippo::regex` finds up to three matches with no allocation when the text
/// ends at the last.
#[cfg(feature = "regex")]
#[test]
fn a_short_text_costs_the_drop_in_no_allocation() {
    for (pattern, hays) in [
        (",", ["", "a", "a,b", "a,b,c", "a,b,c,"]),
        (
            "error|warn",
            ["", "ok", "warn", "error warn ok", "error warn error ok"],
        ),
    ] {
        let re = grippo::regex::Regex::new(pattern).unwrap();
        assert_ne!(re.tier(), Tier::Regex, "{pattern}");
        for hay in hays {
            let used = allocated(|| {
                let _ = re.find_iter(hay).count();
                for _ in re.find_iter(hay) {}
                for _ in re.split(hay) {}
            });
            assert_eq!(used, 0, "{pattern} on {hay:?}");
        }
    }
}

/// A clone of a `grippo::regex` pattern makes a search cache of its own, so
/// clones on many threads never wait on one.
#[cfg(feature = "regex")]
#[test]
fn a_drop_in_clone_has_its_own_cache() {
    type Search = fn(&grippo::regex::Regex) -> Option<usize>;
    const HAY: &str = "error caf\u{e9}";
    let rows: [(&str, Search); 3] = [
        (r"\w+$", |re| re.find(HAY).map(|m| m.end())),
        ("error|warn", |re| re.shortest_match(HAY)),
        ("(error|warn) ", |re| re.captures(HAY).map(|c| c[0].len())),
    ];
    for (pattern, search) in rows {
        let re = grippo::regex::Regex::new(pattern).unwrap();
        assert_ne!(re.tier(), Tier::Regex, "{pattern}");
        assert!(search(&re).is_some(), "{pattern}");
        let warm = allocated(|| assert!(search(&re).is_some()));
        let own = re.clone();
        let first = allocated(|| assert!(search(&own).is_some()));
        let second = allocated(|| assert!(search(&own).is_some()));
        let still_warm = allocated(|| assert!(search(&re).is_some()));
        assert!(
            first > warm,
            "{pattern}: {first} bytes, {warm} on the original"
        );
        assert_eq!([second, still_warm], [warm; 2], "{pattern}");
    }
}

/// On the rung above the floor a count reads only match ends, so the first
/// span read after a count-only warm-up fills the rest of the regex's cache,
/// and the next allocates nothing.
#[test]
fn a_span_read_after_a_count_warm_up_allocates_once() {
    let log = corpus::file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
    let lines: Vec<&[u8]> = corpus::lines(&log).map(|(_, l)| l).take(40).collect();
    // (pattern, never empty): the run path, then the empty-match rule's path.
    for (pattern, non_empty) in [(r"\d+(?:\.\d+)?", true), (r"\d*", false)] {
        let m = StrMatcher::new(pattern).unwrap();
        assert_eq!(
            (m.tier(), m.never_empty()),
            (Tier::Regex, non_empty),
            "{pattern}"
        );
        // A search of 64 KiB pays for the rung above the floor a regex starts on.
        let _ = m.find(&vec![b'x'; 64 << 10]);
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
    let m = StrMatcher::new(r"\d+(?:\.\d+)?").unwrap();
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

/// A Regex-tier iterator holds one cache from the matcher's pool from when it
/// is made until it drops, so a second round of iterators alive at once takes
/// the first round's. This thread searched first, so one takes its owner cache
/// and the other a slot, which a 1-core host has too.
#[test]
fn regex_iterators_hold_a_cache_from_when_made() {
    let log = corpus::file_bytes("own-syslog", "3164/sshd.log");
    let (_, line) = corpus::lines(&log).next().unwrap();
    let m = StrMatcher::new(r"\d+(?:\.\d+)?").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    let _ = m.find_iter(line).count();
    let made = || {
        let find = m.find_iter(line);
        let split = m.split(line);
        drop((find, split));
    };
    let first = allocated(made);
    assert!(first > 0, "two iterators alive at once hold two caches");
    assert_eq!(
        allocated(made),
        0,
        "the second round takes the first's caches"
    );
}
