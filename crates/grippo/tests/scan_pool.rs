// Project:   grippo
// File:      crates/grippo/tests/scan_pool.rs
// Purpose:   A plan's parse takes its scan buffers from a pool, once a thread and not once a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `ParsePlan::parse` on a chain that detects borrows its scan buffers from a
//! pool the plan holds, where it used to build them on every call. Whichever
//! thread runs it, and a sink that parses again, reads each record as a parse
//! with a scratch the caller keeps does.

#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use grippo::format::Formats;
use grippo::parse::{FieldSink, FieldValue, Fields, ParsePlan, ParseStatus, SinkMark};

const LINES: [&str; 3] = [
    "<134>Jan 15 09:00:01 host app: hello world",
    "CEF:0|Acme|Gate|1.0|100|login|5|src=10.0.0.1 act=allow",
    "LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.1\tact=allow",
];

fn plan() -> ParsePlan {
    ParsePlan::from_chain("auto", &Formats::stock()).unwrap()
}

/// Each field's name and value, as text.
fn rows(fields: &Fields<'_>) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
        .collect()
}

/// What each line writes, as text.
fn written(plan: &ParsePlan, line: &str) -> Vec<(String, String)> {
    let mut out = Fields::new();
    assert_eq!(
        plan.parse(line.as_bytes(), &mut out).status(),
        ParseStatus::Parsed
    );
    rows(&out)
}

#[test]
fn a_parse_reads_what_a_parse_with_a_kept_scratch_reads() {
    let plan = plan();
    assert!(plan.detects());
    let mut scratch = plan.scratch();
    for line in LINES {
        let mut kept = Fields::new();
        plan.parse_with(line.as_bytes(), &mut scratch, &mut kept);
        assert_eq!(written(&plan, line), rows(&kept), "{line}");
    }
}

#[test]
fn threads_that_share_a_plan_read_each_line_alike() {
    let plan = plan();
    let want: Vec<_> = LINES.iter().map(|l| written(&plan, l)).collect();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..200 {
                    for (line, want) in LINES.iter().zip(&want) {
                        assert_eq!(&written(&plan, line), want, "{line}");
                    }
                }
            });
        }
    });
}

/// A sink that parses another record with the same plan while it is written to.
struct Reentrant<'p> {
    plan: &'p ParsePlan,
    inner: Fields<'static>,
    reads: usize,
}

impl<'a> FieldSink<'a> for Reentrant<'_> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        let mut other = Fields::new();
        let outcome = self.plan.parse(LINES[1].as_bytes(), &mut other);
        assert_eq!(outcome.status(), ParseStatus::Parsed);
        assert!(!other.is_empty());
        self.reads += 1;
        self.inner.field(name, value.into_owned());
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.inner.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.inner.pop_prefix();
    }

    fn mark(&self) -> SinkMark {
        self.inner.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.inner.rollback(mark);
    }
}

#[test]
fn a_sink_that_parses_again_gets_buffers_of_its_own() {
    let plan = plan();
    let mut sink = Reentrant {
        plan: &plan,
        inner: Fields::new(),
        reads: 0,
    };
    let outcome = plan.parse(LINES[0].as_bytes(), &mut sink);
    assert_eq!(outcome.status(), ParseStatus::Parsed);
    assert!(sink.reads > 0);
    assert_eq!(rows(&sink.inner), written(&plan, LINES[0]));
}

/// An array takes a mark once a field is written, in a list the scratch keeps.
#[test]
fn a_marked_record_allocates_what_a_plain_one_does() {
    let plan = ParsePlan::from_chain(r#"ndjson > field("msg"):cef"#, &Formats::stock()).unwrap();
    let mut scratch = plan.scratch();
    let mut calls = |line: &str| {
        let mut read = || {
            plan.parse_with(line.as_bytes(), &mut scratch, &mut Fields::new());
        };
        read();
        grippo_testkit::alloc::calls_by(read).1
    };
    let unmarked = calls(r#"{"a":1,"b":"[1]"}"#);
    assert_eq!(calls(r#"{"a":1,"b":[1]}"#), unmarked);
}

#[global_allocator]
static COUNTING: grippo_testkit::alloc::Counting = grippo_testkit::alloc::Counting;

/// A parse with the plan's pool allocates what a parse with a kept scratch does, and a parse with a
/// fresh scratch allocates more, so a parse that built its buffers each call would fail.
#[test]
fn a_parse_allocates_as_a_kept_scratch_does() {
    use grippo_testkit::alloc::calls_by;
    let plan = plan();
    let mut scratch = plan.scratch();
    let pooled = |plan: &ParsePlan| {
        for line in LINES {
            plan.parse(line.as_bytes(), &mut Fields::new());
        }
    };
    let mut kept = |plan: &ParsePlan| {
        for line in LINES {
            plan.parse_with(line.as_bytes(), &mut scratch, &mut Fields::new());
        }
    };
    let fresh = |plan: &ParsePlan| {
        for line in LINES {
            plan.parse_with(line.as_bytes(), &mut plan.scratch(), &mut Fields::new());
        }
    };
    for _ in 0..3 {
        pooled(&plan);
        kept(&plan);
        fresh(&plan);
    }
    let ((), by_pool) = calls_by(|| (0..100).for_each(|_| pooled(&plan)));
    let ((), by_kept) = calls_by(|| (0..100).for_each(|_| kept(&plan)));
    let ((), by_fresh) = calls_by(|| (0..100).for_each(|_| fresh(&plan)));
    assert_eq!(
        by_pool, by_kept,
        "the pool allocates {by_pool}, a kept scratch {by_kept}"
    );
    assert!(
        by_fresh > by_kept,
        "a fresh scratch allocates {by_fresh}, a kept one {by_kept}"
    );
}
