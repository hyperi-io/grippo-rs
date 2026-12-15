// Project:   grippo
// File:      crates/grippo/tests/sink_in_place_alloc.rs
// Purpose:   Allocation calls of a parse into warm buffers, with and without a value to unescape
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A value a parser unescapes, joins or rewrites is built in the sink's own
//! buffer, so a second one in a record adds no allocation call to a parse into
//! warm buffers.

#![allow(unsafe_code, reason = "a counting global allocator over System")]
#![allow(
    clippy::unwrap_used,
    reason = "an input that fails to parse is a test bug"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use grippo::format::cef::Cef;
use grippo::format::csv::{Csv, CsvConfig};
use grippo::format::dissect::{Dissect, DissectConfig};
use grippo::format::kv::Kv;
use grippo::format::ndjson::{Ndjson, Objects};
use grippo::format::prometheus::Prometheus;
use grippo::format::query::Query;
use grippo::format::xml::Xml;
use grippo::grok::Grok;
use grippo::parse::{FieldBuffers, Parser};

thread_local! {
    static CALLS: Cell<usize> = const { Cell::new(0) };
}

/// [`System`], counting the calls each thread makes to allocate or grow.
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

/// Allocation calls of one parse of `input` into buffers two parses have grown.
fn calls(parser: &dyn Parser, input: &str) -> usize {
    let input = input.as_bytes();
    let mut buffers = FieldBuffers::new();
    for _ in 0..2 {
        let mut fields = buffers.open(input);
        parser.parse(input, &mut fields).unwrap();
        buffers = fields.close();
    }
    let mut fields = buffers.open(input);
    let before = CALLS.with(Cell::get);
    parser.parse(input, &mut fields).unwrap();
    CALLS.with(Cell::get) - before
}

/// A parser, an input with one value to rewrite, and one with two of them.
type Case<'a> = (&'a str, &'a dyn Parser, &'a str, &'a str);

#[test]
fn a_second_rewritten_value_costs_no_more_calls() {
    let grok = |pattern: &str| {
        Grok::builder("grok:alloc")
            .pattern(pattern)
            .build()
            .unwrap()
    };
    let kv = Kv::logfmt();
    let ndjson = Ndjson::new();
    let lower = grok("%{WORD:a:lowercase} %{WORD:b}");
    let lowers = grok("%{WORD:a:lowercase} %{WORD:b:lowercase}");
    let upper = grok("%{WORD:a:uppercase} %{WORD:b}");
    let uppers = grok("%{WORD:a:uppercase} %{WORD:b:uppercase}");
    let mut config = CsvConfig::default();
    config.header = vec!["a".to_owned(), "b".to_owned()];
    let csv = Csv::new(config).unwrap();
    let (query, cef, prometheus, xml) = (Query::new(), Cef::new(), Prometheus::new(), Xml::new());
    let dissect = |pattern: &str| {
        let mut config = DissectConfig::default();
        config.pattern = pattern.to_owned();
        Dissect::new(&config).unwrap()
    };
    let (join_one, join_two) = (dissect("%{a} %{+a} %{b}"), dissect("%{a} %{+a} %{b} %{+b}"));
    // An input with one value to rewrite, then one with two of them. A row
    // whose first input has none says what the second must not exceed.
    let cases: [Case<'_>; 10] = [
        (
            "ndjson escape",
            &ndjson,
            r#"{"a":"x\ny","b":"q"}"#,
            r#"{"a":"x\ny","b":"q\"r"}"#,
        ),
        (
            "logfmt escaped quote",
            &kv,
            r#"msg="a \"b\" c" level=info"#,
            r#"msg="a \"b\" c" level="i \"n\"fo""#,
        ),
        (
            "query percent escape",
            &query,
            "a=x%20y&b=q",
            "a=x%20y&b=q%2Fr+s",
        ),
        (
            "cef escaped value",
            &cef,
            r"CEF:0|v|p|1|id|n|5|msg=a\=b src=1",
            r"CEF:0|v|p|1|id|n|5|msg=a\=b src=1\n act=x\=y",
        ),
        (
            "cef escaped header",
            &cef,
            r"CEF:0|v\|x|p|1|id|n|5|src=1",
            r"CEF:0|v\|x|p\|y|1|id|n|5|src=1",
        ),
        (
            "csv doubled quote",
            &csv,
            "\"x\"\"y\",q",
            "\"x\"\"y\",\"q\"\"r\"",
        ),
        (
            "prometheus label escape",
            &prometheus,
            r#"m{a="x\"y",b="q"} 1"#,
            r#"m{a="x\"y",b="q\"r"} 1"#,
        ),
        (
            "prometheus help escape",
            &prometheus,
            "# HELP m ab",
            r"# HELP m a\nb",
        ),
        (
            "xml reference in text",
            &xml,
            "<r><b>x&amp;y</b><c>pq</c></r>",
            "<r><b>x&amp;y</b><c>p&lt;q</c></r>",
        ),
        (
            "xml reference in attribute",
            &xml,
            r#"<r x="1&amp;2" y="3"/>"#,
            r#"<r x="1&amp;2" y="3&lt;4"/>"#,
        ),
    ];
    let mut worse = Vec::new();
    for (label, parser, one, two) in cases {
        let (one, two) = (calls(parser, one), calls(parser, two));
        eprintln!("{label}: {one} allocation calls for one rewritten value, {two} for two");
        if two > one {
            worse.push(format!("{label}: {two} against {one}"));
        }
    }
    // A case filter rewrites each capture it is on, and a joined name is one
    // value each key adds to, so the second one is the pattern that does both.
    let pairs: [(&str, &dyn Parser, &dyn Parser, &str); 3] = [
        ("grok lowercase", &lower, &lowers, "ABC DEF"),
        ("grok uppercase", &upper, &uppers, "abc def"),
        ("dissect append", &join_one, &join_two, "x y p q"),
    ];
    for (label, one, two, input) in pairs {
        let (one, two) = (calls(one, input), calls(two, input));
        eprintln!("{label}: {one} allocation calls for one rewritten value, {two} for two");
        if two > one {
            worse.push(format!("{label}: {two} against {one}"));
        }
    }
    let compact = Ndjson::new().objects(Objects::JsonCompact);
    eprintln!(
        "ndjson compact object: {} allocation calls",
        calls(&compact, r#"{"o":{ "z":1, "b":[ ] }}"#)
    );
    assert!(worse.is_empty(), "built outside the sink: {worse:?}");
}
