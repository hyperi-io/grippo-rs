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

#![allow(
    clippy::unwrap_used,
    reason = "an input that fails to parse is a test bug"
)]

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
use grippo_testkit::alloc::{self, Counting};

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
    alloc::calls_by(|| parser.parse(input, &mut fields).unwrap()).1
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
    let csv = Csv::from_config(&config).unwrap();
    let (query, cef, prometheus, xml) = (Query::new(), Cef::new(), Prometheus::new(), Xml::new());
    let dissect = |pattern: &str| {
        let mut config = DissectConfig::default();
        config.pattern = pattern.to_owned();
        Dissect::from_config(&config).unwrap()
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
    let one = calls(&compact, r#"{"o":{ "z":1, "b":[ ] }}"#);
    let two = calls(
        &compact,
        r#"{"o":{ "z":1, "b":[ ] },"p":{ "y":2, "c":[ ] }}"#,
    );
    eprintln!("ndjson compact: {one} allocation calls for one object, {two} for two");
    // Each compacted object is built outside the sink, so two may cost twice one and no more.
    if two > 2 * one {
        worse.push(format!("ndjson compact: {two} against {one}"));
    }
    assert!(worse.is_empty(), "built outside the sink: {worse:?}");
}

/// Records of one source written through one set of buffers, and one record written many times,
/// allocate nothing once the buffers have grown.
#[cfg(feature = "record")]
#[test]
fn a_write_from_warm_buffers_makes_no_calls() {
    use grippo::number::NumberReading::Exact;
    let docs = [
        "<r><a>1</a><a>2</a><b k=\"v\">text</b></r>",
        "<r><a>1</a><a>2</a><c>3</c></r>",
        "<r><d>1</d></r>",
    ];
    let (parser, mut out) = (Xml::new(), String::new());
    let mut buffers = FieldBuffers::new();
    for round in 0..5 {
        for doc in docs {
            let mut fields = buffers.open(doc.as_bytes());
            parser.parse(doc.as_bytes(), &mut fields).unwrap();
            out.clear();
            let calls = alloc::calls_by(|| fields.write_json(Exact, &mut out).unwrap()).1;
            assert!(calls == 0 || round < 4, "{calls} calls to write {doc}");
            buffers = fields.close();
        }
    }
    let mut fields = FieldBuffers::new().open(docs[0].as_bytes());
    parser.parse(docs[0].as_bytes(), &mut fields).unwrap();
    let calls = alloc::calls_by(|| {
        for _ in 0..4 {
            out.clear();
            fields.write_json(Exact, &mut out).unwrap();
        }
    });
    assert_eq!(calls.1, 0, "one record written again");
}
