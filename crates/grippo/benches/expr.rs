// Project:   grippo
// File:      crates/grippo/benches/expr.rs
// Purpose:   Lowered CEL filters against cel's interpreter and a one-form fast path
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each filter runs whole, field extraction included, three ways:
//!
//! - `lowered`: `grippo::expr::Program::eval` on the raw record
//! - `interp`: cel on a context built as scalo's tier 2 builds it,
//!   each root read with sonic-rs, parsed with `serde_json` and converted
//! - `one_form`: a sonic-rs path read and a string compare, scalo's tier-1
//!   form, for the filters that are one such form
//!
//! With `expr-cel`, `expr_fallback` runs filters `expr` refuses on grippo's
//! cel fallback and on scalo's tier 2.

#![allow(
    clippy::expect_used,
    clippy::format_push_string,
    reason = "a bench case that fails to build is a bench bug"
)]

use std::collections::HashMap;
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use grippo::expr::{Options, Program, ProgramSet};
use serde_json::Value as Json;

fn json_to_cel(json: &Json) -> cel::Value {
    match json {
        Json::Null => cel::Value::Null,
        Json::Bool(b) => cel::Value::Bool(*b),
        Json::Number(n) => n.as_i64().map_or_else(
            || {
                n.as_u64().map_or_else(
                    || cel::Value::Float(n.as_f64().unwrap_or(0.0)),
                    cel::Value::UInt,
                )
            },
            cel::Value::Int,
        ),
        Json::String(s) => cel::Value::String(s.clone().into()),
        Json::Array(a) => cel::Value::List(a.iter().map(json_to_cel).collect::<Vec<_>>().into()),
        Json::Object(o) => {
            let map: HashMap<cel::objects::Key, cel::Value> = o
                .iter()
                .map(|(k, v)| (k.clone().into(), json_to_cel(v)))
                .collect();
            cel::Value::Map(map.into())
        }
    }
}

/// scalo's tier-2 path: each root read, parsed, converted, then the interpreter.
fn interp(program: &cel::Program, roots: &[&str], json: &[u8]) -> bool {
    let mut ctx = cel::Context::default();
    for root in roots {
        if let Ok(lv) = sonic_rs::get_from_slice(json, [*root])
            && let Ok(v) = serde_json::from_str::<Json>(lv.as_raw_str())
        {
            ctx.add_variable_from_value(*root, json_to_cel(&v));
        }
    }
    matches!(program.execute(&ctx), Ok(cel::Value::Bool(true)))
}

/// scalo's tier-1 `==` form: one path read, the string compared.
fn one_form(json: &[u8], path: &[&str], want: &str) -> bool {
    use sonic_rs::JsonValueTrait;
    sonic_rs::get_from_slice(json, path).is_ok_and(|lv| lv.as_str() == Some(want))
}

fn event(direction: &str, kind: &str, filler: usize) -> Vec<u8> {
    let mut s = String::from("{");
    for i in 0..filler {
        s.push_str(&format!(
            r#""field_{i}":"value number {i} with some text","#
        ));
    }
    s.push_str(&format!(
        r#""host":"h1","event":{{"network":{{"direction":"{direction}","bytes":512}},"dns":{{"type":"{kind}","question":"example.com"}},"system":{{"event_id":5158}}}},"message":"m"}}"#
    ));
    s.into_bytes()
}

const FILTERS: &[(&str, &str, &[&str])] = &[
    ("eq", r#"event.dns.type == "query""#, &["event"]),
    (
        "and",
        r#"event.network.direction == "outbound" && event.dns.type == "query""#,
        &["event"],
    ),
    (
        "or",
        r#"event.dns.type == "query" || event.dns.type == "answer""#,
        &["event"],
    ),
    (
        "not_and",
        r#"!(event.network.direction == "outbound" && event.dns.type == "answer")"#,
        &["event"],
    ),
    ("number", "event.system.event_id == 5158", &["event"]),
    ("has", "has(event.dns)", &["event"]),
    (
        "four",
        r#"host == "h1" && event.dns.type.startsWith("qu") && event.dns.question.contains("ample") && event.network.bytes > 100"#,
        &["host", "event"],
    ),
];

fn bench(c: &mut Criterion) {
    let records = [
        ("small_hit", event("outbound", "query", 0)),
        ("small_miss", event("inbound", "answer", 0)),
        ("large_late", event("outbound", "query", 60)),
    ];
    let mut group = c.benchmark_group("expr");
    for (name, text, roots) in FILTERS {
        let lowered = Program::compile(text).expect("lowers");
        let program = cel::Program::compile(text).expect("cel parses");
        for (shape, json) in &records {
            assert_eq!(
                lowered.matches(json),
                interp(&program, roots, json),
                "{name} on {shape}"
            );
            group.bench_function(format!("{name}/{shape}/lowered"), |b| {
                b.iter(|| lowered.matches(black_box(json)));
            });
            group.bench_function(format!("{name}/{shape}/interp"), |b| {
                b.iter(|| interp(&program, roots, black_box(json)));
            });
            if *name == "eq" {
                group.bench_function(format!("{name}/{shape}/one_form"), |b| {
                    b.iter(|| one_form(black_box(json), &["event", "dns", "type"], "query"));
                });
            }
        }
    }
    group.finish();
}

/// Filters `expr` refuses, each the roots scalo's tier 2 would bind for it.
#[cfg(feature = "expr-cel")]
const REFUSED: &[(&str, &str, &[&str])] = &[
    (
        "two_fields",
        "event.network.bytes < event.system.event_id",
        &["event"],
    ),
    (
        "exists",
        r#"[event.dns.type, host].exists(t, t == "query")"#,
        &["event", "host"],
    ),
    ("arith", "event.network.bytes * 2 > 1000", &["event"]),
    (
        "ternary",
        r#"event.dns.type == "query" ? event.network.bytes > 100 : host == "h2""#,
        &["event", "host"],
    ),
];

/// Each refused filter two ways: grippo's cel fallback over the raw record,
/// and scalo's tier 2, every root it names converted whole.
#[cfg(feature = "expr-cel")]
fn bench_fallback(c: &mut Criterion) {
    use grippo::expr::{Engine, Fallback};

    let mut options = Options::default();
    options.fallback = Fallback::Cel;
    let records = [
        ("small_hit", event("outbound", "query", 0)),
        ("small_miss", event("inbound", "answer", 0)),
        ("large_late", event("outbound", "query", 60)),
    ];
    let mut group = c.benchmark_group("expr_fallback");
    for (name, text, roots) in REFUSED {
        let program = Program::compile_with(text, &options).expect("cel compiles");
        assert_eq!(program.engine(), Engine::Cel, "{name}");
        let interpreted = cel::Program::compile(text).expect("cel parses");
        for (shape, json) in &records {
            assert_eq!(
                program.matches(json),
                interp(&interpreted, roots, json),
                "{name} on {shape}"
            );
            group.bench_function(format!("{name}/{shape}/fallback"), |b| {
                b.iter(|| program.matches(black_box(json)));
            });
            group.bench_function(format!("{name}/{shape}/interp"), |b| {
                b.iter(|| interp(&interpreted, roots, black_box(json)));
            });
        }
    }
    group.finish();
}

#[cfg(not(feature = "expr-cel"))]
const fn bench_fallback(_: &mut Criterion) {}

/// A transport filter's 195-byte record, and a 48-byte one its `==` rule hits.
const TIER1_RECORD: &[u8] = br#"{"_table":"events","host":"prod-web01","source_type":"syslog","severity":3,"id":12345,"timestamp":"2026-04-10T12:00:00Z","message":"Sample log event with some realistic padding for benchmarking"}"#;
const TIER1_POISON: &[u8] = br#"{"_table":"events","status":"poison","data":"x"}"#;

/// A transport filter's one-form rules on its own records: a root presence
/// hit, an `==` hit and miss, a nested `==` hit, an `==` hit after the 60
/// long strings of `event`'s `large_late`, and the first of five presence
/// rules to hold, the third.
fn bench_tier1(c: &mut Criterion) {
    let mut presence = Options::default();
    presence.root_presence = true;
    let one = |text: &str| Program::compile_with(text, &presence).expect("lowers");
    let nested = br#"{"metadata":{"source":"aws","region":"ap-southeast-2"},"event":"login"}"#;
    let late = event("outbound", "query", 60);
    let cases: [(&str, &str, &[u8], bool); 6] = [
        ("has_root/hit", "has(_table)", TIER1_RECORD, true),
        ("has_root/miss", "has(status)", TIER1_RECORD, false),
        ("equals/hit", r#"status == "poison""#, TIER1_POISON, true),
        ("equals/miss", r#"status == "poison""#, TIER1_RECORD, false),
        (
            "dotted/hit",
            r#"metadata.source == "aws""#,
            nested.as_slice(),
            true,
        ),
        ("equals/late_hit", r#"host == "h1""#, late.as_slice(), true),
    ];
    let mut group = c.benchmark_group("expr_tier1");
    for (name, text, json, want) in cases {
        let program = one(text);
        assert_eq!(program.matches(json), want, "{name}");
        group.bench_function(name, |b| b.iter(|| program.matches(black_box(json))));
    }
    let rules: Vec<Program> = [
        "has(no_match_1)",
        "has(no_match_2)",
        "has(_table)",
        "has(no_match_3)",
        "has(no_match_4)",
    ]
    .into_iter()
    .map(one)
    .collect();
    assert_eq!(rules.iter().position(|p| p.matches(TIER1_RECORD)), Some(2));
    group.bench_function("first_match_of_five/hit", |b| {
        b.iter(|| {
            rules
                .iter()
                .position(|p| p.matches(black_box(TIER1_RECORD)))
        });
    });
    group.finish();
}

/// A routing catalogue: 849 `==` rows on one field and 137 on
/// another, or the rows in `GRIPPO_EXPR_SET`, one expression a line.
fn catalogue() -> Vec<String> {
    if let Ok(path) = std::env::var("GRIPPO_EXPR_SET") {
        let text = std::fs::read_to_string(path).expect("GRIPPO_EXPR_SET reads");
        return text
            .lines()
            .filter_map(|l| l.split('\t').next())
            .map(str::to_owned)
            .collect();
    }
    let dataset = (0..849).map(|i| format!(r#"data_stream.dataset == "integration_{i}.events""#));
    let source = (0..137).map(|i| format!(r#"_source == "source_{i}""#));
    dataset.chain(source).collect()
}

fn bench_set(c: &mut Criterion) {
    let rows = catalogue();
    let set = ProgramSet::compile(&rows, &Options::default()).expect("the catalogue lowers");
    let one_by_one: Vec<Program> = rows
        .iter()
        .map(|t| Program::compile(t).expect("lowers"))
        .collect();
    let records = [
        (
            "hit_first",
            br#"{"data_stream":{"dataset":"integration_0.events"},"_source":"x"}"#.to_vec(),
        ),
        (
            "hit_last",
            br#"{"data_stream":{"dataset":"x"},"_source":"source_136"}"#.to_vec(),
        ),
        (
            "miss",
            br#"{"data_stream":{"dataset":"nothing"},"_source":"none"}"#.to_vec(),
        ),
    ];
    let mut group = c.benchmark_group("expr_set");
    let mut out = Vec::new();
    for (shape, json) in &records {
        let alone: Vec<usize> = one_by_one
            .iter()
            .enumerate()
            .filter(|(_, p)| p.matches(json))
            .map(|(i, _)| i)
            .collect();
        set.matching(json, &mut out);
        assert_eq!(out, alone, "{shape}");
        group.bench_function(format!("{}_rows/{shape}/set", rows.len()), |b| {
            b.iter(|| set.matching(black_box(json), &mut out));
        });
        group.bench_function(format!("{}_rows/{shape}/one_by_one", rows.len()), |b| {
            b.iter(|| one_by_one.iter().position(|p| p.matches(black_box(json))));
        });
    }
    group.finish();
}

/// An XML element as JSON the way `record::Xml` reads it: text when it has
/// no child element, else attributes as `@name` and children by local name,
/// a repeated name as a list.
#[cfg(all(feature = "xml", feature = "parse"))]
fn xml_json(node: roxmltree::Node<'_, '_>) -> Json {
    let children: Vec<_> = node
        .children()
        .filter(roxmltree::Node::is_element)
        .collect();
    if children.is_empty() {
        return Json::String(node.children().filter_map(|c| c.text()).collect());
    }
    let mut map = serde_json::Map::new();
    for a in node.attributes() {
        map.insert(format!("@{}", a.name()), a.value().into());
    }
    for c in children {
        let value = xml_json(c);
        match map.get_mut(c.tag_name().name()) {
            Some(Json::Array(list)) => list.push(value),
            Some(first) => *first = Json::Array(vec![first.take(), value]),
            None => {
                map.insert(c.tag_name().name().to_owned(), value);
            }
        }
    }
    Json::Object(map)
}

/// The record with its `doc` document parsed out into JSON by hand.
#[cfg(all(feature = "xml", feature = "parse"))]
fn flatten(record: &[u8]) -> Vec<u8> {
    let mut value: Json = serde_json::from_slice(record).expect("JSON");
    let doc = value["doc"].as_str().expect("a string").to_owned();
    let doc = roxmltree::Document::parse(&doc).expect("XML");
    let root = doc.root_element();
    value["doc"] = serde_json::json!({ root.tag_name().name(): xml_json(root) });
    serde_json::to_vec(&value).expect("writes")
}

/// A filter reading two elements of an XML document held, JSON-escaped, in a
/// JSON field, three ways: through `ndjson > field("doc"):xml` with the layer
/// opened per record, on the record flattened by hand beforehand, and
/// flattened by hand per record then filtered.
#[cfg(all(feature = "xml", feature = "parse"))]
fn bench_nested(c: &mut Criterion) {
    use grippo::parse::Parsers;
    use grippo::record::{Json as Raw, LayerCache, LayerPlan};

    let mut data = String::new();
    for i in 0..12 {
        data.push_str(&format!(r#"<Data Name="f{i}">value {i}</Data>"#));
    }
    let doc = format!(
        r#"<Event><System><Provider Name="audit"/><EventID>4624</EventID><Computer>dc01</Computer></System><EventData>{data}<User>bob</User></EventData></Event>"#
    );
    let record = serde_json::json!({"host": "h1", "doc": doc, "n": 3}).to_string();
    let record = record.as_bytes();
    let flat = flatten(record);
    let text = r#"doc.Event.System.EventID == "4624" && doc.Event.EventData.User == "bob""#;
    let program = Program::compile(text).expect("lowers");
    let plan =
        LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &Parsers::new()).expect("layers");
    let layered = |json: &[u8]| {
        let cache = LayerCache::new();
        program.matches_record(plan.over(Raw::new(json), &cache))
    };
    assert!(layered(record) && program.matches(&flat));
    let mut group = c.benchmark_group("expr_nested");
    group.bench_function("xml_in_json/layered", |b| {
        b.iter(|| layered(black_box(record)));
    });
    group.bench_function("xml_in_json/flat", |b| {
        b.iter(|| program.matches(black_box(&flat)));
    });
    group.bench_function("xml_in_json/flatten_then_flat", |b| {
        b.iter(|| program.matches(&flatten(black_box(record))));
    });
    group.finish();
}

#[cfg(all(feature = "xml", feature = "parse"))]
criterion_group!(
    benches,
    bench,
    bench_set,
    bench_nested,
    bench_tier1,
    bench_fallback
);
#[cfg(not(all(feature = "xml", feature = "parse")))]
criterion_group!(benches, bench, bench_set, bench_tier1, bench_fallback);
criterion_main!(benches);
