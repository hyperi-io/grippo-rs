// Project:   grippo
// File:      crates/grippo/benches/json_paths.rs
// Purpose:   Many JSON field paths read in one pass, against sonic-rs lookups and a value tree
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each case reads N field paths from every record of an input, five ways:
//!
//! - `grippo`: `json::Paths::read_with`, one pass, then every slot checked and
//!   typed
//! - `each`: one `sonic_rs::get_from_slice` per path from byte 0, the
//!   loader's first extractor
//! - `prefix`: one sonic-rs lookup per first key that two or more paths
//!   share, then each path below it inside that value, as `grippo::expr` reads
//! - `many`: `sonic_rs::get_many` over a `PointerTree`, a `Vec` per record
//! - `dom`: `sonic_rs::from_slice` into a `serde_json::Value`, then a lookup
//!   per path. The loader reads columns this way, so it's the bar.
//!
//! - `flat` records hold 30 wanted keys at the root, and `nested` records the
//!   same 30 as five keys in each of six objects.
//! - `small` records are those keys alone, about 1 KB. `large` records hold
//!   16 KB of fields nothing wants between the first 15 keys and the last 15.
//! - 1, 4 or 8 paths from the first keys (`early`) or the last (`late`), the
//!   first 15, or all 30.
//!
//! `json_keys` edits and reads top-level keys of the `flat` records, small and
//! large, against `serde_json` parsing each record into a `Value`, changing
//! it and writing it back:
//!
//! - `strip_one`: `org_id` removed. `set_one`: `_source` added at the end.
//! - `probe_tail`: `_source` and `_org_id` read from records that end in
//!   them, by `KeyIndex::read_tail_first` (`grippo`), by the forward
//!   `KeyIndex::read` (`forward`), and from a parsed `Value` (`serde_json`).
//!
//! `json_literals` finds the first of 1,008 `data_stream.dataset equals` rows
//! true on each record, hitting the first row, the last, or none, three ways:
//!
//! - `grippo`: `LiteralRowSet::first_with`
//! - `hashed`: one sonic-rs lookup, then a `HashMap` of the rows by literal
//! - `in_turn`: one sonic-rs lookup and compare per row, as a rules table with no
//!   index reads them
//!
//! ```text
//! cargo bench --bench json_paths --features json,expr
//! ```

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::hint::black_box;

use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, Throughput, criterion_group, criterion_main};
use grippo::json::{
    Compare, Edit, KeyIndex, LiteralRowSet, Park, Path, Paths, Raw, Slot, Slots, Text,
};
use serde_json::Value;
use sonic_rs::PointerTree;

/// Records per input, each with its own values.
const RECORDS: usize = 16;

/// Keys the paths name, and a value for each.
const FIELDS: [(&str, &str); 30] = [
    ("org_id", r#""enterprise""#),
    ("event_category", r#""security""#),
    ("timestamp", r#""2026-11-30T10:30:00.123Z""#),
    ("user_id", r#""user123""#),
    ("session_id", r#""sess456""#),
    ("request_id", r#""req789""#),
    ("action", r#""api_call""#),
    ("method", r#""POST""#),
    ("path", r#""/api/v2/users""#),
    ("status_code", "200"),
    ("response_time_ms", "45"),
    ("bytes_sent", "1024"),
    ("bytes_received", "256"),
    ("user_agent", r#""client/5.0 (X11; Linux x86_64)""#),
    ("client_ip", r#""203.0.113.50""#),
    ("server_ip", r#""10.0.0.5""#),
    ("datacenter", r#""us-east-1""#),
    ("service", r#""auth-service""#),
    ("version", r#""2.5.0""#),
    ("environment", r#""production""#),
    ("trace_id", r#""abc123def456""#),
    ("span_id", r#""def456ghi789""#),
    ("parent_span_id", r#""ghi789jkl012""#),
    ("risk_score", "15.5"),
    ("threat_level", r#""low""#),
    ("authenticated", "true"),
    ("protocol", r#""https""#),
    ("port", "443"),
    ("country", r#""AU""#),
    ("region", "null"),
];

/// The objects `nested` records group the keys under, five each.
const GROUPS: [&str; 6] = [
    "source",
    "destination",
    "network",
    "user",
    "process",
    "host",
];

#[derive(Clone, Copy)]
enum Shape {
    Flat,
    Nested,
}

/// The wanted keys of one record, with `filler` bytes of unwanted fields between the halves.
fn record(shape: Shape, filler: usize, n: usize) -> Vec<u8> {
    let mut out = String::from("{");
    let mut group = None;
    for (i, (key, value)) in FIELDS.iter().enumerate() {
        if i == FIELDS.len() / 2 && filler > 0 {
            if group.take().is_some() {
                out.push_str("},");
            }
            let mut f = 0;
            while out.len() < filler {
                write!(
                    out,
                    r#""extra_{f}":{{"message":"record {n} line {f}: a \"quoted\" path C:\\temp [x] {{y}}","list":[1,2.5,{{"k":"v{f}"}},[true,null]],"n":{f}}},"#
                )
                .unwrap();
                f += 1;
            }
        }
        let value = value.replace("123", &format!("{}", 123 + n));
        match shape {
            Shape::Flat => write!(out, r#""{key}":{value},"#).unwrap(),
            Shape::Nested => {
                let name = GROUPS[i / 5];
                if group == Some(name) {
                    out.push(',');
                } else {
                    if group.is_some() {
                        out.push_str("},");
                    }
                    write!(out, r#""{name}":{{"#).unwrap();
                    group = Some(name);
                }
                write!(out, r#""{key}":{value}"#).unwrap();
            }
        }
    }
    if group.is_some() {
        out.push('}');
    } else {
        out.pop();
    }
    out.push('}');
    out.into_bytes()
}

/// The key path of field `i`.
fn keys(shape: Shape, i: usize) -> Vec<String> {
    match shape {
        Shape::Flat => vec![FIELDS[i].0.to_owned()],
        Shape::Nested => vec![GROUPS[i / 5].to_owned(), FIELDS[i].0.to_owned()],
    }
}

fn each(json: &[u8], paths: &[Vec<String>]) -> usize {
    paths
        .iter()
        .filter(|p| sonic_rs::get_from_slice(json, p.iter().map(String::as_str)).is_ok())
        .count()
}

/// Paths grouped for `prefix`: a first key two or more share, and the rest of each.
struct Shared {
    alone: Vec<Vec<String>>,
    under: Vec<(String, Vec<Vec<String>>)>,
}

fn shared(paths: &[Vec<String>]) -> Shared {
    let mut plan = Shared {
        alone: Vec::new(),
        under: Vec::new(),
    };
    for p in paths {
        let sharing = paths.iter().filter(|q| q.len() > 1 && q[0] == p[0]).count();
        if p.len() > 1 && sharing > 1 {
            let rest = p[1..].to_vec();
            match plan.under.iter_mut().find(|(head, _)| *head == p[0]) {
                Some((_, rests)) => rests.push(rest),
                None => plan.under.push((p[0].clone(), vec![rest])),
            }
        } else {
            plan.alone.push(p.clone());
        }
    }
    plan
}

fn prefix(json: &[u8], plan: &Shared) -> usize {
    let mut found = each(json, &plan.alone);
    for (head, rests) in &plan.under {
        if let Ok(v) = sonic_rs::get_from_slice(json, [head.as_str()]) {
            let raw = v.as_raw_str();
            found += rests
                .iter()
                .filter(|r| sonic_rs::get_from_str(raw, r.iter().map(String::as_str)).is_ok())
                .count();
        }
    }
    found
}

fn many(json: &[u8], tree: &PointerTree) -> usize {
    sonic_rs::get_many(json, tree).map_or(0, |vals| vals.iter().flatten().count())
}

fn dom(json: &[u8], paths: &[Vec<String>]) -> usize {
    let Ok(record) = sonic_rs::from_slice::<Value>(json) else {
        return 0;
    };
    paths
        .iter()
        .filter(|p| p.iter().try_fold(&record, |at, k| at.get(k)).is_some())
        .count()
}

fn grippo(json: &[u8], paths: &Paths, slots: &mut Slots) -> usize {
    paths
        .read_with(json, slots)
        .iter()
        .filter(|s| matches!(s, Slot::Found(_)))
        .count()
}

/// Hold every engine to the value at each path, read from the whole tree.
fn check(json: &[u8], wanted: &[Vec<String>], paths: &Paths, tree: &PointerTree, what: &str) {
    let value = |raw: &str| serde_json::from_str::<Value>(raw).unwrap();
    let record: Value = serde_json::from_slice(json).unwrap();
    let want: Vec<Value> = wanted
        .iter()
        .map(|p| p.iter().fold(&record, |at, k| &at[k]).clone())
        .collect();
    let mut slots = Slots::new();
    let ours: Vec<Value> = paths
        .read_with(json, &mut slots)
        .iter()
        .map(|slot| value(slot.found().unwrap().text()))
        .collect();
    assert_eq!(ours, want, "{what}");
    let each: Vec<Value> = wanted
        .iter()
        .map(|p| sonic_rs::get_from_slice(json, p.iter().map(String::as_str)).unwrap())
        .map(|lazy| value(lazy.as_raw_str()))
        .collect();
    assert_eq!(each, want, "{what}");
    let many: Vec<Value> = sonic_rs::get_many(json, tree)
        .unwrap()
        .iter()
        .map(|lazy| value(lazy.as_ref().unwrap().as_raw_str()))
        .collect();
    assert_eq!(many, want, "{what}");
    assert_eq!(prefix(json, &shared(wanted)), want.len(), "{what}");
    assert_eq!(dom(json, wanted), want.len(), "{what}");
}

/// Time `read` summed over `records`.
fn pass(
    group: &mut BenchmarkGroup<'_, WallTime>,
    name: &str,
    records: &[Vec<u8>],
    mut read: impl FnMut(&[u8]) -> usize,
) {
    group.bench_function(name, |b| {
        b.iter(|| {
            records
                .iter()
                .map(|json| read(black_box(json)))
                .sum::<usize>()
        });
    });
}

fn bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("json_paths");
    for (shape_name, shape) in [("flat", Shape::Flat), ("nested", Shape::Nested)] {
        for (size, filler) in [("small", 0), ("large", 16 * 1024)] {
            let records: Vec<Vec<u8>> = (0..RECORDS).map(|n| record(shape, filler, n)).collect();
            let bytes: usize = records.iter().map(Vec::len).sum();
            group.throughput(Throughput::Bytes(u64::try_from(bytes).unwrap()));
            let picks: [(&str, Vec<usize>); 8] = [
                ("1_early", (0..1).collect()),
                ("4_early", (0..4).collect()),
                ("8_early", (0..8).collect()),
                ("1_late", (29..30).collect()),
                ("4_late", (26..30).collect()),
                ("8_late", (22..30).collect()),
                ("15", (0..15).collect()),
                ("30", (0..30).collect()),
            ];
            for (pick, fields) in &picks {
                let wanted: Vec<Vec<String>> = fields.iter().map(|&i| keys(shape, i)).collect();
                let paths = Paths::new(
                    wanted
                        .iter()
                        .map(|k| Path::from_keys(k.iter().cloned()).unwrap()),
                );
                let plan = shared(&wanted);
                let mut tree = PointerTree::new();
                for p in &wanted {
                    tree.add_path(p.iter().map(String::as_str));
                }
                let name = format!("{shape_name}_{size}/{pick}");
                for json in &records {
                    check(json, &wanted, &paths, &tree, &name);
                }
                let mut slots = Slots::new();
                let mut arm = |of: &str, read: &mut dyn FnMut(&[u8]) -> usize| {
                    pass(&mut group, &format!("{name}/{of}"), &records, read);
                };
                arm("grippo", &mut |json| grippo(json, &paths, &mut slots));
                arm("each", &mut |json| each(json, &wanted));
                arm("prefix", &mut |json| prefix(json, &plan));
                arm("many", &mut |json| many(json, &tree));
                arm("dom", &mut |json| dom(json, &wanted));
            }
        }
    }
    group.finish();
}

/// A change made to a parsed record.
type Change<'c> = &'c dyn Fn(&mut serde_json::Map<String, Value>);

/// The header keys `probe_tail` reads, as a stamping stage appends them.
const HEADER: [&str; 2] = ["_source", "_org_id"];

/// `json` with the header keys appended before its closing brace.
fn stamped(json: &[u8]) -> Vec<u8> {
    let mut out = json[..json.len() - 1].to_vec();
    out.extend_from_slice(br#","_source":"web","_org_id":"acme"}"#);
    out
}

/// The record with `edits` made, by a splice into `out`, and its length.
fn splice(index: &mut KeyIndex, json: &[u8], edits: &[Edit<'_>], out: &mut Vec<u8>) -> usize {
    out.clear();
    index
        .read(json)
        .and_then(|mut members| members.splice(edits, out).map(|s| s.bytes().len()))
        .unwrap()
}

/// The record parsed, changed by `change` and written back to `out`, and its length.
fn serde_edit(json: &[u8], change: Change<'_>, out: &mut Vec<u8>) -> usize {
    let mut value: Value = serde_json::from_slice(json).unwrap();
    if let Value::Object(map) = &mut value {
        change(map);
    }
    out.clear();
    serde_json::to_writer(&mut *out, &value).unwrap();
    out.len()
}

/// The header values' total length, read from the tail first or forward.
fn probe(index: &mut KeyIndex, json: &[u8], tail: bool) -> usize {
    let members = if tail {
        index.read_tail_first(json, &HEADER)
    } else {
        index.read(json)
    };
    let members = members.unwrap();
    HEADER
        .iter()
        .filter_map(|k| members.last(k)?.value())
        .map(|v: Raw<'_>| v.text().len())
        .sum()
}

fn serde_probe(json: &[u8]) -> usize {
    let value: Value = serde_json::from_slice(json).unwrap();
    HEADER
        .iter()
        .filter_map(|k| value.get(k)?.as_str())
        .map(|s| s.len() + 2)
        .sum()
}

fn bench_keys(c: &mut Criterion) {
    let mut group = c.benchmark_group("json_keys");
    let strip = [Edit::strip("org_id")];
    let set = [Edit::set(
        "_source",
        Text::string("web"),
        Park::IfChanged("_original"),
    )];
    let drop_org = |map: &mut serde_json::Map<String, Value>| {
        map.remove("org_id");
    };
    let add_source = |map: &mut serde_json::Map<String, Value>| {
        map.insert("_source".into(), Value::from("web"));
    };
    for (size, filler) in [("small", 0), ("large", 16 * 1024)] {
        let plain: Vec<Vec<u8>> = (0..RECORDS)
            .map(|n| record(Shape::Flat, filler, n))
            .collect();
        let header: Vec<Vec<u8>> = plain.iter().map(|json| stamped(json)).collect();
        let bytes: usize = plain.iter().map(Vec::len).sum();
        group.throughput(Throughput::Bytes(u64::try_from(bytes).unwrap()));
        let mut index = KeyIndex::new();
        let mut out = Vec::new();
        for (json, stamped) in plain.iter().zip(&header) {
            let changes: [(&[Edit<'_>], Change<'_>); 2] =
                [(&strip, &drop_org), (&set, &add_source)];
            for (edits, change) in changes {
                splice(&mut index, json, edits, &mut out);
                let ours: Value = serde_json::from_slice(&out).unwrap();
                serde_edit(json, change, &mut out);
                let theirs: Value = serde_json::from_slice(&out).unwrap();
                assert_eq!(ours, theirs, "{size}");
            }
            assert!(!index.read_tail_first(stamped, &HEADER).unwrap().is_whole());
            let want = serde_probe(stamped);
            assert_eq!(probe(&mut index, stamped, true), want, "{size}");
            assert_eq!(probe(&mut index, stamped, false), want, "{size}");
        }
        let cases: [(&str, &[Edit<'_>], Change<'_>); 2] = [
            ("strip_one", &strip, &drop_org),
            ("set_one", &set, &add_source),
        ];
        for (case, edits, change) in cases {
            let name = format!("flat_{size}/{case}");
            pass(&mut group, &format!("{name}/grippo"), &plain, |json| {
                splice(&mut index, json, edits, &mut out)
            });
            pass(&mut group, &format!("{name}/serde_json"), &plain, |json| {
                serde_edit(json, change, &mut out)
            });
        }
        let bytes: usize = header.iter().map(Vec::len).sum();
        group.throughput(Throughput::Bytes(u64::try_from(bytes).unwrap()));
        let name = format!("flat_{size}/probe_tail");
        for (arm, tail) in [("grippo", true), ("forward", false)] {
            pass(&mut group, &format!("{name}/{arm}"), &header, |json| {
                probe(&mut index, json, tail)
            });
        }
        pass(
            &mut group,
            &format!("{name}/serde_json"),
            &header,
            serde_probe,
        );
    }
    group.finish();
}

/// Rows in the catalogue case, as many as a dataset catalogue holds.
const CATALOGUE: usize = 1_008;

/// The record's `data_stream.dataset`, handed to `read`.
fn dataset<T>(json: &[u8], read: impl FnOnce(&str) -> T) -> Option<T> {
    let value = sonic_rs::get_from_slice(json, ["data_stream", "dataset"]).ok()?;
    sonic_rs::JsonValueTrait::as_str(&value).map(read)
}

/// The first row whose literal is the record's dataset, read once per row.
fn rows_in_turn(json: &[u8], literals: &[String]) -> Option<usize> {
    literals
        .iter()
        .position(|want| dataset(json, |s| s == want).unwrap_or(false))
}

fn bench_literals(c: &mut Criterion) {
    let mut group = c.benchmark_group("json_literals");
    let literals: Vec<String> = (0..CATALOGUE).map(|i| format!("app{i}.log")).collect();
    let hashed: HashMap<&str, usize> = literals.iter().map(String::as_str).zip(0..).collect();
    let index = LiteralRowSet::new(literals.iter().map(|l| {
        (
            Path::parse("data_stream.dataset").unwrap(),
            l.as_str(),
            Compare::Text,
        )
    }));
    for (case, row) in [
        ("hit_first", Some(0)),
        ("hit_last", Some(CATALOGUE - 1)),
        ("miss", None),
    ] {
        let records: Vec<Vec<u8>> = (0..RECORDS)
            .map(|i| {
                let dataset = row.map_or_else(|| format!("other{i}.log"), |r| literals[r].clone());
                format!(r#"{{"@timestamp":"2026-11-30T10:00:00Z","data_stream":{{"type":"logs","dataset":"{dataset}","namespace":"default"}},"message":"record {i}"}}"#).into_bytes()
            })
            .collect();
        group.throughput(Throughput::Elements(RECORDS as u64));
        let mut slots = Slots::new();
        let look = |json: &[u8]| dataset(json, |s| hashed.get(s).copied()).flatten();
        for json in &records {
            assert_eq!(index.first_with(json, &mut slots), row, "{case}");
            assert_eq!(look(json), row, "{case}");
            assert_eq!(rows_in_turn(json, &literals), row, "{case}");
        }
        // A miss counts as one past the last row, so the sum tells it from row 0.
        let row = |found: Option<usize>| found.unwrap_or(CATALOGUE);
        let name = format!("{CATALOGUE}_rows/{case}");
        pass(&mut group, &format!("{name}/grippo"), &records, |json| {
            row(index.first_with(json, &mut slots))
        });
        pass(&mut group, &format!("{name}/hashed"), &records, |json| {
            row(look(json))
        });
        pass(&mut group, &format!("{name}/in_turn"), &records, |json| {
            row(rows_in_turn(json, &literals))
        });
    }
    group.finish();
}

criterion_group!(benches, bench, bench_keys, bench_literals);
criterion_main!(benches);
