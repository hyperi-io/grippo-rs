// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w6.rs
// Purpose:   W6, a binary source: msgpack and OTLP protobuf records into typed rows and into Fields
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Binary records as a loader or a filter reads them. The corpus holds the JSON
//! twins of both, so the records are built from it at setup:
//!
//! - `msgpack`: each flat JSON record W1 reads, written as `MessagePack`.
//! - `otlp`: each log record of the OTLP/JSON logs and events examples, written as
//!   protobuf with its ids as the bytes their hex spells, and framed out of its
//!   export as a receiver does. The built-in OTLP schema holds logs alone.
//!
//! Each source runs two sinks:
//!
//! - `typed`: a typed row as dfe-loader holds one, from a schema read off the
//!   records.
//! - `fields`: a fresh `Fields` a record, then one numeric filter over it, `int(column) >`
//!   the column's median, on the integer column of most distinct values that reads as a CEL path.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use base64::Engine;
use grippo::expr::{Outcome, Program};
use grippo::format::msgpack::Msgpack;
use grippo::format::protobuf::Protobuf;
use grippo::framing::otlp_pool;
use grippo::framing::{FrameState, FramingConfig, FramingPlan};
use grippo::parse::{Fields, Parser};
use grippo_testkit::cel_int::int_text;
use grippo_testkit::{corpus, json_fields};
use prost::Message;
use prost_reflect::DynamicMessage;

use crate::sinks::{RowSink, Schema};
use crate::sizes;
use bench_harness::{Arm, select, select_all, warm_throwaway};

/// A JSON value as the `MessagePack` value that spells it.
fn msgpack_of(value: &serde_json::Value) -> rmpv::Value {
    use serde_json::Value;
    match value {
        Value::Null => rmpv::Value::Nil,
        Value::Bool(b) => rmpv::Value::Boolean(*b),
        Value::Number(n) => n.as_i64().map_or_else(
            || {
                n.as_u64().map_or_else(
                    || rmpv::Value::F64(n.as_f64().unwrap_or(0.0)),
                    rmpv::Value::from,
                )
            },
            rmpv::Value::from,
        ),
        Value::String(s) => rmpv::Value::String(s.clone().into()),
        Value::Array(a) => rmpv::Value::Array(a.iter().map(msgpack_of).collect()),
        Value::Object(o) => rmpv::Value::Map(
            o.iter()
                .map(|(k, v)| (rmpv::Value::String(k.clone().into()), msgpack_of(v)))
                .collect(),
        ),
    }
}

/// Each flat JSON record of the corpus with 12 to 20 fields, as `MessagePack`.
fn msgpack_records() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let Some(fields) = json_fields::fields(r.bytes) else {
            return;
        };
        if !json_fields::is_flat(&fields) || !(12..=20).contains(&fields.len()) {
            return;
        }
        let value: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &msgpack_of(&value)).unwrap();
        select(&bytes);
        out.push(bytes);
    });
    assert!(!out.is_empty(), "the corpus has no flat JSON record");
    out
}

/// An OTLP/JSON logs export as protobuf `LogsData`: its hex ids as the bytes they
/// spell.
fn otlp_wire(json: &str) -> Vec<u8> {
    let ids = regex::Regex::new(r#""(traceId|spanId|parentSpanId)":\s*"([0-9a-fA-F]*)""#).unwrap();
    let proto_json = ids.replace_all(json, |c: &regex::Captures<'_>| {
        let bytes: Vec<u8> = (0..c[2].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&c[2][i..i + 2], 16).unwrap())
            .collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!(r#""{}":"{b64}""#, &c[1])
    });
    let descriptor = otlp_pool()
        .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
        .unwrap();
    let mut de = serde_json::Deserializer::from_str(&proto_json);
    DynamicMessage::deserialize(descriptor, &mut de)
        .unwrap()
        .encode_to_vec()
}

/// Each log record of the corpus's OTLP logs and events examples, as the
/// protobuf frame a receiver cuts it into.
fn otlp_records() -> Vec<Vec<u8>> {
    let plan = FramingPlan::new(FramingConfig::OtlpProtobuf).unwrap();
    let mut out = Vec::new();
    for tag in ["otlp-logs", "otlp-events"] {
        corpus::for_each_record(tag, |r| {
            let wire = otlp_wire(std::str::from_utf8(r.bytes).unwrap());
            let mut frames = Vec::new();
            plan.frame(
                &wire,
                &mut FrameState::default(),
                Instant::now(),
                &mut frames,
            )
            .unwrap();
            out.extend(frames.into_iter().map(|f| f.bytes.into_owned()));
        });
    }
    assert!(!out.is_empty(), "the corpus has no OTLP log record");
    select_all(&out);
    out
}

/// Whether `name` reads as a CEL path: identifiers joined by dots.
fn is_path(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|part| {
            part.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// A record's fields as name and value text, the text `None` where the value isn't UTF-8.
pub type Pairs = Vec<(String, Option<String>)>;

/// The numeric filter's column and median: the column of the records that reads as a path, holds
/// an integer in every value and has the most distinct values, the first by name of those that
/// tie, and `int(column) >` its median takes some of the records. A column of one value would take
/// no record, and a broken filter would leave the arm's digest as it was.
/// Values are read by [`int_text`], not by the crate's `convert`.
pub fn numeric_column(records: &[Pairs]) -> (String, i64) {
    let mut integer: BTreeMap<&str, (bool, BTreeSet<i64>)> = BTreeMap::new();
    for record in records {
        for (name, text) in record {
            let read = text.as_deref().and_then(int_text);
            let (all, seen) = integer
                .entry(name.as_str())
                .or_insert((true, BTreeSet::new()));
            *all &= read.is_some();
            seen.extend(read);
        }
    }
    let (column, distinct) = integer
        .iter()
        .filter(|&(name, (all, _))| *all && is_path(name))
        .fold(None::<(&str, usize)>, |best, (name, (_, seen))| {
            best.filter(|&(_, most)| most >= seen.len())
                .or(Some((*name, seen.len())))
        })
        .expect("the records have an integer column");
    assert!(distinct > 1, "the records hold one value of {column}");
    let mut values: Vec<i64> = records
        .iter()
        .filter_map(|r| r.iter().find(|(name, _)| name == column))
        .filter_map(|(_, text)| int_text(text.as_deref()?))
        .collect();
    values.sort_unstable();
    (column.to_owned(), values[values.len() / 2])
}

/// The numeric filter over the records `parsed`: `int(column) >` the median of [`numeric_column`].
fn numeric_filter(parsed: &[Fields<'_>]) -> Program {
    let records: Vec<Pairs> = parsed
        .iter()
        .map(|fields| {
            fields
                .iter()
                .map(|(name, value)| {
                    let text = std::str::from_utf8(&value.bytes).ok().map(str::to_owned);
                    (name.to_owned(), text)
                })
                .collect()
        })
        .collect();
    let (column, median) = numeric_column(&records);
    Program::compile(&format!("int({column}) > {median}")).unwrap()
}

/// A source's records and the parser that reads each.
fn source(name: &str) -> (Vec<Vec<u8>>, Vec<Box<dyn Parser>>) {
    if name == "msgpack" {
        let records = msgpack_records();
        let parsers = records
            .iter()
            .map(|_| Box::new(Msgpack::new()) as Box<dyn Parser>)
            .collect();
        (records, parsers)
    } else {
        let records = otlp_records();
        let parsers = records
            .iter()
            .map(|_| {
                let parser = Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord").unwrap();
                Box::new(parser) as Box<dyn Parser>
            })
            .collect();
        (records, parsers)
    }
}

fn arm(name: &'static str, sink: &'static str) -> Arm {
    let arm = sizes::batch("W6", format!("{name}-{sink}"), move || {
        let (records, parsers) = source(name);
        eprintln!("instr_w6 {name}: {} records", records.len());
        let parsed: Vec<Fields<'_>> = records
            .iter()
            .zip(&parsers)
            .map(|(bytes, parser)| {
                let mut f = Fields::new();
                parser.parse(bytes, &mut f).unwrap();
                f
            })
            .collect();
        let schema: &'static Schema = Box::leak(Box::new(Schema::infer(parsed.iter())));
        let filter = numeric_filter(&parsed);
        drop(parsed);
        let len = records.len();
        if sink == "typed" {
            let mut out = RowSink::new(schema);
            warm_throwaway(|| {
                let mut spare = RowSink::new(schema);
                parsers[0].parse(&records[0], &mut spare).unwrap();
                spare.end_row();
            });
            sizes::pass(len, move |i| {
                parsers[i].parse(&records[i], &mut out).unwrap();
                out.end_row() as u64
            })
        } else {
            sizes::pass(len, move |i| {
                let mut fields = Fields::new();
                parsers[i].parse(&records[i], &mut fields).unwrap();
                fields.len() as u64 + u64::from(filter.eval_record(&fields) == Outcome::True)
            })
        }
    })
    .interference_sensitive(false);
    // The typed sink holds the rows the iterations put in it, so setup warms its code on a spare.
    if sink == "typed" {
        arm.non_resettable()
    } else {
        arm
    }
}

/// Each source through each sink.
#[must_use]
pub fn arms() -> Vec<Arm> {
    ["msgpack", "otlp"]
        .into_iter()
        .flat_map(|name| {
            ["typed", "fields"]
                .into_iter()
                .map(move |sink| arm(name, sink))
        })
        .collect()
}
