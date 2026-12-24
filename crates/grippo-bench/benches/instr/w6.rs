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
//! - `fields`: a fresh `Fields` a record, then the numeric filter of [`over`], which takes one
//!   of the records.

use std::time::Instant;

use base64::Engine;
use grippo::expr::{Outcome, Program};
use grippo::format::msgpack::Msgpack;
use grippo::format::protobuf::Protobuf;
use grippo::framing::otlp_pool;
use grippo::framing::{FrameState, FramingConfig, FramingPlan};
use grippo::parse::{Fields, Parser};
use grippo_testkit::corpus;
use prost::Message;
use prost_reflect::DynamicMessage;

use crate::{sizes, w1};
use bench_harness::{Arm, select_all};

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

/// Each `flat15` record of W1, as `MessagePack`.
fn msgpack_records() -> Vec<Vec<u8>> {
    let twin = |record: &Vec<u8>| {
        let value: serde_json::Value = serde_json::from_slice(record).unwrap();
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &msgpack_of(&value)).unwrap();
        bytes
    };
    w1::records(&w1::SHAPES[0]).iter().map(twin).collect()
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
    out
}

/// The integer column a source's filter reads, and the value `int(column)` must be over.
#[must_use]
pub fn over(source: &str) -> (&'static str, i64) {
    match source {
        "msgpack" => ("ContextProcessId", 324_667_068),
        _ => ("severityNumber", 9),
    }
}

/// A source's records, and a parser for each.
fn source(name: &str) -> (&'static [Vec<u8>], Vec<Box<dyn Parser>>) {
    let msgpack = name == "msgpack";
    let records = if msgpack {
        msgpack_records()
    } else {
        otlp_records()
    };
    select_all(&records);
    let parser = |_: &Vec<u8>| -> Box<dyn Parser> {
        if msgpack {
            Box::new(Msgpack::new())
        } else {
            Box::new(Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord").unwrap())
        }
    };
    let parsers = records.iter().map(parser).collect();
    (Vec::leak(records), parsers)
}

fn arm(name: &'static str, sink: &'static str) -> Arm {
    sizes::batch("W6", format!("{name}-{sink}"), move || {
        let (records, parsers) = source(name);
        let len = records.len();
        if sink == "typed" {
            return w1::through(sink, len, move |i, out| {
                parsers[i].parse(&records[i], out).unwrap();
            });
        }
        let (column, least) = over(name);
        let filter = Program::compile(&format!("int({column}) > {least}")).unwrap();
        let run = move |fields: &mut Fields<'static>, i: usize| {
            *fields = Fields::new();
            parsers[i].parse(&records[i], fields).unwrap();
            fields.len() as u64 + u64::from(filter.eval_record(&*fields) == Outcome::True)
        };
        sizes::pass(len, Fields::new(), run, |fields, _, shown| {
            shown.fields(fields);
        })
    })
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
