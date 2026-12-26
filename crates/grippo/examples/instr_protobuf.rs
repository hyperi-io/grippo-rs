// Project:   grippo
// File:      crates/grippo/examples/instr_protobuf.rs
// Purpose:   The OTLP protobuf parser against prost-reflect, the crate it wraps, over the OTLP logs corpus
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every `LogRecord` in the OTLP logs corpus (the
//! OpenTelemetry logs example and the collector-contrib tests' expected log
//! output), encoded as protobuf, and sums the bytes of its fields:
//!
//! - `grippo`: `Protobuf::otlp` reading a `LogRecord`.
//! - `prost-reflect`: the crate's `DynamicMessage` walked into the same sink
//!   by OTLP/JSON's naming: JSON field names, ids in hex, other bytes in
//!   base64, enums as numbers, a map's keys in order. A repeated field of two
//!   or more scalars is its elements under its name, and any other repeated
//!   field and an empty message are one JSON field of their text, 64-bit
//!   integers in it as strings.
//! - `decode`: prost-reflect's decode alone, with no walk, to split the
//!   `prost-reflect` arm's cost. It does less than grippo, so it is no
//!   comparison.
//! - `frame`: `FramingPlan` cutting each export of the corpus into its log
//!   records, each with its resource and scope as context, a new state each
//!   export.
//! - `frame-json`: `frame` over the same exports as OTLP/JSON.
//!
//! Before either arm runs, the two are held to the same fields, record by
//! record. Run `instr_protobuf grippo 100000` under
//! `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_protobuf --features format-otlp,format-ndjson`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/bounds.rs"]
mod bounds;
#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;
#[path = "common/json_text.rs"]
mod json_text;

use std::borrow::Cow;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bounds::Bounds;
use count::{Collect, Count};
use grippo::format::protobuf::Protobuf;
use grippo::framing::{FrameState, FramingConfig, FramingPlan, otlp_pool};
use grippo::number::Number;
use grippo::parse::{FieldSink, FieldValue, Hint, Parser};
use grippo::path::key_part;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use json_text::{JsonText, float_field};
use prost_reflect::prost::Message as _;
use prost_reflect::{DynamicMessage, FieldDescriptor, MapKey, MessageDescriptor, Value};

const LOG_RECORD: &str = "opentelemetry.proto.logs.v1.LogRecord";

fn descriptor(name: &str) -> MessageDescriptor {
    otlp_pool().get_message_by_name(name).unwrap()
}

/// The messages of the repeated message field `name`.
fn list(m: &DynamicMessage, name: &str) -> Vec<DynamicMessage> {
    let value = m.get_field_by_name(name).unwrap();
    value
        .as_list()
        .unwrap()
        .iter()
        .map(|v| v.as_message().unwrap().clone())
        .collect()
}

/// OTLP/JSON writes ids in hex where protobuf's JSON mapping reads base64.
fn ids_to_base64(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                match item {
                    serde_json::Value::String(hex) if key == "traceId" || key == "spanId" => {
                        let bytes: Vec<u8> = (0..hex.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                            .collect();
                        *hex = STANDARD.encode(bytes);
                    }
                    _ => ids_to_base64(item),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(ids_to_base64),
        _ => {}
    }
}

/// Each export of the OTLP logs corpus, JSON and YAML, as OTLP/JSON.
fn json_exports() -> Vec<serde_json::Value> {
    let mut exports = Vec::new();
    corpus::for_each_record("otlp-logs", |r| {
        exports.push(serde_json::from_slice(r.bytes).unwrap());
    });
    corpus::for_each_record("otlp-logs-yaml", |r| {
        exports.push(noyalib::from_str(std::str::from_utf8(r.bytes).unwrap()).unwrap());
    });
    exports
}

/// Each of [`json_exports`] as a `LogsData`.
fn exports() -> Vec<DynamicMessage> {
    let read = |mut json| {
        ids_to_base64(&mut json);
        let logs = descriptor("opentelemetry.proto.logs.v1.LogsData");
        DynamicMessage::deserialize(logs, json).unwrap()
    };
    json_exports().into_iter().map(read).collect()
}

/// `plan` over each of `exports`, a new state each, every frame held to the corpus's record
/// first as `read` decodes it.
fn framed(
    config: FramingConfig,
    exports: Vec<Vec<u8>>,
    read: fn(&[u8]) -> DynamicMessage,
) -> Iteration {
    let (plan, now) = (FramingPlan::new(config).unwrap(), Instant::now());
    let mut frames = Vec::new();
    for export in &exports {
        plan.frame(export, &mut FrameState::default(), now, &mut frames)
            .unwrap();
    }
    let records = records();
    assert_eq!(frames.len(), records.len(), "a record a frame");
    for (frame, record) in frames.iter().zip(records) {
        assert_eq!(read(&frame.bytes).encode_to_vec(), record);
        assert!(!frame.context.is_empty(), "a frame with no resource");
    }
    Box::new(move |_| {
        let (mut frames, mut sum) = (Vec::new(), 0);
        for export in &exports {
            frames.clear();
            let mut state = FrameState::default();
            plan.frame(black_box(export), &mut state, now, &mut frames)
                .unwrap();
            sum += frames
                .iter()
                .map(|f| (f.bytes.len() + f.context.len()) as u64)
                .sum::<u64>();
        }
        sum
    })
}

/// Each `LogRecord` of the OTLP logs corpus, encoded.
fn records() -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for data in exports() {
        for resource in list(&data, "resource_logs") {
            for scope in list(&resource, "scope_logs") {
                for record in list(&scope, "log_records") {
                    records.push(record.encode_to_vec());
                }
            }
        }
    }
    records
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
        .collect()
}

fn map_key(key: &MapKey) -> String {
    match key {
        MapKey::Bool(b) => b.to_string(),
        MapKey::I32(n) => n.to_string(),
        MapKey::I64(n) => n.to_string(),
        MapKey::U32(n) => n.to_string(),
        MapKey::U64(n) => n.to_string(),
        MapKey::String(s) => s.clone(),
    }
}

/// A field's JSON name, borrowed from its descriptor.
struct JsonName(FieldDescriptor);

impl AsRef<str> for JsonName {
    fn as_ref(&self) -> &str {
        self.0.json_name()
    }
}

/// `value` as JSON text. `id` when it is a trace, span or parent span id.
fn json(out: &mut JsonText, value: &Value, id: bool) {
    match value {
        Value::Bool(b) => out.raw(if *b { "true" } else { "false" }),
        Value::I32(n) | Value::EnumNumber(n) => out.number(Number::Int(i64::from(*n))),
        Value::I64(n) => out.quoted(Number::Int(*n)),
        Value::U32(n) => out.number(Number::Int(i64::from(*n))),
        Value::U64(n) => out.quoted(Number::from_u64(*n)),
        Value::F32(f) => out.float(f64::from(*f)),
        Value::F64(f) => out.float(*f),
        Value::String(s) => out.string(s.as_bytes()),
        Value::Bytes(b) if id => out.string(&hex(b)),
        Value::Bytes(b) => out.string(STANDARD.encode(b).as_bytes()),
        Value::Message(m) => out.object(
            m.fields().map(|(field, item)| {
                let id = matches!(field.name(), "trace_id" | "span_id" | "parent_span_id");
                (JsonName(field), (item, id))
            }),
            |out, (item, id)| json(out, item, id),
        ),
        Value::List(items) => out.array(items, |out, item| json(out, item, id)),
        Value::Map(entries) => {
            let mut sorted: Vec<(&MapKey, &Value)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            out.object(
                sorted.into_iter().map(|(key, item)| (map_key(key), item)),
                |out, item| json(out, item, false),
            );
        }
    }
}

/// A repeated field or an empty message below the root, as one field of its
/// JSON text.
fn whole(name: &str, value: &Value, id: bool, bounds: &mut Bounds, out: &mut dyn FieldSink<'_>) {
    bounds.charge(name);
    let mut text = JsonText::default();
    json(&mut text, value, id);
    out.field(name, FieldValue::owned(text.finish(), Hint::Json));
}

/// Whether a repeated field is written element by element: it holds two or
/// more values, and none is a message, a list or a map.
fn each_scalar(items: &[Value]) -> bool {
    items.len() >= 2
        && items
            .iter()
            .all(|i| !matches!(i, Value::Message(_) | Value::List(_) | Value::Map(_)))
}

/// `value` under `name`. `id` when it is a trace, span or parent span id.
fn walk(name: &str, value: &Value, id: bool, bounds: &mut Bounds, out: &mut dyn FieldSink<'_>) {
    if !matches!(value, Value::Message(_) | Value::List(_) | Value::Map(_)) {
        bounds.charge(name);
    }
    match value {
        Value::Bool(b) => {
            let text: &'static [u8] = if *b { b"true" } else { b"false" };
            out.field(name, FieldValue::borrowed(text, Hint::Bool));
        }
        Value::I32(n) | Value::EnumNumber(n) => out.number(name, Number::Int(i64::from(*n))),
        Value::I64(n) => out.number(name, Number::Int(*n)),
        Value::U32(n) => out.number(name, Number::Int(i64::from(*n))),
        Value::U64(n) => out.number(name, Number::from_u64(*n)),
        Value::F32(f) => float_field(name, f64::from(*f), out),
        Value::F64(f) => float_field(name, *f, out),
        Value::String(s) => out.field_copy(name, s.as_bytes(), Hint::Text),
        Value::Bytes(b) if id => out.field(name, FieldValue::owned(hex(b), Hint::Text)),
        Value::Bytes(b) => {
            out.field(
                name,
                FieldValue::owned(STANDARD.encode(b).into_bytes(), Hint::Text),
            );
        }
        Value::Message(m) if m.fields().next().is_none() => whole(name, value, id, bounds, out),
        Value::Message(m) => {
            bounds.open(Some(name));
            out.push_prefix(name);
            out.push_prefix(".");
            message(m, bounds, out);
            out.pop_prefix();
            out.pop_prefix();
            bounds.close(Some(name));
        }
        Value::List(items) if each_scalar(items) => {
            bounds.open(None);
            for item in items {
                walk(name, item, id, bounds, out);
            }
            bounds.close(None);
        }
        Value::List(_) => whole(name, value, id, bounds, out),
        Value::Map(entries) => {
            let mut sorted: Vec<(&MapKey, &Value)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            bounds.open(Some(name));
            out.push_prefix(name);
            out.push_prefix(".");
            for (key, item) in sorted {
                walk(
                    &key_part(Cow::Owned(map_key(key))),
                    item,
                    false,
                    bounds,
                    out,
                );
            }
            out.pop_prefix();
            out.pop_prefix();
            bounds.close(Some(name));
        }
    }
}

fn message(m: &DynamicMessage, bounds: &mut Bounds, out: &mut dyn FieldSink<'_>) {
    for (field, value) in m.fields() {
        let id = matches!(field.name(), "trace_id" | "span_id" | "parent_span_id");
        walk(
            &key_part(Cow::Borrowed(field.json_name())),
            value,
            id,
            bounds,
            out,
        );
    }
}

fn prost_read(descriptor: &MessageDescriptor, record: &[u8], out: &mut dyn FieldSink<'_>) {
    let decoded = DynamicMessage::decode(descriptor.clone(), record).unwrap();
    let mut bounds = Bounds::new(record.len());
    black_box(out.mark());
    bounds.open(None);
    message(&decoded, &mut bounds, out);
    bounds.close(None);
}

/// Holds prost-reflect alone to grippo's fields before either arm is counted.
fn same_fields() {
    let (otlp, record, records) = (
        Protobuf::otlp(LOG_RECORD).unwrap(),
        descriptor(LOG_RECORD),
        records(),
    );
    assert_ne!(records.len(), 0, "the corpus has no input");
    for bytes in &records {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        otlp.parse(bytes, &mut ours).unwrap();
        prost_read(&record, bytes, &mut theirs);
        assert_ne!(ours.0.len(), 0, "grippo wrote no field");
        assert_eq!(ours, theirs);
    }
}

fn main() -> ExitCode {
    corpus::committed_only();
    same_fields();
    let arms = vec![
        Arm::new("grippo", || {
            let (otlp, records) = (Protobuf::otlp(LOG_RECORD).unwrap(), records());
            eprintln!("grippo reads {} records", records.len());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for bytes in &records {
                    otlp.parse(bytes, &mut out).unwrap();
                }
                out.0
            });
            iteration
        }),
        Arm::new("prost-reflect", || {
            let (record, records) = (descriptor(LOG_RECORD), records());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for bytes in &records {
                    prost_read(&record, bytes, &mut out);
                }
                out.0
            });
            iteration
        }),
        Arm::new("decode", || {
            let (record, records) = (descriptor(LOG_RECORD), records());
            let iteration: Iteration = Box::new(move |_| {
                for bytes in &records {
                    black_box(DynamicMessage::decode(record.clone(), bytes.as_slice()).unwrap());
                }
                records.len() as u64
            });
            iteration
        }),
        Arm::new("frame", || {
            let exports = exports().into_iter().map(|e| e.encode_to_vec());
            framed(FramingConfig::OtlpProtobuf, exports.collect(), |frame| {
                DynamicMessage::decode(descriptor(LOG_RECORD), frame).unwrap()
            })
        }),
        Arm::new("frame-json", || {
            let exports = json_exports().into_iter();
            let texts = exports.map(|e| serde_json::to_vec(&e).unwrap());
            framed(FramingConfig::OtlpJson, texts.collect(), |frame| {
                let mut json = serde_json::from_slice(frame).unwrap();
                ids_to_base64(&mut json);
                DynamicMessage::deserialize(descriptor(LOG_RECORD), json).unwrap()
            })
        }),
    ];
    instr::run("instr_protobuf", &arms)
}
