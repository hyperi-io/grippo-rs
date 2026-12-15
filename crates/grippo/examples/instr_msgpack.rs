// Project:   grippo
// File:      crates/grippo/examples/instr_msgpack.rs
// Purpose:   The MessagePack parser against rmpv, the crate it wraps, over corpus maps
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every map in the msgpack test suite and every JSON
//! corpus object encoded as `MessagePack`, and sums the bytes of its fields:
//!
//! - `grippo`: `Msgpack` reading a map.
//! - `rmpv`: the crate's `ValueRef` walked into the same sink by the same
//!   rules, a map's keys under its prefix through `key_part`, an array of two
//!   or more scalars as its elements under its key, any other array and an
//!   empty map as one JSON field of their text, `nil` writing nothing.
//!
//! Before either arm runs, the two are held to the same fields, map by map.
//! Run `instr_msgpack grippo 2000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_msgpack --features format-msgpack`.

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

use bounds::Bounds;
use count::{Collect, Count};
use grippo::format::msgpack::Msgpack;
use grippo::number::Number;
use grippo::parse::{FieldSink, FieldValue, Hint, Parser};
use grippo::path::key_part;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use json_text::JsonText;
use rmpv::{Integer, Value, ValueRef};

const fn is_map(bytes: &[u8]) -> bool {
    matches!(bytes.first(), Some(0x80..=0x8f | 0xde | 0xdf))
}

/// A JSON value as `MessagePack`.
fn value(json: serde_json::Value) -> Value {
    match json {
        serde_json::Value::Null => Value::Nil,
        serde_json::Value::Bool(b) => Value::Boolean(b),
        serde_json::Value::Number(n) => n.as_i64().map_or_else(
            || {
                n.as_u64()
                    .map_or_else(|| Value::F64(n.as_f64().unwrap()), Value::from)
            },
            Value::from,
        ),
        serde_json::Value::String(s) => Value::from(s),
        serde_json::Value::Array(items) => Value::Array(items.into_iter().map(value).collect()),
        serde_json::Value::Object(map) => Value::Map(
            map.into_iter()
                .map(|(k, v)| (Value::from(k), value(v)))
                .collect(),
        ),
    }
}

/// The suite's maps, and each JSON corpus object, or object in a top-level
/// array, encoded.
fn maps() -> Vec<Vec<u8>> {
    let mut maps = Vec::new();
    corpus::for_each_record("msgpack", |r| {
        let suite: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
        for case in suite
            .as_object()
            .unwrap()
            .values()
            .flat_map(|c| c.as_array().unwrap())
        {
            for hex in case["msgpack"].as_array().unwrap() {
                let bytes: Vec<u8> = hex
                    .as_str()
                    .unwrap()
                    .split('-')
                    .map(|b| u8::from_str_radix(b, 16).unwrap())
                    .collect();
                if is_map(&bytes) {
                    maps.push(bytes);
                }
            }
        }
    });
    for (_, _, bytes) in corpus::files("json") {
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let objects = match json {
            serde_json::Value::Array(items) => items,
            one => vec![one],
        };
        for object in objects.into_iter().filter(serde_json::Value::is_object) {
            let mut bytes = Vec::new();
            rmpv::encode::write_value(&mut bytes, &value(object)).unwrap();
            maps.push(bytes);
        }
    }
    maps
}

fn float(name: &str, f: f64, out: &mut dyn FieldSink<'_>) {
    if f.is_finite() {
        out.number(name, Number::Float(f));
    } else {
        out.field(
            name,
            FieldValue::owned(f.to_string().into_bytes(), Hint::Text),
        );
    }
}

fn integer(n: Integer) -> Number {
    n.as_i64().map_or_else(
        || Number::from_u64(n.as_u64().unwrap_or_default()),
        Number::Int,
    )
}

fn key<'a>(k: &ValueRef<'a>) -> Cow<'a, str> {
    match k {
        ValueRef::String(s) => Cow::Borrowed(s.into_str().unwrap()),
        ValueRef::Integer(n) => Cow::Owned(n.to_string()),
        ValueRef::Boolean(b) => Cow::Owned(b.to_string()),
        ValueRef::F32(f) => Cow::Owned(format!("{f:?}")),
        ValueRef::F64(f) => Cow::Owned(format!("{f:?}")),
        _ => unreachable!("no corpus map has another key"),
    }
}

/// `value` as JSON text.
fn json(out: &mut JsonText, value: ValueRef<'_>) {
    match value {
        ValueRef::Nil => out.raw("null"),
        ValueRef::Boolean(b) => out.raw(if b { "true" } else { "false" }),
        ValueRef::Integer(n) => out.number(integer(n)),
        ValueRef::F32(f) => out.float(f64::from(f)),
        ValueRef::F64(f) => out.float(f),
        ValueRef::String(s) => out.string(s.as_bytes()),
        ValueRef::Binary(b) | ValueRef::Ext(_, b) => out.string(b),
        ValueRef::Array(items) => out.array(items, json),
        ValueRef::Map(entries) => out.object(
            entries.into_iter().map(|(k, v)| (key(&k).into_owned(), v)),
            json,
        ),
    }
}

/// A list or an empty map below the root, as one field of its JSON text.
fn whole(
    name: Option<&str>,
    value: ValueRef<'_>,
    bounds: &mut Bounds,
    out: &mut dyn FieldSink<'_>,
) {
    let Some(name) = name else { return };
    bounds.charge(name);
    let mut text = JsonText::default();
    json(&mut text, value);
    out.field(name, FieldValue::owned(text.finish(), Hint::Json));
}

/// Whether an array is written element by element: it holds two or more
/// values, and none is a `nil`, an array or a map.
fn each_scalar(items: &[ValueRef<'_>]) -> bool {
    items.len() >= 2
        && items
            .iter()
            .all(|i| !matches!(i, ValueRef::Nil | ValueRef::Array(_) | ValueRef::Map(_)))
}

/// `value` under `name`, the root map having none.
fn walk<'a>(
    name: Option<&str>,
    value: ValueRef<'a>,
    bounds: &mut Bounds,
    out: &mut dyn FieldSink<'a>,
) {
    match value {
        ValueRef::Map(entries) if !entries.is_empty() => {
            bounds.open(name);
            if let Some(name) = name {
                out.push_prefix(name);
                out.push_prefix(".");
            }
            for (k, v) in entries {
                walk(Some(&key_part(key(&k))), v, bounds, out);
            }
            if name.is_some() {
                out.pop_prefix();
                out.pop_prefix();
            }
            bounds.close(name);
        }
        ValueRef::Array(items) if each_scalar(&items) => {
            bounds.open(None);
            for item in items {
                walk(name, item, bounds, out);
            }
            bounds.close(None);
        }
        list @ (ValueRef::Array(_) | ValueRef::Map(_)) => whole(name, list, bounds, out),
        scalar => {
            let Some(name) = name else { return };
            if !matches!(scalar, ValueRef::Nil) {
                bounds.charge(name);
            }
            match scalar {
                ValueRef::Boolean(b) => {
                    let text: &'static [u8] = if b { b"true" } else { b"false" };
                    out.field(name, FieldValue::borrowed(text, Hint::Bool));
                }
                ValueRef::Integer(n) => out.number(name, integer(n)),
                ValueRef::F32(f) => float(name, f64::from(f), out),
                ValueRef::F64(f) => float(name, f, out),
                ValueRef::String(s) => {
                    let value = s.into_str().map_or_else(
                        || FieldValue::owned(s.into_bytes(), Hint::Text),
                        |text| FieldValue::borrowed(text.as_bytes(), Hint::Text),
                    );
                    out.field(name, value);
                }
                ValueRef::Binary(b) | ValueRef::Ext(_, b) => {
                    out.field(name, FieldValue::borrowed(b, Hint::Text));
                }
                ValueRef::Nil | ValueRef::Map(_) | ValueRef::Array(_) => {}
            }
        }
    }
}

fn rmpv_read<'a>(map: &'a [u8], out: &mut dyn FieldSink<'a>) {
    let mut rest = map;
    let value = rmpv::decode::read_value_ref_with_max_depth(&mut rest, 64).unwrap();
    assert!(rest.is_empty(), "bytes after the map");
    black_box(out.mark());
    walk(None, value, &mut Bounds::new(map.len()), out);
}

/// Holds rmpv alone to grippo's fields before either arm is counted.
fn same_fields() {
    let maps = maps();
    assert_ne!(maps.len(), 0, "the corpus has no input");
    for map in &maps {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        Msgpack::new().parse(map, &mut ours).unwrap();
        rmpv_read(map, &mut theirs);
        assert_eq!(ours, theirs, "{map:02x?}");
    }
}

fn main() -> ExitCode {
    same_fields();
    let arms = vec![
        Arm::new("grippo", || {
            let (msgpack, maps) = (Msgpack::new(), maps());
            eprintln!("grippo reads {} maps", maps.len());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for map in &maps {
                    msgpack.parse(map, &mut out).unwrap();
                }
                out.0
            });
            iteration
        }),
        Arm::new("rmpv", || {
            let maps = maps();
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for map in &maps {
                    rmpv_read(map, &mut out);
                }
                out.0
            });
            iteration
        }),
    ];
    instr::run("instr_msgpack", &arms)
}
