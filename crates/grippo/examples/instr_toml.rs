// Project:   grippo
// File:      crates/grippo/examples/instr_toml.rs
// Purpose:   The TOML parser against the toml crate it wraps, over the toml-test valid files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every corpus file tagged `toml-valid` and sums the
//! bytes of its values:
//!
//! - `grippo`: `Toml` reading a file as one document.
//! - `toml`: the crate's `DeTable` walked into the same sink by the same
//!   rules, a table's keys under its prefix, an array of two or more scalars
//!   as its elements under its key, any other array and an empty table as one
//!   JSON field of their text, each key through `key_part`.
//!
//! Before either arm runs, the two are held to the same fields, file by
//! file. Run `instr_toml grippo 200` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_toml --features format-toml`.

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
use grippo::format::toml::Toml;
use grippo::number::{Number, number_from_hint};
use grippo::parse::{FieldSink, FieldValue, Hint, Parser};
use grippo::path::key_part;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use json_text::JsonText;
use toml::de::{DeInteger, DeTable, DeValue};

fn files() -> Vec<Vec<u8>> {
    corpus::files("toml-valid")
        .map(|(_, _, bytes)| bytes)
        .collect()
}

fn integer(name: &str, n: &DeInteger<'_>, out: &mut dyn FieldSink<'_>) {
    let digits = n.as_str();
    if n.radix() == 10 && digits.parse::<i64>().is_ok() {
        out.field_copy(name, digits.as_bytes(), Hint::Int);
    } else if let Ok(i) = i64::from_str_radix(digits, n.radix()) {
        out.number(name, Number::Int(i));
    } else {
        out.field_copy(name, n.to_string().as_bytes(), Hint::Text);
    }
}

/// `value` as JSON text.
fn json(out: &mut JsonText, value: DeValue<'_>) {
    match value {
        DeValue::String(s) => out.string(s.as_bytes()),
        DeValue::Integer(n) => match i64::from_str_radix(n.as_str(), n.radix()) {
            Ok(i) => out.number(Number::Int(i)),
            Err(_) => out.string(n.to_string().as_bytes()),
        },
        DeValue::Float(f) => match number_from_hint(f.as_str().as_bytes(), Hint::Float) {
            Some(number) => out.number(number),
            None => out.string(f.as_str().as_bytes()),
        },
        DeValue::Boolean(b) => out.raw(if b { "true" } else { "false" }),
        DeValue::Datetime(d) => out.string(d.to_string().as_bytes()),
        DeValue::Array(items) => out.array(items, |out, item| json(out, item.into_inner())),
        DeValue::Table(table) => out.object(
            table
                .into_iter()
                .map(|(k, v)| (k.into_inner(), v.into_inner())),
            json,
        ),
    }
}

/// A list or an empty table below the root, as one field of its JSON text.
fn whole(name: Option<&str>, value: DeValue<'_>, bounds: &mut Bounds, out: &mut dyn FieldSink<'_>) {
    let Some(name) = name else { return };
    bounds.charge(name);
    let mut text = JsonText::default();
    json(&mut text, value);
    out.field(name, FieldValue::owned(text.finish(), Hint::Json));
}

/// `value` under `name`, the root table having none.
fn walk<'a>(
    name: Option<&str>,
    value: DeValue<'a>,
    bounds: &mut Bounds,
    out: &mut dyn FieldSink<'a>,
) {
    match value {
        DeValue::Table(table) if !table.is_empty() => {
            bounds.open(name);
            if let Some(name) = name {
                out.push_prefix(name);
                out.push_prefix(".");
            }
            for (key, value) in table {
                walk(
                    Some(&key_part(key.into_inner())),
                    value.into_inner(),
                    bounds,
                    out,
                );
            }
            if name.is_some() {
                out.pop_prefix();
                out.pop_prefix();
            }
            bounds.close(name);
        }
        DeValue::Array(items)
            if items.len() >= 2
                && items
                    .iter()
                    .all(|i| !matches!(i.get_ref(), DeValue::Array(_) | DeValue::Table(_))) =>
        {
            bounds.open(None);
            for item in items {
                walk(name, item.into_inner(), bounds, out);
            }
            bounds.close(None);
        }
        list @ (DeValue::Array(_) | DeValue::Table(_)) => whole(name, list, bounds, out),
        scalar => {
            let Some(name) = name else { return };
            bounds.charge(name);
            match scalar {
                DeValue::String(Cow::Borrowed(s)) => {
                    out.field(name, FieldValue::borrowed(s.as_bytes(), Hint::Text));
                }
                DeValue::String(Cow::Owned(s)) => {
                    out.field(name, FieldValue::owned(s.into_bytes(), Hint::Text));
                }
                DeValue::Integer(n) => integer(name, &n, out),
                DeValue::Float(f) => {
                    let digits = f.as_str();
                    let special = digits.ends_with("inf") || digits.ends_with("nan");
                    let hint = if special { Hint::Text } else { Hint::Float };
                    out.field_copy(name, digits.as_bytes(), hint);
                }
                DeValue::Boolean(b) => {
                    let text: &'static [u8] = if b { b"true" } else { b"false" };
                    out.field(name, FieldValue::borrowed(text, Hint::Bool));
                }
                DeValue::Datetime(d) => {
                    let text = d.to_string().into_bytes();
                    out.field(name, FieldValue::owned(text, Hint::Timestamp));
                }
                DeValue::Table(_) | DeValue::Array(_) => unreachable!("matched above"),
            }
        }
    }
}

fn toml_read<'a>(bytes: &'a [u8], out: &mut dyn FieldSink<'a>) {
    let text = std::str::from_utf8(bytes).unwrap();
    let table = DeTable::parse(text).unwrap().into_inner();
    black_box(out.mark());
    walk(
        None,
        DeValue::Table(table),
        &mut Bounds::new(text.len()),
        out,
    );
}

/// Holds the toml crate alone to grippo's fields before either arm is
/// counted.
fn same_fields() {
    let files = files();
    assert_ne!(files.len(), 0, "the corpus has no input");
    for file in &files {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        Toml::new().parse(file, &mut ours).unwrap();
        toml_read(file, &mut theirs);
        assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(file));
    }
}

fn main() -> ExitCode {
    corpus::committed_only();
    same_fields();
    let arms = vec![
        Arm::new("grippo", || {
            let (toml, files) = (Toml::new(), files());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for file in &files {
                    toml.parse(file, &mut out).unwrap();
                }
                out.0
            });
            iteration
        }),
        Arm::new("toml", || {
            let files = files();
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for file in &files {
                    toml_read(file, &mut out);
                }
                out.0
            });
            iteration
        }),
    ];
    instr::run("instr_toml", &arms)
}
