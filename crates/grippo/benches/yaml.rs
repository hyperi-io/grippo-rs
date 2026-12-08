// Project:   grippo
// File:      crates/grippo/benches/yaml.rs
// Purpose:   The two YAML readers the yaml layer chose between, on the same documents
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each document read whole by each YAML crate, its scalars counted:
//!
//! - `saphyr`: saphyr-parser's events, the rival.
//! - `noyalib`: noyalib's borrowed value tree, the reader `format::yaml` walks.
//! - `layer`: `format::yaml::Yaml` writing the document's fields.
//!
//! Documents: a container deployment manifest, a flat config of 60 keys, and
//! a list of 200 small maps.
//!
//! Run with `cargo bench --bench yaml --features format-yaml`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]

use std::fmt::Write as _;
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use grippo::format::yaml::Yaml;
use grippo::parse::{Fields, Parser};
use noyalib::borrowed::{BorrowedValue, from_str_borrowed};
use saphyr_parser::{Event, Parser as Events};

const MANIFEST: &str = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
  labels:
    app.kubernetes.io/name: web
    tier: frontend
spec:
  replicas: 3
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: registry.example.com/web:1.4.2
          ports:
            - containerPort: 8080
              protocol: TCP
          env:
            - name: LOG_LEVEL
              value: info
            - name: TIMEOUT
              value: \"30s\"
          resources:
            limits: {cpu: 500m, memory: 256Mi}
          readinessProbe:
            httpGet: {path: /healthz, port: 8080}
            periodSeconds: 10
";

fn flat() -> String {
    let mut doc = String::new();
    for i in 0..60 {
        writeln!(doc, "key_{i}: value number {i} # note").unwrap();
    }
    doc
}

fn list() -> String {
    let mut doc = String::from("events:\n");
    for i in 0..200 {
        writeln!(
            doc,
            "  - {{id: {i}, host: web{i:02}, ok: true, took: 0.{i}, msg: 'request done'}}"
        )
        .unwrap();
    }
    doc
}

fn saphyr(doc: &str) -> usize {
    Events::new_from_str(doc)
        .map(Result::unwrap)
        .filter(|(e, _)| matches!(e, Event::Scalar(..)))
        .count()
}

fn count(value: &BorrowedValue<'_>) -> usize {
    match value {
        BorrowedValue::Mapping(map) => map.iter().map(|(_, v)| 1 + count(v)).sum(),
        BorrowedValue::Sequence(items) => items.iter().map(count).sum(),
        _ => 1,
    }
}

fn noyalib(doc: &str) -> usize {
    count(&from_str_borrowed(doc).unwrap())
}

fn bench(c: &mut Criterion) {
    let docs = [
        ("manifest", MANIFEST.to_owned()),
        ("flat", flat()),
        ("list", list()),
    ];
    let layer = Yaml::new();
    let mut group = c.benchmark_group("yaml");
    for (name, doc) in &docs {
        group.bench_function(format!("saphyr/{name}"), |b| {
            b.iter(|| saphyr(black_box(doc)));
        });
        group.bench_function(format!("noyalib/{name}"), |b| {
            b.iter(|| noyalib(black_box(doc)));
        });
        group.bench_function(format!("layer/{name}"), |b| {
            b.iter(|| {
                let mut out = Fields::new();
                layer.parse(black_box(doc.as_bytes()), &mut out).unwrap();
                out.len()
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
