// Project:   grippo
// File:      crates/grippo/benches/decode.rs
// Purpose:   The decoding layers: each codec by input size, and a decode chain
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each decoder on a log-like JSON payload of 1 KiB and 64 KiB, encoded its
//! way:
//!
//! - `base64` and `base64_crate`: grippo's vector steps against the `base64`
//!   crate's decoder, on the same text.
//! - `base64_wrapped`: the same text wrapped at 76 columns, read with
//!   `skip_whitespace`, a byte at a time.
//! - `hex`: vector steps.
//! - `gzip`, `zlib`, `zstd`, `snappy`: the crates behind each feature.
//!
//! `chain` parses a JSON record whose `payload` is base64 of a gzip of a
//! JSON record, `ndjson > field("payload"):base64 > gzip > ndjson`, against
//! the same inner record parsed with no decode, so the difference is what the
//! two decodes and the field copies out of the decoded bytes cost.
//!
//! Run with `cargo bench --bench decode`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench that can't build its inputs is a bench bug"
)]

use std::hint::black_box;
use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use grippo::decode::{Codec, Decoder};
use grippo::format;
use grippo::parse::{Fields, ParsePlan};

/// A JSON log record, repeated to about `len` bytes, one a line.
fn payload(len: usize) -> Vec<u8> {
    let record = br#"{"ts":"2026-12-01T09:15:02.118Z","host":"web-07","level":"info","path":"/api/v2/orders/81723","status":200,"bytes":5121,"ms":17.4,"agent":"curl/8.9.1"}"#;
    let mut out = Vec::with_capacity(len + record.len());
    while out.len() < len {
        out.extend_from_slice(record);
        out.push(b'\n');
    }
    out
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn snappy(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = snap::write::FrameEncoder::new(Vec::new());
    encoder.write_all(bytes).unwrap();
    encoder.into_inner().unwrap()
}

fn wrapped(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 76 + 1);
    for line in text.chunks(76) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out
}

fn codecs(c: &mut Criterion) {
    let wrapped_base64 = Decoder::new(Codec::Base64 {
        url_safe: false,
        skip_whitespace: true,
    });
    let mut group = c.benchmark_group("decode");
    for len in [1024_usize, 64 * 1024] {
        let plain = payload(len);
        let text = STANDARD.encode(&plain).into_bytes();
        let hex: Vec<u8> = plain
            .iter()
            .flat_map(|b| format!("{b:02x}").into_bytes())
            .collect();
        let inputs: Vec<(&str, Decoder, Vec<u8>)> = vec![
            (
                "base64",
                Decoder::new(Codec::Base64 {
                    url_safe: false,
                    skip_whitespace: false,
                }),
                text.clone(),
            ),
            ("base64_wrapped", wrapped_base64.clone(), wrapped(&text)),
            ("hex", Decoder::new(Codec::Hex), hex),
            ("gzip", Decoder::new(Codec::Gzip), gzip(&plain)),
            ("zlib", Decoder::new(Codec::Zlib), zlib(&plain)),
            (
                "zstd",
                Decoder::new(Codec::Zstd),
                zstd::encode_all(plain.as_slice(), 3).unwrap(),
            ),
            ("snappy", Decoder::new(Codec::Snappy), snappy(&plain)),
        ];
        group.throughput(Throughput::Bytes(plain.len() as u64));
        let mut out = Vec::new();
        for (name, decoder, input) in &inputs {
            out.clear();
            decoder.decode(input, &mut out).unwrap();
            assert_eq!(out, plain, "{name}");
            group.bench_with_input(BenchmarkId::new(*name, len), input, |b, input| {
                b.iter(|| {
                    out.clear();
                    decoder.decode(black_box(input), &mut out).unwrap();
                    black_box(out.len())
                });
            });
        }
        out.clear();
        STANDARD.decode_vec(&text, &mut out).unwrap();
        assert_eq!(out, plain, "base64_crate");
        group.bench_with_input(BenchmarkId::new("base64_crate", len), &text, |b, text| {
            b.iter(|| {
                out.clear();
                STANDARD.decode_vec(black_box(text), &mut out).unwrap();
                black_box(out.len())
            });
        });
    }
    group.finish();
}

fn chain(c: &mut Criterion) {
    let parsers = format::Formats::stock();
    let decoding = ParsePlan::from_chain(
        r#"ndjson > field("payload"):base64 > gzip > ndjson"#,
        &parsers,
    )
    .unwrap();
    let plain = ParsePlan::from_chain(r#"ndjson > field("payload"):ndjson"#, &parsers).unwrap();
    let inner = payload(1);
    let inner = inner.strip_suffix(b"\n").unwrap();
    let encoded = STANDARD.encode(gzip(inner));
    let record = format!(r#"{{"source":"bucket-7","payload":"{encoded}"}}"#);
    let escaped = std::str::from_utf8(inner).unwrap().replace('"', "\\\"");
    let unencoded = format!(r#"{{"source":"bucket-7","payload":"{escaped}"}}"#);
    let mut scratch = decoding.scratch();
    let mut group = c.benchmark_group("decode_chain");
    for (name, plan, line, layers) in [
        ("base64_gzip_ndjson", &decoding, record.as_bytes(), 4),
        ("ndjson_in_a_string", &plain, unencoded.as_bytes(), 2),
    ] {
        let mut out = Fields::new();
        assert_eq!(
            plan.parse_with(line, &mut scratch, &mut out).layers(),
            layers,
            "{name}"
        );
        group.bench_function(name, |b| {
            b.iter(|| {
                let mut out = Fields::new();
                black_box(plan.parse_with(black_box(line), &mut scratch, &mut out));
                black_box(out.len())
            });
        });
    }
    group.finish();
}

criterion_group!(benches, codecs, chain);
criterion_main!(benches);
