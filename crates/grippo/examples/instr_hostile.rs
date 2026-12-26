// Project:   grippo
// File:      crates/grippo/examples/instr_hostile.rs
// Purpose:   Hostile inputs at two sizes, 8x apart, so a count that grows faster than the input shows
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each workload has an arm at `n` and at `8n`. Linear work costs about 8 times as many
//! instructions at `8n`, and work that rereads its input from each position about 64.
//!
//! - `fields-walk-{n}`: a `kv` line of `n` distinct keys, opened as a layered record and walked.
//! - `octet-digits-{n}`: `n` ASCII digits pushed one byte at a time through an octet-counted
//!   scanner, the way a slow sender delivers a count that never ends.
//! - `snappy-raw-{n}`: a raw snappy block of `n` bytes of JSON lines, decoded.
//! - `yaml-anchors-{n}`: a YAML list of `n` services sharing anchored limits, parsed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::fmt::Write;
use std::process::ExitCode;

use grippo::decode::{Codec, Decoder};
use grippo::format::Formats;
use grippo::format::yaml::Yaml;
use grippo::framing::{ScanStep, Scanner, StreamConfig, StreamSplit};
use grippo::parse::{Fields, Parser};
use grippo::record::{LayerCache, LayerPlan, Record, Walk};
use instr::{Arm, Iteration};

fn many_keys(n: usize) -> Vec<u8> {
    let keys: Vec<String> = (0..n).map(|k| format!("k{k}=1")).collect();
    keys.join(" ").into_bytes()
}

fn fields_walk(n: usize) -> Arm {
    Arm::new(format!("fields-walk-{n}"), move || -> Iteration {
        let line = many_keys(n);
        let layers = LayerPlan::from_chain("kv", &Formats::stock()).unwrap();
        {
            let cache = LayerCache::new();
            let layered = layers.open(&line, &cache).unwrap();
            let mut at = 0;
            layered
                .walk(|node| {
                    let (key, value) = (node.key.as_deref(), layered.text(node.at).unwrap());
                    assert!(
                        key == Some(&*format!("k{at}")) && value == "1",
                        "fields-walk-{n}: key {at} walks as {key:?}={value:?}"
                    );
                    at += 1;
                })
                .unwrap();
            assert_eq!(at, n, "fields-walk-{n}: keys walked");
        }
        Box::new(move |_| {
            let cache = LayerCache::new();
            let layered = layers.open(&line, &cache).unwrap();
            let mut visited = 0_u64;
            layered.walk(|_| visited += 1).unwrap();
            visited
        })
    })
}

fn octet_digits(n: usize) -> Arm {
    Arm::new(format!("octet-digits-{n}"), move || -> Iteration {
        let digits = vec![b'7'; n];
        let mut config = StreamConfig::default();
        config.split = StreamSplit::OctetCounted;
        let mut scanner = Scanner::new(&config);
        for end in 1..=digits.len() {
            let step = scanner.next(&digits[..end], false);
            assert!(
                step == ScanStep::Need,
                "octet-digits-{n}: byte {end} gives {step:?}"
            );
        }
        Box::new(move |_| {
            let mut scanner = Scanner::new(&config);
            let (mut start, mut steps) = (0, 0_u64);
            for end in 1..=digits.len() {
                let buf = &digits[start..end];
                let step = scanner.next(buf, false);
                if step != ScanStep::Need {
                    start += step.consume(buf);
                    steps += 1;
                }
            }
            steps
        })
    })
}

fn snappy_raw(n: usize) -> Arm {
    Arm::new(format!("snappy-raw-{n}"), move || -> Iteration {
        let line: &[u8] = br#"{"ts":"2026-12-01T09:15:02.118Z","host":"web-07","status":200}"#;
        let plain: Vec<u8> = line.iter().copied().cycle().take(n).collect();
        let block = snap::raw::Encoder::new().compress_vec(&plain).unwrap();
        let decoder = Decoder::new(Codec::SnappyRaw);
        let mut out = Vec::with_capacity(n);
        let mut whole = Vec::new();
        decoder.decode(&block, &mut whole).unwrap();
        assert!(
            whole == plain,
            "snappy-raw-{n}: the block doesn't decode to its input"
        );
        Box::new(move |_| {
            out.clear();
            decoder.decode(&block, &mut out).unwrap();
            u64::try_from(out.len()).unwrap()
        })
    })
}

/// `n` services, every fifth anchoring its limits and the next four aliasing them.
fn yaml_anchors(n: usize) -> Arm {
    Arm::new(format!("yaml-anchors-{n}"), move || -> Iteration {
        let mut doc = String::from("services:\n");
        for i in 0..n {
            let limits = if i % 5 == 0 {
                format!("&l{i} {{cpu: {i}m, memory: 256Mi, replicas: 3}}")
            } else {
                format!("*l{}", i - i % 5)
            };
            writeln!(
                doc,
                "  - {{name: svc{i}, image: web:1.4.{i}, limits: {limits}}}"
            )
            .unwrap();
        }
        let yaml = Yaml::new();
        let mut read = Fields::new();
        yaml.parse(doc.as_bytes(), &mut read).unwrap();
        let services = read.get("services").map(|v| v.bytes).unwrap();
        let got: serde_json::Value = serde_json::from_slice(&services).unwrap();
        let want: Vec<_> = (0..n)
            .map(|i| {
                let cpu = format!("{}m", i - i % 5);
                let limits = serde_json::json!({"cpu": cpu, "memory": "256Mi", "replicas": 3});
                let (name, image) = (format!("svc{i}"), format!("web:1.4.{i}"));
                serde_json::json!({"name": name, "image": image, "limits": limits})
            })
            .collect();
        assert!(
            got == serde_json::Value::from(want) && read.len() == 1,
            "yaml-anchors-{n}: reads {got}"
        );
        Box::new(move |_| {
            let mut out = Fields::new();
            yaml.parse(doc.as_bytes(), &mut out).unwrap();
            u64::try_from(out.len()).unwrap()
        })
    })
}

fn main() -> ExitCode {
    let arms = vec![
        fields_walk(50_000),
        fields_walk(400_000),
        octet_digits(16_384),
        octet_digits(131_072),
        snappy_raw(4_096),
        snappy_raw(65_536),
        yaml_anchors(50),
        yaml_anchors(400),
    ];
    instr::run("instr_hostile", &arms)
}
