// Project:   grippo
// File:      crates/grippo/benches/ua.rs
// Purpose:   uap-core's rules on grippo against ua-parser, per domain and all three
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Every string of uap-core's test files, read with uap-core's own rules:
//!
//! - `ua/user_agent`, `ua/os`, `ua/device`: one domain's lookup over that
//!   domain's test strings.
//! - `ua/all3`: all three lookups over every test string.
//!
//! Each group has a `grippo` arm and a `ua-parser` arm, ua-parser 0.2.2 on
//! the same rules. uap-core stays out of this repository: the bench reads
//! it from the directory `GRIPPO_UAP_CORE` names, and does nothing without it.
//!
//! Run with `env GRIPPO_UAP_CORE=<uap-core dir> cargo bench --bench ua --features ua`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a bench that can't load its inputs is a bench bug"
)]

use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::Tier;
use grippo::ua::{Domain, Rules, UaParser};
use serde::Deserialize;

#[derive(Deserialize)]
struct TestFile {
    test_cases: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    user_agent_string: String,
}

const FILES: [(Domain, &str); 8] = [
    (Domain::UserAgent, "tests/test_ua.yaml"),
    (
        Domain::UserAgent,
        "test_resources/firefox_user_agent_strings.yaml",
    ),
    (Domain::UserAgent, "test_resources/pgts_browser_list.yaml"),
    (
        Domain::UserAgent,
        "test_resources/opera_mini_user_agent_strings.yaml",
    ),
    (
        Domain::UserAgent,
        "test_resources/podcasting_user_agent_strings.yaml",
    ),
    (Domain::Os, "tests/test_os.yaml"),
    (Domain::Os, "test_resources/additional_os_tests.yaml"),
    (Domain::Device, "tests/test_device.yaml"),
];

const fn name(d: Domain) -> &'static str {
    match d {
        Domain::UserAgent => "user_agent",
        Domain::Os => "os",
        Domain::Device => "device",
    }
}

/// Bytes the answer holds, so neither arm's result is dropped unread.
fn grippo_len(p: &UaParser, d: Domain, ua: &str, s: &mut grippo::ua::UaScratch) -> usize {
    match d {
        Domain::UserAgent => p
            .user_agent_with(ua, s)
            .map_or(0, |v| v.family.len() + v.major.map_or(0, str::len)),
        Domain::Os => p
            .os_with(ua, s)
            .map_or(0, |v| v.family.len() + v.major.map_or(0, |m| m.len())),
        Domain::Device => p
            .device_with(ua, s)
            .map_or(0, |v| v.family.len() + v.model.map_or(0, |m| m.len())),
    }
}

fn uap_len(x: &ua_parser::Extractor<'_>, d: Domain, ua: &str) -> usize {
    match d {
        Domain::UserAgent => {
            x.ua.extract(ua)
                .map_or(0, |v| v.family.len() + v.major.map_or(0, str::len))
        }
        Domain::Os => {
            x.os.extract(ua)
                .map_or(0, |v| v.os.len() + v.major.map_or(0, |m| m.len()))
        }
        Domain::Device => x
            .dev
            .extract(ua)
            .map_or(0, |v| v.device.len() + v.model.map_or(0, |m| m.len())),
    }
}

fn bench(c: &mut Criterion) {
    let Some(dir) = std::env::var_os("GRIPPO_UAP_CORE") else {
        println!("ua: GRIPPO_UAP_CORE is unset, nothing to run");
        return;
    };
    let dir = Path::new(&dir);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
    let yaml = read("regexes.yaml");
    let rules: Rules = serde_saphyr::from_str(&yaml).unwrap();
    let t0 = Instant::now();
    let parser = UaParser::new(&rules).unwrap();
    let grippo_ms = t0.elapsed().as_secs_f64() * 1e3;
    let theirs: ua_parser::Regexes<'static> = serde_saphyr::from_str(&yaml).unwrap();
    let t0 = Instant::now();
    let uap = ua_parser::Extractor::try_from(theirs).unwrap();
    let uap_ms = t0.elapsed().as_secs_f64() * 1e3;
    println!("ua: build ms grippo {grippo_ms:.1} ua-parser {uap_ms:.1}");
    for &d in Domain::ALL {
        let tiers = parser.tier_counts(d);
        println!(
            "ua: {} rules {}, Regex tier {}",
            name(d),
            tiers.total(),
            tiers[Tier::Regex]
        );
    }
    let mut strings: [Vec<String>; 3] = Default::default();
    for (d, f) in FILES {
        let file: TestFile = serde_saphyr::from_str(&read(f)).unwrap();
        strings[d as usize].extend(file.test_cases.into_iter().map(|t| t.user_agent_string));
    }
    let all: Vec<&str> = strings.iter().flatten().map(String::as_str).collect();
    let mut scratch = parser.scratch();
    let cases: Vec<(&str, Vec<&str>, &[Domain])> = vec![
        (
            "user_agent",
            strings[0].iter().map(String::as_str).collect(),
            &[Domain::UserAgent],
        ),
        (
            "os",
            strings[1].iter().map(String::as_str).collect(),
            &[Domain::Os],
        ),
        (
            "device",
            strings[2].iter().map(String::as_str).collect(),
            &[Domain::Device],
        ),
        ("all3", all, Domain::ALL),
    ];
    for (group, list, domains) in &cases {
        let mut g = c.benchmark_group(format!("ua/{group}"));
        g.sample_size(10);
        g.throughput(Throughput::Elements(list.len() as u64));
        g.bench_function("grippo", |b| {
            b.iter(|| {
                let mut n = 0_usize;
                for ua in list {
                    for &d in *domains {
                        n += grippo_len(&parser, d, black_box(ua), &mut scratch);
                    }
                }
                black_box(n)
            });
        });
        g.bench_function("ua-parser", |b| {
            b.iter(|| {
                let mut n = 0_usize;
                for ua in list {
                    for &d in *domains {
                        n += uap_len(&uap, d, black_box(ua));
                    }
                }
                black_box(n)
            });
        });
        g.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
