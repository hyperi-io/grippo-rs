// Project:   grippo
// File:      crates/grippo/benches/scrub.rs
// Purpose:   The scrubber's cost a line: lines with no keyword, with a keyword, with a secret
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Scrubber::gitleaks()` over 300 generated log lines of about 256 bytes.
//! `clean` lines name no rule keyword, so no rule's regex runs.
//! `prefix_keyword` lines differ from them by one word, a token rule's
//! prefix with no token after it, and `generic_keyword` lines by a word the
//! generic key rule looks for: one rule's regex runs on each and finds
//! nothing. `generic_pair` lines give that word a value, which the rule's
//! regex matches and its entropy floor drops. `secret` lines hold a token a
//! rule redacts.
//!
//! With `GRIPPO_SCRUB_LINES` set to a file of your own lines, one a row,
//! `real_lines` scrubs them all: with every layer, without the PII checks,
//! and with the secret rules alone.
//!
//! With `scrub-json` and `record`, `json_record_indicative` scrubs the
//! `secret` lines as the `message` of a JSON record beside a credential, a
//! number and a nested object: raw bytes with `scrub_json_with`, against a
//! parse to a `serde_json::Value`, `scrub_value_with` and a serialise. Unpinned,
//! so indicative only.
//!
//! With the same features, `json_log_line` writes a JSON log line of 200 bytes
//! or 1 KB into one reused buffer and scrubs it, clean or holding a token: in
//! place with `scrub_in_place_with`, against `scrub_json_with`, which hands back a
//! new buffer on a find. Unpinned too.
//!
//! `url_userinfo_100K` masks a URL with a 100 KB password, against the
//! `regex` crate replacing the same userinfo.
//!
//! Run with `cargo bench --bench scrub --features scrub`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "a benchmark group lives for its benches"
)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::scrub::{GITLEAKS, Layers, RuleConfig, ScrubRules, Scrubber, field};

/// A log line about 256 bytes long ending in `tail`.
fn line(n: usize, tail: &str) -> String {
    let mut text = format!(
        "2026-11-28T11:{:02}:{:02}.123Z INFO web{:02} request served path=/v1/items/{n} status=200 bytes={} ",
        n % 60,
        (n * 7) % 60,
        n % 9,
        n * 37
    );
    while text.len() + tail.len() < 256 {
        text.push_str("upstream ok cache hit retry none ");
    }
    text.push_str(tail);
    text
}

fn bench(c: &mut Criterion) {
    let scrubber = Scrubber::gitleaks().unwrap();
    // Made at run time, so the source holds nothing a scanner would flag.
    let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
    let shaped = format!("used ghp_{run} once");
    // The line's ending, and the rules whose keywords it names.
    let cases: [(&str, &str, &[&str]); 5] = [
        ("clean", "rotated the gh0_ values today", &[]),
        (
            "prefix_keyword",
            "rotated the ghp_ values today",
            &["github-pat"],
        ),
        (
            "generic_keyword",
            "rotated the auth values today",
            &["generic-api-key"],
        ),
        (
            "generic_pair",
            "rotated apiVersion=aaaa-bbbb-aaaa today",
            &["generic-api-key"],
        ),
        ("secret", &shaped, &["github-pat"]),
    ];
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let mut g = c.benchmark_group("scrub/gitleaks_256B");
    for (name, tail, rules) in cases {
        let lines: Vec<String> = (0..300).map(|n| line(n, tail)).collect();
        for l in &lines {
            let lower = l.to_lowercase();
            let named: Vec<&str> = config
                .rules
                .iter()
                .filter(|r| r.path.is_none())
                .filter(|r| r.keywords.iter().any(|k| lower.contains(&k.to_lowercase())))
                .map(|r| r.id.as_str())
                .collect();
            assert_eq!(named, rules, "{name}: {l}");
        }
        let redacted = scrubber
            .scrub_text_with(
                lines[0].as_bytes(),
                &mut scrubber.scratch(),
                &mut scrubber.report(),
            )
            .is_some();
        assert_eq!(redacted, name == "secret", "{name}");
        g.throughput(Throughput::Bytes(
            lines.iter().map(String::len).sum::<usize>() as u64,
        ));
        g.bench_function(name, |b| {
            let mut scratch = scrubber.scratch();
            let mut report = scrubber.report();
            b.iter(|| {
                report.clear();
                let mut changed = 0_usize;
                for l in &lines {
                    changed += usize::from(
                        scrubber
                            .scrub_text_with(black_box(l.as_bytes()), &mut scratch, &mut report)
                            .is_some(),
                    );
                }
                black_box(changed)
            });
        });
    }
    g.finish();
    #[cfg(all(feature = "scrub-json", feature = "record"))]
    {
        json_record(c, &scrubber, &shaped);
        json_log_line(c, &scrubber, &shaped);
    }
    if let Ok(path) = std::env::var("GRIPPO_SCRUB_LINES") {
        let text = std::fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let bytes: usize = lines.iter().map(|l| l.len()).sum();
        println!("real_lines: {} lines, {bytes} bytes", lines.len());
        let mut g = c.benchmark_group("scrub/real_lines");
        g.sample_size(10);
        g.throughput(Throughput::Bytes(bytes as u64));
        // Every layer, then the layers taken away one at a time.
        let layered = |layers| {
            let rules = ScrubRules::builder().layers(layers).build(&config).unwrap();
            rules.policy().build().unwrap()
        };
        let secret_and_text = Layers::ALL.without(Layers::PII);
        for (name, scrubber) in [
            ("gitleaks", layered(Layers::ALL)),
            ("no_pii", layered(secret_and_text)),
            (
                "secrets_only",
                layered(secret_and_text.without(Layers::TEXT)),
            ),
        ] {
            g.bench_function(name, |b| {
                let mut scratch = scrubber.scratch();
                let mut report = scrubber.report();
                b.iter(|| {
                    report.clear();
                    let mut changed = 0_usize;
                    for l in &lines {
                        changed += usize::from(
                            scrubber
                                .scrub_text_with(black_box(l.as_bytes()), &mut scratch, &mut report)
                                .is_some(),
                        );
                    }
                    black_box(changed)
                });
            });
        }
        g.finish();
    }
}

/// Raw JSON bytes scrubbed in place against a round trip through a Value.
#[cfg(all(feature = "scrub-json", feature = "record"))]
fn json_record(c: &mut Criterion, scrubber: &Scrubber, tail: &str) {
    let records: Vec<Vec<u8>> = (0..300)
        .map(|n| {
            serde_json::to_vec(&serde_json::json!({
                "message": line(n, tail),
                "host": format!("web{:02}", n % 9),
                "status": 200,
                "bytes": n * 37,
                "user": { "name": "bob", "password": "hunter2" },
            }))
            .unwrap()
        })
        .collect();
    let mut g = c.benchmark_group("scrub/json_record_indicative");
    g.throughput(Throughput::Bytes(
        records.iter().map(Vec::len).sum::<usize>() as u64,
    ));
    g.bench_function("raw_bytes", |b| {
        let mut scratch = scrubber.scratch();
        let mut report = scrubber.report();
        b.iter(|| {
            report.clear();
            let mut out = 0_usize;
            for r in &records {
                let masked = scrubber.scrub_json_with(black_box(r), &mut scratch, &mut report);
                out += masked.map_or(0, |v| v.len());
            }
            black_box(out)
        });
    });
    g.bench_function("value_round_trip", |b| {
        let mut scratch = scrubber.scratch();
        let mut report = scrubber.report();
        b.iter(|| {
            report.clear();
            let mut out = 0_usize;
            for r in &records {
                let mut value: serde_json::Value = serde_json::from_slice(black_box(r)).unwrap();
                if scrubber.scrub_value_with(&mut value, &mut scratch, &mut report) {
                    out += serde_json::to_vec(&value).unwrap().len();
                }
            }
            black_box(out)
        });
    });
    g.finish();
}

/// A JSON log line about `size` bytes long, its message ending in `tail`.
#[cfg(all(feature = "scrub-json", feature = "record"))]
fn json_line(size: usize, tail: &str) -> Vec<u8> {
    let mut message = String::from("flushed batch to the sink ");
    let mut fields = serde_json::json!({
        "ts": "2026-12-01T10:00:00.123Z",
        "level": "INFO",
        "target": "dfe_receiver::sink",
        "rows": 4096,
        "bytes": 1_048_576,
    });
    let mut n = 0;
    loop {
        let mut out = fields.clone();
        out["msg"] = format!("{message}{tail}").into();
        let bytes = serde_json::to_vec(&out).unwrap();
        if bytes.len() >= size {
            return bytes;
        }
        if size > 512 && n % 4 == 0 {
            fields[format!("attr_{n}")] = format!("value {n} ok").into();
        } else {
            message.push_str("ok ");
        }
        n += 1;
    }
}

/// One JSON log line scrubbed in a reused buffer: in place against a copy.
#[cfg(all(feature = "scrub-json", feature = "record"))]
fn json_log_line(c: &mut Criterion, scrubber: &Scrubber, token: &str) {
    use grippo::scrub::JsonBytes;

    let mut g = c.benchmark_group("scrub/json_log_line");
    for (name, size, tail) in [
        ("clean_200B", 200, ""),
        ("clean_1KB", 1024, ""),
        ("token_200B", 200, token),
    ] {
        let line = json_line(size, tail);
        let found = scrubber
            .scrub_json_with(&line, &mut scrubber.scratch(), &mut scrubber.report())
            .is_some();
        assert_eq!(found, !tail.is_empty(), "{name}");
        g.throughput(Throughput::Bytes(line.len() as u64));
        g.bench_function(format!("{name}/in_place"), |b| {
            let mut scratch = scrubber.scratch();
            let mut report = scrubber.report();
            let mut buffer = JsonBytes(Vec::with_capacity(2 * line.len()));
            b.iter(|| {
                report.clear();
                buffer.0.clear();
                buffer.0.extend_from_slice(black_box(&line));
                let changed = scrubber.scrub_in_place_with(&mut buffer, &mut scratch, &mut report);
                black_box((changed, buffer.0.len()))
            });
        });
        g.bench_function(format!("{name}/scrub_json_with"), |b| {
            let mut scratch = scrubber.scratch();
            let mut report = scrubber.report();
            let mut buffer: Vec<u8> = Vec::with_capacity(2 * line.len());
            b.iter(|| {
                report.clear();
                buffer.clear();
                buffer.extend_from_slice(black_box(&line));
                let out = scrubber.scrub_json_with(&buffer, &mut scratch, &mut report);
                black_box(out.map_or(0, |v| v.len()))
            });
        });
    }
    g.finish();
}

/// A URL with a 100 KB password masked by `mask_text`, by `mask_url_userinfo`
/// and by the `regex` crate's replace of the same userinfo.
fn url_userinfo(c: &mut Criterion) {
    let line = format!("postgres://svc:{}@db:5432/app", "p".repeat(100_000));
    let masked = "postgres://svc:***@db:5432/app";
    let re = regex::Regex::new(r"([A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]*):[^\s/@]*@").unwrap();
    let matcher = field::CredentialMatcher::default_terms();
    assert_eq!(field::mask_text(&line, matcher, "***"), masked);
    assert_eq!(field::mask_url_userinfo(&line, "***", true), masked);
    assert_eq!(re.replace_all(&line, "$1:***@"), masked);
    let mut g = c.benchmark_group("scrub/url_userinfo_100K");
    g.throughput(Throughput::Bytes(line.len() as u64));
    g.bench_function("mask_text", |b| {
        b.iter(|| black_box(field::mask_text(black_box(&line), matcher, "***")));
    });
    g.bench_function("mask_url_userinfo", |b| {
        b.iter(|| black_box(field::mask_url_userinfo(black_box(&line), "***", true)));
    });
    g.bench_function("regex", |b| {
        b.iter(|| black_box(re.replace_all(black_box(&line), "$1:***@")));
    });
    g.finish();
}

/// What a policy costs beside the rules: compiling every regex against
/// building a `Scrubber` over rules that exist.
fn build(c: &mut Criterion) {
    let config = RuleConfig::from_toml(GITLEAKS).unwrap();
    let rules = ScrubRules::new(&config).unwrap();
    let mut g = c.benchmark_group("scrub/build");
    g.sample_size(10);
    g.bench_function("rules", |b| {
        b.iter(|| black_box(ScrubRules::new(black_box(&config)).unwrap()));
    });
    g.bench_function("policy", |b| {
        b.iter(|| black_box(rules.policy().build().unwrap()));
    });
    g.finish();
}

criterion_group!(benches, bench, url_userinfo, build);
criterion_main!(benches);
