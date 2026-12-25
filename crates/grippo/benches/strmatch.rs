// Project:   grippo
// File:      crates/grippo/benches/strmatch.rs
// Purpose:   Criterion benchmarks of the strmatch tiers against their cost budgets
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The four strmatch tiers against their cost budgets, per
//! `StrMatcher::is_match` call on a ~200-byte haystack:
//!
//! - Byte (memchr / single-byte starts/ends/eq): <= 30 ns
//! - Literal (memmem / multi-byte starts/ends/eq): <= 200 ns
//! - `LiteralSet` (`AhoCorasick` over many literals): <= 500 ns
//! - Regex (regex-automata fallback): bounded by the engine itself
//!
//! Run with `cargo bench --bench strmatch`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench pattern that fails to build is a bench bug"
)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

use grippo::strmatch::{ReplaceSyntax, StrMatcher, StrMatcherSet, Tier};
use grippo_testkit::corpus;

const HAYSTACK_SHORT: &[u8] =
    b"2026-05-13T11:00:00.123+11:00 INFO request_id=req_abc123 user=alice action=login src=10.0.0.1";

const HAYSTACK_LONG: &[u8] = include_bytes!("../../../tests/fixtures/log_line.txt.fixture");

fn bench_byte_tier(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_byte");
    g.throughput(Throughput::Bytes(HAYSTACK_SHORT.len() as u64));

    let m = StrMatcher::new("x").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    g.bench_function("memchr_single_byte", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    let m = StrMatcher::new("[,\t|]").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    g.bench_function("memchr3_byte_set", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    let m = StrMatcher::new("^/").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    g.bench_function("anchored_single_byte_start", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    g.finish();
}

fn bench_literal_tier(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_literal");
    g.throughput(Throughput::Bytes(HAYSTACK_SHORT.len() as u64));

    let m = StrMatcher::new(r"^2026-").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    g.bench_function("multi_byte_starts_with", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    let m = StrMatcher::new("request_id").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    g.bench_function("multi_byte_memmem", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    g.finish();
}

fn bench_literal_set_tier(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_literal_set");
    g.throughput(Throughput::Bytes(HAYSTACK_SHORT.len() as u64));

    let m = StrMatcher::new("INFO|WARN|ERROR").unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    g.bench_function("alternation_3", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    let patterns: Vec<String> = (0..100).map(|i| format!("pattern_{i:03}")).collect();
    let joined = patterns.join("|");
    let m = StrMatcher::new(&joined).unwrap();
    assert_eq!(m.tier(), Tier::LiteralSet);
    g.bench_function("alternation_100_no_match", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    g.finish();
}

fn bench_regex_tier(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_regex");
    g.throughput(Throughput::Bytes(HAYSTACK_SHORT.len() as u64));

    let m = StrMatcher::new(r"\w+@\w+\b").unwrap();
    assert_eq!(m.tier(), Tier::Regex);
    g.bench_function("word_at_word_short", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    g.finish();
}

fn bench_set_construction(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_set");

    let patterns: Vec<String> = (0..100).map(|i| format!("token_{i:04}")).collect();
    let set = StrMatcherSet::new(&patterns).unwrap();
    // Each pattern is multi-byte "token_XXXX" -> Literal tier
    assert_eq!(
        set.tier_counts()[Tier::Literal],
        100,
        "expected 100 Literal-tier patterns",
    );

    g.bench_function("set_100_is_match_no_hit", |b| {
        b.iter(|| std::hint::black_box(set.is_match(std::hint::black_box(HAYSTACK_SHORT))));
    });

    g.bench_function("set_100_earliest_match_no_hit", |b| {
        b.iter(|| std::hint::black_box(set.find(std::hint::black_box(HAYSTACK_SHORT))));
    });

    g.finish();
}

fn bench_long_haystack(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_long_haystack");
    g.throughput(Throughput::Bytes(HAYSTACK_LONG.len() as u64));

    let m = StrMatcher::new("AKIA|ghp_|sk_live_").unwrap();
    g.bench_function("literal_set_3_long", |b| {
        b.iter(|| std::hint::black_box(m.is_match(std::hint::black_box(HAYSTACK_LONG))));
    });

    g.finish();
}

/// Replace, captures and split, each beside the regex crate on the same
/// pattern and haystack.
fn bench_ops(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_ops");
    g.throughput(Throughput::Bytes(HAYSTACK_SHORT.len() as u64));

    // gsub `\s+` to one space: a hit on every gap, and a miss.
    let m = StrMatcher::new(r"\s+").unwrap();
    let re = regex::bytes::Regex::new(r"\s+").unwrap();
    let rep = m.replacement(" ", ReplaceSyntax::Rust);
    let miss: &[u8] = b"2026-05-13T11:00:00.123+11:00_INFO_request_id=req_abc123_user=alice";
    g.bench_function("replace_all_hit", |b| {
        b.iter(|| std::hint::black_box(m.replace_all(std::hint::black_box(HAYSTACK_SHORT), &rep)));
    });
    g.bench_function("replace_all_hit_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.replace_all(std::hint::black_box(HAYSTACK_SHORT), b" ")));
    });
    g.throughput(Throughput::Bytes(miss.len() as u64));
    g.bench_function("replace_all_miss", |b| {
        b.iter(|| std::hint::black_box(m.replace_all(std::hint::black_box(miss), &rep)));
    });
    g.bench_function("replace_all_miss_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.replace_all(std::hint::black_box(miss), b" ")));
    });

    g.throughput(Throughput::Bytes(HAYSTACK_SHORT.len() as u64));
    // A literal pattern with a group: the literal engine finds the hit.
    let m = StrMatcher::new("(user)=").unwrap();
    assert_eq!(m.tier(), Tier::Literal);
    let rep = m.replacement("<$1>", ReplaceSyntax::Java);
    g.bench_function("replace_literal_group_java", |b| {
        b.iter(|| std::hint::black_box(m.replace(std::hint::black_box(HAYSTACK_SHORT), &rep)));
    });

    let pattern = r"user=(\w+) action=(\w+)";
    let m = StrMatcher::new(pattern).unwrap();
    let re = regex::bytes::Regex::new(pattern).unwrap();
    let mut caps = m.create_captures();
    g.bench_function("captures_into", |b| {
        b.iter(|| {
            std::hint::black_box(m.captures_into(std::hint::black_box(HAYSTACK_SHORT), &mut caps))
        });
    });
    let mut locs = re.capture_locations();
    g.bench_function("captures_read_regex_crate", |b| {
        b.iter(|| {
            std::hint::black_box(re.captures_read(&mut locs, std::hint::black_box(HAYSTACK_SHORT)))
        });
    });

    let m = StrMatcher::new("[ =]").unwrap();
    assert_eq!(m.tier(), Tier::Byte);
    let re = regex::bytes::Regex::new("[ =]").unwrap();
    g.bench_function("split", |b| {
        b.iter(|| std::hint::black_box(m.split(std::hint::black_box(HAYSTACK_SHORT)).count()));
    });
    g.bench_function("split_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.split(std::hint::black_box(HAYSTACK_SHORT)).count()));
    });
    g.bench_function("find_iter_count", |b| {
        b.iter(|| std::hint::black_box(m.find_iter(std::hint::black_box(HAYSTACK_SHORT)).count()));
    });
    g.bench_function("find_iter_count_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.find_iter(std::hint::black_box(HAYSTACK_SHORT)).count()));
    });

    // The longest line of a made-up key=value firewall log.
    let log = corpus::file_bytes("logtriage", "samples/fortigate/benign/fortigate_normal.log");
    let line: &[u8] = corpus::lines(&log)
        .map(|(_, l)| l)
        .max_by_key(|l| l.len())
        .unwrap();
    g.throughput(Throughput::Bytes(line.len() as u64));
    g.bench_function("find_iter_count_long", |b| {
        b.iter(|| std::hint::black_box(m.find_iter(std::hint::black_box(line)).count()));
    });
    g.bench_function("find_iter_count_long_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.find_iter(std::hint::black_box(line)).count()));
    });
    g.bench_function("split_long", |b| {
        b.iter(|| std::hint::black_box(m.split(std::hint::black_box(line)).count()));
    });
    g.bench_function("split_long_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.split(std::hint::black_box(line)).count()));
    });

    g.finish();
}

/// A `%FAC-n-` tag at the hit.
fn severity_tag(span: &[u8], at: usize) -> bool {
    let rest = span.get(at + 1..).unwrap_or_default();
    let fac = rest.iter().take_while(|b| b.is_ascii_uppercase()).count();
    fac > 0 && rest.get(fac) == Some(&b'-') && rest.get(fac + 1).is_some_and(u8::is_ascii_digit)
}

/// A digit right after the hit.
fn digit_after(span: &[u8], at: usize) -> bool {
    span.get(at + 5).is_some_and(u8::is_ascii_digit)
}

/// A log-source detector: 106 signatures over 381 literals,
/// mostly any-of markers, 20 key sets and 6 checked by a verify, run over a
/// message body of about 718 bytes and a short header-fields span.
fn bench_signature_spans(c: &mut Criterion) {
    use std::fmt::Write;

    use grippo::strmatch::{Signature, SignatureSet};

    let mut sigs = Vec::new();
    let mut literals: Vec<String> = vec!["%".into()];
    for i in 0..80 {
        let markers: Vec<String> = (0..4).map(|j| format!(" app{i}_{j}: ")).collect();
        literals.extend(markers.iter().cloned());
        sigs.push(
            Signature::builder()
                .any_of(&markers)
                .priority(50)
                .build()
                .unwrap(),
        );
    }
    for i in 0..20 {
        let keys = [format!("k{i}a=\""), format!(" k{i}b=")];
        literals.extend(keys.iter().cloned());
        sigs.push(
            Signature::builder()
                .all_of(&keys)
                .priority(40)
                .build()
                .unwrap(),
        );
    }
    sigs.push(
        Signature::builder()
            .any_of(["%"])
            .verify(severity_tag)
            .priority(10)
            .build()
            .unwrap(),
    );
    for i in 0..5 {
        let markers: Vec<String> = (0..4).map(|j| format!(" T{i}{j} ")).collect();
        literals.extend(markers.iter().cloned());
        let b = Signature::builder().any_of(&markers).verify(digit_after);
        sigs.push(b.priority(30).build().unwrap());
    }
    let set = SignatureSet::new(&sigs).unwrap();
    let filler = "user=alice action=login status=ok bytes=1532 path=/api/v1/items ";
    let events: Vec<(Vec<u8>, Vec<u8>)> = (0..1_000_u32)
        .map(|n| {
            let mut body = format!("<134>Jan 12 00:00:{:02} host{n} svc[{n}]: ", n % 60);
            while body.len() < 680 {
                body.push_str(filler);
            }
            match n % 5 {
                0 => write!(body, " app{}_1: x", n % 80).unwrap(),
                1 => write!(body, "k{0}a=\"v\" k{0}b=1", n % 20).unwrap(),
                2 => body.push_str(" 100% done"),
                _ => {}
            }
            let head = format!(" host{n} svc{} - [meta seq=\"{n}\"]", n % 7);
            (body.into_bytes(), head.into_bytes())
        })
        .collect();
    let control = aho_corasick::AhoCorasick::builder()
        .kind(Some(aho_corasick::AhoCorasickKind::DFA))
        .build(&literals)
        .unwrap();

    let mut g = c.benchmark_group("signature_spans");
    g.throughput(Throughput::Elements(events.len() as u64));
    g.bench_function("best_spans_body_head", |b| {
        let mut scratch = set.scratch();
        b.iter(|| {
            for (body, head) in &events {
                let spans: [&[u8]; 2] = [body, head];
                std::hint::black_box(set.best_spans(std::hint::black_box(&spans), &mut scratch));
            }
        });
    });
    g.bench_function("best_body_only", |b| {
        let mut scratch = set.scratch();
        b.iter(|| {
            for (body, _) in &events {
                std::hint::black_box(set.best(std::hint::black_box(body), &mut scratch));
            }
        });
    });
    // The floor: one overlapping DFA pass over both spans for every literal, hits counted.
    g.bench_function("aho_corasick_overlapping_control", |b| {
        b.iter(|| {
            for (body, head) in &events {
                let hits = control
                    .find_overlapping_iter(std::hint::black_box(body))
                    .count()
                    + control
                        .find_overlapping_iter(std::hint::black_box(head))
                        .count();
                std::hint::black_box(hits);
            }
        });
    });
    g.finish();
}

/// Java-mode gsub beside the same pattern without the Java options, and
/// beside the engine grippo wraps, so the cost of the semantics and the cost
/// of the wrapper read apart.
#[cfg(feature = "backtracking")]
fn bench_java_gsub(c: &mut Criterion) {
    let mut g = c.benchmark_group("strmatch_java_gsub");
    let java = StrMatcher::builder()
        .java_line_end(true)
        .java_dot(true)
        .ascii_classes(true)
        .java_empty_matches(true)
        .backtracking(true);
    let plain = StrMatcher::builder().backtracking(true);

    let (pattern, hay) = ("(..)(?!$)", "001122aabbcc");
    for (name, m) in [
        ("mac_lookaround_java", java.build(pattern).unwrap()),
        ("mac_lookaround_plain", plain.build(pattern).unwrap()),
    ] {
        let rep = m.replacement("$1:", ReplaceSyntax::Java);
        assert_eq!(&*m.replace_all(hay.as_bytes(), &rep), b"00:11:22:aa:bb:cc");
        g.bench_function(name, |b| {
            b.iter(|| {
                std::hint::black_box(m.replace_all(std::hint::black_box(hay.as_bytes()), &rep))
            });
        });
    }
    let re = fancy_regex::Regex::new(pattern).unwrap();
    g.bench_function("mac_lookaround_fancy_regex", |b| {
        b.iter(|| std::hint::black_box(re.replace_all(std::hint::black_box(hay), "$1:")));
    });

    let (pattern, hay) = (r"\d+$", "connection 12345");
    for (name, m) in [
        ("trailing_digits_java", java.build(pattern).unwrap()),
        ("trailing_digits_plain", plain.build(pattern).unwrap()),
    ] {
        let rep = m.replacement("X", ReplaceSyntax::Java);
        assert_eq!(&*m.replace_all(hay.as_bytes(), &rep), b"connection X");
        g.bench_function(name, |b| {
            b.iter(|| {
                std::hint::black_box(m.replace_all(std::hint::black_box(hay.as_bytes()), &rep))
            });
        });
    }
    let m = java.build(pattern).unwrap();
    let rep = m.replacement("X", ReplaceSyntax::Java);
    g.bench_function("trailing_digits_java_str", |b| {
        b.iter(|| std::hint::black_box(m.replace_all_str(std::hint::black_box(hay), &rep)));
    });
    g.bench_function("trailing_digits_java_then_from_utf8", |b| {
        b.iter(|| {
            let out = m.replace_all(std::hint::black_box(hay.as_bytes()), &rep);
            std::hint::black_box(std::str::from_utf8(&out).map(str::len))
        });
    });
    let re = regex::Regex::new(pattern).unwrap();
    g.bench_function("trailing_digits_regex_crate", |b| {
        b.iter(|| std::hint::black_box(re.replace_all(std::hint::black_box(hay), "X")));
    });
    g.finish();
}

#[cfg(not(feature = "backtracking"))]
const fn bench_java_gsub(_: &mut Criterion) {}

criterion_group!(
    benches,
    bench_java_gsub,
    bench_signature_spans,
    bench_ops,
    bench_byte_tier,
    bench_literal_tier,
    bench_literal_set_tier,
    bench_regex_tier,
    bench_set_construction,
    bench_long_haystack
);
criterion_main!(benches);
