// Project:   grippo
// File:      crates/grippo/benches/grok.rs
// Purpose:   Criterion benchmarks of grok native steps against the regex
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! B1 and B2 from DESIGN.md: each pattern runs through `Grok::parse` and
//! through the meta regex its expansion compiles to, which is what the regex
//! tier runs, on a matching line, a line that fails late and one that shares
//! nothing with the pattern.
//!
//! Run with `cargo bench --bench grok --features grok`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench pattern that fails to build is a bench bug"
)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use regex_automata::meta::Regex;
use regex_automata::util::captures::Captures;
use regex_automata::{Input, PatternID};

use grippo::field::Edge;
use grippo::grok::{Dialect, Grok, Library, Span, expand};
use grippo::parse::{FieldSink, FieldValue, Parser, SinkMark};

/// Counts fields so neither side pays for storing them.
#[derive(Default)]
struct Count(usize);

impl<'a> FieldSink<'a> for Count {
    fn field(&mut self, _name: &str, value: FieldValue<'a>) {
        self.0 += value.bytes.len();
    }
    fn push_prefix(&mut self, _prefix: &str) {}
    fn pop_prefix(&mut self) {}
    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }
    fn rollback(&mut self, _mark: SinkMark) {}
}

struct Case {
    name: &'static str,
    pattern: &'static str,
    hit: &'static [u8],
    late_miss: &'static [u8],
}

const OTHER: &[u8] = br#"{"ts":"2026-11-27T08:00:00Z","level":"info","msg":"cache warm","n":42}"#;

const CASES: &[Case] = &[
    Case {
        name: "combined_apache",
        pattern: "%{COMBINEDAPACHELOG}",
        hit: br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#,
        late_miss: br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" OK 2326"#,
    },
    Case {
        name: "syslog_line",
        pattern: "%{SYSLOGLINE}",
        hit: b"Nov 27 08:00:01 host01 sshd[1234]: Accepted publickey for alice from 10.0.0.5 port 50522 ssh2",
        late_miss: b"Nov 27 08:00:01 host01",
    },
    Case {
        name: "iso_level_message",
        pattern: "^%{TIMESTAMP_ISO8601:ts} %{LOGLEVEL:level} %{GREEDYDATA:msg}",
        hit: b"2026-11-27T08:00:00.123+11:00 INFO request_id=req_abc123 user=alice action=login src=10.0.0.1",
        late_miss: b"2026-11-27T08:00:00.123+11:00 chatty request_id=req_abc123",
    },
    Case {
        name: "cisco_fw_106023",
        pattern: "%{CISCOFW106023}",
        hit: br#"Deny tcp src outside:192.0.2.10/41200 dst inside:10.1.2.3/443 by access-group "OUTSIDE_IN" [0x0, 0x0]"#,
        late_miss: b"Deny tcp src outside:192.0.2.10/41200 dst inside:10.1.2.3/443 by policy",
    },
    Case {
        name: "flow_pair",
        pattern: "%{IP:src}:%{INT:sport} -> %{IP:dst}:%{INT:dport} %{WORD:proto}",
        hit: b"conn 10.0.0.1:51234 -> 192.0.2.7:443 tcp bytes=1200",
        late_miss: b"conn 10.0.0.1:51234 -> 192.0.2.7 tcp bytes=1200",
    },
];

/// The regex tier by hand: the meta regex plus the group of each capture.
struct ByRegex {
    regex: Regex,
    groups: Vec<usize>,
}

impl ByRegex {
    fn new(pattern: &str, library: &Library) -> Self {
        let expanded = expand(pattern, library, Dialect::Rust).unwrap();
        // Its lookarounds out, for the linear engine: they hold on every line timed here.
        let regex = Regex::new(&Edge::relaxed(&expanded.regex)).unwrap();
        let groups = (0..expanded.captures.len())
            .map(|i| {
                regex
                    .group_info()
                    .to_index(PatternID::ZERO, &format!("g{i}"))
                    .unwrap()
            })
            .collect();
        Self { regex, groups }
    }

    fn parse(&self, input: &[u8], caps: &mut Captures, out: &mut Count) -> bool {
        self.regex.search_captures(&Input::new(input), caps);
        if !caps.is_match() {
            return false;
        }
        for &g in &self.groups {
            if let Some(span) = caps.get_group(g) {
                out.field(
                    "",
                    FieldValue::borrowed(&input[span.range()], grippo::parse::Hint::Text),
                );
            }
        }
        true
    }
}

fn bench_cases(c: &mut Criterion) {
    let library = Library::default();
    for case in CASES {
        let grok = Grok::builder(case.name)
            .pattern(case.pattern)
            .build()
            .unwrap();
        let by_regex = ByRegex::new(case.pattern, &library);
        let mut caps = by_regex.regex.create_captures();
        let tier = format!("{:?}", grok.tier()).to_lowercase();
        let mut g = c.benchmark_group(format!("grok_{}_{tier}", case.name));
        for (line, input) in [
            ("hit", case.hit),
            ("late_miss", case.late_miss),
            ("other", OTHER),
        ] {
            let mut out = Count::default();
            let native = grok.parse(input, &mut out).unwrap();
            let regex = by_regex.parse(input, &mut caps, &mut Count::default());
            assert_eq!(
                native == grippo::parse::Parsed::Done,
                regex,
                "{} {line}: native and regex disagree",
                case.name
            );
            assert_eq!(
                regex,
                line == "hit",
                "{} {line}: wrong test line",
                case.name
            );
            g.throughput(Throughput::Bytes(input.len() as u64));
            g.bench_function(format!("{line}/native"), |b| {
                b.iter(|| {
                    let mut out = Count::default();
                    black_box(grok.parse(black_box(input), &mut out).unwrap());
                    black_box(out.0)
                });
            });
            g.bench_function(format!("{line}/regex"), |b| {
                b.iter(|| {
                    let mut out = Count::default();
                    black_box(by_regex.parse(black_box(input), &mut caps, &mut out));
                    black_box(out.0)
                });
            });
        }
        g.finish();
    }
}

/// A pattern whose steps retry at every space.
const RETRY_PATTERN: &str = "^%{DATA:a} %{DATA:b} %{DATA:c} %{INT:n}$";

/// The same, with a second branch that takes any line: a line of words
/// matches, and the steps must give up on the first branch to say so.
const SECOND_BRANCH: &str = "^(?:%{DATA:a} %{DATA:b} %{DATA:c} %{INT:n}|%{GREEDYDATA:rest})$";

/// What a first try costs when it can't win: misses built to make the steps
/// retry at every space, alone and among hits, and matching lines that make
/// them retry as much.
fn bench_mixed(c: &mut Criterion) {
    let library = Library::default();
    // The first-try score lives in the parser, so each arm builds its own.
    let build = |pattern: &str| Grok::builder("mixed").pattern(pattern).build().unwrap();
    let by_regex = ByRegex::new(RETRY_PATTERN, &library);
    let by_regex_second = ByRegex::new(SECOND_BRANCH, &library);
    let mut caps = by_regex.regex.create_captures();
    let mut caps_second = by_regex_second.regex.create_captures();
    let hit: &[u8] = b"alpha beta gamma 42";
    let tier = format!("{:?}", build(RETRY_PATTERN).tier()).to_lowercase();
    let mut g = c.benchmark_group(format!("grok_mixed_{tier}"));
    g.bench_function("hits_only/native", |b| {
        let grok = build(RETRY_PATTERN);
        b.iter(|| {
            let mut out = Count::default();
            for _ in 0..5 {
                black_box(grok.parse(black_box(hit), &mut out).unwrap());
            }
            black_box(out.0)
        });
    });
    for size in [256_usize, 1024, 4096] {
        let words = "x ".repeat(size / 2);
        let miss = words.trim_end().as_bytes();
        let long_hit = format!("{}5", &words[..size - 2]);
        let long_hit = long_hit.as_bytes();
        let grok = build(RETRY_PATTERN);
        let done = grippo::parse::Parsed::Done;
        assert_eq!(grok.parse(hit, &mut Count::default()).unwrap(), done);
        assert_eq!(
            grok.parse(miss, &mut Count::default()).unwrap(),
            grippo::parse::Parsed::NoMatch
        );
        assert_eq!(grok.parse(long_hit, &mut Count::default()).unwrap(), done);
        assert_eq!(
            build(SECOND_BRANCH)
                .parse(miss, &mut Count::default())
                .unwrap(),
            done
        );
        // Steady misses turn the first try off.
        g.bench_function(format!("miss_only/{size}/native"), |b| {
            let grok = build(RETRY_PATTERN);
            b.iter(|| {
                let mut out = Count::default();
                black_box(grok.parse(black_box(miss), &mut out).unwrap())
            });
        });
        // Mostly hits, so the first try stays on and the miss pays for it:
        // this less `hits_only` is one such miss.
        g.bench_function(format!("five_hits_then_miss/{size}/native"), |b| {
            let grok = build(RETRY_PATTERN);
            b.iter(|| {
                let mut out = Count::default();
                for _ in 0..5 {
                    black_box(grok.parse(black_box(hit), &mut out).unwrap());
                }
                black_box(grok.parse(black_box(miss), &mut out).unwrap());
                black_box(out.0)
            });
        });
        for (name, hits) in [("one_hit_in_five", 1), ("one_hit_in_two", 4)] {
            g.bench_function(format!("{name}/{size}/native"), |b| {
                let grok = build(RETRY_PATTERN);
                b.iter(|| {
                    let mut out = Count::default();
                    for _ in 0..hits {
                        black_box(grok.parse(black_box(hit), &mut out).unwrap());
                    }
                    for _ in 0..4 {
                        black_box(grok.parse(black_box(miss), &mut out).unwrap());
                    }
                    black_box(out.0)
                });
            });
            g.bench_function(format!("{name}/{size}/regex"), |b| {
                b.iter(|| {
                    let mut out = Count::default();
                    for _ in 0..hits {
                        black_box(by_regex.parse(black_box(hit), &mut caps, &mut out));
                    }
                    for _ in 0..4 {
                        black_box(by_regex.parse(black_box(miss), &mut caps, &mut out));
                    }
                    black_box(out.0)
                });
            });
        }
        // A matching line whose every space is an end the steps must try.
        g.bench_function(format!("long_hit/{size}/native"), |b| {
            let grok = build(RETRY_PATTERN);
            b.iter(|| {
                let mut out = Count::default();
                black_box(grok.parse(black_box(long_hit), &mut out).unwrap());
                black_box(out.0)
            });
        });
        g.bench_function(format!("long_hit/{size}/regex"), |b| {
            b.iter(|| {
                let mut out = Count::default();
                black_box(by_regex.parse(black_box(long_hit), &mut caps, &mut out));
                black_box(out.0)
            });
        });
        g.bench_function(format!("second_branch/{size}/native"), |b| {
            let grok = build(SECOND_BRANCH);
            b.iter(|| {
                let mut out = Count::default();
                black_box(grok.parse(black_box(miss), &mut out).unwrap());
                black_box(out.0)
            });
        });
        g.bench_function(format!("second_branch/{size}/regex"), |b| {
            b.iter(|| {
                let mut out = Count::default();
                black_box(by_regex_second.parse(black_box(miss), &mut caps_second, &mut out));
                black_box(out.0)
            });
        });
    }
    g.finish();
}

/// A lone stock pattern runs its compiled code first: a hit, a late miss
/// and a line it never starts, alone and mixed.
fn bench_stock(c: &mut Criterion) {
    let case = &CASES[0];
    let build = || {
        Grok::builder("stock")
            .pattern("^%{COMBINEDAPACHELOG}$")
            .build()
            .unwrap()
    };
    assert!(build().explain().contains("compiled code"));
    let mut g = c.benchmark_group("grok_stock");
    for (name, lines) in [
        ("hit", vec![case.hit]),
        ("late_miss", vec![case.late_miss]),
        ("other", vec![OTHER]),
        (
            "one_hit_in_four",
            vec![case.hit, OTHER, case.late_miss, OTHER],
        ),
    ] {
        g.bench_function(name, |b| {
            let grok = build();
            b.iter(|| {
                let mut out = Count::default();
                for line in &lines {
                    black_box(grok.parse(black_box(line), &mut out).unwrap());
                }
                black_box(out.0)
            });
        });
    }
    g.finish();
}

/// A whole-line list as whole-line grok callers write one: three address and
/// port patterns, each an unanchored search spelled `.*?P.*`, one through an
/// alias.
const WHOLE_LIST: [&str; 3] = [
    ".*?^%{IPV4:addr}:%{PORT:port}$.*",
    r".*?^\[%{IPV6:addr}\]:%{PORT:port}$.*",
    ".*?^%{NOCOMPRESS:addr}:%{PORT:port}$.*",
];

/// The alias [`WHOLE_LIST`] calls.
const NOCOMPRESS: &str = "([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}";

/// A whole-line list against the reference engine's loop, each pattern's
/// regex tried in list order until one matches: a line the first pattern
/// takes, one only the last takes, and one none takes.
fn bench_whole_list(c: &mut Criterion) {
    let mut aliases = Library::empty();
    aliases.add("NOCOMPRESS", NOCOMPRESS);
    let grok = WHOLE_LIST
        .iter()
        .fold(Grok::builder("whole"), |b, p| b.pattern(*p))
        .aliases(aliases)
        .dialect(Dialect::Oniguruma)
        .span(Span::Whole)
        .drop_empty(true)
        .build()
        .unwrap();
    let mut library = Library::default();
    library.add("NOCOMPRESS", NOCOMPRESS);
    let by_regex: Vec<ByRegex> = WHOLE_LIST
        .iter()
        .map(|p| {
            let expanded = expand(p, &library, Dialect::Oniguruma).unwrap();
            let relaxed = Edge::relaxed(&expanded.regex);
            let regex = Regex::new(&format!("(?s)\\A(?:{relaxed})\\z")).unwrap();
            let groups = (0..expanded.captures.len())
                .map(|i| {
                    regex
                        .group_info()
                        .to_index(PatternID::ZERO, &format!("g{i}"))
                        .unwrap()
                })
                .collect();
            ByRegex { regex, groups }
        })
        .collect();
    let mut caps: Vec<Captures> = by_regex.iter().map(|r| r.regex.create_captures()).collect();
    let first_listed = |input: &[u8], caps: &mut [Captures], out: &mut Count| {
        by_regex
            .iter()
            .zip(caps.iter_mut())
            .position(|(r, c)| r.parse(input, c, out))
    };
    let tier = format!("{:?}", grok.tier()).to_lowercase();
    let mut g = c.benchmark_group(format!("grok_whole_list_{tier}"));
    for (line, input, want) in [
        ("hit_first", &b"10.1.2.3:443"[..], Some(0)),
        ("hit_last", b"2001:db8:0:0:1:0:0:1:443", Some(2)),
        ("miss", b"no address on this line", None),
    ] {
        let won = grok.parse_indexed(input, &mut Count::default()).unwrap();
        assert_eq!(won, want, "{line}: wrong test line");
        assert_eq!(
            first_listed(input, &mut caps, &mut Count::default()),
            won,
            "{line}: native and regex disagree"
        );
        g.throughput(Throughput::Bytes(input.len() as u64));
        g.bench_function(format!("{line}/native"), |b| {
            b.iter(|| {
                let mut out = Count::default();
                black_box(grok.parse_indexed(black_box(input), &mut out).unwrap());
                black_box(out.0)
            });
        });
        g.bench_function(format!("{line}/regex"), |b| {
            b.iter(|| {
                let mut out = Count::default();
                black_box(first_listed(black_box(input), &mut caps, &mut out));
                black_box(out.0)
            });
        });
    }
    g.finish();
}

/// `^%{IPV4:x}$` with and without `validate`, on an address and on an octet
/// past 255.
fn bench_validate(c: &mut Criterion) {
    let mut g = c.benchmark_group("grok_validate");
    for validate in [false, true] {
        let grok = Grok::builder("grok:v")
            .pattern("^%{IPV4:x}$")
            .validate(validate)
            .build()
            .unwrap();
        for (name, line) in [("hit", "192.168.100.200"), ("past_255", "192.168.100.256")] {
            g.bench_function(format!("{name}_validate_{validate}"), |b| {
                b.iter(|| {
                    let mut sink = Count::default();
                    black_box(grok.parse(black_box(line.as_bytes()), &mut sink).unwrap());
                    black_box(sink.0)
                });
            });
        }
    }
    g.finish();
}

const NUMBER_PATTERN: &str = "^%{NUMBER:n} %{WORD:word}$";

/// `^%{IPV6:x}$` with and without `wide_ipv6_zone`, on an address with a zone,
/// and `^%{NUMBER:n} %{WORD:word}$` with and without `atomic_number`.
fn bench_options(c: &mut Criterion) {
    let mut g = c.benchmark_group("grok_options");
    for on in [false, true] {
        let zone = Grok::builder("grok:o")
            .pattern("^%{IPV6:x}$")
            .wide_ipv6_zone(on)
            .build()
            .unwrap();
        let number = Grok::builder("grok:o")
            .pattern(NUMBER_PATTERN)
            .atomic_number(on)
            .build()
            .unwrap();
        for (name, grok, line) in [
            ("zone", &zone, "fe80::1%eth0"),
            ("number", &number, "12345.678 ok"),
        ] {
            g.bench_function(format!("{name}_option_{on}"), |b| {
                b.iter(|| {
                    let mut sink = Count::default();
                    black_box(grok.parse(black_box(line.as_bytes()), &mut sink).unwrap());
                    black_box(sink.0)
                });
            });
        }
    }
    g.finish();
}

criterion_group!(
    benches,
    bench_options,
    bench_validate,
    bench_cases,
    bench_mixed,
    bench_stock,
    bench_whole_list
);
criterion_main!(benches);
