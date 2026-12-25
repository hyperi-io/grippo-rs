// Project:   grippo
// File:      crates/grippo/benches/costs.rs
// Purpose:   Criterion benchmarks behind each primitive's cost label
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One primitive at a time on a hit and a miss of 64, 256 and 1,024 bytes,
//! fitted to a fixed cost plus a cost per byte.
//!
//! Run with `cargo bench --bench costs --all-features`. With `CRITERION_HOME`
//! and `GRIPPO_COSTS_OUT` both set, the run ends by writing one row per
//! primitive to the file `GRIPPO_COSTS_OUT` names.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok patterns, not format strings"
)]

#[path = "common/sinks.rs"]
mod sinks;

use std::fmt::Write as _;
use std::hint::black_box;
use std::path::Path;
use std::time::{Duration, SystemTime};

use aho_corasick::AhoCorasick;
use criterion::{BenchmarkId, Criterion, Throughput};
use regex_automata::dfa::onepass;
use regex_automata::nfa::thompson::pikevm::PikeVM;
use regex_automata::{Anchored, Input, hybrid, meta};

use grippo::field::{FIELDS, Scan};
use grippo::grok::Grok;
use grippo::parse::{Parsed, Parser};
use grippo::{Tier, format};
use sinks::Count;

const SIZES: [usize; 3] = [64, 256, 1024];

/// A key, a number and a rest that grows with the line.
const CAPTURES: &str = r"^([a-z]+)=([0-9]+) (\S+)$";

/// Words the filler never holds.
const WORDS: [&str; 16] = [
    "error", "failed", "denied", "timeout", "refused", "panic", "fatal", "critical", "alert",
    "emerg", "warn", "abort", "reject", "invalid", "expired", "blocked",
];

/// A value each field scanner matches. `true` when the value grows with the
/// line, `false` when filler follows it.
const SAMPLES: &[(&str, &str, bool)] = &[
    ("GREEDYDATA", "lorem ipsum ", true),
    ("NOTSPACE", "abcdefgh", true),
    ("SPACE", "    ", false),
    ("WORD", "abcdefgh", true),
    ("INT", "-12345", false),
    ("NUMBER", "-123.456", false),
    ("POSINT", "12345", false),
    ("NONNEGINT", "12345", false),
    ("PORT", "8443", false),
    ("USERNAME", "alice.smith-01", false),
    ("IPV4", "192.168.100.200", false),
    ("IPV6", "2001:db8:85a3::8a2e:370:7334", false),
    ("IP", "192.168.100.200", false),
    ("HOSTNAME", "web-01.prod.example.com", false),
    ("IPORHOST", "web-01.prod.example.com", false),
    ("URIPROTO", "https", false),
    ("MAC", "00:1a:2b:3c:4d:5e", false),
    ("UUID", "9b2c4e71-5a08-11d3-8c16-2e7a90b4d5f1", false),
    ("QUOTEDSTRING", "\"GET /index.html HTTP/1.1\"", false),
    ("LOGLEVEL", "WARNING", false),
    ("MONTH", "November", false),
    ("MONTHDAY", "27", false),
    ("YEAR", "2026", false),
    ("HOUR", "13", false),
    ("MINUTE", "55", false),
    ("SECOND", "36.123", false),
    ("TIME", "13:55:36", false),
    ("ISO8601_TIMEZONE", "+11:00", false),
    ("TIMESTAMP_ISO8601", "2026-11-27T13:55:36.123+11:00", false),
    ("SYSLOGTIMESTAMP", "Nov 27 13:55:36", false),
    ("HTTPDATE", "27/Nov/2026:13:55:36 +1100", false),
    ("BASE10NUM", "-123.456", false),
    ("BASE16NUM", "0xDEADBEEF", false),
    ("URIPATH", "/api/v1/items/42", false),
    ("URIPARAM", "?id=42&sort=asc", false),
    ("UNIXPATH", "/var/log/nginx/access.log", false),
    ("WINPATH", "C:\\Windows\\System32\\drivers", false),
    ("JAVACLASS", "org.example.app.Main", false),
    ("EMAILLOCALPART", "alice.smith", false),
    ("EMAILADDRESS", "alice.smith@example.com", false),
];

/// The start of a line each stock parser reads. The line grows after it.
const LINES: &[(&str, &str, &str)] = &[
    (
        "beats",
        r#"{"@metadata":{"beat":"filebeat","version":"8.0.0"},"message":""#,
        r#""}"#,
    ),
    (
        "cef",
        "CEF:0|Acme|Gate|1.0|100|Login|5|src=10.0.0.1 msg=",
        "",
    ),
    ("cri", "2026-11-27T13:55:36.123456789Z stdout F ", ""),
    (
        "gelf",
        r#"{"version":"1.1","host":"web-01","level":6,"short_message":""#,
        r#""}"#,
    ),
    (
        "hec",
        r#"{"host":"web-01","sourcetype":"app","event":""#,
        r#""}"#,
    ),
    ("kv", "src=10.0.0.1 dst=10.0.0.2 msg=", ""),
    ("leef", "LEEF:1.0|Acme|Gate|1.0|100|src=10.0.0.1\tmsg=", ""),
    (
        "ndjson",
        r#"{"ts":"2026-11-27T13:55:36Z","level":"info","msg":""#,
        r#""}"#,
    ),
    (
        "syslog",
        "<34>1 2026-11-27T13:55:36.123Z web-01 app 1234 ID47 - ",
        "",
    ),
    ("syslog_nopri", "Nov 27 13:55:36 web-01 app[1234]: ", ""),
    (
        "xml",
        r#"<event host="web-01" level="info"><msg>"#,
        "</msg></event>",
    ),
];

/// The field bytes a parser wrote.
fn written(out: &Count) -> usize {
    usize::try_from(out.0).unwrap_or(usize::MAX)
}

/// The fields that match at the start of any line.
const ANY_LINE: [&str; 3] = ["DATA", "GREEDYDATA", "SPACE"];

/// A line of about the length asked for.
type Lines = Box<dyn Fn(usize) -> Vec<u8>>;

/// One primitive: what it runs, and a hit and a miss of a given length.
struct Case {
    name: String,
    run: Box<dyn FnMut(&[u8]) -> usize>,
    hit: Lines,
    miss: Lines,
}

/// `n` bytes of lowercase words: no digit, no `|`, none of [`WORDS`].
fn filler(n: usize) -> Vec<u8> {
    b"lorem ipsum dolor sit amet "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

/// `n` bytes: `head`, then `unit` repeated, then `tail`.
fn grown(head: &str, unit: &str, tail: &str, n: usize) -> Vec<u8> {
    let room = n.saturating_sub(head.len() + tail.len());
    let mut line = head.as_bytes().to_vec();
    line.extend(unit.bytes().cycle().take(room));
    line.extend_from_slice(tail.as_bytes());
    line
}

/// Filler that ends with `needle`.
fn ends_with(needle: &'static str) -> Lines {
    Box::new(move |n| {
        let mut line = filler(n.saturating_sub(needle.len()));
        line.extend_from_slice(needle.as_bytes());
        line
    })
}

fn searches() -> Vec<Case> {
    let finder = memchr::memmem::Finder::new("needle01");
    let words = AhoCorasick::new(WORDS).unwrap();
    let lazy = hybrid::regex::Regex::new("[0-9]+-[0-9]+ [a-z]+=[0-9a-f]+").unwrap();
    let mut lazy_cache = lazy.create_cache();
    vec![
        Case {
            name: "memchr".into(),
            run: Box::new(|h| memchr::memchr(b'|', h).map_or(0, |i| i + 1)),
            hit: ends_with("|"),
            miss: Box::new(filler),
        },
        Case {
            name: "literal".into(),
            run: Box::new(|h| usize::from(h.starts_with(b"lorem ip"))),
            hit: Box::new(filler),
            miss: Box::new(|n| grown("x", "lorem ipsum ", "", n)),
        },
        Case {
            name: "utf8".into(),
            run: Box::new(|h| usize::from(std::str::from_utf8(h).is_ok())),
            hit: Box::new(filler),
            miss: Box::new(|n| grown("\u{e9}", "lorem ipsum ", "", n)[1..].to_vec()),
        },
        Case {
            name: "memmem".into(),
            run: Box::new(move |h| finder.find(h).map_or(0, |i| i + 1)),
            hit: ends_with("needle01"),
            miss: Box::new(filler),
        },
        Case {
            name: "aho_corasick".into(),
            run: Box::new(move |h| words.find(h).map_or(0, |m| m.end())),
            hit: ends_with("timeout"),
            miss: Box::new(filler),
        },
        Case {
            name: "lazy_dfa_find".into(),
            run: Box::new(move |h| lazy.find(&mut lazy_cache, h).map_or(0, |m| m.end())),
            hit: ends_with("12-34 key=deadbeef"),
            miss: Box::new(filler),
        },
    ]
}

fn fields() -> Vec<Case> {
    FIELDS
        .iter()
        .map(|f| {
            let &(_, sample, grows) = SAMPLES
                .iter()
                .find(|(name, ..)| *name == f.name)
                .unwrap_or_else(|| panic!("no sample for the field {}", f.name));
            let hit = move |n: usize| {
                if grows {
                    grown("", sample, "", n)
                } else {
                    let mut line = format!("{sample} ").into_bytes();
                    line.extend(filler(n.saturating_sub(line.len())));
                    line
                }
            };
            let scanned = (f.scan)(&hit(256), 0);
            assert!(
                matches!(scanned, Scan::Match(end) if end >= sample.len()),
                "{}: the sample scans as {scanned:?}",
                f.name
            );
            let scan = f.scan;
            // A field that matches any line has no miss, so that row repeats the hit.
            let never = |n: usize| grown(" ", "lorem ipsum ", "", n);
            let always = matches!(scan(&never(256), 0), Scan::Match(_));
            assert_eq!(always, ANY_LINE.contains(&f.name), "{}", f.name);
            Case {
                name: format!("field.{}", f.name),
                run: Box::new(move |h| match scan(h, 0) {
                    Scan::Match(end) => end,
                    Scan::NoMatch => 0,
                    _ => usize::MAX,
                }),
                hit: Box::new(hit),
                miss: if always {
                    Box::new(hit)
                } else {
                    Box::new(never)
                },
            }
        })
        .collect()
}

/// A search from the start of `h` only.
fn anchored(h: &[u8]) -> Input<'_> {
    Input::new(h).anchored(Anchored::Yes)
}

fn captures() -> Vec<Case> {
    let hit = |n| grown("key=12345 ", "x", "", n);
    let miss = |n| grown("key:12345 ", "x", "", n);
    let one = onepass::DFA::new(CAPTURES).unwrap();
    let (mut one_cache, mut one_caps) = (one.create_cache(), one.create_captures());
    let pike = PikeVM::new(CAPTURES).unwrap();
    let (mut pike_cache, mut pike_caps) = (pike.create_cache(), pike.create_captures());
    let whole = meta::Regex::new(CAPTURES).unwrap();
    let mut whole_caps = whole.create_captures();
    let grok = Grok::builder("costs")
        .pattern("^%{WORD:k}=%{INT:v} %{NOTSPACE:rest}$")
        .build()
        .unwrap();
    assert_eq!(grok.tier(), Tier::Field, "the grok case must lower");
    #[cfg_attr(
        not(feature = "backtracking"),
        allow(unused_mut, reason = "the backtracking case pushes onto it")
    )]
    let mut cases = vec![
        Case {
            name: "onepass_captures".into(),
            run: Box::new(move |h| {
                one.try_search(&mut one_cache, &anchored(h), &mut one_caps)
                    .unwrap();
                one_caps.get_group(3).map_or(0, |s| s.len())
            }),
            hit: Box::new(hit),
            miss: Box::new(miss),
        },
        Case {
            name: "pikevm_captures".into(),
            run: Box::new(move |h| {
                pike.search(&mut pike_cache, &anchored(h), &mut pike_caps);
                pike_caps.get_group(3).map_or(0, |s| s.len())
            }),
            hit: Box::new(hit),
            miss: Box::new(miss),
        },
        Case {
            name: "meta_captures".into(),
            run: Box::new(move |h| {
                whole.search_captures(&Input::new(h), &mut whole_caps);
                whole_caps.get_group(3).map_or(0, |s| s.len())
            }),
            hit: Box::new(hit),
            miss: Box::new(miss),
        },
        Case {
            name: "grok_native".into(),
            run: Box::new(move |h| {
                let mut out = Count::default();
                black_box(grok.parse(h, &mut out).unwrap());
                written(&out)
            }),
            hit: Box::new(hit),
            miss: Box::new(miss),
        },
    ];
    #[cfg(feature = "backtracking")]
    {
        let look = fancy_regex::Regex::new(r"^([a-z]+)=([0-9]+) (?=\S)(\S+)$").unwrap();
        cases.push(Case {
            name: "backtracking_captures".into(),
            run: Box::new(move |h| {
                let text = std::str::from_utf8(h).unwrap();
                let found = look.captures(text).unwrap();
                found.and_then(|c| c.get(3)).map_or(0, |m| m.as_str().len())
            }),
            hit: Box::new(hit),
            miss: Box::new(miss),
        });
    }
    cases
}

fn parsers() -> Vec<Case> {
    grippo::parse::Resolve::candidates(&format::Formats::stock())
        .into_iter()
        // A decoder's work follows what it decodes to, which a line cost can't price.
        .filter(|parser| !parser.decodes())
        .map(|parser| {
            let &(_, head, tail) = LINES
                .iter()
                .find(|(name, ..)| *name == parser.name())
                .unwrap_or_else(|| panic!("no line for the parser {}", parser.name()));
            let hit = move |n| grown(head, "lorem ipsum ", tail, n);
            let read = parser.parse(&hit(256), &mut Count::default()).unwrap();
            assert_ne!(read, Parsed::NoMatch, "{}: the line misses", parser.name());
            Case {
                name: format!("parser.{}", parser.name()),
                run: Box::new(move |h| {
                    let mut out = Count::default();
                    black_box(parser.parse(h, &mut out).unwrap());
                    written(&out)
                }),
                hit: Box::new(hit),
                miss: Box::new(filler),
            }
        })
        .collect()
}

/// What a grok parser's step plan costs, for `Grok::cost` to build from: a
/// plan of one literal, one of 32 steps, a field whose end the regex has to
/// settle beside the same field with a fixed end, and a class run.
fn steps() -> Vec<Case> {
    let grok = |pattern: &str| {
        let g = Grok::builder("costs").pattern(pattern).build().unwrap();
        assert_eq!(g.tier(), Tier::Field, "{pattern} must lower");
        g
    };
    let ts = "2026-11-27T13:55:36.123Z";
    let rows: Vec<(&str, Grok, Lines)> = vec![
        ("grok.base", grok("^l"), Box::new(filler)),
        (
            "grok.steps",
            grok(&format!("^{}", "[a-z]-".repeat(16))),
            Box::new(|n| grown(&"a-".repeat(16), "lorem ipsum ", "", n)),
        ),
        (
            "grok.settled",
            grok("^%{TIMESTAMP_ISO8601:t} "),
            Box::new(move |n| grown(&format!("{ts} "), "lorem ipsum ", "", n)),
        ),
        (
            "grok.unsettled",
            grok("^%{TIMESTAMP_ISO8601:t}[|]"),
            Box::new(move |n| grown(&format!("{ts}|"), "lorem ipsum ", "", n)),
        ),
        ("grok.run", grok("^[a-z ]+$"), Box::new(filler)),
        // A stock format, on its generated code and, given a library, on the steps.
        (
            "grok.stock.syslogline",
            grok("^%{SYSLOGLINE}$"),
            Box::new(|n| grown("Nov 27 18:30:00 web01 sshd[1234]: ", "lorem ipsum ", "", n)),
        ),
        (
            "grok.steps.syslogline",
            Grok::builder("costs")
                .library(grippo::grok::Library::default())
                .pattern("^%{SYSLOGLINE}$")
                .build()
                .unwrap(),
            Box::new(|n| grown("Nov 27 18:30:00 web01 sshd[1234]: ", "lorem ipsum ", "", n)),
        ),
    ];
    rows.into_iter()
        .map(|(name, g, hit)| {
            let read = g.parse(&hit(256), &mut Count::default()).unwrap();
            assert_ne!(read, Parsed::NoMatch, "{name}: the line misses");
            Case {
                name: name.into(),
                run: Box::new(move |h| {
                    let mut out = Count::default();
                    black_box(g.parse(h, &mut out).unwrap());
                    written(&out)
                }),
                hit,
                miss: Box::new(|n| grown("9", "lorem ipsum ", "", n)),
            }
        })
        .collect()
}

/// The line an access log starts with, up to the user agent, and what closes
/// it.
/// The line is after Apache's example:
/// <https://httpd.apache.org/docs/2.4/logs.html>.
const ACCESS: (&str, &str) = (
    r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" ""#,
    "\"",
);

/// Formats written as a spec, beside the hand-written parser for the same
/// line: a grok pattern on the step plan, and a dissect pattern.
fn specs() -> Vec<Case> {
    let line = |name: &str| {
        let &(_, head, tail) = LINES.iter().find(|(n, ..)| *n == name).unwrap();
        move |n| grown(head, "lorem ipsum ", tail, n)
    };
    let access = |n| grown(ACCESS.0, "Mozilla ", ACCESS.1, n);
    let combined = r#"%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-agent}i""#;
    let dissect: Box<dyn Parser> = Box::new(format::access::apache(combined).unwrap());
    let grok = |pattern: &str| -> Box<dyn Parser> {
        let g = Grok::builder("costs").pattern(pattern).build().unwrap();
        assert_eq!(g.tier(), Tier::Field, "{pattern} must lower");
        Box::new(g)
    };
    let rows: [(&str, Box<dyn Parser>, Lines); 4] = [
        (
            "grok.cri",
            grok(
                "^%{TIMESTAMP_ISO8601:timestamp} (?<stream>stdout|stderr) (?<flag>[FP]) %{GREEDYDATA:message}$",
            ),
            Box::new(line("cri")),
        ),
        (
            "grok.syslog",
            grok(
                "^<%{NONNEGINT:pri}>%{NONNEGINT:version} %{TIMESTAMP_ISO8601:timestamp} %{NOTSPACE:hostname} %{NOTSPACE:appname} %{NOTSPACE:procid} %{NOTSPACE:msgid} - %{GREEDYDATA:message}$",
            ),
            Box::new(line("syslog")),
        ),
        (
            "grok.access",
            grok("^%{COMBINEDAPACHELOG}$"),
            Box::new(access),
        ),
        ("dissect.access", dissect, Box::new(access)),
    ];
    rows.into_iter()
        .map(|(name, parser, hit)| {
            let read = parser.parse(&hit(256), &mut Count::default()).unwrap();
            assert_ne!(read, Parsed::NoMatch, "{name}: the line misses");
            Case {
                name: name.into(),
                run: Box::new(move |h| {
                    let mut out = Count::default();
                    black_box(parser.parse(h, &mut out).unwrap());
                    written(&out)
                }),
                hit,
                miss: Box::new(filler),
            }
        })
        .collect()
}

/// The median time of one bench, in ns, from the record Criterion wrote since `start`.
fn median(home: &Path, name: &str, line: &str, size: usize, start: SystemTime) -> Option<f64> {
    let path = home
        .join(name)
        .join(line)
        .join(size.to_string())
        .join("new/estimates.json");
    if std::fs::metadata(&path).ok()?.modified().ok()? < start {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let estimates: serde_json::Value = serde_json::from_str(&text).ok()?;
    estimates["median"]["point_estimate"].as_f64()
}

/// Least squares over the three lines' lengths: ns fixed, and ns per byte. Neither is
/// below zero: a falling line is noise on a cost that doesn't grow and reads
/// as the mean, and a line that starts below zero is refitted through it.
#[allow(
    clippy::cast_precision_loss,
    reason = "sizes and counts far below 2^52"
)]
fn fit(lens: [usize; 3], times: [f64; 3]) -> (f64, f64) {
    let sizes = lens.map(|n| n as f64);
    let mean = |v: [f64; 3]| v.iter().sum::<f64>() / 3.0;
    let (x, y) = (mean(sizes), mean(times));
    let rise: f64 = sizes
        .iter()
        .zip(times)
        .map(|(s, t)| (s - x) * (t - y))
        .sum();
    let run: f64 = sizes.iter().map(|s| (s - x).powi(2)).sum();
    let per_byte = rise / run;
    let fixed = per_byte.mul_add(-x, y);
    if per_byte < 0.0 {
        (y, 0.0)
    } else if fixed < 0.0 {
        let through_zero: f64 = sizes.iter().zip(times).map(|(s, t)| s * t).sum();
        (0.0, through_zero / sizes.iter().map(|s| s * s).sum::<f64>())
    } else {
        (fixed, per_byte)
    }
}

/// A primitive's name, and its hit and miss lines' lengths at each size.
type Measured = (String, [[usize; 3]; 2]);

/// One row per primitive: its fit on a hit and on a miss.
fn table(home: &Path, measured: &[Measured], start: SystemTime) -> Result<String, String> {
    let mut out = String::from(
        "primitive\tarch\thit_fixed_ns\thit_ns_per_byte\tmiss_fixed_ns\tmiss_ns_per_byte\n",
    );
    for (name, lens) in measured {
        let mut row = format!("{name}\t{}", std::env::consts::ARCH);
        for (line, lens) in ["hit", "miss"].into_iter().zip(lens) {
            let mut times = [0.0; 3];
            for (time, size) in times.iter_mut().zip(SIZES) {
                *time = median(home, name, line, size, start).ok_or_else(|| {
                    format!("this run gave no result for {name}/{line}/{size}: run every bench")
                })?;
            }
            let (fixed, per_byte) = fit(*lens, times);
            // Writing to a String can't fail.
            let _ = write!(row, "\t{fixed:.1}\t{per_byte:.4}");
        }
        out.push_str(&row);
        out.push('\n');
    }
    Ok(out)
}

fn main() {
    let start = SystemTime::now();
    let mut criterion = Criterion::default()
        .sample_size(20)
        .warm_up_time(Duration::from_millis(300))
        .measurement_time(Duration::from_secs(1))
        .configure_from_args();
    let mut cases = searches();
    cases.extend(fields());
    cases.extend(captures());
    cases.extend(parsers());
    cases.extend(specs());
    cases.extend(steps());
    let mut measured: Vec<Measured> = Vec::new();
    for mut case in cases {
        let lines: Vec<(usize, usize, &str, Vec<u8>)> = SIZES
            .into_iter()
            .enumerate()
            .flat_map(|(at, size)| {
                [
                    (at, 0, "hit", (case.hit)(size)),
                    (at, 1, "miss", (case.miss)(size)),
                ]
            })
            .collect();
        let mut lens = [[0; 3]; 2];
        for (at, which, _, input) in &lines {
            lens[*which][*at] = input.len();
        }
        measured.push((case.name.clone(), lens));
        let mut group = criterion.benchmark_group(&case.name);
        for (at, _, line, input) in &lines {
            group.throughput(Throughput::Bytes(input.len() as u64));
            group.bench_function(BenchmarkId::new(*line, SIZES[*at]), |b| {
                b.iter(|| black_box((case.run)(black_box(input))));
            });
        }
        group.finish();
    }
    criterion.final_summary();
    drop(criterion);
    let Some(out) = std::env::var_os("GRIPPO_COSTS_OUT") else {
        return;
    };
    let Some(home) = std::env::var_os("CRITERION_HOME") else {
        eprintln!("GRIPPO_COSTS_OUT needs CRITERION_HOME set, to find the results");
        std::process::exit(2);
    };
    match table(Path::new(&home), &measured, start) {
        Ok(rows) => std::fs::write(&out, rows).unwrap(),
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(2);
        }
    }
}
