// Project:   grippo
// File:      crates/grippo/benches/driver.rs
// Purpose:   The chain driver against bare parser calls: named hops, auto and auto*
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the driver costs on top of the parsers it runs. A mixed stream of
//! syslog, CEF, LEEF and GELF lines goes through `auto` and `auto*`, and
//! through the matching parser called bare. A steady syslog source goes
//! through the chains a config would name for it.
//!
//! Run with `cargo bench --bench driver --all-features`.

#![allow(
    clippy::unwrap_used,
    reason = "a bench case that fails to build is a bench bug"
)]
#![allow(
    clippy::significant_drop_tightening,
    reason = "a benchmark group lives for its benches"
)]

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use grippo::format::Formats;
use grippo::parse::{
    FieldSink, FieldValue, ParsePlan, ParseStatus, Parsed, Parser, Resolve, SinkMark,
};

/// The stock parser named `name`.
fn stock(name: &str) -> Arc<dyn Parser> {
    Formats::stock().resolve(name, None).unwrap()
}

/// Counts field bytes so no arm pays for storing them.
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

/// One line of each format, with the stock parser that reads it.
const LINES: [(&str, &str); 4] = [
    (
        "syslog",
        "<34>1 2026-11-27T13:55:36.123Z web-01 app 1234 ID47 - disk at 91% on /var",
    ),
    (
        "cef",
        "CEF:0|Acme|Gate|1.0|100|Login|5|src=10.0.0.1 dst=10.0.0.2 suser=alice msg=ok",
    ),
    (
        "leef",
        "LEEF:1.0|Acme|Gate|1.0|100|src=10.0.0.1\tdst=10.0.0.2\tusrName=alice",
    ),
    (
        "gelf",
        r#"{"version":"1.1","host":"web-01","short_message":"disk at 91%","level":4}"#,
    ),
];

/// A syslog line whose message is a JSON object: the commonest nesting.
const SYSLOG_JSON: &str = concat!(
    "<134>1 2026-11-27T13:55:36.123Z web-01 app 1234 ID47 - ",
    r#"{"ts":"2026-11-27T13:55:36.123Z","level":"info","user":"alice","src":"10.0.0.1","#,
    r#""dst":"10.0.0.2","http":{"method":"GET","status":200,"path":"/api/v1/items","#,
    r#""bytes":5120},"tags":["a","b"],"msg":"request served"}"#,
);

/// A JSON record with a CEF event in one of its twelve values.
const JSON_EVENT: &str = concat!(
    r#"{"ts":"2026-11-27T13:55:36.123Z","level":"info","host":"web-01","pid":1234,"#,
    r#""user":"alice","src":"10.0.0.1","dst":"10.0.0.2","proto":"tcp","bytes":5120,"#,
    r#""event":"CEF:0|Acme|Gate|1.0|100|Login|5|src=10.0.0.1 dst=10.0.0.2 suser=alice","#,
    r#""region":"ap-southeast-2","msg":"request served"}"#,
);

/// Lines that start with a month's letters and aren't syslog.
const MONTH_LED_TEXT: [&str; 8] = [
    "Janitor started the nightly sweep of /var/tmp",
    "Marching orders received from the scheduler",
    "Jan 99 is no date, and this is a note",
    "May the fourth be with you",
    "August report is attached, 14 pages",
    "Sep total 1,204 rows in 3 files",
    "October budget approved by finance",
    "Decoded 14 frames from stream 7",
];

/// A syslog line as a file holds it, with no `<PRI>`.
const FILE_HEADER: &str =
    "Mar 15 08:00:01 web-01 sshd[1234]: Accepted publickey for deploy from 10.10.1.5 port 43210";

/// A JSON record of twelve short values that start with a month's first
/// letter, which `auto*` has to look at and pass over.
const JSON_NAMES: &str = concat!(
    r#"{"first":"Jane","last":"Marlow","city":"Adelaide","state":"SA","team":"Ops","#,
    r#""lead":"Nina","desk":"D14","floor":"Mezzanine","role":"Analyst","shift":"Day","#,
    r#""site":"Junction Oval","note":"Fine"}"#,
);

/// One chain over `lines`, a pass a sample, whatever each line parses to.
fn passes(
    g: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    registry: &Formats,
    name: &str,
    text: &str,
    lines: &[&[u8]],
) {
    let plan = ParsePlan::from_chain(text, registry).unwrap();
    let mut scratch = plan.scratch();
    g.bench_function(name, |b| {
        b.iter(|| {
            let mut out = Count::default();
            for line in lines {
                black_box(plan.parse_with(black_box(line), &mut scratch, &mut out));
            }
            black_box(out.0)
        });
    });
}

/// One chain over `lines`, a pass a sample.
fn chain(
    g: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    registry: &Formats,
    name: &str,
    text: &str,
    lines: &[&[u8]],
    layers: usize,
) {
    let plan = ParsePlan::from_chain(text, registry).unwrap();
    let mut scratch = plan.scratch();
    let mut total = 0;
    for line in lines {
        let outcome = plan.parse_with(line, &mut scratch, &mut Count::default());
        assert!(
            matches!(
                outcome.status(),
                ParseStatus::Parsed | ParseStatus::Fallback
            ),
            "{text}: {:?}",
            String::from_utf8_lossy(line)
        );
        total += outcome.layers();
    }
    assert_eq!(total, layers, "{text}");
    g.bench_function(name, |b| {
        b.iter(|| {
            let mut out = Count::default();
            for line in lines {
                black_box(plan.parse_with(black_box(line), &mut scratch, &mut out));
            }
            black_box(out.0)
        });
    });
}

fn bench(c: &mut Criterion) {
    let registry = Formats::stock();
    let bare: Vec<Arc<dyn Parser>> = LINES.iter().map(|(name, _)| stock(name)).collect();
    let lines: Vec<&[u8]> = LINES.iter().map(|(_, l)| l.as_bytes()).collect();
    let bytes: usize = lines.iter().map(|l| l.len()).sum();

    let mut g = c.benchmark_group("driver/mixed4");
    g.throughput(Throughput::Bytes(bytes as u64));
    g.bench_function("bare_parser", |b| {
        b.iter(|| {
            let mut out = Count::default();
            for (parser, line) in bare.iter().zip(&lines) {
                black_box(parser.parse(black_box(line), &mut out).unwrap());
            }
            black_box(out.0)
        });
    });
    chain(&mut g, &registry, "auto", "auto", &lines, 4);
    chain(&mut g, &registry, "auto_star", "auto*", &lines, 4);
    g.finish();

    // One format all the way: the driver's cost on a steady source, whose
    // message no format claims.
    let syslog = &lines[..1];
    let mut g = c.benchmark_group("driver/syslog");
    g.throughput(Throughput::Bytes(syslog[0].len() as u64));
    g.bench_function("bare_parser", |b| {
        b.iter(|| {
            let mut out = Count::default();
            black_box(bare[0].parse(black_box(syslog[0]), &mut out).unwrap());
            black_box(out.0)
        });
    });
    chain(&mut g, &registry, "named", "syslog", syslog, 1);
    chain(
        &mut g,
        &registry,
        "named_then_auto",
        "syslog > auto",
        syslog,
        1,
    );
    chain(&mut g, &registry, "auto", "auto", syslog, 1);
    chain(&mut g, &registry, "auto_star", "auto*", syslog, 1);
    g.finish();

    // Lines and values that start as a month name does.
    let text: Vec<&[u8]> = MONTH_LED_TEXT.iter().map(|l| l.as_bytes()).collect();
    let mut g = c.benchmark_group("driver/month_led");
    passes(&mut g, &registry, "text_auto", "auto", &text);
    passes(&mut g, &registry, "text_auto_star", "auto*", &text);
    passes(
        &mut g,
        &registry,
        "file_header_auto",
        "auto",
        &[FILE_HEADER.as_bytes()],
    );
    passes(
        &mut g,
        &registry,
        "json_names_auto_star",
        "auto*",
        &[JSON_NAMES.as_bytes()],
    );
    g.finish();

    nested(c, &registry);
    detection(c);
}

/// A body handed to a second parser, and a value handed to one.
#[cfg(feature = "format-ndjson")]
fn nested(c: &mut Criterion, registry: &Formats) {
    let (syslog, ndjson, cef) = (stock("syslog"), stock("ndjson"), stock("cef"));

    let line = [SYSLOG_JSON.as_bytes()];
    let mut g = c.benchmark_group("driver/syslog_json");
    g.throughput(Throughput::Bytes(line[0].len() as u64));
    g.bench_function("bare_parsers", |b| {
        b.iter(|| {
            let mut out = Count::default();
            let outer = syslog.parse(black_box(line[0]), &mut out).unwrap();
            let Parsed::Body { span, .. } = outer else {
                unreachable!("invariant: syslog hands its message on")
            };
            black_box(ndjson.parse(&line[0][span], &mut out).unwrap());
            black_box(out.0)
        });
    });
    chain(&mut g, registry, "named", "syslog > ndjson", &line, 2);
    chain(
        &mut g,
        registry,
        "named_then_auto",
        "syslog > auto",
        &line,
        2,
    );
    chain(&mut g, registry, "auto_star", "auto*", &line, 2);
    g.finish();

    let line = [JSON_EVENT.as_bytes()];
    let start = JSON_EVENT.find("CEF:").unwrap();
    let end = start + JSON_EVENT[start..].find('"').unwrap();
    let event = &line[0][start..end];
    let mut g = c.benchmark_group("driver/json_value");
    g.throughput(Throughput::Bytes(line[0].len() as u64));
    g.bench_function("bare_parsers", |b| {
        b.iter(|| {
            let mut out = Count::default();
            black_box(ndjson.parse(black_box(line[0]), &mut out).unwrap());
            black_box(cef.parse(black_box(event), &mut out).unwrap());
            black_box(out.0)
        });
    });
    chain(&mut g, registry, "named", "ndjson", &line, 1);
    chain(
        &mut g,
        registry,
        "named_field",
        r#"ndjson > field("event"):cef"#,
        &line,
        2,
    );
    chain(
        &mut g,
        registry,
        "named_each",
        "ndjson > each:cef",
        &line,
        2,
    );
    chain(&mut g, registry, "auto_star", "auto*", &line, 2);
    g.finish();
}

#[cfg(not(feature = "format-ndjson"))]
fn nested(_: &mut Criterion, _: &Formats) {}

/// Words with no byte a stock format's signature looks for.
#[cfg(feature = "grok")]
fn plain(bytes: usize) -> String {
    let words = [
        "link", "up", "on", "port", "three", "after", "retry", "none",
    ];
    let mut text = String::with_capacity(bytes + 8);
    let mut i = 0;
    while text.len() < bytes {
        text.push_str(words[i % words.len()]);
        text.push(' ');
        i += 3;
    }
    text.truncate(bytes);
    text
}

/// Stock grok formats to register beside the stock parsers, so detection has
/// more candidates to rule out.
#[cfg(feature = "grok")]
const GROK_FORMATS: &str = "CISCOFW104001 CISCOFW104002 CISCOFW105003 CISCOFW105004 CISCOFW105005 \
    CISCOFW105008 CISCOFW105009 CISCOFW106001 CISCOFW106014 CISCOFW106015 CISCOFW106021 \
    CISCOFW106023 CISCOFW106100 CISCOFW110002 CISCOFW302010 CISCOFW304001 CISCOFW305011 \
    CISCOFW313005 CISCOFW321001 CISCOFW402117 CISCOFW402119 CISCOFW419001 CISCOFW419002 \
    CISCOFW500004 CISCOFW713172 CISCOFW733100 BACULA_LOG_ALL_RECORDS_PRUNED \
    BACULA_LOG_BEGIN_PRUNE_JOBS BACULA_LOG_CANCELLING BACULA_LOG_CLIENT_RBJ BACULA_LOG_DIFF_FS \
    BACULA_LOG_DUPLICATE BACULA_LOG_END_VOLUME BACULA_LOG_FATAL_CONN BACULA_LOG_JOB \
    BACULA_LOG_JOBEND BACULA_LOG_MARKCANCEL BACULA_LOG_MAX_CAPACITY BACULA_LOG_NEW_LABEL \
    BACULA_LOG_NEW_MOUNT BACULA_LOG_NEW_VOLUME BACULA_LOG_NOJOBS BACULA_LOG_NOOPEN \
    BACULA_LOG_NOOPENDIR BACULA_LOG_NOSTAT BACULA_LOG_NO_AUTH BACULA_LOG_NO_CONNECT \
    BACULA_LOG_PRUNED_FILES BACULA_LOG_PRUNED_JOBS BACULA_LOG_READYAPPEND BACULA_LOG_STARTJOB \
    BACULA_LOG_STARTRESTORE BACULA_LOG_USEDEVICE BACULA_LOG_VOLUME_PREVWRITTEN \
    BACULA_LOG_WROTE_LABEL COMBINEDAPACHELOG COMMONAPACHELOG CRONLOG CATALINALOG BIND9 GLOG \
    HAPROXYHTTP HAPROXYTCP ELB_ACCESS_LOG ALB_ACCESS_LOG CLOUDFRONT_ACCESS_LOG";

/// What auto-detection costs a record no format claims, against its length
/// and against the number of registered candidates, alone and as the message
/// under a syslog header.
#[cfg(feature = "grok")]
fn detection(c: &mut Criterion) {
    let mut g = c.benchmark_group("driver/no_match");
    for extra in [0_usize, 16, 64] {
        let mut registry = Formats::stock();
        let mut detectable = 0;
        for name in GROK_FORMATS.split_whitespace().take(extra) {
            let grok = grippo::grok::Grok::builder(format!("grok:{}", name.to_lowercase()))
                .pattern(format!("^%{{{name}}}$"))
                .build()
                .unwrap();
            detectable += usize::from(grok.detectable());
            registry.register(Arc::new(grok)).unwrap();
        }
        assert!(
            extra == 0 || detectable > 0,
            "no grok format has a signature literal"
        );
        let auto = ParsePlan::from_chain("auto*", &registry).unwrap();
        for bytes in [64_usize, 1024] {
            let text = plain(bytes);
            let framed = format!("<134>Nov 28 01:02:03 host01 {text}");
            for (shape, line, layers) in [("text", &text, 0), ("syslog_text", &framed, 1)] {
                let mut scratch = auto.scratch();
                let outcome = auto.parse_with(line.as_bytes(), &mut scratch, &mut Count::default());
                assert_eq!(outcome.layers(), layers, "{shape} {bytes}");
                g.throughput(Throughput::Bytes(line.len() as u64));
                g.bench_function(format!("{shape}_{bytes}B_plus{extra}"), |b| {
                    b.iter(|| {
                        let mut out = Count::default();
                        black_box(auto.parse_with(
                            black_box(line.as_bytes()),
                            &mut scratch,
                            &mut out,
                        ));
                        black_box(out.0)
                    });
                });
            }
        }
    }
    g.finish();
}

#[cfg(not(feature = "grok"))]
const fn detection(_: &mut Criterion) {}

criterion_group!(benches, bench);
criterion_main!(benches);
