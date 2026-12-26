// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/prometheus/tests.rs
// Purpose:   Conformance and reference tests for the Prometheus line reader
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::HashMap;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::*;
use crate::sub::parser::parse::Fields;

type Rows = Vec<(String, String)>;

fn rows(out: &Fields<'_>) -> Rows {
    out.iter()
        .map(|(k, v)| (k.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
        .collect()
}

fn want(pairs: &[(&str, &str)]) -> Rows {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn lines_read_by_the_stateless_parser() {
    // A line, then its fields, or the offset it fails at. An empty list is
    // NoMatch.
    let table: &[(&str, Result<&[(&str, &str)], usize>)] = &[
        ("up 1", Ok(&[("name", "up"), ("value", "1")])),
        (
            r#"http_requests_total{method="post",code="200"} 1027 1395066363000"#,
            Ok(&[
                ("labels.method", "post"),
                ("labels.code", "200"),
                ("name", "http_requests_total"),
                ("value", "1027"),
                ("timestamp", "1395066363000"),
            ]),
        ),
        (
            "  metric_without_timestamp_and_labels\t12.47  ",
            Ok(&[
                ("name", "metric_without_timestamp_and_labels"),
                ("value", "12.47"),
            ]),
        ),
        (
            r#"msdos_file_access_time_seconds{path="C:\\DIR\\FILE.TXT",error="Cannot find file:\n\"FILE.TXT\""} 1.458255915e9"#,
            Ok(&[
                ("labels.path", r"C:\DIR\FILE.TXT"),
                ("labels.error", "Cannot find file:\n\"FILE.TXT\""),
                ("name", "msdos_file_access_time_seconds"),
                ("value", "1.458255915e9"),
            ]),
        ),
        (
            r#"rpc_duration_seconds{quantile="0.5",} NaN"#,
            Ok(&[
                ("labels.quantile", "0.5"),
                ("name", "rpc_duration_seconds"),
                ("value", "NaN"),
            ]),
        ),
        ("x +Inf", Ok(&[("name", "x"), ("value", "+Inf")])),
        (
            "x -Inf -12",
            Ok(&[("name", "x"), ("value", "-Inf"), ("timestamp", "-12")]),
        ),
        ("x{} 1\r", Ok(&[("name", "x"), ("value", "1")])),
        (
            "ns:metric_name 3",
            Ok(&[("name", "ns:metric_name"), ("value", "3")]),
        ),
        (
            r#"{"my.metric", "my.label"="a", b="c"} 2"#,
            Ok(&[
                (r#"labels["my.label"]"#, "a"),
                ("labels.b", "c"),
                ("name", "my.metric"),
                ("value", "2"),
            ]),
        ),
        (
            r#"foo_bucket{le="0.5"} 3 1520879607.789 # {trace_id="oHg5SJYRHA0"} 9.8 1520879607.789"#,
            Ok(&[
                ("labels.le", "0.5"),
                ("name", "foo_bucket"),
                ("value", "3"),
                ("timestamp", "1520879607.789"),
                ("exemplar.labels.trace_id", "oHg5SJYRHA0"),
                ("exemplar.value", "9.8"),
                ("exemplar.timestamp", "1520879607.789"),
            ]),
        ),
        (
            r#"foo_total 17 # {id="a"} 1"#,
            Ok(&[
                ("name", "foo_total"),
                ("value", "17"),
                ("exemplar.labels.id", "a"),
                ("exemplar.value", "1"),
            ]),
        ),
        (
            "# HELP http_requests_total The total number\\nof requests \\\\ \\x.",
            Ok(&[
                ("name", "http_requests_total"),
                ("help", "The total number\nof requests \\ \\x."),
            ]),
        ),
        (
            "# TYPE http_requests_total counter",
            Ok(&[("name", "http_requests_total"), ("type", "counter")]),
        ),
        (
            "# UNIT foo_seconds seconds",
            Ok(&[("name", "foo_seconds"), ("unit", "seconds")]),
        ),
        ("# HELP empty", Ok(&[("name", "empty"), ("help", "")])),
        (
            r#"# TYPE "my.metric" gauge"#,
            Ok(&[("name", "my.metric"), ("type", "gauge")]),
        ),
        ("", Ok(&[])),
        ("   \r", Ok(&[])),
        ("# a comment", Ok(&[])),
        ("#nospace TYPE x counter", Ok(&[])),
        ("#TYPED x counter", Ok(&[])),
        ("#TYPE x counter", Ok(&[("name", "x"), ("type", "counter")])),
        ("#\tHELP x y", Ok(&[("name", "x"), ("help", "y")])),
        ("# EOF", Ok(&[])),
        ("# TYPE x countre", Err(9)),
        ("# TYPE", Err(6)),
        ("# HELP 9x text", Err(7)),
        ("up", Err(2)),
        ("up one", Err(3)),
        ("up 1 2 3", Err(7)),
        ("up 1 soon", Err(5)),
        ("up 1 NaN", Err(5)),
        ("up 1 +Inf", Err(5)),
        ("up 1 -Inf", Err(5)),
        (r#"up{a="1"b="2"} 1"#, Err(8)),
        ("up{a=1} 1", Err(5)),
        (r#"up{a="1} 1"#, Err(5)),
        ("up{a} 1", Err(3)),
        (r#"up{"q"} 1"#, Err(3)),
        (r#"{a="1"} 1"#, Err(0)),
        ("{} 1", Err(0)),
        ("9up 1", Err(0)),
        (
            r#"up{a="\xff"} 1"#,
            Ok(&[("labels.a", "\\xff"), ("name", "up"), ("value", "1")]),
        ),
        ("up 1 # trace", Err(7)),
        ("up 1 # {a=\"b\"}", Err(14)),
        (r#"a_total 1 # {a="b"} 0.5 NaN"#, Err(24)),
    ];
    let p = Prometheus::new();
    assert_eq!(p.name(), "prometheus");
    for (line, expected) in table {
        let mut out = Fields::new();
        match (p.parse(line.as_bytes(), &mut out), expected) {
            (Ok(Parsed::NoMatch), Ok([])) => assert!(out.is_empty(), "{line}"),
            (Ok(Parsed::Done), Ok(w)) => assert_eq!(rows(&out), want(w), "{line}"),
            (Err(ParseError::Malformed { offset, .. }), Err(at)) => {
                assert_eq!(offset, *at, "{line}");
                assert!(out.is_empty(), "{line} wrote {:?}", rows(&out));
            }
            (got, _) => panic!("{line}: {got:?} {:?}", rows(&out)),
        }
    }
}

/// Each sample line of the corpus's Prometheus and `OpenMetrics` files writes the metric
/// name its first word spells.
#[test]
fn corpus_samples_write_the_metric_name_their_line_starts_with() {
    let mut samples = 0;
    grippo_testkit::corpus::for_each_record("prometheus", |r| {
        for (_, line) in grippo_testkit::corpus::lines(r.bytes) {
            let mut out = Fields::new();
            if !matches!(Prometheus::new().parse(line, &mut out), Ok(Parsed::Done)) {
                continue;
            }
            let Some(name) = out.get("name") else {
                continue;
            };
            let start = line.trim_ascii_start();
            if !start
                .first()
                .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
            {
                continue;
            }
            let end = start
                .iter()
                .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b':')))
                .unwrap_or(start.len());
            assert_eq!(
                &*name.bytes,
                &start[..end],
                "{}",
                String::from_utf8_lossy(line)
            );
            samples += 1;
        }
    });
    assert!(samples > 100, "{samples} samples");
}

#[test]
fn a_label_value_that_is_not_utf8_is_refused() {
    for (line, offset) in [
        (&b"up{a=\"\xff\"} 1"[..], 6),
        (b"up{a=\"x\",b=\"\xff\"} 1", 12),
        (b"up{a=\"\\n\xff\"} 1", 6),
    ] {
        let mut out = Fields::new();
        let got = Prometheus::new().parse(line, &mut out);
        assert!(
            matches!(got, Err(ParseError::Malformed { offset: at, .. }) if at == offset),
            "{got:?}"
        );
        assert!(out.is_empty());
    }
}

#[test]
fn values_borrow_unless_unescaped() {
    let mut out = Fields::new();
    Prometheus::new()
        .parse(br#"up{a="plain",b="x\ny"} 1 2"#, &mut out)
        .unwrap();
    for (name, borrowed) in [
        ("labels.a", true),
        ("labels.b", false),
        ("name", true),
        ("value", true),
    ] {
        let at = (0..out.len())
            .find(|&i| out.name_at(i) == Some(name))
            .unwrap();
        assert_eq!(out.lent_at(at), borrowed, "{name}");
    }
    assert_eq!(out.get("value").unwrap().hint, Hint::Float);
    assert_eq!(out.get("timestamp").unwrap().hint, Hint::Int);
}

#[test]
fn the_reader_types_each_sample_of_its_family() {
    let exposition = [
        ("# HELP rpc_seconds RPC latency.", PrometheusLine::Directive),
        ("# TYPE rpc_seconds summary", PrometheusLine::Directive),
        ("# UNIT rpc_seconds seconds", PrometheusLine::Directive),
        (
            r#"rpc_seconds{quantile="0.5"} 4773"#,
            PrometheusLine::Sample(4),
        ),
        ("rpc_seconds_sum 1.7560473e+07", PrometheusLine::Sample(3)),
        ("rpc_seconds_count 2693", PrometheusLine::Sample(3)),
        ("rpc_seconds_bucket 1", PrometheusLine::Sample(2)),
        ("", PrometheusLine::Comment),
        ("# TYPE req counter", PrometheusLine::Directive),
        ("req_total 3", PrometheusLine::Sample(3)),
        ("req_created 1", PrometheusLine::Sample(3)),
        ("other 1", PrometheusLine::Sample(2)),
        ("# HELP up Whether it's up.", PrometheusLine::Directive),
        ("up 1", PrometheusLine::Sample(2)),
        ("# EOF", PrometheusLine::Comment),
    ];
    let mut reader = PrometheusReader::new();
    for (line, kind) in exposition {
        let mut out = Fields::new();
        let got = reader.line(line.as_bytes(), &mut out).unwrap();
        assert_eq!(got, kind, "{line}");
        if let PrometheusLine::Sample(n) = got {
            assert_eq!(out.len(), n, "{line}");
        } else {
            assert!(out.is_empty(), "{line}");
        }
        if line.starts_with("rpc_seconds") && !line.contains("bucket") {
            let family = reader.family().unwrap();
            assert_eq!(family.help.as_deref(), Some("RPC latency."));
            assert_eq!(family.unit.as_deref(), Some("seconds"));
            assert_eq!(
                out.get("type").map(|v| v.bytes).as_deref(),
                Some(&b"summary"[..]),
                "{line}"
            );
        }
    }
    let family = reader.family().unwrap();
    assert_eq!((family.name.as_str(), family.kind), ("up", None));
    assert_eq!(family.help.as_deref(), Some("Whether it's up."));
}

#[test]
fn a_broken_line_leaves_the_reader_as_it_was() {
    let mut reader = PrometheusReader::new();
    let mut out = Fields::new();
    reader.line(b"# TYPE a gauge", &mut out).unwrap();
    let before = reader.clone();
    for line in ["# TYPE b nonsense", "a{x=\"1\" 1", "a 1 2 3"] {
        assert!(reader.line(line.as_bytes(), &mut out).is_err(), "{line}");
        assert!(out.is_empty(), "{line}");
        assert_eq!(reader, before, "{line}");
    }
}

/// A sample read owned: the name, labels in order, value, timestamp and type.
fn owned_sample(
    name: &str,
    labels: &[(&str, &str)],
    value: f64,
    timestamp: Option<f64>,
    kind: Option<&'static str>,
) -> PrometheusSample {
    PrometheusSample {
        name: name.to_owned(),
        labels: labels
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        value,
        timestamp,
        kind,
    }
}

/// `sample` hands each line back owned, with no sink: a directive updates the
/// family and gives `None`, a sample takes its family's type, and a broken
/// line is the error `line` gives, with the reader as it was.
#[test]
fn a_sample_is_read_owned_with_no_sink() {
    let mut reader = PrometheusReader::new();
    let table: &[(&str, Result<Option<PrometheusSample>, usize>)] = &[
        ("# TYPE http_requests_total counter", Ok(None)),
        (
            r#"http_requests_total{method="post",code="200"} 1027 1395066363000"#,
            Ok(Some(owned_sample(
                "http_requests_total",
                &[("method", "post"), ("code", "200")],
                1027.0,
                Some(1_395_066_363_000.0),
                Some("counter"),
            ))),
        ),
        (
            r#"http_requests_total{method="a\"b\n"} 3"#,
            Ok(Some(owned_sample(
                "http_requests_total",
                &[("method", "a\"b\n")],
                3.0,
                None,
                Some("counter"),
            ))),
        ),
        // A dotted label, a quoted metric name, and a family it isn't in.
        (
            r#"{"my.metric", "my.label"="x"} 1.5e3"#,
            Ok(Some(owned_sample(
                "my.metric",
                &[("my.label", "x")],
                1500.0,
                None,
                None,
            ))),
        ),
        // An exemplar is read and left out.
        (
            r#"foo_bucket{le="0.5"} 3 1520879607.789 # {trace_id="o"} 9.8"#,
            Ok(Some(owned_sample(
                "foo_bucket",
                &[("le", "0.5")],
                3.0,
                Some(1_520_879_607.789),
                None,
            ))),
        ),
        ("# HELP up Whether it's up.", Ok(None)),
        ("", Ok(None)),
        ("# EOF", Ok(None)),
        ("up", Err(2)),
        (r#"up{a="1" 1"#, Err(9)),
    ];
    for (line, want) in table {
        let before = reader.clone();
        match (reader.sample(line.as_bytes()), want) {
            (Ok(got), Ok(want)) => assert_eq!(&got, want, "{line}"),
            (Err(ParseError::Malformed { offset, .. }), Err(at)) => {
                assert_eq!(offset, *at, "{line}");
                assert_eq!(reader, before, "{line}");
            }
            (got, want) => panic!("{line}: {got:?} against {want:?}"),
        }
    }
    // The values `line` can't write as numbers come back as numbers.
    for (line, check) in [
        ("x NaN", f64::is_nan as fn(f64) -> bool),
        ("x +Inf", f64::is_infinite),
        ("x -Inf", |v| v == f64::NEG_INFINITY),
    ] {
        let got = PrometheusReader::new().sample(line.as_bytes()).unwrap();
        assert!(check(got.unwrap().value), "{line}");
    }
}

/// Every line of the real exposition files reads through `sample` as it
/// reads through `line`: the same name, labels, value and timestamp, or the
/// same error.
#[test]
fn sample_reads_real_exposition_lines_as_line_does() {
    let (mut samples, mut broken) = (0, 0);
    grippo_testkit::corpus::for_each_record("prometheus", |r| {
        let (mut by_line, mut by_sample) = (PrometheusReader::new(), PrometheusReader::new());
        for (at, line) in grippo_testkit::corpus::lines(r.bytes) {
            let mut out = Fields::new();
            let read = by_line.line(line, &mut out);
            let got = by_sample.sample(line);
            match (read, got) {
                (Ok(PrometheusLine::Sample(_)), Ok(Some(sample))) => {
                    let text = |n: &str| {
                        out.get(n)
                            .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
                    };
                    assert_eq!(Some(&sample.name), text("name").as_ref(), "{}:{at}", r.file);
                    assert_eq!(
                        sample.value.to_bits(),
                        text("value")
                            .unwrap()
                            .to_lowercase()
                            .parse::<f64>()
                            .unwrap()
                            .to_bits(),
                        "{}:{at}",
                        r.file
                    );
                    assert_eq!(
                        sample.timestamp,
                        text("timestamp").map(|t| t.parse::<f64>().unwrap()),
                        "{}:{at}",
                        r.file
                    );
                    assert_eq!(
                        sample.kind.map(str::to_owned),
                        text("type"),
                        "{}:{at}",
                        r.file
                    );
                    let labels: Vec<(String, String)> = out
                        .iter()
                        .filter_map(|(k, v)| {
                            let label = k.strip_prefix("labels.")?;
                            Some((
                                label.to_owned(),
                                String::from_utf8_lossy(&v.bytes).into_owned(),
                            ))
                        })
                        .collect();
                    let plain: Vec<_> = sample
                        .labels
                        .iter()
                        .filter(|(k, _)| !k.contains(['.', '[', ']', '"']))
                        .cloned()
                        .collect();
                    assert_eq!(plain, labels, "{}:{at}", r.file);
                    samples += 1;
                }
                (Ok(_), Ok(None)) => {}
                (Err(a), Err(b)) => {
                    assert_eq!(format!("{a:?}"), format!("{b:?}"), "{}:{at}", r.file);
                    broken += 1;
                }
                (a, b) => panic!("{}:{at}: {a:?} against {b:?}", r.file),
            }
        }
    });
    assert!(samples > 100, "{samples} samples");
    assert!(broken > 0, "no real line was broken");
}

/// A sample's name, labels, value and timestamp in milliseconds.
type Sample = (String, HashMap<String, String>, f64, Option<i64>);

fn ours(text: &str) -> Vec<Sample> {
    let mut reader = PrometheusReader::new();
    let mut all = Vec::new();
    for line in text.lines() {
        let mut out = Fields::new();
        if let PrometheusLine::Sample(_) = reader.line(line.as_bytes(), &mut out).unwrap() {
            let text = |n: &str| {
                out.get(n)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let labels = out
                .iter()
                .filter_map(|(k, v)| {
                    let label = k.strip_prefix("labels.")?;
                    Some((
                        label.to_owned(),
                        String::from_utf8_lossy(&v.bytes).into_owned(),
                    ))
                })
                .collect();
            let value: f64 = text("value").unwrap().to_lowercase().parse().unwrap();
            let at = text("timestamp").map(|t| t.parse::<i64>().unwrap());
            all.push((text("name").unwrap(), labels, value, at));
        }
    }
    all
}

proptest! {
    /// Untyped samples with plain labels read back as they were written.
    #[test]
    fn samples_read_back_as_written(
        samples in prop::collection::vec((
            "[a-z_][a-z0-9_]{0,8}",
            prop::collection::btree_map("[a-z_][a-z0-9_]{0,5}", "[a-z0-9 ./-]{0,6}", 0..4),
            prop::sample::select(&["0", "1", "-3", "1.5", "2e3", "NaN", "+Inf", "-Inf", "0.001"][..]),
            prop::option::of(1_i64..2_000_000_000_000),
        ), 1..8),
    ) {
        let mut text = String::new();
        for (name, labels, value, at) in &samples {
            text.push_str(name);
            if !labels.is_empty() {
                let body: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{v}\"")).collect();
                text.push('{');
                text.push_str(&body.join(","));
                text.push('}');
            }
            text.push(' ');
            text.push_str(value);
            if let Some(at) = at {
                let _ = write!(text, " {at}");
            }
            text.push('\n');
        }
        let got = ours(&text);
        prop_assert_eq!(got.len(), samples.len());
        for (g, (name, labels, value, at)) in got.iter().zip(&samples) {
            let want: f64 = value.to_lowercase().parse().unwrap();
            let labels: HashMap<String, String> =
                labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            prop_assert_eq!(&g.0, name);
            prop_assert_eq!(&g.1, &labels);
            prop_assert_eq!(g.2.to_bits(), want.to_bits());
            prop_assert_eq!(g.3, *at);
        }
    }

    /// Any line either parses or fails with nothing written and every
    /// prefix popped.
    #[test]
    fn any_line_parses_or_writes_nothing(line in r#"[a-z{}=",# \\.0-9\t]{0,30}"#) {
        let mut out = Fields::new();
        if Prometheus::new().parse(line.as_bytes(), &mut out).is_err() {
            prop_assert!(out.is_empty());
        }
    }
}
