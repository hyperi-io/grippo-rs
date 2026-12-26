// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/chain_tests.rs
// Purpose:   The chain driver on the stock parsers: bodies, values, detection, bounds
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![cfg(all(
    feature = "format-syslog",
    feature = "format-ndjson",
    feature = "format-gelf",
    feature = "format-hec",
    feature = "format-beats",
    feature = "format-cef",
    feature = "format-leef",
    feature = "format-cri",
    feature = "format-kv"
))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::sub::core::tier::Tier;
use crate::sub::formats::format;
use crate::sub::framing::frame::FrameState;
use crate::sub::parser::parse::{
    FieldBuffers, FieldSink, FieldValue, Fields, Hint, ParseError, Parsed, Parser, Parsers,
    SinkMark,
};
use crate::sub::plan::plan::{
    ParseConfig, ParseOutcome, ParsePlan, ParseStatus, PlanError, ScanScratch, Trace, TraceEvent,
    TraceFailure, TraceInput,
};
use crate::sub::signature::signature::Signature;

fn registry() -> Parsers {
    let mut registry = Parsers::new();
    format::register_stock(&mut registry).unwrap();
    registry
}

fn chain(text: &str) -> ParsePlan {
    ParsePlan::from_chain(text, &registry()).unwrap_or_else(|e| panic!("{text}: {e}"))
}

/// `chain` with `hec` and `beats` listed beside the stock candidates, which a
/// plan does to have `auto` take them.
fn chain_listing_dialects(text: &str) -> ParsePlan {
    use crate::sub::parser::parse::{Resolve, detects};
    let registry = registry();
    let mut config = ParseConfig::from_chain(text).unwrap();
    config.candidates = Some(
        registry
            .candidates()
            .iter()
            .filter(|p| detects(p.as_ref()))
            .map(|p| p.name().to_owned())
            .chain(["hec", "beats"].map(str::to_owned))
            .collect(),
    );
    ParsePlan::compile(&config, &registry).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn config(config: serde_json::Value) -> ParsePlan {
    let config: ParseConfig = serde_json::from_value(config).unwrap();
    ParsePlan::compile(&config, &registry()).unwrap()
}

/// A field as written: name, bytes, borrowed or copied, hint.
type Row = (String, Vec<u8>, bool, Hint);

fn rows(out: &Fields<'_>) -> Vec<Row> {
    out.iter()
        .enumerate()
        .map(|(i, (name, v))| (name.to_owned(), v.bytes.to_vec(), out.lent_at(i), v.hint))
        .collect()
}

fn run_on<'a>(
    plan: &ParsePlan,
    scratch: &mut ScanScratch,
    input: &'a str,
) -> (ParseOutcome, Fields<'a>) {
    let mut out = FieldBuffers::new().open(input.as_bytes());
    let outcome = plan.parse_with(input.as_bytes(), scratch, &mut out);
    (outcome, out)
}

fn run<'a>(plan: &ParsePlan, input: &'a str) -> (ParseOutcome, Fields<'a>) {
    run_on(plan, &mut plan.scratch(), input)
}

/// Each step as `hop input parser event`, for a readable assert.
fn traced(plan: &ParsePlan, input: impl AsRef<[u8]>) -> (ParseOutcome, Vec<String>) {
    let mut trace = Trace::new();
    let mut out = Fields::new();
    let outcome = plan.parse_traced(input.as_ref(), &mut out, &mut trace);
    let steps = trace
        .steps()
        .iter()
        .map(|s| {
            let input = match &s.input {
                TraceInput::Record => "record".to_owned(),
                TraceInput::Body => format!("body<{}", s.parent.unwrap()),
                TraceInput::Field(name) => format!("{name}<{}", s.parent.unwrap()),
            };
            let parser = s.parser.as_deref().unwrap_or("-");
            format!("{} {input} {parser} {:?}", s.hop, s.event)
        })
        .collect();
    (outcome, steps)
}

/// Where the first field named `name` is.
fn position(out: &Fields<'_>, name: &str) -> usize {
    (0..out.len())
        .find(|&i| out.name_at(i) == Some(name))
        .unwrap_or_else(|| panic!("no field {name}"))
}

fn text<'f>(out: &'f Fields<'_>, name: &str) -> &'f str {
    out.text_at(position(out, name)).unwrap().unwrap()
}

fn names_under<'f>(out: &'f Fields<'_>, prefix: &str) -> Vec<&'f str> {
    out.iter()
        .map(|(n, _)| n)
        .filter(|n| n.starts_with(prefix))
        .collect()
}

const BSD_JSON: &str = r#"<134>Oct 30 16:05:54 fw01 {"user":"bob","http":{"status":200,"tags":["a","b"]},"msg":"a \"q\""}"#;
const BSD_TAG_JSON: &str = r#"<134>Oct 30 16:05:54 fw01 app[12]: {"user":"bob","n":1.50}"#;
const IETF_JSON: &str =
    r#"<165>1 2026-11-28T01:02:03.004Z fw01 app 12 ID47 [meta@32473 seq="3"] {"user":"bob"}"#;
const SHORT_JSON: &str = r#"<5>1 2021-06-14T09:41:27Z vault01 {"format":"x","n":1}"#;
const SPACED_JSON: &str = r#"<174>May 24 13:09:53 gw01 uvm[0]:  {"login":"admin"}"#;
const CEF: &str = "CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=bob";
const LEEF: &str = "LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.1\tusrName=bob";
const GELF: &str = r#"{"version":"1.1","host":"web-01","short_message":"disk at 91%","level":4}"#;
const HEC: &str = r#"{"host":"web-01","sourcetype":"app","event":"disk at 91%"}"#;
const BEATS: &str = r#"{"@metadata":{"beat":"filebeat","version":"8.0.0"},"message":"disk at 91%","host":{"name":"web-01"}}"#;
const BSD_CEF: &str =
    "<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=bob";
const BSD_LEEF: &str =
    "<134>Oct 30 16:05:56 fw01 LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.1\tusrName=bob";
const BSD_GELF: &str =
    r#"<134>Oct 30 16:05:57 fw01 {"version":"1.1","host":"web-01","short_message":"disk at 91%"}"#;
const BSD_PAIRS: &str = "<134>Oct 30 16:05:58 fw01 action=allow src=10.0.0.1 dst=10.0.0.2";
const BSD_XML: &str = r#"<134>Oct 30 16:05:59 fw01 <Event xmlns="http://schemas.example.com/event"><System><EventID>4624</EventID></System></Event>"#;
const BSD_TEXT: &str = "<134>Oct 30 16:06:00 fw01 link up on port 3";
const BSD_BROKEN_JSON: &str = r#"<134>Oct 30 16:06:01 fw01 {"user":"bob","n":}"#;
const CRI_JSON: &str = r#"2026-11-26T00:22:33.123456789Z stdout F {"level":"info","n":1}"#;
const CRI_SYSLOG_JSON: &str =
    r#"2026-11-26T00:22:33.123456789Z stdout F <134>Oct 30 16:05:54 fw01 {"a":1}"#;
/// A JSON record with CEF in one value, LEEF in another, and plain values.
const JSON_EVENTS: &str = r#"{"n":1,"event":"CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1","note":"plain","alt":"LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.9"}"#;
/// The same CEF with an escaped quote, so the JSON parser has to rewrite it.
const JSON_ESCAPED_EVENT: &str =
    r#"{"event":"CEF:0|Acme|Gate|1.0|100|login \"ok\"|5|src=10.0.0.1","n":1}"#;

#[test]
fn one_parser_a_chain_and_auto_each_do_what_they_say() {
    // (chain, line, status, parsers that ran, a field it wrote, a prefix it didn't write)
    let cases: &[(&str, &str, ParseStatus, usize, &str, &str)] = &[
        (
            "syslog",
            BSD_CEF,
            ParseStatus::Parsed,
            2,
            "cef.name",
            "leef.",
        ),
        (
            "syslog",
            BSD_TEXT,
            ParseStatus::Parsed,
            1,
            "hostname",
            "cef.",
        ),
        (
            "syslog > cef",
            BSD_CEF,
            ParseStatus::Parsed,
            2,
            "cef.name",
            "leef.",
        ),
        (
            "syslog -> cef",
            BSD_CEF,
            ParseStatus::Parsed,
            2,
            "cef.name",
            "leef.",
        ),
        (
            "syslog > cef",
            BSD_TEXT,
            ParseStatus::Fallback,
            1,
            "message",
            "cef.",
        ),
        (
            "syslog > (cef, leef, ndjson)",
            BSD_LEEF,
            ParseStatus::Parsed,
            2,
            "leef.usrName",
            "cef.",
        ),
        (
            "syslog > (cef, leef, ndjson)",
            BSD_JSON,
            ParseStatus::Parsed,
            2,
            "ndjson.user",
            "cef.",
        ),
        (
            "syslog > auto",
            BSD_CEF,
            ParseStatus::Parsed,
            2,
            "cef.name",
            "leef.",
        ),
        (
            "syslog > auto",
            CRI_JSON,
            ParseStatus::Fallback,
            0,
            "",
            "ndjson.",
        ),
        ("auto", BSD_CEF, ParseStatus::Parsed, 2, "cef.name", "leef."),
        ("auto", CEF, ParseStatus::Parsed, 1, "name", "cef."),
        (
            "auto",
            CRI_JSON,
            ParseStatus::Parsed,
            2,
            "ndjson.level",
            "cef.",
        ),
        (
            "auto*",
            BSD_CEF,
            ParseStatus::Parsed,
            2,
            "cef.name",
            "leef.",
        ),
        ("auto*", BSD_TEXT, ParseStatus::Parsed, 1, "message", "cef."),
        (
            "auto*",
            CRI_SYSLOG_JSON,
            ParseStatus::Parsed,
            3,
            "ndjson.a",
            "cef.",
        ),
        (
            "cri > syslog > ndjson",
            CRI_SYSLOG_JSON,
            ParseStatus::Parsed,
            3,
            "syslog.hostname",
            "cef.",
        ),
        (
            "auto",
            "link up on port 3",
            ParseStatus::Fallback,
            0,
            "",
            "",
        ),
        (
            "auto*",
            "link up on port 3",
            ParseStatus::Fallback,
            0,
            "",
            "",
        ),
    ];
    for &(text, line, status, layers, wrote, absent) in cases {
        let (o, out) = run(&chain(text), line);
        assert_eq!(
            (o.status(), o.layers()),
            (status, layers),
            "{text} on {line}"
        );
        if !wrote.is_empty() {
            assert!(out.get(wrote).is_some(), "{text} on {line}: no {wrote}");
        }
        assert_eq!(
            names_under(&out, absent).len(),
            usize::from(absent.is_empty()) * out.len()
        );
        if status == ParseStatus::Parsed {
            assert!(
                o.error().is_none() && o.rest().is_none(),
                "{text} on {line}"
            );
        }
    }
}

#[test]
fn a_syslog_message_goes_to_the_parser_its_content_names() {
    let plan = chain("syslog > auto");
    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            BSD_JSON,
            &[
                ("hostname", "fw01"),
                ("ndjson.user", "bob"),
                ("ndjson.http.status", "200"),
                ("ndjson.msg", r#"a "q""#),
            ],
        ),
        (
            BSD_TAG_JSON,
            &[("appname", "app"), ("procid", "12"), ("ndjson.n", "1.50")],
        ),
        (
            IETF_JSON,
            &[
                ("msgid", "ID47"),
                ("structured_data.meta@32473.seq", "3"),
                ("ndjson.user", "bob"),
            ],
        ),
        (
            SHORT_JSON,
            &[("version", "1"), ("hostname", "vault01"), ("ndjson.n", "1")],
        ),
        (
            SPACED_JSON,
            &[("appname", "uvm"), ("ndjson.login", "admin")],
        ),
        (
            BSD_CEF,
            &[
                ("hostname", "fw01"),
                ("cef.device_vendor", "Acme"),
                ("cef.name", "login ok"),
                ("cef.suser", "bob"),
            ],
        ),
        (
            BSD_LEEF,
            &[
                ("leef.vendor", "Acme"),
                ("leef.event_id", "login"),
                ("leef.usrName", "bob"),
            ],
        ),
        (BSD_GELF, &[("gelf.host", "web-01")]),
    ];
    for (line, want) in cases {
        let (o, out) = run(&plan, line);
        assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2), "{line}");
        assert!(o.error().is_none(), "{line}: {:?}", o.error());
        for (name, value) in *want {
            assert_eq!(text(&out, name), *value, "{name} of {line}");
        }
    }
    let (_, out) = run(&plan, BSD_JSON);
    assert_eq!(out.get_all("ndjson.http.tags").count(), 2);
    assert_eq!(out.get("ndjson.http.status").unwrap().hint, Hint::Int);
}

/// Every detectable stock parser on a line of its own, alone and as a syslog
/// message: the parser `auto` picks is a function of the line.
#[test]
fn auto_picks_each_stock_parser_on_its_own_line() {
    let top = chain_listing_dialects("auto");
    let under = chain_listing_dialects("syslog > auto");
    let lines = [
        ("cef", CEF),
        ("leef", LEEF),
        ("gelf", GELF),
        ("hec", HEC),
        ("beats", BEATS),
        ("ndjson", r#"{"user":"bob","version":"1.1"}"#),
        ("cri", CRI_JSON),
        ("syslog", BSD_TEXT),
    ];
    for (parser, line) in lines {
        // `cri` hands its JSON message on, and `auto` reads that too.
        let mut want = vec![format!("0 record {parser} Parsed")];
        want.extend((parser == "cri").then(|| "1 body<0 ndjson Parsed".to_owned()));
        let (o, steps) = traced(&top, line);
        assert_eq!(o.status(), ParseStatus::Parsed, "{line}");
        assert_eq!(steps, want, "{line}");
        assert_eq!((o.format(), o.missed()), (Some(parser), false), "{line}");

        let framed = format!("<134>Oct 30 16:05:54 fw01 {line}");
        let (o, steps) = traced(&under, &framed);
        let layers = 1 + want.len();
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Parsed, layers),
            "{framed}"
        );
        assert_eq!(steps[1], format!("1 body<0 {parser} Parsed"), "{framed}");
        assert_eq!(o.format(), Some("syslog"), "{framed}");
    }
    let (o, steps) = traced(&top, "action=allow src=10.0.0.1");
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 0));
    assert_eq!((o.format(), o.missed()), (None, true));
    assert_eq!(
        steps,
        ["0 record - Unparsed"],
        "kv has no literal to detect"
    );
    // Unlisted, `hec` and `beats` are none of `auto`'s: `ndjson` reads their lines.
    for line in [HEC, BEATS] {
        let (_, steps) = traced(&chain("auto"), line);
        assert_eq!(steps, ["0 record ndjson Parsed"], "{line}");
    }
}

/// `auto` never picks `msgpack`, in a registry that holds it: a map, an array,
/// a Windows-1252 line that opens with a 0x80 byte, and every other line read
/// as they do without it.
#[cfg(feature = "format-msgpack")]
#[test]
fn auto_never_picks_msgpack_in_a_registry_that_holds_it() {
    use crate::sub::formats::format::msgpack::Msgpack;

    let mut with = registry();
    with.register(Arc::new(Msgpack::new())).unwrap();
    let auto = ParsePlan::from_chain("auto", &with).unwrap();
    let without = chain("auto");
    let map: &[u8] = &[
        0x82, 0xa4, b'u', b's', b'e', b'r', 0xa3, b'b', b'o', b'b', 0xa1, b'n', 0x01,
    ];
    let (o, steps) = traced(&auto, map);
    assert_eq!(steps, ["0 record - Unparsed"]);
    assert_eq!(
        (o.status(), o.format(), o.missed()),
        (ParseStatus::Fallback, None, true)
    );

    // Fluent Bit's first record, `[EventTime, {..}]`.
    let stream = grippo_testkit::corpus::file_bytes(
        "fluent-bit-msgpack",
        "tests/internal/data/mp/apache_10k.mp",
    );
    let mut rest = stream.as_slice();
    rmpv::decode::read_value_ref(&mut rest).unwrap();
    let first = &stream[..stream.len() - rest.len()];
    assert_eq!(first[0], 0x92);

    let inputs: Vec<&[u8]> = vec![
        map,
        first,
        &[0x92, 0x01, 0x02],
        // An empty fixmap, and a Windows-1252 line that opens with 0x80.
        &[0x80],
        b"\x80 caf\xe9 link up",
        "\u{710}\u{720}\u{717} link up".as_bytes(),
        "\u{78b}\u{7a8}".as_bytes(),
        CEF.as_bytes(),
        GELF.as_bytes(),
        CRI_JSON.as_bytes(),
        BSD_TEXT.as_bytes(),
        br#"{"user":"bob","n":1}"#,
    ];
    for input in inputs {
        let got = traced(&auto, input);
        let want = traced(&without, input);
        assert_eq!(got.1, want.1, "{input:x?}");
        assert_eq!(got.0.format(), want.0.format(), "{input:x?}");
        assert_ne!(got.0.format(), Some("msgpack"), "{input:x?}");
    }
}

/// JSON that only looks like a HEC or beats event is `ndjson`'s: the signature
/// nominates it, the reader declines, and `auto` goes on to the next candidate
/// with nothing written. The three authentik records are real ones, with a root
/// `event` and `host` among keys of their own.
#[test]
fn auto_leaves_json_that_only_looks_like_hec_or_beats_to_ndjson() {
    let auto = chain_listing_dialects("auto");
    let ndjson = chain("ndjson");
    let authentik = grippo_testkit::corpus::file_bytes(
        "crowdsec-hub",
        ".tests/authentik-logs/authentik-logs.log",
    );
    let authentik = String::from_utf8(authentik).unwrap();
    assert_eq!(authentik.lines().count(), 3);
    let looks_like = [
        r#"{"event":"x"}"#,
        r#"{"event":"x","foo":1}"#,
        r#"{"@metadata":{},"message":"x"}"#,
        r#"{"@metadata":{"type":"_doc"},"message":"x"}"#,
    ];
    for record in authentik.lines().chain(looks_like) {
        let (outcome, steps) = traced(&auto, record);
        assert_eq!(outcome.status(), ParseStatus::Parsed, "{record}");
        assert_eq!(steps, ["0 record ndjson Parsed"], "{record}");
        let (_, by_auto) = run(&auto, record);
        let (_, by_ndjson) = run(&ndjson, record);
        assert_eq!(rows(&by_auto), rows(&by_ndjson), "{record}");
    }
}

/// A record whose `event` or `@metadata` key is spelt with a JSON escape still
/// reaches `hec` or `beats`, and reads as the named parser reads it. A
/// backslash in a value, or in a key no parser wants, leaves the record with
/// `ndjson`, with the fields it gave before.
#[test]
fn auto_offers_a_record_with_an_escaped_key_to_its_parser() {
    let auto = chain_listing_dialects("auto");
    let beats = BEATS.replace(r#""@metadata""#, r#""@m\u0065tadata""#);
    assert!(beats != BEATS);
    let hec = r#"{"ev\u0065nt":{"a":1},"host":"h"}"#;
    let cases = [
        (hec, "hec"),
        (beats.as_str(), "beats"),
        (r#"{"event":"C:\\temp \"q\"","host":"h"}"#, "hec"),
        (r#"{"msg":"a\nb \"q\"","version":"1.1"}"#, "ndjson"),
        (r#"{"msg":"{\"event\":1}","n":1}"#, "ndjson"),
        (r#"{"us\u0065r":"bob","host":"h","n":1}"#, "ndjson"),
        (r#"{"ev\u0065nt":"x","foo":1}"#, "ndjson"),
    ];
    for (record, parser) in cases {
        let (outcome, steps) = traced(&auto, record);
        assert_eq!(outcome.status(), ParseStatus::Parsed, "{record}");
        assert_eq!(steps, [format!("0 record {parser} Parsed")], "{record}");
        let (_, by_auto) = run(&auto, record);
        let (_, by_name) = run(&chain(parser), record);
        assert_eq!(rows(&by_auto), rows(&by_name), "{record}");
    }
    let (_, out) = run(&auto, hec);
    assert!(
        out.get("a").is_some(),
        "the event's fields are the record's"
    );
}

/// A candidate that takes nothing spends no parser call, so the next one still
/// runs under `max_invocations`. An escaped letter in a value, a literal
/// `event` key beside a foreign one, and a record all three dialects decline
/// are read by `ndjson`, with one call a record or two, and at one level.
#[test]
fn a_candidate_that_takes_nothing_leaves_its_call_to_the_next() {
    let padded = format!(
        r#"{{"event":"x","@metadata":{{}},"version":"1.1","short_message":"x","pad":"{}"}}"#,
        "x".repeat(20_000)
    );
    let cases = [
        (r#"{"message":"\u0065"}"#, &["hec", "ndjson"][..], 1, 4),
        (
            r#"{"message":"\u0065"}"#,
            &["hec", "beats", "ndjson"][..],
            2,
            4,
        ),
        (r#"{"event":"x","foo":1}"#, &["hec", "ndjson"][..], 1, 4),
        (
            padded.as_str(),
            &["hec", "beats", "gelf", "ndjson"][..],
            256,
            1,
        ),
    ];
    // One that fires at every byte is tried once, so it can't spend the bytes
    // of the ones ranked after it.
    let signature = Signature::builder().any_of(["a"]).every_hit(true);
    let mut parsers = registry();
    parsers
        .register(Arc::new(Miss("everya".into(), signature.build().unwrap())))
        .unwrap();
    let many = format!(r#"{{"x":"{}"}}"#, "a".repeat(2040));
    let plan = ParsePlan::from_chain("auto", &parsers).unwrap();
    let (outcome, steps) = traced(&plan, &many);
    assert_eq!(outcome.status(), ParseStatus::Parsed);
    assert_eq!(steps, ["0 record ndjson Parsed"]);

    let mut stopped = Vec::new();
    for (record, candidates, calls, depth) in cases {
        let plan = config(json!({
            "chain": "auto",
            "candidates": candidates,
            "max_invocations": calls,
            "max_depth": depth,
        }));
        let (outcome, steps) = traced(&plan, record);
        if outcome.status() != ParseStatus::Parsed || steps != ["0 record ndjson Parsed"] {
            let status = outcome.status();
            stopped.push(format!(
                "{record:.24} {candidates:?}, {calls} calls: {status:?}"
            ));
        }
    }
    assert!(stopped.is_empty(), "{stopped:#?}");
}

/// A record led by a UTF-8 byte order mark reaches its dialect parser and is
/// read as the record without one: the same fields, and for a HEC or beats
/// message the body the next hop reads, which a shifted span would mangle.
#[test]
fn a_dialect_record_after_a_byte_order_mark_reads_as_without_it() {
    let auto = chain_listing_dialects("auto");
    let hec_cef = format!(r#"{{"host":"h","event":"{CEF}"}}"#);
    let beats_cef = format!(r#"{{"@metadata":{{"beat":"b"}},"message":"{CEF}"}}"#);
    let cases = [
        ("gelf", GELF),
        ("hec", HEC),
        ("beats", BEATS),
        ("hec", hec_cef.as_str()),
        ("beats", beats_cef.as_str()),
    ];
    for (parser, record) in cases {
        let marked = format!("\u{feff}{record}");
        let (outcome, steps) = traced(&auto, &marked);
        assert_eq!(outcome.status(), ParseStatus::Parsed, "{record}");
        assert_eq!(steps[0], format!("0 record {parser} Parsed"), "{record}");
        let (_, with) = run(&auto, &marked);
        let (_, without) = run(&auto, record);
        assert_eq!(rows(&with), rows(&without), "{record}");
    }
    let marked = format!("\u{feff}{hec_cef}");
    let (_, out) = run(&auto, &marked);
    assert_eq!(text(&out, "cef.name"), "login ok");
}

/// `auto` takes every line the OpenTelemetry Collector posted to HEC and every
/// line Filebeat wrote as JSON, and none of the lines Filebeat's text codec
/// wrote is read as beats or HEC.
#[test]
fn auto_picks_hec_and_beats_on_every_real_line_and_not_on_text() {
    use grippo_testkit::corpus::{file_bytes, lines};
    let auto = chain_listing_dialects("auto");
    let files = [
        ("lab-hec", "hec-a-bare-single.ndjson", "hec", 385),
        ("lab-hec", "hec-b-fields-single.ndjson", "hec", 385),
        ("lab-beats", "filebeat-run1-default.ndjson", "beats", 547),
        (
            "lab-beats",
            "filebeat-run2-multiline-fields.ndjson",
            "beats",
            385,
        ),
    ];
    for (source, file, parser, count) in files {
        let bytes = file_bytes(source, file);
        let mut seen = 0;
        for (at, line) in lines(&bytes) {
            let line = std::str::from_utf8(line).unwrap();
            let (outcome, steps) = traced(&auto, line);
            assert_eq!(outcome.status(), ParseStatus::Parsed, "{file}:{at}");
            assert_eq!(steps[0], format!("0 record {parser} Parsed"), "{file}:{at}");
            // Any step after it detects the body the event hands on.
            assert!(
                steps[1..].iter().all(|s| s.contains(" body<0 ")),
                "{file}:{at}: {steps:?}"
            );
            seen += 1;
        }
        assert_eq!(seen, count, "{file}");
    }
    let text = file_bytes("lab-beats", "filebeat-run3-codec-format.txt");
    for (at, line) in lines(&text) {
        let line = std::str::from_utf8(line).unwrap();
        let (_, steps) = traced(&auto, line);
        assert!(
            steps
                .iter()
                .all(|s| !s.contains(" beats ") && !s.contains(" hec ")),
            "text line {at}: {steps:?}"
        );
    }
}

/// A string `event` or `message` is the body `auto*` reads next, with or
/// without a JSON escape in it.
#[test]
fn auto_star_reads_the_line_a_hec_or_beats_event_holds() {
    let plan = chain_listing_dialects("auto*");
    let rows = [
        (
            r#"{"host":"h","event":"CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=bob"}"#,
            "hec",
            ("cef.src", "10.0.0.1"),
        ),
        (
            r#"{"host":"h","event":"CEF:0|Acme|Gate|1.0|100|login ok|5|msg=say \"hi\" src=10.0.0.1"}"#,
            "hec",
            ("cef.msg", r#"say "hi""#),
        ),
        (
            r#"{"@metadata":{"beat":"filebeat"},"message":"<134>Oct 30 16:05:54 fw01 sshd[12]: Accepted"}"#,
            "beats",
            ("syslog.hostname", "fw01"),
        ),
    ];
    for (line, parser, (name, value)) in rows {
        let (outcome, steps) = traced(&plan, line);
        assert_eq!(
            (outcome.status(), outcome.layers()),
            (ParseStatus::Parsed, 2),
            "{line}"
        );
        assert_eq!(steps[0], format!("0 record {parser} Parsed"), "{line}");
        let (_, out) = run(&plan, line);
        assert_eq!(text(&out, name), value, "{line}");
    }
}

/// A line with no `<PRI>`: `auto` takes a file's header and reads what is
/// nested in it. The looser reading is `syslog_nopri`'s, and a chain names it.
#[test]
fn a_line_with_no_pri_is_detected_only_as_a_file_header() {
    let filed = "Jan 15 09:00:01 relay01 LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.1\tusrName=bob";
    let (o, steps) = traced(&chain("auto*"), filed);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(steps, ["0 record syslog Parsed", "0 body<0 leef Parsed"]);

    // A syslog line a JSON value holds is read where it sits.
    let held = "Jan 15 09:00:01 web-01 sshd[2000]: Accepted publickey";
    let record = json!({"id": 7, "full_log": held}).to_string();
    let (o, out) = run(&chain("auto*"), &record);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(text(&out, "syslog.appname"), "sshd");

    // Prose that starts with a date stays a value.
    let record = json!({"note": "Jan 15 09:00:01 Disk full on /var"}).to_string();
    let (o, _) = run(&chain("auto*"), &record);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 1));

    let device = "Jan 15 2024 09:00:01 fw-01 action=allow src=10.0.0.1";
    let (o, _) = run(&chain("auto"), device);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 0));
    let (o, out) = run(&chain("syslog_nopri > kv"), device);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(text(&out, "hostname"), "fw-01");
    assert_eq!(text(&out, "kv.action"), "allow");
}

#[test]
fn inner_json_values_are_borrowed_from_the_record() {
    let plan = chain("auto*");
    for line in [
        BSD_JSON,
        BSD_TAG_JSON,
        IETF_JSON,
        SHORT_JSON,
        SPACED_JSON,
        CRI_JSON,
        CRI_SYSLOG_JSON,
    ] {
        let (_, out) = run(&plan, line);
        let record = line.as_bytes().as_ptr_range();
        let mut borrowed = 0;
        for (i, (name, value)) in out.iter().enumerate() {
            if !name.starts_with("ndjson.") {
                continue;
            }
            if !out.lent_at(i) {
                assert_eq!(name, "ndjson.msg", "only the escaped string is copied");
                continue;
            }
            let span = value.bytes.as_ptr_range();
            assert!(
                record.start <= span.start && span.end <= record.end,
                "{name} of {line}"
            );
            borrowed += 1;
        }
        assert!(borrowed > 0, "{line}");
    }
}

#[test]
fn a_message_no_parser_takes_falls_back_with_its_span() {
    let plan = chain("syslog > auto");
    for (line, message) in [
        (BSD_PAIRS, "action=allow src=10.0.0.1 dst=10.0.0.2"),
        (BSD_TEXT, "link up on port 3"),
    ] {
        let (o, out) = run(&plan, line);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Fallback, 1),
            "{line}"
        );
        assert!(!o.missed(), "{line}: syslog took the header");
        let rest = o.rest().unwrap();
        assert_eq!(&line[rest], message);
        assert_eq!(text(&out, "hostname"), "fw01");
        assert_eq!(text(&out, "message"), message);
    }
}

#[test]
fn a_broken_inner_record_keeps_the_outer_fields_and_reports_why() {
    let plan = chain("syslog > auto");
    let outer = rows(&run(&plan, BSD_TEXT).1).len();

    let (o, out) = run(&plan, BSD_BROKEN_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 1));
    assert!(matches!(o.error(), Some(ParseError::Malformed { .. })));
    assert_eq!(out.len(), outer);
    assert_eq!(names_under(&out, "ndjson."), Vec::<&str>::new());
    assert_eq!(
        &BSD_BROKEN_JSON[o.rest().unwrap()],
        r#"{"user":"bob","n":}"#
    );
    let (_, steps) = traced(&plan, BSD_BROKEN_JSON);
    assert_eq!(steps[0], "0 record syslog Parsed");
    assert!(
        steps[1].starts_with("1 body<0 ndjson Error(Malformed"),
        "{steps:?}"
    );
    assert_eq!(steps[2], "1 body<0 - Unparsed");

    let deep = format!(
        "<134>Oct 30 16:06:02 fw01 {{\"a\":{}1{}}}",
        "[".repeat(64),
        "]".repeat(64)
    );
    let (o, out) = run(&plan, &deep);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 1));
    assert!(matches!(o.error(), Some(ParseError::Limit { .. })));
    assert_eq!(out.len(), outer);
}

#[test]
fn a_later_choice_makes_good_an_earlier_one_that_failed() {
    let line = r#"<134>Oct 30 16:06:03 fw01 {"n":} action=allow"#;
    let plan = chain("syslog > (ndjson, kv)");
    let (o, out) = run(&plan, line);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert!(
        o.error().is_none(),
        "the error stays in the trace: {:?}",
        o.error()
    );
    assert_eq!(text(&out, "kv.action"), "allow");
    assert_eq!(names_under(&out, "ndjson."), Vec::<&str>::new());
    let (_, steps) = traced(&plan, line);
    assert!(
        steps[1].starts_with("1 body<0 ndjson Error(Malformed"),
        "{steps:?}"
    );
    assert_eq!(steps[2], "1 body<0 kv Parsed");
}

#[test]
fn the_fallback_is_raw_a_reject_or_one_parser_per_hop_or_per_plan() {
    for named in [
        json!({"chain": "syslog > kv"}),
        json!({"chain": "syslog > (cef, kv)"}),
    ] {
        let (o, out) = run(&config(named.clone()), BSD_PAIRS);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Parsed, 2),
            "{named}"
        );
        assert_eq!(text(&out, "kv.dst"), "10.0.0.2");
    }

    // A fallback parser takes the message, and the status says the chain didn't.
    for fallback in [
        json!({"chain": "syslog > auto", "fallback": "kv"}),
        json!({"chain": ["syslog", {"format": "cef", "fallback": "kv"}], "fallback": "reject"}),
    ] {
        let plan = config(fallback.clone());
        let (o, out) = run(&plan, BSD_PAIRS);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Fallback, 2),
            "{fallback}"
        );
        assert!(o.rest().is_none());
        assert_eq!(text(&out, "kv.action"), "allow");
        let (_, steps) = traced(&plan, BSD_PAIRS);
        assert_eq!(steps[1], "1 body<0 kv FallbackParsed");
        // The fallback parser misses too: the message is left raw.
        let (o, out) = run(&plan, BSD_TEXT);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Fallback, 1),
            "{fallback}"
        );
        assert_eq!(&BSD_TEXT[o.rest().unwrap()], "link up on port 3");
        assert_eq!(text(&out, "hostname"), "fw01");
    }

    // A fallback parser that fails says why, unless the hop's own parser did.
    let mut parsers = registry();
    let signature = Signature::builder().build().unwrap();
    parsers.register(Arc::new(Fault(signature))).unwrap();
    let cut = br#"{"user":"bob","msg":"cut"#;
    for (chain, fallback) in [("cef", "ndjson"), ("ndjson", "fault")] {
        let chain: ParseConfig =
            serde_json::from_value(json!({"chain": chain, "fallback": fallback})).unwrap();
        let plan = ParsePlan::compile(&chain, &parsers).unwrap();
        let o = plan.parse(cut, &mut Fields::new());
        assert!(
            matches!(o.error(), Some(ParseError::Incomplete { len }) if *len == cut.len()),
            "{fallback}: {:?}",
            o.error()
        );
    }

    for reject in [
        json!({"chain": "syslog > cef", "fallback": "reject"}),
        json!({"chain": ["syslog", {"format": "cef", "fallback": "reject"}]}),
    ] {
        let plan = config(reject.clone());
        let (o, out) = run(&plan, BSD_TEXT);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Rejected, 0),
            "{reject}"
        );
        assert_eq!(
            (o.format(), o.instance(&plan), o.missed()),
            (None, None, false),
            "{reject}"
        );
        assert!(out.is_empty(), "a rejected record keeps nothing");
        assert_eq!(&BSD_TEXT[o.rest().unwrap()], "link up on port 3");
        let (o, _) = run(&plan, BSD_CEF);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Parsed, 2),
            "{reject}"
        );
    }
}

#[test]
fn an_outcome_names_its_instance_in_its_own_plan_alone() {
    let plan = config(json!({"chain": "syslog > cef"}));
    let other = config(json!({"chain": "cef"}));
    let (o, _) = run(&plan, BSD_CEF);
    assert_eq!(o.instance(&plan), Some("syslog"));
    assert_eq!(
        o.instance(&other),
        None,
        "a plan that did not parse the record names nothing"
    );
    assert_eq!(o.format(), Some("syslog"));
}

#[test]
fn a_hop_can_read_one_value_or_each_value_of_the_hop_before() {
    let one = chain(r#"ndjson > field("event"):cef"#);
    let (o, out) = run(&one, JSON_EVENTS);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(text(&out, "cef.name"), "login ok");
    assert_eq!(
        text(&out, "event"),
        "CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1"
    );
    assert!(out.lent_at(position(&out, "cef.name")));
    assert_eq!(names_under(&out, "leef."), Vec::<&str>::new());

    let each = chain("ndjson > each:(cef, leef)");
    let (o, out) = run(&each, JSON_EVENTS);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 3));
    assert_eq!(text(&out, "cef.src"), "10.0.0.1");
    assert_eq!(text(&out, "leef.src"), "10.0.0.9");
    assert_eq!(text(&out, "note"), "plain");
    let (_, steps) = traced(&each, JSON_EVENTS);
    assert_eq!(
        steps,
        [
            "0 record ndjson Parsed",
            "1 event<0 cef Parsed",
            "1 alt<0 leef Parsed"
        ]
    );

    // A value the hop has to read and the record doesn't hold.
    let (o, steps) = traced(&one, r#"{"n":1}"#);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 1));
    assert_eq!(steps[1..], ["1 event<0 - NoField", "1 event<0 - Unparsed"]);
    // A body the hop has to read after a parser that never hands one on is
    // refused when the plan compiles, and so is a field read after a decoder.
    for text in ["ndjson > cef", "cef > kv", "ndjson > auto"] {
        let got = ParsePlan::from_chain(text, &registry());
        assert!(
            matches!(got, Err(PlanError::NoBody { hop: 1 })),
            "{text}: {got:?}"
        );
    }
    #[cfg(feature = "decode-base64")]
    for text in ["base64 > each:ndjson", r#"base64 > field("a"):ndjson"#] {
        let got = ParsePlan::from_chain(text, &registry());
        assert!(
            matches!(got, Err(PlanError::NoFields { hop: 1 })),
            "{text}: {got:?}"
        );
    }
    #[cfg(feature = "decode-base64")]
    assert!(ParsePlan::from_chain("base64 > ndjson", &registry()).is_ok());
    // Each over values none of which is CEF is a hop that found nothing to do.
    let (o, _) = run(&chain("ndjson > each:cef"), r#"{"n":1,"m":"x"}"#);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 1));
}

#[test]
fn a_hop_field_names_a_dotted_key_apart_from_a_nested_one() {
    let record = r#"{"a.b":"x=1","a":{"b":"y=2"},"l":{"k.v":"z=3"}}"#;
    let cases: &[(&str, &str, Option<&str>)] = &[
        (r#"ndjson > field("a.b"):kv"#, "kv.y", Some("2")),
        (r#"ndjson > field("[\"a.b\"]"):kv"#, "kv.x", Some("1")),
        (r#"ndjson > field("a[\"b\"]"):kv"#, "kv.y", Some("2")),
        (r#"ndjson > field("l[\"k.v\"]"):kv"#, "kv.z", Some("3")),
        (r#"ndjson > field("l.k.v"):kv"#, "kv.z", None),
    ];
    for &(text, name, want) in cases {
        let (_, out) = run(&chain(text), record);
        assert_eq!(
            out.get(name).map(|v| v.bytes).as_deref(),
            want.map(str::as_bytes),
            "{text}"
        );
    }
    let plan = config(json!({"chain": ["ndjson", {"format": "kv", "field": "l[\"k.v\"]"}]}));
    let (_, out) = run(&plan, record);
    assert_eq!(text(&out, "kv.z"), "3");
}

#[test]
fn a_field_is_named_as_its_parser_wrote_it() {
    let line = r#"{"a":{"b":"CEF:0|Acme|Gate|1.0|100|deep|5|src=10.0.0.1"}}"#;
    let (o, out) = run(&chain(r#"ndjson > field("a.b"):cef"#), line);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(text(&out, "cef.name"), "deep");

    let framed = format!("<134>Oct 30 16:05:54 fw01 {line}");
    let plan = chain(r#"syslog > ndjson > field("a.b"):cef"#);
    let (o, out) = run(&plan, &framed);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 3));
    assert_eq!(
        text(&out, "ndjson.a.b"),
        "CEF:0|Acme|Gate|1.0|100|deep|5|src=10.0.0.1"
    );
    assert_eq!(text(&out, "cef.name"), "deep");

    let prefixed = config(json!({"chain": ["syslog", {"format": "cef", "prefix": "event."}]}));
    let (_, out) = run(&prefixed, BSD_CEF);
    assert_eq!(text(&out, "event.name"), "login ok");
}

#[test]
fn a_value_the_parser_rewrote_is_parsed_and_its_fields_are_copied_out() {
    let (o, out) = run(&chain(r#"ndjson > field("event"):cef"#), JSON_ESCAPED_EVENT);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(text(&out, "cef.name"), r#"login "ok""#);
    assert_eq!(text(&out, "cef.src"), "10.0.0.1");
    assert!(
        names_under(&out, "cef.")
            .iter()
            .all(|n| !out.lent_at(position(&out, n)))
    );

    // JSON in a JSON string, twice over, with CEF at the bottom: every level
    // below the first reads a rewritten value.
    let inner = json!({"p": "CEF:0|Acme|Gate|1.0|100|inner|5|src=10.0.0.7", "q": "x"});
    let middle = json!({"x": inner.to_string(), "y": inner.to_string()});
    let record = json!({"wrapped": middle.to_string(), "n": 1}).to_string();
    let plan = chain(r#"ndjson > field("wrapped"):ndjson > each:ndjson > field("p"):cef"#);
    let (o, out) = run(&plan, &record);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 6));
    assert_eq!(out.get_all("cef.name").count(), 2);
    assert_eq!(out.get_all("ndjson.q").count(), 2);
    assert_eq!(text(&out, "cef.src"), "10.0.0.7");

    let (o, out) = run(&chain("auto*"), &record);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 6));
    assert_eq!(out.get_all("cef.name").count(), 2);
    assert_eq!(out.get_all("ndjson.q").count(), 2);
}

#[test]
fn a_number_reads_the_same_at_every_depth() {
    use crate::sub::core::number::Number;
    // A header's number, a body's, and two in a value the JSON parser rewrote.
    let inner = json!({"took": 1.5, "count": 3});
    let record = json!({"n": u64::MAX, "inner": inner.to_string()});
    let line = format!("<34>Oct 11 22:14:15 web01 app: {record}");
    let (o, out) = run(&chain(r#"syslog > ndjson > field("inner"):ndjson"#), &line);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 3));
    let number = |name: &str| out.get(name).unwrap().number();
    assert_eq!(number("pri"), Some(Number::Int(34)));
    assert_eq!(number("ndjson.n"), Some(Number::UInt(u64::MAX)));
    assert_eq!(number("ndjson.took"), Some(Number::Float(1.5)));
    assert_eq!(number("ndjson.count"), Some(Number::Int(3)));
    assert_eq!(number("hostname"), None);
}

#[test]
fn auto_star_reads_values_and_never_the_copy_of_a_body() {
    let (o, out) = run(&chain("auto*"), JSON_EVENTS);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 3));
    assert_eq!(text(&out, "cef.name"), "login ok");
    assert_eq!(text(&out, "leef.src"), "10.0.0.9");

    for (line, inner) in [(BSD_JSON, "ndjson.user"), (CRI_JSON, "ndjson.level")] {
        let (o, out) = run(&chain("auto*"), line);
        assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2), "{line}");
        assert_eq!(out.get_all("message").count(), 1, "{line}");
        assert_eq!(out.get_all(inner).count(), 1, "the message parsed once");
    }

    // Named outright, the same field is a value like any other.
    for text_chain in ["syslog > each:auto*", r#"syslog > field("message"):ndjson"#] {
        let (o, out) = run(&chain(text_chain), BSD_JSON);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Parsed, 2),
            "{text_chain}"
        );
        assert_eq!(out.get_all("ndjson.user").count(), 1, "{text_chain}");
    }
}

/// XML as a message, as a value two parsers down, and as what `auto` finds.
#[cfg(feature = "format-xml")]
#[test]
fn xml_is_a_body_a_value_and_a_detected_format() {
    for text_chain in ["syslog > xml", "syslog > auto", "auto*"] {
        let (o, out) = run(&chain(text_chain), BSD_XML);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Parsed, 2),
            "{text_chain}"
        );
        assert_eq!(text(&out, "xml.Event.System.EventID"), "4624");
    }
    let (_, steps) = traced(&chain("auto"), "<a>1</a>");
    assert_eq!(steps, ["0 record xml Parsed"]);

    // A value the JSON parser lent, then one it had to rewrite.
    let plan = chain(r#"ndjson > field("doc"):xml"#);
    for (line, lent) in [
        (r#"{"n":1,"doc":"<a x='1'><b>t</b></a>"}"#, true),
        (r#"{"n":1,"doc":"<a x=\"1\"><b>t</b></a>"}"#, false),
    ] {
        let (o, out) = run(&plan, line);
        assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2), "{line}");
        assert_eq!(text(&out, "xml.a.@x"), "1");
        assert_eq!(text(&out, "xml.a.b"), "t");
        assert_eq!(out.lent_at(position(&out, "xml.a.b")), lent, "{line}");
    }

    // syslog, then CEF, then XML in one of its values.
    let line = "<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|event|5|src=10.0.0.1 msg=<Event><ID>7</ID></Event>";
    for text_chain in [
        r#"syslog > cef > field("msg"):xml"#,
        "syslog > cef > each:xml",
        "auto*",
    ] {
        let (o, out) = run(&chain(text_chain), line);
        assert_eq!(
            (o.status(), o.layers()),
            (ParseStatus::Parsed, 3),
            "{text_chain}"
        );
        assert_eq!(text(&out, "cef.msg"), "<Event><ID>7</ID></Event>");
        assert_eq!(text(&out, "xml.Event.ID"), "7");
    }

    // A broken document under a hop that has to parse it.
    let (o, out) = run(
        &chain("syslog > xml"),
        "<134>Oct 30 16:05:59 fw01 <a><b></a>",
    );
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 1));
    assert!(matches!(o.error(), Some(ParseError::Malformed { .. })));
    assert_eq!(names_under(&out, "xml."), Vec::<&str>::new());
}

#[test]
fn container_logs_nest_two_and_three_parsers() {
    let plan = chain("auto*");
    let (o, out) = run(&plan, CRI_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(text(&out, "stream"), "stdout");
    assert_eq!(text(&out, "ndjson.level"), "info");

    let (o, out) = run(&plan, CRI_SYSLOG_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 3));
    assert_eq!(text(&out, "syslog.hostname"), "fw01");
    assert_eq!(text(&out, "ndjson.a"), "1");
}

/// One source whose message format changes line by line: what the last line
/// was must never change how this one parses.
#[test]
fn a_mixed_stream_parses_each_line_as_it_would_alone() {
    let lines = [
        BSD_JSON,
        BSD_CEF,
        BSD_TEXT,
        BSD_TAG_JSON,
        BSD_GELF,
        BSD_LEEF,
        BSD_BROKEN_JSON,
        BSD_XML,
        IETF_JSON,
        BSD_PAIRS,
        SHORT_JSON,
        GELF,
        HEC,
        BEATS,
        JSON_EVENTS,
        CRI_SYSLOG_JSON,
        BSD_CEF,
        SPACED_JSON,
        BSD_JSON,
        BSD_JSON,
        BSD_GELF,
        JSON_ESCAPED_EVENT,
    ];
    for text_chain in ["auto*", "auto", "syslog > auto"] {
        let plan = chain(text_chain);
        let mut scratch = plan.scratch();
        for round in 0..3 {
            for line in lines {
                let (alone, alone_out) = run(&plan, line);
                let (mixed, mixed_out) = run_on(&plan, &mut scratch, line);
                assert_eq!(
                    (mixed.status(), mixed.layers(), mixed.rest()),
                    (alone.status(), alone.layers(), alone.rest()),
                    "{text_chain}, round {round}: {line}"
                );
                assert_eq!(rows(&mixed_out), rows(&alone_out), "round {round}: {line}");
            }
        }
    }
}

#[test]
fn auto_star_stops_at_max_depth_and_says_when_more_was_there() {
    let two = config(json!({"chain": "auto*", "max_depth": 2}));
    let (o, out) = run(&two, CRI_SYSLOG_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::DepthLimit, 2));
    assert_eq!(&CRI_SYSLOG_JSON[o.rest().unwrap()], r#"{"a":1}"#);
    assert_eq!(text(&out, "syslog.hostname"), "fw01");
    assert_eq!(names_under(&out, "ndjson."), Vec::<&str>::new());

    // Two parsers deep with nothing detectable below is a full parse.
    let framed = "2026-11-26T00:22:33Z stdout F <134>Oct 30 16:06:00 fw01 link up on port 3";
    let (o, _) = run(&two, framed);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));

    let three = config(json!({"chain": "auto*", "max_depth": 3}));
    let (o, _) = run(&three, CRI_SYSLOG_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 3));
}

/// Writes far more than it read: what the byte budget is for, and nothing a
/// stock parser does. `ECHO` writes its input forty times as rewritten
/// values, `SLICE` forty times as slices of it, `FLOOD` 100,000 empty values.
struct Echo(Signature);

impl Parser for Echo {
    fn name(&self) -> &'static str {
        "echo"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        if input.starts_with(b"FLOOD") {
            for _ in 0..100_000 {
                out.field("empty", FieldValue::borrowed(&input[..0], Hint::Text));
            }
            return Ok(Parsed::Done);
        }
        for _ in 0..40 {
            let value = if input.starts_with(b"SLICE") {
                FieldValue::borrowed(input, Hint::Text)
            } else {
                FieldValue::owned(input.to_vec(), Hint::Text)
            };
            out.field("copy", value);
        }
        Ok(Parsed::Done)
    }
}

#[test]
fn a_bound_that_runs_out_ends_the_record_truncated_with_the_rest_kept() {
    let three_events = r#"{"a":"CEF:0|Acme|Gate|1.0|1|one|5|x=1","b":"CEF:0|Acme|Gate|1.0|2|two|5|x=2","c":"CEF:0|Acme|Gate|1.0|3|three|5|x=3"}"#;
    let (o, out) = run(&chain("ndjson > each:cef"), three_events);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 4));
    assert_eq!(out.get_all("cef.name").count(), 3);

    let calls = config(json!({"chain": "ndjson > each:cef", "max_invocations": 2}));
    let (o, out) = run(&calls, three_events);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Truncated, 2));
    assert_eq!(out.get_all("cef.name").count(), 1);
    assert_eq!(
        &three_events[o.rest().unwrap()],
        "CEF:0|Acme|Gate|1.0|2|two|5|x=2"
    );

    let mut registry = registry();
    let echo = Signature::builder()
        .anchored(["ECHO", "SLICE", "FLOOD"])
        .build()
        .unwrap();
    registry.register(Arc::new(Echo(echo))).unwrap();
    let plan = ParsePlan::from_chain("echo > each:kv", &registry).unwrap();
    let small = "ECHO a=1";
    let (o, out) = run(&plan, small);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 41));
    assert_eq!(out.get_all("kv.a").count(), 40);
    let large = format!("ECHO {}", "k=v ".repeat(1024));
    let (o, out) = run(&plan, &large);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Truncated, 0));
    assert!(out.is_empty(), "the parser that overran is rolled back");
    assert_eq!(o.rest(), Some(0..large.len()));

    // Values too small to cost a copy still draw on the budget.
    let (o, out) = run(&plan, "FLOOD");
    assert_eq!((o.status(), o.layers()), (ParseStatus::Truncated, 0));
    assert!(out.is_empty());

    // Under a rewritten value, every field is copied out and charged. The
    // parser above it finished first, so its fields stay.
    let inner = format!("SLICE \"q\" {}", "k=v ".repeat(1024));
    let record = json!({"x": inner, "n": 1}).to_string();
    let nested = ParsePlan::from_chain(r#"ndjson > field("x"):echo"#, &registry).unwrap();
    let (o, out) = run(&nested, &record);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Truncated, 1));
    let names: Vec<&str> = out.iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["n", "x"]);
    assert!(o.rest().is_none(), "the value isn't a range of the record");
}

/// The object, three `kv` values and no more: each `leef` that takes nothing
/// gives its call back.
#[test]
fn a_fallback_that_takes_nothing_gives_its_call_back() {
    for (calls, want) in [(5, ParseStatus::Fallback), (3, ParseStatus::Truncated)] {
        let plan = config(json!({
            "chain": [
                "ndjson",
                {"each": true, "format": "kv"},
                {"field": "k", "format": "cef", "fallback": "leef"}
            ],
            "max_invocations": calls
        }));
        let (o, out) = run(&plan, r#"{"a":"k=zzz","b":"k=zzz","c":"k=zzz"}"#);
        assert_eq!(o.status(), want, "{calls} calls");
        let read = usize::from(want == ParseStatus::Fallback) + 2;
        assert_eq!(out.get_all("kv.k").count(), read, "{calls} calls");
    }
}

/// Writes its input `writes` times as a value and then fails, as a parser does
/// that finds its fault late. `takes_back` rolls its own writes back first,
/// and `outside` fails by naming a body past the end of its input.
struct Late {
    name: &'static str,
    writes: usize,
    takes_back: bool,
    outside: bool,
    signature: Signature,
}

impl Parser for Late {
    fn name(&self) -> &str {
        self.name
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let mark = out.mark();
        for _ in 0..self.writes {
            out.field("v", FieldValue::borrowed(input, Hint::Text));
        }
        if self.takes_back {
            out.rollback(mark);
        }
        if self.outside {
            let span = input.len()..input.len() + 1;
            return Ok(Parsed::Body { span, format: None });
        }
        Err(ParseError::Malformed {
            offset: input.len(),
            reason: "a fault after the values",
        })
    }
}

/// What a parser wrote for the next hop and then took back costs the budget
/// nothing, so a parser that fails late and a second one after it both run,
/// and the record ends as a miss and not as truncated. A plan of `max_depth` 2
/// has 16 bytes of budget for each byte of the record. `Late` captures 8 of
/// them for each write and `ndjson` 9 for each `1,` of a record cut short. In
/// the decoded row each write is also a copy of the 4 KiB under two promotes,
/// charged once by the outer one.
#[test]
fn a_parser_that_fails_late_gives_what_it_wrote_back_to_the_budget() {
    let mut registry = registry();
    for (name, writes, takes_back, outside) in [
        ("late1", 8192, false, false),
        ("late2", 8192, false, false),
        ("back1", 8192, true, false),
        ("back2", 8192, true, false),
        ("span1", 8192, false, true),
        ("span2", 8192, false, true),
        ("deep1", 60, false, false),
        ("deep2", 60, false, false),
    ] {
        let signature = Signature::builder().build().unwrap();
        let late = Late {
            name,
            writes,
            takes_back,
            outside,
            signature,
        };
        registry.register(Arc::new(late)).unwrap();
    }
    let bytes = "x".repeat(8192);
    let cut = format!("{{\"a\":[{}", "1,".repeat(50_000));
    // The chain, its `max_depth`, the record and the layers that read it.
    #[allow(unused_mut, reason = "the decoded row needs `decode-base64`")]
    let mut cases = vec![
        ("(late1, late2) > each:kv", 2, bytes.clone(), 0),
        ("(back1, back2) > each:kv", 2, bytes.clone(), 0),
        ("(span1, span2) > each:kv", 2, bytes, 0),
        ("(ndjson, ndjson, ndjson, ndjson) > each:kv", 2, cut, 0),
    ];
    #[cfg(feature = "decode-base64")]
    {
        use base64::Engine;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let twice = encode(encode(&[b'x'; 4096]).as_bytes());
        cases.push(("base64 > base64 > (deep1, deep2) > each:kv", 4, twice, 2));
    }
    let mut wrong = Vec::new();
    for (chain, max_depth, record, layers) in cases {
        let config = json!({"chain": chain, "max_depth": max_depth});
        let config: ParseConfig = serde_json::from_value(config).unwrap();
        let plan = ParsePlan::compile(&config, &registry).unwrap();
        let (o, out) = run(&plan, &record);
        let failed = o.error().is_some();
        if (o.status(), o.layers(), failed, out.len()) != (ParseStatus::Fallback, layers, true, 0) {
            wrong.push(format!("{chain}: {o:?}, {} fields", out.len()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_wide_record_is_read_whole() {
    let fields: Vec<String> = (0..3000).map(|i| format!("\"k{i}\":{i}")).collect();
    let wide = format!("{{{}}}", fields.join(","));
    let array = format!("{{\"a\":[{}]}}", vec!["1"; 20_000].join(","));
    for (record, values) in [(&wide, 3000), (&array, 20_000)] {
        for text_chain in ["auto*", "ndjson > each:cef"] {
            let (o, out) = run(&chain(text_chain), record);
            assert_eq!(
                (o.status(), o.layers()),
                (ParseStatus::Parsed, 1),
                "{text_chain}"
            );
            assert_eq!(out.len(), values, "{text_chain}");
        }
    }
}

#[test]
fn a_value_its_parser_took_back_is_not_read() {
    // The full header reads this JSON as an app name, then gives that up for
    // the short header, which has no app name.
    let (o, out) = run(&chain(r#"syslog > field("appname"):ndjson"#), SHORT_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Fallback, 1));
    assert!(out.get("appname").is_none());
    assert_eq!(names_under(&out, "ndjson."), Vec::<&str>::new());

    let (o, out) = run(&chain("syslog > each:ndjson"), SHORT_JSON);
    assert_eq!((o.status(), o.layers()), (ParseStatus::Parsed, 2));
    assert_eq!(out.get_all("ndjson.n").count(), 1);
}

/// What a chain parses goes by the record alone. The empty array has `ndjson`
/// roll back to a mark, which must keep the value read before it though a sink
/// that holds no field gives one position for both.
#[test]
fn a_hop_reads_the_same_value_whatever_the_callers_sink_keeps() {
    struct Nothing;
    impl<'a> FieldSink<'a> for Nothing {
        fn field(&mut self, _: &str, _: FieldValue<'a>) {}
        fn push_prefix(&mut self, _: &str) {}
        fn pop_prefix(&mut self) {}
        fn mark(&self) -> SinkMark {
            SinkMark(0)
        }
        fn rollback(&mut self, _: SinkMark) {}
    }
    for selector in [r#"field("a")"#, r#"field("a*")"#, "each"] {
        let plan = config(json!({"chain": format!("ndjson > {selector}:ndjson")}));
        for record in [
            r#"{"a":"{\"v\":1}","b":[]}"#,
            r#"{"b":[],"a":"{\"v\":1}"}"#,
            r#"{"a":"{\"v\":1}","b":[[],{"c":[]}],"d":[]}"#,
        ] {
            let kept = plan.parse(record.as_bytes(), &mut Fields::new());
            let none = plan.parse(record.as_bytes(), &mut Nothing);
            assert_eq!(kept.layers(), 2, "{selector} on {record}");
            assert_eq!(
                (none.status(), none.layers()),
                (kept.status(), kept.layers()),
                "{selector} on {record}"
            );
        }
    }
}

#[test]
fn a_reject_below_a_rewritten_value_drops_the_record_and_nothing_before_it() {
    let plan = config(json!({"chain": r#"ndjson > field("event"):cef"#, "fallback": "reject"}));
    for (line, status, kept) in [
        (
            r#"{"n":1,"event":"not \"cef\""}"#,
            ParseStatus::Rejected,
            false,
        ),
        (JSON_ESCAPED_EVENT, ParseStatus::Parsed, true),
    ] {
        let mut out = Fields::new();
        out.field("earlier", FieldValue::borrowed(b"kept", Hint::Text));
        let mut trace = Trace::new();
        let o = plan.parse_traced(line.as_bytes(), &mut out, &mut trace);
        assert_eq!(o.status(), status, "{line}");
        assert_eq!(o.layers(), if kept { 2 } else { 0 }, "{line}");
        assert_eq!(out.name_at(0), Some("earlier"));
        assert_eq!(out.len() == 1, !kept, "{line}");
        let steps = trace.steps();
        assert_eq!(steps[0].event, TraceEvent::Parsed);
        assert!(steps.iter().all(|s| s.kept == kept), "{steps:?}");
        let last = steps.last().unwrap().event;
        assert_eq!(last == TraceEvent::Rejected, !kept, "{steps:?}");
    }
}

#[test]
fn the_depth_limit_names_the_value_that_was_still_detectable() {
    let one = config(json!({"chain": "auto*", "max_depth": 1}));
    let (o, steps) = traced(&one, JSON_EVENTS);
    assert_eq!((o.status(), o.layers()), (ParseStatus::DepthLimit, 1));
    assert_eq!(steps, ["0 record ndjson Parsed", "0 event<0 - DepthLimit"]);
    assert_eq!(
        &JSON_EVENTS[o.rest().unwrap()],
        "CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1"
    );
}

#[test]
fn bad_configs_are_refused_at_compile() {
    let registry = registry();
    let err = |config: serde_json::Value| {
        let config: ParseConfig = serde_json::from_value(config).unwrap();
        ParsePlan::compile(&config, &registry)
            .unwrap_err()
            .to_string()
    };
    let cases = [
        (json!({"chain": "nope"}), "no parser named"),
        (json!({"chain": []}), "name a format, or write auto"),
        (json!({"chain": [{"format": []}]}), "format list is empty"),
        (
            json!({"chain": "syslog", "max_depth": 0}),
            "max_depth must be at least 1",
        ),
        (
            json!({"chain": "syslog", "max_invocations": 0}),
            "max_invocations must be",
        ),
        (
            json!({"chain": "syslog", "max_invocations": 65_537}),
            "max_invocations is over 65536",
        ),
        (
            json!({"chain": "cri > syslog > ndjson", "max_depth": 2}),
            "3 hops but max_depth is 2",
        ),
        (
            json!({"chain": "each:syslog"}),
            "the first hop reads the record",
        ),
        (
            json!({"chain": [{"format": "syslog", "field": "x"}]}),
            "the first hop reads the record",
        ),
        (
            json!({"chain": ["syslog", {"format": "cef", "field": "x", "each": true}]}),
            "field and each are set together",
        ),
        (json!({"chain": "auto* > cef"}), "hop 1 follows auto*"),
        (
            json!({"chain": [{"format": ["cef", "auto"]}]}),
            "is not `format` or `format:instance`",
        ),
        (
            json!({"chain": "syslog > cef", "fallback": "Bad Name"}),
            "is not `format` or `format:instance`",
        ),
        (
            json!({"chain": ["ndjson", {"format": "cef", "each": true, "fallback": "reject"}]}),
            "it has no fallback",
        ),
        // The plan's fallback never runs on a hop that reads many, so its body is none of the chain's.
        (
            json!({"chain": "ndjson > each:ndjson > cef", "fallback": "syslog"}),
            "hop 2 reads a body",
        ),
        (
            json!({"chain": "syslog", "settings": {"grok": {}}}),
            "\"grok\"",
        ),
        (
            json!({"chain": ["syslog", {"format": "cef", "settings": {"kv": {}}}]}),
            "\"kv\"",
        ),
        (
            json!({"chain": "syslog > cef", "settings": {"cef": {"x": 1}}}),
            "takes no settings",
        ),
        (
            json!({"chain": "syslog > cef", "fallback": "nope"}),
            "no parser named",
        ),
    ];
    for (config, want) in cases {
        let message = err(config.clone());
        assert!(message.contains(want), "{config}: {message}");
    }
    let err = ParsePlan::from_chain("syslog >", &registry).unwrap_err();
    assert!(err.to_string().contains("expected a parser name at byte 8"));
}

#[test]
fn framing_from_config_joins_lines_before_parsing() {
    let plan = config(json!({
        "chain": "auto",
        "framing": {"kind": "multi_line", "continuation": [" "]},
    }));
    let mut state = FrameState::default();
    let mut frames = Vec::new();
    let now = Instant::now();
    for line in [
        &b"CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1\n"[..],
        b" at x\n",
        b"CEF:0|Acme|Gate|1.0|2|next|5|src=10.0.0.2\n",
    ] {
        plan.frame(line, &mut state, now, &mut frames).unwrap();
    }
    let mut held = Vec::new();
    plan.finish(&mut state, &mut held).unwrap();
    let records: Vec<&[u8]> = frames
        .iter()
        .chain(&held)
        .map(|f| f.bytes.as_ref())
        .collect();
    assert_eq!(
        records,
        [
            &b"CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1\n at x"[..],
            b"CEF:0|Acme|Gate|1.0|2|next|5|src=10.0.0.2"
        ]
    );
    let mut out = Fields::new();
    let outcome = plan.parse(records[1], &mut out);
    assert_eq!(outcome.status(), ParseStatus::Parsed);
    assert_eq!(&*out.get("src").unwrap().bytes, b"10.0.0.2");
}

#[test]
fn a_multi_line_limit_of_zero_does_not_compile() {
    for key in ["max_lines", "max_bytes", "timeout_ms"] {
        let config: ParseConfig = serde_json::from_value(json!({
            "chain": "cef",
            "framing": {"kind": "multi_line", key: 0},
        }))
        .unwrap();
        let err = ParsePlan::compile(&config, &registry()).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("framing.{key} must be at least 1"),
            "{key}"
        );
    }
}

#[test]
fn a_held_record_is_released_by_the_callers_clock() {
    let plan = config(json!({
        "chain": "cef",
        "framing": {"kind": "multi_line", "continuation": [" "], "timeout_ms": 1000},
    }));
    let mut state = FrameState::default();
    let (mut frames, mut held) = (Vec::new(), Vec::new());
    let arrived = Instant::now();
    plan.frame(
        b"CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1",
        &mut state,
        arrived,
        &mut frames,
    )
    .unwrap();
    plan.frame(
        b" at x",
        &mut state,
        arrived + Duration::from_millis(900),
        &mut frames,
    )
    .unwrap();
    assert_eq!(frames.len(), 0);
    // The timeout counts from the record's latest line.
    plan.flush(&mut state, arrived + Duration::from_millis(1899), &mut held);
    assert_eq!(held.len(), 0);
    plan.flush(&mut state, arrived + Duration::from_millis(1900), &mut held);
    assert_eq!(held.len(), 1);
    assert_eq!(
        &*held[0].bytes,
        b"CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1\n at x"
    );
    // Nothing is left for the end of the stream.
    plan.finish(&mut state, &mut held).unwrap();
    assert_eq!(held.len(), 1);
}

#[test]
fn a_parse_with_no_scratch_gives_what_a_parse_with_one_does() {
    let lines: [&[u8]; 5] = [
        b"<34>Oct 11 22:14:15 host app[1]: CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1",
        br#"<34>Oct 11 22:14:15 host app[1]: {"a":1,"b":{"c":"d"}}"#,
        br#"{"event":"CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1","n":2}"#,
        b"no parser takes this",
        b"",
    ];
    for (text, detects) in [
        ("syslog", true),
        ("syslog > cef", false),
        ("syslog > (cef, ndjson)", false),
        ("ndjson > field(\"event\"):cef", false),
        ("ndjson > each:cef", false),
        ("syslog > auto", true),
        ("ndjson > each:auto", true),
        ("auto", true),
        ("auto*", true),
    ] {
        let plan = chain(text);
        assert_eq!(plan.detects(), detects, "{text}");
        let mut scratch = plan.scratch();
        for line in lines {
            let (mut kept, mut bare) = (Fields::new(), Fields::new());
            let with = plan.parse_with(line, &mut scratch, &mut kept);
            let without = plan.parse(line, &mut bare);
            assert_eq!(without.status(), with.status(), "{text}");
            assert_eq!(without.layers(), with.layers(), "{text}");
            assert_eq!(without.rest(), with.rest(), "{text}");
            assert_eq!(rows(&bare), rows(&kept), "{text}");
        }
    }
}

#[test]
fn one_plan_parses_on_many_threads_with_no_scratch() {
    let plan = chain("syslog > cef");
    let line = b"<34>Oct 11 22:14:15 host app[1]: CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1";
    let mut want = Fields::new();
    plan.parse(line, &mut want);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..200 {
                    let mut out = Fields::new();
                    let outcome = plan.parse(line, &mut out);
                    assert_eq!(outcome.status(), ParseStatus::Parsed);
                    assert_eq!(rows(&out), rows(&want));
                }
            });
        }
    });
}

#[test]
fn key_value_is_parsed_where_it_is_named_and_never_detected() {
    let line = b"<34>Oct 11 22:14:15 fw01 gate: action=allow src=10.0.0.1 dst=10.0.0.2";
    let (mut detected, mut named) = (Fields::new(), Fields::new());
    let auto = chain("syslog > auto");
    let outcome = auto.parse(line, &mut detected);
    assert_eq!(
        (outcome.status(), outcome.layers()),
        (ParseStatus::Fallback, 1)
    );
    assert!(detected.get("kv.action").is_none());
    let listed = chain("syslog > (cef, kv)");
    let outcome = listed.parse(line, &mut named);
    assert_eq!(
        (outcome.status(), outcome.layers()),
        (ParseStatus::Parsed, 2)
    );
    assert_eq!(&*named.get("kv.action").unwrap().bytes, b"allow");
}

/// A recorder that sums each counter by its name and labels.
#[cfg(feature = "metrics")]
#[derive(Default)]
struct Sums(
    std::sync::Mutex<std::collections::BTreeMap<String, Arc<std::sync::atomic::AtomicU64>>>,
);

#[cfg(feature = "metrics")]
impl Sums {
    /// Every counter that isn't zero.
    fn read(&self) -> std::collections::BTreeMap<String, u64> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(key, sum)| (key.clone(), sum.load(std::sync::atomic::Ordering::Relaxed)))
            .filter(|(_, sum)| *sum > 0)
            .collect()
    }
}

#[cfg(feature = "metrics")]
impl metrics::Recorder for Sums {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let sum = Arc::clone(self.0.lock().unwrap().entry(name).or_default());
        metrics::Counter::from_arc(sum)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

#[cfg(feature = "metrics")]
#[test]
fn a_batch_publishes_the_counts_parses_add_at_once() {
    let lines: [&[u8]; 6] = [
        b"<34>Oct 11 22:14:15 host app[1]: CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1",
        br#"<34>Oct 11 22:14:15 host app[1]: {"a":1,"b":{"c":"d"}}"#,
        br#"{"event":"CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1","n":2,"m":"CEF:0|x"}"#,
        br#"{"broken": "#,
        b"no parser takes this",
        b"",
    ];
    let configs = [
        json!({"chain": "syslog > auto"}),
        json!({"chain": "auto*"}),
        json!({"chain": "ndjson > each:cef"}),
        json!({"chain": "ndjson", "fallback": "reject"}),
        json!({"chain": "syslog > cef", "fallback": "kv"}),
        json!({"chain": "auto*", "max_invocations": 2}),
    ];
    for written in configs {
        let at_once = Sums::default();
        metrics::with_local_recorder(&at_once, || {
            let plan = config(written.clone());
            let mut scratch = plan.scratch();
            for line in lines {
                plan.parse_with(line, &mut scratch, &mut Fields::new());
            }
        });
        let want = at_once.read();
        assert!(!want.is_empty(), "{written}: nothing was counted");

        let batched = Sums::default();
        metrics::with_local_recorder(&batched, || {
            let plan = config(written.clone());
            let mut batch = plan.batch();
            for line in lines {
                batch.parse(line, &mut Fields::new());
            }
            assert_eq!(
                batched.read().len(),
                0,
                "{written}: counted before the publish"
            );
            batch.publish();
            assert_eq!(batched.read(), want, "{written}");
            // Nothing is held now, so a second publish and the drop add nothing.
            batch.publish();
            drop(batch);
            assert_eq!(batched.read(), want, "{written}");
            // What a batch holds when it drops is published then.
            let mut batch = plan.batch();
            for line in lines {
                batch.parse(line, &mut Fields::new());
            }
            drop(batch);
        });
        let twice: std::collections::BTreeMap<String, u64> = want
            .iter()
            .map(|(key, sum)| (key.clone(), sum * 2))
            .collect();
        assert_eq!(batched.read(), twice, "{written}");
    }
}

/// A grok parser's own tier counts are held by a batch with the driver's:
/// on the steps, on the regex, on a miss, and at two depths in one record.
#[cfg(all(feature = "metrics", feature = "grok"))]
#[test]
#[allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]
fn a_batch_holds_a_grok_parsers_tier_counts() {
    let plans = || {
        let mut parsers = registry();
        for (name, pattern) in [
            ("grok:steps", "^%{WORD:a} %{INT:b}$"),
            ("grok:regex", "^(?:%{WORD:w} )+%{INT:n}$"),
            ("grok:outer", "^wrap %{GREEDYDATA:inner}$"),
        ] {
            let grok = crate::sub::grok::grok::Grok::builder(name)
                .pattern(pattern)
                .build()
                .unwrap();
            parsers.register(Arc::new(grok)).unwrap();
        }
        [
            ParsePlan::from_chain("(grok:steps, grok:regex)", &parsers).unwrap(),
            ParsePlan::from_chain(
                r#"grok:outer > field("inner"):(grok:steps, grok:regex)"#,
                &parsers,
            )
            .unwrap(),
        ]
    };
    let lines: [&[u8]; 5] = [
        b"alpha 42",
        b"alpha beta gamma 42",
        b"wrap alpha 42",
        b"wrap alpha beta 42",
        b"nothing takes this line!",
    ];
    let feed = |plan: &ParsePlan, mut batch: Option<&mut crate::sub::plan::plan::Batch<'_>>| {
        let mut scratch = plan.scratch();
        for line in lines {
            batch.as_deref_mut().map_or_else(
                || plan.parse_with(line, &mut scratch, &mut Fields::new()),
                |batch| batch.parse(line, &mut Fields::new()),
            );
        }
    };
    // Worked by hand. The first plan tries `grok:steps` on all five lines and
    // `grok:regex` on the four it misses. The second runs `grok:outer` on the
    // two lines its `wrap ` signature lets through, and inside them
    // `grok:steps` twice and `grok:regex` once.
    let tier = |sums: &std::collections::BTreeMap<String, u64>, parser: &str, tier: &str| {
        let hit = |key: &&String| {
            key.contains("parse_tier_total")
                && key.contains(&format!("parser={parser},"))
                && key.contains(&format!("tier={tier}"))
        };
        sums.iter()
            .filter(|(key, _)| hit(key))
            .map(|(_, n)| *n)
            .sum::<u64>()
    };
    let totals = |sums: &std::collections::BTreeMap<String, u64>| {
        [
            tier(sums, "grok:steps", "field"),
            tier(sums, "grok:regex", "regex"),
            tier(sums, "grok:outer", "field"),
        ]
    };
    let other = "grippo_parse_tier_total{parser=grok:regex,tier=field}".to_owned();
    assert_eq!(totals(&std::iter::once((other, 5)).collect()), [0; 3]);
    let at_once = Sums::default();
    metrics::with_local_recorder(&at_once, || {
        for plan in &plans() {
            feed(plan, None);
        }
    });
    let want = at_once.read();
    assert_eq!(totals(&want), [7, 5, 2], "{want:?}");

    let batched = Sums::default();
    metrics::with_local_recorder(&batched, || {
        let built = plans();
        // Two batches on the first plan and one on the second, all holding.
        let mut first = built[0].batch();
        let mut again = built[0].batch();
        let mut second = built[1].batch();
        feed(&built[0], Some(&mut first));
        feed(&built[0], Some(&mut again));
        feed(&built[1], Some(&mut second));
        assert_eq!(batched.read().len(), 0, "counted before a publish");
        // A publish adds its own batch's counts and no other's.
        first.publish();
        assert_eq!(totals(&batched.read()), [5, 4, 0]);
        // A batch goes on after a publish, and a drop publishes what is held.
        feed(&built[0], Some(&mut first));
        drop(first);
        assert_eq!(totals(&batched.read()), [10, 8, 0]);
        drop(again);
        drop(second);
        assert_eq!(totals(&batched.read()), [17, 13, 2]);
    });
}

/// Counts prefixes left pushed, and fields left written.
#[derive(Default)]
struct Balance {
    depth: isize,
    fields: usize,
}

impl<'a> FieldSink<'a> for Balance {
    fn field(&mut self, _: &str, _: FieldValue<'a>) {
        self.fields += 1;
    }
    fn push_prefix(&mut self, _: &str) {
        self.depth += 1;
    }
    fn pop_prefix(&mut self) {
        self.depth -= 1;
    }
    fn mark(&self) -> SinkMark {
        SinkMark(self.fields)
    }
    fn rollback(&mut self, mark: SinkMark) {
        self.fields = mark.0;
    }
}

/// The driver relies on each parser popping what it pushed, on its errors too.
#[test]
fn stock_parsers_leave_prefixes_balanced_on_every_exit() {
    let broken = [
        BSD_BROKEN_JSON,
        r#"{"a":{"b":{"c":}}}"#,
        r#"{"a":{"b":[1,2,{"c":"d"#,
        r#"<165>1 2026-11-28T01:02:03Z h a 1 m [id@1 k="v" x"#,
        "CEF:0|Acme|Gate|1.0|100|n|5|a=1 b=",
        "LEEF:2.0|Acme|Gate|1.0|e|x",
        r#"a=1 b="open"#,
        "2026-11-26T00:22:33Z stdout F ",
        GELF,
        JSON_EVENTS,
        "",
    ];
    for parser in format::stock() {
        for line in broken {
            let mut sink = Balance::default();
            let result = parser.parse(line.as_bytes(), &mut sink);
            assert_eq!(sink.depth, 0, "{} on {line}: {result:?}", parser.name());
        }
    }
}

/// The signature runs ahead of a parser only where it rejects more cheaply:
/// an anchored literal beats the syslog parser's miss, but the GELF parser's
/// first-byte check beats searching the line for its two keys. The prices are
/// the `x86_64` table's, and no gate is priced anywhere else.
#[cfg(all(target_arch = "x86_64", feature = "grok"))]
#[test]
#[allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]
fn the_signature_gate_runs_where_it_is_cheaper() {
    use crate::sub::plan::plan::gate_pays;
    let stock = |name: &str| {
        format::stock()
            .into_iter()
            .find(|p| p.name() == name)
            .unwrap()
    };
    assert!(gate_pays(stock("syslog").as_ref()));
    let gelf = stock("gelf");
    let (miss, sig) = (gelf.cost().unwrap(), gelf.signature().cost().unwrap());
    assert!(
        !gate_pays(gelf.as_ref()),
        "gelf {miss:?}, signature {sig:?}"
    );
    let grok = crate::sub::grok::grok::Grok::builder("grok:g")
        .pattern("^%{TIMESTAMP_ISO8601:ts} %{GREEDYDATA:msg}$")
        .build()
        .unwrap();
    assert!(gate_pays(&grok));
    // No decoder has a price, so every decoder's gate runs, the checked zlib
    // and raw snappy ones included.
    #[cfg(any(
        feature = "decode-base64",
        feature = "decode-hex",
        feature = "decode-gzip",
        feature = "decode-zlib",
        feature = "decode-zstd",
        feature = "decode-snappy",
        feature = "decode-text",
        feature = "decode-rsyslog"
    ))]
    for decoder in crate::sub::formats::decode::stock() {
        assert!(decoder.cost().is_none(), "{}", decoder.name());
        assert!(gate_pays(&decoder), "{}", decoder.name());
    }
}

/// The GELF parser as a build with no cost table has it, where every
/// signature gate runs ahead of a parser that is gated by its signature.
struct Unpriced(format::gelf::Gelf);

impl Parser for Unpriced {
    fn name(&self) -> &'static str {
        "gelf"
    }
    fn tier(&self) -> Tier {
        self.0.tier()
    }
    fn signature(&self) -> &Signature {
        self.0.signature()
    }
    fn cost(&self) -> Option<crate::sub::core::cost::Cost> {
        None
    }
    fn gated_by_signature(&self) -> bool {
        self.0.gated_by_signature()
    }
    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        self.0.parse(input, out)
    }
}

/// A chain that names `gelf` reads a message whose `version` or
/// `short_message` key is spelled with a JSON escape, with the signature gate
/// on, and still rejects one with no `host`.
#[test]
fn a_named_gelf_chain_reads_escaped_keys_with_the_gate_on() {
    let mut parsers = Parsers::new();
    parsers
        .register(Arc::new(Unpriced(format::gelf::Gelf::new())))
        .unwrap();
    let plan = ParsePlan::from_chain("gelf", &parsers).unwrap();
    let rows = [
        (
            r#"{"version":"1.1","host":"a","short_message":"x","_f":1}"#,
            true,
        ),
        (
            r#"{"vers\u0069on":"1.1","host":"a","short_message":"x","_f":1}"#,
            true,
        ),
        (
            r#"{"version":"1.1","host":"a","short_\u006dessage":"x","_f":1}"#,
            true,
        ),
        (
            r#"{"vers\u0069on":"1.1","host":"a","short_\u006dessage":"x","_f":1}"#,
            true,
        ),
        (
            r#"{"vers\u0069on":"1.1","short_\u006dessage":"x","_f":1}"#,
            false,
        ),
    ];
    for (record, parses) in rows {
        let (outcome, out) = run(&plan, record);
        assert_eq!(outcome.status() == ParseStatus::Parsed, parses, "{record}");
        assert_eq!(out.get("f").is_some(), parses, "{record}");
    }
}

#[test]
fn a_trace_names_what_failed_without_its_payload() {
    let (_, steps) = traced(&chain("syslog > auto"), BSD_BROKEN_JSON);
    assert!(steps[1].contains("Error(Malformed"));
    let mut trace = Trace::new();
    let plan = chain("syslog > ndjson");
    let mut out = Fields::new();
    let line = BSD_BROKEN_JSON.as_bytes();
    plan.parse_traced(line, &mut out, &mut trace);
    let TraceEvent::Error(TraceFailure::Malformed { offset, .. }) = trace.steps()[1].event else {
        panic!("{:?}", trace.steps());
    };
    assert!(offset > 0);
    plan.parse_traced(BSD_JSON.as_bytes(), &mut out, &mut trace);
    assert_eq!(trace.steps().len(), 2, "a trace holds one record");
}

/// A JSON record cut short traces as incomplete at its length.
#[test]
fn a_trace_names_a_cut_record_incomplete() {
    let mut trace = Trace::new();
    let mut out = Fields::new();
    let cut = br#"{"user":"bob","msg":"cut"#;
    chain("ndjson").parse_traced(cut, &mut out, &mut trace);
    let event = trace.steps().first().map(|step| step.event);
    assert_eq!(
        event,
        Some(TraceEvent::Error(TraceFailure::Incomplete {
            len: cut.len()
        })),
        "{:?}",
        trace.steps()
    );
}

/// Public sample lines, credited in NOTICE, each with the parsers `auto*`
/// runs on it in trace order. An empty list is a line that falls back.
#[test]
fn public_sample_lines_parse_as_recorded() {
    let text = include_str!("../../../../../../tests/fixtures/public/lines.jsonl");
    let plan = chain("auto*");
    let mut wrong = Vec::new();
    for (n, record) in text.lines().enumerate() {
        let record: serde_json::Value = serde_json::from_str(record).unwrap();
        let line = record["line"].as_str().unwrap();
        let (_, steps) = traced(&plan, line);
        let parsed: Vec<&str> = steps
            .iter()
            .filter(|step| step.ends_with(" Parsed"))
            .filter_map(|step| step.split(' ').nth(2))
            .collect();
        if parsed.join(" ") != record["parsed"].as_str().unwrap() {
            wrong.push(format!("{n}: {}", parsed.join(" ")));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// With `GRIPPO_LINES` naming a JSON Lines file whose records each hold a
/// `line` string: every line through `auto*`, alone and as one mixed stream,
/// with the outcomes counted and printed.
#[test]
#[ignore = "needs GRIPPO_LINES, a local file of real log lines"]
fn by_hand_real_lines_through_auto_star() {
    let path = std::env::var_os("GRIPPO_LINES").unwrap();
    let text = std::fs::read_to_string(path).unwrap();
    let lines: Vec<String> = text
        .lines()
        .filter_map(|record| {
            let record: serde_json::Value = serde_json::from_str(record).ok()?;
            Some(record.get("line")?.as_str()?.to_owned())
        })
        .collect();
    assert_ne!(lines.len(), 0, "GRIPPO_LINES holds no lines");

    let plan = chain("auto*");
    let mut scratch = plan.scratch();
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    let mut order_dependent = 0_usize;
    for line in &lines {
        let (alone, alone_out) = run(&plan, line);
        let (mixed, mixed_out) = run_on(&plan, &mut scratch, line);
        if (mixed.status(), mixed.layers()) != (alone.status(), alone.layers())
            || rows(&mixed_out) != rows(&alone_out)
        {
            order_dependent += 1;
        }
        let record = line.as_bytes().as_ptr_range();
        let mut inner: Vec<&str> = Vec::new();
        for (i, (name, value)) in alone_out.iter().enumerate() {
            let Some((layer, _)) = name.split_once('.') else {
                continue;
            };
            if !["ndjson", "gelf", "cef", "leef", "syslog", "cri"].contains(&layer) {
                continue;
            }
            if !inner.contains(&layer) {
                inner.push(layer);
            }
            if layer == "ndjson" && alone_out.lent_at(i) {
                let span = value.bytes.as_ptr_range();
                assert!(
                    record.start <= span.start && span.end <= record.end,
                    "{name} of {line}"
                );
            }
        }
        let error = match alone.error() {
            Some(ParseError::Malformed { .. }) => " malformed",
            Some(ParseError::Limit { .. }) => " limit",
            Some(_) => " error",
            None => "",
        };
        let key = format!(
            "{:?} layers={} inner=[{}]{error}",
            alone.status(),
            alone.layers(),
            inner.join(",")
        );
        if line.starts_with('<') && line.contains(" {\"") {
            *tally
                .entry(format!("JSON under a syslog header: {key}"))
                .or_default() += 1;
        }
        if let Some(ParseError::Malformed { reason, .. }) = &alone.error() {
            *tally.entry(format!("refused: {reason}")).or_default() += 1;
        }
        *tally.entry(key).or_default() += 1;
    }
    println!("{} lines", lines.len());
    for (key, count) in &tally {
        println!("{count:>7}  {key}");
    }
    println!("{order_dependent} lines parse differently after other lines than alone");
}

/// The third line of the lab VMs' `ps_setcontent_default.txt`, a Windows
/// PowerShell `Set-Content` file, split at `\n`: the `\r` stays on the record.
#[test]
fn a_cr_ending_a_split_line_goes_by_the_framing_or_the_parser_when_asked() {
    use crate::sub::formats::format::kv::{Kv, KvConfig};
    const LINE: &[u8] = b"user=svc_backup host=WS01.example.com result=ok\r";
    let result = |framing: serde_json::Value, trim_cr: bool| {
        let kv = Kv::from_config(&KvConfig {
            pair: Some(" ".to_owned()),
            trim_cr,
            ..KvConfig::default()
        })
        .unwrap();
        let mut parsers = Parsers::new();
        parsers.register(Arc::new(kv)).unwrap();
        let config: ParseConfig =
            serde_json::from_value(json!({"chain": "kv", "framing": framing})).unwrap();
        let plan = ParsePlan::compile(&config, &parsers).unwrap();
        let mut frames = Vec::new();
        plan.frame(
            LINE,
            &mut FrameState::default(),
            Instant::now(),
            &mut frames,
        )
        .unwrap();
        assert_eq!(frames.len(), 1);
        let mut out = Fields::new();
        plan.parse(&frames[0].bytes, &mut out);
        out.get("result")
            .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
    };
    let none = json!({"kind": "none"});
    let trimmed = json!({"kind": "none", "trim_cr": true});
    assert_eq!(result(none.clone(), false).as_deref(), Some("ok\r"));
    assert_eq!(result(trimmed, false).as_deref(), Some("ok"));
    assert_eq!(result(none, true).as_deref(), Some("ok"));
}

/// A parser that matches nothing and costs its input's length in the byte
/// budget.
struct Miss(String, Signature);

impl Parser for Miss {
    fn name(&self) -> &str {
        &self.0
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.1
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        Ok(Parsed::NoMatch)
    }
}

/// A parser that fails on any input.
struct Fault(Signature);

impl Parser for Fault {
    fn name(&self) -> &'static str {
        "fault"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        Err(ParseError::Malformed {
            offset: 0,
            reason: "a fault",
        })
    }
}

/// A parser that takes what follows a run of `Z` as the record's body.
struct Skip(Signature);

impl Parser for Skip {
    fn name(&self) -> &'static str {
        "skip"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(&self, input: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        let skipped = input.iter().take_while(|&&b| b == b'Z').count();
        Ok(Parsed::Body {
            span: skipped..input.len(),
            format: None,
        })
    }
}

/// A line shaped like a Cisco origin id and timestamp, with no Cisco
/// evidence, reads as a line of the same size with no such shape does, down to
/// the last byte of a nearly spent budget. A header read that wrote its fields
/// and took them back would have charged the budget for them.
#[test]
fn a_cisco_shaped_line_with_no_evidence_costs_the_budget_what_plain_rfc_3164_does() {
    const RECORD: usize = 2000;
    let mut parsers = registry();
    let misses: Vec<String> = (0..31).map(|i| format!("miss{i}")).collect();
    for name in &misses {
        let signature = Signature::builder().anchored(["zz"]).build().unwrap();
        parsers
            .register(Arc::new(Miss(name.clone(), signature)))
            .unwrap();
    }
    let signature = Signature::builder().anchored(["Z"]).build().unwrap();
    parsers.register(Arc::new(Skip(signature))).unwrap();
    // Every parser tried charges the length of what it reads. The record is
    // read by 32 of them against a budget of 64 KiB, and `syslog` reads what
    // follows the run of `Z`, which a byte at a time leaves the budget out at
    // every byte of the fields' own cost.
    let chain = format!("({}, skip) > syslog > each:ndjson", misses.join(", "));
    let config: ParseConfig =
        serde_json::from_value(json!({"chain": chain, "max_depth": 3})).unwrap();
    let plan = ParsePlan::compile(&config, &parsers).unwrap();
    let run = |head: &str, skipped: usize| {
        let head = format!("{}<34>{head}", "Z".repeat(skipped));
        let line = format!("{head}{}", "x".repeat(RECORD - head.len()));
        let mut out = Fields::new();
        let outcome = plan.parse(line.as_bytes(), &mut out);
        let kept: Vec<String> = out
            .iter()
            .map(|(name, value)| format!("{name}={}", String::from_utf8_lossy(&value.bytes).len()))
            .collect();
        (outcome.status(), outcome.layers(), kept)
    };
    let mut statuses = Vec::new();
    for skipped in 300..700 {
        let cisco_shaped = run("su: Nov 14 08:30:56 login failed ", skipped);
        let untagged = run("su: Foo ba 08:30:56 login failed ", skipped);
        assert_eq!(cisco_shaped, untagged, "{skipped} skipped");
        statuses.push((cisco_shaped.0, cisco_shaped.1));
    }
    let first = statuses[0];
    assert!(
        statuses.iter().any(|s| *s != first),
        "the sweep never crossed the budget: {first:?}"
    );
}

#[cfg(feature = "metrics")]
#[test]
fn plan_names_past_the_cap_count_under_other() {
    let sums = Sums::default();
    metrics::with_local_recorder(&sums, || {
        for n in 0..80 {
            let plan = config(json!({"chain": "syslog", "name": format!("tenant-{n}")}));
            plan.parse(
                b"<34>Oct 11 22:14:15 host app[1]: message",
                &mut Fields::new(),
            );
        }
    });
    let got = sums.read();
    let plans: std::collections::BTreeSet<&str> = got
        .keys()
        .filter(|k| k.starts_with("grippo_parse_layer_total"))
        .filter_map(|k| k.split("plan=").nth(1)?.split([',', '}']).next())
        .collect();
    assert!(plans.contains("other"), "{plans:?}");
    assert!(plans.contains("tenant-0"), "{plans:?}");
    assert!(plans.len() <= 65, "{} labels: {plans:?}", plans.len());
    assert!(!plans.contains("tenant-79"), "{plans:?}");
}

#[cfg(feature = "metrics")]
#[test]
fn two_plans_count_apart_under_the_plan_label() {
    let lines: [&[u8]; 3] = [
        b"<34>Oct 11 22:14:15 host app[1]: CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1",
        b"<34>Oct 11 22:14:15 host app[1]: plain words",
        b"no parser takes this",
    ];
    let sums = Sums::default();
    metrics::with_local_recorder(&sums, || {
        for (name, chain) in [("edge", "syslog > cef"), ("core", "syslog > cef")] {
            let plan = config(json!({"chain": chain, "name": name}));
            for line in &lines[..if name == "edge" { 3 } else { 1 }] {
                plan.parse(line, &mut Fields::new());
            }
        }
        let unnamed = config(json!({"chain": "syslog > cef"}));
        unnamed.parse(lines[0], &mut Fields::new());
    });
    let got = sums.read();
    let layer = |plan: &str, format: &str| {
        got.iter()
            .filter(|(key, _)| {
                key.starts_with("grippo_parse_layer_total")
                    && key.contains(&format!("plan={plan}"))
                    && key.contains(&format!("format={format}"))
            })
            .map(|(_, n)| *n)
            .sum::<u64>()
    };
    assert_eq!(layer("edge", "syslog"), 2, "{got:?}");
    assert_eq!(layer("edge", "cef"), 1, "{got:?}");
    assert_eq!(layer("core", "syslog"), 1, "{got:?}");
    assert_eq!(layer("default", "cef"), 1, "{got:?}");
    let fallbacks = |plan: &str| {
        got.get(&format!("grippo_parse_fallback_total{{plan={plan}}}"))
            .copied()
    };
    assert_eq!(fallbacks("edge"), Some(2), "{got:?}");
    assert_eq!(fallbacks("core"), None, "{got:?}");
    assert!(
        got.keys().all(|k| k.starts_with("grippo_")),
        "an unprefixed metric: {got:?}"
    );
}

#[cfg(feature = "metrics")]
#[test]
fn a_dropped_detection_is_counted_alone_and_in_a_batch() {
    // A fault ahead of `cef` spends detection's one call, so `cef` never runs.
    // A miss gives its call back, so it can't drop one.
    let mut registry = registry();
    let signature = Signature::builder()
        .anchored(["CEF:"])
        .priority(255)
        .build()
        .unwrap();
    registry.register(Arc::new(Fault(signature))).unwrap();
    let line: &[u8] = b"<34>Oct 11 22:14:15 host app[1]: CEF:0|Acme|Gate|1.0|1|boom|5|src=10.0.0.1";
    let plan = |name: &str, calls: usize| {
        let config: ParseConfig = serde_json::from_value(
            json!({"chain": "syslog", "name": name, "max_invocations": calls}),
        )
        .unwrap();
        ParsePlan::compile(&config, &registry).unwrap()
    };
    let sums = Sums::default();
    metrics::with_local_recorder(&sums, || {
        for calls in [1, 2] {
            plan("alone", calls).parse(line, &mut Fields::new());
            let batched = plan("batched", calls);
            let mut batch = batched.batch();
            batch.parse(line, &mut Fields::new());
            batch.parse(line, &mut Fields::new());
        }
    });
    let got = sums.read();
    let dropped = |plan: &str| {
        got.get(&format!(
            "grippo_parse_detection_dropped_total{{plan={plan}}}"
        ))
        .copied()
    };
    // Two calls fit the detection and count nothing.
    assert_eq!(dropped("alone"), Some(1), "{got:?}");
    assert_eq!(dropped("batched"), Some(2), "{got:?}");
}
