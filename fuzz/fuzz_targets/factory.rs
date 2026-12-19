// Project:   grippo
// File:      fuzz/fuzz_targets/factory.rs
// Purpose:   Fuzz each parser a format factory builds from settings
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks a parser built by name from fixed settings, as a
//! config file would build it, and the rest is its input. A parse must not
//! panic, and an input it takes must pass its signature. Seed it with
//! `python3 fuzz/seed_from_corpus.py`, then run `cargo +nightly fuzz run factory`.

#![no_main]

use std::sync::{Arc, LazyLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grippo::format::Formats;
use grippo::parse::{Fields, Parsed, Parser, Resolve};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

/// OTLP's logs descriptors, the set `protobuf` reads its messages from.
const OTLP_LOGS: &[u8] =
    include_bytes!("../../crates/grippo/src/sub/framing/frame/otlp_logs.binpb");

/// `(name, settings)` for each parser, in the order the first byte picks by.
fn table() -> Vec<(&'static str, Option<Value>)> {
    let descriptors = STANDARD.encode(OTLP_LOGS);
    vec![
        ("syslog", None),
        (
            "syslog:loose",
            Some(json!({"levels": "names", "cisco": true})),
        ),
        ("syslog_nopri", None),
        ("syslog_nopri:cisco", Some(json!({"cisco": true}))),
        ("ndjson", None),
        (
            "ndjson:kept",
            Some(json!({"arrays": "json", "objects": "json_compact", "nulls": "keep"})),
        ),
        ("gelf:loose", Some(json!({"allow_missing_host": true}))),
        ("hec:loose", Some(json!({"lenient": true}))),
        ("ini", None),
        ("properties", None),
        ("dotenv", None),
        ("http", None),
        ("http:cut", Some(json!({"incomplete_body": true}))),
        ("headers", None),
        ("aws_alb", None),
        ("aws_nlb", None),
        ("aws_elb", None),
        ("aws_s3", None),
        ("aws_vpc_flow", None),
        (
            "otlp:record",
            Some(json!({"message": "opentelemetry.proto.logs.v1.LogRecord"})),
        ),
        (
            "protobuf:logs",
            Some(
                json!({"descriptors": descriptors, "message": "opentelemetry.proto.logs.v1.LogsData"}),
            ),
        ),
        ("base64", None),
        ("base64:wrapped", Some(json!({"skip_whitespace": true}))),
        ("base64url", None),
        ("hex", None),
        ("gzip", None),
        ("gzip:small", Some(json!({"max_bytes": 64}))),
        ("zlib", None),
        ("zstd", None),
        ("snappy", None),
        ("snappy_raw", None),
        ("utf8", None),
        ("utf16le", None),
        ("utf16be", None),
        ("charset:latin1", None),
        ("charset:sjis", Some(json!({"charset": "shift_jis"}))),
        ("rsyslog", None),
        (
            "rsyslog:raw",
            Some(json!({"prefix": "\\", "escaped": "controls_and_high"})),
        ),
        ("kv:pairs", Some(json!({"pair": " ", "separator": "="}))),
        (
            "kv:query",
            Some(json!({"pair": "&", "separator": "=", "escape": "\\"})),
        ),
        ("kv:line", Some(json!({"reading": "line"}))),
        (
            "kv:patterns",
            Some(json!({"pair_pattern": "[,;]\\s*", "separator_pattern": "\\s*[=:]\\s*"})),
        ),
        ("xml", None),
        (
            "xml:windows",
            Some(json!({"keyed": [{"path": "Event.EventData.Data", "attribute": "Name"}]})),
        ),
        ("csv", None),
        (
            "csv:loose",
            Some(
                json!({"quoting": "lenient", "ragged": "kept", "trim": "all", "skip_initial_space": true}),
            ),
        ),
        (
            "csv:elasticsearch",
            Some(json!({"dialect": "elasticsearch", "trim": "fields", "ragged": "kept"})),
        ),
        (
            "csv:tabs",
            Some(json!({"delimiter": "\t", "quote": "'", "header_row": false})),
        ),
        (
            "dissect:syslog",
            Some(json!({"pattern": "%{ts} %{+ts} %{host} %{program}: %{msg}"})),
        ),
        (
            "dissect:append",
            Some(
                json!({"pattern": "%{a} %{+a} %{b}", "append_separator": "-", "trim_line_end": true}),
            ),
        ),
        (
            "grok:syslog",
            Some(
                json!({"patterns": ["%{SYSLOGTIMESTAMP:ts} %{SYSLOGHOST:host} %{DATA:program}(?:\\[%{POSINT:pid}\\])?: %{GREEDYDATA:message}"]}),
            ),
        ),
        (
            "grok:access",
            Some(json!({"patterns": ["%{COMMONAPACHELOG}"], "validate": true})),
        ),
        (
            "grok:whole",
            Some(
                json!({"patterns": ["%{IP:ip} %{WORD:verb}", "%{GREEDYDATA:rest}"], "span": "whole", "drop_empty": true}),
            ),
        ),
    ]
}

/// The parsers built from [`table`], in its order.
static PARSERS: LazyLock<Vec<Arc<dyn Parser>>> = LazyLock::new(|| {
    let stock = Formats::stock();
    let (mut built, mut failed) = (Vec::new(), Vec::new());
    for (name, settings) in table() {
        match stock.resolve(name, settings.as_ref()) {
            Ok(parser) => built.push(parser),
            Err(e) => failed.push(format!("{name}: {e}")),
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
    built
});

fuzz_target!(|data: &[u8]| {
    let Some((&pick, input)) = data.split_first() else {
        return;
    };
    let parser = &PARSERS[usize::from(pick) % PARSERS.len()];
    let mut out = Fields::new();
    let took = !matches!(parser.parse(input, &mut out), Ok(Parsed::NoMatch) | Err(_));
    assert!(
        !took || parser.signature().may_match(input),
        "{} took {input:?}, which its signature rules out",
        parser.name()
    );
});
