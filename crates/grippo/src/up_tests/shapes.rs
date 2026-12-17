// Project:   grippo
// File:      crates/grippo/src/up_tests/shapes.rs
// Purpose:   Arrays and empty objects read the same through every tree producer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The cases in `tests/fixtures/shapes/cases.json`, through `ndjson`, `yaml`,
//! `msgpack`, `toml` and, for a case naming an OTLP message, protobuf: each
//! path's text, each path that misses, and the record's top-level keys
//! written back as JSON.

use serde_json::Value as Json;

use crate::format::Formats;
use crate::parse::{Fields, Hint, ParseConfig, ParseError, ParsePlan, ParseStatus, Parsed, Parser};
use crate::record::Record;
use crate::sub::core::path::first_key;

const CASES: &str = include_str!("../../tests/fixtures/shapes/cases.json");

fn plan(chain: &str) -> ParsePlan {
    let text = format!("chain: '{chain}:x'\nsettings: {{ '{chain}:x': {{}} }}\n");
    let config: ParseConfig = serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
    ParsePlan::compile(&config, &Formats::stock()).unwrap_or_else(|e| panic!("{text}: {e}"))
}

/// Where the fields at `path` aren't written as its text `want` says: an
/// array of two or more non-null scalars one field an element, any other
/// array or an empty object as JSON text.
fn written_as(fields: &Fields<'_>, path: &str, want: &str) -> Option<String> {
    let at: Vec<Hint> = fields
        .iter()
        .filter(|(field, _)| *field == path)
        .map(|(_, value)| value.hint)
        .collect();
    let items = match serde_json::from_str::<Json>(want) {
        Ok(Json::Array(items)) => items,
        Ok(Json::Object(members)) if members.is_empty() => {
            return (at != [Hint::Json]).then(|| format!("{path}: written as {at:?}"));
        }
        _ => return None,
    };
    let list = items.len() >= 2
        && items
            .iter()
            .all(|item| !(item.is_null() || item.is_array() || item.is_object()));
    // An array of arrays can be a key written twice: one JSON field a time.
    let right = if list {
        at.len() == items.len() && !at.contains(&Hint::Json)
    } else if items.iter().all(Json::is_array) {
        !at.is_empty() && at.iter().all(|hint| *hint == Hint::Json)
    } else {
        at == [Hint::Json]
    };
    (!right).then(|| format!("{path}: written as {at:?}"))
}

/// Where `fields`, read by `producer`, differ from `case`.
fn check(case: &Json, producer: &str, fields: &Fields<'_>) -> Vec<String> {
    let name = &case["name"];
    let mut wrong = Vec::new();
    for (path, want) in case["text"].as_object().into_iter().flatten() {
        let keys: Vec<&str> = path.split('.').collect();
        let got = fields.find(&keys).and_then(|at| fields.text(at));
        if got.as_deref().ok() != want.as_str() {
            wrong.push(format!(
                "{producer} {name} text {path}: {got:?}, want {want}"
            ));
        }
        if let Some(how) = written_as(fields, path, want.as_str().unwrap_or_default()) {
            wrong.push(format!("{producer} {name} {how}"));
        }
    }
    for path in case["miss"].as_array().into_iter().flatten() {
        let keys: Vec<&str> = path.as_str().unwrap_or_default().split('.').collect();
        if let Ok(at) = fields.find(&keys) {
            let found = fields.text(at);
            wrong.push(format!("{producer} {name} {path} found {found:?}"));
        }
    }
    let mut tops: Vec<String> = Vec::new();
    for (field, _) in fields.iter() {
        let (top, _) = first_key(field);
        if !tops.iter().any(|seen| *seen == top) {
            tops.push(top.into_owned());
        }
    }
    let members: Vec<String> = tops
        .iter()
        .map(|top| {
            let text = fields.find(&[top]).and_then(|at| fields.text(at));
            let key = serde_json::to_string(top).unwrap_or_default();
            format!("{key}:{}", text.unwrap_or_default())
        })
        .collect();
    let written = format!("{{{}}}", members.join(","));
    if Some(written.as_str()) != case["write"].as_str() {
        wrong.push(format!(
            "{producer} {name} write {written}, want {}",
            case["write"]
        ));
    }
    wrong
}

/// `value` as msgpack, its keys in the order `serde_json` holds them.
fn msgpack(value: &Json) -> Vec<u8> {
    fn to_rmpv(v: &Json) -> rmpv::Value {
        match v {
            Json::Null => rmpv::Value::Nil,
            Json::Bool(b) => rmpv::Value::Boolean(*b),
            Json::Number(n) => n
                .as_i64()
                .map(rmpv::Value::from)
                .or_else(|| n.as_u64().map(rmpv::Value::from))
                .or_else(|| n.as_f64().map(rmpv::Value::from))
                .unwrap_or(rmpv::Value::Nil),
            Json::String(s) => rmpv::Value::from(s.as_str()),
            Json::Array(a) => rmpv::Value::Array(a.iter().map(to_rmpv).collect()),
            Json::Object(o) => rmpv::Value::Map(
                o.iter()
                    .map(|(k, v)| (rmpv::Value::from(k.as_str()), to_rmpv(v)))
                    .collect(),
            ),
        }
    }
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, &to_rmpv(value)).unwrap_or_else(|e| panic!("{e}"));
    bytes
}

#[test]
fn arrays_read_the_same_through_every_tree_producer() {
    let cases: Vec<Json> = serde_json::from_str(CASES).unwrap_or_else(|e| panic!("{e}"));
    let ndjson = plan("ndjson");
    let yaml = crate::format::yaml::Yaml::new();
    let msgpack_parser = crate::format::msgpack::Msgpack::new();
    let toml = crate::format::toml::Toml::new();
    let mut wrong = Vec::new();
    for case in &cases {
        let input = case["input"].as_str().unwrap_or_default();
        let mut fields = Fields::new();
        let outcome = ndjson.parse(input.as_bytes(), &mut fields);
        if outcome.status() != ParseStatus::Parsed {
            wrong.push(format!("ndjson {}: {:?}", case["name"], outcome.status()));
        }
        wrong.extend(check(case, "ndjson", &fields));
        // A key written twice is JSON that a YAML or msgpack map can't hold.
        if case["name"] != "key written twice" {
            let mut fields = Fields::new();
            match yaml.parse(input.as_bytes(), &mut fields) {
                Ok(_) => wrong.extend(check(case, "yaml", &fields)),
                Err(e) => wrong.push(format!("yaml {}: {e}", case["name"])),
            }
            let value: Json = serde_json::from_str(input).unwrap_or_else(|e| panic!("{e}"));
            let bytes = msgpack(&value);
            let mut fields = Fields::new();
            match msgpack_parser.parse(&bytes, &mut fields) {
                Ok(_) => wrong.extend(check(case, "msgpack", &fields)),
                Err(e) => wrong.push(format!("msgpack {}: {e}", case["name"])),
            }
        }
        if let Some(doc) = case["toml"].as_str() {
            let mut fields = Fields::new();
            match toml.parse(doc.as_bytes(), &mut fields) {
                Ok(_) => wrong.extend(check(case, "toml", &fields)),
                Err(e) => wrong.push(format!("toml {}: {e}", case["name"])),
            }
        }
        #[cfg(feature = "format-otlp")]
        if let Some(message) = case["otlp"].as_str() {
            let bytes = protobuf(message, input);
            let parser =
                crate::format::protobuf::Protobuf::otlp(&format!("opentelemetry.proto.{message}"))
                    .unwrap_or_else(|e| panic!("{e}"));
            let mut fields = Fields::new();
            match parser.parse(&bytes, &mut fields) {
                Ok(_) => wrong.extend(check(case, "protobuf", &fields)),
                Err(e) => wrong.push(format!("protobuf {}: {e}", case["name"])),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An empty map is a container for the depth bound as any other is: the 64th,
/// the root counted, is written whole and the 65th is a limit with nothing
/// written, whichever producer reads it.
#[test]
fn an_empty_map_counts_toward_the_depth_bound() {
    /// `wraps` maps around an empty one, as JSON.
    fn nested(wraps: usize) -> String {
        format!("{}{{}}{}", r#"{"a":"#.repeat(wraps), "}".repeat(wraps))
    }
    /// A producer, and how it spells a document of that many wraps.
    type Producer = (&'static str, Box<dyn Parser>, fn(usize) -> Vec<u8>);
    let producers: Vec<Producer> = vec![
        (
            "ndjson",
            Box::new(crate::format::ndjson::Ndjson::new()),
            |wraps| nested(wraps).into_bytes(),
        ),
        (
            "yaml",
            Box::new(crate::format::yaml::Yaml::new()),
            |wraps| nested(wraps).into_bytes(),
        ),
        (
            "msgpack",
            Box::new(crate::format::msgpack::Msgpack::new()),
            |wraps| {
                msgpack(&serde_json::from_str(&nested(wraps)).unwrap_or_else(|e| panic!("{e}")))
            },
        ),
        (
            "toml",
            Box::new(crate::format::toml::Toml::new()),
            |wraps| format!("[{}]\n", vec!["a"; wraps].join(".")).into_bytes(),
        ),
    ];
    let written = [(vec!["a"; 63].join("."), b"{}".to_vec(), Hint::Json)];
    let mut wrong = Vec::new();
    for (producer, parser, document) in &producers {
        let (at_64, at_65) = (document(63), document(64));
        let mut fields = Fields::new();
        let got = parser.parse(&at_64, &mut fields);
        let rows: Vec<(String, Vec<u8>, Hint)> = fields
            .iter()
            .map(|(field, value)| (field.to_owned(), value.bytes.to_vec(), value.hint))
            .collect();
        if !matches!(got, Ok(Parsed::Done)) || rows != written {
            wrong.push(format!("{producer} at 64: {got:?} {rows:?}"));
        }
        let mut fields = Fields::new();
        let got = parser.parse(&at_65, &mut fields);
        if !matches!(got, Err(ParseError::Limit { .. })) || !fields.is_empty() {
            wrong.push(format!(
                "{producer} at 65: {got:?}, {} fields",
                fields.len()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `json`, OTLP/JSON for the OTLP message `message`, as protobuf.
#[cfg(feature = "format-otlp")]
fn protobuf(message: &str, json: &str) -> Vec<u8> {
    use prost::Message;
    let descriptor = crate::sub::framing::frame::otlp_pool()
        .get_message_by_name(&format!("opentelemetry.proto.{message}"))
        .unwrap_or_else(|| panic!("no {message}"));
    let mut de = serde_json::Deserializer::from_str(json);
    prost_reflect::DynamicMessage::deserialize(descriptor, &mut de)
        .unwrap_or_else(|e| panic!("{e}"))
        .encode_to_vec()
}

/// Two OTLP log records, attributes on the first only, stay apart: the export's
/// records are one JSON field, not columns merged across them.
#[cfg(feature = "format-otlp")]
#[test]
fn otlp_log_records_stay_apart() {
    let text = "chain: 'otlp:x'\nsettings: { 'otlp:x': { message: opentelemetry.proto.logs.v1.LogsData } }\n";
    let config: ParseConfig = serde_saphyr::from_str(text).unwrap_or_else(|e| panic!("{e}"));
    let plan =
        ParsePlan::compile(&config, &Formats::stock()).unwrap_or_else(|e| panic!("{text}: {e}"));
    let export = r#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[
        {"body":{"stringValue":"one"},"attributes":[{"key":"k","value":{"stringValue":"1"}}]},
        {"body":{"stringValue":"two"}}]}]}]}"#;
    let wire = super::otlp::logs_wire(export);
    let mut fields = Fields::new();
    let outcome = plan.parse(&wire, &mut fields);
    let got = fields
        .find(&["resourceLogs"])
        .and_then(|at| fields.text(at));
    let want = r#"[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"one"},"attributes":[{"key":"k","value":{"stringValue":"1"}}]},{"body":{"stringValue":"two"}}]}]}]"#;
    assert_eq!(got.as_deref(), Ok(want), "{:?}", outcome.status());
    assert!(
        fields
            .find(&["resourceLogs", "scopeLogs", "logRecords", "body"])
            .is_err()
    );
}
