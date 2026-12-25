// Project:   grippo
// File:      crates/grippo/src/up_tests/otlp.rs
// Purpose:   OTLP framing read against the protobuf and ndjson parsers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::time::Instant;

use prost::Message;
use prost_reflect::DynamicMessage;

use crate::framing::{Frame, FrameError, FrameState, FramingConfig, FramingPlan};
use crate::sub::framing::frame::otlp_pool;
#[cfg(feature = "format-ndjson")]
use crate::sub::framing::frame::scan;

/// An OTLP/JSON export: ids in hex, as OTLP/JSON writes them.
const EXPORT: &str = r#"{"resourceLogs":[
    {"resource":{"attributes":[{"key":"host","value":{"stringValue":"web01"}}]},
     "schemaUrl":"https://opentelemetry.io/schemas/1.21.0",
     "scopeLogs":[{"scope":{"name":"app","version":"1.2"},"schemaUrl":"https://opentelemetry.io/schemas/1.22.0","logRecords":[
        {"timeUnixNano":"1700000000000000001","severityNumber":9,"severityText":"INFO",
         "body":{"stringValue":"started"},
         "attributes":[{"key":"n","value":{"intValue":"42"}},{"key":"ok","value":{"boolValue":true}},{"key":"r","value":{"doubleValue":0.5}}],
         "traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174"},
        {"body":{"kvlistValue":{"values":[{"key":"k","value":{"stringValue":"v"}}]}},
         "attributes":[{"key":"raw","value":{"bytesValue":"AQID/w=="}}]}]}]},
    {"scopeLogs":[{"logRecords":[{"body":{"stringValue":"c"}}]}]}
]}"#;

fn frames<'a>(c: &FramingConfig, input: &'a [u8]) -> Result<Vec<Frame<'a>>, FrameError> {
    let plan = FramingPlan::new(c.clone()).unwrap();
    let mut out = Vec::new();
    plan.frame(input, &mut FrameState::default(), Instant::now(), &mut out)?;
    Ok(out)
}

#[cfg(feature = "format-ndjson")]
fn rows(p: &dyn crate::parse::Parser, bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = crate::parse::Fields::new();
    p.parse(bytes, &mut out).unwrap();
    // A JSON field is compared as its value: the JSON form keeps its
    // source's spacing.
    let value = |v: &crate::parse::FieldValue<'_>| match v.hint {
        crate::Hint::Json => {
            serde_json::to_vec(&serde_json::from_slice::<serde_json::Value>(&v.bytes).unwrap())
                .unwrap()
        }
        _ => v.bytes.to_vec(),
    };
    let mut rows: Vec<(String, Vec<u8>)> =
        out.iter().map(|(n, v)| (n.to_owned(), value(&v))).collect();
    rows.sort();
    rows
}

#[cfg(feature = "format-ndjson")]
fn otlp(message: &str) -> crate::format::protobuf::Protobuf {
    crate::format::protobuf::Protobuf::otlp(&format!("opentelemetry.proto.{message}")).unwrap()
}

/// An OTLP/JSON logs export as protobuf `LogsData`, its hex ids read as the
/// bytes they spell.
pub(super) fn logs_wire(json: &str) -> Vec<u8> {
    use base64::Engine;
    let ids = regex::Regex::new(r#""(traceId|spanId)":\s*"([0-9a-fA-F]*)""#).unwrap();
    let proto_json = ids.replace_all(json, |c: &regex::Captures<'_>| {
        let bytes: Vec<u8> = (0..c[2].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&c[2][i..i + 2], 16).unwrap())
            .collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!(r#""{}":"{b64}""#, &c[1])
    });
    let logs = otlp_pool()
        .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
        .unwrap();
    let mut de = serde_json::Deserializer::from_str(&proto_json);
    DynamicMessage::deserialize(logs, &mut de)
        .unwrap()
        .encode_to_vec()
}

/// `EXPORT` as protobuf.
fn wire() -> Vec<u8> {
    logs_wire(EXPORT)
}

/// The same export as OTLP/JSON and as protobuf: each protobuf frame,
/// read by `Protobuf::otlp`, writes the fields `ndjson` writes for its JSON
/// twin, a JSON field holding the same value, and so do the resource and
/// scope.
#[cfg(feature = "format-ndjson")]
#[test]
fn a_protobuf_export_reads_as_its_json_twin_does() {
    use crate::format::ndjson::Ndjson;
    let wire = wire();
    let from_json = frames(&FramingConfig::OtlpJson, EXPORT.as_bytes()).unwrap();
    let from_wire = frames(&FramingConfig::OtlpProtobuf, &wire).unwrap();
    assert_eq!(from_wire.len(), 3);
    assert_eq!(from_json.len(), from_wire.len());
    let record = otlp("logs.v1.LogRecord");
    for (j, p) in from_json.iter().zip(&from_wire) {
        assert_eq!(rows(&record, &p.bytes), rows(&Ndjson::new(), &j.bytes));
        let names = |f: &Frame<'_>| f.context.iter().map(|(n, _)| *n).collect::<Vec<_>>();
        assert_eq!(names(j), names(p));
        for ((name, a), (_, b)) in j.context.iter().zip(&p.context) {
            let schema = match *name {
                "resource" => otlp("resource.v1.Resource"),
                "scope" => otlp("common.v1.InstrumentationScope"),
                _ => {
                    assert_eq!(&**a, &**b, "{name}: a schema URL is its own text");
                    continue;
                }
            };
            assert_eq!(rows(&schema, b), rows(&Ndjson::new(), a), "{name}");
        }
    }
    // A bytes value is base64 in both forms, and only the ids are hex.
    let second = rows(&record, &from_wire[1].bytes);
    assert!(
        second.contains(&(
            "attributes".to_owned(),
            br#"[{"key":"raw","value":{"bytesValue":"AQID/w=="}}]"#.to_vec()
        )),
        "{second:?}"
    );
    let first = rows(&record, &from_wire[0].bytes);
    for (name, value) in [
        ("body.stringValue", "started"),
        ("traceId", "5b8efff798038103d269b633813fc60c"),
        ("severityNumber", "9"),
        ("timeUnixNano", "1700000000000000001"),
    ] {
        assert!(
            first.contains(&(name.to_owned(), value.as_bytes().to_vec())),
            "{name}"
        );
    }
}

/// Many records under one large resource hold it once, and each frame names
/// the schema URLs of the export.
#[test]
fn protobuf_records_share_their_resource_and_keep_the_schema_urls() {
    use std::sync::Arc;

    use crate::framing::Shared;
    let record = r#"{"body":{"stringValue":"a"}}"#;
    let json = format!(
        r#"{{"resourceLogs":[{{"resource":{{"attributes":[{{"key":"blob","value":{{"stringValue":"{}"}}}}]}},"schemaUrl":"https://opentelemetry.io/schemas/1.21.0","scopeLogs":[{{"scope":{{"name":"app"}},"schemaUrl":"https://opentelemetry.io/schemas/1.22.0","logRecords":[{}]}},{{"logRecords":[{{"body":{{"stringValue":"z"}}}}]}}]}}]}}"#,
        "x".repeat(32 * 1024),
        vec![record; 200].join(",")
    );
    let wire = logs_wire(&json);
    let out = frames(&FramingConfig::OtlpProtobuf, &wire).unwrap();
    assert_eq!(out.len(), 201);
    let resource = |f: &Frame<'_>| match &f.context[0] {
        ("resource", Shared::Shared(bytes)) => Arc::clone(bytes),
        other => panic!("{other:?}"),
    };
    let first = resource(&out[0]);
    assert!(first.len() > 32 * 1024);
    assert!(out.iter().all(|f| Arc::ptr_eq(&resource(f), &first)));
    let own: usize = out.iter().map(|f| f.bytes.len()).sum();
    assert!(
        own < 8 * 1024,
        "{own} bytes of records over a shared resource"
    );
    let names = |f: &Frame<'_>| f.context.iter().map(|(n, _)| *n).collect::<Vec<_>>();
    assert_eq!(
        names(&out[0]),
        [
            "resource",
            "resource_schema_url",
            "scope",
            "scope_schema_url"
        ]
    );
    assert_eq!(names(&out[200]), ["resource", "resource_schema_url"]);
    assert_eq!(
        &*out[0].context[1].1,
        b"https://opentelemetry.io/schemas/1.21.0"
    );
    assert_eq!(
        &*out[0].context[3].1,
        b"https://opentelemetry.io/schemas/1.22.0"
    );
}

#[test]
fn bad_or_empty_exports() {
    assert_eq!(frames(&FramingConfig::OtlpProtobuf, b"").unwrap().len(), 0);
    assert_eq!(
        frames(&FramingConfig::OtlpProtobuf, &wire()).unwrap().len(),
        3
    );
    for bad in [&b"\xff\xff\xff"[..], b"\x0a\x05ab", EXPORT.as_bytes()] {
        assert!(
            matches!(
                frames(&FramingConfig::OtlpProtobuf, bad),
                Err(FrameError::Malformed { .. })
            ),
            "{bad:x?}"
        );
    }
}

/// The OTLP project's own logs example, as JSON and as protobuf, frame by
/// frame: each protobuf frame reads as its JSON twin does, ids written in
/// upper-case hex included.
#[cfg(feature = "format-ndjson")]
#[test]
fn the_otlp_logs_example_reads_the_same_as_json_and_protobuf() {
    use crate::format::ndjson::Ndjson;
    use crate::shared_tests::corpus::{Join, Tally, for_each_record};
    let mut tally = Tally::default();
    let record = otlp("logs.v1.LogRecord");
    let mut widest: Vec<u8> = Vec::new();
    for_each_record("otlp-logs", |r| {
        let wire = logs_wire(std::str::from_utf8(r.bytes).unwrap());
        let from_json = frames(&FramingConfig::OtlpJson, r.bytes).unwrap();
        let from_wire = frames(&FramingConfig::OtlpProtobuf, &wire).unwrap();
        let from_auto = frames(&FramingConfig::Auto, r.bytes).unwrap();
        if from_auto
            .iter()
            .map(|f| &f.bytes)
            .ne(from_json.iter().map(|f| &f.bytes))
        {
            tally.problem("otlp", r, "auto frames it otherwise than otlp_json");
        }
        tally.count("otlp", r, !from_wire.is_empty());
        if from_json.len() != from_wire.len() {
            tally.problem("otlp", r, "the two forms frame to other counts");
        }
        for (j, p) in from_json.iter().zip(&from_wire) {
            if p.bytes.len() > widest.len() {
                widest = p.bytes.to_vec();
            }
            let pair = tally.caught("otlp", r, || {
                (rows(&record, &p.bytes), rows(&Ndjson::new(), &j.bytes))
            });
            if let Some((wire_rows, json_rows)) = pair
                && wire_rows != json_rows
            {
                let only = |a: &[(String, Vec<u8>)], b: &[(String, Vec<u8>)]| -> Vec<String> {
                    a.iter()
                        .filter(|x| !b.contains(x))
                        .map(|(n, v)| format!("{n}={}", String::from_utf8_lossy(v)))
                        .collect()
                };
                tally.problem(
                    "otlp",
                    r,
                    &format!(
                        "protobuf only {:?}, JSON only {:?}",
                        only(&wire_rows, &json_rows),
                        only(&json_rows, &wire_rows)
                    ),
                );
            }
        }
    });
    // Protobuf merges messages written end to end, so copies read as one record.
    tally.scales("otlp", &widest, Join::NONE, |input| {
        let _ = rows(&record, input);
    });
    tally.finish("otlp");
}

/// The OTLP logs example's record, 5 times over, under each whole-document
/// framing: a cap of 5 or more frames it, and one under refuses it whole
/// with `out` as it was. The OTLP export splits them over two scopes, so the
/// count runs across them.
#[cfg(all(feature = "format-ndjson", feature = "framing"))]
#[test]
fn a_document_over_max_records_is_refused_whole() {
    use std::num::NonZeroUsize;

    use crate::framing::JsonPointerConfig;

    let example = crate::shared_tests::corpus::file_bytes("otlp-examples", "examples/logs.json");
    let record = frames(&FramingConfig::OtlpJson, &example).unwrap()[0]
        .bytes
        .to_vec();
    let record = String::from_utf8(record).unwrap();
    let list = |k: usize| vec![record.as_str(); k].join(",");
    let n = 5;
    let export = format!(
        r#"{{"resourceLogs":[{{"scopeLogs":[{{"logRecords":[{}]}},{{"logRecords":[{}]}}]}}]}}"#,
        list(2),
        list(n - 2)
    );
    let pointer = JsonPointerConfig {
        pointer: "/items".parse().unwrap(),
        ..JsonPointerConfig::default()
    };
    let cases = [
        (
            "json_array",
            FramingConfig::JsonArray,
            format!("[{}]", list(n)).into_bytes(),
        ),
        (
            "json_pointer",
            FramingConfig::JsonPointer(pointer),
            format!(r#"{{"items":[{}],"next":null}}"#, list(n)).into_bytes(),
        ),
        (
            "otlp_json",
            FramingConfig::OtlpJson,
            export.clone().into_bytes(),
        ),
        (
            "otlp_protobuf",
            FramingConfig::OtlpProtobuf,
            logs_wire(&export),
        ),
    ];
    for (name, config, input) in cases {
        for (max, want) in [
            (n + 1, Ok(n)),
            (n, Ok(n)),
            (n - 1, Err(FrameError::TooMany { max: n - 1 })),
            (1, Err(FrameError::TooMany { max: 1 })),
        ] {
            let plan = FramingPlan::new(config.clone())
                .unwrap()
                .with_max_records(NonZeroUsize::new(max).unwrap());
            let mut out = vec![Frame::new(&b"held"[..])];
            let got = plan
                .frame(&input, &mut FrameState::default(), Instant::now(), &mut out)
                .map(|()| out.len() - 1);
            assert_eq!(got, want, "{name} at {max}");
            if got.is_err() {
                assert_eq!(out.len(), 1, "{name} at {max}: out is as it was");
            }
        }
    }
    // One resource and two scopes are three groups, which `max_records`
    // doesn't count and `max_groups` does.
    let one = format!(r#"{{"resourceLogs":[{{"scopeLogs":[{{"logRecords":[{record}]}}]}}]}}"#);
    for (name, config, export, single) in [
        (
            "otlp_json",
            FramingConfig::OtlpJson,
            export.clone().into_bytes(),
            one.clone().into_bytes(),
        ),
        (
            "otlp_protobuf",
            FramingConfig::OtlpProtobuf,
            logs_wire(&export),
            logs_wire(&one),
        ),
    ] {
        let plan = |records: usize, groups: usize| {
            FramingPlan::new(config.clone())
                .unwrap()
                .with_max_records(NonZeroUsize::new(records).unwrap())
                .with_max_groups(NonZeroUsize::new(groups).unwrap())
        };
        let frame = |plan: FramingPlan, input: &[u8]| {
            let mut out = Vec::new();
            plan.frame(input, &mut FrameState::default(), Instant::now(), &mut out)
                .map(|()| out.len())
        };
        assert_eq!(frame(plan(1, 2), &single), Ok(1), "{name}");
        assert_eq!(frame(plan(n, 3), &export), Ok(n), "{name}");
        assert_eq!(
            frame(plan(n, 2), &export),
            Err(FrameError::TooManyGroups { max: 2 }),
            "{name}"
        );
        // The group past its cap comes before the record past its own.
        assert_eq!(
            frame(plan(1, 1), &export),
            Err(FrameError::TooManyGroups { max: 1 }),
            "{name}"
        );
    }
}

/// `v` as a protobuf varint.
#[cfg(feature = "format-ndjson")]
fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(u8::try_from(v & 0x7f).unwrap() | 0x80);
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap());
}

/// `body` as the length-delimited field `number`.
#[cfg(feature = "format-ndjson")]
fn field(number: u64, body: &[u8], out: &mut Vec<u8>) {
    varint((number << 3) | 2, out);
    varint(u64::try_from(body.len()).unwrap(), out);
    out.extend_from_slice(body);
}

/// An unknown field by `kind`: a varint, fixed64, bytes or fixed32, or a
/// group holding up to `depth` more levels, empty at the last.
#[cfg(feature = "format-ndjson")]
fn unknown(kind: u8, depth: u8, out: &mut Vec<u8>) {
    let number = 50 + u64::from(kind % 40);
    match kind % 5 {
        0 => {
            varint(number << 3, out);
            varint(300, out);
        }
        1 => {
            varint((number << 3) | 1, out);
            out.extend_from_slice(&[7; 8]);
        }
        2 => field(number, b"\x08\x01junk", out),
        3 => {
            varint((number << 3) | 5, out);
            out.extend_from_slice(&[7; 4]);
        }
        _ => {
            varint((number << 3) | 3, out);
            if depth > 0 {
                unknown(kind / 5, depth - 1, out);
            }
            varint((number << 3) | 4, out);
        }
    }
}

/// The fields `parser` reads from `bytes`, in its order, or its error.
#[cfg(feature = "format-ndjson")]
fn read(parser: &crate::format::protobuf::Protobuf, bytes: &[u8]) -> String {
    use crate::parse::Parser as _;

    let mut out = crate::parse::Fields::new();
    let got = parser.parse(bytes, &mut out);
    let fields: Vec<_> = out.iter().map(|(n, v)| (n.to_owned(), v)).collect();
    format!("{got:?} {fields:?}")
}

/// The parsers for a record, a resource and a scope.
#[cfg(feature = "format-ndjson")]
type Parsers = [crate::format::protobuf::Protobuf; 3];

/// What each record of `input` reads as with its context, from the count and
/// a decode of the whole export and an encode of each message in it, or why
/// it's refused.
#[cfg(feature = "format-ndjson")]
fn by_decoding(
    input: &[u8],
    [record, resource, scope]: &Parsers,
) -> Result<Vec<String>, FrameError> {
    let list = |m: &DynamicMessage, name: &str| -> Vec<DynamicMessage> {
        let held = m.get_field_by_name(name).unwrap();
        let items = held.as_list().unwrap().iter();
        items.map(|v| v.as_message().unwrap().clone()).collect()
    };
    let context = |m: &DynamicMessage, name: &str, parser| {
        let about = m.has_field_by_name(name).then(|| {
            let held = m.get_field_by_name(name).unwrap();
            read(parser, &held.as_message().unwrap().encode_to_vec())
        });
        let url = m.get_field_by_name("schema_url").unwrap();
        (about, url.as_str().unwrap().to_owned())
    };
    let logs = otlp_pool()
        .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
        .unwrap();
    let refused = |reason| FrameError::Malformed { offset: 0, reason };
    let (max, groups) = (
        FramingPlan::DEFAULT_MAX_RECORDS,
        FramingPlan::DEFAULT_MAX_GROUPS,
    );
    scan(input, max.get(), groups.get())
        .map_err(|_| refused("an OTLP logs export whose fields don't read"))?;
    let export = DynamicMessage::decode(logs, input)
        .map_err(|_| refused("an OTLP logs export that doesn't decode as protobuf"))?;
    let mut out = Vec::new();
    for r in list(&export, "resource_logs") {
        let above = context(&r, "resource", resource);
        for s in list(&r, "scope_logs") {
            let own = context(&s, "scope", scope);
            for l in list(&s, "log_records") {
                let fields = read(record, &l.encode_to_vec());
                out.push(format!("{above:?} {own:?} {fields}"));
            }
        }
    }
    Ok(out)
}

/// The same from the frames of `input`.
#[cfg(feature = "format-ndjson")]
fn by_framing(
    input: &[u8],
    [record, resource, scope]: &Parsers,
) -> Result<Vec<String>, FrameError> {
    let frames = frames(&FramingConfig::OtlpProtobuf, input)?;
    let one = |f: &Frame<'_>| {
        let held = |name: &str| {
            let found = f.context.iter().find(|(n, _)| *n == name);
            found.map(|(_, bytes)| bytes.to_vec())
        };
        let url = |name| String::from_utf8(held(name).unwrap_or_default()).unwrap();
        let above = (
            held("resource").map(|b| read(resource, &b)),
            url("resource_schema_url"),
        );
        let own = (
            held("scope").map(|b| read(scope, &b)),
            url("scope_schema_url"),
        );
        format!("{above:?} {own:?} {}", read(record, &f.bytes))
    };
    Ok(frames.iter().map(one).collect())
}

/// Which end of a message its fields are written from.
#[cfg(feature = "format-ndjson")]
#[derive(Debug, Clone, Copy)]
enum Order {
    FirstUp,
    /// Near how the OpenTelemetry collector writes a record.
    LastDown,
}

/// The fields of the `message` in `buf`, one a piece, in `order` at every
/// level. After a field, a `roll` of 1 writes it again, 2 cuts the message it
/// holds in two, 3 adds an unknown field and 4 an empty id or text.
#[cfg(feature = "format-ndjson")]
fn respell(
    message: &prost_reflect::MessageDescriptor,
    mut buf: &[u8],
    order: Order,
    roll: &mut impl FnMut() -> u8,
) -> Vec<Vec<u8>> {
    use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
    use prost_reflect::Kind;

    let one = |tag: u32, body: &[u8]| {
        let mut out = Vec::new();
        field(u64::from(tag), body, &mut out);
        (tag, out)
    };
    let mut fields: Vec<(u32, Vec<u8>)> = Vec::new();
    while !buf.is_empty() {
        let whole = buf;
        let (tag, wire) = decode_key(&mut buf).unwrap();
        let how = roll();
        if wire == WireType::LengthDelimited {
            let len = usize::try_from(decode_varint(&mut buf).unwrap()).unwrap();
            let (body, rest) = buf.split_at(len);
            buf = rest;
            if let Some(Kind::Message(inner)) = message.get_field(tag).map(|f| f.kind()) {
                let pieces = respell(&inner, body, order, roll);
                let cut = if how == 2 { pieces.len() / 2 } else { 0 };
                if cut > 0 {
                    fields.push(one(tag, &pieces[..cut].concat()));
                }
                fields.push(one(tag, &pieces[cut..].concat()));
            } else {
                fields.push(one(tag, body));
            }
        } else {
            skip_field(wire, tag, &mut buf, DecodeContext::default()).unwrap();
            fields.push((tag, whole[..whole.len() - buf.len()].to_vec()));
        }
        match how {
            1 => fields.extend(fields.last().cloned()),
            3 => {
                let mut out = Vec::new();
                unknown(roll(), 2, &mut out);
                fields.push((50, out));
            }
            4 => {
                let mut all = message.fields();
                let empty = all.find(|f| matches!(f.kind(), Kind::String | Kind::Bytes));
                fields.extend(empty.map(|f| one(f.number(), b"")));
            }
            _ => {}
        }
    }
    if matches!(order, Order::LastDown) {
        fields.sort_by_key(|(tag, _)| std::cmp::Reverse(*tag));
    }
    fields.into_iter().map(|(_, bytes)| bytes).collect()
}

/// Every export of the OTLP corpus frames as a decode of the whole export
/// reads, from either end, with fields written twice, cut in two, unknown or
/// empty, and is refused in the same cases when bytes of it are changed or
/// its end is lost.
#[cfg(feature = "format-ndjson")]
#[test]
fn protobuf_frames_read_as_a_decode_of_the_export_does() {
    use std::cell::Cell;

    use proptest::prelude::*;
    use proptest::sample::Index;
    use proptest::test_runner::{Config, TestRunner};

    use crate::shared_tests::corpus::for_each_record;

    let mut wires: Vec<Vec<u8>> = vec![wire()];
    for tag in ["otlp-logs", "otlp-events"] {
        for_each_record(tag, |r| {
            wires.push(logs_wire(std::str::from_utf8(r.bytes).unwrap()));
        });
    }
    for_each_record("otlp-logs-yaml", |r| {
        let text = std::str::from_utf8(r.bytes).unwrap();
        let json: serde_json::Value = serde_saphyr::from_str(text).unwrap();
        wires.push(logs_wire(&json.to_string()));
    });
    assert!(wires.len() > 20, "{} exports", wires.len());
    let parsers = [
        "logs.v1.LogRecord",
        "resource.v1.Resource",
        "common.v1.InstrumentationScope",
    ]
    .map(otlp);
    let logs = otlp_pool()
        .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
        .unwrap();
    for wire in &wires {
        let want = by_decoding(wire, &parsers);
        assert!(want.is_ok());
        for order in [Order::FirstUp, Order::LastDown] {
            let input = respell(&logs, wire, order, &mut || 0).concat();
            assert_eq!(by_framing(&input, &parsers), want, "{order:?}");
        }
    }

    // A record at `depth` under the export, holding arrays or groups in one
    // another, and groups beside a resource.
    let export = |record: &[u8]| {
        [2, 2, 1].iter().fold(record.to_vec(), |inner, &number| {
            let mut out = Vec::new();
            field(number, &inner, &mut out);
            out
        })
    };
    let arrays = |depth: usize| {
        (4..depth).rev().fold(Vec::new(), |inner, at| {
            let mut out = Vec::new();
            field(if at % 2 == 0 { 5 } else { 1 }, &inner, &mut out);
            out
        })
    };
    let groups = |levels: usize| [[0xe3, 3].repeat(levels), [0xe4, 3].repeat(levels)].concat();
    for (depth, reads) in [(64, true), (65, true), (100, true), (101, false)] {
        let mut body = Vec::new();
        field(5, &arrays(depth), &mut body);
        for input in [export(&body), export(&groups(depth - 3))] {
            let want = by_decoding(&input, &parsers);
            assert_eq!(want.is_ok(), reads, "{depth} deep");
            assert_eq!(by_framing(&input, &parsers), want, "{depth} deep");
        }
        let beside = [groups(depth), export(b"")].concat();
        let want = by_decoding(&beside, &parsers);
        assert_eq!(want.is_ok(), depth == 64, "{depth} groups beside");
        assert_eq!(by_framing(&beside, &parsers), want, "{depth} groups beside");
    }
    // The last URL written is the one held, and an empty one is none.
    let mut url = Vec::new();
    field(3, b"https://example.com/s", &mut url);
    let urls = [url, vec![0x1a, 0]].concat();
    let mut scope = Vec::new();
    field(2, &[&[0x12, 0][..], &urls].concat(), &mut scope);
    let mut input = Vec::new();
    field(1, &[&scope[..], &urls].concat(), &mut input);
    assert_eq!(by_framing(&input, &parsers), by_decoding(&input, &parsers));
    let framed = frames(&FramingConfig::OtlpProtobuf, &input).unwrap();
    assert!(framed.len() == 1 && framed[0].context.is_empty());

    wires.retain(|wire| !wire.is_empty());
    let (read, refused) = (Cell::new(0), Cell::new(0));
    let made = (
        any::<Index>(),
        prop_oneof![Just(Order::FirstUp), Just(Order::LastDown)],
        prop::collection::vec(0_u8..32, 1..200),
        prop::collection::vec((any::<Index>(), any::<u8>()), 0..3),
        prop::option::weighted(0.1, any::<Index>()),
    );
    TestRunner::new(Config::with_cases(2048))
        .run(&made, |(pick, order, rolls, changed, end)| {
            let mut rolls = rolls.into_iter().cycle();
            let mut roll = || rolls.next().unwrap();
            let mut input = respell(&logs, pick.get(&wires), order, &mut roll).concat();
            let whole = changed.is_empty() && end.is_none();
            for (at, byte) in changed {
                let at = at.index(input.len());
                input[at] = byte;
            }
            if let Some(end) = end {
                input.truncate(end.index(input.len()));
            }
            let want = by_decoding(&input, &parsers);
            // Both sides count with one scan, so it could refuse what it should read unseen.
            prop_assert!(!whole || want.is_ok(), "{want:?}");
            let seen = if want.is_ok() { &read } else { &refused };
            seen.set(seen.get() + 1);
            prop_assert_eq!(by_framing(&input, &parsers), want);
            Ok(())
        })
        .unwrap();
    let (read, refused) = (read.get(), refused.get());
    assert!(
        read > 200 && refused > 200,
        "{read} read, {refused} refused"
    );
}

/// An OTLP export built from the OTLP example's records, with unknown
/// fields of every wire type, nested groups and empty groups at each level:
/// the wire count frames every record, one cap under refuses it, and a group
/// left open refuses it before decoding.
#[cfg(all(feature = "format-ndjson", feature = "framing"))]
#[test]
fn an_otlp_export_with_unknown_fields_frames_by_its_wire_count() {
    use std::num::NonZeroUsize;

    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    let example = crate::shared_tests::corpus::file_bytes("otlp-examples", "examples/logs.json");
    let json = String::from_utf8(example).unwrap();
    let wire = logs_wire(&json);
    let records: Vec<Vec<u8>> = frames(&FramingConfig::OtlpProtobuf, &wire)
        .unwrap()
        .iter()
        .map(|f| f.bytes.to_vec())
        .collect();
    assert_ne!(records.len(), 0);

    // Resources of scopes of records, each with the kind of unknown field
    // written before it.
    let scopes = prop::collection::vec((any::<u8>(), any::<usize>()), 0..4);
    let resources = prop::collection::vec((any::<u8>(), scopes), 0..3);
    let shape = prop::collection::vec((any::<u8>(), resources), 0..3);
    let frame = |max: usize, input: &[u8]| {
        let mut out = Vec::new();
        FramingPlan::new(FramingConfig::OtlpProtobuf)
            .unwrap()
            .with_max_records(NonZeroUsize::new(max).unwrap())
            .frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .map(|()| out.len())
    };
    let mut runner = TestRunner::new(Config::with_cases(256));
    runner
        .run(&(shape, any::<u8>()), |(shape, top)| {
            let (mut export, mut count) = (Vec::new(), 0_usize);
            unknown(top, 3, &mut export);
            for (kind, scopes) in &shape {
                let mut resource = Vec::new();
                unknown(*kind, 2, &mut resource);
                for (kind, items) in scopes {
                    let mut scope = Vec::new();
                    unknown(*kind, 1, &mut scope);
                    for (kind, pick) in items {
                        unknown(*kind, 1, &mut scope);
                        field(2, &records[pick % records.len()], &mut scope);
                        count += 1;
                    }
                    field(2, &scope, &mut resource);
                }
                field(1, &resource, &mut export);
            }
            prop_assert_eq!(frame(count.max(1), &export), Ok(count));
            if count > 1 {
                prop_assert_eq!(
                    frame(count - 1, &export),
                    Err(FrameError::TooMany { max: count - 1 })
                );
            }
            let mut open = Vec::new();
            varint((60 << 3) | 3, &mut open);
            open.extend_from_slice(&export);
            let got = frame(count.max(1), &open);
            prop_assert!(
                matches!(got, Err(FrameError::Malformed { .. })),
                "an open group gave {:?}",
                got
            );
            Ok(())
        })
        .unwrap();
}

/// A parse plan takes its record cap from `framing_max_records`, and leaves
/// it out of the config it writes when it is the default.
#[cfg(all(feature = "format-ndjson", feature = "framing"))]
#[test]
fn a_parse_plan_takes_its_record_cap_from_config() {
    use crate::parse::{ParseConfig, ParsePlan};

    let load = |max: &str| -> ParseConfig {
        let text = format!(r#"{{"chain": "ndjson", "framing": {{"kind": "json_array"}}{max}}}"#);
        serde_json::from_str(&text).unwrap()
    };
    let capped = load(r#", "framing_max_records": 2"#);
    let plan = ParsePlan::compile(&capped, &crate::format::Formats::stock()).unwrap();
    let frame = |input: &[u8]| {
        let mut out = Vec::new();
        plan.frame(input, &mut FrameState::default(), Instant::now(), &mut out)
            .map(|()| out.len())
    };
    assert_eq!(frame(b"[1,2]"), Ok(2));
    assert_eq!(frame(b"[1,2,3]"), Err(FrameError::TooMany { max: 2 }));
    let default = load("");
    assert_eq!(
        default.framing_max_records,
        FramingPlan::DEFAULT_MAX_RECORDS
    );
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("framing_max_records")
    );
    assert!(
        serde_json::from_str::<ParseConfig>(r#"{"chain": "ndjson", "framing_max_records": 0}"#)
            .is_err()
    );
    assert_eq!(default.framing_max_groups, FramingPlan::DEFAULT_MAX_GROUPS);
    let text = r#"{"chain": "ndjson", "framing": {"kind": "otlp_json"}, "framing_max_groups": 1}"#;
    let groups: ParseConfig = serde_json::from_str(text).unwrap();
    let plan = ParsePlan::compile(&groups, &crate::format::Formats::stock()).unwrap();
    let mut out = Vec::new();
    let two = br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{}]}]}]}"#;
    assert_eq!(
        plan.frame(two, &mut FrameState::default(), Instant::now(), &mut out),
        Err(FrameError::TooManyGroups { max: 1 })
    );
}
