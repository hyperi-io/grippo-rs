// Project:   grippo
// File:      crates/grippo/src/up_tests/record_nested.rs
// Purpose:   Layered records through the stock parsers, scrub and cel
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::format::Formats;

use crate::record::{LayerError, LayerPlan};

fn stock() -> Formats {
    Formats::stock()
}

#[test]
fn a_chain_that_does_not_parse_or_resolve_is_refused() {
    let parsers = stock();
    assert!(matches!(
        LayerPlan::from_chain(r#"ndjson > field("a"):nope"#, &parsers),
        Err(LayerError::Resolve(_))
    ));
    assert!(matches!(
        LayerPlan::from_chain("ndjson >", &parsers),
        Err(LayerError::Chain(_))
    ));
}

#[cfg(all(
    feature = "format-ndjson",
    feature = "format-xml",
    feature = "format-syslog",
    feature = "format-cef",
    feature = "format-cri",
    feature = "format-kv",
    feature = "format-leef"
))]
#[test]
fn a_hop_with_no_one_place_in_the_record_is_refused() {
    use crate::record::MAX_LAYERS;

    let parsers = stock();
    let too_long = ["ndjson"; MAX_LAYERS + 1].join(r#" > field("a"):"#);
    let cases: &[(&str, Option<usize>)] = &[
        (r#"ndjson > field("doc"):xml"#, None),
        (r#"ndjson > field("a.b"):(xml, ndjson)"#, None),
        (r#"xml > field("Event.Payload"):ndjson"#, None),
        ("auto", Some(0)),
        ("ndjson > each:xml", Some(1)),
        (r#"ndjson > field("a", "b"):xml"#, Some(1)),
        (r#"ndjson > field("doc.*"):xml"#, Some(1)),
        ("ndjson > auto*", Some(1)),
        (r#"ndjson > field("doc"):auto"#, Some(1)),
        (r#"field("doc"):ndjson"#, Some(0)),
        ("ndjson > xml", Some(1)),
        ("syslog > cef", None),
        ("cri > syslog > cef", None),
        ("syslog > (cef, syslog) > kv", None),
        ("syslog > cef > kv", Some(2)),
        ("syslog > (cef, leef) > kv", Some(2)),
        (r#"ndjson > field("m"):kv > cef"#, Some(2)),
        (&too_long, Some(MAX_LAYERS)),
    ];
    for (chain, refused) in cases {
        match (LayerPlan::from_chain(chain, &parsers), refused) {
            (Ok(layers), None) => assert!(!layers.is_empty(), "{chain}"),
            (Err(LayerError::Unsupported { hop, .. }), Some(want)) => {
                assert_eq!(hop, *want, "{chain}");
            }
            (got, _) => panic!("{chain}: {got:?}"),
        }
    }
    let config = |hop: serde_json::Value| {
        let hops: Vec<crate::parse::HopConfig> =
            serde_json::from_value(serde_json::json!(["ndjson", hop])).unwrap();
        LayerPlan::compile(&hops, &parsers)
    };
    for hop in [
        serde_json::json!({"format": "xml", "field": "doc", "prefix": "x."}),
        serde_json::json!({"format": "xml", "field": "doc", "fallback": "reject"}),
    ] {
        assert!(
            matches!(
                config(hop.clone()),
                Err(LayerError::Unsupported { hop: 1, .. })
            ),
            "{hop}"
        );
    }
}

#[cfg(feature = "format-ndjson")]
#[test]
fn a_layer_reads_a_wide_number_under_each_reading() {
    use crate::Value;
    use crate::record::{Json, Kind, LayerCache, Record};

    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &stock()).unwrap();
    let record = br#"{"big":18446744073709551616,"doc":"{\"n\":18446744073709551616}"}"#;
    let cache = LayerCache::new();
    let layered = layers.over(Json::new(record), &cache);
    for path in [&["big"][..], &["doc", "n"][..]] {
        let at = layered.find(path).unwrap();
        assert_eq!(layered.kind(at), Ok(Kind::Number), "{path:?}");
        let cel = Value::Float(18_446_744_073_709_551_616.0);
        assert_eq!(layered.value(at), Ok(cel), "{path:?}");
        let kept = Value::from("18446744073709551616");
        assert_eq!(layered.value_exact(at), Ok(kept), "{path:?}");
    }
}

/// A JSON layer cut short or with text after it answers no lookup, as its
/// walk fails: a value found before the break doesn't read. A cache that
/// checks each layer also refuses a stray comma.
#[cfg(feature = "format-ndjson")]
#[test]
fn a_lookup_into_a_torn_json_layer_is_malformed() {
    use crate::record::{Json, LayerCache, Miss, Record};

    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &stock()).unwrap();
    let read = |doc: &str, checked: bool| {
        let record = serde_json::json!({ "doc": doc }).to_string();
        let cache = if checked {
            LayerCache::checked()
        } else {
            LayerCache::new()
        };
        let layered = layers.over(Json::new(record.as_bytes()), &cache);
        let got = layered.find(&["doc", "a"]).and_then(|at| layered.text(at));
        got.map(std::borrow::Cow::into_owned)
    };
    let ok = r#"{"a":"x","b":1}"#;
    assert_eq!(read(ok, false), Ok("x".to_owned()));
    assert_eq!(read(ok, true), Ok("x".to_owned()));
    assert_eq!(read("[1]", false), Err(Miss::WrongParentType));
    // A form feed isn't JSON's white space, so this is text and no layer.
    assert_eq!(read("\u{c}{\"a\":1}", false), Err(Miss::WrongParentType));
    for cut in [r#"{"a":"x","#, r#"{"a":"x"} tail"#, r#"{"a":"x""#, "[1, 2"] {
        assert_eq!(read(cut, false), Err(Miss::Malformed), "{cut}");
        assert_eq!(read(cut, true), Err(Miss::Malformed), "{cut}");
    }
    let stray = r#"{"a":"x",}"#;
    assert_eq!(read(stray, false), Ok("x".to_owned()), "{stray}");
    assert_eq!(read(stray, true), Err(Miss::Malformed), "{stray}");
    // A value with no `,`, `}` or `]` after it is unfinished to either cache.
    let unjoined = r#"{"a":"x" "b":1}"#;
    assert_eq!(read(unjoined, false), Err(Miss::Malformed), "{unjoined}");
    assert_eq!(read(unjoined, true), Err(Miss::Malformed), "{unjoined}");
}

/// The mount of a torn JSON layer, which is the layer's whole record, and a
/// torn first layer, read nothing either.
#[cfg(feature = "format-ndjson")]
#[test]
fn a_torn_json_layer_reads_nothing_at_its_mount_or_as_the_first_layer() {
    use crate::record::{Json, Kind, LayerCache, Miss, Record, Walk};

    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &stock()).unwrap();
    let at_mount = |doc: &str, checked: bool| {
        let record = serde_json::json!({ "doc": doc }).to_string();
        let cache = if checked {
            LayerCache::checked()
        } else {
            LayerCache::new()
        };
        let layered = layers.over(Json::new(record.as_bytes()), &cache);
        let at = layered.find(&["doc"])?;
        let read = (
            layered.kind(at)?,
            layered.text(at)?.into_owned(),
            layered.bytes(at)?.into_owned(),
            layered.mount_bytes(at)?.into_owned(),
        );
        Ok::<_, Miss>(read)
    };
    let ok = r#"{"a":"x","b":1}"#;
    let whole = (
        Kind::Map,
        ok.to_owned(),
        ok.as_bytes().to_vec(),
        ok.as_bytes().to_vec(),
    );
    assert_eq!(at_mount(ok, false), Ok(whole.clone()));
    assert_eq!(at_mount(ok, true), Ok(whole));
    for torn in [r#"{"a":"x","#, r#"{"a":"x"} tail"#] {
        assert_eq!(at_mount(torn, false), Err(Miss::Malformed), "{torn}");
        assert_eq!(at_mount(torn, true), Err(Miss::Malformed), "{torn}");
    }
    assert!(at_mount(r#"{"a":"x",}"#, false).is_ok());
    assert_eq!(at_mount(r#"{"a":"x",}"#, true), Err(Miss::Malformed));

    let first = |record: &str, checked: bool| {
        let cache = if checked {
            LayerCache::checked()
        } else {
            LayerCache::new()
        };
        layers.open(record.as_bytes(), &cache).map(|_| ())
    };
    assert_eq!(first(r#"{"doc":"x"}"#, false), Ok(()));
    assert_eq!(first(r#"{"doc":"x""#, false), Err(Miss::Malformed));
    assert_eq!(first(r#"{"doc":"x""#, true), Err(Miss::Malformed));
    assert_eq!(first(r#"{"doc":"x",}"#, false), Ok(()));
    assert_eq!(first(r#"{"doc":"x",}"#, true), Err(Miss::Malformed));
}

/// An empty cache that checks each JSON layer whole, or one that doesn't.
#[cfg(feature = "format-ndjson")]
fn cache_of<'a>(checked: bool) -> crate::record::LayerCache<'a> {
    if checked {
        crate::record::LayerCache::checked()
    } else {
        crate::record::LayerCache::new()
    }
}

/// A checked cache refuses a JSON layer a parser refuses, an out-of-range
/// number in a field's mount or a body, and the walk leaves it unwalked as a
/// lookup calls it `Malformed`. An unchecked cache walks it.
#[cfg(all(feature = "format-ndjson", feature = "format-syslog"))]
#[test]
fn a_layer_a_checked_cache_refuses_is_not_walked() {
    use std::borrow::Cow;

    use crate::record::{Miss, Record, Walk};

    let keys = |chain: &str, record: &str, checked: bool| {
        let layers = LayerPlan::from_chain(chain, &stock()).unwrap();
        let cache = cache_of(checked);
        let layered = layers.open(record.as_bytes(), &cache).unwrap();
        let mut keys = Vec::new();
        layered
            .walk(|node| keys.extend(node.key.map(Cow::into_owned)))
            .unwrap();
        keys
    };
    let field = r#"{"doc":"{\"n\":1e999,\"m\":2}"}"#;
    let body = r#"<34>1 2026-12-06T01:02:03Z h a p m - {"n":1e999,"m":2}"#;
    for (chain, record) in [
        (r#"ndjson > field("doc"):ndjson"#, field),
        ("syslog > ndjson", body),
    ] {
        let unchecked = keys(chain, record, false);
        assert!(unchecked.iter().any(|k| k == "n"), "{chain}: {unchecked:?}");
        let checked = keys(chain, record, true);
        assert!(
            !checked.iter().any(|k| k == "n" || k == "m"),
            "{chain}: {checked:?}"
        );
    }
    // The lookup into the same layer is `Malformed`.
    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &stock()).unwrap();
    let cache = cache_of(true);
    let layered = layers.open(field.as_bytes(), &cache).unwrap();
    assert_eq!(layered.find(&["doc", "m"]), Err(Miss::Malformed));
}

/// A first layer that is JSON is held to one rule whichever constructor takes
/// it: one cut short or with text after it reads nothing, and under a cache
/// that checks, so does one with a stray comma.
#[cfg(feature = "format-ndjson")]
#[test]
fn a_torn_first_layer_reads_nothing_through_open_or_over() {
    use std::borrow::Cow;

    use crate::record::{Json, Miss, Record, Walk};

    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &stock()).unwrap();
    let open = |record: &str, checked: bool| {
        let cache = cache_of(checked);
        let layered = layers.open(record.as_bytes(), &cache)?;
        let found = layered.find(&["id"]).and_then(|at| layered.text(at));
        found.map(Cow::into_owned)
    };
    let over = |record: &str, checked: bool| {
        let cache = cache_of(checked);
        let layered = layers.over(Json::new(record.as_bytes()), &cache);
        let found = layered.find(&["id"]).and_then(|at| layered.text(at));
        found.map(Cow::into_owned)
    };
    let walk = |record: &str, checked: bool| {
        let cache = cache_of(checked);
        layers
            .over(Json::new(record.as_bytes()), &cache)
            .walk(|_| {})
    };

    let ok = r#"{"id":"a","doc":"{}"}"#;
    for checked in [false, true] {
        assert_eq!(open(ok, checked), Ok("a".to_owned()));
        assert_eq!(over(ok, checked), Ok("a".to_owned()));
        assert_eq!(walk(ok, checked), Ok(()));
    }
    let form_feed = "\u{c}{\"id\":\"a\"";
    assert_eq!(open(form_feed, false), Err(Miss::Malformed));
    for torn in [
        r#"{"id":"a","#,
        r#"{"id":"a""#,
        r#"{"id":"a"} tail"#,
        "[1, 2",
        "[1] tail",
    ] {
        for checked in [false, true] {
            assert_eq!(open(torn, checked), Err(Miss::Malformed), "open {torn}");
            assert_eq!(over(torn, checked), Err(Miss::Malformed), "over {torn}");
            assert_eq!(walk(torn, checked), Err(Miss::Malformed), "walk {torn}");
        }
    }
    // Malformed, and still ends in a brace: only a checking cache sees it.
    let stray = r#"{"id":"a",}"#;
    assert_eq!(open(stray, false), Ok("a".to_owned()), "open {stray}");
    assert_eq!(over(stray, false), Ok("a".to_owned()), "over {stray}");
    assert_eq!(open(stray, true), Err(Miss::Malformed), "open {stray}");
    assert_eq!(over(stray, true), Err(Miss::Malformed), "over {stray}");
    assert_eq!(walk(stray, true), Err(Miss::Malformed), "walk {stray}");
    // A value with no `,`, `}` or `]` after it is unfinished to either cache.
    let unjoined = r#"{"id":"a" "doc":"{}"}"#;
    for checked in [false, true] {
        assert_eq!(
            open(unjoined, checked),
            Err(Miss::Malformed),
            "open {unjoined}"
        );
        assert_eq!(
            over(unjoined, checked),
            Err(Miss::Malformed),
            "over {unjoined}"
        );
    }
    assert_eq!(
        walk(unjoined, true),
        Err(Miss::Malformed),
        "walk {unjoined}"
    );
}

#[cfg(feature = "format-ndjson")]
#[test]
fn a_bom_first_record_reads_alike_through_open_and_over() {
    use crate::record::{Json, LayerCache, Record};
    let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):ndjson"#, &stock()).unwrap();
    let record = b"\xEF\xBB\xBF{\"a\":1}";
    let cache = LayerCache::new();
    let opened = layers
        .open(record, &cache)
        .and_then(|l| l.find(&["a"]).map(|_| ()));
    let held = LayerCache::new();
    let over = layers.over(Json::new(record), &held);
    assert_eq!(over.find(&["a"]).map(|_| ()), opened);
}

#[cfg(all(
    feature = "expr",
    feature = "xml",
    feature = "scrub",
    feature = "format-cef",
    feature = "format-syslog"
))]
mod by_hand {
    //! Each record read through its layers, against the same record with
    //! every layer parsed out by hand into one flat JSON record.

    use std::ops::Range;

    use serde_json::{Map, Value, json};

    use super::{by_hand_xml as xml, stock};
    use crate::expr::Program;
    use crate::format::{cef::Cef, syslog::Syslog};
    use crate::parse::{Fields, Hint, Parsed, Parser};
    use crate::path::keys;
    use crate::record::{LayerCache, LayerPlan};
    use crate::scrub::{RuleConfig, Scrubber};

    /// `bytes` parsed by `parser`, and the body it handed on.
    fn parsed<'a>(parser: &dyn Parser, bytes: &'a [u8]) -> (Fields<'a>, Option<Range<usize>>) {
        let mut fields = Fields::new();
        let body = match parser.parse(bytes, &mut fields) {
            Ok(Parsed::Body { span, .. }) => Some(span),
            _ => None,
        };
        (fields, body)
    }

    /// A parser's fields as JSON, nested by name, a whole number as a
    /// number, `skip` left out.
    fn fields(fields: &Fields<'_>, skip: &[&str]) -> Map<String, Value> {
        let mut out = Map::new();
        for (name, value) in fields.iter() {
            if skip.contains(&name) {
                continue;
            }
            let text = String::from_utf8(value.bytes.to_vec()).unwrap();
            let value = match value.hint {
                Hint::Int => serde_json::from_str(&text).unwrap(),
                _ => Value::String(text),
            };
            let path: Vec<String> = keys(name).map(std::borrow::Cow::into_owned).collect();
            let (last, parents) = path.split_last().unwrap();
            let mut at = &mut out;
            for key in parents {
                at = at
                    .entry(key.clone())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .unwrap();
            }
            at.insert(last.clone(), value);
        }
        out
    }

    /// The string at `key` of a JSON object.
    fn string<'v>(object: &'v Value, key: &str) -> &'v str {
        object[key].as_str().unwrap()
    }

    /// XML in a JSON field: the field's string read as a document.
    fn xml_in_json(record: &[u8]) -> Value {
        let mut flat: Value = serde_json::from_slice(record).unwrap();
        flat["doc"] = xml(string(&flat, "doc"));
        flat
    }

    fn json_in_xml(record: &[u8]) -> Value {
        let mut flat = xml(std::str::from_utf8(record).unwrap());
        let payload = string(&flat["Event"], "Payload").to_owned();
        flat["Event"]["Payload"] = serde_json::from_str(&payload).unwrap_or(Value::String(payload));
        flat
    }

    fn cef_in_json(record: &[u8]) -> Value {
        let mut flat: Value = serde_json::from_slice(record).unwrap();
        let ev = string(&flat, "ev").to_owned();
        let (cef, _) = parsed(&Cef::new(), ev.as_bytes());
        if !cef.is_empty() {
            flat["ev"] = Value::Object(fields(&cef, &[]));
        }
        flat
    }

    /// The syslog fields, the body's CEF fields under `cef`, its `msg` as
    /// JSON and that JSON's `x` as XML. `message`, the copy of the body the
    /// layers read, is left out.
    fn syslog_cef_json_xml(record: &[u8]) -> Value {
        let (syslog, body) = parsed(&Syslog::new(), record);
        let mut flat = fields(&syslog, &["message"]);
        let (cef, _) = parsed(&Cef::new(), &record[body.unwrap()]);
        let mut cef = Value::Object(fields(&cef, &[]));
        let mut msg: Value = serde_json::from_str(string(&cef, "msg")).unwrap();
        msg["x"] = xml(string(&msg, "x"));
        cef["msg"] = msg;
        flat.insert("cef".to_owned(), cef);
        Value::Object(flat)
    }

    /// The JSON whose `password` holds a document.
    fn xml_under_a_credential(record: &[u8]) -> Value {
        let mut flat: Value = serde_json::from_slice(record).unwrap();
        flat["password"] = xml(string(&flat, "password"));
        flat
    }

    type Flatten = fn(&[u8]) -> Value;

    /// Each combination: its chain, a record, the hand flattening, and the
    /// filters both must agree on.
    fn cases() -> Vec<(&'static str, String, Flatten, Vec<&'static str>)> {
        let doc = r#"<Event Kind="audit"><System><EventID>4624</EventID></System><Data><User>alice@example.com</User><password>hunter2</password><Note>a &amp; b</Note></Data></Event>"#;
        vec![
            (
                r#"ndjson > field("doc"):xml"#,
                json!({"host": "h1", "doc": doc, "n": 3}).to_string(),
                xml_in_json,
                vec![
                    r#"doc.Event.System.EventID == "4624""#,
                    r#"doc.Event.Data.User.endsWith("example.com")"#,
                    r#"doc.Event.Data.Note == "a & b""#,
                    "has(doc.Event.System)",
                    "has(doc.Event.Nope)",
                    r#"doc.Event.Nope == "x""#,
                    r#"doc.Event.System.EventID.x == "1""#,
                    r#"doc == "x""#,
                    r#"host == "h1" && n == 3"#,
                ],
            ),
            (
                r#"ndjson > field("doc"):xml"#,
                json!({"doc": "plain text, not a document"}).to_string(),
                |record| serde_json::from_slice(record).unwrap(),
                vec![
                    r#"doc == "plain text, not a document""#,
                    "has(doc.Event)",
                    r#"doc.Event == "x""#,
                ],
            ),
            (
                r#"xml > field("Event.Payload"):ndjson"#,
                r#"<Event><Host>h1</Host><Payload>{"user":"bob","n":3,"mail":"alice@example.com","password":"hunter2","note":"a &amp; b &lt; c"}</Payload></Event>"#.to_owned(),
                json_in_xml,
                vec![
                    "Event.Payload.n == 3",
                    "Event.Payload.n > 2",
                    r#"Event.Payload.user == "bob""#,
                    r#"Event.Payload.note == "a & b < c""#,
                    r#"Event.Host == "h1""#,
                    "has(Event.Payload.user)",
                    "has(Event.Payload.nope)",
                    r#"Event.Payload.user.x == "1""#,
                ],
            ),
            (
                r#"ndjson > field("ev"):cef"#,
                json!({
                    "ev": r"CEF:0|Acme|Gate|1.0|100|login ok|5|src=10.0.0.1 suser=alice@example.com msg=paid\=yes from bob@example.com act=allow",
                    "n": 1,
                })
                .to_string(),
                cef_in_json,
                vec![
                    r#"ev.name == "login ok""#,
                    r#"ev.src.startsWith("10.")"#,
                    r#"ev.msg == "paid=yes from bob@example.com""#,
                    r#"ev.severity == "5""#,
                    r#"ev.act in ["allow", "deny"]"#,
                    "has(ev.suser)",
                    "has(ev.nope)",
                    "n == 1",
                ],
            ),
            (
                r#"syslog > cef > field("msg"):ndjson > field("x"):xml"#,
                r#"<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login|5|src=10.0.0.1 msg={"x":"<Event><User>alice@example.com</User><Id>7</Id></Event>","n":2}"#.to_owned(),
                syslog_cef_json_xml,
                vec![
                    r#"hostname == "fw01""#,
                    "pri == 134",
                    r#"cef.name == "login""#,
                    "cef.msg.n == 2",
                    r#"cef.msg.x.Event.Id == "7""#,
                    r#"cef.msg.x.Event.User.endsWith("example.com")"#,
                    "has(cef.msg.x.Event)",
                    r#"cef.nope == "x""#,
                    r#"cef.msg.x.Event.Id.deeper == "x""#,
                ],
            ),
            (
                r#"ndjson > field("password"):xml"#,
                json!({"password": "<a><b>x</b></a>", "n": 1}).to_string(),
                xml_under_a_credential,
                vec![r#"password.a.b == "x""#, "has(password.a)"],
            ),
        ]
    }

    #[test]
    fn a_layered_record_filters_and_scrubs_as_its_layers_parsed_out_by_hand() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut masked = 0;
        for (chain, record, flatten, filters) in cases() {
            let layers = LayerPlan::from_chain(chain, &parsers).unwrap();
            let flat = flatten(record.as_bytes()).to_string();
            for text in filters {
                let program = Program::compile(text).unwrap();
                let cache = LayerCache::new();
                let layered = layers.open(record.as_bytes(), &cache).unwrap();
                assert_eq!(
                    program.eval_record(layered),
                    program.eval(flat.as_bytes()),
                    "{chain}: {text}"
                );
            }

            let scrubbed = s
                .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| record.clone().into_bytes());
            let by_hand = s
                .scrub_json_with(flat.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| flat.clone().into_bytes());
            masked += usize::from(by_hand != flat.as_bytes());
            let by_hand: Value = serde_json::from_slice(&by_hand).unwrap();
            assert_eq!(flatten(&scrubbed), by_hand, "{chain}: {record}");
        }
        assert_eq!(masked, 5, "every case but the plain text masks something");
    }

    /// The write-back through a parser layer: a value the parser decoded,
    /// found again by its escaped form, and the record read back at every
    /// layer.
    #[test]
    fn a_scrubbed_layer_is_written_in_its_own_escaping() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let layers = LayerPlan::from_chain(r#"ndjson > field("ev"):cef"#, &parsers).unwrap();
        let record = json!({
            "ev": r"CEF:0|Acme|Gate|1.0|100|pipe\|name|5|msg=a\=b to alice@example.com x=1",
        })
        .to_string();
        let out = s
            .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
            .unwrap();
        let out: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            string(&out, "ev"),
            r"CEF:0|Acme|Gate|1.0|100|pipe\|name|5|msg=a\=b to [EMAIL_REDACTED] x=1"
        );
    }

    /// A syslog header field whose grammar can't hold a token's brackets
    /// takes the token without them, and every other value keeps its token.
    #[test]
    fn a_header_field_takes_the_token_form_it_can_hold() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let layers = LayerPlan::from_chain("syslog > cef", &parsers).unwrap();
        let cef = "CEF:0|v|p|1|id|n|5|suser=alice@example.com x=1";
        let masked = "CEF:0|v|p|1|id|n|5|suser=[EMAIL_REDACTED] x=1";
        // The record, and what it scrubs to.
        let cases: &[(String, String)] = &[
            (
                format!("<134>Jan 15 09:00:01 bob@example.com app: {cef}"),
                format!("<134>Jan 15 09:00:01 EMAIL_REDACTED app: {masked}"),
            ),
            (
                format!("<134>Jan 15 09:00:01 host bob@example.com: {cef}"),
                format!("<134>Jan 15 09:00:01 host EMAIL_REDACTED: {masked}"),
            ),
            (
                format!("<134>Jan 15 09:00:01 bob@example.com carol@example.com: {cef}"),
                format!("<134>Jan 15 09:00:01 EMAIL_REDACTED EMAIL_REDACTED: {masked}"),
            ),
            (
                format!("<165>1 2026-01-15T09:00:01Z bob@example.com app - - - {cef}"),
                format!("<165>1 2026-01-15T09:00:01Z [EMAIL_REDACTED] app - - - {masked}"),
            ),
            (
                format!("<134>Jan 15 09:00:01 host app: {cef}"),
                format!("<134>Jan 15 09:00:01 host app: {masked}"),
            ),
        ];
        for (record, want) in cases {
            let out = s
                .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| panic!("{record}: nothing changed"));
            assert_eq!(String::from_utf8(out).unwrap(), *want, "{record}");
        }
    }

    /// Many values beside a header field that can't hold brackets write back
    /// in time that grows with the record, not with its square.
    #[test]
    fn many_edits_beside_a_bracketless_field_write_back_in_linear_time() {
        use std::time::{Duration, Instant};
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let layers = LayerPlan::from_chain("syslog > cef", &parsers).unwrap();
        let record = |n: usize| {
            let ext: Vec<String> = (0..n).map(|i| format!("cs{i}=a{i}@example.com")).collect();
            let cef = format!("CEF:0|v|p|1|id|n|5|{}", ext.join(" "));
            format!("<134>Jan 15 09:00:01 bob@example.com app: {cef}")
        };
        let mut best = |text: &str| {
            (0..5)
                .map(|_| {
                    let started = Instant::now();
                    let out =
                        s.scrub_layered_with(&layers, text.as_bytes(), &mut scratch, &mut report);
                    let head = b"<134>Jan 15 09:00:01 EMAIL_REDACTED app: ";
                    assert!(out.is_some_and(|o| o.starts_with(head)));
                    started.elapsed()
                })
                .min()
                .unwrap_or(Duration::ZERO)
        };
        let (fast, slow) = (best(&record(64)), best(&record(64 * 32)));
        // The short record takes about 400 us, so the floor only absorbs clock noise and a
        // write-back that grew with the square of the edits, 1024 times the short, still fails.
        assert!(
            slow < fast.max(Duration::from_micros(100)) * 256,
            "32x the edits took {slow:?} against {fast:?}"
        );
    }
}

#[cfg(all(
    feature = "scrub",
    feature = "format-ndjson",
    feature = "format-gelf",
    feature = "format-kv",
    feature = "format-csv",
    feature = "format-leef",
    feature = "format-cef",
    feature = "format-syslog"
))]
mod escapes {
    //! A value written into each parser's layer in that format's escaping,
    //! the record read back through its layers after.

    use std::sync::Arc;

    use serde_json::json;

    use super::stock;
    use crate::Value;
    use crate::format::csv::{Csv, CsvConfig};
    use crate::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, Tier};
    use crate::record::{LayerCache, LayerPlan, Miss, Record};
    use crate::strmatch::Signature;

    /// `value` written at `path` of `record`, read through `chain`: the
    /// record after, or why it was refused.
    fn write(chain: &str, record: &str, path: &[&str], value: &str) -> Result<Vec<u8>, Miss> {
        let mut parsers = stock();
        let csv = Csv::from_config(&CsvConfig {
            header: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            ..CsvConfig::default()
        })
        .unwrap();
        parsers.register(Arc::new(csv)).unwrap();
        let layers = LayerPlan::from_chain(chain, &parsers).unwrap();
        let cache = LayerCache::new();
        let layered = layers.open(record.as_bytes(), &cache)?;
        let at = layered.find(path)?;
        let mut out = b"kept".to_vec();
        let written = layered.splice(&[(at, value)], &mut out);
        if written.is_err() {
            assert_eq!(
                out, b"kept",
                "{chain}: a refused write leaves out as it was"
            );
        }
        written.map(|()| out.split_off(4))
    }

    /// Reads `{"x":"a","y":"b"}` as the JSON field `doc` and its `b` again as `alias`.
    struct Alias(Signature);

    impl Parser for Alias {
        fn name(&self) -> &'static str {
            "alias"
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
            out.field("doc", FieldValue::borrowed(input, Hint::Json));
            let b = input.len() - 3..input.len() - 2;
            out.field("alias", FieldValue::borrowed(&input[b], Hint::Text));
            Ok(Parsed::Done)
        }
    }

    /// A field lent bytes from inside a JSON field is written beside an edit of that field.
    #[test]
    fn a_field_inside_an_edited_json_field_is_written_too() {
        let mut parsers = stock();
        let signature = Signature::builder().anchored(["{"]).build().unwrap();
        parsers.register(Arc::new(Alias(signature))).unwrap();
        let layers = LayerPlan::from_chain("alias", &parsers).unwrap();
        let cache = LayerCache::new();
        let layered = layers.open(br#"{"x":"a","y":"b"}"#, &cache).unwrap();
        for (first, alias, want) in [
            ("z", "b", Some(r#"{"x":"z","y":"b"}"#)),
            ("long \"z\"", "b", Some(r#"{"x":"long \"z\"","y":"b"}"#)),
            // The field as edited holds `b` there, so the two edits disagree.
            ("z", "c", None),
        ] {
            let edits = [
                (layered.find(&["doc", "x"]).unwrap(), first),
                (layered.find(&["alias"]).unwrap(), alias),
            ];
            let mut out = Vec::new();
            let wrote = layered.splice(&edits, &mut out);
            assert_eq!(wrote.is_ok(), want.is_some(), "{first} {alias}: {wrote:?}");
            assert_eq!(String::from_utf8(out).unwrap(), want.unwrap_or_default());
        }
    }

    /// An edit that another would undo is refused, and a layer read from JSON
    /// a field holds goes back as that JSON.
    #[test]
    fn a_write_back_keeps_every_edit_or_refuses_them() {
        use crate::record::Walk;
        // Chain, record, the text of each value edited, and the record after.
        type Case<'c> = (&'c str, &'c str, &'c [&'c str], Option<&'c str>);

        let mut parsers = stock();
        let signature = Signature::builder().anchored(["{"]).build().unwrap();
        parsers.register(Arc::new(Alias(signature))).unwrap();
        let deep = r#"ndjson > field("d"):ndjson > field("in"):ndjson"#;
        let two = r#"{"d":"{\"in\":\"{\\\"x\\\":1}\",\"y\":\"q\"}"}"#;
        let member = r#"alias > field("doc.x"):ndjson"#;
        let list = r#"kv > field("x"):ndjson"#;
        let cases: &[Case<'_>] = &[
            (
                deep,
                two,
                &["q"],
                Some(r#"{"d":"{\"in\":\"{\\\"x\\\":1}\",\"y\":\"M\"}"}"#),
            ),
            (deep, two, &["whole"], Some(r#"{"d":"M"}"#)),
            (deep, two, &["whole", "q"], None),
            (deep, two, &["1", "whole"], None),
            (deep, two, &["whole", "whole"], None),
            (
                member,
                r#"{"x":{"k":"a"},"y":"b"}"#,
                &["a"],
                Some(r#"{"x":{"k":"M"},"y":"b"}"#),
            ),
            (
                member,
                r#"{"x":"{\"k\":\"a\"}","y":"b"}"#,
                &["a"],
                Some(r#"{"x":"{\"k\":\"M\"}","y":"b"}"#),
            ),
            (list, "x=a x=b", &["whole"], Some("x=M x=M")),
            // The second of two values that are written alike is the one replaced.
            (
                "kv",
                r#"a="x\"y" b="x\"y""#,
                &["x\"y"],
                Some(r#"a="x\"y" b=M"#),
            ),
            // The list's JSON is no value of the record, so no edit in it lands.
            (list, "x=a x=b", &["a"], None),
        ];
        for (chain, record, values, want) in cases {
            let layers = LayerPlan::from_chain(chain, &parsers).unwrap();
            let cache = LayerCache::new();
            let layered = layers.open(record.as_bytes(), &cache).unwrap();
            let mut nodes = Vec::new();
            layered
                .walk(|n| {
                    let first = nodes.is_empty();
                    let text = layered.text(n.at).unwrap_or_default().into_owned();
                    nodes.push((if first { "whole".to_owned() } else { text }, n.at));
                })
                .unwrap();
            let edits: Vec<_> = values
                .iter()
                .map(|v| (nodes.iter().rfind(|(text, _)| text == v).unwrap().1, "M"))
                .collect();
            let mut out = Vec::new();
            let wrote = layered.splice(&edits, &mut out);
            assert_eq!(wrote.is_ok(), want.is_some(), "{chain} {values:?}");
            assert_eq!(String::from_utf8(out).unwrap(), want.unwrap_or_default());
        }

        // A layer of another record names nothing in one where it didn't open.
        let layers = LayerPlan::from_chain(deep, &parsers).unwrap();
        let caches = [LayerCache::new(), LayerCache::new()];
        let opened = layers.open(two.as_bytes(), &caches[0]).unwrap();
        let closed = layers.open(br#"{"d":"text"}"#, &caches[1]).unwrap();
        let foreign = opened.find(&["d"]).unwrap();
        assert!(closed.splice(&[(foreign, "M")], &mut Vec::new()).is_err());
    }

    /// The string at `path` of `record`, read through `chain`.
    fn read(chain: &str, record: &[u8], path: &[&str]) -> String {
        let mut parsers = stock();
        let csv = Csv::from_config(&CsvConfig {
            header: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            ..CsvConfig::default()
        })
        .unwrap();
        parsers.register(Arc::new(csv)).unwrap();
        let layers = LayerPlan::from_chain(chain, &parsers).unwrap();
        let cache = LayerCache::new();
        let layered = layers.open(record, &cache).unwrap();
        let value = layered.find(path).and_then(|at| layered.value(at));
        match value {
            Ok(Value::Str(text)) => text.into_owned(),
            other => panic!("{chain} {path:?}: {other:?}"),
        }
    }

    /// Columns that hold the same escaped text are told apart, so the one named changes.
    #[test]
    fn a_csv_column_is_written_where_it_was_read() {
        let row = r#""a""b","a""b","a""b""#;
        for (column, want) in [
            ("a", r#"z,"a""b","a""b""#),
            ("b", r#""a""b",z,"a""b""#),
            ("c", r#""a""b","a""b",z"#),
        ] {
            let out = write("csv", row, &[column], "z").unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), want, "{column}");
        }
    }

    #[test]
    fn a_mask_holding_each_formats_specials_reads_back_through_its_layer() {
        let kv = r#"ndjson > field("ev"):kv"#;
        let csv = r#"ndjson > field("ev"):csv"#;
        let leef = r#"ndjson > field("ev"):leef"#;
        let cef = r#"ndjson > field("ev"):cef"#;
        let syslog = r#"ndjson > field("ev"):syslog"#;
        let gelf = r#"ndjson > field("ev"):gelf"#;
        let sd = ["ev", "structured_data", "x@1", "b"];
        let v1 = "LEEF:1.0|V|P|1|E|a=1\tb=old\tc=2";
        let v2 = "LEEF:2.0|V|P|1|E|^|a=1^b=old^c=2";
        let gelf_ev =
            r#"{"version":"1.1","host":"h","short_message":"hi","_a":"1","_b":"o\"ld","_c":"2"}"#;
        let bsd = "<134>Jan 15 09:00:01 host app: msg";
        // Chain, inner record, path to write, the value, and whether the
        // format can hold it there.
        let cases: &[(&str, &str, &[&str], &str, bool)] = &[
            (
                kv,
                "a=1 b=old c=2",
                &["ev", "b"],
                r#"[a b] "q" \ x=y"#,
                true,
            ),
            (kv, r#"a=1 b="o l\"d" c=2"#, &["ev", "b"], "x y", true),
            (kv, r#"a=1 b="old" c=2"#, &["ev", "b"], "plain", true),
            (csv, "1,old,2", &["ev", "b"], "a, \"b\"\r\nc", true),
            (csv, r#"1,"o,""ld",2"#, &["ev", "b"], "x", true),
            (leef, v1, &["ev", "b"], "x=y|z ^", true),
            (leef, v1, &["ev", "vendor"], r"a\|b", true),
            (leef, v1, &["ev", "b"], "tab\there", false),
            (leef, v1, &["ev", "vendor"], "a|b", false),
            (leef, v2, &["ev", "b"], "x=y|z\tw", true),
            (leef, v2, &["ev", "b"], "x^y", false),
            (
                cef,
                "CEF:0|v|p|1|id|n|5|a=1 b=old c=2",
                &["ev", "b"],
                "x=y \\ z\nw",
                true,
            ),
            (
                cef,
                r"CEF:0|v|p|1|id|n\|1|5|a=1",
                &["ev", "name"],
                r"a|b\c",
                true,
            ),
            (
                cef,
                "CEF:0|v|p|1|id|n|5|a=1 b=old c=2",
                &["ev", "b"],
                "ends ",
                true,
            ),
            (
                cef,
                "CEF:0|v|p|1|id|n|5|b=old",
                &["ev", "b"],
                "ends ",
                false,
            ),
            (
                syslog,
                r#"<165>1 - host app - - [x@1 a="1" b="o\"ld" c="2"] msg"#,
                &sd,
                r#"q"b\s]x"#,
                true,
            ),
            (syslog, bsd, &["ev", "hostname"], "x_y", true),
            (syslog, bsd, &["ev", "hostname"], "[x]", false),
            (syslog, bsd, &["ev", "appname"], "[x]", false),
            (gelf, gelf_ev, &["ev", "b"], "say \"hi\"\n\\", true),
        ];
        for &(chain, inner, path, value, holds) in cases {
            let record = json!({"ev": inner, "n": 1}).to_string();
            let written = write(chain, &record, path, value);
            if !holds {
                assert_eq!(written, Err(Miss::Malformed), "{chain} {inner}: {value:?}");
                continue;
            }
            let out = written.unwrap_or_else(|e| panic!("{chain} {inner}: {value:?}: {e:?}"));
            assert_eq!(read(chain, &out, path), value, "{chain} {inner}");
            let mut before = path.to_vec();
            let mut after = path.to_vec();
            *before.last_mut().unwrap() = "a";
            *after.last_mut().unwrap() = "c";
            if path.last() == Some(&"b") {
                assert_eq!(read(chain, &out, &before), "1", "{chain} {inner}");
                assert_eq!(read(chain, &out, &after), "2", "{chain} {inner}");
            }
            let outer: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(outer["n"], 1, "{chain} {inner}");
        }
    }
}

#[cfg(all(feature = "expr", feature = "xml"))]
mod opens {
    use std::borrow::Cow;

    use serde_json::json;

    use super::stock;
    use crate::Value;
    use crate::expr::{Outcome, Program};
    use crate::record::{Json, Kind, LayerCache, LayerPlan, Miss, Record};

    #[test]
    fn two_paths_into_one_layer_open_it_once() {
        let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &stock()).unwrap();
        let doc = r#"<Event Kind="a"><ID>7</ID><User>bob</User></Event>"#;
        let record = json!({"doc": doc, "n": 1}).to_string();
        let record = record.as_bytes();

        let cache = LayerCache::new();
        let layered = layers.over(Json::new(record), &cache);
        let id = layered.find(&["doc", "Event", "ID"]).unwrap();
        let user = layered.find(&["doc", "Event", "User"]).unwrap();
        assert_eq!(layered.value(id), Ok(Value::from("7")));
        assert_eq!(layered.value(user), Ok(Value::from("bob")));
        let event = layered.find(&["doc", "Event"]).unwrap();
        assert_eq!(
            layered
                .find_below(event, &["User"])
                .map(|at| layered.value(at)),
            Ok(Ok(Value::from("bob")))
        );
        assert_eq!(cache.opened(), 1);

        // A document JSON had to unescape is decoded once into the cache, and
        // one with no escape is borrowed from the record.
        let inside =
            |record: &[u8], text: Cow<'_, str>| record.as_ptr_range().contains(&text.as_ptr());
        let root = layered.find(&["doc"]).unwrap();
        assert_eq!(layered.kind(root), Ok(Kind::Map));
        assert!(!inside(record, layered.text(root).unwrap()));
        let plain = br#"{"doc":"<Event><ID>7</ID></Event>"}"#;
        let cache = LayerCache::new();
        let layered = layers.over(Json::new(plain), &cache);
        let root = layered.find(&["doc"]).unwrap();
        assert!(inside(plain, layered.text(root).unwrap()));

        let both = Program::compile(r#"doc.Event.ID == "7" && doc.Event.User == "bob""#).unwrap();
        let away = Program::compile("n == 1").unwrap();
        for (program, opened) in [(&both, 1), (&away, 0)] {
            let cache = LayerCache::new();
            let layered = layers.over(Json::new(record), &cache);
            assert_eq!(program.eval_record(layered), Outcome::True);
            assert_eq!(cache.opened(), opened);
        }

        // A list of formats takes the first that reads the value.
        let either =
            LayerPlan::from_chain(r#"ndjson > field("doc"):(ndjson, xml)"#, &stock()).unwrap();
        for (doc, path) in [
            (r#"{"doc":"<a><b>x</b></a>"}"#, ["doc", "a", "b"]),
            (r#"{"doc":"{\"a\":{\"b\":\"x\"}}"}"#, ["doc", "a", "b"]),
        ] {
            let cache = LayerCache::new();
            let layered = either.over(Json::new(doc.as_bytes()), &cache);
            let read = layered.find(&path).and_then(|at| layered.value(at));
            assert_eq!(read, Ok(Value::from("x")), "{doc}");
            // A layer's whole record is a map with no value, whichever format
            // opened it: its type is read with `kind`.
            let root = layered.find(&["doc"]).unwrap();
            assert_eq!(layered.kind(root), Ok(Kind::Map), "{doc}");
            assert_eq!(layered.value(root), Err(Miss::Refused), "{doc}");
            assert_eq!(layered.value_exact(root), Err(Miss::Refused), "{doc}");
        }

        // A broken document opens, and a read into it says so.
        let broken = br#"{"doc":"<a><b></a>"}"#;
        let cache = LayerCache::new();
        let layered = layers.over(Json::new(broken), &cache);
        let read = layered
            .find(&["doc", "a", "b"])
            .and_then(|at| layered.value(at));
        assert_eq!(read, Err(Miss::Malformed));
        assert_eq!(cache.opened(), 1);
    }
}

/// A layer's whole record read inside a value expression, lowered and on
/// cel's fallback: a JSON layer is its object, and any other layer is
/// `Malformed` as a value, with the keys its format reads for `size()` and `in`.
#[cfg(all(
    feature = "expr-cel",
    feature = "xml",
    feature = "format-ndjson",
    feature = "format-kv",
    feature = "format-cef"
))]
mod layer_roots {
    use serde_json::json;

    use super::stock;
    use crate::Value;
    use crate::expr::{Engine, EvalError, Fallback, Options, Outcome, Program, ValueProgram};
    use crate::record::{Json, LayerCache, LayerPlan};
    use crate::shared_tests::corpus;

    /// A result with a container read as JSON, so one object in two forms
    /// compares equal.
    type Read = Result<serde_json::Value, EvalError>;

    /// `text` read with the first of two equal keys kept, as a record lookup
    /// takes. `serde_json` alone keeps the last.
    fn first_wins(text: &str) -> serde_json::Value {
        use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
        use serde_json::Value as J;

        struct First(J);
        struct Read;
        impl<'de> Deserialize<'de> for First {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_any(Read)
            }
        }
        impl<'de> Visitor<'de> for Read {
            type Value = First;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<First, E> {
                Ok(First(J::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<First, E> {
                Ok(First(J::from(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<First, E> {
                Ok(First(J::from(v)))
            }
            fn visit_f64<E>(self, v: f64) -> Result<First, E> {
                Ok(First(J::from(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<First, E> {
                Ok(First(J::from(v)))
            }
            fn visit_unit<E>(self) -> Result<First, E> {
                Ok(First(J::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<First, A::Error> {
                let mut items = Vec::new();
                while let Some(First(v)) = seq.next_element()? {
                    items.push(v);
                }
                Ok(First(J::Array(items)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<First, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some((k, First(v))) = map.next_entry::<String, First>()? {
                    object.entry(k).or_insert(v);
                }
                Ok(First(J::Object(object)))
            }
        }
        serde_json::from_str::<First>(text).unwrap().0
    }

    /// Each text lowered, and the same text on cel's fallback: `.doc` is the
    /// absolute name the lowering refuses.
    fn programs() -> Vec<(ValueProgram, ValueProgram)> {
        let cel = Options::default().with_fallback(Fallback::Cel);
        [
            ("doc", ".doc"),
            (r#"x == 1 ? doc : "n""#, r#"x == 1 ? .doc : "n""#),
            (
                r#"size(doc) >= 0 ? "y" : "n""#,
                r#"size(.doc) >= 0 ? "y" : "n""#,
            ),
        ]
        .into_iter()
        .map(|(lowered, forced)| {
            let lowered = ValueProgram::compile(lowered).unwrap();
            let forced = ValueProgram::compile_with(forced, &cel).unwrap();
            assert_eq!(
                (lowered.engine(), forced.engine()),
                (Engine::Lowered, Engine::Cel)
            );
            (lowered, forced)
        })
        .collect()
    }

    /// What each of [`programs`] reads with `doc` mounted by `chain`, on
    /// each engine.
    fn reads(programs: &[(ValueProgram, ValueProgram)], chain: &str, doc: &str) -> Vec<[Read; 2]> {
        let layers = LayerPlan::from_chain(chain, &stock()).unwrap();
        let record = json!({"doc": doc, "x": 1}).to_string();
        let read = |p: &ValueProgram| -> Read {
            let cache = LayerCache::new();
            let got = p.eval_record(layers.over(Json::new(record.as_bytes()), &cache))?;
            Ok(match got {
                Value::List(text) | Value::Map(text) => first_wins(&text),
                Value::Str(s) => json!(s),
                Value::Int(n) => json!(n),
                Value::UInt(n) => json!(n),
                other => json!(format!("{other:?}")),
            })
        };
        programs.iter().map(|(l, c)| [read(l), read(c)]).collect()
    }

    #[test]
    fn a_layer_root_reads_alike_on_both_engines() {
        let programs = programs();
        let malformed = || [Err(EvalError::Malformed), Err(EvalError::Malformed)];
        let both = |v: serde_json::Value| [Ok(v.clone()), Ok(v)];
        let ndjson = r#"ndjson > field("doc"):ndjson"#;
        // What `doc` reads, `None` for `Malformed`: a JSON layer is its
        // object or list, and a value the format doesn't open is the string it is.
        let rows = [
            (
                ndjson,
                r#"{"a":1,"b":[1,2]}"#,
                Some(json!({"a": 1, "b": [1, 2]})),
            ),
            // A repeated key's object compares with its first value kept.
            (
                ndjson,
                r#"{"a":1,"a":2,"b":{"c":3,"c":4}}"#,
                Some(json!({"a": 1, "b": {"c": 3}})),
            ),
            (ndjson, "5", Some(json!("5"))),
            (ndjson, "[1,2]", Some(json!([1, 2]))),
            (r#"ndjson > field("doc"):xml"#, "<a><b>x</b></a>", None),
            (r#"ndjson > field("doc"):kv"#, "a=1 b=2", None),
            (r#"ndjson > field("doc"):kv"#, "{a=1}", None),
        ];
        // A repeated key is outside what a record defines, and a lookup
        // takes the first, on both engines and one object down.
        let cel = Options::default().with_fallback(Fallback::Cel);
        for (lowered, forced, first) in [("doc.a", ".doc.a", 1), ("doc.b.c", ".doc.b.c", 3)] {
            let pair = (
                ValueProgram::compile(lowered).unwrap(),
                ValueProgram::compile_with(forced, &cel).unwrap(),
            );
            let got = reads(&[pair], ndjson, r#"{"a":1,"a":2,"b":{"c":3,"c":4}}"#);
            assert_eq!(got, vec![both(json!(first))], "{lowered}");
        }
        for (chain, doc, read) in rows {
            // A layer's whole record has no value in a format that isn't JSON,
            // but it has keys to count.
            let want = read.map_or_else(
                || vec![malformed(), malformed(), both(json!("y"))],
                |v| vec![both(v.clone()), both(v), both(json!("y"))],
            );
            assert_eq!(reads(&programs, chain, doc), want, "{chain}: {doc}");
        }

        // Real JSON records mounted whole, and real Windows events and CEF
        // records: the engines agree, and a JSON layer is its own text.
        let mut ran = [0_usize; 3];
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let Ok(doc) = std::str::from_utf8(r.bytes) else {
                return;
            };
            let Ok(serde_json::Value::Object(_)) = serde_json::from_str(doc) else {
                return;
            };
            let object = first_wins(doc);
            let got = reads(&programs, ndjson, doc);
            if let Ok(lowered) = &got[0][0] {
                assert_eq!(*lowered, object, "{doc}");
            }
            for [lowered, cel] in &got {
                if cel.is_ok() {
                    assert_eq!(lowered, cel, "{doc}");
                }
            }
            ran[0] += 1;
        });
        for (tags, chain, k) in [
            (&["xml-lines"][..], r#"ndjson > field("doc"):xml"#, 1),
            (&["syslog", "cef"][..], r#"ndjson > field("doc"):cef"#, 2),
        ] {
            corpus::for_each_record_of(tags, |r| {
                let Ok(doc) = std::str::from_utf8(r.bytes) else {
                    return;
                };
                let got = reads(&programs, chain, doc);
                // A record the format doesn't open is the string it is.
                if got[0][0] == Ok(json!(doc)) {
                    return;
                }
                assert_eq!(got[..2], [malformed(), malformed()], "{chain}: {doc}");
                assert_eq!(got[2], both(json!("y")), "{chain}: {doc}");
                ran[k] += 1;
            });
        }
        assert!(ran.iter().all(|&n| n > 40), "{ran:?}");
    }

    /// A predicate on a mounted root, the text lowered and the same text
    /// with `.doc` on cel's fallback, over a mounted XML or kv document.
    #[test]
    fn a_predicate_on_a_mounted_root_answers_alike_on_both_engines() {
        let cel = Options::default().with_fallback(Fallback::Cel);
        let texts = [
            "doc != null",
            "doc == null",
            r#"doc == "x""#,
            r#"doc != "x""#,
            r#"doc == "a=1""#,
            "doc == 123",
            "size(doc) > 0",
            "size(doc) == 0",
            "int(doc) == 1",
            r#"doc in ["x", "y"]"#,
            "has(doc.k)",
            "has(doc.a)",
            "doc.k == 1",
            "doc.a.b == 1",
        ];
        let programs: Vec<(Program, Program)> = texts
            .iter()
            .map(|text| {
                let forced = text.replace("doc", ".doc");
                let pair = (
                    Program::compile(text).unwrap_or_else(|e| panic!("{text}: {e}")),
                    Program::compile_with(&forced, &cel)
                        .unwrap_or_else(|e| panic!("{forced}: {e}")),
                );
                assert_eq!(
                    (pair.0.engine(), pair.1.engine()),
                    (Engine::Lowered, Engine::Cel)
                );
                pair
            })
            .collect();
        let mut records = vec![
            (r#"ndjson > field("doc"):xml"#, "<a><b>x</b></a>".to_owned()),
            (r#"ndjson > field("doc"):kv"#, "k=1 b=2".to_owned()),
            // Roots whose text is itself a JSON scalar, where a format opens one.
            (r#"ndjson > field("doc"):kv"#, r#""a=1""#.to_owned()),
            (r#"ndjson > field("doc"):kv"#, "123".to_owned()),
            (r#"ndjson > field("doc"):xml"#, "123".to_owned()),
        ];
        corpus::for_each_record_of(&["xml-lines"], |r| {
            if let Ok(doc) = std::str::from_utf8(r.bytes) {
                records.push((r#"ndjson > field("doc"):xml"#, doc.to_owned()));
            }
        });
        let corpus_rows = records.len() - 5;
        assert!(corpus_rows > 40, "{corpus_rows} corpus records");
        let mut differ = Vec::new();
        for (chain, doc) in &records {
            let layers = LayerPlan::from_chain(chain, &stock()).unwrap();
            let record = json!({"doc": doc}).to_string();
            for ((lowered, forced), text) in programs.iter().zip(texts) {
                let read = |p: &Program| {
                    let cache = LayerCache::new();
                    p.eval_record(layers.over(Json::new(record.as_bytes()), &cache))
                };
                let (want, got) = (read(lowered), read(forced));
                if want != got {
                    differ.push(format!(
                        "{chain}: {text} on {doc}: lowered {want:?}, cel {got:?}"
                    ));
                }
            }
        }
        differ.dedup_by_key(|row| row.split(" on ").next().map(str::to_owned));
        assert!(
            differ.is_empty(),
            "{}",
            differ
                .iter()
                .take(30)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// What `program` makes of the record `doc` mounted by `chain` holds.
    fn outcome(program: &Program, chain: &str, doc: &str) -> Outcome {
        let layers = LayerPlan::from_chain(chain, &stock()).unwrap();
        let record = json!({"doc": doc}).to_string();
        let cache = LayerCache::new();
        program.eval_record(layers.over(Json::new(record.as_bytes()), &cache))
    }

    const fn verdict(held: bool) -> Outcome {
        if held { Outcome::True } else { Outcome::False }
    }

    /// `size(doc) == n`, lowered and on cel's fallback, which reads `.doc`.
    fn sized(n: usize) -> [Program; 2] {
        let cel = Options::default().with_fallback(Fallback::Cel);
        let pair = [
            Program::compile(&format!("size(doc) == {n}")).unwrap(),
            Program::compile_with(&format!("size(.doc) == {n}"), &cel).unwrap(),
        ];
        assert_eq!(
            pair.each_ref().map(Program::engine),
            [Engine::Lowered, Engine::Cel]
        );
        pair
    }

    /// `"key" in doc`, which only the fallback runs.
    fn holds(key: &str) -> Program {
        let cel = Options::default().with_fallback(Fallback::Cel);
        let program = Program::compile_with(&format!(r#""{key}" in doc"#), &cel).unwrap();
        assert_eq!(program.engine(), Engine::Cel);
        program
    }

    /// `size(doc)` and `"k" in doc` of a mounted XML or kv root read as the
    /// same data mounted as JSON reads them, on both engines.
    #[test]
    fn a_mounted_root_counts_and_holds_its_keys_as_json_does() {
        let json = r#"ndjson > field("doc"):ndjson"#;
        let xml = r#"ndjson > field("doc"):xml"#;
        let kv = r#"ndjson > field("doc"):kv"#;
        // A document, and its data as JSON.
        let rows = [
            (kv, "k=1 b=2", r#"{"k":1,"b":2}"#),
            // A dotted key is the key as written.
            (kv, "a.b=1 a.c=2 d=3", r#"{"a.b":1,"a.c":2,"d":3}"#),
            (kv, "k=1 k=2", r#"{"k":[1,2]}"#),
            (xml, "<a><b>x</b></a>", r#"{"a":{"b":"x"}}"#),
            (xml, "<a/>", r#"{"a":""}"#),
            (
                xml,
                r#"<?xml version="1.0"?><!-- n --><x:a xmlns:x="u"><b>x</b></x:a>"#,
                r#"{"a":{"b":"x"}}"#,
            ),
        ];
        for (chain, doc, as_json) in rows {
            let keys: Vec<String> =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(as_json)
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect();
            for n in 0..=3 {
                let want = verdict(n == keys.len());
                for program in sized(n) {
                    for (chain, doc) in [(chain, doc), (json, as_json)] {
                        assert_eq!(outcome(&program, chain, doc), want, "{program}: {doc}");
                    }
                }
            }
            // A key below the root is no member of it.
            for key in keys.iter().map(String::as_str).chain(["zz", "b"]) {
                let want = verdict(keys.iter().any(|k| k == key));
                let program = holds(key);
                for (chain, doc) in [(chain, doc), (json, as_json)] {
                    assert_eq!(outcome(&program, chain, doc), want, "{program}: {doc}");
                }
            }
        }
    }

    /// The first key of a field name, as a name with no quoting spells it.
    fn first_key(name: &str) -> Option<&str> {
        (!name.contains(['[', '"'])).then(|| name.split('.').next().unwrap_or(name))
    }

    /// The name of the root element of `doc`, past its declaration, comments
    /// and doctype, without its namespace prefix.
    fn xml_root(doc: &str) -> Option<&str> {
        let mut rest = doc.trim_start();
        loop {
            rest = rest.strip_prefix('<')?;
            rest = match rest.as_bytes().first()? {
                b'?' => &rest[rest.find("?>")? + 2..],
                b'!' if rest.starts_with("!--") => &rest[rest.find("-->")? + 3..],
                b'!' => &rest[rest.find('>')? + 1..],
                _ => {
                    let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '>' | '/'))?;
                    return rest[..end].rsplit(':').next();
                }
            };
            rest = rest.trim_start();
        }
    }

    /// Real XML, key=value and CEF documents mounted whole: `size(doc)` is
    /// the count of keys at the root and `"key" in doc` holds for each, with
    /// the keys read apart from the record, by the format's own parse or a scan
    /// of the root element.
    #[test]
    fn a_mounted_root_of_real_documents_has_the_keys_its_format_reads() {
        use crate::format::cef::Cef;
        use crate::format::kv::Kv;
        use crate::parse::{Fields, Parsed, Parser};

        /// The distinct first keys of the fields `parser` writes for `doc`,
        /// `None` where it doesn't open a layer or a name has quoting.
        fn parsed(parser: &dyn Parser, doc: &str) -> Option<Vec<String>> {
            let mut fields = Fields::new();
            if !matches!(parser.parse(doc.as_bytes(), &mut fields), Ok(Parsed::Done)) {
                return None;
            }
            let mut keys: Vec<String> = Vec::new();
            for name in fields.names() {
                let key = first_key(name)?;
                if !keys.iter().any(|k| k == key) {
                    keys.push(key.to_owned());
                }
            }
            Some(keys)
        }

        let mut ran = [0_usize; 3];
        let mut check = |k: usize, chain: &str, doc: &str, keys: &[String]| {
            for n in [keys.len(), keys.len() + 1] {
                let want = verdict(n == keys.len());
                for program in sized(n) {
                    assert_eq!(outcome(&program, chain, doc), want, "{chain}: {doc}");
                }
            }
            for key in keys {
                assert_eq!(
                    outcome(&holds(key), chain, doc),
                    Outcome::True,
                    "{chain}: {key} in {doc}"
                );
            }
            assert_eq!(
                outcome(&holds("no such key"), chain, doc),
                Outcome::False,
                "{chain}: {doc}"
            );
            ran[k] += 1;
        };
        corpus::for_each_record_of(&["xml-lines"], |r| {
            let Ok(doc) = std::str::from_utf8(r.bytes) else {
                return;
            };
            if let Some(root) = xml_root(doc) {
                check(0, r#"ndjson > field("doc"):xml"#, doc, &[root.to_owned()]);
            }
        });
        let parsers: [(&str, &dyn Parser, &[&str]); 2] = [
            (r#"ndjson > field("doc"):kv"#, &Kv::default(), &["kv"]),
            (
                r#"ndjson > field("doc"):cef"#,
                &Cef::new(),
                &["syslog", "cef"],
            ),
        ];
        for (k, (chain, parser, tags)) in parsers.into_iter().enumerate() {
            corpus::for_each_record_of(tags, |r| {
                let Ok(doc) = std::str::from_utf8(r.bytes) else {
                    return;
                };
                if let Some(keys) = parsed(parser, doc) {
                    check(k + 1, chain, doc, &keys);
                }
            });
        }
        assert!(ran.iter().all(|&n| n > 40), "{ran:?}");
    }
}

#[cfg(all(
    feature = "xml",
    feature = "scrub",
    feature = "format-cef",
    feature = "format-syslog"
))]
mod mounts {
    //! A field hop's layer opens at the one value its path finds. A record
    //! holding more than one value there is read the same whichever comes
    //! first, a lookup or the walk, and fails closed.

    use std::borrow::Cow;
    use std::fmt::Debug;

    use super::stock;
    use crate::format::cef::Cef;
    use crate::format::syslog::Syslog;
    use crate::parse::{FieldSink, FieldValue, Fields, Hint, Parsed, Parser};
    use crate::record::{LayerCache, LayerPlan, Layered, Miss, Record, Walk};
    use crate::scrub::{FIELD_RULE, FindKind, RuleConfig, ScrubRules, Scrubber};
    use crate::shared_tests::corpus;

    const SECRET: &str = "hunter2";

    /// What a scrub of a record saw: its result, each mask's place and bytes,
    /// the report's counts, and the value a lookup of `path` read.
    type Seen = (
        Result<(), Miss>,
        Vec<(String, Vec<u8>)>,
        Vec<(String, FindKind, u32)>,
        Result<String, Miss>,
    );

    /// `layered` scrubbed, `path` looked up before the walk or after it.
    fn seen<'a, R: Walk<'a>>(
        s: &Scrubber,
        layered: Layered<'a, R>,
        path: &[&str],
        lookup_first: bool,
    ) -> Seen
    where
        R::At: PartialEq + Debug,
    {
        let find = || {
            let at = layered.find(path)?;
            layered.text(at).map(Cow::into_owned)
        };
        let before = lookup_first.then(find);
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut masked = Vec::new();
        let done = s.scrub_record_with(layered, &mut scratch, &mut report, |at, out| {
            masked.push((format!("{at:?}"), out));
        });
        let found = before.unwrap_or_else(find);
        let counts = report
            .entries()
            .map(|e| (e.rule.to_owned(), e.kind, e.count))
            .collect();
        (done, masked, counts, found)
    }

    /// A real CEF record from the corpus, or a syslog line's body made one.
    /// `None` for a line holding a byte XML text can't.
    pub(super) fn cef_of(record: &[u8]) -> Option<String> {
        let parses = |bytes: &[u8]| {
            Cef::new()
                .parse(bytes, &mut Fields::new())
                .is_ok_and(|p| p != Parsed::NoMatch)
        };
        let text = std::str::from_utf8(record)
            .ok()
            .filter(|t| !t.chars().any(|c| c.is_control() && c != '\t'))?;
        if parses(record) {
            return Some(text.to_owned());
        }
        let Ok(Parsed::Body { span, .. }) = Syslog::new().parse(record, &mut Fields::new()) else {
            return None;
        };
        let body = text.get(span)?;
        if parses(body.as_bytes()) {
            return Some(body.to_owned());
        }
        let escaped = body.replace('\\', r"\\").replace('=', r"\=");
        Some(format!("CEF:0|grippo|test|1|100|login|5|msg={escaped}"))
    }

    /// `cef` with a password field, when CEF reads it as one.
    fn with_secret(cef: &str) -> Option<String> {
        let secret = format!("{cef} password={SECRET}");
        let mut fields = Fields::new();
        Cef::new().parse(secret.as_bytes(), &mut fields).ok()?;
        let named = fields
            .iter()
            .any(|(n, v)| n == "password" && *v.bytes == *SECRET.as_bytes());
        named.then_some(secret)
    }

    fn xml_text(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    fn json_string(text: &str) -> String {
        serde_json::to_string(text).unwrap()
    }

    fn text(text: &str) -> FieldValue<'_> {
        FieldValue::borrowed(text.as_bytes(), Hint::Text)
    }

    /// Every corpus CEF record, then a copy of it with a password, at one
    /// field hop's path: repeated XML elements, a duplicate JSON key, a field
    /// that is also an object, and a JSON field's member that is also a
    /// field. Each is refused alike lookup first and walk first, and the
    /// byte calls mask the password and count the record malformed. The
    /// password in one value reads and is masked alike either way.
    #[test]
    fn a_field_path_holding_two_values_fails_closed_whichever_reads_first() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let observe = ScrubRules::new(&RuleConfig::default())
            .unwrap()
            .policy()
            .observe_all()
            .build()
            .unwrap();
        let in_xml = LayerPlan::from_chain(r#"xml > field("r.v"):cef"#, &parsers).unwrap();
        let in_json = LayerPlan::from_chain(r#"ndjson > field("v"):cef"#, &parsers).unwrap();
        let in_field = LayerPlan::from_chain(r#"cef > field("v"):cef"#, &parsers).unwrap();
        let in_member = LayerPlan::from_chain(r#"cef > field("v.x"):cef"#, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["syslog", "cef"], |r| {
            let Some(cef) = cef_of(r.bytes) else {
                return;
            };
            let Some(secret) = with_secret(&cef) else {
                return;
            };
            let at = r.at();
            let both = |layers: &LayerPlan, record: &[u8], path: &[&str]| {
                [true, false].map(|first| {
                    let cache = LayerCache::new();
                    seen(&s, layers.open(record, &cache).unwrap(), path, first)
                })
            };

            let one = format!("<r><v>{}</v></r>", xml_text(&secret));
            let [lookup, walk] = both(&in_xml, one.as_bytes(), &["r", "v", "password"]);
            assert_eq!(lookup, walk, "{at} one value");
            let (done, masked, _, found) = walk;
            assert_eq!((done, found.as_deref()), (Ok(()), Ok(SECRET)), "{at}");
            assert!(
                masked
                    .iter()
                    .any(|(_, m)| *m == b"[CREDENTIAL_FIELD_REDACTED]"),
                "{at}"
            );

            let repeated = format!(
                "<r><v>{}</v><v>{}</v></r>",
                xml_text(&cef),
                xml_text(&secret)
            );
            let duplicate = format!(
                r#"{{"v":{},"v":{}}}"#,
                json_string(&cef),
                json_string(&secret)
            );
            for (shape, layers, record, path) in [
                ("repeated", &in_xml, &repeated, &["r", "v", "name"][..]),
                ("duplicate", &in_json, &duplicate, &["v", "name"][..]),
            ] {
                let [lookup, walk] = both(layers, record.as_bytes(), path);
                assert_eq!(lookup, walk, "{at} {shape}");
                assert_eq!(walk.0, Err(Miss::Malformed), "{at} {shape}");
                assert!(walk.1.is_empty(), "{at} {shape}");
                for (who, scrubber) in [("redact", &s), ("observe", &observe)] {
                    report.clear();
                    let got = scrubber.scrub_layered_with(
                        layers,
                        record.as_bytes(),
                        &mut scratch,
                        &mut report,
                    );
                    let kept = got.as_deref().unwrap_or(record.as_bytes());
                    let shown = memchr::memmem::find(kept, SECRET.as_bytes()).is_some();
                    assert_eq!(shown, who == "observe", "{at} {shape} {who}");
                    let malformed = report.count(FIELD_RULE, FindKind::Malformed);
                    assert!(malformed > 0, "{at} {shape} {who}");
                }
            }

            let mut object = Fields::new();
            object.field("v", text(&cef));
            object.field("v.x", text(&secret));
            let member = format!(r#"{{"x":{}}}"#, json_string(&cef));
            let mut json = Fields::new();
            json.field("v", FieldValue::borrowed(member.as_bytes(), Hint::Json));
            json.field("v.x", text(&secret));
            for (shape, layers, fields, path) in [
                ("object", &in_field, &object, &["v", "name"][..]),
                ("member", &in_member, &json, &["v", "x", "name"][..]),
            ] {
                let [lookup, walk] = [true, false].map(|first| {
                    let cache = LayerCache::new();
                    seen(&s, layers.over(fields, &cache), path, first)
                });
                assert_eq!(lookup, walk, "{at} {shape}");
                assert_eq!(walk.0, Err(Miss::Malformed), "{at} {shape}");
                assert!(walk.1.is_empty(), "{at} {shape}");
            }
            ran += 1;
        });
        println!("corpus CEF records at a field path holding two values: {ran}");
        assert!(ran > 1_000, "only {ran} records");
    }

    /// Every corpus CEF record as the one value at a field hop's path: the
    /// text of an element whose attribute holds a password, and a member of
    /// a field holding JSON beside a password, and a JSON string holding the
    /// record with a password, with and without whitespace around the JSON.
    /// Each reads whole and masks the password value by value, alike lookup
    /// first and walk first. A padded field that isn't JSON mounts its own
    /// bytes, reads as malformed and fails closed, whichever reads first, and
    /// an object or repeated field holding one reads as malformed too.
    #[test]
    fn one_value_at_a_field_path_reads_whole_whichever_reads_first() {
        const MASK: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let in_xml = LayerPlan::from_chain(r#"xml > field("r.v"):cef"#, &parsers).unwrap();
        let in_json = LayerPlan::from_chain(r#"cef > field("v"):ndjson"#, &parsers).unwrap();
        let in_cef = LayerPlan::from_chain(r#"cef > field("v"):cef"#, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["syslog", "cef"], |r| {
            let Some(cef) = cef_of(r.bytes) else {
                return;
            };
            let at = r.at();

            let doc = format!(
                r#"<r><v note="password={SECRET}">{}</v></r>"#,
                xml_text(&cef)
            );
            let [lookup, walk] = [true, false].map(|first| {
                let cache = LayerCache::new();
                let layered = in_xml.open(doc.as_bytes(), &cache).unwrap();
                seen(&s, layered, &["r", "v", "name"], first)
            });
            assert_eq!(lookup, walk, "{at} attribute");
            let (done, masked, _, found) = walk;
            assert_eq!(done, Ok(()), "{at} attribute");
            assert!(found.is_ok(), "{at} attribute");
            assert!(
                masked.iter().any(|(place, m)| place.contains("Attribute")
                    && memchr::memmem::find(m, MASK).is_some()),
                "{at} attribute"
            );
            report.clear();
            let got = s
                .scrub_layered_with(&in_xml, doc.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| panic!("{at}: the attribute's password came back"));
            assert!(
                memchr::memmem::find(&got, SECRET.as_bytes()).is_none(),
                "{at}"
            );

            let object = serde_json::json!({"ev": cef, "password": SECRET}).to_string();
            let string = with_secret(&cef).map(|text| json_string(&text));
            for (before, after) in [("", ""), (" \n", ""), ("", "\t "), ("\r\n ", " ")] {
                for (shape, plan, root) in [
                    ("object", &in_json, Some(&object)),
                    ("string", &in_cef, string.as_ref()),
                ] {
                    let Some(root) = root else {
                        continue;
                    };
                    let doc = format!("{before}{root}{after}");
                    let mut fields = Fields::new();
                    fields.field("v", FieldValue::borrowed(doc.as_bytes(), Hint::Json));
                    let [lookup, walk] = [true, false].map(|first| {
                        let cache = LayerCache::new();
                        seen(&s, plan.over(&fields, &cache), &["v", "password"], first)
                    });
                    let shape = format!("{at} {shape} root in {before:?} {after:?}");
                    assert_eq!(lookup, walk, "{shape}");
                    let (done, masked, counts, found) = walk;
                    assert_eq!((done, found.as_deref()), (Ok(()), Ok(SECRET)), "{shape}");
                    assert!(masked.iter().any(|(_, m)| *m == MASK), "{shape}");
                    assert!(
                        counts
                            .iter()
                            .all(|(_, kind, _)| *kind != FindKind::Malformed),
                        "{shape}"
                    );
                }
            }

            // A field that isn't JSON opens no layer: it and every path into
            // it read as malformed, and its bytes are kept to mask.
            let object = format!("{{\"ev\":{},\"password\":\"{SECRET}\"", json_string(&cef));
            let malformed = [
                " trueish ".to_owned(),
                format!("\"{cef} password={SECRET}"),
                format!("  \"{cef} password={SECRET}  "),
                object.clone(),
                format!("\n{object} "),
            ];
            let one: [&[&str]; 1] = [&["v"]];
            let into: [&[&str]; 2] = [&["v"], &["v", "password"]];
            for doc in &malformed {
                let mut fields = Fields::new();
                fields.field("v", FieldValue::borrowed(doc.as_bytes(), Hint::Json));
                for (layer, plan, paths) in
                    [("cef", &in_cef, &one[..]), ("ndjson", &in_json, &into[..])]
                {
                    let [lookup, walk] = read_orders(&s, plan, &fields, paths);
                    let shape = format!("{at} malformed {doc:?} mounted as {layer}");
                    assert_eq!(lookup, walk, "{shape}");
                    let (done, _, _, reads) = walk;
                    assert!(done.is_err(), "{shape}");
                    let (typed, text, bytes, _) = &reads[0];
                    assert_eq!(typed, &Err(Miss::Malformed), "{shape}");
                    assert_eq!(text, &Err(Miss::Malformed), "{shape}");
                    assert_eq!(bytes.as_deref(), Ok(doc.as_bytes()), "{shape}");
                    for (typed, text, _, steps) in &reads[1..] {
                        assert_eq!(typed, &Err(Miss::Malformed), "{shape}");
                        assert_eq!(text, &Err(Miss::Malformed), "{shape}");
                        assert!(steps.iter().all(|s| *s == Err(Miss::Malformed)), "{shape}");
                    }
                }
            }

            // A list or object holding a member that isn't JSON reads as
            // malformed, and so does a layer mounted on it.
            let bad = FieldValue::borrowed(b" trueish ", Hint::Json);
            let mut object = Fields::new();
            object.field("v.child", bad.clone());
            object.field("v.ev", text(&cef));
            let mut repeated = Fields::new();
            repeated.field("v", bad);
            repeated.field("v", text(&cef));
            let object_paths: [&[&str]; 3] = [&["v"], &["v", "child"], &["v", "ev"]];
            let repeated_paths: [&[&str]; 1] = [&["v"]];
            for (shape, fields, paths) in [
                ("object", &object, &object_paths[..]),
                ("repeated", &repeated, &repeated_paths[..]),
            ] {
                let [lookup, walk] = read_orders(&s, &in_json, fields, paths);
                let shape = format!("{at} malformed member of an {shape}");
                assert_eq!(lookup, walk, "{shape}");
                let (done, _, _, reads) = walk;
                assert!(done.is_err(), "{shape}");
                let (_, text, bytes, _) = &reads[0];
                assert_eq!(text, &Err(Miss::Malformed), "{shape}");
                assert_eq!(bytes, &Err(Miss::Malformed), "{shape}");
                if let Some((typed, text, _, _)) = reads.get(1) {
                    assert_eq!(typed, &Err(Miss::Malformed), "{shape}");
                    assert_eq!(text, &Err(Miss::Malformed), "{shape}");
                }
            }
            ran += 1;
        });
        println!("corpus CEF records as the one value at a field path: {ran}");
        assert!(ran > 1_000, "only {ran} records");
    }

    /// What one lookup read: its type, text and bytes, and its type read step
    /// by step from each place on the way.
    type Read = (
        Result<String, Miss>,
        Result<String, Miss>,
        Result<Vec<u8>, Miss>,
        Vec<Result<String, Miss>>,
    );

    /// What a scrub saw, as [`Seen`], with what each lookup read.
    type Reads = (
        Result<(), Miss>,
        Vec<(String, Vec<u8>)>,
        Vec<(String, FindKind, u32)>,
        Vec<Read>,
    );

    /// `fields` through `plan` scrubbed, each of `paths` read before the walk,
    /// then after it.
    fn read_orders(
        s: &Scrubber,
        plan: &LayerPlan,
        fields: &Fields<'_>,
        paths: &[&[&str]],
    ) -> [Reads; 2] {
        [true, false].map(|lookup_first| {
            let cache = LayerCache::new();
            let layered = plan.over(fields, &cache);
            let typed = |place: Result<_, Miss>| {
                place
                    .and_then(|p| layered.value(p))
                    .map(|t| format!("{t:?}"))
            };
            let reads = || -> Vec<Read> {
                paths
                    .iter()
                    .map(|path| {
                        let place = layered.find(path);
                        let steps = (1..path.len())
                            .map(|split| {
                                let (head, tail) = path.split_at(split);
                                typed(layered.find(head).and_then(|h| layered.find_below(h, tail)))
                            })
                            .collect();
                        (
                            typed(place),
                            place.and_then(|p| layered.text(p)).map(Cow::into_owned),
                            place.and_then(|p| layered.bytes(p)).map(Cow::into_owned),
                            steps,
                        )
                    })
                    .collect()
            };
            let before = lookup_first.then(reads);
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let mut masked = Vec::new();
            let done = s.scrub_record_with(layered, &mut scratch, &mut report, |p, out| {
                masked.push((format!("{p:?}"), out));
            });
            let counts = report
                .entries()
                .map(|e| (e.rule.to_owned(), e.kind, e.count))
                .collect();
            (done, masked, counts, before.unwrap_or_else(reads))
        })
    }

    /// What a scrub saw, as [`Seen`], with the text each lookup of a path
    /// read: from the root, then from each place on the way to it.
    type Orders = (
        Result<(), Miss>,
        Vec<(String, Vec<u8>)>,
        Vec<(String, FindKind, u32)>,
        Vec<Result<String, Miss>>,
    );

    /// `record` through `plan` scrubbed, `path` looked up directly and step
    /// by step before the walk, then after it.
    fn both_orders(s: &Scrubber, plan: &LayerPlan, record: &[u8], path: &[&str]) -> [Orders; 2] {
        [true, false].map(|lookup_first| {
            let cache = LayerCache::new();
            let layered = plan.open(record, &cache).unwrap();
            let lookups = || -> Vec<Result<String, Miss>> {
                (1..=path.len())
                    .rev()
                    .map(|split| {
                        let (head, tail) = path.split_at(split);
                        let at = layered.find_below(layered.find(head)?, tail)?;
                        layered.text(at).map(Cow::into_owned)
                    })
                    .collect()
            };
            let before = lookup_first.then(lookups);
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let mut masked = Vec::new();
            let done = s.scrub_record_with(layered, &mut scratch, &mut report, |at, out| {
                masked.push((format!("{at:?}"), out));
            });
            let found = before.unwrap_or_else(lookups);
            let counts = report
                .entries()
                .map(|e| (e.rule.to_owned(), e.kind, e.count))
                .collect();
            (done, masked, counts, found)
        })
    }

    fn xml_attribute(text: &str) -> String {
        xml_text(text).replace('"', "&quot;")
    }

    /// Every corpus CEF record with a password, in an XML element mounted as
    /// JSON: in one of two attributes with the same local name, in text
    /// beside a child element, and in a child of an element whose JSON holds
    /// all of it. The first two read as their own values and fail closed,
    /// and the third is masked in its layer. A leaf element's attribute reads
    /// from the element, by a lookup and by the walk. The password never
    /// comes back, and a lookup reads the same, direct or step by step,
    /// before the walk or after it. An object of fields mounted as JSON
    /// fails closed on a password below a name it holds as a value, which
    /// its JSON leaves out, and masks one beside it.
    #[test]
    fn a_mounted_element_reads_whole_or_fails_closed_whichever_reads_first() {
        const MASK: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let object = LayerPlan::from_chain(r#"xml > field("r.v"):ndjson"#, &parsers).unwrap();
        let leaf = LayerPlan::from_chain(r#"xml > field("r.v"):cef"#, &parsers).unwrap();
        let fields_object = LayerPlan::from_chain(r#"cef > field("v"):ndjson"#, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["syslog", "cef"], |r| {
            let Some(cef) = cef_of(r.bytes) else {
                return;
            };
            let at = r.at();
            let secret = format!("{cef} password={SECRET}");
            let namespaced = format!(
                r#"<r xmlns:a="urn:a" xmlns:b="urn:b"><v a:note="{}" b:note="kept"><w>1</w></v></r>"#,
                xml_attribute(&secret)
            );
            let mixed = format!("<r><v><w>1</w>{}</v></r>", xml_text(&secret));
            let whole = format!(r#"<r><v n="1"><w>{}</w></v></r>"#, xml_text(&secret));
            let attribute = format!(
                r#"<r><v note="{}">{}</v></r>"#,
                xml_attribute(&secret),
                xml_text(&cef)
            );
            for (shape, plan, doc, path, closed) in [
                (
                    "namespaced",
                    &object,
                    &namespaced,
                    &["r", "v", "w"][..],
                    true,
                ),
                ("mixed", &object, &mixed, &["r", "v", "w"][..], true),
                ("whole", &object, &whole, &["r", "v", "w"][..], false),
                (
                    "attribute",
                    &leaf,
                    &attribute,
                    &["r", "v", "@note"][..],
                    false,
                ),
            ] {
                let [lookup, walk] = both_orders(&s, plan, doc.as_bytes(), path);
                assert_eq!(lookup, walk, "{at} {shape}");
                let (done, _, _, found) = walk;
                assert_eq!(done.is_err(), closed, "{at} {shape}");
                if shape == "attribute" {
                    // An attribute's tabs read as spaces, so the end is compared.
                    let tail = format!("password={SECRET}");
                    let read = found[0].as_deref().is_ok_and(|t| t.ends_with(&tail));
                    assert!(
                        read && found.iter().all(|f| *f == found[0]),
                        "{at} {found:?}"
                    );
                }
                report.clear();
                let got = s.scrub_layered_with(plan, doc.as_bytes(), &mut scratch, &mut report);
                let got = got.unwrap_or_else(|| panic!("{at} {shape}: nothing was masked"));
                let shown = memchr::memmem::find(&got, SECRET.as_bytes()).is_some();
                assert!(!shown, "{at} {shape}: {}", String::from_utf8_lossy(&got));
                let malformed = report.count(FIELD_RULE, FindKind::Malformed);
                // CEF reads the `\` of a `\"` as itself, so a mask inside a
                // `\"`-quoted colon pair writes back only where the value
                // round-trips, and the record fails closed where it doesn't.
                let either =
                    shape == "attribute" && cef.contains("\\\"") && cef.contains("password: ");
                if !either {
                    assert_eq!(malformed > 0, closed, "{at} {shape}");
                } else if malformed == 0 {
                    // Written back: the element's CEF reads again with the
                    // mask in place of each `password: ` value, and any other
                    // field it changed holds a mask.
                    let cache = LayerCache::new();
                    let layered = plan.open(&got, &cache).unwrap();
                    let written = layered.text(layered.find(&["r", "v"]).unwrap()).unwrap();
                    let fields = |text: &str| {
                        let mut out = Fields::new();
                        Cef::new().parse(text.as_bytes(), &mut out).unwrap();
                        out.iter()
                            .map(|(n, v)| {
                                (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned())
                            })
                            .collect::<Vec<_>>()
                    };
                    let (before, after) = (fields(&cef), fields(&written));
                    assert_eq!(before.len(), after.len(), "{at}: {written}");
                    for ((name, was), (_, now)) in before.iter().zip(&after) {
                        let value = was
                            .split_once("password: ")
                            .and_then(|(_, rest)| rest.split(['\\', ' ', '"']).next())
                            .filter(|v| !v.is_empty());
                        match value {
                            Some(value) => assert!(
                                now.contains("password: [CREDENTIAL_FIELD_REDACTED]")
                                    && !now.contains(value),
                                "{at} {name}: {now}"
                            ),
                            None => assert!(
                                was == now || now.contains("[CREDENTIAL_FIELD_REDACTED]"),
                                "{at} {name}: {now}"
                            ),
                        }
                    }
                }
            }

            let mut below = Fields::new();
            below.field("v.ev", text(&cef));
            below.field("v.ev.password", text(SECRET));
            let mut beside = Fields::new();
            beside.field("v.ev", text(&cef));
            beside.field("v.password", text(SECRET));
            for (shape, fields, closed) in [("below", &below, true), ("beside", &beside, false)] {
                let [lookup, walk] = [true, false].map(|first| {
                    let cache = LayerCache::new();
                    seen(&s, fields_object.over(fields, &cache), &["v", "ev"], first)
                });
                assert_eq!(lookup, walk, "{at} {shape}");
                let (done, masked, counts, _) = walk;
                assert_eq!(done.is_err(), closed, "{at} {shape}");
                // A record that fails closed commits no counts.
                assert_eq!(counts.is_empty(), closed, "{at} {shape}");
                let shown = masked.iter().any(|(_, m)| *m == MASK);
                assert_eq!(shown, !closed, "{at} {shape}");
            }
            ran += 1;
        });
        println!("corpus CEF records in mounted XML elements and objects of fields: {ran}");
        assert!(ran > 1_000, "only {ran} records");
    }
}

/// A place is where a value sits, not what it holds: two equal values at
/// two places are two places, and two fields lent the same bytes are two
/// fields. A field holding JSON and the root the walk gives that JSON are
/// one place.
#[test]
fn a_place_is_its_position_not_its_value() {
    use crate::parse::{FieldSink, FieldValue, Fields, Hint};
    use crate::record::{Json, Record, Walk};

    let json = Json::new(br#"{"a":"same","b":"same"}"#);
    let (first, second) = (json.find(&["a"]).unwrap(), json.find(&["b"]).unwrap());
    assert_eq!(first, second);
    assert!(!json.same_place(first, second));
    assert!(json.same_place(first, json.find(&["a"]).unwrap()));

    let shared: &[u8] = br#"{"x":"same","y":"same"}"#;
    let mut fields = Fields::new();
    fields.field("text", FieldValue::borrowed(shared, Hint::Text));
    fields.field("json", FieldValue::borrowed(shared, Hint::Json));
    let fields = &fields;
    let text = fields.find(&["text"]).unwrap();
    let json = fields.find(&["json"]).unwrap();
    assert!(!fields.same_place(text, json));
    let inner = fields.find(&["json", "x"]).unwrap();
    let beside = fields.find(&["json", "y"]).unwrap();
    assert_eq!(fields.text(inner), fields.text(beside));
    assert!(!fields.same_place(inner, beside));
    let mut root = None;
    fields
        .walk(|n| {
            if n.key.as_deref() == Some("json") {
                root = Some(n.at);
            }
        })
        .unwrap();
    let root = root.unwrap();
    assert_ne!(root, json);
    assert!(fields.same_place(root, json) && fields.same_place(json, root));
    assert!(!fields.same_place(root, inner));

    // A number past a double's range is a place too, whatever is beside it.
    let mut wide = Fields::new();
    wide.field("n", FieldValue::borrowed(b" 1e999\n", Hint::Json));
    let (wide, mut root) = (&wide, None);
    wide.walk(|n| root = Some(n.at)).unwrap();
    assert!(wide.same_place(root.unwrap(), wide.find(&["n"]).unwrap()));
}

/// A lookup from a parent the walk gave goes on into the layer below it, as
/// one lookup of the whole path does.
#[cfg(feature = "format-ndjson")]
#[test]
fn a_walked_parent_reads_into_the_layer_below_it() {
    use crate::record::{Json, LayerCache, Miss, Record, Walk};

    let chain = r#"ndjson > field("a.b"):ndjson > field("c.d"):ndjson"#;
    let layers = LayerPlan::from_chain(chain, &stock()).unwrap();
    let record = br#"{"a":{"b":"{\"c\":{\"d\":\"{\\\"e\\\":7}\"}}"},"a":{"b":"{}"}}"#;
    let cache = LayerCache::new();
    let layered = layers.over(Json::new(record), &cache);
    let path = ["a", "b", "c", "d", "e"];
    let whole = layered.find(&path).and_then(|at| layered.text(at));
    assert_eq!(whole.as_deref(), Ok("7"));
    let mut nodes = Vec::new();
    layered.walk(|n| nodes.push((n.key, n.at))).unwrap();
    for (split, key) in path.iter().enumerate().take(4) {
        let mut under = nodes.iter().filter(|(k, _)| k.as_deref() == Some(*key));
        let (_, at) = under.next().unwrap();
        let below = layered.find_below(*at, &path[split + 1..]);
        let text = below.and_then(|at| layered.text(at));
        assert_eq!(text, whole, "from {key}");
        // The second `a` isn't the value a lookup names, so no layer is below it.
        if let Some((_, at)) = under.next() {
            let below = layered.find_below(*at, &path[split + 1..]);
            assert_eq!(below.err(), Some(Miss::WrongParentType), "from {key}");
        }
    }
}

#[cfg(all(feature = "xml", feature = "scrub"))]
mod props {
    use std::collections::BTreeMap;
    use std::sync::LazyLock;

    use proptest::prelude::*;
    use serde_json::value::RawValue;
    use serde_json::{Value, json};

    use super::stock;
    use crate::record::LayerPlan;
    use crate::scrub::{RuleConfig, Scrubber};

    static SCRUBBER: LazyLock<Scrubber> =
        LazyLock::new(|| Scrubber::new(&RuleConfig::default()).unwrap());

    const NAMES: &[&str] = &["User", "Mail", "password", "Note", "Id"];
    const TEXTS: &[&str] = &[
        "alice@example.com",
        "4111 1111 1111 1111",
        "login password=hunter2 ok",
        r#"a < b & "c" \ d"#,
        "tab\there",
        "plain",
        "",
    ];

    /// XML text with `&`, `<` and `>` escaped.
    fn escaped(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    fn flatten(record: &[u8]) -> Value {
        let mut flat: Value = serde_json::from_slice(record).unwrap();
        let doc = flat["doc"].as_str().unwrap().to_owned();
        flat["doc"] = super::by_hand_xml(&doc);
        flat
    }

    /// The bytes before and after the record's `doc` value.
    fn around_doc(record: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let members: BTreeMap<String, &RawValue> = serde_json::from_slice(record).unwrap();
        let doc = members["doc"].get().as_bytes();
        let start = doc.as_ptr().addr() - record.as_ptr().addr();
        let end = start + doc.len();
        (record[..start].to_vec(), record[end..].to_vec())
    }

    proptest! {
        /// A JSON record holding a JSON-escaped XML document, scrubbed
        /// through its layers, still reads at both layers, every byte
        /// outside the document is as it was, and the result is the record
        /// scrubbed with its document parsed out by hand.
        #[test]
        fn xml_escaped_in_json_scrubs_through_both_layers(
            elements in prop::sample::subsequence(NAMES, 0..=NAMES.len())
                .prop_flat_map(|names| {
                    let n = names.len();
                    (Just(names), prop::collection::vec(prop::sample::select(TEXTS), n))
                }),
            outer in prop::sample::select(&["plain", "tab\there", "q\"uote"][..]),
        ) {
            let (names, texts) = elements;
            let mut doc = r#"<Event Kind="audit"><Head>1</Head>"#.to_owned();
            for (name, text) in names.iter().zip(&texts) {
                doc.push_str(&["<", name, ">", &escaped(text), "</", name, ">"].concat());
            }
            doc.push_str("</Event>");
            let record = json!({"a": outer, "doc": doc, "z": 7}).to_string();

            let layers = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &stock()).unwrap();
            let s = &*SCRUBBER;
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let out = s
                .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| record.clone().into_bytes());

            let read: Value = serde_json::from_slice(&out).unwrap();
            prop_assert!(roxmltree::Document::parse(read["doc"].as_str().unwrap()).is_ok());
            prop_assert_eq!(around_doc(&out), around_doc(record.as_bytes()));

            let flat = flatten(record.as_bytes()).to_string();
            let by_hand = s
                .scrub_json_with(flat.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| flat.into_bytes());
            let by_hand: Value = serde_json::from_slice(&by_hand).unwrap();
            prop_assert_eq!(flatten(&out), by_hand);
        }
    }
}

/// An XML document as a JSON object, parsed out by hand: its root element by
/// local name, an element with no child element its text, attributes as
/// `@name`. Text that isn't a document stays a string.
#[cfg(all(feature = "xml", feature = "scrub"))]
fn by_hand_xml(text: &str) -> serde_json::Value {
    use serde_json::{Map, Value, json};

    fn element(node: roxmltree::Node<'_, '_>) -> Value {
        let children: Vec<_> = node
            .children()
            .filter(roxmltree::Node::is_element)
            .collect();
        if children.is_empty() {
            let text: String = node.children().filter_map(|c| c.text()).collect();
            return Value::String(text);
        }
        let mut map = Map::new();
        for a in node.attributes() {
            map.insert(format!("@{}", a.name()), a.value().into());
        }
        for c in children {
            map.insert(c.tag_name().name().to_owned(), element(c));
        }
        Value::Object(map)
    }
    let Ok(doc) = roxmltree::Document::parse(text) else {
        return Value::String(text.to_owned());
    };
    let root = doc.root_element();
    json!({ root.tag_name().name(): element(root) })
}

/// A find inside a decoded layer can't be written back, since its bytes
/// would need encoding again, so the record fails closed. Its report holds
/// the masks alone, not the find that was never written, from either call.
#[cfg(all(feature = "scrub", feature = "decode-base64"))]
#[test]
fn a_find_a_decoded_layer_cant_write_back_counts_only_the_masks() {
    use base64::Engine;

    use crate::scrub::{FIELD_RULE, FindKind, LayeredBytes, Report, RuleConfig, Scrubber};

    let layers =
        LayerPlan::from_chain(r#"ndjson > field("blob"):base64 > ndjson"#, &stock()).unwrap();
    let blob = base64::engine::general_purpose::STANDARD.encode(br#"{"password":"hunter2"}"#);
    let record = serde_json::json!({ "blob": blob }).to_string();
    let s = Scrubber::new(&RuleConfig::default()).unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let kinds = |report: &Report| -> Vec<(String, FindKind)> {
        report
            .entries()
            .map(|e| (e.rule.to_owned(), e.kind))
            .collect()
    };

    let out = s
        .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
        .unwrap();
    assert!(!String::from_utf8_lossy(&out).contains(&blob));
    assert_eq!(
        kinds(&report),
        [(FIELD_RULE.to_owned(), FindKind::Malformed)]
    );

    report.clear();
    let mut target = LayeredBytes {
        plan: &layers,
        bytes: record.into_bytes(),
    };
    assert!(s.scrub_in_place_with(&mut target, &mut scratch, &mut report));
    assert_eq!(target.bytes, out);
    assert_eq!(
        kinds(&report),
        [(FIELD_RULE.to_owned(), FindKind::Malformed)]
    );
}

#[cfg(all(
    feature = "xml",
    feature = "scrub",
    feature = "format-ndjson",
    feature = "format-cef",
    feature = "decode-base64"
))]
mod mount_names {
    use super::stock;
    use crate::record::{LayerCache, LayerError, LayerPlan, Xml};
    use crate::scrub::{FIELD_RULE, FindKind, RuleConfig, Scrubber};
    use crate::shared_tests::corpus;
    use crate::xml::Keyed;

    const SECRET: &str = "hunter2";
    const MASK: &[u8] = b"[CREDENTIAL_FIELD_REDACTED]";

    fn escaped(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    /// Every corpus Windows event with a password in XML held by an element
    /// or attribute a layer is mounted on. A field the walk can't name, by
    /// index, predicate, prefix or wildcard, is refused when the plan
    /// compiles. An element or attribute by its local name masks the
    /// password in its layer, and a keyed record's element named by its
    /// local name fails closed, as the walk names it by its key.
    #[test]
    fn a_mount_the_walk_cant_name_is_refused_or_fails_closed() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        assert!(LayerPlan::from_chain(r#"ndjson > field("a[2]"):cef"#, &parsers).is_ok());
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["xml-lines"], |r| {
            let Ok(text) = std::str::from_utf8(r.bytes) else {
                return;
            };
            let (Some(start), Some(end)) = (text.find("<EventData>"), text.find("</EventData>"))
            else {
                return;
            };
            let at = r.at();
            let n = text[..end].matches("<Data").count();
            let login = format!("<Login><User>bob</User><Password>{SECRET}</Password></Login>");

            for (field, layers) in [
                (format!("Event.EventData.Data[{n}]"), "base64 > ndjson"),
                ("Event.EventData.Data[@Name='Payload']".to_owned(), "xml"),
                ("Event.EventData.e:Payload".to_owned(), "ndjson"),
                ("Event.EventData.*".to_owned(), "xml"),
                ("Event.EventData.Payload.@e:Login".to_owned(), "xml"),
            ] {
                let chain = format!(r#"xml > field("{field}"):{layers}"#);
                let got = LayerPlan::from_chain(&chain, &parsers);
                assert!(
                    matches!(got, Err(LayerError::Unsupported { hop: 1, .. })),
                    "{at} {field}: {got:?}"
                );
            }

            let open = start + "<EventData>".len();
            let element = format!(
                "{}<Payload>{}</Payload>{}",
                &text[..end],
                escaped(&login),
                &text[end..]
            );
            let attribute = format!(
                "{}<Payload Login=\"{}\">x</Payload>{}",
                &text[..end],
                escaped(&login),
                &text[end..]
            );
            for (shape, doc, field) in [
                ("element", &element, "Event.EventData.Payload"),
                ("attribute", &attribute, "Event.EventData.Payload.@Login"),
            ] {
                let chain = format!(r#"xml > field("{field}"):xml"#);
                let plan = LayerPlan::from_chain(&chain, &parsers).unwrap();
                report.clear();
                let got = s
                    .scrub_layered_with(&plan, doc.as_bytes(), &mut scratch, &mut report)
                    .unwrap_or_else(|| panic!("{at} {shape}: nothing was masked"));
                let shown = memchr::memmem::find(&got, SECRET.as_bytes()).is_some();
                assert!(!shown, "{at} {shape}: {}", String::from_utf8_lossy(&got));
                assert_eq!(
                    report.count(FIELD_RULE, FindKind::Malformed),
                    0,
                    "{at} {shape}"
                );
            }

            let keyed = format!(
                "{}<Data Name=\"Payload\">{}</Data>{}",
                &text[..open],
                escaped(&login),
                &text[open..]
            );
            for (field, closed) in [
                ("Event.EventData.Data", true),
                ("Event.EventData.Payload", false),
            ] {
                let chain = format!(r#"xml > field("{field}"):xml"#);
                let plan = LayerPlan::from_chain(&chain, &parsers).unwrap();
                let cache = LayerCache::new();
                let layered = plan.over(Xml::new(keyed.as_bytes()).with_keyed(&rules), &cache);
                let mut masked = Vec::new();
                let done = s.scrub_record_with(layered, &mut scratch, &mut report, |_, out| {
                    masked.push(out);
                });
                assert_eq!(done.is_err(), closed, "{at} keyed {field}");
                assert_eq!(
                    masked.iter().any(|m| *m == MASK),
                    !closed,
                    "{at} keyed {field}"
                );
            }
            ran += 1;
        });
        println!("corpus Windows events with a layer at a named element: {ran}");
        assert!(ran > 1_000, "only {ran} records");
    }
}

#[cfg(all(feature = "xml", feature = "scrub", feature = "decode-base64"))]
mod mount_attributes {
    use std::collections::BTreeMap;

    use super::stock;
    use crate::record::LayerPlan;
    use crate::scrub::{RuleConfig, Scrubber};
    use crate::shared_tests::corpus;

    /// Every corpus Windows event with a `password` element mounted as JSON,
    /// plain or base64, that holds a `token` attribute. The layer's whole
    /// record replaced takes the element's attributes with it, so neither
    /// the JSON inside nor the attribute comes back.
    #[test]
    fn a_replaced_mount_masks_its_elements_attributes() {
        const INNER: &str = "inner-7f3a9c";
        const TOKEN: &str = "tok-51d2e8";
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let json = format!(r#"{{"user":"bob","note":"{INNER}"}}"#);
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &json);
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["xml-lines"], |r| {
            let Ok(text) = std::str::from_utf8(r.bytes) else {
                return;
            };
            let Some(end) = text.find("</EventData>") else {
                return;
            };
            for (shape, body, layers) in [
                ("json", json.replace('<', "&lt;"), "ndjson"),
                ("base64", b64.clone(), "base64 > ndjson"),
            ] {
                let doc = format!(
                    "{}<password token=\"{TOKEN}\">{body}</password>{}",
                    &text[..end],
                    &text[end..]
                );
                let chain = format!(r#"xml > field("Event.EventData.password"):{layers}"#);
                let plan = LayerPlan::from_chain(&chain, &parsers).unwrap();
                report.clear();
                let got = s.scrub_layered_with(&plan, doc.as_bytes(), &mut scratch, &mut report);
                let out = got.as_deref().unwrap_or(doc.as_bytes());
                for (what, value) in [("inner", INNER), ("token", TOKEN), ("base64", &b64)] {
                    if memchr::memmem::find(out, value.as_bytes()).is_some() {
                        *kept.entry(format!("{shape} {what}")).or_default() += 1;
                    }
                }
            }
            ran += 1;
        });
        assert!(kept.is_empty(), "of {ran} records: {kept:?}");
        assert!(ran > 1_000, "only {ran} records");
    }
}

#[cfg(all(feature = "xml", feature = "scrub"))]
mod xml_text {
    use std::collections::BTreeMap;

    use super::stock;
    use crate::record::{LayerCache, LayerPlan, Record};
    use crate::scrub::{RuleConfig, Scrubber, XmlBytes};
    use crate::shared_tests::corpus;

    const SECRET: &str = "hunter2";
    /// gitleaks' own true positive for its `aws-access-token` rule.
    const KEY: &str = "AKIALALEMEL33243OLIB"; // nosemgrep gitleaks:allow
    /// A card number that passes the Luhn check.
    const CARD: &str = "4111111111111111";

    /// Every fourth corpus Windows event, as each runs many scrubs: its text,
    /// the offset just inside `<EventData>`, and the offset of the first
    /// `</Data>`. Gives how many there were.
    fn sampled(mut f: impl FnMut(&str, usize, usize)) -> usize {
        let (mut met, mut ran) = (0_usize, 0_usize);
        corpus::for_each_record_of(&["xml-lines"], |r| {
            let Ok(text) = std::str::from_utf8(r.bytes) else {
                return;
            };
            let (Some(data), Some(leaf)) = (text.find("<EventData>"), text.find("</Data>")) else {
                return;
            };
            met += 1;
            if met % 4 == 1 {
                f(text, data + "<EventData>".len(), leaf);
                ran += 1;
            }
        });
        ran
    }

    /// What roxmltree reads from scrubbed XML, or from the `doc` string of a
    /// scrubbed JSON record: the document's string value, every text joined,
    /// then each attribute, comment and instruction. None when it doesn't
    /// parse, as no reader gets anything from it.
    fn read_back(out: &[u8], mounted: bool) -> Vec<String> {
        let text = if mounted {
            let doc = serde_json::from_slice::<serde_json::Value>(out).ok();
            match doc.as_ref().and_then(|d| d.get("doc")) {
                Some(serde_json::Value::String(doc)) => doc.clone(),
                _ => return Vec::new(),
            }
        } else {
            match std::str::from_utf8(out) {
                Ok(text) => text.to_owned(),
                Err(_) => return Vec::new(),
            }
        };
        let Ok(tree) = roxmltree::Document::parse(&text) else {
            return Vec::new();
        };
        let nodes = tree.root().descendants();
        let mut texts = vec![
            nodes
                .clone()
                .filter_map(|n| n.is_text().then(|| n.text()).flatten())
                .collect(),
        ];
        for node in nodes {
            if node.is_comment() {
                texts.extend(node.text().map(str::to_owned));
            }
            texts.extend(node.pi().and_then(|pi| pi.value).map(str::to_owned));
            texts.extend(node.attributes().map(|a| a.value().to_owned()));
        }
        texts
    }

    /// `doc` scrubbed as XML bytes, with `scrub_xml_with`, as a first layer
    /// and mounted in a JSON field, each way that left one of `needles` in its
    /// output, as bytes or as roxmltree reads it back, counted in `kept`. A
    /// lookup into the mounted XML before the scrub or after it that changes
    /// the scrub is counted too.
    fn scrub_four_ways(
        s: &Scrubber,
        [first, mounted]: [&LayerPlan; 2],
        (case, doc): (&str, &str),
        needles: &[&str],
        kept: &mut BTreeMap<String, usize>,
    ) {
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut bytes = XmlBytes(doc.as_bytes().to_vec());
        s.scrub_in_place_with(&mut bytes, &mut scratch, &mut report);
        let json = serde_json::json!({ "doc": doc }).to_string();
        let outputs = [
            ("xml bytes", Some(bytes.0)),
            (
                "xml",
                s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report),
            ),
            (
                "first layer",
                s.scrub_layered_with(first, doc.as_bytes(), &mut scratch, &mut report),
            ),
            (
                "mounted",
                s.scrub_layered_with(mounted, json.as_bytes(), &mut scratch, &mut report),
            ),
        ];
        for (path, got) in outputs {
            let input = if path == "mounted" {
                json.as_str()
            } else {
                doc
            };
            let out = got.unwrap_or_else(|| input.as_bytes().to_vec());
            let texts = read_back(&out, path == "mounted");
            for needle in needles {
                if memchr::memmem::find(&out, needle.as_bytes()).is_some() {
                    *kept
                        .entry(format!("{case} {path} kept {needle}"))
                        .or_default() += 1;
                }
                if texts.iter().any(|text| text.contains(needle)) {
                    *kept
                        .entry(format!("{case} {path} read back {needle}"))
                        .or_default() += 1;
                }
            }
        }
        let [before, after] = [true, false].map(|lookup_first| {
            let cache = LayerCache::new();
            let Ok(layered) = mounted.open(json.as_bytes(), &cache) else {
                return None;
            };
            let find = || {
                let at = layered.find(&["doc", "Event", "System", "EventID"]).ok()?;
                layered.text(at).ok().map(std::borrow::Cow::into_owned)
            };
            let early = lookup_first.then(find);
            let mut masked = Vec::new();
            let done = s.scrub_record_with(layered, &mut scratch, &mut report, |at, out| {
                masked.push((format!("{at:?}"), out));
            });
            Some((done, masked, early.unwrap_or_else(find)))
        });
        if before != after {
            *kept.entry(format!("{case} orders differ")).or_default() += 1;
        }
    }

    /// A password split by a comment, a processing instruction or an
    /// element, in its name or its value, and CDATA joined to text across a
    /// comment. A reader joins the text on both sides, as an element's string
    /// value does, so neither the password nor any piece of it comes back:
    /// the scrub reads it joined, or fails the record closed. Split across
    /// sibling elements with no text beside them, only its tail comes back.
    #[test]
    fn text_split_by_markup_is_read_joined() {
        const SPLIT: [&str; 3] = ["Zq7hunXter9", "Zq7hu", "nXter9"];
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let [whole, head, tail] = SPLIT;
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let mut tails: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let inside = |markup: &str| format!("{}{markup}{}", &text[..data], &text[data..]);
            let cases = [
                (
                    "name split by a comment",
                    inside(&format!("pass<!---->word={whole}")),
                ),
                (
                    "value split by a comment",
                    inside(&format!("password={head}<!-- x -->{tail}")),
                ),
                (
                    "name split by a pi",
                    inside(&format!("pass<?x?>word={whole}")),
                ),
                (
                    "value split by a pi",
                    inside(&format!("password={head}<?x y?>{tail}")),
                ),
                (
                    "cdata across a comment",
                    inside(&format!("password=<![CDATA[{head}]]><!-- x -->{tail}")),
                ),
                (
                    "name split by an element",
                    inside(&format!("pass<b/>word={whole}")),
                ),
                (
                    "value split by an element",
                    inside(&format!("password={head}<b/>{tail}")),
                ),
            ];
            for (case, doc) in &cases {
                scrub_four_ways(&s, [&first, &mounted], (case, doc), &SPLIT, &mut kept);
            }
            // Sibling elements are scanned one by one, as a split across JSON fields is.
            let siblings = inside(&format!("<x>password={head}</x><y>{tail}</y>"));
            let case = "value split across sibling elements";
            let mut sibling = BTreeMap::new();
            scrub_four_ways(
                &s,
                [&first, &mounted],
                (case, &siblings),
                &SPLIT,
                &mut sibling,
            );
            for (key, n) in sibling {
                let passes = [" kept ", " read back "].map(|how| format!("{how}{tail}"));
                let to = if passes.iter().any(|end| key.ends_with(end)) {
                    &mut tails
                } else {
                    &mut kept
                };
                *to.entry(key).or_default() += n;
            }
        });
        assert!(kept.is_empty(), "of {ran} records: {kept:#?}");
        assert!(ran >= 1_000, "only {ran} records");
        assert_eq!(tails.len(), 8, "{tails:#?}");
        assert!(
            tails.values().all(|&n| n == ran),
            "of {ran} records: {tails:#?}"
        );
    }

    /// A processing instruction named `xml` that isn't a well-formed XML
    /// declaration at the document's start, holding a password, fails the
    /// record closed: a malformed declaration, one holding a password, one
    /// named in capitals, one inside the root and one after it. So does a
    /// declaration whose version, encoding or standalone value holds a key or
    /// a card number, as only UTF-8 is read and no other value is free text.
    #[test]
    fn an_instruction_named_xml_is_the_declaration_or_fails_closed() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let defaults = Scrubber::bundled().unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let pair = format!("password={SECRET}");
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let cases = [
                (
                    "malformed declaration",
                    format!("<?xml version=\"1.0\" note=\"{pair}\"?>{text}"),
                ),
                (
                    "declaration holding a password",
                    format!("<?xml {pair}?>{text}"),
                ),
                ("capital target", format!("<?XML {pair}?>{text}")),
                (
                    "declaration inside the root",
                    format!("{}<?xml {pair}?>{}", &text[..data], &text[data..]),
                ),
                (
                    "declaration after the root",
                    format!("{text}<?xml version=\"1.0\" {pair}?>"),
                ),
            ];
            for (case, doc) in &cases {
                scrub_four_ways(&s, [&first, &mounted], (case, doc), &[SECRET], &mut kept);
            }
            let values = [
                (
                    "key as the encoding",
                    format!("version=\"1.0\" encoding=\"{KEY}\""),
                ),
                ("card as the version", format!("version=\"1.{CARD}\"")),
                (
                    "key as standalone",
                    format!("version=\"1.0\" standalone=\"{KEY}\""),
                ),
            ];
            for (case, fields) in &values {
                let doc = format!("<?xml {fields}?>{text}");
                let needles = [KEY, CARD];
                scrub_four_ways(
                    &defaults,
                    [&first, &mounted],
                    (case, &doc),
                    &needles,
                    &mut kept,
                );
            }
        });
        assert!(kept.is_empty(), "of {ran} records: {kept:#?}");
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// `doc` scrubbed as XML bytes, with `scrub_xml_with`, as a first layer
    /// and mounted in a JSON field: each way's XML out, the mounted one read
    /// from its JSON, and whether it failed closed.
    fn each_way(s: &Scrubber, [first, mounted]: [&LayerPlan; 2], doc: &str) -> [(String, bool); 4] {
        use crate::scrub::{FIELD_RULE, FindKind};
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let json = serde_json::json!({ "doc": doc }).to_string();
        [0, 1, 2, 3].map(|way| {
            report.clear();
            let (out, input) = match way {
                0 => {
                    let mut bytes = XmlBytes(doc.as_bytes().to_vec());
                    s.scrub_in_place_with(&mut bytes, &mut scratch, &mut report);
                    (Some(bytes.0), doc)
                }
                1 => (
                    s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report),
                    doc,
                ),
                2 => (
                    s.scrub_layered_with(first, doc.as_bytes(), &mut scratch, &mut report),
                    doc,
                ),
                _ => (
                    s.scrub_layered_with(mounted, json.as_bytes(), &mut scratch, &mut report),
                    json.as_str(),
                ),
            };
            let out = out.unwrap_or_else(|| input.as_bytes().to_vec());
            let out = String::from_utf8_lossy(&out).into_owned();
            let closed = report.count(FIELD_RULE, FindKind::Malformed) > 0;
            if way < 3 {
                return (out, closed);
            }
            let inner = serde_json::from_str::<serde_json::Value>(&out)
                .ok()
                .and_then(|v| v.get("doc").and_then(|d| d.as_str().map(str::to_owned)));
            (inner.unwrap_or(out), closed)
        })
    }

    /// Every corpus Windows event under a declaration naming US-ASCII or
    /// ISO-8859-1. An ASCII one scrubs as it does undeclared, each way, the
    /// declaration kept. One with a byte past ASCII fails closed each way, as
    /// the UTF-8 reader would read it otherwise than the label says.
    #[test]
    fn an_ascii_or_latin1_declaration_holds_for_ascii_bytes_alone() {
        const WAYS: [&str; 4] = ["xml bytes", "xml", "first layer", "mounted"];
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut ascii = 0_usize;
        let ran = sampled(|text, _, _| {
            let undeclared = each_way(&s, [&first, &mounted], text);
            for label in ["US-ASCII", "iso-8859-1", "latin1"] {
                let declaration = format!("<?xml version=\"1.0\" encoding=\"{label}\"?>");
                if text.is_ascii() {
                    let declared =
                        each_way(&s, [&first, &mounted], &format!("{declaration}{text}"));
                    for ((way, plain), (out, closed)) in WAYS.iter().zip(&undeclared).zip(declared)
                    {
                        if closed || out != format!("{declaration}{}", plain.0) {
                            *wrong.entry(format!("{label} {way} changed")).or_default() += 1;
                        }
                    }
                }
                let accented = format!("{declaration}{text}<!-- caf\u{e9} -->");
                for (way, (_, closed)) in
                    WAYS.iter().zip(each_way(&s, [&first, &mounted], &accented))
                {
                    if !closed {
                        *wrong
                            .entry(format!("{label} past ascii {way} read"))
                            .or_default() += 1;
                    }
                }
            }
            ascii += usize::from(text.is_ascii());
        });
        let hello = "<?xml version=\"1.0\" encoding=\"US-ASCII\"?><r>hello</r>";
        for (way, (out, closed)) in WAYS.iter().zip(each_way(&s, [&first, &mounted], hello)) {
            if closed || out != hello {
                wrong.insert(format!("{hello} {way} changed"), 1);
            }
        }
        assert!(
            wrong.is_empty(),
            "of {ran} records, {ascii} ASCII: {wrong:#?}"
        );
        assert!(ascii >= 900, "only {ascii} ASCII records of {ran}");
    }

    /// Every corpus Windows event with a sentence beside its data and two
    /// elements after it whose texts, joined with no white space, would read
    /// as a password. The white space between the elements is text a reader
    /// keeps, so the record doesn't fail closed and the value comes back.
    #[test]
    fn white_space_between_elements_keeps_words_apart() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let value = "word=Zq7hunXter9";
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let gaps = [" ", "\n  ", " <!-- c --> ", "<![CDATA[ ]]>"];
            for (n, gap) in gaps.iter().enumerate() {
                let markup = format!("note <x>pass</x>{gap}<y>{value}</y>");
                let doc = format!("{}{markup}{}", &text[..data], &text[data..]);
                let case = format!("gap {n}");
                scrub_four_ways(&s, [&first, &mounted], (&case, &doc), &[value], &mut kept);
            }
        });
        assert!(ran >= 1_000, "only {ran} records");
        assert_eq!(kept.len(), 32, "{kept:#?}");
        assert!(
            kept.values().all(|&n| n == ran),
            "of {ran} records: {kept:#?}"
        );
    }

    /// Every corpus Windows event with a key as a name: an instruction's
    /// target, an element's name, an attribute's name and a namespace
    /// prefix. An XML name can't hold the mask, so the record fails closed
    /// and the key never comes back. An instruction's target is read whole,
    /// so a rule that takes its `:` finds a token there.
    #[test]
    fn a_secret_in_a_name_fails_closed() {
        const TOKEN: &str = "tok:abcdef";
        let parsers = stock();
        let s = Scrubber::bundled().unwrap();
        let config = "[[rules]]\nid = \"tok\"\nregex = '''tok:[a-z]{6}'''\n";
        let colon = Scrubber::new(&RuleConfig::from_toml(config).unwrap()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let colons = [
                (
                    "target with a colon",
                    format!("{}<?{TOKEN} x?>{}", &text[..data], &text[data..]),
                ),
                ("bare target with a colon", format!("<?{TOKEN}?>{text}")),
            ];
            for (case, doc) in &colons {
                scrub_four_ways(&colon, [&first, &mounted], (case, doc), &[TOKEN], &mut kept);
            }
            let inside = |markup: &str| format!("{}{markup}{}", &text[..data], &text[data..]);
            let tag = data - "<EventData>".len();
            let cases = [
                ("instruction target", inside(&format!("<?{KEY} x?>"))),
                ("bare instruction target", format!("<?{KEY}?>{text}")),
                ("element name", inside(&format!("<{KEY}>1</{KEY}>"))),
                (
                    "attribute name",
                    format!("{}<EventData {KEY}=\"1\">{}", &text[..tag], &text[data..]),
                ),
                (
                    "namespace prefix",
                    inside(&format!("<{KEY}:x xmlns:{KEY}=\"urn:a\">1</{KEY}:x>")),
                ),
            ];
            for (case, doc) in &cases {
                scrub_four_ways(&s, [&first, &mounted], (case, doc), &[KEY], &mut kept);
            }
        });
        assert!(kept.is_empty(), "of {ran} records: {kept:#?}");
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus Windows event with names added as elements and
    /// instruction targets, under rules that honour `gitleaks:allow`, gate on
    /// entropy or read a secret group. The event fails closed exactly where
    /// one added name, read alone, holds a finding. A match the marker drops
    /// across two names doesn't hide the secret one of them holds.
    #[test]
    fn the_name_scan_finds_what_each_name_alone_holds() {
        use crate::scrub::{AllowMarker, ScrubRules};
        /// An added name: an element's, or an instruction's target.
        enum Name {
            Element(&'static str),
            Target(&'static str),
        }
        use Name::{Element, Target};
        let rules = |regex: &str, extra: &str| {
            format!("[[rules]]\nid = \"t\"\nregex = '''{regex}'''\n{extra}")
        };
        let cases: [(String, Vec<Name>); 8] = [
            (
                rules(r"secret[a-z]{4}(\s+[a-z:]+)?", ""),
                vec![Element("secretabcd"), Target("gitleaks:allow")],
            ),
            (
                rules(r"secret[a-z]{4}(\s+[a-z:]+)?", ""),
                vec![Target("secretabcd:gitleaks:allow")],
            ),
            (
                rules(r"secret[a-z]{4}(\s+[a-z:]+)?", ""),
                vec![Element("secretab"), Target("gitleaks:allow")],
            ),
            (
                rules(r"tok[a-z0-9]{8}", "entropy = 3.0\n"),
                vec![Element("tokaaaaaaaa")],
            ),
            (
                rules(r"tok[a-z0-9]{8}", "entropy = 3.0\n"),
                vec![Element("tokaaaaaaaa"), Element("tokq7x9k2m4")],
            ),
            (
                rules(r"key([0-9]{6})", "secretGroup = 1\n"),
                vec![Element("key123456")],
            ),
            (
                rules(r"key([0-9]{6})", "secretGroup = 1\n"),
                vec![Element("keyabcdefg")],
            ),
            (
                rules(r"aaa\s+bbb", ""),
                vec![Element("xaaaaaaaa"), Element("bbbbbbbbx")],
            ),
        ];
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut ran = 0_usize;
        for (n, (config, names)) in cases.iter().enumerate() {
            let s = ScrubRules::new(&RuleConfig::from_toml(config).unwrap())
                .unwrap()
                .policy()
                .allow_marker(AllowMarker::Honour)
                .build()
                .unwrap();
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let alone = names.iter().any(|name| {
                let (Element(name) | Target(name)) = name;
                !s.find_with(name.as_bytes(), &mut scratch).is_empty()
            });
            let added: String = names
                .iter()
                .map(|name| match name {
                    Element(name) => format!("<{name}>1</{name}>"),
                    Target(name) => format!("<?{name} x?>"),
                })
                .collect();
            ran += sampled(|text, data, _| {
                let mut shut = |doc: &str| {
                    let xml = crate::record::Xml::new(doc.as_bytes());
                    s.scrub_record_with(xml, &mut scratch, &mut report, |_, _| {})
                        .is_err()
                };
                if shut(text) {
                    return;
                }
                let doc = format!("{}{added}{}", &text[..data], &text[data..]);
                if shut(&doc) != alone {
                    *wrong.entry(format!("case {n}: alone {alone}")).or_default() += 1;
                }
            });
        }
        assert!(wrong.is_empty(), "of {ran} records: {wrong:#?}");
        assert!(ran >= 8_000, "only {ran} records");
    }

    /// Every corpus Windows event with two elements whose names match a
    /// rule only when read joined across a line break. Each name is read on
    /// its own, so the clean record doesn't fail closed, each way.
    #[test]
    fn names_are_read_one_at_a_time() {
        const WAYS: [&str; 4] = ["xml bytes", "xml", "first layer", "mounted"];
        let parsers = stock();
        let config = "[[rules]]\nid = \"joined\"\nregex = '''a{3,}\\s+b{3,}'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(config).unwrap()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let mut closed: BTreeMap<&str, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let pair = "<aaaaaaa>1</aaaaaaa><bbbbbbb>2</bbbbbbb>";
            let doc = format!("{}{pair}{}", &text[..data], &text[data..]);
            for (way, (_, shut)) in WAYS.iter().zip(each_way(&s, [&first, &mounted], &doc)) {
                if shut {
                    *closed.entry(way).or_default() += 1;
                }
            }
        });
        assert!(
            closed.is_empty(),
            "of {ran} records failed closed: {closed:#?}"
        );
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus Windows event with a comment or processing instruction
    /// inside its `EventData`, which is mounted as JSON. A clean one scrubs
    /// as the event without it does, the markup kept unless the layer is
    /// written back over it. A password in one is masked and the record
    /// still reads. The other four ways mask it too, and a lookup into the
    /// layer reads the same before the scrub or after it.
    #[test]
    fn markup_in_a_mounted_element_is_walked_beside_its_layer() {
        use crate::scrub::{FIELD_RULE, FindKind};
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let container =
            LayerPlan::from_chain(r#"xml > field("Event.EventData"):ndjson"#, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut scrub = |doc: &str| {
            report.clear();
            let out = s.scrub_layered_with(&container, doc.as_bytes(), &mut scratch, &mut report);
            let closed = report.count(FIELD_RULE, FindKind::Malformed) > 0;
            (out.unwrap_or_else(|| doc.as_bytes().to_vec()), closed)
        };
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let inside = |markup: &str| format!("{}{markup}{}", &text[..data], &text[data..]);
            let (alone, _) = scrub(text);
            for markup in ["<!-- status -->", "<?app status?>"] {
                let (out, closed) = scrub(&inside(markup));
                let out = String::from_utf8_lossy(&out).replacen(markup, "", 1);
                if closed || out.as_bytes() != alone {
                    *wrong.entry(format!("clean {markup}")).or_default() += 1;
                }
            }
            let pair = format!("password={SECRET}");
            for (case, markup) in [
                ("password in a comment", format!("<!-- {pair} -->")),
                ("password in a pi", format!("<?app {pair}?>")),
            ] {
                let doc = inside(&markup);
                let (out, closed) = scrub(&doc);
                if closed || memchr::memmem::find(&out, SECRET.as_bytes()).is_some() {
                    *wrong.entry(format!("{case} closed {closed}")).or_default() += 1;
                }
                scrub_four_ways(&s, [&first, &mounted], (case, &doc), &[SECRET], &mut kept);
                let [before, after] = [true, false].map(|lookup_first| {
                    let cache = LayerCache::new();
                    let layered = container.open(doc.as_bytes(), &cache).ok()?;
                    let find = || {
                        let at = layered.find(&["Event", "EventData", "Data"]).ok()?;
                        layered.text(at).ok().map(std::borrow::Cow::into_owned)
                    };
                    let early = lookup_first.then(find);
                    let (mut scratch, mut report) = (s.scratch(), s.report());
                    let mut masked = Vec::new();
                    let done =
                        s.scrub_record_with(layered, &mut scratch, &mut report, |at, out| {
                            masked.push((format!("{at:?}"), out));
                        });
                    Some((done, masked, early.unwrap_or_else(find)))
                });
                if before.is_none() || before != after {
                    *wrong.entry(format!("{case} orders differ")).or_default() += 1;
                }
            }
        });
        let clean = "<r><v><!-- status --><w>1</w></v></r>";
        let hand = LayerPlan::from_chain(r#"xml > field("r.v"):ndjson"#, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let got = s.scrub_layered_with(&hand, clean.as_bytes(), &mut scratch, &mut report);
        if got.is_some() {
            wrong.insert(format!("{clean} changed"), 1);
        }
        assert!(wrong.is_empty(), "of {ran} records: {wrong:#?}");
        assert!(kept.is_empty(), "of {ran} records: {kept:#?}");
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus XML document and Windows event roxmltree reads scrubs
    /// without failing closed, with a well-formed declaration at its start
    /// and without, so reading character data joined masks nothing in real
    /// records that reading it value by value doesn't.
    #[test]
    fn no_corpus_document_fails_closed_on_its_own() {
        use crate::scrub::{FIELD_RULE, FindKind};
        let scrubbers = [
            (
                "pairs and PII",
                Scrubber::new(&RuleConfig::default()).unwrap(),
            ),
            ("secrets too", Scrubber::bundled().unwrap()),
        ];
        let mut kept: Vec<_> = scrubbers
            .iter()
            .map(|(_, s)| (s.scratch(), s.report()))
            .collect();
        let mut closed = Vec::new();
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["xml", "xml-lines"], |r| {
            let read = std::str::from_utf8(r.bytes).ok();
            if read.is_none_or(|text| roxmltree::Document::parse(text).is_err()) {
                return;
            }
            for declared in [false, true] {
                let mut doc = Vec::new();
                if declared
                    && !r.bytes.starts_with(b"<?xml")
                    && !r.bytes.starts_with(b"\xEF\xBB\xBF")
                {
                    doc.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
                }
                doc.extend_from_slice(r.bytes);
                for ((who, s), (scratch, report)) in scrubbers.iter().zip(&mut kept) {
                    report.clear();
                    let _ = s.scrub_xml_with(&doc, scratch, report);
                    if report.count(FIELD_RULE, FindKind::Malformed) > 0 {
                        closed.push(format!("{} declared {declared}, {who}", r.at()));
                    }
                }
            }
            ran += 1;
        });
        println!(
            "corpus XML documents roxmltree reads: {ran}, failed closed: {}",
            closed.len()
        );
        assert!(
            closed.is_empty(),
            "{} of {ran}: {:#?}",
            closed.len(),
            &closed[..closed.len().min(10)]
        );
        assert!(ran > 4_000, "only {ran} records");
    }

    /// Every corpus Windows event with a password in text that no element or
    /// attribute holds: beside a child element, in a comment, in CDATA or in a
    /// processing instruction, inside the root, inside a text element, before
    /// the root or after it, or in a DOCTYPE. Scrubbed as XML bytes, as a
    /// layered record's first layer or as XML mounted in a JSON field, the
    /// password never comes back, and a lookup into the mounted XML made
    /// before the scrub or after it changes nothing.
    #[test]
    fn text_no_value_holds_is_masked_or_fails_closed() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let first = LayerPlan::from_chain("xml", &parsers).unwrap();
        let mounted = LayerPlan::from_chain(r#"ndjson > field("doc"):xml"#, &parsers).unwrap();
        let pair = format!("password={SECRET}");
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, leaf| {
            let inside = |markup: &str| format!("{}{markup}{}", &text[..data], &text[data..]);
            let cases = [
                ("mixed", inside(&pair)),
                ("cdata", inside(&format!("<![CDATA[{pair}]]>"))),
                ("comment", inside(&format!("<!-- {pair} -->"))),
                ("pi", inside(&format!("<?app {pair}?>"))),
                (
                    "text element comment",
                    format!("{}<!-- {pair} -->{}", &text[..leaf], &text[leaf..]),
                ),
                ("prolog comment", format!("<!-- {pair} -->{text}")),
                ("prolog pi", format!("<?app {pair}?>{text}")),
                ("epilogue comment", format!("{text}<!-- {pair} -->")),
                ("epilogue pi", format!("{text}<?app {pair}?>")),
                (
                    "doctype",
                    format!("<!DOCTYPE Event [<!ENTITY s \"{pair}\">]>{text}"),
                ),
            ];
            for (case, doc) in &cases {
                scrub_four_ways(&s, [&first, &mounted], (case, doc), &[SECRET], &mut kept);
            }
        });
        assert!(kept.is_empty(), "of {ran} records: {kept:#?}");
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus Windows event with a `Data` element whose `Name`, the
    /// attribute a keyed rule names it by, is a key. Read keyed, the key
    /// becomes the element's key, never a value, so the record fails closed
    /// and the key never comes back, as XML, under a layer, and with its
    /// `EventData` mounted as JSON, where the key is a member's name, alone
    /// and under another plan. `scrub_xml_with` keys `Data` by `Name` itself.
    #[test]
    fn a_secret_a_keyed_rule_names_an_element_by_fails_closed() {
        use crate::record::Xml;
        use crate::xml::Keyed;
        let parsers = stock();
        let s = Scrubber::bundled().unwrap();
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        let plan = LayerPlan::from_chain(r#"xml > field("Event.System"):xml"#, &parsers).unwrap();
        let chain = r#"xml > field("Event.EventData"):ndjson"#;
        let mounted = LayerPlan::from_chain(chain, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let doc = format!(
                "{}<Data Name=\"{KEY}\">1</Data>{}",
                &text[..data],
                &text[data..]
            );
            let holds_key = |out: &[u8]| memchr::memmem::find(out, KEY.as_bytes()).is_some();
            let mut count = |way: &str, shown: bool| {
                if shown {
                    *kept.entry(format!("{way} kept the key")).or_default() += 1;
                }
            };
            let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
            let mut edits = Vec::new();
            let done = s.scrub_record_with(xml, &mut scratch, &mut report, |at, out| {
                edits.push((at, out));
            });
            let mut out = Vec::new();
            let written = done.is_ok() && xml.splice_text(&edits, &mut out).is_ok();
            count("keyed xml", written && holds_key(&out));
            let cache = LayerCache::new();
            let layered = plan.over(xml, &cache);
            let done = s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| {});
            count("keyed under a layer", done.is_ok());
            let cache = LayerCache::new();
            let layered = mounted.over(xml, &cache);
            let done = s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| {});
            count("keyed with EventData as JSON", done.is_ok());
            count("EventData unopened", cache.opened() == 0);
            let (inner, outer) = (LayerCache::new(), LayerCache::new());
            let composed = plan.over(mounted.over(xml, &inner), &outer);
            let done = s.scrub_record_with(composed, &mut scratch, &mut report, |_, _| {});
            count("keyed with EventData as JSON under a plan", done.is_ok());
            count("composed EventData unopened", inner.opened() == 0);
            let out = s.scrub_xml_with(doc.as_bytes(), &mut scratch, &mut report);
            count(
                "scrub_xml_with",
                holds_key(&out.unwrap_or_else(|| doc.as_bytes().to_vec())),
            );
        });
        assert!(kept.is_empty(), "of {ran} records: {kept:#?}");
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus Windows event with a key in a keyed `Data` name, its
    /// `EventData` mounted as JSON, scrubbed three times through one cache.
    /// Each scrub fails closed, and the cache holds the skipped name once,
    /// so the third reads no more names than the first. For the first few, a
    /// visitor of those names walks the record again, and four threads scrub
    /// it at once, each failing closed.
    #[test]
    fn a_reused_cache_holds_each_skipped_name_once() {
        use std::sync::mpsc;
        use std::time::Duration;

        use crate::record::{Walk, Xml};
        use crate::xml::Keyed;
        const CHAIN: &str = r#"xml > field("Event.EventData"):ndjson"#;
        let parsers = stock();
        let s = Scrubber::bundled().unwrap();
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        let plan = LayerPlan::from_chain(CHAIN, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut wrong: BTreeMap<&str, usize> = BTreeMap::new();
        let mut threaded = 0_usize;
        let ran = sampled(|text, data, _| {
            let doc = format!(
                "{}<Data Name=\"{KEY}\">1</Data>{}",
                &text[..data],
                &text[data..]
            );
            let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
            let cache = LayerCache::new();
            let layered = plan.over(xml, &cache);
            let mut names = Vec::new();
            for _ in 0..3 {
                if s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| {})
                    .is_ok()
                {
                    *wrong.entry("kept the key").or_default() += 1;
                }
                let mut n = 0_usize;
                layered.passed_keys(&mut |_| n += 1);
                names.push(n);
            }
            if names[0] == 0 || names.iter().any(|&n| n != names[0]) {
                *wrong.entry("names grew or went missing").or_default() += 1;
            }
            if threaded == 4 {
                return;
            }
            threaded += 1;
            let (tx, rx) = mpsc::channel();
            let owned = doc.clone();
            // A visitor holding the cache's lock would block this thread for good.
            std::thread::spawn(move || {
                let parsers = stock();
                let plan = LayerPlan::from_chain(CHAIN, &parsers).unwrap();
                let rules = [Keyed::new("Event.EventData.Data", "Name")];
                let cache = LayerCache::new();
                let layered = plan.over(Xml::new(owned.as_bytes()).with_keyed(&rules), &cache);
                let mut again = usize::from(layered.walk(|_| {}).is_ok());
                layered.passed_keys(&mut |_| again += usize::from(layered.walk(|_| {}).is_ok()));
                let _ = tx.send(again);
            });
            if rx.recv_timeout(Duration::from_secs(10)).unwrap_or(0) < 2 {
                *wrong.entry("a visitor couldn't walk again").or_default() += 1;
            }
            let cache = LayerCache::new();
            let layered = plan.over(xml, &cache);
            let closed = std::thread::scope(|scope| {
                let threads: [_; 4] = std::array::from_fn(|_| {
                    scope.spawn(|| {
                        let (mut scratch, mut report) = (s.scratch(), s.report());
                        s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| {})
                            .is_err()
                    })
                });
                threads.into_iter().all(|t| t.join().unwrap_or(false))
            });
            if !closed {
                *wrong.entry("a thread kept the key").or_default() += 1;
            }
        });
        assert!(wrong.is_empty(), "of {ran} records: {wrong:#?}");
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus Windows event with two keyed `Data` elements, one named
    /// `api_key:` and the next by a random id, which read as a credential
    /// only when joined. Each key is read on its own, so the clean record
    /// doesn't fail closed, as XML or under a layer. No corpus Windows event
    /// read keyed fails closed where it reads unkeyed.
    #[test]
    fn keyed_names_are_read_one_at_a_time() {
        use crate::record::Xml;
        use crate::xml::Keyed;
        const ID: &str = "Zq7hunXter9Lm2PwB4vK";
        let parsers = stock();
        let s = Scrubber::bundled().unwrap();
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        let plan = LayerPlan::from_chain(r#"xml > field("Event.System"):xml"#, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut closed: BTreeMap<&str, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let pair = format!("<Data Name=\"api_key:\">1</Data><Data Name=\"{ID}\">2</Data>");
            let doc = format!("{}{pair}{}", &text[..data], &text[data..]);
            let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
            if s.scrub_record_with(xml, &mut scratch, &mut report, |_, _| {})
                .is_err()
            {
                *closed.entry("keyed xml").or_default() += 1;
            }
            let cache = LayerCache::new();
            let layered = plan.over(xml, &cache);
            if s.scrub_record_with(layered, &mut scratch, &mut report, |_, _| {})
                .is_err()
            {
                *closed.entry("keyed under a layer").or_default() += 1;
            }
        });
        let mut events = 0_usize;
        corpus::for_each_record_of(&["xml-lines"], |r| {
            let mut read = |xml| s.scrub_record_with(xml, &mut scratch, &mut report, |_, _| {});
            if read(Xml::new(r.bytes)).is_err() {
                return;
            }
            events += 1;
            if read(Xml::new(r.bytes).with_keyed(&rules)).is_err() {
                *closed.entry("corpus event keyed").or_default() += 1;
            }
        });
        println!("corpus Windows events read keyed: {events}");
        assert!(
            closed.is_empty(),
            "of {ran} records failed closed: {closed:#?}"
        );
        assert!(ran >= 1_000, "only {ran} records");
    }

    /// Every corpus Windows event with a `tok_status` element and a
    /// `tok_access` attribute, names a secret rule matches, in its `System`
    /// and its `EventData`, and a `Payload` element holding JSON with a
    /// `tok_status` key. No keyed rule gives those keys, so the event read
    /// keyed fails closed only where it does unkeyed, as XML, with `System`
    /// as an XML layer, with the JSON as a layer, and with `EventData`
    /// mounted as JSON, alone and under the `System` plan.
    #[test]
    fn keys_no_keyed_rule_gives_are_not_read() {
        use crate::record::Xml;
        use crate::xml::Keyed;
        const WAYS: [&str; 5] = [
            "xml",
            "System layer",
            "JSON layer",
            "EventData as JSON",
            "EventData as JSON under System",
        ];
        let parsers = stock();
        let config = "[[rules]]\nid = \"tok\"\nregex = '''tok_[a-z]{6}'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(config).unwrap()).unwrap();
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        let system = LayerPlan::from_chain(r#"xml > field("Event.System"):xml"#, &parsers).unwrap();
        let chain = r#"xml > field("Event.EventData.Payload"):ndjson"#;
        let json = LayerPlan::from_chain(chain, &parsers).unwrap();
        let chain = r#"xml > field("Event.EventData"):ndjson"#;
        let event_data = LayerPlan::from_chain(chain, &parsers).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut closed: BTreeMap<&str, usize> = BTreeMap::new();
        let ran = sampled(|text, data, _| {
            let Some(sys) = text.find("<System>").map(|i| i + "<System>".len()) else {
                *closed.entry("no System").or_default() += 1;
                return;
            };
            let names = r#"<tok_status tok_access="1">1</tok_status>"#;
            let payload = r#"<Data Name="Payload">{"tok_status":1}</Data>"#;
            let doc = format!(
                "{}{names}{}{names}{payload}{}",
                &text[..sys],
                &text[sys..data],
                &text[data..]
            );
            let mut shut = |xml: Xml<'_>| {
                let (at_system, at_json) = (LayerCache::new(), LayerCache::new());
                let (at_data, at_inner, at_outer) =
                    (LayerCache::new(), LayerCache::new(), LayerCache::new());
                let composed = system.over(event_data.over(xml, &at_inner), &at_outer);
                let (system, json) = (system.over(xml, &at_system), json.over(xml, &at_json));
                let event_data = event_data.over(xml, &at_data);
                [
                    s.scrub_record_with(xml, &mut scratch, &mut report, |_, _| {}),
                    s.scrub_record_with(system, &mut scratch, &mut report, |_, _| {}),
                    s.scrub_record_with(json, &mut scratch, &mut report, |_, _| {}),
                    s.scrub_record_with(event_data, &mut scratch, &mut report, |_, _| {}),
                    s.scrub_record_with(composed, &mut scratch, &mut report, |_, _| {}),
                ]
                .map(|done| done.is_err())
            };
            let plain = shut(Xml::new(doc.as_bytes()));
            let keyed = shut(Xml::new(doc.as_bytes()).with_keyed(&rules));
            let cache = LayerCache::new();
            let layered = json.over(Xml::new(doc.as_bytes()).with_keyed(&rules), &cache);
            if layered
                .find(&["Event", "EventData", "Payload", "tok_status"])
                .is_err()
            {
                *closed.entry("JSON layer unopened").or_default() += 1;
            }
            for ((way, plain), keyed) in WAYS.iter().zip(plain).zip(keyed) {
                if keyed && !plain {
                    *closed.entry(way).or_default() += 1;
                }
            }
        });
        assert!(
            closed.is_empty(),
            "of {ran} records failed closed keyed alone: {closed:#?}"
        );
        assert!(ran >= 1_000, "only {ran} records");
    }
}

#[cfg(all(
    feature = "xml",
    feature = "scrub",
    feature = "format-cef",
    feature = "format-syslog",
    feature = "format-kv",
    feature = "format-leef",
    feature = "format-gelf",
    feature = "format-xml"
))]
mod key_names {
    //! A key or field name is a piece of the record as a value is, so one
    //! holding a credential is masked or fails the record closed, in every
    //! format that names its values.

    use std::collections::BTreeMap;

    use super::mounts::cef_of;
    use super::stock;
    use crate::format::xml::{Keyed, Xml as XmlParser, XmlParserConfig};
    use crate::parse::{Fields, Parsed, Parser, Resolve};
    use crate::record::LayerPlan;
    use crate::scrub::{RuleConfig, Scrubber};
    use crate::shared_tests::corpus;

    /// gitleaks' own true positive for its `aws-access-token` rule.
    const KEY: &str = "AKIALALEMEL33243OLIB"; // nosemgrep gitleaks:allow

    /// How a record of a format takes a field named by a key: the record
    /// with it, or `None` when the record isn't one of that format.
    type Inject = fn(&[u8], &str) -> Option<String>;

    /// Each format that names its values, the corpus tags holding records
    /// of it, and how one takes a key.
    fn formats() -> [(&'static str, &'static [&'static str], Inject); 6] {
        [
            ("ndjson", &["json", "ndjson"], json),
            ("gelf", &["json", "ndjson"], gelf),
            ("kv", &["kv"], kv),
            ("cef", &["syslog", "cef"], cef),
            ("leef", &["leef"], leef),
            ("xml", &["xml-lines"], xml),
        ]
    }

    fn utf8(record: &[u8]) -> Option<&str> {
        std::str::from_utf8(record)
            .ok()
            .filter(|t| !t.chars().any(|c| c.is_control() && c != '\t'))
    }

    /// A JSON object with `key` as its first member.
    fn json(record: &[u8], key: &str) -> Option<String> {
        json_with(record, &[key])
    }

    /// A JSON object with `keys`, written as JSON writes them, as its first
    /// members.
    fn json_with(record: &[u8], keys: &[&str]) -> Option<String> {
        let text = std::str::from_utf8(record).ok()?.trim();
        let rest = text.strip_prefix('{')?;
        let comma = if rest.trim_start().starts_with('}') {
            ""
        } else {
            ","
        };
        let members: Vec<String> = keys.iter().map(|k| format!("\"{k}\":1")).collect();
        let doc = format!("{{{}{comma}{rest}", members.join(","));
        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&doc).ok()?;
        Some(doc)
    }

    /// Every corpus JSON object given a key holding a line break that a rule
    /// matches across, and apart, two keys the rule matches only across the
    /// line between them. The first fails closed as raw JSON and through its
    /// layer, and the second doesn't, where the object alone doesn't.
    #[test]
    fn each_name_is_read_whole_and_alone() {
        use crate::scrub::{FIELD_RULE, FindKind};
        let rule = "[[rules]]\nid = \"tok\"\nregex = '''tok\\s+abcdef'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rule).unwrap()).unwrap();
        let plan = LayerPlan::from_chain("ndjson", &stock()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut closed = |doc: &str| {
            [true, false].map(|raw| {
                report.clear();
                if raw {
                    s.scrub_json_with(doc.as_bytes(), &mut scratch, &mut report);
                } else {
                    s.scrub_layered_with(&plan, doc.as_bytes(), &mut scratch, &mut report);
                }
                report.count(FIELD_RULE, FindKind::Malformed) > 0
            })
        };
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let (Some(inside), Some(between)) = (
                json_with(r.bytes, &[r"tok\nabcdef"]),
                json_with(r.bytes, &["aaaaaaatok", "abcdefaaaa"]),
            ) else {
                return;
            };
            if closed(std::str::from_utf8(r.bytes).unwrap_or_default()) != [false, false] {
                return;
            }
            ran += 1;
            for (way, inside, between) in ["raw", "layered"]
                .into_iter()
                .zip(closed(&inside))
                .zip(closed(&between))
                .map(|((w, i), b)| (w, i, b))
            {
                if !inside {
                    *wrong
                        .entry(format!("{way} kept a break inside a key"))
                        .or_default() += 1;
                }
                if between {
                    *wrong
                        .entry(format!("{way} read across two keys"))
                        .or_default() += 1;
                }
            }
        });
        assert!(wrong.is_empty(), "of {ran} objects: {wrong:#?}");
        assert!(ran >= 50, "only {ran} objects");
    }

    /// A GELF message holding the record's text, with the key as an
    /// additional field.
    fn gelf(record: &[u8], key: &str) -> Option<String> {
        let text = serde_json::to_string(utf8(record)?).ok()?;
        Some(format!(
            r#"{{"version":"1.1","host":"web01","short_message":{text},"_{key}":1}}"#
        ))
    }

    fn kv(record: &[u8], key: &str) -> Option<String> {
        Some(format!("{} {key}=1", utf8(record)?))
    }

    fn cef(record: &[u8], key: &str) -> Option<String> {
        cef_of(record).map(|cef| format!("{cef} {key}=1"))
    }

    /// The record's LEEF from `LEEF:` on, with the key after its last
    /// attribute in the delimiter its header names.
    fn leef(record: &[u8], key: &str) -> Option<String> {
        let text = utf8(record)?;
        let leef = &text[text.find("LEEF:")?..];
        let delimiter = if leef.starts_with("LEEF:2.0|") {
            let spec = leef.split('|').nth(5)?;
            match spec.strip_prefix("0x").or_else(|| spec.strip_prefix('x')) {
                Some(hex) => char::from(u8::from_str_radix(hex, 16).ok()?),
                None => spec.chars().next().unwrap_or('\t'),
            }
        } else {
            '\t'
        };
        Some(format!("{}{delimiter}{key}=1", leef.trim_end()))
    }

    /// A Windows event with a `Data` element its keyed rule names by the key.
    fn xml(record: &[u8], key: &str) -> Option<String> {
        xml_with(record, &[key])
    }

    /// A Windows event with a `Data` element its keyed rule names by each of
    /// `keys`.
    fn xml_with(record: &[u8], keys: &[&str]) -> Option<String> {
        let text = utf8(record)?;
        let data = text.find("<EventData>")? + "<EventData>".len();
        let mut doc = text[..data].to_owned();
        for key in keys {
            doc.push_str("<Data Name=\"");
            doc.push_str(key);
            doc.push_str("\">1</Data>");
        }
        doc.push_str(&text[data..]);
        Some(doc)
    }

    /// The parser each format names, keyed XML's by `Data`'s `Name`.
    fn parser(name: &str) -> std::sync::Arc<dyn Parser> {
        if name == "xml" {
            let mut config = XmlParserConfig::default();
            config
                .keyed
                .push(Keyed::new("Event.EventData.Data", "Name"));
            return std::sync::Arc::new(XmlParser::from_config("xml", &config).unwrap());
        }
        stock().resolve(name, None).unwrap()
    }

    /// Whether `fields` hold a name of `key`.
    fn named(fields: &Fields<'_>, key: &str) -> bool {
        fields.iter().any(|(n, _)| n.contains(key))
    }

    fn holds(out: &[u8], key: &str) -> bool {
        memchr::memmem::find(out, key.as_bytes()).is_some()
    }

    fn holds_key(out: &[u8]) -> bool {
        holds(out, KEY)
    }

    /// Every corpus record of each format that names its values, given a
    /// field named by an AWS key: through the format's layer and through
    /// its parser's fields, and a JSON object through its raw bytes and as
    /// a `serde_json::Value` too. Each is masked or fails closed, so the key
    /// never comes back.
    #[test]
    fn a_key_holding_a_secret_never_comes_back() {
        let s = Scrubber::bundled().unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut kept: BTreeMap<String, usize> = BTreeMap::new();
        let mut ran: BTreeMap<&str, usize> = BTreeMap::new();
        for (format, tags, inject) in formats() {
            let parser = parser(format);
            let plan = (format != "xml").then(|| LayerPlan::from_chain(format, &stock()).unwrap());
            corpus::for_each_record_of(tags, |r| {
                let Some(doc) = inject(r.bytes, KEY) else {
                    return;
                };
                let mut fields = Fields::new();
                let parsed = parser.parse(doc.as_bytes(), &mut fields);
                if !parsed.is_ok_and(|p| p != Parsed::NoMatch) || !named(&fields, KEY) {
                    return;
                }
                *ran.entry(format).or_default() += 1;
                let mut count = |path: &str, shown: bool| {
                    if shown {
                        *kept.entry(format!("{format} {path}")).or_default() += 1;
                    }
                };
                s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
                let shown = fields
                    .iter()
                    .any(|(n, v)| n.contains(KEY) || holds_key(&v.bytes));
                count("fields", shown);
                if let Some(plan) = &plan {
                    let out = s.scrub_layered_with(plan, doc.as_bytes(), &mut scratch, &mut report);
                    count(
                        "layered",
                        holds_key(out.as_deref().unwrap_or(doc.as_bytes())),
                    );
                }
                if format == "ndjson" {
                    let out = s.scrub_json_with(doc.as_bytes(), &mut scratch, &mut report);
                    count(
                        "json bytes",
                        holds_key(out.as_deref().unwrap_or(doc.as_bytes())),
                    );
                    let mut value: serde_json::Value = serde_json::from_str(&doc).unwrap();
                    s.scrub_value_with(&mut value, &mut scratch, &mut report);
                    count("serde value", value.to_string().contains(KEY));
                }
            });
        }
        println!("records that took the key: {ran:?}");
        assert!(kept.is_empty(), "of {ran:?} records: {kept:#?}");
        for (format, _, _) in formats() {
            let n = ran.get(format).copied().unwrap_or(0);
            assert!(n >= 5, "only {n} {format} records took the key");
        }
    }

    /// gitleaks' `aws-access-token` true positive with its last letter changed.
    const KEY2: &str = "AKIALALEMEL33243OLIZ"; // nosemgrep gitleaks:allow

    /// How many masks `out` holds where it is what `doc` fails closed as: lists
    /// and objects of the same sizes, and every name and value masked.
    fn stands_in(doc: &serde_json::Value, out: &serde_json::Value, mask: &str) -> Option<u32> {
        use serde_json::Value;
        // Each list's and object's size, the names and values, and whether all are masks.
        let read = |v: &Value| {
            let (mut todo, mut sizes, mut held, mut only) = (vec![v], Vec::new(), 0, true);
            while let Some(v) = todo.pop() {
                match v {
                    Value::Array(items) => {
                        sizes.push((true, items.len()));
                        todo.extend(items);
                    }
                    Value::Object(map) => {
                        sizes.push((false, map.len()));
                        held += u32::try_from(map.len()).unwrap();
                        only &= map.keys().all(|k| k.starts_with(mask));
                        todo.extend(map.values());
                    }
                    v => {
                        held += 1;
                        only &= v == mask;
                    }
                }
            }
            // The masks sort apart from the names they stand for.
            sizes.sort_unstable();
            (sizes, held, only)
        };
        let ((was, ..), (sizes, held, only)) = (read(doc), read(out));
        (out.is_object() && was == sizes && only).then_some(held)
    }

    /// Every corpus JSON object as a `serde_json::Value`, given one key
    /// holding a secret, two, or one beside a key that is the mask, at its
    /// top or one object down. One is renamed and every other key stays.
    /// Two can't both become the mask, so the whole value fails closed, in
    /// place and as a copy alike. Under observe each is left alone.
    #[test]
    fn two_keys_one_mask_fail_the_value_closed() {
        use serde_json::Value;

        use crate::scrub::{FIELD_RULE, FindKind, Redaction, ScrubRules};
        let s = Scrubber::bundled().unwrap();
        let observe = ScrubRules::bundled()
            .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
            .unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mask = {
            let mut one = serde_json::json!({ KEY: 1 });
            s.scrub_value_with(&mut one, &mut scratch, &mut report);
            one.as_object()
                .and_then(|m| m.keys().next().cloned())
                .unwrap()
        };
        // The value, scrubbed in place, scrubbed as a copy, whether both
        // counted alike, its malformed count and how many rows counted.
        let mut scrub = |s: &Scrubber, doc: &str| {
            let value: Value = serde_json::from_str(doc).unwrap();
            let mut copy_report = s.report();
            let copy = s
                .scrub_with(&value, &mut scratch, &mut copy_report)
                .into_owned();
            report.clear();
            let mut in_place = value.clone();
            s.scrub_value_with(&mut in_place, &mut scratch, &mut report);
            let alike = report.entries().eq(copy_report.entries());
            let malformed = report.count(FIELD_RULE, FindKind::Malformed);
            (
                value,
                in_place,
                copy,
                alike,
                malformed,
                report.entries().count(),
            )
        };
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut fault = |what: &str| *wrong.entry(what.to_owned()).or_default() += 1;
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let (Some(one), Some(two), Some(beside)) = (
                json_with(r.bytes, &[KEY]),
                json_with(r.bytes, &[KEY, KEY2]),
                json_with(r.bytes, &[KEY, &mask]),
            ) else {
                return;
            };
            ran += 1;
            let (doc, out, copy, alike, malformed, _) = scrub(&s, &one);
            let kept = doc
                .as_object()
                .zip(out.as_object())
                .is_some_and(|(doc, out)| {
                    out.len() == doc.len()
                        && out.contains_key(&mask)
                        && doc
                            .keys()
                            .filter(|k| *k != KEY)
                            .all(|k| out.contains_key(k))
                });
            if !kept || copy != out || !alike || malformed != 1 {
                fault("one key lost a value or wasn't masked");
            }
            for (how, doc) in [("two keys", two), ("beside the mask", beside)] {
                for (depth, doc) in [
                    ("top", doc.clone()),
                    ("nested", format!("{{\"event\":{doc}}}")),
                ] {
                    let (was, out, copy, alike, malformed, rows) = scrub(&s, &doc);
                    let closed = stands_in(&was, &out, &mask).filter(|_| copy == out);
                    if closed != Some(malformed) || !alike || rows != 1 {
                        fault(&format!("{how} at the {depth} didn't fail closed"));
                    }
                    let (doc, out, copy, _, _, _) = scrub(&observe, &doc);
                    if out != doc || copy != doc {
                        fault(&format!("{how} at the {depth} changed under observe"));
                    }
                }
            }
        });
        assert!(wrong.is_empty(), "of {ran} objects: {wrong:#?}");
        assert!(ran >= 50, "only {ran} objects");
    }

    /// Every corpus JSON object given the mask as a key, under a rule that
    /// matches the mask, keeps every key and fails nothing closed, scrubbed
    /// once and again. A secret key beside the mask still fails it closed.
    #[test]
    fn a_rule_matching_the_mask_keeps_a_lone_mask_key() {
        use serde_json::Value;

        use crate::scrub::{FIELD_RULE, FindKind};
        let rule = "[[rules]]\nid = \"red\"\nregex = '''REDACTED'''\n";
        let s = Scrubber::new(&RuleConfig::from_toml(rule).unwrap()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mask = {
            let mut one = serde_json::json!({ "REDACTED": 1 });
            s.scrub_value_with(&mut one, &mut scratch, &mut report);
            one.as_object()
                .and_then(|m| m.keys().next().cloned())
                .unwrap()
        };
        let mut scrub = |value: &mut Value| {
            report.clear();
            s.scrub_value_with(value, &mut scratch, &mut report);
            report.count(FIELD_RULE, FindKind::Malformed)
        };
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut fault = |what: &str| *wrong.entry(what.to_owned()).or_default() += 1;
        let mut ran = 0_usize;
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let (Some(lone), Some(beside)) = (
                json_with(r.bytes, &[&mask]),
                json_with(r.bytes, &["REDACTED1", &mask]),
            ) else {
                return;
            };
            ran += 1;
            let doc: Value = serde_json::from_str(&lone).unwrap();
            let mut out = doc.clone();
            for pass in ["first", "second"] {
                let malformed = scrub(&mut out);
                let kept = doc
                    .as_object()
                    .zip(out.as_object())
                    .is_some_and(|(doc, out)| doc.keys().all(|k| out.contains_key(k)));
                if !kept || malformed != 0 {
                    fault(&format!(
                        "a lone mask key failed closed on the {pass} scrub"
                    ));
                }
            }
            let doc: Value = serde_json::from_str(&beside).unwrap();
            let mut out = doc.clone();
            let malformed = scrub(&mut out);
            if stands_in(&doc, &out, &mask) != Some(malformed) {
                fault("a secret key beside the mask didn't fail closed");
            }
        });
        assert!(wrong.is_empty(), "of {ran} objects: {wrong:#?}");
        assert!(ran >= 50, "only {ran} objects");
    }

    /// Every field name each format's parser writes from the corpus, and
    /// every key of a corpus JSON object, reads as no secret under the
    /// default rules or gitleaks', so reading names fails no corpus record
    /// closed.
    #[test]
    fn no_corpus_name_reads_as_a_secret() {
        let scrubbers = [
            Scrubber::bundled().unwrap(),
            Scrubber::new(&RuleConfig::default()).unwrap(),
        ];
        let mut scratch: Vec<_> = scrubbers.iter().map(Scrubber::scratch).collect();
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        let mut names = 0_usize;
        let mut read = |name: &str| {
            names += 1;
            for (s, scratch) in scrubbers.iter().zip(&mut scratch) {
                if !s.find_with(name.as_bytes(), scratch).is_empty() {
                    *found.entry(name.to_owned()).or_default() += 1;
                }
            }
        };
        for (format, tags, _) in formats() {
            let parser = parser(format);
            corpus::for_each_record_of(tags, |r| {
                let mut fields = Fields::new();
                if parser.parse(r.bytes, &mut fields).is_ok() {
                    fields.iter().for_each(|(n, _)| read(n));
                }
            });
        }
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(r.bytes) else {
                return;
            };
            let mut todo = vec![&value];
            while let Some(v) = todo.pop() {
                match v {
                    serde_json::Value::Object(map) => {
                        map.keys().for_each(|k| read(k));
                        todo.extend(map.values());
                    }
                    serde_json::Value::Array(items) => todo.extend(items),
                    _ => {}
                }
            }
        });
        println!("corpus names read: {names}");
        assert!(found.is_empty(), "of {names} names: {found:#?}");
        assert!(names >= 10_000, "only {names} names");
    }

    /// Every key of every field name each format's parser and the syslog
    /// parser write from the corpus, and every key of a corpus JSON object,
    /// reads as no personal data or credential pair, so reading names masks
    /// and fails nothing in real records. Read whole, an RFC 5424 name such
    /// as `structured_data.exampleSDID@32473.iut` would read as an address.
    #[test]
    fn no_corpus_name_key_reads_as_personal_data() {
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        let (mut keys, mut whole) = (0_usize, 0_usize);
        let mut read = |name: &str, split: bool| {
            if split {
                let changed = s
                    .scrub_text_with(name.as_bytes(), &mut scratch, &mut report)
                    .is_some();
                whole += usize::from(changed);
            }
            let parts: Vec<String> = if split {
                crate::path::keys(name).map(String::from).collect()
            } else {
                vec![name.to_owned()]
            };
            for key in parts {
                keys += 1;
                if s.scrub_text_with(key.as_bytes(), &mut scratch, &mut report)
                    .is_some()
                {
                    *found.entry(key).or_default() += 1;
                }
            }
        };
        let syslog = stock().resolve("syslog", None).unwrap();
        let parsers = formats()
            .into_iter()
            .map(|(format, tags, _)| (parser(format), tags))
            .chain([(syslog, &["syslog", "mixed", "text"][..])]);
        for (parser, tags) in parsers {
            corpus::for_each_record_of(tags, |r| {
                let mut fields = Fields::new();
                if parser.parse(r.bytes, &mut fields).is_ok() {
                    fields.iter().for_each(|(n, _)| read(n, true));
                }
            });
        }
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(r.bytes) else {
                return;
            };
            let mut todo = vec![&value];
            while let Some(v) = todo.pop() {
                match v {
                    serde_json::Value::Object(map) => {
                        map.keys().for_each(|k| read(k, false));
                        todo.extend(map.values());
                    }
                    serde_json::Value::Array(items) => todo.extend(items),
                    _ => {}
                }
            }
        });
        println!("corpus name keys read: {keys}, names that read whole as data: {whole}");
        assert!(found.is_empty(), "of {keys} keys: {found:#?}");
        assert!(keys >= 50_000, "only {keys} keys");
        assert!(whole > 0, "no RFC 5424 name read whole as an address");
    }

    /// An address no corpus record holds, and a second.
    const ADDRESS: &str = "nina.watts@example.org";
    const ADDRESS2: &str = "omar.diaz@example.net";

    /// What one way got wrong with a name holding [`ADDRESS`]: it kept the
    /// address, failed closed where `takes_text` says the name can hold the
    /// token or didn't where it can't, or counted no address.
    fn verdict(
        out: &[u8],
        report: &crate::scrub::Report,
        takes_text: bool,
    ) -> impl Iterator<Item = &'static str> {
        use crate::scrub::{FIELD_RULE, FindKind};
        let closed = report.count(FIELD_RULE, FindKind::Malformed) > 0;
        let wrong_close = if closed {
            "failed closed"
        } else {
            "didn't fail closed"
        };
        [
            holds(out, ADDRESS).then_some("kept the address"),
            (closed == takes_text).then_some(wrong_close),
            (takes_text && report.count("email", FindKind::Redacted) == 0)
                .then_some("counted no address"),
        ]
        .into_iter()
        .flatten()
    }

    /// Every corpus record of each format that names its values, given a
    /// field named by an address. Where a write-back can hold text in the
    /// name, a key of a field's name in its fields, a JSON key, or the
    /// attribute a keyed rule names an XML element by, the address becomes
    /// the email token, counted, and the record doesn't fail closed. A
    /// parser's name in its layer can't take text, so that record fails
    /// closed. The address never comes back, and what does scrubs again
    /// unchanged.
    #[test]
    fn a_key_holding_an_address_is_masked_in_place_or_fails_closed() {
        use crate::record::Xml;
        let s = Scrubber::bundled().unwrap();
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut ran: BTreeMap<&str, usize> = BTreeMap::new();
        for (format, tags, inject) in formats() {
            let parser = parser(format);
            let plan = (format != "xml").then(|| LayerPlan::from_chain(format, &stock()).unwrap());
            corpus::for_each_record_of(tags, |r| {
                let Some(doc) = inject(r.bytes, ADDRESS) else {
                    return;
                };
                let mut fields = Fields::new();
                let parsed = parser.parse(doc.as_bytes(), &mut fields);
                if !parsed.is_ok_and(|p| p != Parsed::NoMatch) || !named(&fields, ADDRESS) {
                    return;
                }
                *ran.entry(format).or_default() += 1;
                let mut faults: Vec<(&str, &str)> = Vec::new();
                report.clear();
                s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
                let names: String = fields.iter().map(|(n, _)| n).collect();
                faults.extend(verdict(names.as_bytes(), &report, true).map(|f| ("fields", f)));
                report.clear();
                if s.scrub_fields_with(&mut fields, &mut scratch, &mut report) {
                    faults.push(("fields", "changed again"));
                }
                if let Some(plan) = &plan {
                    report.clear();
                    let out = s.scrub_layered_with(plan, doc.as_bytes(), &mut scratch, &mut report);
                    let out = out.unwrap_or_else(|| doc.clone().into_bytes());
                    // An NDJSON layer is raw JSON, whose keys take text.
                    let takes_text = format == "ndjson";
                    faults.extend(verdict(&out, &report, takes_text).map(|f| ("layered", f)));
                    report.clear();
                    let again = s.scrub_layered_with(plan, &out, &mut scratch, &mut report);
                    if takes_text && again.is_some() {
                        faults.push(("layered", "changed again"));
                    }
                }
                if format == "ndjson" {
                    report.clear();
                    let out = s.scrub_json_with(doc.as_bytes(), &mut scratch, &mut report);
                    let out = out.unwrap_or_else(|| doc.clone().into_bytes());
                    faults.extend(verdict(&out, &report, true).map(|f| ("json bytes", f)));
                    report.clear();
                    if s.scrub_json_with(&out, &mut scratch, &mut report).is_some() {
                        faults.push(("json bytes", "changed again"));
                    }
                    let mut value: serde_json::Value = serde_json::from_str(&doc).unwrap();
                    report.clear();
                    s.scrub_value_with(&mut value, &mut scratch, &mut report);
                    let out = value.to_string();
                    faults
                        .extend(verdict(out.as_bytes(), &report, true).map(|f| ("serde value", f)));
                }
                if format == "xml" {
                    let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
                    let mut edits = Vec::new();
                    report.clear();
                    let done = s.scrub_record_with(xml, &mut scratch, &mut report, |at, out| {
                        edits.push((at, out));
                    });
                    let mut out = Vec::new();
                    if done.is_err() || xml.splice_text(&edits, &mut out).is_err() {
                        faults.push(("keyed xml", "failed closed"));
                    } else {
                        faults.extend(verdict(&out, &report, true).map(|f| ("keyed xml", f)));
                        if !holds(&out, "Name=\"[EMAIL_REDACTED]\"") {
                            faults.push(("keyed xml", "masked the name elsewhere"));
                        }
                        let again = Xml::new(&out).with_keyed(&rules);
                        let mut more = 0_usize;
                        let done = s.scrub_record_with(again, &mut scratch, &mut report, |_, _| {
                            more += 1;
                        });
                        if done.is_err() || more > 0 {
                            faults.push(("keyed xml", "changed again"));
                        }
                    }
                }
                for (path, what) in faults {
                    *wrong.entry(format!("{format} {path}: {what}")).or_default() += 1;
                }
            });
        }
        println!("records that took the address: {ran:?}");
        assert!(wrong.is_empty(), "of {ran:?} records: {wrong:#?}");
        for format in ["ndjson", "gelf", "kv", "xml"] {
            let n = ran.get(format).copied().unwrap_or(0);
            assert!(n >= 5, "only {n} {format} records took the address");
        }
    }

    /// Every corpus JSON object and Windows event given two names that the
    /// email check writes alike. Read as one, either would hide the other, so
    /// raw JSON and a `serde_json::Value` fail closed as an object, and
    /// the keyed event fails.
    /// One address twice is two keys alike before, which stay so, and a
    /// hashed token keeps two addresses apart.
    #[test]
    fn two_names_masked_alike_fail_the_record_closed() {
        use crate::record::Xml;
        use crate::scrub::{FIELD_RULE, FindKind, HashKey, Redaction, ScrubRules};
        let s = Scrubber::bundled().unwrap();
        let hashed = ScrubRules::bundled()
            .and_then(|rules| {
                let key = HashKey::new(*b"two-names-hash-key").unwrap();
                rules.policy().redaction(Redaction::Hash(key)).build()
            })
            .unwrap();
        let rules = [Keyed::new("Event.EventData.Data", "Name")];
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let mask = "[CREDENTIAL_FIELD_REDACTED]";
        let mut wrong: BTreeMap<String, usize> = BTreeMap::new();
        let mut fault = |what: &str| *wrong.entry(what.to_owned()).or_default() += 1;
        let held = |out: &[u8]| holds(out, ADDRESS) || holds(out, ADDRESS2);
        let (mut objects, mut events) = (0_usize, 0_usize);
        corpus::for_each_record_of(&["json", "ndjson"], |r| {
            let Some(doc) = json_with(r.bytes, &[ADDRESS, ADDRESS2]) else {
                return;
            };
            objects += 1;
            report.clear();
            let out = s.scrub_json_with(doc.as_bytes(), &mut scratch, &mut report);
            let closed = report.count(FIELD_RULE, FindKind::Malformed) > 0;
            if !closed || out.is_none_or(|out| held(&out)) {
                fault("raw json didn't fail closed");
            }
            let was: serde_json::Value = serde_json::from_str(&doc).unwrap();
            let mut value = was.clone();
            report.clear();
            s.scrub_value_with(&mut value, &mut scratch, &mut report);
            let malformed = report.count(FIELD_RULE, FindKind::Malformed);
            if stands_in(&was, &value, mask) != Some(malformed) {
                fault("a serde value didn't fail closed as an object");
            }
            let mut value: serde_json::Value = serde_json::from_str(&doc).unwrap();
            hashed.scrub_value_with(&mut value, &mut scratch, &mut report);
            if !value.is_object() || held(value.to_string().as_bytes()) {
                fault("hashed tokens didn't keep two addresses apart");
            }
        });
        corpus::for_each_record_of(&["xml-lines"], |r| {
            let (Some(two), Some(twice)) = (
                xml_with(r.bytes, &[ADDRESS, ADDRESS2]),
                xml_with(r.bytes, &[ADDRESS, ADDRESS]),
            ) else {
                return;
            };
            let mut read = |doc: &str| {
                let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
                let mut edits = Vec::new();
                let done = s.scrub_record_with(xml, &mut scratch, &mut report, |at, out| {
                    edits.push((at, out));
                });
                let mut out = Vec::new();
                (done.is_ok() && xml.splice_text(&edits, &mut out).is_ok()).then_some(out)
            };
            let Ok(alone) = std::str::from_utf8(r.bytes) else {
                return;
            };
            if read(alone).is_none() {
                return;
            }
            events += 1;
            if read(&two).is_some() {
                fault("two keyed names alike didn't fail closed");
            }
            if read(&twice).is_none_or(|out| held(&out)) {
                fault("one keyed name twice failed closed or kept it");
            }
        });
        assert!(
            wrong.is_empty(),
            "of {objects} objects, {events} events: {wrong:#?}"
        );
        assert!(objects >= 50, "only {objects} objects");
        assert!(events >= 1_000, "only {events} events");
    }
}

#[cfg(all(feature = "xml", feature = "scrub", feature = "format-cef"))]
mod cef_write_back {
    //! A value a CEF layer read with a backslash that escapes nothing is owned,
    //! so the write-back finds it by where CEF read it, and writes it escaped.

    use std::sync::Arc;

    use super::stock;
    use crate::record::{LayerCache, LayerPlan, Record};
    use crate::scrub::{RuleConfig, Scrubber};

    const HEAD: &str = "CEF:0|Acme|Gate|1.0|100|login|5|src=10.0.0.1";

    /// The record with `cef` as the text of one XML element.
    fn xml(cef: &str) -> String {
        format!(
            "<r><v>{}</v></r>",
            cef.replace('&', "&amp;").replace('<', "&lt;")
        )
    }

    /// `edit` written back over the CEF value at `path`.
    fn splice(record: &str, path: &[&str], edit: &str) -> Option<String> {
        let parsers = stock();
        let layers = LayerPlan::from_chain(r#"xml > field("r.v"):cef"#, &parsers).unwrap();
        let cache = LayerCache::new();
        let layered = layers.open(record.as_bytes(), &cache).unwrap();
        let at = layered.find(path).unwrap();
        let mut out = Vec::new();
        layered.splice(&[(at, edit.as_bytes())], &mut out).ok()?;
        Some(String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_value_with_a_lone_backslash_is_written_back_escaped() {
        // Windows paths in a message, a quoted word, and an escape beside both.
        for (ext, edit, want) in [
            (
                r"msg=Logon C:\Users\bob failed act=allow",
                r"Logon C:\Users\[USER] failed",
                r"msg=Logon C:\\Users\\[USER] failed act=allow",
            ),
            (
                r#"msg=said \"hi\" to C:\Temp act=allow"#,
                r#"said \"hi\" to C:\[PATH]"#,
                r#"msg=said \\"hi\\" to C:\\[PATH] act=allow"#,
            ),
            (
                r"msg=a\=b C:\x\=y act=allow",
                r"a=b C:\[X]=y",
                r"msg=a\=b C:\\[X]\=y act=allow",
            ),
        ] {
            let record = xml(&format!("{HEAD} {ext}"));
            let out = splice(&record, &["r", "v", "msg"], edit);
            assert_eq!(out, Some(xml(&format!("{HEAD} {want}"))), "{ext}");
        }
    }

    /// Cef that counts how often the write-back asks it where fields were read.
    struct Counting {
        inner: crate::format::cef::Cef,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl crate::parse::Parser for Counting {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn tier(&self) -> crate::parse::Tier {
            self.inner.tier()
        }
        fn signature(&self) -> &crate::strmatch::Signature {
            self.inner.signature()
        }
        fn hands_on_body(&self) -> bool {
            self.inner.hands_on_body()
        }
        fn escape_value(
            &self,
            input: &[u8],
            field: usize,
            at: std::ops::Range<usize>,
            value: &[u8],
            out: &mut Vec<u8>,
        ) -> Option<std::ops::Range<usize>> {
            self.inner.escape_value(input, field, at, value, out)
        }
        fn locate_all(&self, input: &[u8]) -> Option<Vec<std::ops::Range<usize>>> {
            self.asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.locate_all(input)
        }
        fn parse<'a>(
            &self,
            input: &'a [u8],
            out: &mut dyn crate::parse::FieldSink<'a>,
        ) -> Result<crate::parse::Parsed, crate::parse::ParseError> {
            self.inner.parse(input, out)
        }
    }

    /// Many values replaced in one record ask where the fields were read once,
    /// so the work grows with the record and not with the edits.
    #[test]
    fn the_write_back_locates_the_fields_once_a_record() {
        use crate::parse::Parsers;
        for pairs in [8_usize, 64, 512] {
            // Alternating a value the parser lends and one it decodes.
            let ext: Vec<String> = (0..pairs)
                .map(|i| {
                    if i % 2 == 0 {
                        format!("k{i}=plain{i}")
                    } else {
                        format!(r"k{i}=C:\Users\u{i}")
                    }
                })
                .collect();
            let record = xml(&format!("{HEAD} {}", ext.join(" ")));
            let counting = Arc::new(Counting {
                inner: crate::format::cef::Cef::new(),
                asked: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut parsers = Parsers::new();
            parsers.register(counting.clone()).unwrap();
            let layers = LayerPlan::from_chain(r#"xml > field("r.v"):cef"#, &parsers).unwrap();
            let cache = LayerCache::new();
            let layered = layers.open(record.as_bytes(), &cache).unwrap();
            let edits: Vec<_> = (0..pairs)
                .map(|i| {
                    let key = format!("k{i}");
                    let at = layered.find(&["r", "v", key.as_str()]).unwrap();
                    (at, format!("[M{i}]"))
                })
                .collect();
            let mut out = Vec::new();
            layered.splice(&edits, &mut out).unwrap();
            let out = String::from_utf8(out).unwrap();
            let want: Vec<String> = (0..pairs).map(|i| format!("k{i}=[M{i}]")).collect();
            assert_eq!(out, xml(&format!("{HEAD} {}", want.join(" "))), "{pairs}");
            let asked = counting.asked.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(asked, 1, "{pairs} edits");
        }
    }

    #[test]
    fn a_header_field_with_a_lone_backslash_is_written_back_escaped() {
        let record = xml(r"CEF:0|Acme|Gate|1.0|100|C:\Users\bob logged in|5|src=10.0.0.1");
        let out = splice(&record, &["r", "v", "name"], r"C:\Users\[USER] logged in");
        assert_eq!(
            out,
            Some(xml(
                r"CEF:0|Acme|Gate|1.0|100|C:\\Users\\[USER] logged in|5|src=10.0.0.1"
            ))
        );
    }

    /// A password inside a message that holds a Windows path is masked in
    /// place, and the record isn't masked whole.
    #[test]
    fn a_secret_in_a_message_with_a_windows_path_is_masked_in_place() {
        let parsers = stock();
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let layers = LayerPlan::from_chain(r#"xml > field("r.v"):cef"#, &parsers).unwrap();
        let record = xml(&format!(
            r"{HEAD} msg=Logon C:\Users\bob password: hunter2 failed act=allow"
        ));
        let out = s
            .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
            .map(|out| String::from_utf8(out).unwrap());
        assert_eq!(
            out,
            Some(xml(&format!(
                r"{HEAD} msg=Logon C:\\Users\\bob password: [CREDENTIAL_FIELD_REDACTED] failed act=allow"
            )))
        );
    }
}

#[cfg(all(feature = "xml", feature = "format-leef", feature = "format-syslog"))]
mod lone_backslash {
    //! A value read with a backslash that escapes nothing is written back
    //! where it was read, in each format's own escaping.

    use super::stock;
    use crate::record::{LayerCache, LayerPlan, Record};

    fn xml(text: &str) -> String {
        format!(
            "<r><v>{}</v></r>",
            text.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        )
    }

    /// `edit` written back over the value at `path` of the layer `chain` reads.
    fn splice(chain: &str, record: &str, path: &[&str], edit: &str) -> Option<String> {
        let parsers = stock();
        let layers = LayerPlan::from_chain(chain, &parsers).unwrap();
        let cache = LayerCache::new();
        let layered = layers.open(record.as_bytes(), &cache).unwrap();
        let at = layered.find(path).unwrap();
        let mut out = Vec::new();
        layered.splice(&[(at, edit.as_bytes())], &mut out).ok()?;
        Some(String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_leef_attribute_with_a_windows_path_is_written_back() {
        let record =
            xml("LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.1\tfile=C:\\Users\\bob\tact=allow");
        let out = splice(
            r#"xml > field("r.v"):leef"#,
            &record,
            &["r", "v", "file"],
            r"C:\Users\[USER]",
        );
        assert_eq!(
            out,
            Some(xml(
                "LEEF:1.0|Acme|Gate|1.0|login|src=10.0.0.1\tfile=C:\\Users\\[USER]\tact=allow"
            ))
        );
    }

    #[test]
    fn a_syslog_structured_data_value_with_a_windows_path_is_written_back() {
        let head = "<165>1 2026-01-15T09:00:01Z host app 1 ID1";
        let record = xml(&format!(r#"{head} [meta path="C:\Users\bob" n="1"] hello"#));
        let out = splice(
            r#"xml > field("r.v"):syslog"#,
            &record,
            &["r", "v", "structured_data", "meta", "path"],
            r"C:\Users\[USER]",
        );
        assert_eq!(
            out,
            Some(xml(&format!(
                r#"{head} [meta path="C:\\Users\\[USER\]" n="1"] hello"#
            )))
        );
    }

    /// A value that holds an escape and a lone backslash is owned, and syslog
    /// doesn't say where it was read, so the write-back can't find it and the
    /// record fails closed.
    #[test]
    fn a_syslog_value_with_a_real_escape_beside_a_lone_backslash_is_not_written_back() {
        let head = "<165>1 2026-01-15T09:00:01Z host app 1 ID1";
        let record = xml(&format!(r#"{head} [meta path="C:\Users\bob \"x\""] hello"#));
        let out = splice(
            r#"xml > field("r.v"):syslog"#,
            &record,
            &["r", "v", "structured_data", "meta", "path"],
            r#"C:\Users\[USER] "x""#,
        );
        assert_eq!(out, None);
    }
}

#[cfg(all(
    feature = "scrub",
    feature = "format-cef",
    feature = "format-leef",
    feature = "format-syslog"
))]
mod coloured_write_back {
    //! A coloured CEF or LEEF record scrubbed through its layer: the value the
    //! scrubber replaces is replaced where the line holds it, with any code
    //! inside it, and every other byte stays.

    use super::stock;
    use crate::record::LayerPlan;
    use crate::scrub::{RuleConfig, Scrubber};

    #[test]
    fn a_value_with_a_code_inside_is_replaced_and_every_other_byte_stays() {
        let (parsers, s) = (stock(), Scrubber::new(&RuleConfig::default()).unwrap());
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let secret = "alice\x1b[31m@example.com";
        let head = "<134>Jan 15 09:00:01 host app: ";
        let cases: &[(&str, String)] = &[
            (
                "cef",
                format!("\x1b[32mCEF:0|v|p|1|id|n|5|suser={secret} x=1\x1b[0m"),
            ),
            (
                "cef",
                format!("CEF:0|v\x1b[1m|p|1|id|n|5|x=\x1b[36m1 suser={secret}\x1b[0m"),
            ),
            (
                "leef",
                format!("\x1b[32mLEEF:1.0|V|P|1|E|usrName={secret}\tsev=5\x1b[0m"),
            ),
            (
                "leef",
                format!("\x1b[32mLEEF:2.0|V|P|1|E|^|usrName={secret}^sev=5\x1b[0m"),
            ),
            (
                "leef",
                format!("LEEF:1.0|V|P\x1b[1m|1|E|sev=\x1b[36m5\tusrName={secret}"),
            ),
            (
                "syslog > cef",
                format!("{head}\x1b[32mCEF:0|v|p|1|id|n|5|suser={secret} x=1\x1b[0m"),
            ),
            (
                "syslog > leef",
                format!("{head}\x1b[32mLEEF:1.0|V|P|1|E|usrName={secret}\tsev=5\x1b[0m"),
            ),
        ];
        for (chain, record) in cases {
            let layers = LayerPlan::from_chain(chain, &parsers).unwrap();
            let out = s
                .scrub_layered_with(&layers, record.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| panic!("{chain}: {record:?}: nothing changed"));
            let want = record.replace(secret, "[EMAIL_REDACTED]");
            assert_eq!(String::from_utf8(out).unwrap(), want, "{chain}: {record:?}");
        }
    }
}
