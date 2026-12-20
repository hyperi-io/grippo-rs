// Project:   grippo
// File:      crates/grippo/src/up_tests/detect_body.rs
// Purpose:   A chain's last body is detected, and field selectors take lists and globs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::format::Formats;
use crate::parse::{
    Decoded, FieldSink, Fields, Hint, ParseConfig, ParseError, ParsePlan, ParseStatus, Parsed,
    Parser, Tier, Trace, TraceEvent,
};
use crate::strmatch::Signature;

const CEF: &str =
    "<134>Oct 30 16:05:55 fw01 CEF:0|Acme|Gate|1.0|100|login|5|src=10.0.0.1 dst=10.0.0.2";
const JSON: &str = r#"<134>Oct 30 16:05:55 fw01 app: {"user":"alice","n":2}"#;

type Readout = (ParseStatus, usize, Vec<(String, Vec<u8>)>);

fn plan(chain: &str, detect_bodies: bool) -> ParsePlan {
    let mut config = ParseConfig::from_chain(chain).unwrap();
    config.detect_bodies = detect_bodies;
    ParsePlan::compile(&config, &Formats::stock()).unwrap()
}

fn read(plan: &ParsePlan, line: &str) -> Readout {
    read_record(plan, line.as_bytes()).0
}

/// What the plan read of `record`, and the format that took its first hop.
fn read_record(plan: &ParsePlan, record: &[u8]) -> (Readout, Option<&'static str>) {
    let mut out = Fields::new();
    let outcome = plan.parse(record, &mut out);
    let fields = out
        .iter()
        .map(|(name, value)| (name.to_owned(), value.bytes.to_vec()))
        .collect();
    (
        (outcome.status(), outcome.layers(), fields),
        outcome.format(),
    )
}

fn names(readout: &Readout) -> Vec<&str> {
    readout.2.iter().map(|(n, _)| n.as_str()).collect()
}

#[test]
fn a_bare_syslog_chain_reads_the_format_of_its_message() {
    for line in [CEF, JSON] {
        let bare = read(&plan("syslog", true), line);
        let plain = read(&plan("syslog", false), line);
        assert_eq!(bare.0, ParseStatus::Parsed, "{line}");
        assert_eq!(bare.1, 2, "{line}");
        assert_eq!(plain.1, 1, "{line}");
        // The message stays whatever was detected in it.
        let message = |r: &Readout| r.2.iter().find(|(n, _)| n == "message").cloned();
        assert!(message(&bare).is_some(), "{line}");
        assert_eq!(message(&bare), message(&plain), "{line}");
        // And nothing syslog wrote is lost or changed.
        assert!(bare.2.starts_with(&plain.2), "{line}: {bare:?}");
        assert!(bare.2.len() > plain.2.len(), "{line}");
    }
    let explicit = read(&plan("syslog > cef", true), CEF);
    assert_eq!(read(&plan("syslog", true), CEF), explicit);
}

#[test]
fn a_message_nothing_takes_is_left_as_written() {
    let lines = [
        "<134>Oct 30 16:05:55 fw01 app: nothing structured here, just words",
        "<134>Oct 30 16:05:55 fw01 app: {not json at all",
        "<134>Oct 30 16:05:55 fw01 app: CEF:0|too|short",
        "<134>Oct 30 16:05:55 fw01 app: ",
        r#"<134>Oct 30 16:05:55 fw01 app: {"a":"#,
        "<134>Oct 30 16:05:55 fw01 app: CEF:0|a|b|c|d|e",
        "<134>Oct 30 16:05:55 fw01 app: [1, 2",
        "<134>Oct 30 16:05:55 fw01 app: Mar 5 is the deadline for the report",
        "<134>Oct 30 16:05:55 fw01 app: January sales are up on last year",
        "<134>Oct 30 16:05:55 fw01 app: <not a priority> text",
        // A syslog header with no `<PRI>` is text in a message.
        "<134>Oct 30 16:05:55 fw01 app: Mar  1 00:04:11 sw1 sshd[1]: accepted",
        "<34>su: Nov 14 08:30:56 sw1 sshd[1]: login failed",
    ];
    let (bare, plain) = (plan("syslog", true), plan("syslog", false));
    for line in lines {
        assert_eq!(read(&bare, line), read(&plain, line), "{line}");
    }
    // Named in the chain, that header parses.
    let named = read(&plan("syslog > syslog", true), lines[10]);
    assert_eq!((named.0, named.1), (ParseStatus::Parsed, 2), "{named:?}");
}

#[test]
fn a_message_with_a_pri_reads_as_syslog() {
    let relayed = "<134>Oct 30 16:05:55 relay app: <34>Oct 11 22:14:15 fw01 su: failed";
    let got = read(&plan("syslog", true), relayed);
    assert_eq!(got.1, 2, "{got:?}");
    assert!(
        names(&got).iter().any(|n| n.starts_with("syslog.")),
        "{got:?}"
    );
}

#[test]
fn a_fallback_that_hands_on_a_body_has_it_detected() {
    let compile = |config: serde_json::Value, detect: bool| {
        let mut config: ParseConfig = serde_json::from_value(config).unwrap();
        config.detect_bodies = detect;
        ParsePlan::compile(&config, &Formats::stock()).unwrap()
    };
    let named = serde_json::json!({"chain": [{"format": "ndjson", "fallback": "syslog"}]});
    // `candidates` limits body detection too, so the bare chain gets the same.
    let auto = serde_json::json!({
        "chain": [{"format": "auto", "fallback": "syslog"}],
        "candidates": ["ndjson"],
    });
    let bare = serde_json::json!({"chain": "syslog", "candidates": ["ndjson"]});
    let relayed = "<134>Oct 30 16:05:55 relay app: <34>Oct 11 22:14:15 fw01 su: failed";
    for line in [CEF, JSON, relayed] {
        let got = read(&compile(named.clone(), true), line);
        let direct = read(&plan("syslog", true), line);
        assert_eq!((got.1, &got.2), (2, &direct.2), "{line}: {got:?}");
        let got = read(&compile(auto.clone(), true), line);
        let direct = read(&compile(bare.clone(), true), line);
        assert_eq!(
            (got.1, &got.2),
            (direct.1, &direct.2),
            "auto: {line}: {got:?}"
        );
        assert_eq!(
            read(&compile(auto.clone(), false), line).1,
            1,
            "auto off: {line}"
        );
    }
    // The JSON message is ndjson's, so the auto chain reads it as a second layer.
    assert_eq!(read(&compile(auto, true), JSON).1, 2);
    // `auto` that takes the record itself reads the body it hands on.
    let one = serde_json::json!({
        "chain": [{"format": "auto", "fallback": "syslog"}],
        "candidates": ["ndjson", "syslog"],
    });
    assert_eq!(read(&compile(one.clone(), true), JSON).1, 2);
    assert_eq!(read(&compile(one, false), JSON).1, 1);
}

#[test]
fn detect_bodies_off_leaves_a_bare_chain_one_layer() {
    let off = read(&plan("syslog", false), CEF);
    assert_eq!(off.1, 1);
    assert!(
        !names(&off).iter().any(|n| n.starts_with("cef.")),
        "{off:?}"
    );
}

#[test]
fn auto_reads_the_body_a_syslog_record_hands_on_as_a_named_syslog_does() {
    use grippo_testkit::corpus;

    let (auto, off, named) = (
        plan("auto", true),
        plan("auto", false),
        plan("syslog", true),
    );
    let mut read_as: BTreeMap<String, usize> = BTreeMap::new();
    let n = corpus::for_each_record_of(&["syslog", "cef", "leef", "kv"], |r| {
        let (got, winner) = read_record(&auto, r.bytes);
        if winner != Some("syslog") {
            return;
        }
        let at = r.at();
        assert_eq!(got, read_record(&named, r.bytes).0, "{at}");
        keeps_off(&got, &read_record(&off, r.bytes).0, &at);
        // The last field written belongs to the body's layer, when there is one.
        let body = match (got.1, got.2.last()) {
            (2, Some((name, _))) => name.split_once('.').map_or("", |(format, _)| format),
            _ => "",
        };
        *read_as.entry(body.to_owned()).or_default() += 1;
    });
    assert!(n > 1, "{n} records");
    // A body no format takes, as kv never is, stays a field of its record.
    for body in ["cef", "leef", ""] {
        assert!(read_as.get(body).is_some_and(|&n| n > 0), "{read_as:?}");
    }
}

#[test]
fn a_winner_that_hands_on_no_body_reads_as_it_did_before() {
    use grippo_testkit::corpus;

    let (on, off) = (plan("auto", true), plan("auto", false));
    let mut kept: BTreeMap<&str, usize> = BTreeMap::new();
    corpus::for_each_record_of(&["cef", "ndjson", "json"], |r| {
        let (got, winner) = read_record(&on, r.bytes);
        let Some(winner @ ("cef" | "leef" | "ndjson" | "gelf" | "xml")) = winner else {
            return;
        };
        assert_eq!(got, read_record(&off, r.bytes).0, "{}", r.at());
        *kept.entry(winner).or_default() += 1;
    });
    for format in ["cef", "ndjson"] {
        assert!(kept.get(format).is_some_and(|&n| n > 0), "{kept:?}");
    }
}

#[test]
fn auto_reads_a_body_only_with_detect_bodies_on_and_a_level_to_spare() {
    use grippo_testkit::corpus;

    let wide = plan("auto", true);
    let mut record: Option<Vec<u8>> = None;
    corpus::for_each_record("cef", |r| {
        if record.is_none() && read_record(&wide, r.bytes).0.1 == 2 {
            record = Some(r.bytes.to_vec());
        }
    });
    let record = record.expect("a CEF record behind a syslog header in the corpus");
    for (max_depth, detect_bodies, layers) in
        [(4, true, 2), (4, false, 1), (2, true, 2), (1, true, 1)]
    {
        let mut config = ParseConfig::from_chain("auto").unwrap();
        config.max_depth = max_depth;
        config.detect_bodies = detect_bodies;
        let plan = ParsePlan::compile(&config, &Formats::stock()).unwrap();
        let got = read_record(&plan, &record).0;
        assert_eq!(
            got.1, layers,
            "max_depth {max_depth}, detect_bodies {detect_bodies}"
        );
    }
    // `auto*` reads every body already, so the switch changes nothing there.
    let star = |detect_bodies| read_record(&plan("auto*", detect_bodies), &record).0;
    assert_eq!(star(true), star(false));
    assert_eq!(star(true).1, 2);
}

#[test]
fn candidates_limit_what_a_body_is_detected_as() {
    let mut config = ParseConfig::from_chain("syslog").unwrap();
    config.candidates = Some(vec!["ndjson".into()]);
    let only_json = ParsePlan::compile(&config, &Formats::stock()).unwrap();
    assert_eq!(read(&only_json, CEF).1, 1);
    assert_eq!(read(&only_json, JSON).1, 2);
}

/// Real records of the corpus format `tag`, which open `marker`, with
/// terminal colour codes before the marker, round the whole record, round each
/// header and attribute field and before a syslog header, are taken as `tag`
/// and read as the plain record is, on their own and behind a syslog header.
/// The LEEF lines keep their own header, and any other record gets
/// `<134>Oct 30 16:05:55 fw01 `.
fn assert_coloured_records_read_as_plain(tag: &str, marker: &[u8]) {
    use grippo_testkit::corpus;
    use memchr::memmem;

    type Colouring = fn(&[u8]) -> Vec<u8>;
    let colourings: [(&str, Colouring); 3] = [
        ("whole record", |rec| {
            [&b"\x1b[32m"[..], rec, b"\x1b[0m"].concat()
        }),
        ("each field", |rec| {
            let between = b"\x1b[0m|\x1b[33m";
            let fields: Vec<&[u8]> = rec.split(|&b| b == b'|').collect();
            [&b"\x1b[34m"[..], &fields.join(&between[..]), b"\x1b[0m"].concat()
        }),
        ("highlighted match", |rec| {
            let at = rec.len() / 2;
            [
                &rec[..at],
                b"\x1b[01;31m\x1b[K",
                &rec[at..=at],
                b"\x1b[m\x1b[K",
                &rec[at + 1..],
            ]
            .concat()
        }),
    ];
    let own = |readout: &Readout| -> Vec<(String, Vec<u8>)> {
        let prefix = format!("{tag}.");
        let fields = readout.2.iter().filter(|(n, _)| n.starts_with(&prefix));
        fields.cloned().collect()
    };
    let bare_chains = [tag, "auto", "auto*"];
    let wrapped_chains = [
        "syslog",
        &format!("syslog > {tag}"),
        "syslog > auto",
        "auto",
        "auto*",
    ];
    let (mut bare, mut behind_syslog) = (0, 0);
    corpus::for_each_record(tag, |r| {
        let Some(at) = memmem::find(r.bytes, marker) else {
            return;
        };
        let (corpus_header, rec) = r.bytes.split_at(at);
        let header = if tag == "leef" {
            corpus_header
        } else {
            &b"<134>Oct 30 16:05:55 fw01 "[..]
        };
        let plain_line = [header, rec].concat();
        if read_record(&plan(tag, true), rec).0.0 != ParseStatus::Parsed {
            return;
        }
        for (how, colour) in colourings {
            let coloured = colour(rec);
            for chain in bare_chains {
                let compiled = plan(chain, true);
                let want = read_record(&compiled, rec).0;
                let got = read_record(&compiled, &coloured).0;
                assert_eq!(want.0, ParseStatus::Parsed, "{chain}: {}", r.at());
                assert_eq!(got, want, "{how}, {chain}: {}", r.at());
                bare += 1;
            }
            let line = [header, &coloured].concat();
            for chain in wrapped_chains {
                let compiled = plan(chain, true);
                let want = read_record(&compiled, &plain_line).0;
                // A syslog tag swallows a marker that follows it with a colon,
                // as in `Barracuda CEF: 0|`, which a colour code in front stops.
                if want.1 != 2 {
                    continue;
                }
                let got = read_record(&compiled, &line).0;
                assert_eq!(
                    (got.0, got.1),
                    (want.0, want.1),
                    "{how}, {chain}: {}",
                    r.at()
                );
                assert!(own(&want).len() > 5, "{chain}: {want:?}");
                assert_eq!(own(&got), own(&want), "{how}, {chain}: {}", r.at());
                behind_syslog += 1;
            }
        }
        // The colour code runs on in front of the syslog header, and the
        // whole line is the colour's.
        let before_header = [&b"\x1b[32m"[..], &plain_line, b"\x1b[0m"].concat();
        for chain in ["syslog", "auto", "auto*"] {
            let compiled = plan(chain, true);
            let want = read_record(&compiled, &plain_line).0;
            let got = read_record(&compiled, &before_header).0;
            assert_eq!(got, want, "before the header, {chain}: {}", r.at());
        }
    });
    assert!(
        bare > 0 && behind_syslog > 0,
        "no {tag} record in the corpus"
    );
}

#[cfg(feature = "format-leef")]
#[test]
fn coloured_leef_is_detected_and_read_as_plain_leef() {
    assert_coloured_records_read_as_plain("leef", b"LEEF:");
}

#[cfg(feature = "format-cef")]
#[test]
fn coloured_cef_is_detected_and_read_as_plain_cef() {
    assert_coloured_records_read_as_plain("cef", b"CEF:");
}

#[test]
fn a_chain_with_a_written_last_hop_adds_no_detection() {
    let written = read(&plan("syslog > kv", true), CEF);
    let off = read(&plan("syslog > kv", false), CEF);
    assert_eq!(written, off);
}

const OBJECT: &str = r#"{"a":"x=1","bb":"y=2","c":"z=3","d":{"e":"w=4"}}"#;

fn kv_names(chain: &str) -> Vec<String> {
    let got = read(&plan(chain, true), OBJECT);
    assert_eq!(got.0, ParseStatus::Parsed, "{chain}");
    names(&got)
        .into_iter()
        .filter(|n| n.starts_with("kv."))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_list_of_fields_reads_each_name_it_holds() {
    assert_eq!(
        kv_names(r#"ndjson > field("a", "d.e"):kv"#),
        ["kv.x", "kv.w"]
    );
    assert_eq!(kv_names(r#"ndjson > field("a"):kv"#), ["kv.x"]);
    let none: [&str; 0] = [];
    assert_eq!(kv_names(r#"ndjson > field("nope", "also.not"):kv"#), none);
}

#[test]
fn a_glob_reads_every_field_it_matches() {
    assert_eq!(kv_names(r#"ndjson > field("?b"):kv"#), ["kv.y"]);
    assert_eq!(kv_names(r#"ndjson > field("d.*"):kv"#), ["kv.w"]);
    assert_eq!(
        kv_names(r#"ndjson > field("*"):kv"#),
        ["kv.x", "kv.y", "kv.z", "kv.w"]
    );
    assert_eq!(
        kv_names(r#"ndjson > field("a", "c*"):kv"#),
        ["kv.x", "kv.z"]
    );
}

#[test]
fn a_list_or_glob_rejects_what_a_single_field_would_not() {
    let plan_of = |chain: &str| ParsePlan::from_chain(chain, &Formats::stock());
    assert!(
        plan_of(r#"field("a", "b"):kv"#).is_err(),
        "first hop reads the record"
    );
    assert!(
        plan_of(r#"field("a*"):kv"#).is_err(),
        "first hop reads the record"
    );
    let both = r#"{"chain":[{"format":"ndjson"},{"format":"kv","field":"a","fields":["b"]}]}"#;
    let config: ParseConfig = serde_json::from_str(both).unwrap();
    assert!(ParsePlan::compile(&config, &Formats::stock()).is_err());
}

/// A parser that finds `CEF:` anywhere, so no marker opens it.
struct FreeCef(Signature);

impl Parser for FreeCef {
    fn name(&self) -> &'static str {
        "freecef"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(&self, _: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        out.field(
            "free",
            crate::parse::FieldValue::borrowed(b"1", crate::parse::Hint::Int),
        );
        Ok(Parsed::Done)
    }
}

#[test]
fn a_candidate_with_no_marker_never_takes_a_body() {
    let mut formats = Formats::stock();
    let signature = Signature::builder()
        .all_of(["CEF:"])
        .priority(255)
        .build()
        .unwrap();
    formats.register(Arc::new(FreeCef(signature))).unwrap();
    let plan = ParsePlan::compile(&ParseConfig::from_chain("syslog").unwrap(), &formats).unwrap();
    for line in [
        CEF,
        "<134>Oct 30 16:05:55 fw01 app: see CEF:0|a|b|c|d|e|f| inside",
    ] {
        let got = read(&plan, line);
        assert!(
            !names(&got).iter().any(|n| n.ends_with("free")),
            "{line}: {got:?}"
        );
    }
    let got = read(&plan, CEF);
    assert_eq!(got.1, 2);
    assert!(names(&got).iter().any(|n| n.starts_with("cef.")), "{got:?}");
    // The same parser still takes what `auto` is asked to detect.
    let auto =
        ParsePlan::compile(&ParseConfig::from_chain("syslog > auto").unwrap(), &formats).unwrap();
    assert!(names(&read(&auto, CEF)).iter().any(|n| n.ends_with("free")));
}

#[test]
fn a_spent_bound_in_detection_leaves_the_parsed_record_as_it_was() {
    // A failing candidate ahead of the one that takes the body, so the
    // detection needs two calls.
    let formats = with_broken();
    for line in [CEF, JSON] {
        let mut config = ParseConfig::from_chain("syslog").unwrap();
        config.max_invocations = 1;
        let tight = ParsePlan::compile(&config, &formats).unwrap();
        let plain = read(&plan("syslog", false), line);
        let got = read(&tight, line);
        assert_eq!(got.0, ParseStatus::Parsed, "{line}");
        assert_eq!(got, plain, "{line}");
        // Room for the detection reads what is in the message.
        config.max_invocations = 2;
        let roomy = ParsePlan::compile(&config, &formats).unwrap();
        assert_eq!(read(&roomy, line).1, 2, "{line}");
        // A trace says the detection was dropped, last, and keeps nothing.
        for (plan, dropped) in [(&tight, true), (&roomy, false)] {
            let mut trace = Trace::new();
            plan.parse_traced(line.as_bytes(), &mut Fields::new(), &mut trace);
            let last = trace.steps().last().unwrap();
            assert_eq!(
                last.event == TraceEvent::DetectionDropped,
                dropped,
                "{line}: {trace:?}"
            );
            assert!(!dropped || !last.kept, "{line}: {trace:?}");
        }
    }
}

#[test]
fn a_glob_reads_characters_and_a_backslash_makes_a_wildcard_literal() {
    const KEYS: &str = r#"{"a*b":"x=1","axb":"y=2","caf\u00e9":"z=3","a?c":"w=4"}"#;
    let kv = |chain: &str| -> Vec<String> {
        let got = read(&plan(chain, true), KEYS);
        assert_eq!(got.0, ParseStatus::Parsed, "{chain}");
        names(&got)
            .into_iter()
            .filter(|n| n.starts_with("kv."))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(kv(r#"ndjson > field("a*b"):kv"#), ["kv.x", "kv.y"]);
    assert_eq!(kv(r#"ndjson > field("a\\*b"):kv"#), ["kv.x"]);
    assert_eq!(kv(r#"ndjson > field("a\\?c"):kv"#), ["kv.w"]);
    assert_eq!(kv(r#"ndjson > field("a?c"):kv"#), ["kv.w"]);
    assert_eq!(kv(r#"ndjson > field("caf?"):kv"#), ["kv.z"]);
    assert_eq!(kv(r#"ndjson > field("caf??"):kv"#), Vec::<String>::new());
    assert_eq!(
        kv(r#"ndjson > field("a\\*b", "caf?"):kv"#),
        ["kv.x", "kv.z"]
    );
}

const OTHER: &str = r#"<134>Oct 30 16:05:56 fw02 app: {"user":"bob","n":3}"#;

/// The chain compiled with detection on, then off.
fn on_off(chain: &str, formats: &Formats, set: impl Fn(&mut ParseConfig)) -> [ParsePlan; 2] {
    [true, false].map(|detect| {
        let mut config = ParseConfig::from_chain(chain).unwrap();
        config.detect_bodies = detect;
        set(&mut config);
        ParsePlan::compile(&config, formats).unwrap()
    })
}

/// The detection-on readout has the off run's status and every field it
/// read, in order, and a layer for each detection it kept fields from.
fn keeps_off(on: &Readout, off: &Readout, at: &str) {
    assert_eq!(on.0, off.0, "{at}\non:  {on:?}\noff: {off:?}");
    let mut rest = on.2.iter();
    let kept = off.2.iter().all(|field| rest.any(|got| got == field));
    assert!(kept, "{at}\non:  {on:?}\noff: {off:?}");
    let added = on.2.len() > off.2.len();
    assert_eq!(on.1 > off.1, added, "{at}\non:  {on:?}\noff: {off:?}");
    assert!(on.1 >= off.1, "{at}\non:  {on:?}\noff: {off:?}");
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

#[cfg(feature = "decode-base64")]
#[test]
fn decoded_siblings_read_as_with_detection_off_at_every_call_limit() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use grippo_testkit::corpus;

    const CHAIN: &str = "ndjson > each:base64 > syslog";
    let plans: Vec<[ParsePlan; 2]> = (1..=8)
        .map(|calls| on_off(CHAIN, &Formats::stock(), |c| c.max_invocations = calls))
        .collect();
    let record = |a: &[u8], b: &[u8]| {
        format!(
            r#"{{"a":"{}","b":"{}"}}"#,
            STANDARD.encode(a),
            STANDARD.encode(b)
        )
    };
    let check = |record: &str, at: &str| {
        for (calls, [on, off]) in (1..).zip(&plans) {
            keeps_off(
                &read(on, record),
                &read(off, record),
                &format!("{at}, {calls} calls"),
            );
        }
    };
    let two = record(JSON.as_bytes(), OTHER.as_bytes());
    check(&two, "two JSON messages");
    // Five calls parse both messages, and detection reads both bodies on top.
    let [on, off] = &plans[4];
    let (on, off) = (read(on, &two), read(off, &two));
    assert_eq!(off.0, ParseStatus::Parsed, "{off:?}");
    assert_eq!(on.1, off.1 + 2, "{on:?}");

    let mut last: Option<Vec<u8>> = None;
    let n = corpus::for_each_record("syslog", |r| {
        if let Some(a) = last.replace(r.bytes.to_vec()) {
            check(&record(&a, r.bytes), &r.at());
        }
    });
    assert!(n > 1, "{n} syslog records");
}

/// A parser that takes a body opening `CEF:` or `{` ahead of the stock
/// formats, and fails on it.
struct Broken(Signature);

fn with_broken() -> Formats {
    let mut formats = Formats::stock();
    let signature = Signature::builder()
        .anchored(["CEF:", "{"])
        .priority(255)
        .build()
        .unwrap();
    formats.register(Arc::new(Broken(signature))).unwrap();
    formats
}

impl Parser for Broken {
    fn name(&self) -> &'static str {
        "broken"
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
            reason: "always fails",
        })
    }
}

#[test]
fn a_detection_that_retries_a_candidate_leaves_its_siblings_as_with_detection_off() {
    let formats = with_broken();
    // Values with quotes in them, so each is rewritten and parsed as a copy.
    let record = format!(r#"{{"a":{},"b":{}}}"#, quoted(JSON), quoted(OTHER));
    for calls in 1..=8 {
        let [on, off] = on_off("ndjson > each:syslog", &formats, |c| {
            c.max_invocations = calls;
        });
        let (on, off) = (read(&on, &record), read(&off, &record));
        keeps_off(&on, &off, &format!("{calls} calls"));
        if calls >= 4 {
            // Past the failing candidate, ndjson reads both bodies.
            assert_eq!(on.1, off.1 + 2, "{calls} calls: {on:?}");
        }
    }
}

/// A parser that matches nothing, charged its input's length like any miss.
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

/// A decoder for a body opening `dd:`, which it expands to 8 KiB of text. It
/// writes a field, so its layer shows in what [`keeps_off`] compares.
struct Expand(Signature);

impl Parser for Expand {
    fn name(&self) -> &'static str {
        "expand"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(&self, _: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        out.field_copy("expanded", b"8192", Hint::Text);
        Ok(Parsed::Decoded(Decoded::new(vec![b'.'; 8192])))
    }
}

#[test]
fn a_detection_on_copied_values_leaves_its_siblings_as_with_detection_off_at_every_byte_limit() {
    let mut formats = Formats::stock();
    let misses: Vec<String> = (0..30).map(|i| format!("miss{i}")).collect();
    for name in &misses {
        let signature = Signature::builder().anchored(["zz"]).build().unwrap();
        formats
            .register(Arc::new(Miss(name.clone(), signature)))
            .unwrap();
    }
    let signature = Signature::builder().anchored(["dd:"]).build().unwrap();
    formats.register(Arc::new(Expand(signature))).unwrap();
    // Each parser tried charges the record's length against a 64 KiB budget,
    // so padding the record walks what is left for the values a byte at a time.
    let chain = format!("({}, ndjson) > each:syslog", misses.join(", "));
    let [on, off] = on_off(&chain, &formats, |c| {
        c.max_depth = 3;
        c.max_invocations = 64;
    });
    // A JSON message, and one the detection decodes, which must give the
    // explicit hops no more room than they have with detection off.
    for opens in ["", "dd:"] {
        let line = |n: u8, pad: usize| {
            let pad = "x".repeat(pad);
            format!(r#"<134>Oct 30 16:05:55 fw0{n} app: {opens}{{"user":"u{n}","pad":"{pad}"}}"#)
        };
        let mut seen: Vec<(ParseStatus, usize)> = Vec::new();
        for pad in 0..1300 {
            let record = format!(
                r#"{{"a":{},"b":{}}}"#,
                quoted(&line(1, pad)),
                quoted(&line(2, pad))
            );
            let (on, off) = (read(&on, &record), read(&off, &record));
            keeps_off(&on, &off, &format!("{opens:?}, {pad} bytes of padding"));
            if seen.last() != Some(&(off.0, off.1)) {
                seen.push((off.0, off.1));
            }
        }
        // The sweep crosses the budget part way through the second message.
        assert!(seen.len() > 2, "{opens:?}: {seen:?}");
    }
}

#[cfg(feature = "decode-gzip")]
#[test]
fn a_detection_on_decoded_bytes_has_the_room_the_decoding_earned() {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use grippo_testkit::corpus;

    // A corpus JSON object on one line, repeated into one object past a small
    // record's 64 KiB byte budget.
    let mut object: Option<Vec<u8>> = None;
    corpus::for_each_record("json", |r| {
        if let Ok(value @ serde_json::Value::Object(_)) = serde_json::from_slice(r.bytes) {
            let line = serde_json::to_vec(&value).unwrap();
            if object.is_none() && line.len() < 8192 {
                object = Some(line);
            }
        }
    });
    let object = object.expect("a JSON object in the corpus");
    let mut json = b"{".to_vec();
    for i in 0..=(160 << 10) / object.len() {
        if i > 0 {
            json.push(b',');
        }
        json.extend_from_slice(format!(r#""r{i}":"#).as_bytes());
        json.extend_from_slice(&object);
    }
    json.push(b'}');
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&json).unwrap();
    let record = gzip.finish().unwrap();
    assert!(record.len() * 32 < 64 << 10, "{} bytes", record.len());

    let read = |chain: &str| {
        let mut config = ParseConfig::from_chain(chain).unwrap();
        config.detect_bodies = true;
        let plan = ParsePlan::compile(&config, &Formats::stock()).unwrap();
        let mut out = Fields::new();
        let outcome = plan.parse(&record, &mut out);
        let fields: Vec<(String, Vec<u8>)> = out
            .iter()
            .map(|(name, value)| (name.to_owned(), value.bytes.to_vec()))
            .collect();
        (outcome.status(), outcome.layers(), fields)
    };
    let explicit = read("gzip > ndjson");
    assert_eq!(explicit.0, ParseStatus::Parsed);
    assert_eq!(explicit.1, 2);
    assert!(explicit.2.iter().any(|(n, _)| n.starts_with("ndjson.r0.")));
    let detected = read("gzip");
    assert_eq!(detected.0, ParseStatus::Parsed);
    assert_eq!(detected.1, 2);
    assert_eq!(detected.2.len(), explicit.2.len());
    assert!(detected.2 == explicit.2, "the detected fields differ");
}
