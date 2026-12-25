// Project:   grippo
// File:      crates/grippo-bench/tests/arm_digests.rs
// Purpose:   Every batch arm's committed digests are the ones a reference reader gives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The bench checks each arm's output against the two digests `sizes.rs` commits: what each record
//! counts, and the values it leaves. This target rebuilds both from the fixture without grippo: the
//! JSON arms from `serde_json`, the access-log arms from the `regex` crate and `jiff`, the XML arms
//! from `roxmltree`, and the syslog arms from a regex reading of RFC 5424 and RFC 3164. Then it
//! runs one pass of each arm, so a grippo that gives another answer fails here and not in a bench.

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    missing_docs,
    reason = "the arm modules are the bench's, and this target reads their fixtures only"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::panic,
    reason = "a case that fails to build is a bench bug"
)]

#[path = "../../grippo/benches/common/sinks.rs"]
mod sinks;
#[path = "../benches/instr/sizes.rs"]
mod sizes;
#[path = "../benches/instr/w1.rs"]
mod w1;
#[path = "../benches/instr/w2.rs"]
mod w2;
#[path = "../benches/instr/w3.rs"]
mod w3;
#[path = "../benches/instr/w4.rs"]
mod w4;
#[path = "../benches/instr/w5.rs"]
mod w5;
#[path = "../benches/instr/w6.rs"]
mod w6;
#[path = "../benches/instr/w7.rs"]
mod w7;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use grippo_testkit::cel_int::int_text;
use grippo_testkit::corpus;
use grippo_testkit::json_fields::{self, Field, Kind};
use jiff::{Timestamp, civil::DateTime, tz::TimeZone};
use regex::{Captures, Regex, RegexSet};
use roxmltree::{Document, Node};
use serde_json::{Map, Value};

/// What a reference reader says one record gives: the outcome the pass counts, and each value.
type Read = (u64, Vec<String>);

/// Whether a condition holds, as an outcome.
fn held(conditions: &[bool]) -> u64 {
    conditions.iter().filter(|held| **held).count() as u64
}

/// The places in `conditions` that hold, as a filter set lists them.
fn places(conditions: &[bool]) -> String {
    let at = conditions.iter().enumerate();
    format!(
        "{:?}",
        at.filter(|(_, held)| **held)
            .map(|(at, _)| at)
            .collect::<Vec<_>>()
    )
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn pairs(fields: &[Field]) -> Vec<String> {
    fields
        .iter()
        .flat_map(|f| [f.path(), f.text.clone()])
        .collect()
}

/// A time as microseconds, UTC where it names no zone.
fn micros(text: &str) -> Option<i64> {
    let zoned = text.parse::<Timestamp>();
    let stamp = zoned.or_else(|_| TimeZone::UTC.to_timestamp(text.parse::<DateTime>()?));
    Some(stamp.ok()?.as_microsecond())
}

/// `text` as the cell of a column every value of which reads as an integer, a float or a time, in
/// the order of `reads`, and as text otherwise.
fn cell(text: &str, [int, float, time]: [bool; 3]) -> Value {
    if int {
        Value::from(int_text(text).unwrap())
    } else if float {
        Value::from(text.parse::<f64>().unwrap())
    } else if time {
        Value::from(micros(text).unwrap())
    } else {
        Value::from(text)
    }
}

/// What the sink named `sink` makes of records whose fields are `records`.
fn sunk(sink: &str, records: &[Vec<Field>]) -> Vec<Read> {
    let mut columns: BTreeMap<String, [bool; 3]> = BTreeMap::new();
    for field in records.iter().flatten() {
        let reads = columns.entry(field.path()).or_insert([true; 3]);
        let number = matches!(field.kind, Kind::Number | Kind::String);
        reads[0] &= number && int_text(&field.text).is_some();
        reads[1] &= number && field.text.parse::<f64>().is_ok();
        reads[2] &= field.kind == Kind::String && micros(&field.text).is_some();
    }
    let read = |fields: &Vec<Field>| {
        let bytes = fields.iter().map(|f| f.text.len() as u64).sum();
        let row = || -> Map<String, Value> {
            let cells = fields
                .iter()
                .map(|f| (f.path(), cell(&f.text, columns[&f.path()])));
            cells.collect()
        };
        match sink {
            "count" => (bytes, Vec::new()),
            "store" => (bytes, pairs(fields)),
            "fields" => (fields.len() as u64, pairs(fields)),
            "typed" => {
                let cells = row()
                    .into_iter()
                    .flat_map(|(name, cell)| [name, cell.to_string()]);
                (row().len() as u64, cells.collect())
            }
            other => panic!("no sink {other}"),
        }
    };
    records.iter().map(read).collect()
}

fn fields(records: &[impl AsRef<[u8]>]) -> Vec<Vec<Field>> {
    let read = |r: &_| json_fields::fields(AsRef::<[u8]>::as_ref(r)).unwrap();
    records.iter().map(read).collect()
}

fn w1(arm: &str) -> Vec<Read> {
    let (shape, sink) = arm.split_once('_').expect("shape_sink");
    let shape = w1::SHAPES.iter().find(|s| s.0 == shape).expect("a shape");
    sunk(sink, &fields(&w1::records(shape)))
}

/// A common log line: the host, ident and user, the time, the request line, the status and the size.
static ACCESS_LINE: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r#"^(?<clientip>\S+) (?<ident>\S+) (?<auth>\S+) \[(?<timestamp>[^\]]+)\] "(?:"#,
        r"(?<verb>[A-Za-z][A-Za-z-]*) (?<request>\S+)(?: HTTP/(?<httpversion>[0-9.]+))?",
        r#"|(?<rawrequest>.*?))" (?:-|(?<response>[0-9]+)) (?:-|(?<bytes>[0-9]+))$"#,
    ))
});
static DIGITS: LazyLock<Regex> = LazyLock::new(|| regex("[0-9]+"));
static QUERY: LazyLock<Regex> = LazyLock::new(|| regex(r"\?.*$"));

/// The outcome and values of one parsed line for the W2 arm, each step's as the arm doc names it.
fn access(arm: &str, line: &Captures<'_>) -> Read {
    let get = |name: &str| line.name(name).map(|m| m.as_str());
    let int = |name: &str| get(name).map_or(0, |t| t.parse::<u64>().unwrap());
    let version = get("httpversion").map_or(0.0, |v| v.parse::<f64>().unwrap_or(0.0));
    let converted = [int("response"), int("bytes"), version.to_bits()];
    let conditions = [int("response") >= 400, get("verb") == Some("GET")];
    let gsub = get("request").map_or_else(String::new, |request| {
        QUERY
            .replace(&DIGITS.replace_all(request, "N"), "")
            .into_owned()
    });
    let date = jiff::fmt::strtime::parse("%d/%b/%Y:%H:%M:%S %z", &line["timestamp"])
        .and_then(|t| t.to_timestamp())
        .map_or_else(
            |_| String::new(),
            |at| at.strftime("%Y-%m-%dT%H:%M:%S.%3fZ").to_string(),
        );
    let all = arm == "all";
    let mut outcome = 1;
    if all || arm == "gsub" {
        outcome += gsub.len() as u64;
    }
    if all || arm == "convert" {
        outcome ^= converted.iter().fold(0, |all, one| all ^ one);
    }
    if all || arm == "date" {
        outcome += date.len() as u64;
    }
    if all || arm == "conditions" {
        outcome += held(&conditions);
    }
    let names = ACCESS_LINE.capture_names().flatten();
    let captured = names.filter_map(|n| Some([n.to_owned(), get(n)?.to_owned()]));
    let mut shown: Vec<String> = captured.flatten().collect();
    shown.push(match arm {
        "gsub" => gsub,
        "date" | "all" => date,
        _ => String::new(),
    });
    shown.push(format!("{converted:?} {conditions:?}"));
    (outcome, shown)
}

fn w2(arm: &str) -> Vec<Read> {
    let mut out = Vec::new();
    corpus::for_each_record("access", |r| {
        out.extend(
            ACCESS_LINE
                .captures(text(r.bytes))
                .map(|line| access(arm, &line)),
        );
    });
    out
}

fn w5(arm: &str) -> Vec<Read> {
    let wide = || fields(&w5::wide());
    let kind = |record: &Vec<Field>| {
        let at = |f: &Field| f.top() == w5::KEY && f.kind == Kind::Array;
        record.iter().any(at).then_some("List")
    };
    match arm {
        "numbers_count" => sunk("count", &fields(&w5::numbers())),
        "numbers_typed" => sunk("typed", &fields(&w5::numbers())),
        "wide_fields" => {
            let read = |fields: &Vec<Field>| {
                let mut shown = pairs(fields);
                shown.push(format!("Ok(Some({}))", kind(fields).unwrap()));
                (1 + fields.len() as u64, shown)
            };
            wide().iter().map(read).collect()
        }
        "wide_json" => {
            let read = |fields| (1, vec![format!("Some({})", kind(fields).unwrap())]);
            wide().iter().map(read).collect()
        }
        "held_store" => sunk("store", &wide()),
        other => panic!("no W5 arm {other}"),
    }
}

/// The fields of an OTLP log record in the order of their protobuf numbers, which is the order
/// they are read off the wire.
const OTLP: [&str; 9] = [
    "timeUnixNano",
    "severityNumber",
    "severityText",
    "body",
    "attributes",
    "traceId",
    "spanId",
    "observedTimeUnixNano",
    "eventName",
];

/// The W6 OTLP records as the fields `ndjson` writes for their OTLP/JSON form, which is what
/// `Protobuf::otlp` reads a record into, with its ids in lower case.
fn otlp() -> Vec<Vec<Field>> {
    let mut out = Vec::new();
    let of = |value: &Value, key: &str| value[key].as_array().unwrap().clone();
    corpus::for_each_record_of(&["otlp-logs", "otlp-events"], |r| {
        let export: Value = serde_json::from_slice(r.bytes).unwrap();
        let scopes = of(&export, "resourceLogs")
            .into_iter()
            .flat_map(|r| of(&r, "scopeLogs"));
        out.extend(
            scopes
                .flat_map(|scope| of(&scope, "logRecords"))
                .map(|record| {
                    let mut fields = json_fields::fields(record.to_string().as_bytes()).unwrap();
                    for id in fields
                        .iter_mut()
                        .filter(|f| matches!(f.top(), "traceId" | "spanId"))
                    {
                        id.text.make_ascii_lowercase();
                    }
                    fields.sort_by_key(|f| OTLP.iter().position(|name| *name == f.top()).unwrap());
                    fields
                }),
        );
    });
    out
}

fn w6(arm: &str) -> Vec<Read> {
    let (source, sink) = arm.split_once('_').expect("source_sink");
    let mut records = if source == "otlp" {
        otlp()
    } else {
        fields(&w1::records(&w1::SHAPES[0]))
    };
    if source == "msgpack" {
        // Each record is written from a `serde_json` map, which holds its keys in order.
        for record in &mut records {
            record.sort_by_key(Field::path);
        }
    }
    let mut out = sunk(sink, &records);
    if sink == "fields" {
        let (column, least) = w6::over(source);
        let over: Vec<bool> = records
            .iter()
            .map(|r| column_value(r, column).is_some_and(|value| value > least))
            .collect();
        assert_eq!(held(&over), 1, "{source}: the records its filter takes");
        for ((outcome, _), over) in out.iter_mut().zip(over) {
            *outcome += u64::from(over);
        }
    }
    out
}

/// The integer a record holds at `column`, read from its JSON.
fn column_value(fields: &[Field], column: &str) -> Option<i64> {
    int_text(&fields.iter().find(|f| f.path() == column)?.text)
}

/// The first element child of `parent` named `name`.
fn child<'a, 'i>(parent: Option<Node<'a, 'i>>, name: &str) -> Option<Node<'a, 'i>> {
    parent.and_then(|p| p.children().find(|n| n.has_tag_name(name)))
}

/// A Sysmon event's twelve filters, read with `roxmltree`: the text of `W4`'s `FILTERS`.
fn sysmon(event: &[u8]) -> [bool; 12] {
    let doc = Document::parse(text(event)).unwrap();
    let root = doc.root_element();
    let system = child(Some(root), "System");
    let data = child(Some(root), "EventData");
    let id = child(system, "EventID").and_then(|n| n.text());
    let named = |name: &str| {
        data.and_then(|d| {
            d.children()
                .find(|n| n.has_tag_name("Data") && n.attribute("Name") == Some(name))
        })
        .and_then(|n| n.text())
    };
    let system_text = |name: &str| child(system, name).and_then(|n| n.text());
    [
        id == Some("1"),
        id == Some("10"),
        id == Some("3"),
        matches!(id, Some("11" | "13" | "22")),
        named("Image").is_some_and(|t| t.ends_with("powershell.exe")),
        named("CommandLine").is_some_and(|t| t.contains("-enc")),
        named("ParentImage").is_some_and(|t| t.ends_with("cmd.exe")),
        named("TargetImage").is_some_and(|t| t.ends_with("lsass.exe")),
        named("GrantedAccess") == Some("0x1fffff"),
        named("User").is_some_and(|t| t.starts_with("NT AUTHORITY")),
        system_text("Computer").is_some_and(|t| t.starts_with("win-dc")),
        data.is_some() && system_text("Channel").is_some_and(|t| t.contains("Sysmon")),
    ]
}

/// What the bundled defaults mask in these events and messages: an email address, a password typed
/// on a command line, a field named for a credential, and a key's fingerprint.
static MASKS: LazyLock<[(Regex, &str); 5]> = LazyLock::new(|| {
    [
        (
            regex(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"),
            "[EMAIL_REDACTED]",
        ),
        (
            regex(r"(--password |/password:|\bPWD=)[^\s<]+"),
            "${1}[CREDENTIAL_FIELD_REDACTED]",
        ),
        (
            regex(r#"\b((?:session_id|x_forwarded_for_header_value)=")[^"]+"#),
            "${1}[CREDENTIAL_FIELD_REDACTED]",
        ),
        (
            regex(r"(\bauth=)[0-9]+/[0-9]+"),
            "${1}[CREDENTIAL_FIELD_REDACTED]",
        ),
        (
            regex(r"\b(key ED25519 SHA256:)[A-Za-z0-9+/]{43}"),
            "${1}[GENERIC_API_KEY_REDACTED]",
        ),
    ]
});
static HOST: LazyLock<Regex> = LazyLock::new(|| regex("win-dc-[0-9]+"));

/// `text` as the bundled defaults leave it.
fn masked(text: &str) -> String {
    MASKS.iter().fold(text.to_owned(), |text, (find, with)| {
        find.replace_all(&text, *with).into_owned()
    })
}

fn w4(arm: &str) -> Vec<Read> {
    let read = |event: &Vec<u8>| {
        let event = text(event);
        let filters = if matches!(arm, "filters" | "all") {
            sysmon(event.as_bytes())
        } else {
            [false; 12]
        };
        // The one-rule scrubber masks credentials as well, so in `all` it leaves the defaults
        // nothing to change.
        let left = match arm {
            "copy" | "filters" => event.to_owned(),
            "scrub" | "scoped" => masked(event),
            _ => masked(&HOST.replace_all(event, "[HOST_REDACTED]")),
        };
        let outcome = event.len() as u64 + held(&filters) + u64::from(left != event);
        (outcome, vec![left, places(&filters)])
    };
    w4::events().iter().map(read).collect()
}

/// `family`'s filters over a column whose value in each record is `values`.
fn numeric(family: &str, xml: bool, values: impl Iterator<Item = i64>) -> Vec<Read> {
    let count: usize = family
        .trim_start_matches(char::is_alphabetic)
        .parse()
        .unwrap();
    let (_, thresholds) = w7::numeric(xml);
    let taken = |value| thresholds.map(|over| value > over)[..count].to_vec();
    values
        .map(taken)
        .map(|t| (held(&t), vec![places(&t)]))
        .collect()
}

fn w7(arm: &str) -> Vec<Read> {
    let (family, kind) = arm.split_once('_').expect("family_kind");
    match family {
        "gzip" => {
            let mut records = fields(&w1::records(&w1::SHAPES[1]));
            for field in records.iter_mut().flatten() {
                field.keys.insert(0, "ndjson".to_owned());
            }
            sunk("fields", &records)
        }
        "short" => sunk(kind, &fields(&w7::shortest_flat())),
        "firstset" => {
            let events = w4::events();
            let ones = events.iter().filter(|e| w7::event_id(e) == Some(1));
            let taken = ones.map(|e| sysmon(e));
            taken.map(|t| (held(&t), vec![places(&t)])).collect()
        }
        "rowsfirst" | "rowslast" => rows(family == "rowslast"),
        _ if kind == "xml" => {
            let events = w4::events();
            let ids = events.iter().map(|e| w7::event_id(e).unwrap());
            numeric(family, true, ids)
        }
        _ => {
            let records = fields(&w7::flat(true));
            let values = records
                .iter()
                .map(|r| column_value(r, w7::numeric(false).0).unwrap());
            numeric(family, false, values)
        }
    }
}

/// W7's `rowsfirst` and `rowslast`: the eight `==` rows read first, of which the first holds the
/// first record's value of its `last` or its first field, then the two filters.
fn rows(last: bool) -> Vec<Read> {
    let records = fields(&w7::flat(false));
    let field = if last {
        records[0].last()
    } else {
        records[0].first()
    }
    .unwrap();
    let (column, under) = w7::ROWS;
    let read = |record: &Vec<Field>| {
        let row = record
            .iter()
            .any(|f| f.path() == field.path() && f.text == field.text);
        let over = column_value(record, column) > Some(under);
        assert!(
            over && record[0].path() == w7::FIRST,
            "both filters take every record"
        );
        (u64::from(row) + 2, vec![places(&[row])])
    };
    records.iter().map(read).collect()
}

/// One structured data parameter, `name="value"`, the name running to its `=` and the value
/// holding `\"`, `\\` and `\]` escaped.
const SD_PARAM: &str = r#"([^="\]\s][^="\]]*)="((?:[^"\\]|\\.)*)""#;
static SD_PARAMS: LazyLock<Regex> = LazyLock::new(|| regex(SD_PARAM));
static SD_ELEMENT: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r"\[([^\s\]]+)((?: {SD_PARAM})*)\]")));
static SD_ESCAPE: LazyLock<Regex> = LazyLock::new(|| regex(r#"\\(["\\\]])"#));

/// A syslog line as RFC 5424 and RFC 3164 give it, each group a field, the first that matches
/// taken: RFC 5424 whole, then with the shorter header a sender writes, whose msgid is nil and which
/// no structured data follows, then RFC 3164 with a nested format, a tag or neither after its host,
/// then a `<PRI>` ahead of anything else.
static SYSLOG: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let pri = r"<(?<pri>\d{1,3})>";
    let head = format!(
        r"^{pri}(?<version>1) (?<timestamp>\S+) (?<hostname>\S+) (?<appname>\S+) (?<procid>\S+)"
    );
    let element = SD_ELEMENT.as_str();
    let old = r"(?<timestamp>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?<hostname>\S+)";
    [
        format!(r"{head} (?<msgid>\S+) (?<sd>-|(?:{element})+)(?: +(?<message>.*))?$"),
        format!(r"{head} - (?<message>.*)$"),
        format!(r"^(?:{pri})?{old} (?<message>(?:LEEF|CEF):.*)$"),
        format!(
            r"^(?:{pri})?{old} (?<appname>[^\s\[:]+)(?:\[(?<procid>[^\]]*)\])?:(?: +(?<message>.*))?$"
        ),
        format!(r"^{pri}{old} (?<message>.*)$"),
        format!(r"^{pri}(?<message>.*)$"),
    ]
    .iter()
    .map(|pattern| regex(pattern))
    .collect()
});

/// The fields a line holds, as `docs/formats-logs-reference.md` describes them: a nil value writes no field, and
/// structured data writes one for each parameter and one for an element with none.
fn syslog(line: &str) -> Option<Vec<(String, String)>> {
    let read = |pattern: &Regex| {
        let found = pattern.captures(line)?;
        let number = found
            .name("pri")
            .map(|p| p.as_str().parse::<u32>().unwrap());
        number.is_none_or(|p| p <= 191).then_some((found, number))
    };
    let (found, pri) = SYSLOG.iter().find_map(read)?;
    let mut out: Vec<(String, String)> = Vec::new();
    if let Some(pri) = pri {
        let parts = [("pri", pri), ("facility", pri / 8), ("severity", pri % 8)];
        out.extend(parts.map(|(name, part)| (name.to_owned(), part.to_string())));
    }
    for name in [
        "version",
        "timestamp",
        "hostname",
        "appname",
        "procid",
        "msgid",
    ] {
        let value = found.name(name).filter(|v| v.as_str() != "-");
        out.extend(value.map(|v| (name.to_owned(), v.as_str().to_owned())));
    }
    for element in SD_ELEMENT.captures_iter(found.name("sd").map_or("", |sd| sd.as_str())) {
        let name = format!("structured_data.{}", &element[1]);
        let params = SD_PARAMS.captures_iter(&element[2]);
        let before = out.len();
        out.extend(params.map(|p| {
            let value = SD_ESCAPE.replace_all(&p[2], "$1").into_owned();
            (format!("{name}.{}", &p[1]), value)
        }));
        if out.len() == before {
            out.push((name, String::new()));
        }
    }
    let message = found.name("message").map_or("", |m| m.as_str());
    if !message.trim().is_empty() {
        out.push(("message".to_owned(), message.to_owned()));
    }
    Some(out)
}

/// W3's arms at their level: 0 `frame`, 1 `parse`, 2 `literals`, 3 `has` and 4 `scrub`, each adding
/// a step to the last.
fn w3(arm: &str) -> Vec<Read> {
    let level = ["frame", "parse", "literals", "has", "scrub"]
        .iter()
        .position(|name| *name == arm.trim_end_matches("_coloured"))
        .expect("a W3 arm");
    let coloured = arm.ends_with("_coloured");
    let literals = RegexSet::new(w3::literals()).unwrap();
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| {
        let plain = text(r.bytes);
        let Some(mut fields) = syslog(plain) else {
            return;
        };
        let message = |fields: &[(String, String)]| {
            let last = fields.last().filter(|(name, _)| name == "message");
            last.map_or_else(String::new, |(_, text)| text.clone())
        };
        let mut line = plain.to_owned();
        if let Some(head) = plain
            .strip_suffix(&message(&fields))
            .filter(|h| coloured && *h != plain)
        {
            let shown = format!("{head}{}{}", text(w3::COLOURED), message(&fields));
            // A line whose message alone says it is syslog stays plain.
            if let Some(read) = syslog(&shown) {
                (line, fields) = (shown, read);
            }
        }
        let literal = level >= 2 && literals.is_match(&message(&fields));
        let rules = ["appname", "procid", "msgid", "hostname", "message"];
        let rules = rules.map(|rule| level >= 3 && fields.iter().any(|(name, _)| name == rule));
        let left = masked(&message(&fields));
        let changed = level >= 4 && left != message(&fields);
        if changed {
            fields.last_mut().unwrap().1 = left;
        }
        if level == 0 {
            fields.clear();
        }
        let outcome = 1 + fields.len() as u64 + held(&rules) + held(&[literal, changed]);
        let mut shown = vec![line];
        shown.extend(fields.into_iter().flat_map(<[String; 2]>::from));
        shown.push(format!("{literal} {}", places(&rules)));
        out.push((outcome, shown));
    });
    out
}

#[test]
fn every_batch_digest_is_the_one_read_apart_from_grippo() {
    corpus::committed_only();
    let mut wrong = Vec::new();
    for (id, records, committed) in sizes::passes() {
        let (workload, arm) = id.split_once('/').unwrap();
        let read = match workload {
            "W1" => w1(arm),
            "W2" => w2(arm),
            "W3" => w3(arm),
            "W4" => w4(arm),
            "W5" => w5(arm),
            "W6" => w6(arm),
            _ => w7(arm),
        };
        let mut shown = sizes::Shown::default();
        for item in read.iter().flat_map(|(_, items)| items) {
            shown.text(item);
        }
        let digests = [
            sizes::digest(read.iter().map(|(outcome, _)| *outcome)),
            shown.0,
        ];
        if (read.len(), digests) != (records, committed) {
            wrong.push(format!("{id}: {} records, {digests:#018x?}", read.len()));
        }
    }
    assert!(
        wrong.is_empty(),
        "sizes.rs commits others:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn every_arm_gives_what_it_commits() {
    corpus::committed_only();
    let workloads = [
        w1::arms(),
        w2::arms(),
        w3::arms(),
        w4::arms(),
        w5::arms(),
        w6::arms(),
        w7::filters(),
        w7::compile(),
    ];
    let checks = sizes::CHECKS.take();
    assert_eq!(checks.len(), workloads.iter().flatten().count());
    for check in checks {
        check();
    }
}
