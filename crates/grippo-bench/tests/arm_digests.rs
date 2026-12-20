// Project:   grippo
// File:      crates/grippo-bench/tests/arm_digests.rs
// Purpose:   Every batch arm's committed digest is the fold of outcomes a reference reader gives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The bench checks each arm's output against the digest `sizes.rs` commits. This target rebuilds
//! that digest from the fixture without grippo: the JSON arms from `serde_json`, the access-log
//! arms from the `regex` crate and `jiff`, the XML arms from `roxmltree`, and the syslog arms from
//! a regex reading of RFC 5424 and RFC 3164. A digest folds each record's outcome in order, so a
//! swapped or offsetting pair of errors changes it.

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

use std::collections::BTreeSet;
use std::sync::LazyLock;

use grippo_testkit::cel_int::int_text;
use grippo_testkit::corpus;
use grippo_testkit::json_fields::{self, Field, Kind};
use regex::bytes::Regex;
use roxmltree::{Document, Node};

/// What a JSON record gives each sink, read from the JSON alone.
struct Json {
    /// The bytes of every field's value.
    bytes: u64,
    /// The fields.
    fields: u64,
    /// The distinct field names, the cells of a typed row.
    cells: u64,
}

fn json(record: &[u8]) -> Json {
    let fields = json_fields::fields(record).expect("a record json_fields reads");
    let names: BTreeSet<String> = fields.iter().map(Field::path).collect();
    Json {
        bytes: fields.iter().map(|f| f.text.len() as u64).sum(),
        fields: fields.len() as u64,
        cells: names.len() as u64,
    }
}

/// `f` over each record in order.
fn each<T: AsRef<[u8]>>(records: &[T], f: impl Fn(&Json) -> u64) -> Vec<u64> {
    records.iter().map(|r| f(&json(r.as_ref()))).collect()
}

/// The sink a W1 or W5 arm name ends in, as the outcome of one JSON record.
fn by_sink(sink: &str, record: &Json) -> u64 {
    match sink {
        "count" | "store" => record.bytes,
        "fields" => record.fields,
        "typed" => record.cells,
        other => panic!("no sink {other}"),
    }
}

fn w1(arm: &str) -> Vec<u64> {
    let (shape, sink) = arm.split_once('_').expect("shape_sink");
    let shape = w1::SHAPES
        .iter()
        .find(|s| s.name == shape)
        .expect("a shape");
    each(&w1::records(shape), |r| by_sink(sink, r))
}

/// One text capture of a common log line.
struct Access<'a> {
    verb: Option<&'a [u8]>,
    request: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
    timestamp: &'a [u8],
    response: Option<&'a [u8]>,
    bytes: Option<&'a [u8]>,
}

/// A common log line: the host, ident and user, the time, the request line, the status and the size.
static ACCESS_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"^\S+ \S+ \S+ \[(?<timestamp>[^\]]+)\] ""#,
        r#"(?:(?<verb>[A-Za-z][A-Za-z-]*) (?<request>\S+)(?: HTTP/(?<version>[0-9.]+))?|.*?)""#,
        r#" (?:-|(?<response>[0-9]+)) (?:-|(?<bytes>[0-9]+))$"#,
    ))
    .unwrap()
});
static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new("[0-9]+").unwrap());
static QUERY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\?.*$").unwrap());
static HOST: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new("win-dc-[0-9]+").unwrap());

fn w2(arm: &str) -> Vec<u64> {
    let mut out = Vec::new();
    corpus::for_each_record("access", |r| {
        let Some(c) = ACCESS_LINE.captures(r.bytes) else {
            return;
        };
        let get = |name: &str| c.name(name).map(|m| m.as_bytes());
        let at = Access {
            verb: get("verb"),
            request: get("request"),
            version: get("version"),
            timestamp: get("timestamp").unwrap(),
            response: get("response"),
            bytes: get("bytes"),
        };
        out.push(access_outcome(arm, &at));
    });
    out
}

/// The outcome of one parsed line for the W2 arm, each step's outcome as the arm doc names it.
fn access_outcome(arm: &str, at: &Access<'_>) -> u64 {
    let int = |text: Option<&[u8]>| -> u64 {
        text.and_then(|t| std::str::from_utf8(t).ok()?.parse::<i64>().ok())
            .unwrap_or(0)
            .cast_unsigned()
    };
    let gsub = || {
        at.request.map_or(0, |request| {
            let numbered = DIGITS.replace_all(request, &b"N"[..]);
            QUERY.replace_all(&numbered, &b""[..]).len() as u64
        })
    };
    let convert = || {
        let version = at
            .version
            .and_then(|v| std::str::from_utf8(v).ok()?.parse::<f64>().ok())
            .unwrap_or(0.0);
        int(at.response) ^ int(at.bytes) ^ version.to_bits()
    };
    let date = || {
        let stamp = std::str::from_utf8(at.timestamp).unwrap();
        jiff::fmt::strtime::parse("%d/%b/%Y:%H:%M:%S %z", stamp)
            .and_then(|t| t.to_timestamp())
            .map_or(0, |ts| {
                ts.strftime("%Y-%m-%dT%H:%M:%S.%3fZ").to_string().len() as u64
            })
    };
    let conditions = || {
        let failed = at.response.is_some_and(|r| int(Some(r)) >= 400);
        u64::from(failed) + u64::from(at.verb == Some(b"GET"))
    };
    let grok = 1_u64;
    match arm {
        "grok" => grok,
        "gsub" => grok + gsub(),
        "convert" => grok ^ convert(),
        "date" => grok + date(),
        "conditions" => grok + conditions(),
        "all" => ((grok + gsub()) ^ convert()) + date() + conditions(),
        other => panic!("no W2 arm {other}"),
    }
}

fn w5(arm: &str) -> Vec<u64> {
    let records = |recs: Vec<(Vec<u8>, String)>| -> Vec<Vec<u8>> {
        recs.into_iter().map(|(bytes, _)| bytes).collect()
    };
    match arm {
        "numbers_count" => each(&records(w5::numbers()), |r| r.bytes),
        "numbers_typed" => each(&records(w5::numbers()), |r| r.cells),
        "wide_fields" => each(&records(w5::wide()), |r| 1 + r.fields),
        "wide_json" => each(&records(w5::wide()), |_| 1),
        "held_store" => each(&records(w5::wide()), |r| r.bytes),
        other => panic!("no W5 arm {other}"),
    }
}

/// The flat JSON records of 12 to 20 fields, the twins of W6's `MessagePack` records.
fn flat15() -> Vec<Vec<u8>> {
    w1::records(&w1::SHAPES[0])
}

fn w6(arm: &str) -> Option<Vec<u64>> {
    let (source, sink) = arm.split_once('_')?;
    if source != "msgpack" {
        return None;
    }
    let records = flat15();
    if sink == "typed" {
        return Some(each(&records, |r| r.cells));
    }
    let pairs: Vec<w6::Pairs> = records
        .iter()
        .map(|r| {
            let fields = json_fields::fields(r).unwrap();
            fields
                .iter()
                .map(|f| (f.path(), Some(f.text.clone())))
                .collect()
        })
        .collect();
    let (column, median) = w6::numeric_column(&pairs);
    let over = |record: &[u8]| {
        let fields = json_fields::fields(record).unwrap();
        let value = fields.iter().find(|f| f.path() == column);
        u64::from(
            value
                .and_then(|f| int_text(&f.text))
                .is_some_and(|v| v > median),
        )
    };
    Some(records.iter().map(|r| json(r).fields + over(r)).collect())
}

/// The integer a record holds at `column`, read from its JSON.
fn column_value(record: &[u8], column: &str) -> i64 {
    let fields = json_fields::fields(record).unwrap();
    let field = fields.iter().find(|f| f.path() == column).unwrap();
    assert!(matches!(field.kind, Kind::Number | Kind::String));
    int_text(&field.text).unwrap()
}

fn numeric(family: &str, kind: &str) -> Vec<u64> {
    let n: usize = match family {
        "numeric12" => 12,
        other => other.strip_prefix("sep").unwrap().parse().unwrap(),
    };
    if kind == "xml" {
        let events = w7::xml_all();
        let ids: BTreeSet<i64> = events.iter().filter_map(|e| w7::event_id(e)).collect();
        let ids: Vec<i64> = ids.into_iter().collect();
        let thresholds: Vec<i64> = (1..=12).map(|i| ids[(ids.len() - 1) * i / 13]).collect();
        return events
            .iter()
            .map(|e| {
                let id = w7::event_id(e);
                thresholds[..n]
                    .iter()
                    .filter(|t| id.is_some_and(|id| id > **t))
                    .count() as u64
            })
            .collect();
    }
    let flat = w7::flat(true);
    flat.raw
        .iter()
        .map(|r| {
            let v = column_value(r, &flat.column);
            flat.thresholds[..n].iter().filter(|t| v > **t).count() as u64
        })
        .collect()
}

/// The first element child of `parent` named `name`.
fn child<'a, 'i>(parent: Option<Node<'a, 'i>>, name: &str) -> Option<Node<'a, 'i>> {
    parent.and_then(|p| p.children().find(|n| n.has_tag_name(name)))
}

/// A Sysmon event's twelve filters, read with `roxmltree`: the text of `W4`'s `FILTERS`.
fn sysmon(event: &[u8]) -> [bool; 12] {
    let doc = Document::parse(std::str::from_utf8(event).unwrap()).unwrap();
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

fn filters_true(event: &[u8]) -> u64 {
    sysmon(event).iter().filter(|taken| **taken).count() as u64
}

/// Whether a text or an attribute value of the event holds a `win-dc-` host.
fn holds_host(event: &[u8]) -> bool {
    let doc = Document::parse(std::str::from_utf8(event).unwrap()).unwrap();
    doc.descendants().any(|n| {
        n.text().is_some_and(|t| HOST.is_match(t))
            || n.attributes().any(|a| HOST.is_match(a.value()))
    })
}

/// Whether the event has a `TerminalSessionId`, which the defaults mask as a credential field for
/// its `session`. Only a process-create event holds one.
fn holds_session_id(event: &[u8]) -> bool {
    let doc = Document::parse(std::str::from_utf8(event).unwrap()).unwrap();
    doc.descendants()
        .any(|n| n.has_tag_name("Data") && n.attribute("Name") == Some("TerminalSessionId"))
}

fn w4(arm: &str) -> Vec<u64> {
    let events = w4::events();
    let len = |e: &Vec<u8>| e.len() as u64;
    match arm {
        "copy" => events.iter().map(len).collect(),
        "filters" => events.iter().map(|e| len(e) + filters_true(e)).collect(),
        // The one-rule scrubber masks credential fields as well, so a `TerminalSessionId` counts.
        "mask" => events
            .iter()
            .map(|e| len(e) + u64::from(holds_host(e) || holds_session_id(e)))
            .collect(),
        "scrub" | "scoped" => events
            .iter()
            .map(|e| len(e) + u64::from(holds_session_id(e)))
            .collect(),
        // The one-rule scrubber has masked what the defaults would, so they change nothing.
        "all" => events
            .iter()
            .map(|e| len(e) + filters_true(e) + u64::from(holds_host(e) || holds_session_id(e)))
            .collect(),
        other => panic!("no W4 arm {other}"),
    }
}

fn w7(arm: &str) -> Option<Vec<u64>> {
    match arm {
        "gzip_ndjson30" => {
            return Some(each(&w7::records_with(28..=36, usize::MAX), |r| r.fields));
        }
        "short_count" => return Some(each(&w7::shortest_flat(), |r| r.bytes)),
        "short_fields" => return Some(each(&w7::shortest_flat(), |r| r.fields)),
        _ => {}
    }
    let (family, kind) = arm.rsplit_once('_')?;
    match family {
        "firstset" if kind == "xml" => Some(
            w7::xml_all()
                .iter()
                .filter(|e| w7::event_id(e) == Some(1))
                .map(|e| filters_true(e))
                .collect(),
        ),
        "rowsfirst" | "rowslast" => Some(rows(family)),
        "numeric12" | "sep1" | "sep2" | "sep4" | "sep8" => Some(numeric(family, kind)),
        _ => None,
    }
}

/// W7's `rowsfirst` and `rowslast`: the eight `==` rows read first, then the two filters, over the
/// flat records of the first field's group.
fn rows(family: &str) -> Vec<u64> {
    let flat = w7::flat(false);
    let at = if family == "rowslast" {
        flat.head.len() - 1
    } else {
        0
    };
    let field = flat.head[at].path();
    let seen = flat
        .head
        .iter()
        .find(|f| f.path() == field)
        .unwrap()
        .text
        .clone();
    flat.raw
        .iter()
        .map(|record| {
            let fields = json_fields::fields(record).unwrap();
            let row = fields
                .iter()
                .find(|f| f.path() == field)
                .is_some_and(|f| f.text == seen);
            let value = column_value(record, &flat.column);
            let held = fields.iter().any(|f| f.path() == flat.first);
            u64::from(row)
                + u64::from(held && value > flat.thresholds[3])
                + u64::from(value > flat.thresholds[8])
        })
        .collect()
}

/// The W6 OTLP records as the fields `ndjson` writes for their OTLP/JSON form, which is what
/// `Protobuf::otlp` reads a record into.
fn otlp_json_records() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for tag in ["otlp-logs", "otlp-events"] {
        corpus::for_each_record(tag, |r| {
            let export: serde_json::Value = serde_json::from_slice(r.bytes).unwrap();
            for resource in export["resourceLogs"].as_array().unwrap() {
                for scope in resource["scopeLogs"].as_array().unwrap() {
                    for record in scope["logRecords"].as_array().unwrap() {
                        out.push(serde_json::to_vec(record).unwrap());
                    }
                }
            }
        });
    }
    out
}

fn w6_otlp(sink: &str) -> Vec<u64> {
    let records = otlp_json_records();
    if sink == "typed" {
        return each(&records, |r| r.cells);
    }
    let pairs: Vec<w6::Pairs> = records
        .iter()
        .map(|r| {
            let fields = json_fields::fields(r).unwrap();
            fields
                .iter()
                .map(|f| (f.path(), Some(f.text.clone())))
                .collect()
        })
        .collect();
    let (column, median) = w6::numeric_column(&pairs);
    records
        .iter()
        .map(|r| {
            let fields = json_fields::fields(r).unwrap();
            let over = fields
                .iter()
                .find(|f| f.path() == column)
                .and_then(|f| int_text(&f.text))
                .is_some_and(|v| v > median);
            fields.len() as u64 + u64::from(over)
        })
        .collect()
}

/// A syslog line as RFC 5424 and RFC 3164 read it: the fields it holds and its message.
struct Syslog {
    names: Vec<&'static str>,
    message: String,
}

/// One structured data parameter, `name="value"`, the name running to its `=` and the value
/// holding `\"`, `\\` and `\]` escaped.
const SD_PARAM: &str = r#"[^="\]]+="(?:[^"\\]|\\.)*""#;

/// One structured data element, `[id param param]`.
static SD_ELEMENT: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(&format!(r"\[[^\s\]]+(?: {SD_PARAM})*\]")).unwrap());
static SD_PARAMS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(SD_PARAM).unwrap());
/// `<PRI>1 timestamp host app procid msgid structured-data message`.
static RFC5424: LazyLock<regex::Regex> = LazyLock::new(|| {
    let element = format!(r"\[[^\s\]]+(?: {SD_PARAM})*\]");
    regex::Regex::new(&format!(
        r"^<(\d{{1,3}})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:{element})+)(?: (.*))?$"
    ))
    .unwrap()
});
/// The shorter header a sender writes after the version: the msgid is nil and no structured data
/// follows.
static SHORT_5424: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) - (.*)$").unwrap());
/// `[<PRI>]Mmm dd hh:mm:ss host rest`.
static RFC3164: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"^(?:<(\d{1,3})>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d\d:\d\d:\d\d (\S+) (.*)$",
    )
    .unwrap()
});
/// `tag[pid]: message`.
static TAG: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^([^\s\[:]+)(?:\[([^\]]*)\])?:(?: (.*))?$").unwrap());
static PRI_ONLY: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^<(\d{1,3})>(.*)$").unwrap());

/// Whether a `<PRI>` holds a facility and severity: no more than 191.
fn pri_ok(pri: &str) -> bool {
    pri.parse::<u32>().is_ok_and(|p| p <= 191)
}

/// The fields RFC 5424 and RFC 3164 give a line, as `docs/formats.md` describes them: a nil
/// value writes no field, structured data writes one for each parameter and one for an element
/// with none, a line with no `<PRI>` is syslog only when a tag or a nested format follows its host,
/// and a `<PRI>` ahead of anything else is the PRI and a message.
fn syslog(line: &str) -> Option<Syslog> {
    let pri = ["pri", "facility", "severity"];
    if let Some(c) = RFC5424.captures(line).filter(|c| pri_ok(&c[1])) {
        let mut names: Vec<&'static str> = [pri.as_slice(), &["version"]].concat();
        let header = [
            ("timestamp", 2),
            ("hostname", 3),
            ("appname", 4),
            ("procid", 5),
            ("msgid", 6),
        ];
        names.extend(
            header
                .iter()
                .filter(|(_, at)| &c[*at] != "-")
                .map(|(n, _)| *n),
        );
        if &c[7] != "-" {
            for element in SD_ELEMENT.find_iter(&c[7]) {
                let params = SD_PARAMS.find_iter(element.as_str()).count();
                names.extend(std::iter::repeat_n("structured_data", params.max(1)));
            }
        }
        let message = c.get(8).map_or("", |m| m.as_str());
        if !message.is_empty() {
            names.push("message");
        }
        return Some(Syslog {
            names,
            message: message.to_owned(),
        });
    }
    if let Some(c) = SHORT_5424.captures(line).filter(|c| pri_ok(&c[1])) {
        let mut names: Vec<&'static str> = [pri.as_slice(), &["version"]].concat();
        let header = [
            ("timestamp", 2),
            ("hostname", 3),
            ("appname", 4),
            ("procid", 5),
        ];
        names.extend(
            header
                .iter()
                .filter(|(_, at)| &c[*at] != "-")
                .map(|(n, _)| *n),
        );
        names.push("message");
        return Some(Syslog {
            names,
            message: c[6].to_owned(),
        });
    }
    if let Some(c) = RFC3164
        .captures(line)
        .filter(|c| c.get(1).is_none_or(|p| pri_ok(p.as_str())))
    {
        let mut names: Vec<&'static str> = if c.get(1).is_some() {
            pri.to_vec()
        } else {
            Vec::new()
        };
        names.extend(["timestamp", "hostname"]);
        let rest = &c[3];
        let nested = rest.starts_with("LEEF:") || rest.starts_with("CEF:");
        let tag = TAG.captures(rest).filter(|_| !nested);
        if c.get(1).is_none() && tag.is_none() && !nested {
            return None;
        }
        let message = tag.as_ref().map_or(rest, |t| {
            names.push("appname");
            if t.get(2).is_some() {
                names.push("procid");
            }
            t.get(3).map_or("", |m| m.as_str())
        });
        if !message.trim().is_empty() {
            names.push("message");
        }
        return Some(Syslog {
            names,
            message: message.to_owned(),
        });
    }
    let c = PRI_ONLY.captures(line).filter(|c| pri_ok(&c[1]))?;
    Some(Syslog {
        names: vec!["pri", "facility", "severity", "message"],
        message: c[2].to_owned(),
    })
}

/// What the bundled defaults mask in a syslog message of these records, and why each is no
/// credential: an address, sudo's `PWD=`, an SSH key's fingerprint after `key`, postfix's
/// `auth=0/1` count and F5's `username` and `session_id`. No reader outside grippo holds the
/// defaults' verdict, so five patterns hold it, and a line either flagged or not by them and by the
/// defaults the other way is a digest that no longer matches.
static MASKED: LazyLock<regex::RegexSet> = LazyLock::new(|| {
    regex::RegexSet::new([
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
        r"\bPWD=",
        r"\bkey ED25519 SHA256:[A-Za-z0-9+/]{43}",
        r"\bauth=[0-9]+/[0-9]+",
        r#"\b(?:session_id|username)=""#,
    ])
    .unwrap()
});

/// The outcome of one syslog line for W3's arm at `level`: 0 `frame`, 1 `parse`, 2 `literals`,
/// 3 `has` and 4 `scrub`, each adding a step to the last.
fn w3_outcome(level: usize, line: &str, literals: &regex::Regex) -> u64 {
    let Some(read) = syslog(line) else {
        return 1;
    };
    let mut sum = 1;
    if level >= 1 {
        sum += read.names.len() as u64;
    }
    if level >= 2 {
        sum += u64::from(literals.is_match(&read.message));
    }
    if level >= 3 {
        let rules = ["appname", "procid", "msgid", "hostname", "message"];
        sum += rules
            .iter()
            .filter(|rule| read.names.contains(rule))
            .count() as u64;
    }
    if level >= 4 {
        sum += u64::from(MASKED.is_match(&read.message));
    }
    sum
}

fn w3(arm: &str) -> Vec<u64> {
    let level = ["frame", "parse", "literals", "has", "scrub"]
        .iter()
        .position(|name| *name == arm.trim_end_matches("_coloured"))
        .expect("a W3 arm");
    let coloured = arm.ends_with("_coloured");
    let literals = regex::Regex::new(&w3::literals().join("|")).unwrap();
    let mut out = Vec::new();
    corpus::for_each_record("syslog", |r| {
        let mut line = String::from_utf8_lossy(r.bytes).into_owned();
        let Some(read) = syslog(&line) else {
            return;
        };
        if coloured && !read.message.is_empty() && line.ends_with(&read.message) {
            let at = line.len() - read.message.len();
            line.insert_str(at, std::str::from_utf8(w3::COLOURED).unwrap());
        }
        out.push(w3_outcome(level, &line, &literals));
    });
    out
}

/// The outcomes of the arm `id` a reference reader gives, one for each record of a pass.
fn reference(id: &str) -> Option<Vec<u64>> {
    let (workload, arm) = id.split_once('/')?;
    match workload {
        "W1" => Some(w1(arm)),
        "W2" => Some(w2(arm)),
        "W3" => Some(w3(arm)),
        "W4" => Some(w4(arm)),
        "W5" => Some(w5(arm)),
        "W6" if arm.starts_with("otlp_") => Some(w6_otlp(&arm["otlp_".len()..])),
        "W6" => w6(arm),
        "W7" => w7(arm),
        _ => None,
    }
}

#[test]
fn every_batch_digest_is_the_fold_of_outcomes_read_apart_from_grippo() {
    corpus::committed_only();
    let print = std::env::var_os("ARM_DIGESTS_PRINT").is_some();
    let mut wrong = Vec::new();
    for (id, records, digest) in sizes::passes() {
        let Some(outcomes) = reference(id) else {
            wrong.push(format!("{id}: no reference reads this arm"));
            continue;
        };
        let folded = sizes::digest(outcomes.iter().copied());
        if print {
            println!("DIGEST {id} {} {folded}", outcomes.len());
        }
        if outcomes.len() != records || folded != digest {
            wrong.push(format!(
                "{id}: reads {} records and digest {folded}, sizes.rs commits {records} and {digest}",
                outcomes.len()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
