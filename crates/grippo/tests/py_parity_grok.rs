// Project:   grippo
// File:      crates/grippo/tests/py_parity_grok.rs
// Purpose:   What a grok parser makes of the corpus, the golden the Python binding is held to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `tests/fixtures/py_parity_grok.json` holds the specs below and, per spec and
//! corpus file, one SHA-256 over which pattern matched each record and the
//! fields it wrote. `grippo-py`'s `test_grok.py` builds the same parsers from
//! the specs in the file and computes the same digests.
//! `GRIPPO_BLESS=1 cargo test -p grippo --test py_parity_grok` rewrites it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use grippo::Hint;
use grippo::grok::{Dialect, Grok, Span};
use grippo::number::{Number, number_from_hint};
use grippo::parse::{FieldValue, Fields};
use grippo_testkit::corpus::{self, Mode, Unit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// One parser and the corpus files it reads.
struct Spec {
    name: &'static str,
    patterns: &'static [&'static str],
    dialect: &'static str,
    span: &'static str,
    drop_empty: bool,
    lossy_utf8: bool,
    /// Every committed file with one of these tags.
    tags: &'static [&'static str],
    /// Or this one file, `source/path`.
    file: Option<&'static str>,
    /// Every record as bytes, where the others read the valid UTF-8 ones as text.
    raw: bool,
}

const NGINX_ERROR: &str = r"^%{YEAR}/%{MONTHNUM}/%{MONTHDAY} %{TIME} \[%{LOGLEVEL:level}\] %{INT:pid:int}#%{INT:tid:int}: %{GREEDYDATA:message}$";

const SPECS: &[Spec] = &[
    Spec {
        name: "access-typed",
        patterns: &[
            r#"%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion:float})?|%{DATA:rawrequest})" %{NUMBER:response:int} (?:%{NUMBER:bytes:int}|-)"#,
        ],
        dialect: "rust",
        span: "part",
        drop_empty: false,
        lossy_utf8: false,
        tags: &["access"],
        file: None,
        raw: false,
    },
    Spec {
        name: "access-list-whole",
        patterns: &["%{COMBINEDAPACHELOG}", "%{COMMONAPACHELOG}"],
        dialect: "oniguruma",
        span: "whole",
        drop_empty: true,
        lossy_utf8: false,
        tags: &["access"],
        file: None,
        raw: false,
    },
    Spec {
        name: "syslog-typed",
        patterns: &[
            r"%{SYSLOGTIMESTAMP:ts} %{SYSLOGHOST:host} %{DATA:program}(?:\[%{POSINT:pid:int}\])?: %{GREEDYDATA:message}",
        ],
        dialect: "rust",
        span: "part",
        drop_empty: false,
        lossy_utf8: false,
        tags: &["syslog"],
        file: None,
        raw: false,
    },
    Spec {
        name: "text-two-addresses",
        patterns: &["%{IPV4:ip}.*%{IPV4:ip}", "%{IPV4:ip}"],
        dialect: "rust",
        span: "part",
        drop_empty: false,
        lossy_utf8: false,
        tags: &["text"],
        file: None,
        raw: false,
    },
    Spec {
        name: "nginx-error",
        patterns: &[NGINX_ERROR],
        dialect: "rust",
        span: "whole",
        drop_empty: false,
        lossy_utf8: false,
        tags: &[],
        file: Some("own-nginx/error.log"),
        raw: true,
    },
    Spec {
        name: "nginx-error-lossy",
        patterns: &[NGINX_ERROR],
        dialect: "rust",
        span: "whole",
        drop_empty: false,
        lossy_utf8: true,
        tags: &[],
        file: Some("own-nginx/error.log"),
        raw: true,
    },
];

fn spec_json(s: &Spec) -> Value {
    json!({
        "name": s.name,
        "patterns": s.patterns,
        "dialect": s.dialect,
        "span": s.span,
        "drop_empty": s.drop_empty,
        "lossy_utf8": s.lossy_utf8,
        "tags": s.tags,
        "file": s.file,
        "raw": s.raw,
    })
}

fn build(s: &Spec) -> Grok {
    let dialect = match s.dialect {
        "rust" => Dialect::Rust,
        "oniguruma" => Dialect::Oniguruma,
        other => panic!("no dialect {other}"),
    };
    let span = match s.span {
        "part" => Span::Part,
        "whole" => Span::Whole,
        other => panic!("no span {other}"),
    };
    s.patterns
        .iter()
        .fold(Grok::builder(format!("grok:{}", s.name)), |b, p| {
            b.pattern(*p)
        })
        .dialect(dialect)
        .span(span)
        .drop_empty(s.drop_empty)
        .lossy_utf8(s.lossy_utf8)
        .build()
        .unwrap()
}

/// Digest input: each part written with its length, so two parts never run
/// together.
struct Feed(Sha256);

impl Feed {
    fn bytes(&mut self, part: &[u8]) {
        self.0.update((part.len() as u64).to_le_bytes());
        self.0.update(part);
    }

    fn number(&mut self, n: usize) {
        self.0.update((n as u64).to_le_bytes());
    }
}

fn hex(feed: Feed) -> String {
    feed.0.finalize().iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

/// A value as the binding holds it: an int, a float, a bool or text.
fn value(feed: &mut Feed, v: &FieldValue<'_>) {
    match number_from_hint(&v.bytes, v.hint) {
        Some(Number::Int(i)) => {
            feed.bytes(b"i");
            feed.bytes(i.to_string().as_bytes());
        }
        Some(Number::UInt(u)) => {
            feed.bytes(b"i");
            feed.bytes(u.to_string().as_bytes());
        }
        Some(Number::Float(f)) => {
            feed.bytes(b"f");
            feed.bytes(&f.to_bits().to_le_bytes());
        }
        _ if v.hint == Hint::Bool && matches!(&*v.bytes, b"true" | b"false") => {
            feed.bytes(b"b");
            feed.bytes(&v.bytes);
        }
        _ => {
            feed.bytes(b"s");
            feed.bytes(String::from_utf8_lossy(&v.bytes).as_bytes());
        }
    }
}

/// Each name once, in the order first written, a name written twice as a list.
fn fields(feed: &mut Feed, out: &Fields<'_>) {
    let mut names: Vec<&str> = Vec::new();
    for name in out.names() {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    feed.number(names.len());
    for name in names {
        let values: Vec<FieldValue<'_>> = out.get_all(name).collect();
        feed.bytes(name.as_bytes());
        if values.len() > 1 {
            feed.bytes(b"l");
            feed.number(values.len());
        }
        for v in &values {
            value(feed, v);
        }
    }
}

/// `(file key, records)` for the files `s` reads. A text spec keeps the records that are valid
/// UTF-8, as the binding is handed a `str`, and a raw one keeps every record.
fn records(s: &Spec) -> Vec<(String, Vec<Vec<u8>>)> {
    let mut out = Vec::new();
    for source in corpus::MANIFEST.iter() {
        if source.mode != Mode::Committed {
            continue;
        }
        for file in &source.files {
            let key = format!("{}/{}", source.id, file.path);
            let wanted = s.file.map_or_else(
                || file.tags.iter().any(|t| s.tags.contains(&t.as_str())),
                |one| one == key,
            );
            if !wanted {
                continue;
            }
            let bytes = corpus::file_bytes(&source.id, &file.path);
            let each: Vec<&[u8]> = match file.unit {
                Unit::File => vec![&bytes],
                Unit::Line => corpus::lines(&bytes).map(|(_, l)| l).collect(),
            };
            let kept = each
                .into_iter()
                .filter(|r| s.raw || std::str::from_utf8(r).is_ok())
                .map(<[u8]>::to_vec)
                .collect();
            out.push((key, kept));
        }
    }
    assert!(!out.is_empty(), "{} reads no corpus file", s.name);
    out
}

fn digests(s: &Spec) -> Value {
    let grok = build(s);
    let mut rows = serde_json::Map::new();
    for (key, records) in records(s) {
        let mut feed = Feed(Sha256::new());
        let mut matched = 0_usize;
        for record in &records {
            let mut out = Fields::new();
            let won = grok.parse_indexed(record, &mut out).unwrap();
            match won {
                Some(at) => {
                    matched += 1;
                    feed.number(at + 1);
                    fields(&mut feed, &out);
                }
                None => feed.number(0),
            }
        }
        rows.insert(
            key,
            json!({"records": records.len(), "matched": matched, "sha256": hex(feed)}),
        );
    }
    Value::Object(rows)
}

fn golden() -> Value {
    let digests: BTreeMap<&str, Value> = SPECS.iter().map(|s| (s.name, digests(s))).collect();
    json!({
        "specs": SPECS.iter().map(spec_json).collect::<Vec<_>>(),
        "digests": digests,
    })
}

#[test]
fn the_golden_is_what_a_grok_parser_makes_of_the_corpus() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/py_parity_grok.json");
    let now = golden();
    if std::env::var_os("GRIPPO_BLESS").is_some() {
        let text = serde_json::to_string_pretty(&now).unwrap();
        std::fs::write(&path, format!("{text}\n")).unwrap();
        return;
    }
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        written == now,
        "tests/fixtures/py_parity_grok.json is stale: GRIPPO_BLESS=1 cargo test -p grippo --test py_parity_grok"
    );
}
