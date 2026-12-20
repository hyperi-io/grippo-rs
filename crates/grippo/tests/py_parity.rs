// Project:   grippo
// File:      crates/grippo/tests/py_parity.rs
// Purpose:   The Rust API's answers over the corpus, the golden the Python binding is held to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `tests/fixtures/py_parity.json` holds one SHA-256 per primitive and corpus
//! file over what the Rust API answers for each record. `grippo-py`'s
//! `test_rust_parity.py` computes the same digests through the binding.
//! `GRIPPO_BLESS=1 cargo test -p grippo --test py_parity` rewrites the file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use grippo::expr::{EvalError, Outcome, Program};
use grippo::field::{Field, Scan, field};
use grippo::scrub::Scrubber;
use grippo::scrub::field::url_userinfos;
use grippo::strmatch::StrMatcher;
use grippo_testkit::corpus::{self, Mode, Unit};
use regex_automata::meta::Regex;
use regex_automata::{Anchored, Input};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Corpus files read as text, and as JSON records.
const TEXT_TAGS: [&str; 7] = ["text", "syslog", "kv", "access", "cef", "w3c", "csv"];
const JSON_TAGS: [&str; 1] = ["json"];
/// Corpus files read for URL userinfo: the text files, and the URL parser's cases.
const USERINFO_TAGS: [&str; 8] = ["text", "syslog", "kv", "access", "cef", "w3c", "csv", "uri"];

const PATTERNS: [&str; 8] = [
    r"^\d{4}-\d{2}-\d{2}",
    "error|fail|denied",
    r"\b\d{1,3}(\.\d{1,3}){3}\b",
    "(?i)password",
    r"^<\d+>",
    "GET /",
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}",
    "AKIA",
];

const FIELDS: [&str; 5] = ["IPV4", "IPV6", "MAC", "UUID", "EMAILADDRESS"];

const FILTERS: [&str; 7] = [
    r#"level == "error""#,
    r#"severity == "high""#,
    "status == 200",
    "has(message)",
    r#"host.name == "web-1""#,
    "a < b",
    "size(tags) > 1",
];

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

/// `(file key, records)` for every committed file tagged one of `tags`, each
/// record valid UTF-8, a file unit being one record.
fn records(tags: &[&str]) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for source in corpus::MANIFEST.iter() {
        if source.mode != Mode::Committed {
            continue;
        }
        for file in &source.files {
            if !file.tags.iter().any(|t| tags.contains(&t.as_str())) {
                continue;
            }
            let bytes = corpus::file_bytes(&source.id, &file.path);
            let each: Vec<&[u8]> = match file.unit {
                Unit::File => vec![&bytes],
                Unit::Line => corpus::lines(&bytes).map(|(_, l)| l).collect(),
            };
            let texts = each
                .into_iter()
                .filter_map(|r| std::str::from_utf8(r).ok().map(str::to_owned))
                .collect();
            out.push((format!("{}/{}", source.id, file.path), texts));
        }
    }
    out
}

/// The `str` index of byte `byte` of `text`, counted on from `(from_byte, from_char)`.
fn char_at(text: &str, byte: usize, from: &mut (usize, usize)) -> usize {
    from.1 += text[from.0..byte].chars().count();
    from.0 = byte;
    from.1
}

fn error_name(kind: EvalError) -> String {
    let debug = format!("{kind:?}");
    let mut out = String::new();
    for (i, c) in debug.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn entry(files: usize, digests: BTreeMap<String, (usize, String)>) -> Value {
    let rows: serde_json::Map<String, Value> = digests
        .into_iter()
        .map(|(k, (n, sha))| (k, json!({"records": n, "sha256": sha})))
        .collect();
    assert!(files > 0, "no corpus files");
    Value::Object(rows)
}

fn scrub_digests() -> Value {
    let scrubber = Scrubber::bundled().unwrap();
    let mut scratch = scrubber.scratch();
    let mut report = scrubber.report();
    let all = records(&TEXT_TAGS);
    let mut rows = BTreeMap::new();
    for (key, texts) in &all {
        let mut feed = Feed(Sha256::new());
        for text in texts {
            report.clear();
            let out = scrubber.scrub_text_with(text.as_bytes(), &mut scratch, &mut report);
            feed.bytes(out.as_deref().unwrap_or(text.as_bytes()));
            let found: Vec<_> = report.entries().collect();
            feed.number(found.len());
            for e in found {
                feed.bytes(e.rule.as_bytes());
                feed.bytes(e.layer.as_str().as_bytes());
                feed.bytes(e.kind.as_str().as_bytes());
                feed.number(e.count as usize);
            }
        }
        rows.insert(key.clone(), (texts.len(), hex(feed)));
    }
    entry(all.len(), rows)
}

fn strmatch_digests() -> Value {
    let matchers: Vec<StrMatcher> = PATTERNS
        .iter()
        .map(|p| StrMatcher::new(p).unwrap())
        .collect();
    let all = records(&TEXT_TAGS);
    let mut rows = BTreeMap::new();
    for (key, texts) in &all {
        let mut feed = Feed(Sha256::new());
        for text in texts {
            for m in &matchers {
                feed.number(usize::from(m.is_match(text.as_bytes())));
            }
        }
        rows.insert(key.clone(), (texts.len(), hex(feed)));
    }
    entry(all.len(), rows)
}

/// Byte spans of `field` in `text` as the binding's `find_all` reads them:
/// the field's scan at each char, its regex anchored there where it defers.
/// `regex` holds the field's regex, built on its first defer.
fn field_spans(field: &Field, regex: &OnceCell<Regex>, text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let end = match (field.scan)(text.as_bytes(), at) {
            Scan::Match(end) => Some(end),
            Scan::NoMatch => None,
            // Defer, or an answer a later grippo adds: the regex says.
            _ => regex
                .get_or_init(|| Regex::new(field.regex).unwrap())
                .find(Input::new(text).range(at..).anchored(Anchored::Yes))
                .map(|m| m.end()),
        };
        match end {
            Some(end) if end > at => {
                spans.push((at, end));
                at = end;
            }
            _ => at += text[at..].chars().next().map_or(1, char::len_utf8),
        }
    }
    spans
}

fn field_digests() -> Value {
    let fields: Vec<&Field> = FIELDS.iter().map(|name| field(name).unwrap()).collect();
    let regexes: Vec<OnceCell<Regex>> = fields.iter().map(|_| OnceCell::new()).collect();
    let all = records(&TEXT_TAGS);
    let mut rows = BTreeMap::new();
    for (key, texts) in &all {
        let mut feed = Feed(Sha256::new());
        for text in texts {
            for (f, regex) in fields.iter().zip(&regexes) {
                let mut at = (0, 0);
                let spans: Vec<(usize, usize)> = field_spans(f, regex, text)
                    .into_iter()
                    .map(|(start, end)| {
                        let start = char_at(text, start, &mut at);
                        (start, char_at(text, end, &mut at))
                    })
                    .collect();
                feed.number(spans.len());
                for (start, end) in spans {
                    feed.number(start);
                    feed.number(end);
                }
            }
        }
        rows.insert(key.clone(), (texts.len(), hex(feed)));
    }
    entry(all.len(), rows)
}

fn expr_digests() -> Value {
    let programs: Vec<Option<Program>> = FILTERS.iter().map(|f| Program::compile(f).ok()).collect();
    let all = records(&JSON_TAGS);
    let mut rows = BTreeMap::new();
    for (key, texts) in &all {
        let mut feed = Feed(Sha256::new());
        for text in texts {
            for program in &programs {
                let answer = match program.as_ref().map(|p| p.eval(text.as_bytes())) {
                    None => "refused".to_owned(),
                    Some(Outcome::True) => "true".to_owned(),
                    Some(Outcome::False) => "false".to_owned(),
                    Some(Outcome::Error(kind)) => error_name(kind),
                };
                feed.bytes(answer.as_bytes());
            }
        }
        rows.insert(key.clone(), (texts.len(), hex(feed)));
    }
    entry(all.len(), rows)
}

fn userinfo_digests() -> Value {
    let all = records(&USERINFO_TAGS);
    let mut rows = BTreeMap::new();
    for (key, texts) in &all {
        let mut feed = Feed(Sha256::new());
        for text in texts {
            let found = url_userinfos(text);
            feed.number(found.len());
            for userinfo in found {
                feed.bytes(userinfo.as_bytes());
            }
        }
        rows.insert(key.clone(), (texts.len(), hex(feed)));
    }
    entry(all.len(), rows)
}

fn golden() -> Value {
    json!({
        "patterns": PATTERNS,
        "fields": FIELDS,
        "filters": FILTERS,
        "text_tags": TEXT_TAGS,
        "json_tags": JSON_TAGS,
        "userinfo_tags": USERINFO_TAGS,
        "digests": {
            "scrub": scrub_digests(),
            "strmatch": strmatch_digests(),
            "field": field_digests(),
            "expr": expr_digests(),
            "userinfo": userinfo_digests(),
        },
    })
}

#[test]
fn the_golden_is_what_the_rust_api_answers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/py_parity.json");
    let now = golden();
    if std::env::var_os("GRIPPO_BLESS").is_some() {
        let text = serde_json::to_string_pretty(&now).unwrap();
        std::fs::write(&path, format!("{text}\n")).unwrap();
        return;
    }
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        written == now,
        "tests/fixtures/py_parity.json is stale: GRIPPO_BLESS=1 cargo test -p grippo --test py_parity"
    );
}
