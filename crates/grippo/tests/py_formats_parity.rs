// Project:   grippo
// File:      crates/grippo/tests/py_formats_parity.rs
// Purpose:   What ParsePlan answers over the corpus, the golden the Python binding's format parity test reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `tests/fixtures/py_formats_parity.json` holds one SHA-256 per chain and corpus file over what
//! `ParsePlan` answers for each record: its status, layers, the names it wrote in order and the
//! record as nested JSON. `grippo-py`'s `test_formats.py` computes the same digests through the
//! binding. `GRIPPO_BLESS=1 cargo test -p grippo --test py_formats_parity` rewrites the file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use grippo::format::Formats;
use grippo::number::NumberReading;
use grippo::parse::{Fields, ParsePlan, ParseStatus};
use grippo_testkit::corpus::{self, Mode, Unit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// A chain, and the corpus tags whose files it reads.
const CHAINS: [(&str, &[&str]); 8] = [
    ("syslog", &["syslog"]),
    ("cef", &["cef"]),
    ("leef", &["leef"]),
    ("kv", &["kv"]),
    ("csv", &["csv"]),
    ("xml", &["xml"]),
    ("ndjson", &["json"]),
    ("auto", &["syslog", "cef", "leef", "kv", "json", "xml"]),
];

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

/// `(file key, records)` for every committed file tagged one of `tags`, each record valid UTF-8.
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

const fn status_name(status: ParseStatus) -> &'static str {
    match status {
        ParseStatus::Parsed => "parsed",
        ParseStatus::Fallback => "fallback",
        ParseStatus::DepthLimit => "depth_limit",
        ParseStatus::Truncated => "truncated",
        ParseStatus::Rejected => "rejected",
        _ => "other",
    }
}

/// The text of one record's parse as the binding feeds it, with the byte range left unparsed.
fn feed_record(feed: &mut Feed, plan: &ParsePlan, text: &str) {
    let mut fields = Fields::new();
    let outcome = plan.parse(text.as_bytes(), &mut fields);
    feed.bytes(status_name(outcome.status()).as_bytes());
    feed.number(outcome.layers());
    let rest = outcome.rest().map(|r| (r.start, r.end));
    feed.number(rest.map_or(0, |(start, _)| start + 1));
    feed.number(rest.map_or(0, |(_, end)| end + 1));
    feed.bytes(outcome.format().unwrap_or("").as_bytes());
    feed.number(fields.len());
    for name in fields.names() {
        feed.bytes(name.as_bytes());
    }
    let mut json = String::new();
    match fields.write_json(NumberReading::Exact, &mut json) {
        Ok(()) => feed.bytes(json.as_bytes()),
        Err(_) => feed.bytes(b"\x00error"),
    }
}

fn golden() -> Value {
    let formats = Formats::stock();
    let mut digests = serde_json::Map::new();
    for (chain, tags) in CHAINS {
        let plan = ParsePlan::from_chain(chain, &formats).unwrap();
        let all = records(tags);
        assert!(!all.is_empty(), "no corpus file for {chain}");
        let mut rows = BTreeMap::new();
        for (key, texts) in &all {
            let mut feed = Feed(Sha256::new());
            for text in texts {
                feed_record(&mut feed, &plan, text);
            }
            rows.insert(
                key.clone(),
                json!({"records": texts.len(), "sha256": hex(feed)}),
            );
        }
        digests.insert(chain.to_owned(), json!(rows));
    }
    json!({
        "chains": CHAINS.map(|(chain, tags)| json!({"chain": chain, "tags": tags})),
        "digests": digests,
    })
}

#[test]
fn the_golden_is_what_the_rust_api_answers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/py_formats_parity.json");
    let now = golden();
    if std::env::var_os("GRIPPO_BLESS").is_some() {
        let text = serde_json::to_string_pretty(&now).unwrap();
        std::fs::write(&path, format!("{text}\n")).unwrap();
        return;
    }
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        written == now,
        "tests/fixtures/py_formats_parity.json is stale: GRIPPO_BLESS=1 cargo test -p grippo --test py_formats_parity"
    );
}
