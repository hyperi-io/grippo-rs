// Project:   grippo
// File:      crates/grippo/tests/py_parity_records.rs
// Purpose:   The Rust API's raw JSON reads over the corpus, the golden the Python binding is held to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `tests/fixtures/py_parity_records.json` holds one SHA-256 per primitive and
//! corpus file over what the raw JSON reads answer for each record. `grippo-py`'s
//! `test_records_parity.py` computes the same digests through `grippo.json`.
//! `GRIPPO_BLESS=1 cargo test -p grippo --test py_parity_records` rewrites the file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use grippo::json::{
    Compare, Edit, Kind, LiteralRowSet, MAX_DEPTH, Park, Text, depth_within, number_form,
    read_keys, repeated_key,
};
use grippo::path::Path;
use grippo::record::Json;
use grippo_testkit::corpus::{self, Mode, Unit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const JSON_TAGS: [&str; 2] = ["json", "ndjson"];

/// Rows of `(path, literal, compare)` over the fields the corpus logs hold.
const ROWS: [(&str, &str, &str); 9] = [
    ("level", "error", "str"),
    ("severity", "high", "text"),
    ("status", "200", "number"),
    ("status", "200", "text"),
    ("host.name", "web-1", "str"),
    ("event.action", "login", "str"),
    ("message", "ok", "text"),
    ("id", "1", "number"),
    ("type", "Microsoft.Compute/virtualMachines", "text"),
];

/// Each edit is `(op, name, value)`: `strip`, `set` and `park`.
const EDITS: [(&str, &str, &str); 3] = [
    ("strip", "level", ""),
    ("set", "message", "x"),
    ("park", "id", "_old"),
];

/// Digest input: each part written with its length, so two parts never run together.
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

const fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Str => "string",
        Kind::Number => "number",
        Kind::Bool => "bool",
        Kind::Null => "null",
        Kind::List => "array",
        Kind::Map => "object",
        _ => "unknown",
    }
}

fn entry(files: usize, digests: BTreeMap<String, (usize, String)>) -> Value {
    let rows: serde_json::Map<String, Value> = digests
        .into_iter()
        .map(|(k, (n, sha))| (k, json!({"records": n, "sha256": sha})))
        .collect();
    assert!(files > 0, "no corpus files");
    Value::Object(rows)
}

/// One digest per file, `each` writing a record's answers into the feed.
fn digests(each: impl Fn(&mut Feed, &str)) -> Value {
    let all = records(&JSON_TAGS);
    let mut rows = BTreeMap::new();
    for (key, texts) in &all {
        let mut feed = Feed(Sha256::new());
        for text in texts {
            each(&mut feed, text);
        }
        rows.insert(key.clone(), (texts.len(), hex(feed)));
    }
    entry(all.len(), rows)
}

fn checks(feed: &mut Feed, text: &str) {
    feed.number(usize::from(depth_within(text.as_bytes(), MAX_DEPTH)));
    feed.number(usize::from(depth_within(text.as_bytes(), 4)));
    feed.number(usize::from(Json::is_valid(text.as_bytes())));
    feed.number(usize::from(Json::is_closed(text.as_bytes())));
}

fn repeats(feed: &mut Feed, text: &str) {
    match repeated_key(text.as_bytes()) {
        Ok(Some(found)) => {
            feed.bytes(found.name.as_bytes());
            feed.number(text[..found.offset].chars().count());
        }
        Ok(None) => feed.bytes(b"none"),
        Err(_) => feed.bytes(b"err"),
    }
}

fn members(feed: &mut Feed, text: &str) {
    let mut at = (0, 0);
    let read = read_keys(text.as_bytes(), |members| {
        members
            .iter()
            .map(|member| {
                let value = member.value()?;
                let found = match value.kind() {
                    Kind::Null => "NULL".to_owned(),
                    Kind::List | Kind::Map => "COMPOSITE".to_owned(),
                    Kind::Str => value.to_str()?.into_owned(),
                    Kind::Number => number_form(value.text()).into_owned(),
                    _ => value.text().to_owned(),
                };
                Some((
                    member.name().into_owned(),
                    kind_name(member.kind()),
                    found,
                    member.span(),
                    member.value_span(),
                ))
            })
            .collect::<Option<Vec<_>>>()
    });
    let Ok(Some(rows)) = read else {
        feed.bytes(b"err");
        return;
    };
    feed.number(rows.len());
    for (name, kind, found, span, value_span) in rows {
        feed.bytes(name.as_bytes());
        feed.bytes(kind.as_bytes());
        feed.bytes(found.as_bytes());
        for offset in [span.start, value_span.start, span.end] {
            feed.number(char_at(text, offset, &mut at));
        }
    }
}

fn rows() -> LiteralRowSet {
    LiteralRowSet::new(ROWS.map(|(path, literal, compare)| {
        let compare = match compare {
            "str" => Compare::Str,
            "number" => Compare::Number,
            _ => Compare::Text,
        };
        (Path::from_keys(path.split('.')).unwrap(), literal, compare)
    }))
}

fn matches(feed: &mut Feed, text: &str, set: &LiteralRowSet) {
    if !depth_within(text.as_bytes(), MAX_DEPTH) {
        feed.bytes(b"deep");
        return;
    }
    let mut out = Vec::new();
    set.matching(text.as_bytes(), &mut out);
    feed.number(out.len());
    for id in out {
        feed.number(id);
    }
    feed.number(set.first(text.as_bytes()).unwrap_or(usize::MAX));
}

fn edited(feed: &mut Feed, text: &str) {
    let edits = [
        Edit::strip(EDITS[0].1),
        Edit::set(EDITS[1].1, Text::string(EDITS[1].2), Park::Never),
        Edit::set(EDITS[2].1, Text::string("n"), Park::Always(EDITS[2].2)),
    ];
    let mut out = Vec::new();
    let done = read_keys(text.as_bytes(), |mut members| {
        members
            .splice(&edits, &mut out)
            .map(|spliced| spliced.bytes().to_vec())
    });
    match done {
        Ok(Ok(bytes)) => feed.bytes(&bytes),
        _ => feed.bytes(b"err"),
    }
}

fn golden() -> Value {
    let set = rows();
    json!({
        "tags": JSON_TAGS,
        "rows": ROWS,
        "edits": EDITS,
        "digests": {
            "checks": digests(checks),
            "repeated_key": digests(repeats),
            "read_keys": digests(members),
            "literal_rows": digests(|feed, text| matches(feed, text, &set)),
            "edit_keys": digests(edited),
        },
    })
}

#[test]
fn the_golden_is_what_the_rust_api_answers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/py_parity_records.json");
    let now = golden();
    if std::env::var_os("GRIPPO_BLESS").is_some() {
        let text = serde_json::to_string_pretty(&now).unwrap();
        std::fs::write(&path, format!("{text}\n")).unwrap();
        return;
    }
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        written == now,
        "tests/fixtures/py_parity_records.json is stale: GRIPPO_BLESS=1 cargo test -p grippo --test py_parity_records"
    );
}
