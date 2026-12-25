// Project:   grippo
// File:      crates/grippo/tests/py_parity_framing.rs
// Purpose:   What the framing API answers over the corpus, the golden the Python binding is held to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `tests/fixtures/py_parity_framing.json` holds the first 4 bytes of a SHA-256 per
//! framing setup and corpus file, in the order `files` lists them, over the items the
//! Rust API gives. `grippo-py`'s
//! `test_framing.py` computes the same digests through the binding.
//! `GRIPPO_BLESS=1 cargo test -p grippo --test py_parity_framing` rewrites the file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Instant;

use grippo::framing::{
    FrameState, FramingConfig, FramingPlan, StreamConfig, StreamFrame, Writer, frames,
};
use grippo_testkit::corpus::{self, Mode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Corpus files framed: the text and JSON ones.
const TAGS: [&str; 5] = ["text", "syslog", "kv", "json", "w3c"];

/// Files over this many bytes are left out, to keep the golden small.
const MAX_FILE: usize = 20_000;

/// The stream settings each digest runs, by name.
fn streams() -> Vec<(&'static str, Value)> {
    vec![
        ("lf", json!({})),
        (
            "lf_keep_oversize",
            json!({"carriage_returns": "keep", "max_bytes": 120, "keep_head": 16}),
        ),
        (
            "octet_counted",
            json!({"split": "octet_counted", "max_bytes": 300}),
        ),
        ("nul", json!({"split": "nul"})),
        (
            "json_concat",
            json!({"split": "json_concat", "max_bytes": 4096}),
        ),
        ("json_seq", json!({"split": "json_seq"})),
        (
            "json_array",
            json!({"split": "json_array", "max_bytes": 4096}),
        ),
    ]
}

/// The writer splits each digest runs.
const WRITERS: [&str; 6] = [
    "lf",
    "nul",
    "octet_counted",
    "json_concat",
    "json_seq",
    "json_array",
];

/// Digest input: each part written with its length, so two parts never run together.
struct Feed(Sha256);

impl Feed {
    fn bytes(&mut self, part: &[u8]) {
        self.0.update((part.len() as u64).to_le_bytes());
        self.0.update(part);
    }

    fn number(&mut self, n: u64) {
        self.0.update(n.to_le_bytes());
    }

    fn hex(self) -> String {
        self.0
            .finalize()
            .iter()
            .take(4)
            .fold(String::new(), |mut out, b| {
                write!(out, "{b:02x}").unwrap();
                out
            })
    }
}

/// `(file key, bytes)` for every committed file tagged one of `TAGS`, not over `MAX_FILE`.
fn files() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for source in corpus::MANIFEST.iter() {
        if source.mode != Mode::Committed {
            continue;
        }
        for file in &source.files {
            if !file.tags.iter().any(|t| TAGS.contains(&t.as_str())) {
                continue;
            }
            let bytes = corpus::file_bytes(&source.id, &file.path);
            if bytes.len() <= MAX_FILE {
                out.push((format!("{}/{}", source.id, file.path), bytes));
            }
        }
    }
    assert!(!out.is_empty(), "no corpus files");
    out
}

/// The file keys, in order, as one digest, so the binding knows it reads the same files.
fn file_keys_digest(files: &[(String, Vec<u8>)]) -> String {
    let mut feed = Feed(Sha256::new());
    for (key, _) in files {
        feed.bytes(key.as_bytes());
    }
    feed.hex()
}

fn config(settings: &Value) -> StreamConfig {
    serde_json::from_value(settings.clone()).unwrap()
}

fn item(feed: &mut Feed, frame: &StreamFrame<Vec<u8>>) {
    match frame {
        StreamFrame::Record(bytes) => {
            feed.number(0);
            feed.bytes(bytes);
        }
        StreamFrame::Oversize { len, cut, head } => {
            feed.number(1);
            feed.number(*len);
            feed.number(u64::from(*cut));
            feed.number(u64::from(head.is_some()));
            feed.bytes(head.as_deref().unwrap_or_default());
        }
        StreamFrame::Malformed { offset, reason } => {
            feed.number(2);
            feed.number(*offset);
            feed.bytes(reason.as_bytes());
        }
        StreamFrame::Cut { len } => {
            feed.number(3);
            feed.number(*len);
        }
        _ => panic!("a frame kind the golden doesn't know"),
    }
}

/// `bytes` as stream setting `name` reads them: a JSON sequence has an RS before each line.
fn stream_input<'a>(name: &str, bytes: &'a [u8]) -> Cow<'a, [u8]> {
    if name != "json_seq" {
        return bytes.into();
    }
    let lines = bytes.split_inclusive(|&b| b == b'\n');
    lines.flat_map(|line| [b"\x1e", line].concat()).collect()
}

/// The items of `bytes` under each stream setting.
fn scanner_digests(files: &[(String, Vec<u8>)]) -> Value {
    let mut by_setting = serde_json::Map::new();
    for (name, settings) in streams() {
        let config = config(&settings);
        let mut rows = Vec::new();
        for (_, bytes) in files {
            let mut feed = Feed(Sha256::new());
            for frame in frames(&stream_input(name, bytes)[..], &config) {
                item(&mut feed, &frame.unwrap());
            }
            rows.push(feed.hex());
        }
        by_setting.insert(name.to_owned(), json!(rows));
    }
    Value::Object(by_setting)
}

/// The records of each file under the default split, written under each writer split.
fn writer_digests(files: &[(String, Vec<u8>)]) -> Value {
    let default = StreamConfig::default();
    let mut by_split = serde_json::Map::new();
    for split in WRITERS {
        let config = config(&json!({"split": split}));
        let mut rows = Vec::new();
        for (_, bytes) in files {
            let mut writer = Writer::new(&config);
            let mut out = Vec::new();
            let mut feed = Feed(Sha256::new());
            for frame in frames(&bytes[..], &default) {
                let StreamFrame::Record(record) = frame.unwrap() else {
                    continue;
                };
                let before = out.len();
                match writer.frame(&record, &mut out) {
                    Ok(()) => feed.bytes(&out[before..]),
                    Err(e) => feed.bytes(e.to_string().as_bytes()),
                }
            }
            writer.finish(&mut out);
            feed.bytes(&out);
            rows.push(feed.hex());
        }
        by_split.insert(split.to_owned(), json!(rows));
    }
    Value::Object(by_split)
}

/// A plan's frames, then the error that came with them, as one digest.
fn plan_row(feed: &mut Feed, out: &[grippo::framing::Frame<'_>], result: Result<(), String>) {
    feed.number(out.len() as u64);
    for frame in out {
        feed.bytes(&frame.bytes);
    }
    feed.bytes(result.err().unwrap_or_default().as_bytes());
}

/// The frames of whole files under a stream plan and a JSON array plan, and of the lines of
/// each file under a W3C plan.
fn plan_digests(files: &[(String, Vec<u8>)]) -> Value {
    let setups: [(&str, Value); 3] = [
        ("stream", json!({"kind": "stream"})),
        ("json_array", json!({"kind": "json_array"})),
        ("w3c_lines", json!({"kind": "w3c"})),
    ];
    let mut by_setup = serde_json::Map::new();
    for (name, config) in setups {
        let config: FramingConfig = serde_json::from_value(config).unwrap();
        let plan = FramingPlan::new(config).unwrap();
        let mut rows = Vec::new();
        for (_, bytes) in files {
            let mut feed = Feed(Sha256::new());
            let mut state = FrameState::default();
            let inputs: Vec<&[u8]> = if name == "w3c_lines" {
                bytes
                    .split(|&b| b == b'\n')
                    .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
                    .collect()
            } else {
                vec![bytes.as_slice()]
            };
            for input in inputs {
                let mut out = Vec::new();
                let result = plan
                    .frame(input, &mut state, Instant::now(), &mut out)
                    .map_err(|e| e.to_string());
                plan_row(&mut feed, &out, result);
            }
            let mut last = Vec::new();
            let result = plan
                .finish(&mut state, &mut last)
                .map_err(|e| e.to_string());
            plan_row(&mut feed, &last, result);
            rows.push(feed.hex());
        }
        by_setup.insert(name.to_owned(), json!(rows));
    }
    Value::Object(by_setup)
}

fn golden() -> Value {
    let files = files();
    json!({
        "tags": TAGS,
        "max_file": MAX_FILE,
        "files": files.len(),
        "files_sha": file_keys_digest(&files),
        "streams": streams().into_iter().collect::<BTreeMap<_, _>>(),
        "digests": {
            "scanner": scanner_digests(&files),
            "writer": writer_digests(&files),
            "plan": plan_digests(&files),
        },
    })
}

#[test]
fn the_golden_is_what_the_rust_api_answers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/py_parity_framing.json");
    let now = golden();
    if std::env::var_os("GRIPPO_BLESS").is_some() {
        let text = serde_json::to_string(&now).unwrap();
        std::fs::write(&path, format!("{text}\n")).unwrap();
        return;
    }
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        written == now,
        "tests/fixtures/py_parity_framing.json is stale: GRIPPO_BLESS=1 cargo test -p grippo --test py_parity_framing"
    );
}
