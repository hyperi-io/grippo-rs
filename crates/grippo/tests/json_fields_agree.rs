// Project:   grippo
// File:      crates/grippo/tests/json_fields_agree.rs
// Purpose:   The bench walker reads a JSON record's fields as the NDJSON reader does
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo_testkit::json_fields` picks the bench inputs without the reader under test, so it
//! must read the same fields the reader does. A repeated key is the case where the two could part.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test: a panic is the failing check"
)]

use grippo::format::ndjson::Ndjson;
use grippo::parse::{Fields, Parser};
use grippo_testkit::json_fields;

/// The NDJSON reader's fields of `record`, as name and text.
fn reader(record: &[u8]) -> Vec<(String, String)> {
    let mut out = Fields::new();
    Ndjson::new().parse(record, &mut out).unwrap();
    out.iter()
        .map(|(name, value)| {
            let text = String::from_utf8_lossy(&value.bytes).into_owned();
            (name.to_owned(), text)
        })
        .collect()
}

/// The walker's fields of `record`, as path and text.
fn walker(record: &[u8]) -> Vec<(String, String)> {
    json_fields::fields(record)
        .unwrap()
        .into_iter()
        .map(|field| (field.path(), field.text))
        .collect()
}

#[test]
fn json_fields_reads_a_repeated_key_as_the_reader_does() {
    let records: [&[u8]; 3] = [
        br#"{"user":"guest","id":1,"user":"admin"}"#,
        br#"{"a":{"x":1,"x":2},"b":"y"}"#,
        br#"{"user":"guest","user":"admin","id":1}"#,
    ];
    for record in records {
        let text = String::from_utf8_lossy(record);
        assert_eq!(walker(record), reader(record), "{text}");
    }
}
