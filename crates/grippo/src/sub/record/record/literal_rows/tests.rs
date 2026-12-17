// Project:   grippo
// File:      crates/grippo/src/sub/record/record/literal_rows/tests.rs
// Purpose:   Tests for the record literal row set
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use serde_json::Value as Json;

use super::LiteralRowSet;
use crate::sub::record::json::{Compare, Slots};
use crate::sub::record::path::Path;
use crate::sub::record::record::{Found, Json as Raw, Line, Reads, Record};

/// Rows on a record's own values: each root scalar and each scalar one level
/// below, as text and, for a string, as a string, then the same values with
/// a byte added, so a set holds rows that hit and rows that miss.
fn rows_of(record: &Json) -> Vec<(Path, String, Compare)> {
    let Json::Object(map) = record else {
        return Vec::new();
    };
    let mut values: Vec<(Vec<String>, String, bool)> = Vec::new();
    let mut add = |keys: Vec<String>, value: &Json| match value {
        Json::String(s) => values.push((keys, s.clone(), true)),
        Json::Number(n) => values.push((keys, n.to_string(), false)),
        Json::Bool(b) => values.push((keys, b.to_string(), false)),
        _ => {}
    };
    for (key, value) in map {
        add(vec![key.clone()], value);
        if let Json::Object(inner) = value {
            for (below, v) in inner {
                add(vec![key.clone(), below.clone()], v);
            }
        }
    }
    // Rows that miss in key order, then rows that hit in reverse order, so
    // the path read first holds the latest hit and `first` must read on.
    let mut rows = Vec::new();
    for (keys, value, _) in &values {
        if let Ok(path) = Path::from_keys(keys.iter().cloned()) {
            rows.push((path, format!("{value}x"), Compare::Text));
        }
    }
    for (keys, value, string) in values.iter().rev() {
        let Ok(path) = Path::from_keys(keys.iter().cloned()) else {
            continue;
        };
        rows.push((path.clone(), value.clone(), Compare::Text));
        if *string {
            rows.push((path, value.clone(), Compare::Str));
        }
    }
    rows
}

/// On whole JSON records of the corpus, the rows read path by path give what
/// the one-pass read gives, and `first` gives what `matching` lists first.
/// On each record cut at 32 places, `first` is still `matching`'s first, and
/// a stage of a shared set gives what `matching` gives.
#[test]
fn rows_on_the_corpus_match_the_one_pass_rows() {
    let (mut whole, mut cuts) = (0, 0);
    let (mut want, mut got, mut staged) = (Vec::new(), Vec::new(), Vec::new());
    let mut slots = Slots::new();
    grippo_testkit::corpus::for_each_record_of(&["json", "ndjson"], |r| {
        let Ok(value) = serde_json::from_slice::<Json>(r.bytes) else {
            return;
        };
        let rows = rows_of(&value);
        if rows.is_empty() {
            return;
        }
        let index = crate::sub::record::json::LiteralRowSet::new(rows.iter().cloned());
        let literal = LiteralRowSet::new(rows.iter().cloned());
        let mut builder = Reads::builder();
        let shared = LiteralRowSet::new_in(rows.iter().cloned(), &mut builder);
        let reads = builder.build();
        index.matching_with(r.bytes, &mut slots, &mut want);
        literal.matching_record(Raw::new(r.bytes), &mut got);
        assert_eq!(
            got,
            want,
            "{}: {}",
            r.file,
            String::from_utf8_lossy(r.bytes)
        );
        assert_eq!(
            literal.first_record(Raw::new(r.bytes)),
            want.first().copied(),
            "{}",
            r.file
        );
        whole += usize::from(!want.is_empty());
        let step = r.bytes.len().div_ceil(32).max(1);
        for cut in (0..=r.bytes.len()).step_by(step) {
            let record = Raw::new(&r.bytes[..cut]);
            literal.matching_record(record, &mut got);
            assert_eq!(
                literal.first_record(record),
                got.first().copied(),
                "{} cut at {cut}",
                r.file
            );
            let mut frame: Vec<Found<&str>> = vec![None; reads.len()];
            let mut stage = reads.stage(record, &mut frame);
            shared.matching_in(&mut stage, &mut staged);
            assert_eq!(staged, got, "{} cut at {cut} through a stage", r.file);
            cuts += 1;
        }
    });
    assert!(whole > 100, "{whole} records hit");
    assert!(cuts > 1_000, "{cuts} cuts");
}

/// A raw line is the one field `message`: rows on real corpus lines match the
/// line they were made from and no other.
#[test]
fn rows_on_raw_lines_match_their_message() {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    grippo_testkit::corpus::for_each_record("syslog", |r| {
        if lines.len() < 64 && std::str::from_utf8(r.bytes).is_ok() {
            lines.push(r.bytes.to_vec());
        }
    });
    assert!(lines.len() > 10, "{} lines", lines.len());
    let message = Path::from_keys(["message"]).expect("a path");
    let literal = LiteralRowSet::new(lines.iter().map(|l| {
        let text = String::from_utf8_lossy(l).into_owned();
        (message.clone(), text, Compare::Str)
    }));
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        literal.matching_record(Line::new(line), &mut out);
        let first = lines.iter().position(|l| l == line);
        assert_eq!(
            out.first().copied(),
            first,
            "{}",
            String::from_utf8_lossy(line)
        );
        assert!(out.contains(&i));
        assert_eq!(literal.first_record(Line::new(line)), first);
        assert_eq!(literal.first_record(Line::named(line, "raw")), None);
    }
}

/// A path with an array index finds nothing on a record read by keys, and a
/// dotted path read whole key first tries its root key holding a dot first.
#[test]
fn a_path_is_read_by_its_key_readings() {
    let index_path = Path::parse("items[0]").expect("a path");
    let dotted = Path::whole_key_first("a.b").expect("a path");
    let literal = LiteralRowSet::new([
        (index_path, "x", Compare::Str),
        (dotted.clone(), "root", Compare::Str),
        (dotted, "nested", Compare::Str),
    ]);
    let mut out = Vec::new();
    literal.matching_record(
        Raw::new(br#"{"items":["x"],"a.b":"root","a":{"b":"nested"}}"#),
        &mut out,
    );
    assert_eq!(out, [1]);
    literal.matching_record(Raw::new(br#"{"a":{"b":"nested"}}"#), &mut out);
    assert_eq!(out, [2]);
    assert!(Raw::new(b"{}").find(&["items"]).is_err());
}
