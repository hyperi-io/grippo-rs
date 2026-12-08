// Project:   grippo
// File:      crates/grippo/tests/tokio_sizes.rs
// Purpose:   A real record of each Work::inline_bytes takes within 2x of 100 us
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each size in `grippo::tokio::Work` is where a record's work reaches about
//! 100 us. This times a record of exactly that size, built from the corpus,
//! and holds its median within 2x either way. It times work, so it runs in
//! release on a quiet host:
//! `cargo nextest run --release -p grippo --features tokio,scrub,format-xml,format-ndjson,decode-gzip --test tokio_sizes --run-ignored only`

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::hint::black_box;
use std::io::Write;
use std::time::Instant;

use grippo::decode::{Codec, Decoder};
use grippo::format::{ndjson::Ndjson, xml::Xml};
use grippo::parse::{Fields, Parser};
use grippo::scrub::Scrubber;
use grippo::tokio::Work;
use grippo_testkit::corpus;

/// Real text lines from the corpus joined by LF and cut to `bytes`.
fn text(bytes: usize) -> Vec<u8> {
    let mut lines = Vec::new();
    corpus::for_each_record_of(&["syslog", "mixed"], |r| lines.push(r.bytes.to_vec()));
    let mut out = Vec::new();
    for line in lines.iter().cycle() {
        if out.len() >= bytes {
            break;
        }
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.truncate(bytes);
    out
}

/// The corpus's Windows event lines inside one root, up to `bytes`.
fn xml(bytes: usize) -> Vec<u8> {
    let mut events = Vec::new();
    corpus::for_each_record_of(&["xml-lines", "xml"], |r| {
        if r.bytes.starts_with(b"<Event") {
            events.push(r.bytes.to_vec());
        }
    });
    assert!(!events.is_empty(), "the corpus has no event line");
    let mut out = b"<Events>".to_vec();
    for event in events.iter().cycle() {
        if out.len() + event.len() + 9 > bytes {
            break;
        }
        out.extend_from_slice(event);
    }
    out.extend_from_slice(b"</Events>");
    out
}

/// The corpus's JSON objects as members of one object, up to `bytes`.
fn json(bytes: usize) -> Vec<u8> {
    let ndjson = Ndjson::new();
    let mut objects = Vec::new();
    corpus::for_each_record("json", |r| {
        let mut fields = Fields::new();
        if r.bytes.starts_with(b"{") && ndjson.parse(r.bytes, &mut fields).is_ok() {
            objects.push(r.bytes.to_vec());
        }
    });
    assert!(!objects.is_empty(), "the corpus has no JSON object");
    let mut out = b"{".to_vec();
    for (n, object) in objects.iter().cycle().enumerate() {
        let key = format!("\"r{n}\":");
        if out.len() + key.len() + object.len() + 2 > bytes {
            break;
        }
        if n > 0 {
            out.push(b',');
        }
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(object);
    }
    out.push(b'}');
    out
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// Real text gzipped to about `bytes` of input, and the text's length.
fn gzipped(bytes: usize) -> (Vec<u8>, usize) {
    let mut plain = bytes * 10;
    for _ in 0..4 {
        let packed = gzip(&text(plain));
        plain = plain * bytes / packed.len();
    }
    (gzip(&text(plain)), plain)
}

/// The median of 201 runs of `run`, in us.
fn median_us(mut run: impl FnMut() -> usize) -> f64 {
    let mut times: Vec<f64> = (0..201)
        .map(|_| {
            let start = Instant::now();
            black_box(run());
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[times.len() / 2]
}

#[test]
#[ignore = "a timing test: run in release on a quiet host"]
fn by_hand_a_record_of_each_inline_size_takes_about_100_us() {
    let mut rows = Vec::new();

    let scrubber = Scrubber::gitleaks().unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let record = text(Work::Scrub.inline_bytes());
    rows.push((
        "Scrub",
        record.len(),
        median_us(|| {
            report.clear();
            scrubber
                .scrub_text_with(&record, &mut scratch, &mut report)
                .map_or(0, |v| v.len())
        }),
    ));

    let parser = Xml::new();
    let record = xml(Work::Xml.inline_bytes());
    rows.push((
        "Xml",
        record.len(),
        median_us(|| {
            let mut fields = Fields::new();
            parser.parse(&record, &mut fields).unwrap();
            fields.len()
        }),
    ));

    let parser = Ndjson::new();
    let record = json(Work::Json.inline_bytes());
    rows.push((
        "Json",
        record.len(),
        median_us(|| {
            let mut fields = Fields::new();
            parser.parse(&record, &mut fields).unwrap();
            fields.len()
        }),
    ));

    let decoder = Decoder::new(Codec::Gzip);
    let (record, plain) = gzipped(Work::Decode.inline_bytes());
    let mut out = Vec::with_capacity(plain);
    let decode_us = median_us(|| {
        out.clear();
        decoder.decode(&record, &mut out).unwrap();
        out.len()
    });
    println!("Decode: {} bytes in, {plain} out", record.len());
    rows.push(("Decode", record.len(), decode_us));

    println!("work\tbytes\tmedian_us");
    for (work, bytes, us) in &rows {
        println!("{work}\t{bytes}\t{us:.1}");
    }
    let outside: Vec<_> = rows
        .iter()
        .filter(|(_, _, us)| !(50.0..=200.0).contains(us))
        .collect();
    assert!(outside.is_empty(), "outside 50 to 200 us: {outside:?}");
}
