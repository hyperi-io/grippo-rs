// Project:   grippo
// File:      crates/grippo/examples/instr_csv.rs
// Purpose:   CsvReader against the csv crate over the corpus CSV files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every corpus file tagged `csv` as its own stream, the
//! first row a header, and sums the bytes of every value:
//!
//! - `grippo`: a `CsvReader` frames the file and writes each record's named
//!   fields.
//! - `grippo_columns`: as `grippo`, with no header row, so every record's
//!   columns are named `column_<n>` and the first row is a record.
//! - `csv`: the csv crate's `Reader`, `flexible` for the jagged files, one
//!   `ByteRecord` reused.
//!
//! - `grippo-stream` and `csv-stream`: each file whose records all end with their line, its
//!   rows repeated to 64 KB. The corpus files average 2.5 KB, so building a reader for each
//!   weighs on `csv`'s count.
//!
//! - `grippo-stream@<file>` and `csv-stream@<file>`: one real file, `campaigns` with a JSON
//!   list quoted in each row and `campaign-ips` with no quotes.
//!
//! Before either arm runs, the two are held to the same values, record by
//! record. Setup prints the records and value bytes each arm reads. Run
//! `instr_csv grippo 2000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_csv --features format-csv`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use count::{Collect, Count};
use csv::{ByteRecord, ReaderBuilder};
use grippo::format::csv::{CsvConfig, CsvReader};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

fn bodies() -> Vec<Vec<u8>> {
    corpus::files("csv").map(|(_, _, bytes)| bytes).collect()
}

/// [`bodies`] with each file's rows repeated, in order, to 64 KB. A file with a quoted line
/// end, or with no row, is left out.
fn streams() -> Vec<Vec<u8>> {
    let whole = |body: &[u8]| {
        let lines = body.split(|&b| b == b'\n');
        let quotes = |line: &[u8]| memchr::memchr_iter(b'"', line).count();
        lines.clone().all(|line| quotes(line).is_multiple_of(2))
            && lines.filter(|line| !line.is_empty()).count() > 1
    };
    let grown = |body: Vec<u8>| {
        let rows = body.iter().position(|&b| b == b'\n').unwrap() + 1;
        let mut out = body.clone();
        while out.len() < 64 << 10 {
            if out.last() != Some(&b'\n') {
                out.push(b'\n');
            }
            out.extend_from_slice(&body[rows..]);
        }
        out
    };
    let files = bodies().into_iter().filter(|body| whole(body));
    files.map(grown).collect()
}

/// The real files, by the name of their arms.
const REAL: [(&str, &str); 2] = [
    ("campaigns", "campaigns/campaigns.csv"),
    ("campaign-ips", "campaigns/campaign_ips.csv.gz"),
];

fn real(path: &str) -> Vec<Vec<u8>> {
    vec![corpus::file_bytes("flypaper", path)]
}

/// A reader taking each stream's first row as its header.
fn reader() -> CsvReader {
    let mut config = CsvConfig::default();
    config.header_row = true;
    CsvReader::from_config(&config).unwrap()
}

/// Records and value bytes over every body.
fn grippo_pass(reader: &mut CsvReader, bodies: &[Vec<u8>]) -> (u64, u64) {
    let (mut records, mut out) = (0, Count::default());
    let mut frames = Vec::new();
    for body in bodies {
        reader.frame(body, &mut frames).unwrap();
        reader.finish(&mut frames).unwrap();
        for frame in &frames {
            reader.parse(&frame.bytes, &mut out).unwrap();
        }
        records += frames.len() as u64;
        frames.clear();
    }
    (records, out.0)
}

fn csv_pass(record: &mut ByteRecord, bodies: &[Vec<u8>]) -> (u64, u64) {
    let (mut records, mut bytes) = (0, 0);
    for body in bodies {
        let mut reader = ReaderBuilder::new()
            .flexible(true)
            .from_reader(body.as_slice());
        while reader.read_byte_record(record).unwrap() {
            records += 1;
            bytes += record.iter().map(|field| field.len() as u64).sum::<u64>();
        }
    }
    (records, bytes)
}

/// Holds the two readers to the same values, record by record, before
/// either arm is counted.
fn same_records(bodies: Vec<Vec<u8>>) {
    let mut reader = reader();
    let mut record = ByteRecord::new();
    for body in bodies {
        let mut frames = Vec::new();
        reader.frame(&body, &mut frames).unwrap();
        reader.finish(&mut frames).unwrap();
        let mut theirs = ReaderBuilder::new()
            .flexible(true)
            .from_reader(body.as_slice());
        for frame in &frames {
            let mut ours = Collect::default();
            reader.parse(&frame.bytes, &mut ours).unwrap();
            assert!(theirs.read_byte_record(&mut record).unwrap());
            let values: Vec<&[u8]> = ours.0.iter().map(|(_, v, _)| v.as_slice()).collect();
            assert_eq!(values, record.iter().collect::<Vec<_>>());
        }
        assert!(!theirs.read_byte_record(&mut record).unwrap());
    }
}

/// A reader with no header, so each column is named `column_<n>`.
fn columns_reader() -> CsvReader {
    CsvReader::from_config(&CsvConfig::default()).unwrap()
}

fn main() -> ExitCode {
    corpus::committed_only();
    same_records(bodies());
    same_records(streams());
    let mut arms = vec![
        Arm::new("grippo-stream", || {
            let bodies = streams();
            let mut reader = reader();
            eprintln!(
                "grippo-stream reads {:?}",
                grippo_pass(&mut reader, &bodies)
            );
            let iteration: Iteration = Box::new(move |_| grippo_pass(&mut reader, &bodies).1);
            iteration
        }),
        Arm::new("csv-stream", || {
            let bodies = streams();
            let mut record = ByteRecord::new();
            eprintln!("csv-stream reads {:?}", csv_pass(&mut record, &bodies));
            let iteration: Iteration = Box::new(move |_| csv_pass(&mut record, &bodies).1);
            iteration
        }),
        Arm::new("grippo", || {
            let bodies = bodies();
            let mut reader = reader();
            eprintln!("grippo reads {:?}", grippo_pass(&mut reader, &bodies));
            let iteration: Iteration = Box::new(move |_| grippo_pass(&mut reader, &bodies).1);
            iteration
        }),
        Arm::new("grippo_columns", || {
            let bodies = bodies();
            let mut reader = columns_reader();
            eprintln!(
                "grippo_columns reads {:?}",
                grippo_pass(&mut reader, &bodies)
            );
            let iteration: Iteration = Box::new(move |_| grippo_pass(&mut reader, &bodies).1);
            iteration
        }),
        Arm::new("csv", || {
            let bodies = bodies();
            let mut record = ByteRecord::new();
            eprintln!("csv reads {:?}", csv_pass(&mut record, &bodies));
            let iteration: Iteration = Box::new(move |_| csv_pass(&mut record, &bodies).1);
            iteration
        }),
    ];
    for (name, path) in REAL {
        arms.push(Arm::new(format!("grippo-stream@{name}"), move || {
            same_records(real(path));
            let (bodies, mut reader) = (real(path), reader());
            eprintln!("{name}: {} lines", grippo_pass(&mut reader, &bodies).0);
            let iteration: Iteration = Box::new(move |_| grippo_pass(&mut reader, &bodies).1);
            iteration
        }));
        arms.push(Arm::new(format!("csv-stream@{name}"), move || {
            let (bodies, mut record) = (real(path), ByteRecord::new());
            let iteration: Iteration = Box::new(move |_| csv_pass(&mut record, &bodies).1);
            iteration
        }));
    }
    instr::run("instr_csv", &arms)
}
