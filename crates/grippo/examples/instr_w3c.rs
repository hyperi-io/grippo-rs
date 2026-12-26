// Project:   grippo
// File:      crates/grippo/examples/instr_w3c.rs
// Purpose:   The W3C reader against the csv crate and a hand-written split, over the corpus files
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every corpus file tagged `w3c`, names each value by
//! the file's `#Fields:` line and sums the value bytes, `-` read as empty:
//!
//! - `grippo`: `W3c::line` on each line, into a sink.
//! - `split`: the loop a developer writes, values split on whitespace with
//!   W3C quoting, the names quoted once at `#Fields:`.
//! - `csv`: the csv crate's `Reader`, space-delimited with `#` lines skipped,
//!   the names read from the `#Fields:` line first.
//!
//! The corpus files are 13 records in 1.5 KB, so building a reader for each is most of
//! `csv`'s count. `-stream` runs the same three over each file with its records repeated
//! to 64 KB, read by one reader.
//!
//! Before any arm runs, `split` and `csv` are held to grippo's names and
//! values on every record. `csv` reads no second `#Fields:` line in a file,
//! and no corpus file has one. Run
//! `instr_w3c grippo 20000` under `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_w3c --features format-w3c`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::process::ExitCode;
use std::rc::Rc;

use count::{Collect, Count};
use csv::{ByteRecord, ReaderBuilder};
use grippo::format::w3c::W3c;
use grippo::parse::{FieldSink, Hint};
use grippo::path::key_part;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

fn bodies() -> Vec<Vec<u8>> {
    corpus::files("w3c").map(|(_, _, bytes)| bytes).collect()
}

/// [`bodies`] with each file's records repeated, in order, to 64 KB.
fn streams() -> Vec<Vec<u8>> {
    let grown = |body: Vec<u8>| {
        let records: Vec<&[u8]> = lines(&body).filter(|line| line[0] != b'#').collect();
        let mut out = body.clone();
        while out.len() < 64 << 10 {
            for record in &records {
                if out.last() != Some(&b'\n') {
                    out.push(b'\n');
                }
                out.extend_from_slice(record);
            }
        }
        out
    };
    bodies().into_iter().map(grown).collect()
}

fn lines(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut start = 0;
    memchr::memchr_iter(b'\n', body)
        .chain([body.len()])
        .map(move |end| &body[std::mem::replace(&mut start, end + 1)..end])
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
}

/// The names a `#Fields:` line gives, quoted once as grippo writes them.
fn names(line: &[u8]) -> Vec<String> {
    let fields = line.strip_prefix(b"#Fields:").unwrap();
    std::str::from_utf8(fields)
        .unwrap()
        .split_ascii_whitespace()
        .map(|name| key_part(Cow::Borrowed(name)).into_owned())
        .collect()
}

/// `-` is a missing value.
fn value(bytes: &[u8]) -> &[u8] {
    if bytes == b"-" { b"" } else { bytes }
}

/// The quoted value `rest` opens with and what follows it, or `None` for a
/// quote that never closes or has text after it. `""` is one `"`.
fn quoted(rest: &[u8]) -> Option<(Cow<'_, [u8]>, &[u8])> {
    let mut owned: Option<Vec<u8>> = None;
    let mut from = 1;
    loop {
        let close = from + rest[from..].iter().position(|&b| b == b'"')?;
        match rest.get(close + 1) {
            Some(b'"') => {
                owned
                    .get_or_insert_default()
                    .extend_from_slice(&rest[from..=close]);
                from = close + 2;
            }
            Some(b) if !b.is_ascii_whitespace() => return None,
            _ => {
                let value = owned.map_or_else(
                    || Cow::Borrowed(&rest[1..close]),
                    |mut v| {
                        v.extend_from_slice(&rest[from..close]);
                        Cow::Owned(v)
                    },
                );
                return Some((value, &rest[close + 1..]));
            }
        }
    }
}

/// Splits `line` into `values` on whitespace runs, reading W3C quotes.
fn split<'a>(mut line: &'a [u8], values: &mut Vec<Cow<'a, [u8]>>) {
    values.clear();
    while let Some(start) = line.iter().position(|b| !b.is_ascii_whitespace()) {
        let rest = &line[start..];
        if rest[0] == b'"'
            && let Some((v, after)) = quoted(rest)
        {
            values.push(v);
            line = after;
            continue;
        }
        let end = rest
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(rest.len());
        values.push(Cow::Borrowed(value(&rest[..end])));
        line = &rest[end..];
    }
}

fn grippo_pass<'a>(bodies: &'a [Vec<u8>], out: &mut dyn FieldSink<'a>) {
    for body in bodies {
        let mut w3c = W3c::new();
        for line in lines(body) {
            w3c.line(line, out).unwrap();
        }
    }
}

fn split_pass(bodies: &[Vec<u8>], mut field: impl FnMut(&str, &[u8])) {
    for body in bodies {
        let (mut names, mut values) = (Vec::new(), Vec::new());
        for line in lines(body) {
            if line.starts_with(b"#Fields:") {
                names = self::names(line);
            } else if !line.starts_with(b"#") {
                split(line, &mut values);
                // grippo rejects a row with the wrong column count.
                assert_eq!(values.len(), names.len());
                for (name, bytes) in names.iter().zip(&values) {
                    field(name, &bytes[..]);
                }
            }
        }
    }
}

fn csv_pass(bodies: &[Vec<u8>], record: &mut ByteRecord, mut field: impl FnMut(&str, &[u8])) {
    for body in bodies {
        let names = names(
            lines(body)
                .find(|line| line.starts_with(b"#Fields:"))
                .unwrap(),
        );
        let mut reader = ReaderBuilder::new()
            .delimiter(b' ')
            .comment(Some(b'#'))
            .has_headers(false)
            .from_reader(body.as_slice());
        while reader.read_byte_record(record).unwrap() {
            // grippo rejects a row with the wrong column count.
            assert_eq!(record.len(), names.len());
            for (name, bytes) in names.iter().zip(record.iter()) {
                field(name, value(bytes));
            }
        }
    }
}

/// Holds `split` and `csv` to grippo's names and values before any arm is
/// counted.
fn same_fields(bodies: &[Vec<u8>]) {
    let mut ours = Collect::default();
    grippo_pass(bodies, &mut ours);
    let (mut split, mut csv) = (Vec::new(), Vec::new());
    split_pass(bodies, |name, bytes| {
        split.push((name.to_owned(), bytes.to_vec(), Hint::Text));
    });
    csv_pass(bodies, &mut ByteRecord::new(), |name, bytes| {
        csv.push((name.to_owned(), bytes.to_vec(), Hint::Text));
    });
    assert_ne!(ours.0.len(), 0, "grippo wrote no field");
    assert_eq!(ours.0, split);
    assert_eq!(ours.0, csv);
}

/// `pass` over the corpus files, and over [`streams`] as `-stream`.
fn arm(name: &'static str, pass: impl Fn(&[Vec<u8>]) -> u64 + 'static) -> [Arm; 2] {
    let pass = Rc::new(pass);
    [("", bodies as fn() -> Vec<Vec<u8>>), ("-stream", streams)].map(|(tail, bodies)| {
        let pass = Rc::clone(&pass);
        Arm::new(format!("{name}{tail}"), move || {
            let (bodies, pass) = (bodies(), Rc::clone(&pass));
            eprintln!("{name}{tail} reads {} value bytes", pass(&bodies));
            let iteration: Iteration = Box::new(move |_| pass(&bodies));
            iteration
        })
    })
}

fn main() -> ExitCode {
    corpus::committed_only();
    same_fields(&bodies());
    same_fields(&streams());
    let arms = [
        arm("grippo", |bodies| {
            let mut out = Count::default();
            grippo_pass(bodies, &mut out);
            out.0
        }),
        arm("split", |bodies| {
            let mut count = Count::default();
            let out: &mut dyn FieldSink<'_> = &mut count;
            split_pass(bodies, |name, bytes| {
                out.field_copy(name, bytes, Hint::Text);
            });
            count.0
        }),
        arm("csv", |bodies| {
            let mut count = Count::default();
            let out: &mut dyn FieldSink<'_> = &mut count;
            csv_pass(bodies, &mut ByteRecord::new(), |name, bytes| {
                out.field_copy(name, bytes, Hint::Text);
            });
            count.0
        }),
    ];
    let arms: Vec<Arm> = arms.into_iter().flatten().collect();
    instr::run("instr_w3c", &arms)
}
