// Project:   grippo
// File:      crates/grippo/benches/class_run.rs
// Purpose:   The run of bytes in an ASCII class: vector steps against two safe byte loops
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One call: how many bytes at the start of a slice are in a class. Three
//! ways to answer it, by the length of the run and by what follows it:
//!
//! - `bits`: a byte loop with a shift into a 128-bit set, as the grok steps
//!   did it.
//! - `table`: a byte loop with a 256-entry table, the best safe form.
//! - `kernel`: `ByteClass::run`, vector steps where the slice holds one and
//!   the table for the rest.
//!
//! `end` puts the run at the end of its slice. `mid` follows it with a
//! delimiter and 64 more bytes, as a field in the middle of a line has. The
//! `line` group scans every token of an access-log line the way a parser
//! would, from each token's start to the end of the line.
//!
//! Run with `cargo bench --bench class_run`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use grippo::__private::ByteClass;

/// ASCII bytes that aren't whitespace.
const NOTSPACE: u128 = {
    let mut bits = 0_u128;
    let mut byte = 0_u8;
    while byte < 128 {
        if !matches!(byte, 9..=13 | b' ') {
            bits |= 1 << byte;
        }
        byte += 1;
    }
    bits
};

const LINE: &[u8] = br#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif?session=8f14e45fceea167a5a36dedd4bea2543 HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#;

fn bits(set: u128, h: &[u8]) -> usize {
    h.iter()
        .take_while(|&&b| b < 0x80 && set >> b & 1 == 1)
        .count()
}

fn table(members: &[bool; 256], h: &[u8]) -> usize {
    h.iter().take_while(|&&b| members[usize::from(b)]).count()
}

fn bench(c: &mut Criterion) {
    let class = ByteClass::new(NOTSPACE);
    let mut members = [false; 256];
    for byte in 0..128_u8 {
        members[usize::from(byte)] = NOTSPACE >> byte & 1 == 1;
    }

    for length in [1_usize, 3, 8, 12, 16, 24, 32, 40, 64, 256] {
        for (place, tail) in [("end", 0_usize), ("mid", 64)] {
            let mut h = vec![b'a'; length];
            if tail > 0 {
                h.push(b' ');
                h.extend(std::iter::repeat_n(b'b', tail - 1));
            }
            let want = length;
            assert_eq!(bits(NOTSPACE, &h), want);
            assert_eq!(table(&members, &h), want);
            assert_eq!(class.run(&h), want);
            let mut g = c.benchmark_group(format!("class_run/{place}/{length}"));
            g.bench_function("bits", |b| {
                b.iter(|| black_box(bits(black_box(NOTSPACE), black_box(&h))));
            });
            g.bench_function("table", |b| {
                b.iter(|| black_box(table(black_box(&members), black_box(&h))));
            });
            // Every arm reads its class through a black box, so none is
            // compiled for the one set this bench uses.
            g.bench_function("kernel", |b| {
                b.iter(|| black_box(black_box(&class).run(black_box(&h))));
            });
            g.finish();
        }
    }

    // Each token's start in the line, and the sum of the runs as a check.
    let starts: Vec<usize> = std::iter::once(0)
        .chain(
            LINE.iter()
                .enumerate()
                .filter(|&(_, &b)| b == b' ')
                .map(|(i, _)| i + 1),
        )
        .collect();
    let total: usize = starts.iter().map(|&s| bits(NOTSPACE, &LINE[s..])).sum();
    let mut g = c.benchmark_group("class_run/line");
    g.bench_function("bits", |b| {
        b.iter(|| {
            let sum: usize = starts
                .iter()
                .map(|&s| bits(black_box(NOTSPACE), black_box(&LINE[s..])))
                .sum();
            assert_eq!(sum, total);
            sum
        });
    });
    g.bench_function("table", |b| {
        b.iter(|| {
            let sum: usize = starts
                .iter()
                .map(|&s| table(black_box(&members), black_box(&LINE[s..])))
                .sum();
            assert_eq!(sum, total);
            sum
        });
    });
    g.bench_function("kernel", |b| {
        b.iter(|| {
            let sum: usize = starts
                .iter()
                .map(|&s| black_box(&class).run(black_box(&LINE[s..])))
                .sum();
            assert_eq!(sum, total);
            sum
        });
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
