// Project:   grippo
// File:      crates/grippo/src/corpus_tests/msgpack_framing.rs
// Purpose:   The MessagePack stream split over the msgpack test suite and Fluent Bit's own records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The `msgpack` stream split over real `MessagePack`. The test suite's
//! encodings are back to back with known ends, and Fluent Bit's 10,000
//! records end where rmpv's reader ends them.

use std::time::Instant;

use super::framing::{SIZES, apart, read};
use crate::framing::{
    FrameError, FrameState, FramingConfig, FramingPlan, StreamConfig, StreamFrame, StreamSplit,
};
use crate::shared_tests::corpus::{Join, Record, Tally, for_each_record};

const MB: usize = 1 << 20;

fn config(max_bytes: usize) -> StreamConfig {
    StreamConfig {
        split: StreamSplit::Msgpack,
        max_bytes,
        ..StreamConfig::default()
    }
}

/// What a plan gave for `pieces` fed in order and then the end of the stream:
/// each record, then each call's error.
fn through(c: &StreamConfig, pieces: &[&[u8]]) -> (Vec<Vec<u8>>, Vec<FrameError>) {
    let plan = FramingPlan::new(FramingConfig::Stream(c.clone())).unwrap();
    let mut state = FrameState::default();
    let now = Instant::now();
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    for piece in pieces {
        if let Err(e) = plan.frame(piece, &mut state, now, &mut out) {
            errors.push(e);
        }
    }
    let mut held = Vec::new();
    if let Err(e) = plan.finish(&mut state, &mut held) {
        errors.push(e);
    }
    let records = out.iter().chain(&held).map(|f| f.bytes.to_vec()).collect();
    (records, errors)
}

/// Whether `bytes` cut short at `cut` is no record and a stream that ended
/// inside a frame of `cut` bytes.
fn cut_is_truncated(c: &StreamConfig, bytes: &[u8], cut: usize) -> bool {
    let (records, errors) = through(c, &[&bytes[..cut]]);
    records.is_empty()
        && matches!(errors.as_slice(), [FrameError::Truncated { len }] if *len == cut as u64)
}

/// Every encoding in the msgpack test suite, in file order.
fn encodings(suite: &[u8]) -> Vec<Vec<u8>> {
    let suite: serde_json::Value = serde_json::from_slice(suite).unwrap();
    suite
        .as_object()
        .unwrap()
        .values()
        .flat_map(|cases| cases.as_array().unwrap())
        .flat_map(|case| case["msgpack"].as_array().unwrap())
        .map(|hex| {
            hex.as_str()
                .unwrap()
                .split('-')
                .map(|byte| u8::from_str_radix(byte, 16).unwrap())
                .collect()
        })
        .collect()
}

/// Every encoding of every value in the msgpack test suite, back to back.
/// The stream frames as the suite's own encodings at every read size and cut
/// in two at every offset, and each encoding cut short at any length is a
/// stream that ended inside a frame.
#[test]
fn msgpack_splits_every_encoding_of_the_test_suite() {
    let mut tally = Tally::default();
    let c = config(MB);
    for_each_record("msgpack", |r| {
        let encodings = encodings(r.bytes);
        let stream = encodings.concat();
        let want: Vec<StreamFrame<Vec<u8>>> =
            encodings.iter().cloned().map(StreamFrame::Record).collect();
        for size in SIZES {
            let Some(got) = tally.caught("msgpack-framing", r, || read(&c, &stream, size)) else {
                continue;
            };
            if got != want {
                let why = apart(&got, &want);
                tally.problem(
                    "msgpack-framing",
                    r,
                    &format!("read {size} at a time: {why}"),
                );
            }
        }
        for cut in 0..=stream.len() {
            let (records, errors) = through(&c, &[&stream[..cut], &stream[cut..]]);
            if records != encodings || !errors.is_empty() {
                let why = format!("cut at {cut}: {} records, errors {errors:?}", records.len());
                tally.problem("msgpack-framing", r, &why);
            }
        }
        for (n, encoding) in encodings.iter().enumerate() {
            let at = Record {
                line: n + 1,
                bytes: encoding,
                ..*r
            };
            let (records, errors) = through(&c, &[encoding]);
            let whole = records == [encoding.clone()] && errors.is_empty();
            let cuts = (1..encoding.len()).all(|cut| cut_is_truncated(&c, encoding, cut));
            tally.count("msgpack-framing", &at, whole && cuts);
            if !(whole && cuts) {
                tally.problem("msgpack-framing", &at, "one encoding alone, or cut short");
            }
        }
        let longest = encodings.iter().max_by_key(|e| e.len()).unwrap();
        tally.scales("msgpack-framing", longest, Join::NONE, |input| {
            let _ = read(&c, input, 4096);
        });
    });
    tally.finish("msgpack-framing");
}

/// Where rmpv's reader ends each value of `bytes`, which it reads whole.
fn rmpv_ends(bytes: &[u8]) -> Vec<usize> {
    let mut ends = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        rmpv::decode::read_value_ref(&mut rest).unwrap();
        ends.push(bytes.len() - rest.len());
    }
    ends
}

/// The values of `bytes` that end at `ends`.
fn values<'a>(bytes: &'a [u8], ends: &[usize]) -> Vec<&'a [u8]> {
    let mut start = 0;
    ends.iter()
        .map(|&end| {
            let value = &bytes[start..end];
            start = end;
            value
        })
        .collect()
}

/// The Fluent forward messages over `entries`, each `[EventTime, record]`: a
/// Message mode message of the first, a Forward mode message of all of them
/// and a `PackedForward` mode message of all of them in a binary.
fn forward_messages(entries: &[&[u8]]) -> Vec<Vec<u8>> {
    let tag = [&[0xad][..], b"apache.access"].concat();
    let first = entries[0];
    let mut rest = &first[1..];
    rmpv::decode::read_value_ref(&mut rest).unwrap();
    let (time, record) = first[1..].split_at(first.len() - 1 - rest.len());
    let count = u16::try_from(entries.len()).unwrap();
    let joined = entries.concat();
    let bin_len = u32::try_from(joined.len()).unwrap();
    let message = [&[0x94][..], &tag, time, record, &[0x80]].concat();
    let forward = [
        &[0x93][..],
        &tag,
        &[0xdc],
        &count.to_be_bytes(),
        &joined,
        &[0x81, 0xa5],
        b"chunk",
        &[0xa3],
        b"abc",
    ]
    .concat();
    let packed = [
        &[0x93][..],
        &tag,
        &[0xc6],
        &bin_len.to_be_bytes(),
        &joined,
        &[0x81, 0xa4],
        b"size",
        &[u8::try_from(entries.len()).unwrap()],
    ]
    .concat();
    vec![message, forward, packed]
}

/// Fluent Bit's 10,000 records, written back to back. Each ends where rmpv's
/// reader ends it, at every read size, over a cap that 2,888 of them are over,
/// and with the stream cut in two at every offset of the first 64 and at 40
/// spread over the file. The Fluent forward messages of its Message, Forward
/// and `PackedForward` modes, built from its entries, split at every offset, and
/// each one cut short at any length is a stream that ended inside a frame.
#[test]
fn msgpack_splits_real_fluent_bit_records_where_rmpv_ends_them() {
    let mut tally = Tally::default();
    for_each_record("msgpack-stream", |r| {
        let stream = r.bytes;
        let ends = rmpv_ends(stream);
        assert_eq!(ends.len(), 10_000, "records in the file");
        let records = values(stream, &ends);
        let c = config(MB);
        let want: Vec<StreamFrame<Vec<u8>>> = records
            .iter()
            .map(|record| StreamFrame::Record(record.to_vec()))
            .collect();
        let mut whole = Vec::new();
        for size in SIZES {
            let Some(got) = tally.caught("msgpack-framing", r, || read(&c, stream, size)) else {
                continue;
            };
            if got != want {
                let why = apart(&got, &want);
                tally.problem(
                    "msgpack-framing",
                    r,
                    &format!("read {size} at a time: {why}"),
                );
            }
            if size == usize::MAX {
                whole = got;
            }
        }
        for (n, record) in records.iter().enumerate() {
            let at = Record {
                line: n + 1,
                bytes: record,
                ..*r
            };
            tally.count("msgpack-framing", &at, whole.get(n) == want.get(n));
        }

        let window = &stream[..ends[63]];
        let spread = (0..40).map(|i| stream.len() * i / 40);
        let at_ends = [100, 5000, 9998]
            .into_iter()
            .flat_map(|n| [ends[n] - 1, ends[n] + 1]);
        let cuts = (0..=window.len()).map(|cut| (window, cut, 64));
        let cuts = cuts.chain(
            spread
                .chain(at_ends)
                .map(|cut| (stream, cut, records.len())),
        );
        for (bytes, cut, count) in cuts {
            let (got, errors) = through(&c, &[&bytes[..cut], &bytes[cut..]]);
            if !got
                .iter()
                .map(Vec::as_slice)
                .eq(records[..count].iter().copied())
                || !errors.is_empty()
            {
                tally.problem("msgpack-framing", r, &format!("cut at {cut}: {errors:?}"));
            }
        }

        let capped = config(100);
        let want: Vec<StreamFrame<Vec<u8>>> = records
            .iter()
            .map(|record| {
                if record.len() > 100 {
                    StreamFrame::Oversize {
                        len: record.len() as u64,
                        cut: false,
                        head: None,
                    }
                } else {
                    StreamFrame::Record(record.to_vec())
                }
            })
            .collect();
        for size in SIZES {
            let got = tally.caught("msgpack-framing", r, || read(&capped, stream, size));
            if let Some(got) = got
                && got != want
            {
                let why = apart(&got, &want);
                let at = format!("capped at 100, read {size} at a time: {why}");
                tally.problem("msgpack-framing", r, &at);
            }
        }

        let mut messages = forward_messages(&records[..3]);
        messages.extend(forward_messages(&records[3..6]));
        let messages = [messages.clone(), messages].concat();
        let joined = messages.concat();
        let want: Vec<StreamFrame<Vec<u8>>> =
            messages.iter().cloned().map(StreamFrame::Record).collect();
        for size in SIZES {
            if read(&c, &joined, size) != want {
                tally.problem("msgpack-forward", r, &format!("read {size} at a time"));
            }
        }
        for cut in 0..=joined.len() {
            let (got, errors) = through(&c, &[&joined[..cut], &joined[cut..]]);
            if got != messages || !errors.is_empty() {
                tally.problem("msgpack-forward", r, &format!("cut at {cut}: {errors:?}"));
            }
        }
        for (n, message) in messages.iter().enumerate() {
            let at = Record {
                line: n + 1,
                bytes: message,
                ..*r
            };
            let short = (1..message.len()).all(|cut| cut_is_truncated(&c, message, cut));
            tally.count("msgpack-forward", &at, short);
        }
        tally.scales("msgpack-framing", records[0], Join::NONE, |input| {
            let _ = read(&c, input, 4096);
        });
    });
    tally.finish("msgpack-framing");
}

/// What rmpv reads of a value: how many values it holds, itself and every
/// item of every array and map in it, and how many containers nest.
fn rmpv_shape(value: &rmpv::ValueRef<'_>) -> (usize, usize) {
    use rmpv::ValueRef::{Array, Map};
    let (items, below): (usize, usize) = match value {
        Array(items) => items
            .iter()
            .map(rmpv_shape)
            .fold((0, 0), |(n, d), (m, e)| (n + m, d.max(e))),
        Map(pairs) => pairs
            .iter()
            .flat_map(|(k, v)| [k, v])
            .map(rmpv_shape)
            .fold((0, 0), |(n, d), (m, e)| (n + m, d.max(e))),
        _ => return (1, 0),
    };
    (1 + items, 1 + below)
}

/// A budget of exactly the values the richest of Fluent Bit's records holds,
/// and a depth of exactly its deepest, frame every record as the defaults do.
/// One value less of either drops the stream at the first record that holds
/// it, at every read size, and the records before it are out.
#[test]
fn msgpack_limits_stop_at_the_record_rmpv_counts_past_them() {
    let mut tally = Tally::default();
    for_each_record("msgpack-stream", |r| {
        let stream = r.bytes;
        let ends = rmpv_ends(stream);
        let records = values(stream, &ends);
        let shapes: Vec<(usize, usize)> = records
            .iter()
            .map(|record| {
                let mut rest = *record;
                rmpv_shape(&rmpv::decode::read_value_ref(&mut rest).unwrap())
            })
            .collect();
        let most = shapes.iter().map(|s| s.0).max().unwrap();
        let deepest = shapes.iter().map(|s| s.1).max().unwrap();
        assert!(
            most > 3 && deepest > 1,
            "records of {most} values, {deepest} deep"
        );
        let want: Vec<StreamFrame<Vec<u8>>> = records
            .iter()
            .map(|record| StreamFrame::Record(record.to_vec()))
            .collect();
        let at = |limit: &dyn Fn(&(usize, usize)) -> bool| shapes.iter().position(limit).unwrap();
        let rows = [
            ("the exact limits", most, deepest, None),
            (
                "one value fewer",
                most - 1,
                deepest,
                Some(at(&|s| s.0 == most)),
            ),
            (
                "one level fewer",
                most,
                deepest - 1,
                Some(at(&|s| s.1 == deepest)),
            ),
        ];
        for (name, max_values, max_depth, stops) in rows {
            let c = StreamConfig {
                max_depth,
                max_values,
                ..config(MB)
            };
            for size in SIZES {
                let Some(got) = tally.caught("msgpack-limits", r, || read(&c, stream, size)) else {
                    continue;
                };
                let ok = stops.map_or_else(
                    || got == want,
                    |n| {
                        let start = ends[n] - records[n].len();
                        got.len() == n + 1
                            && got[..n] == want[..n]
                            && matches!(
                                got[n],
                                StreamFrame::Malformed { offset, .. }
                                    if (start..ends[n]).contains(&usize::try_from(offset).unwrap())
                            )
                    },
                );
                if !ok {
                    let why = apart(&got, &want);
                    tally.problem("msgpack-limits", r, &format!("{name}, read {size}: {why}"));
                }
            }
        }
    });
    tally.finish("msgpack-limits");
}

/// Each encoding of the test suite, alone and under 1,000 one-item arrays,
/// frames under the exact values and depth rmpv counts in it and is dropped
/// under one fewer of either, at every read size.
#[test]
fn msgpack_limits_hold_each_encoding_of_the_test_suite_to_its_size() {
    const WRAP: usize = 1_000;
    let mut tally = Tally::default();
    for_each_record("msgpack", |r| {
        let mut tried = 0;
        for (n, encoding) in encodings(r.bytes).iter().enumerate() {
            let at = Record {
                line: n + 1,
                bytes: encoding,
                ..*r
            };
            let mut rest = encoding.as_slice();
            let Ok(value) = rmpv::decode::read_value_ref(&mut rest) else {
                continue;
            };
            let (values, depth) = rmpv_shape(&value);
            tried += 1;
            let wrapped = [vec![0x91; WRAP], encoding.clone()].concat();
            // The stream, the limits and whether they frame it.
            let mut rows = vec![
                ("exact", encoding, depth, values, true),
                (
                    "wrapped, exact",
                    &wrapped,
                    WRAP + depth,
                    WRAP + values,
                    true,
                ),
                (
                    "wrapped, a level fewer",
                    &wrapped,
                    WRAP + depth - 1,
                    WRAP + values,
                    false,
                ),
                (
                    "wrapped, a value fewer",
                    &wrapped,
                    WRAP + depth,
                    WRAP + values - 1,
                    false,
                ),
            ];
            if depth > 1 {
                rows.push(("one level fewer", encoding, depth - 1, values, false));
            }
            if values > 1 {
                rows.push(("one value fewer", encoding, depth, values - 1, false));
            }
            for (name, stream, max_depth, max_values, frames) in rows {
                let c = StreamConfig {
                    max_depth,
                    max_values,
                    ..config(MB)
                };
                let want = if frames {
                    vec![StreamFrame::Record(stream.clone())]
                } else {
                    Vec::new()
                };
                for size in SIZES {
                    let Some(got) = tally.caught("msgpack-limits", &at, || read(&c, stream, size))
                    else {
                        continue;
                    };
                    let ok = if frames {
                        got == want
                    } else {
                        matches!(got.as_slice(), [StreamFrame::Malformed { offset, .. }]
                            if usize::try_from(*offset).unwrap() < stream.len())
                    };
                    if !ok {
                        tally.problem(
                            "msgpack-limits",
                            &at,
                            &format!("{name}, read {size}: {got:?}"),
                        );
                    }
                }
            }
        }
        assert!(tried > 200, "{tried} encodings read by rmpv");
    });
    tally.finish("msgpack-limits");
}
