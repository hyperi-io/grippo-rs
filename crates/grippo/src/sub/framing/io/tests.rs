// Project:   grippo
// File:      crates/grippo/src/sub/framing/io/tests.rs
// Purpose:   Spec cases and split properties for the scanner, the writer and the sync helpers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::ErrorClass;
use proptest::prelude::*;

use super::*;
use crate::sub::framing::frame::{CarriageReturns, StreamEncoding, StreamSplit};

const MB: usize = 1 << 20;

const SPLITS: &[StreamSplit] = &[
    StreamSplit::Lf,
    StreamSplit::Nul,
    StreamSplit::OctetCounted,
    StreamSplit::JsonConcat,
    StreamSplit::JsonSeq,
    StreamSplit::JsonArray,
    #[cfg(feature = "format-msgpack")]
    StreamSplit::Msgpack,
];

/// 200 records the writer frames for `split` as they are: syslog lines, JSON
/// objects, or the same lines as `MessagePack` strings.
fn written_records(split: StreamSplit) -> Vec<Vec<u8>> {
    (0..200)
        .map(|n| match split {
            StreamSplit::JsonConcat | StreamSplit::JsonSeq | StreamSplit::JsonArray => {
                format!("{{\"n\":{n},\"s\":\"{}\"}}", "y".repeat(n % 41)).into_bytes()
            }
            _ => {
                let line = format!("<{}>{n} message {}", n % 191, "x".repeat(n % 37));
                #[cfg(feature = "format-msgpack")]
                if split.binary() {
                    let mut value = Vec::new();
                    rmp::encode::write_str(&mut value, &line).unwrap();
                    return value;
                }
                line.into_bytes()
            }
        })
        .collect()
}

fn conf(split: StreamSplit, max_bytes: usize) -> StreamConfig {
    StreamConfig {
        split,
        max_bytes,
        ..StreamConfig::default()
    }
}

fn conf_keep(split: StreamSplit, max_bytes: usize) -> StreamConfig {
    StreamConfig {
        carriage_returns: CarriageReturns::Keep,
        ..conf(split, max_bytes)
    }
}

fn conf_cap(split: StreamSplit, max_bytes: usize, max_frame_bytes: usize) -> StreamConfig {
    StreamConfig {
        max_frame_bytes,
        ..conf(split, max_bytes)
    }
}

/// A frame with its bytes copied, for comparing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Rec(Vec<u8>),
    Over(u64, bool, Option<Vec<u8>>),
    Bad(u64),
    Cut(u64),
}

fn rec(bytes: &[u8]) -> Ev {
    Ev::Rec(bytes.to_vec())
}

fn over(len: u64) -> Ev {
    Ev::Over(len, false, None)
}

/// An oversize frame the end of input came inside.
fn over_cut(len: u64) -> Ev {
    Ev::Over(len, true, None)
}

/// An oversize frame with the head `keep_head` kept.
fn over_head(len: u64, cut: bool, head: &[u8]) -> Ev {
    Ev::Over(len, cut, Some(head.to_vec()))
}

fn conf_cap_head(
    split: StreamSplit,
    max_bytes: usize,
    max_frame_bytes: usize,
    keep_head: usize,
) -> StreamConfig {
    StreamConfig {
        keep_head,
        ..conf_cap(split, max_bytes, max_frame_bytes)
    }
}

fn conf_head(split: StreamSplit, max_bytes: usize, keep_head: usize) -> StreamConfig {
    StreamConfig {
        keep_head,
        ..conf(split, max_bytes)
    }
}

fn ev(frame: StreamFrame<Vec<u8>>) -> Ev {
    match frame {
        StreamFrame::Record(bytes) => Ev::Rec(bytes),
        StreamFrame::Oversize { len, cut, head } => Ev::Over(len, cut, head.map(Vec::from)),
        StreamFrame::Malformed { offset, .. } => Ev::Bad(offset),
        StreamFrame::Cut { len } => Ev::Cut(len),
    }
}

/// What a scanner gave for `inputs` read one after another into a buffer the
/// test owns, and its state before the end of input and after it.
#[derive(Debug)]
struct Scanned {
    events: Vec<Ev>,
    consumed: u64,
    mid_frame: bool,
    consumed_at_end: u64,
}

/// Run the scanner over `buf` until it needs more, checking every step's
/// ranges and dropping its bytes as a caller does.
///
/// `claimed` is the stream offset up to which oversize and malformed steps,
/// and the skips that finish an oversize frame, have reported bytes. A cut
/// never covers any of them and never follows a frame left half skipped.
fn drain(
    scanner: &mut Scanner,
    buf: &mut Vec<u8>,
    eof: bool,
    events: &mut Vec<Ev>,
    claimed: &mut u64,
) {
    // Each step drops a byte or moves the state on, so this is a generous bound.
    for _ in 0..4 * buf.len() + 16 {
        let skipping = scanner.discarding();
        let step = scanner.next(buf, eof);
        let consume = step.consume(buf);
        assert!(consume <= buf.len(), "{step:?} past {}", buf.len());
        let end = scanner.consumed();
        match &step {
            ScanStep::Oversize { .. } | ScanStep::Malformed { .. } => *claimed = end,
            ScanStep::Skip { .. } if skipping && scanner.discarding() => *claimed = end,
            ScanStep::Cut { len } => {
                assert!(!skipping, "a cut after the frame was reported: {step:?}");
                assert!(
                    end - len >= *claimed,
                    "{step:?} covers bytes reported up to {claimed}, end {end}, buf {buf:?}, events {events:?}"
                );
            }
            _ => {}
        }
        match &step {
            ScanStep::Record { record, .. } => {
                assert!(record.end <= consume && !record.is_empty(), "{step:?}");
            }
            ScanStep::Need => assert_eq!(scanner.partial_len(), buf.len()),
            _ => {}
        }
        let last = matches!(step, ScanStep::Need | ScanStep::Cut { .. });
        if let Some(frame) = frame_of(step, buf, <[u8]>::to_vec) {
            events.push(ev(frame));
        }
        buf.drain(..consume);
        if last {
            return;
        }
    }
    panic!("the scanner made no progress");
}

fn scan(c: &StreamConfig, inputs: &[&[u8]]) -> Scanned {
    let mut scanner = Scanner::new(c);
    let mut buf = Vec::new();
    let mut events = Vec::new();
    let mut claimed = 0;
    for input in inputs {
        buf.extend_from_slice(input);
        drain(&mut scanner, &mut buf, false, &mut events, &mut claimed);
    }
    let consumed = scanner.consumed();
    let mid_frame = scanner.partial_len() > 0 || scanner.discarding();
    drain(&mut scanner, &mut buf, true, &mut events, &mut claimed);
    assert!(buf.is_empty(), "the end of input left {buf:?}");
    assert!(!scanner.discarding());
    Scanned {
        events,
        consumed,
        mid_frame,
        consumed_at_end: scanner.consumed(),
    }
}

type EventCase<'c> = (&'c str, StreamConfig, Vec<&'c [u8]>, Vec<Ev>);

fn check_events(cases: Vec<EventCase<'_>>) {
    for (name, c, inputs, want) in cases {
        let got = scan(&c, &inputs);
        let total: usize = inputs.iter().map(|i| i.len()).sum();
        assert_eq!(got.events, want, "{name}");
        assert_eq!(
            got.consumed_at_end, total as u64,
            "{name}: consumed at the end"
        );
    }
}

#[test]
fn a_scanner_reports_each_frame_as_its_spec_says() {
    use StreamSplit::{Lf, Nul, OctetCounted};
    check_events(vec![
        (
            "lf: an oversize line has its length with the LF",
            conf(Lf, 4),
            vec![b"abcdef\nok\n"],
            vec![over(7), rec(b"ok")],
        ),
        (
            "lf: two oversize lines in one input are two frames",
            conf(Lf, 4),
            vec![b"abcdef\nghijkl\nok\n"],
            vec![over(7), over(7), rec(b"ok")],
        ),
        (
            "lf: an oversize line across reads is reported at its LF, with its whole length",
            conf(Lf, 4),
            vec![b"abc", b"def", b"gh\nok\n"],
            vec![over(9), rec(b"ok")],
        ),
        (
            "lf: an oversize last line ends where the input does, as a last line does",
            conf(Lf, 4),
            vec![b"abcdefgh"],
            vec![over(8)],
        ),
        (
            "lf: an oversize last line of one read",
            conf(Lf, 3),
            vec![b"abcd"],
            vec![over(4)],
        ),
        (
            "lf: the CRs before the LF count toward the cap",
            conf(Lf, 4),
            vec![b"abc\r\r\nok\n"],
            vec![over(6), rec(b"ok")],
        ),
        (
            "lf: CR LF, blank lines, a NUL and a last line with no LF",
            conf(Lf, MB),
            vec![b"a\nb\r\n\r\n\nc\0d\n e "],
            vec![rec(b"a"), rec(b"b"), rec(b"c\0d"), rec(b" e ")],
        ),
        (
            "lf keep: the CRs are in the record",
            conf_keep(Lf, MB),
            vec![b"a\r\r\n\r\n\nb\r\n"],
            vec![rec(b"a\r\r"), rec(b"\r"), rec(b"b\r")],
        ),
        (
            "lf: a last line is read as a delimiter followed it: its CRs go, its spaces stay, and no record when nothing is left",
            conf(Lf, MB),
            vec![b"a\n  b \t", b"\n  \r", b"\n\r\r"],
            vec![rec(b"a"), rec(b"  b \t"), rec(b"  ")],
        ),
        (
            "nul: an oversize frame has its length with the NUL",
            conf(Nul, 3),
            vec![b"abcd\0ef\0"],
            vec![over(5), rec(b"ef")],
        ),
        (
            "nul: an oversize last frame ends where the input does",
            conf(Nul, 3),
            vec![b"abcd"],
            vec![over(4)],
        ),
        (
            "nul: an LF and a CR stay in a frame, an empty frame is none, a last frame is kept as written",
            conf(Nul, MB),
            vec![b"{\"b\":\n2}\0\0a\r\0", b" tail \r"],
            vec![rec(b"{\"b\":\n2}"), rec(b"a\r"), rec(b" tail \r")],
        ),
        (
            "octet: a count over the cap is one frame with the header in its length",
            conf(OctetCounted, 8),
            vec![b"20 <1>aaaaaaaaaaaaaaaaa5 <2>bb"],
            vec![over(23), rec(b"<2>bb")],
        ),
        (
            "octet: a count over the cap cut across reads",
            conf(OctetCounted, 8),
            vec![b"2", b"0 <1>aaaa", b"aaaaaaaaaaaaa5 <2>bb"],
            vec![over(23), rec(b"<2>bb")],
        ),
        (
            "octet: an oversize frame the end of input cuts has its counted length",
            conf(OctetCounted, 4),
            vec![b"20 <1>aaa"],
            vec![over_cut(23)],
        ),
        (
            "octet: a count over max_frame_bytes is an LF line",
            conf_cap(OctetCounted, 8, 16),
            vec![b"20 <1>aaaaaaaaaaaaaaaaa\n5 <2>bb"],
            vec![over(24), rec(b"<2>bb")],
        ),
        (
            "octet: a count over the cap the end of input cuts, as in one read",
            conf(OctetCounted, 3),
            vec![b"10 <abc"],
            vec![over_cut(13)],
        ),
        (
            "octet: an oversize LF line ends where the input does",
            conf(OctetCounted, 4),
            vec![b"abcdefgh"],
            vec![over(8)],
        ),
        (
            "octet: a counted frame the end of input cuts is a cut",
            conf(OctetCounted, MB),
            vec![b"<1>a\n", b"9 <1>ab"],
            vec![rec(b"<1>a"), Ev::Cut(7)],
        ),
        (
            "octet: a last line is kept as a terminated one is",
            conf(OctetCounted, MB),
            vec![b"4 <1>a", b"  x  \r"],
            vec![rec(b"<1>a"), rec(b"  x  ")],
        ),
        (
            "octet keep: the CRs are in the record",
            conf_keep(OctetCounted, MB),
            vec![b"<1>a\r\n\r\n"],
            vec![rec(b"<1>a\r"), rec(b"\r")],
        ),
        (
            "octet: what isn't a count is an LF line, and the end after a count and its space is a last line",
            conf(OctetCounted, MB),
            vec![b"12x<1>a\n05 <1>b\n0 <1>c\n", b"4 "],
            vec![rec(b"12x<1>a"), rec(b"05 <1>b"), rec(b"0 <1>c"), rec(b"4 ")],
        ),
        (
            "octet: a count of 20 digits does not eat the stream",
            conf(OctetCounted, 8),
            vec![b"99999999999999999999 <1>a\nok\n"],
            vec![over(26), rec(b"ok")],
        ),
        (
            "octet: a count of 20 digits cut across reads",
            conf(OctetCounted, 8),
            vec![b"9999999999", b"9999999999 <", b"1>a\nok\n"],
            vec![over(26), rec(b"ok")],
        ),
    ]);
}

/// With `keep_head` set, an oversize frame carries its first bytes, a counted
/// frame's after its header, at most `max_bytes` of them, and the same ones
/// however the stream is read.
#[test]
fn an_oversize_frames_head_is_the_same_at_any_read_size() {
    use StreamSplit::{JsonArray, JsonConcat, Lf, Nul, OctetCounted};
    check_events(vec![
        (
            "lf: a head shorter than the cap",
            conf_head(Lf, 4, 3),
            vec![b"abcdefgh\nok\n"],
            vec![over_head(9, false, b"abc"), rec(b"ok")],
        ),
        (
            "lf: the same head across reads",
            conf_head(Lf, 4, 3),
            vec![b"a", b"bc", b"def", b"gh\nok\n"],
            vec![over_head(9, false, b"abc"), rec(b"ok")],
        ),
        (
            "lf: a head asked past the cap is the cap's worth",
            conf_head(Lf, 4, 100),
            vec![b"abcdefgh\nok\n"],
            vec![over_head(9, false, b"abcd"), rec(b"ok")],
        ),
        (
            "lf: an oversize last line the end of input ends",
            conf_head(Lf, 4, 2),
            vec![b"abcdefgh"],
            vec![over_head(8, false, b"ab")],
        ),
        (
            "nul: a head",
            conf_head(Nul, 3, 2),
            vec![b"abcd\0ef\0"],
            vec![over_head(5, false, b"ab"), rec(b"ef")],
        ),
        (
            "octet: a head is the count's first bytes, whole in one read",
            conf_head(OctetCounted, 8, 3),
            vec![b"20 <1>aaaaaaaaaaaaaaaaa5 <2>bb"],
            vec![over_head(23, false, b"<1>"), rec(b"<2>bb")],
        ),
        (
            "octet: the same head when the count's first bytes arrive in pieces",
            conf_head(OctetCounted, 8, 3),
            vec![b"2", b"0 <", b"1", b">aaaa", b"aaaaaaaaaaaaa5 <2>bb"],
            vec![over_head(23, false, b"<1>"), rec(b"<2>bb")],
        ),
        (
            "octet: a count the end of input cuts, with the bytes there are",
            conf_head(OctetCounted, 8, 3),
            vec![b"20 <1"],
            vec![over_head(23, true, b"<1")],
        ),
        (
            "octet: an LF line over the cap keeps its head from the count's digits",
            conf_cap_head(OctetCounted, 8, 16, 5),
            vec![b"20 <1>aaaaaaaaaaaaaaaaa\n5 <2>bb"],
            vec![over_head(24, false, b"20 <1"), rec(b"<2>bb")],
        ),
        (
            "concat: a value's head, whole and across reads",
            conf_head(JsonConcat, 8, 5),
            vec![b"{\"a\":\"0123", b"456789\"}{}"],
            vec![over_head(18, false, b"{\"a\":"), rec(b"{}")],
        ),
        (
            "concat: a value the end of input cuts",
            conf_head(JsonConcat, 8, 5),
            vec![b"{\"a\":\"0123456789"],
            vec![over_head(16, true, b"{\"a\":")],
        ),
        (
            "array: an element's head",
            conf_head(JsonArray, 4, 3),
            vec![b"[\"abcdef\",1,\"gh", b"ijkl\",2]"],
            vec![
                over_head(8, false, b"\"ab"),
                rec(b"1"),
                over_head(8, false, b"\"gh"),
                rec(b"2"),
            ],
        ),
    ]);
}

/// A frame over the cap is reported once, where it ends, with its whole
/// length, however the stream is read. The end of input that finds it
/// unfinished is that end, and only an open array's own cut follows.
#[test]
fn an_oversize_frame_the_end_of_input_finds_unfinished_is_reported_once() {
    use StreamSplit::{JsonArray, JsonConcat, OctetCounted};
    check_events(vec![
        (
            "array: an oversize element the input ends inside, read in two",
            conf(JsonArray, 8),
            vec![b"[{\"a\":\"0123", b"456789"],
            vec![over_cut(16), Ev::Cut(0)],
        ),
        (
            "array: a number over the cap the input ends in, with the array still open",
            conf(JsonArray, 4),
            vec![b"[123456"],
            vec![over_cut(6), Ev::Cut(0)],
        ),
        (
            "array: an oversize element that ends right at the end of input leaves the array open",
            conf(JsonArray, 4),
            vec![b"[\"abcdef\""],
            vec![over(8), Ev::Cut(0)],
        ),
        (
            "array: an error that runs to the end of input leaves the array open",
            conf(JsonArray, 4),
            vec![b"[,"],
            vec![Ev::Bad(1), Ev::Cut(0)],
        ),
        (
            "array: the cut after an error counts from where the error ends",
            conf(JsonArray, 8),
            vec![b"[,1"],
            vec![Ev::Bad(1), Ev::Cut(1)],
        ),
        (
            "octet: digits past the cap that the end of input leaves an LF line",
            conf(OctetCounted, 4),
            vec![b"12345"],
            vec![over(5)],
        ),
        (
            "octet: the same with a space after them, and a head",
            conf_head(OctetCounted, 4, 2),
            vec![b"1234 "],
            vec![over_head(5, false, b"12")],
        ),
        (
            "octet: a count past the cap with the end of input right behind it",
            conf(OctetCounted, 8),
            vec![b"20 <1>"],
            vec![over_cut(23)],
        ),
        (
            "concat: an object over the cap the input ends inside",
            conf(JsonConcat, 8),
            vec![b"{\"a\":\"0123456789"],
            vec![over_cut(16)],
        ),
        (
            "concat: a number over the cap, whole and across reads",
            conf(JsonConcat, 8),
            vec![b"1234", b"56789"],
            vec![over(9)],
        ),
    ]);
}

/// An open array's cut is the bytes of the unfinished element no earlier
/// event reported, nested punctuation included, and never the array's own
/// `[`, commas or white space. A stream with no `[` opened no array and gets
/// no cut.
#[test]
fn an_open_arrays_cut_is_the_element_the_end_came_inside() {
    use StreamSplit::JsonArray;
    check_events(vec![
        ("an empty stream", conf(JsonArray, MB), vec![b""], vec![]),
        (
            "white space only",
            conf(JsonArray, MB),
            vec![b"  \n"],
            vec![],
        ),
        (
            "an oversize element reported at the end leaves 0 to cut",
            conf(JsonArray, 4),
            vec![b"[1, 123456"],
            vec![rec(b"1"), over_cut(6), Ev::Cut(0)],
        ),
        (
            "elements across reads, then a number",
            conf(JsonArray, MB),
            vec![b"  [{\"a\":1},{\"b\"", b":2},3"],
            vec![rec(b"{\"a\":1}"), rec(b"{\"b\":2}"), Ev::Cut(1)],
        ),
        (
            "a number the end comes after has no end, so it is cut",
            conf(JsonArray, MB),
            vec![b"[1, 2"],
            vec![rec(b"1"), Ev::Cut(1)],
        ),
        (
            "a separator after the last element",
            conf(JsonArray, MB),
            vec![b"[1, 2,"],
            vec![rec(b"1"), rec(b"2"), Ev::Cut(0)],
        ),
        (
            "white space after a separator",
            conf(JsonArray, MB),
            vec![b"[1, 2, \n"],
            vec![rec(b"1"), rec(b"2"), Ev::Cut(0)],
        ),
        (
            "an element under the cap the end comes inside",
            conf(JsonArray, MB),
            vec![b"[1, \"ab"],
            vec![rec(b"1"), Ev::Cut(3)],
        ),
        (
            "an element's own punctuation and white space count in full",
            conf(JsonArray, MB),
            vec![b"[{\"a\": "],
            vec![Ev::Cut(6)],
        ),
        (
            "the opening bracket alone",
            conf(JsonArray, MB),
            vec![b"["],
            vec![Ev::Cut(0)],
        ),
    ]);
}

#[test]
fn a_json_scanner_reports_each_frame_as_its_spec_says() {
    use StreamSplit::JsonConcat;
    check_events(vec![
        (
            "concat: values with and without space between them",
            conf(JsonConcat, MB),
            vec![b"{\"a\":1}{\"b\":[1,{\"c\":\"}\"}]} \n 42 \"s\\\"\" true[]"],
            vec![
                rec(b"{\"a\":1}"),
                rec(b"{\"b\":[1,{\"c\":\"}\"}]}"),
                rec(b"42"),
                rec(b"\"s\\\"\""),
                rec(b"true"),
                rec(b"[]"),
            ],
        ),
        (
            "concat: a literal with a value right after it, cut and whole",
            conf(JsonConcat, MB),
            vec![b"tr", b"uefal", b"se", b"nullnull1 false-2 trueish nul"],
            vec![
                rec(b"true"),
                rec(b"false"),
                rec(b"null"),
                rec(b"null"),
                rec(b"1"),
                rec(b"false"),
                rec(b"-2"),
                rec(b"trueish"),
                rec(b"nul"),
            ],
        ),
        (
            "concat: values cut across reads, an escape included",
            conf(JsonConcat, MB),
            vec![b"{\"a\":\"x\\", b"\"y\"}[1", b",2]1", b"2"],
            vec![rec(b"{\"a\":\"x\\\"y\"}"), rec(b"[1,2]"), rec(b"12")],
        ),
        (
            "concat: a value the end of input cuts is a cut",
            conf(JsonConcat, MB),
            vec![b"{}{\"a\":"],
            vec![rec(b"{}"), Ev::Cut(5)],
        ),
        (
            "concat: an oversize value across reads is reported at its end",
            conf(JsonConcat, 8),
            vec![b"{\"a\":\"0123", b"456789\"}{}"],
            vec![over(18), rec(b"{}")],
        ),
        (
            "concat: an oversize value found whole has its length",
            conf(JsonConcat, 8),
            vec![b"{\"a\":\"0123456789\"}{}"],
            vec![over(18), rec(b"{}")],
        ),
        (
            "concat: a run of bytes no value starts with is one malformed, at its first stream offset",
            conf(JsonConcat, MB),
            vec![b"{}", b"],", b" x{}"],
            vec![rec(b"{}"), Ev::Bad(2), rec(b"{}")],
        ),
    ]);
}

#[test]
fn a_json_sequence_or_array_reports_each_frame_as_its_spec_says() {
    use StreamSplit::{JsonArray, JsonSeq};
    check_events(vec![
        (
            "seq: RS before and LF after, RS doubled",
            conf(JsonSeq, MB),
            vec![b"\x1e{\"a\":1}\n\x1e\x1e[2]\n\x1e3\n"],
            vec![rec(b"{\"a\":1}"), rec(b"[2]"), rec(b"3")],
        ),
        (
            "seq: a number the end of input reaches is a cut",
            conf(JsonSeq, MB),
            vec![b"\x1e12"],
            vec![Ev::Cut(2)],
        ),
        (
            "seq: a text an RS cuts short is malformed at the RS",
            conf(JsonSeq, MB),
            vec![b"\x1e{\"a\":", b"\x1e{}\n"],
            vec![Ev::Bad(6), rec(b"{}")],
        ),
        (
            "seq: a number with no whitespace after it is dropped to the next RS",
            conf(JsonSeq, MB),
            vec![b"\x1e123\x1e{}\n\x1e4", b"5\n"],
            vec![Ev::Bad(4), rec(b"{}"), rec(b"45")],
        ),
        (
            "seq: text before an RS is skipped to it",
            conf(JsonSeq, MB),
            vec![b"x y\x1e{}\n"],
            vec![Ev::Bad(0), rec(b"{}")],
        ),
        (
            "seq: an oversize text an RS cuts short is oversize, once",
            conf(JsonSeq, 4),
            vec![b"\x1e{\"abcdef\x1e{}\n"],
            vec![over(8), rec(b"{}")],
        ),
        (
            "seq: an oversize text an RS cuts short, read a byte at a time, frames on at the RS",
            conf(JsonSeq, 2),
            vec![b"\x1e", b"{", b"<", b"<", b"\x1e[]\n"],
            vec![over(3), rec(b"[]")],
        ),
        (
            "seq: a backslash before an RS hides neither the RS nor the text after it",
            conf(JsonSeq, MB),
            vec![b"\x1e\"x\\\x1e{}\n\x1e{\"a\":\"x\\", b"\x1e[]\n"],
            vec![Ev::Bad(4), rec(b"{}"), Ev::Bad(17), rec(b"[]")],
        ),
        (
            "seq: a text with no RS before it is malformed, first or after another",
            conf(JsonSeq, MB),
            vec![b"{}\n\x1e{}\n[]\n1\n\x1e", b"1\n"],
            vec![Ev::Bad(0), rec(b"{}"), Ev::Bad(7), rec(b"1")],
        ),
        (
            "array: elements cut across reads",
            conf(JsonArray, MB),
            vec![b"  [{\"a\":", b"1}, [2", b",3] ,", b"4", b"2 ]"],
            vec![rec(b"{\"a\":1}"), rec(b"[2,3]"), rec(b"42")],
        ),
        (
            "array: an oversize element the input ends inside is reported once",
            conf(JsonArray, 4),
            vec![b"[\"abcdefg"],
            vec![over_cut(8), Ev::Cut(0)],
        ),
        (
            "array: an element over the cap is skipped and the rest goes on",
            conf(JsonArray, 4),
            vec![b"[\"abcdef\",1,\"gh", b"ijkl\",2]"],
            vec![over(8), rec(b"1"), over(8), rec(b"2")],
        ),
        (
            "array: a closed array is no cut, and bytes after it are malformed",
            conf(JsonArray, MB),
            vec![b"[1]", b" x", b"[2]"],
            vec![rec(b"1"), Ev::Bad(4)],
        ),
        (
            "array: bytes before the bracket",
            conf(JsonArray, MB),
            vec![b" x[1]"],
            vec![Ev::Bad(1)],
        ),
        (
            "array: a missing comma, a doubled one, a leading one and a trailing one",
            conf(JsonArray, MB),
            vec![b"[,1 2,,3,]"],
            vec![
                Ev::Bad(1),
                rec(b"1"),
                Ev::Bad(4),
                rec(b"2"),
                Ev::Bad(6),
                rec(b"3"),
                Ev::Bad(9),
            ],
        ),
        (
            "array: strings holding delimiters, escapes and nesting are single elements",
            conf(JsonArray, MB),
            vec![br#"["a,b[c]{d}", "he said \"hi\"", "path\\", [[1],{"k":[2]}]]"#],
            vec![
                rec(br#""a,b[c]{d}""#),
                rec(br#""he said \"hi\"""#),
                rec(br#""path\\""#),
                rec(br#"[[1],{"k":[2]}]"#),
            ],
        ),
    ]);
}

/// An oversize frame's head goes to its frame without a copy.
#[test]
fn an_oversize_head_moves_into_its_frame() {
    let mut scanner = Scanner::new(&conf_head(StreamSplit::Lf, 4, 3));
    let buf = b"abcdefgh\nok\n";
    let step = scanner.next(buf, false);
    let ScanStep::Oversize {
        head: Some(head), ..
    } = &step
    else {
        panic!("{step:?}");
    };
    let at = head.as_ptr();
    let Some(StreamFrame::Oversize {
        head: Some(head), ..
    }) = frame_of(step, buf, <[u8]>::to_vec)
    else {
        panic!("no oversize frame");
    };
    assert_eq!((&*head, head.as_ptr()), (&b"abc"[..], at));
}

/// `consumed`, `partial_len` and `discarding` after each read, then at the end.
#[test]
fn a_scanner_says_what_it_consumed_holds_and_discards() {
    use StreamSplit::{JsonConcat, Lf, OctetCounted};
    // (name, config, [(read, consumed, partial_len, discarding)], consumed at the end)
    type Steps<'c> = (
        &'c str,
        StreamConfig,
        Vec<(&'c [u8], u64, usize, bool)>,
        u64,
    );
    let cases: Vec<Steps<'_>> = vec![
        (
            "lf: a held line, a blank line and a lone CR",
            conf(Lf, 8),
            vec![
                (b"ab", 0, 2, false),
                (b"c\n", 4, 0, false),
                (b"\n\r\n", 7, 0, false),
                (b"\r", 7, 1, false),
                (b"\n", 9, 0, false),
            ],
            9,
        ),
        (
            "lf: an oversize line is dropped as it arrives",
            conf(Lf, 4),
            vec![
                (b"abcdef", 6, 0, true),
                (b"gh", 8, 0, true),
                (b"\n", 9, 0, false),
            ],
            9,
        ),
        (
            "octet: a frame cut across reads",
            conf(OctetCounted, 8),
            vec![(b"5 <1", 0, 4, false), (b">ab", 7, 0, false)],
            7,
        ),
        (
            "octet: an oversize counted frame is dropped to its last byte",
            conf(OctetCounted, 4),
            vec![(b"10 <1>aaa", 9, 0, true), (b"aaaa", 13, 0, false)],
            13,
        ),
        (
            "json: a value cut across reads",
            conf(JsonConcat, 16),
            vec![(b"{\"a\":", 0, 5, false), (b"1} ", 8, 0, false)],
            8,
        ),
        (
            "lf: a last line with no LF is consumed at the end",
            conf(Lf, 8),
            vec![(b"a\nbc", 2, 2, false)],
            4,
        ),
    ];
    for (name, c, steps, at_end) in cases {
        let mut scanner = Scanner::new(&c);
        let mut buf = Vec::new();
        let mut events = Vec::new();
        let mut claimed = 0;
        for (n, (input, consumed, partial, discarding)) in steps.into_iter().enumerate() {
            buf.extend_from_slice(input);
            drain(&mut scanner, &mut buf, false, &mut events, &mut claimed);
            assert_eq!(
                scanner.consumed(),
                consumed,
                "{name}: consumed after read {n}"
            );
            assert_eq!(
                scanner.partial_len(),
                partial,
                "{name}: partial after read {n}"
            );
            assert_eq!(
                scanner.discarding(),
                discarding,
                "{name}: discarding after read {n}"
            );
        }
        drain(&mut scanner, &mut buf, true, &mut events, &mut claimed);
        assert_eq!(scanner.consumed(), at_end, "{name}: consumed at the end");
        assert_eq!(scanner.partial_len(), 0, "{name}: partial at the end");
        assert!(!scanner.discarding(), "{name}: discarding at the end");
    }
}

/// Real files that open with a UTF-8 byte order mark, framed for each split
/// with the mark kept at the stream's start, read whole and a byte at a time.
#[test]
fn a_byte_order_mark_at_the_stream_start_is_dropped_for_every_split() {
    use crate::sub::framing::shared_tests::corpus::file_bytes;
    let csv = file_bytes("jc", "tests/fixtures/generic/csv-utf-8-bom.csv");
    let json = file_bytes(
        "jsontestsuite",
        "test_parsing/i_structure_UTF-8_BOM_empty_object.json",
    );
    let (bom, text) = csv.split_at(3);
    assert_eq!(bom, b"\xef\xbb\xbf");
    assert!(json.starts_with(bom));
    let lines: Vec<&[u8]> = text
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty())
        .collect();
    let value = json[3..].trim_ascii();
    let mut nul = bom.to_vec();
    for line in &lines {
        nul.extend_from_slice(line);
        nul.push(0);
    }
    for &split in SPLITS.iter().filter(|split| !split.binary()) {
        let c = conf(split, MB);
        let (records, body): (Vec<&[u8]>, Vec<u8>) = match split {
            StreamSplit::Nul => (lines.clone(), nul.clone()),
            StreamSplit::JsonConcat => (vec![value], json.clone()),
            StreamSplit::JsonSeq => (vec![value], [bom, b"\x1e", value, b"\n"].concat()),
            StreamSplit::JsonArray => (vec![value], [bom, b"[", value, b"]"].concat()),
            // An octet-counted stream reads lines with no count as LF lines.
            _ => (lines.clone(), csv.clone()),
        };
        let want: Vec<Ev> = records.iter().map(|r| rec(r)).collect();
        let singles: Vec<&[u8]> = body.chunks(1).collect();
        for pieces in [vec![&body[..]], singles] {
            let got = scan(&c, &pieces);
            assert_eq!(got.events, want, "{split:?}");
            assert_eq!(got.consumed_at_end, body.len() as u64, "{split:?}");
        }
        let kept = StreamConfig {
            strip_bom: false,
            ..c
        };
        assert_ne!(
            scan(&kept, &[&body]).events,
            want,
            "{split:?} with the mark kept"
        );
    }
}

#[test]
fn only_a_whole_mark_at_the_stream_start_is_dropped() {
    let kept = StreamConfig {
        strip_bom: false,
        ..conf(StreamSplit::Lf, MB)
    };
    check_events(vec![
        (
            "lf: a mark cut across reads",
            conf(StreamSplit::Lf, MB),
            vec![b"\xef", b"\xbb", b"\xbfa\nb\n"],
            vec![rec(b"a"), rec(b"b")],
        ),
        (
            "lf: a mark after the start is text",
            conf(StreamSplit::Lf, MB),
            vec![b"a\n\xef\xbb\xbfb\n"],
            vec![rec(b"a"), rec(b"\xef\xbb\xbfb")],
        ),
        (
            "lf: the start of a mark and then other bytes is text",
            conf(StreamSplit::Lf, MB),
            vec![b"\xef\xbb", b"x\n"],
            vec![rec(b"\xef\xbbx")],
        ),
        (
            "lf: the start of a mark the end of input cuts is text",
            conf(StreamSplit::Lf, MB),
            vec![b"\xef\xbb"],
            vec![rec(b"\xef\xbb")],
        ),
        (
            "lf: strip_bom off keeps the mark",
            kept,
            vec![b"\xef\xbb\xbfa\n"],
            vec![rec(b"\xef\xbb\xbfa")],
        ),
        (
            "concat: an offset after the mark counts it",
            conf(StreamSplit::JsonConcat, MB),
            vec![b"\xef\xbb\xbf]{}"],
            vec![Ev::Bad(3), rec(b"{}")],
        ),
    ]);
    let mut out = Vec::new();
    assert_eq!(
        Writer::new(&conf(StreamSplit::Lf, MB)).frame(b"\xef\xbb\xbfa", &mut out),
        Err(WriteError::ByteOrderMark)
    );
    let mut writer = Writer::new(&conf(StreamSplit::Lf, MB));
    writer.frame(b"a", &mut out).unwrap();
    writer.frame(b"\xef\xbb\xbfb", &mut out).unwrap();
}

#[test]
fn a_run_of_junk_between_two_values_is_one_malformed_however_it_is_read() {
    let junk = vec![b'x'; 10_000];
    let concat = [&b"{\"a\":1}"[..], &junk, b"{\"b\":2}"].concat();
    let array = [&b"[1,"[..], &junk, b",2]"].concat();
    for (name, c, body, want) in [
        (
            "concat",
            conf(StreamSplit::JsonConcat, MB),
            concat,
            vec![rec(b"{\"a\":1}"), Ev::Bad(7), rec(b"{\"b\":2}")],
        ),
        (
            "array",
            conf(StreamSplit::JsonArray, MB),
            array,
            vec![rec(b"1"), Ev::Bad(3), rec(b"2")],
        ),
    ] {
        let singles: Vec<&[u8]> = body.chunks(1).collect();
        let sevens: Vec<&[u8]> = body.chunks(7).collect();
        for pieces in [vec![&body[..]], singles, sevens] {
            assert_eq!(scan(&c, &pieces).events, want, "{name}");
            same_as_steps(&c, &pieces).unwrap();
        }
    }
}

/// An OTLP logs export cut at every byte and read twice before the rest
/// arrives, the second time with no new bytes, frames as it does read whole:
/// a search kept at the edge of a 64-byte block, or past an empty tail, goes
/// on from there.
#[test]
fn a_json_value_cut_anywhere_resumes_where_its_search_stopped() {
    use crate::sub::framing::shared_tests::corpus::file_bytes;
    let export = file_bytes("otlp-examples", "examples/logs.json");
    let value = export.trim_ascii();
    assert!(value.len() > 256, "the export is {} bytes", value.len());
    for (split, body) in [
        (StreamSplit::JsonConcat, value.to_vec()),
        (StreamSplit::JsonSeq, [b"\x1e", value, b"\n"].concat()),
        (
            StreamSplit::JsonArray,
            [b"[", value, b",", value, b"]"].concat(),
        ),
    ] {
        let c = conf(split, MB);
        let want = scan(&c, &[&body]).events;
        assert_eq!(
            want.len(),
            if split == StreamSplit::JsonArray {
                2
            } else {
                1
            }
        );
        for cut in 0..=body.len() {
            let mut scanner = Scanner::new(&c);
            let mut got = Vec::new();
            let mut buf = body[..cut].to_vec();
            for (more, eof) in [
                (&[][..], false),
                (&[][..], false),
                (&body[cut..], false),
                (&[][..], true),
            ] {
                buf.extend_from_slice(more);
                let used = scanner.each(&buf, eof, |f| got.push(ev(f.map(<[u8]>::to_vec))));
                buf.drain(..used);
            }
            assert!(buf.is_empty(), "{split:?} cut at {cut}");
            assert_eq!(got, want, "{split:?} cut at {cut}");
        }
    }
}

#[test]
fn a_writer_frames_each_split_and_refuses_what_would_not_read_back() {
    use StreamSplit::{JsonArray, JsonConcat, JsonSeq, Lf, Nul, OctetCounted};
    let cases: [(StreamConfig, &[&[u8]], &[u8]); 7] = [
        (conf(Lf, MB), &[b"a", b" b\t"], b"a\n b\t\n"),
        (conf_keep(Lf, MB), &[b"a\r"], b"a\r\n"),
        (conf(Nul, MB), &[b"a\nb", b"c\r"], b"a\nb\0c\r\0"),
        (
            conf(OctetCounted, MB),
            &[b"<1>a b", b"<2>\n"],
            b"6 <1>a b4 <2>\n",
        ),
        (
            conf(JsonConcat, MB),
            &[b"{}", b"12", b"\"s\""],
            b"{}\n12\n\"s\"\n",
        ),
        (
            conf(JsonSeq, MB),
            &[b"[1]", b"true"],
            b"\x1e[1]\n\x1etrue\n",
        ),
        (
            conf(JsonArray, MB),
            &[b"{\"a\":[1]}", b"-2.5"],
            b"[{\"a\":[1]},-2.5]",
        ),
    ];
    for (c, records, want) in cases {
        let mut writer = Writer::new(&c);
        let mut out = Vec::new();
        for r in records {
            writer.frame(r, &mut out).unwrap();
        }
        writer.finish(&mut out);
        assert_eq!(out, want, "{:?}", c.split);
        let mut empty = Vec::new();
        Writer::new(&c).finish(&mut empty);
        let none: &[u8] = if c.split == JsonArray { b"[]" } else { b"" };
        assert_eq!(empty, none, "{:?} with no record", c.split);
    }
    for (c, record, want) in [
        (conf(Lf, MB), &b""[..], WriteError::Empty),
        (conf(Lf, MB), b"a\nb", WriteError::Delimiter),
        (conf(Lf, MB), b"a\r", WriteError::CarriageReturn),
        (conf(Lf, 2), b"abc", WriteError::TooLong { len: 3, max: 2 }),
        (conf(Nul, MB), b"a\0", WriteError::Delimiter),
        (conf(OctetCounted, MB), b"1 x", WriteError::NotCounted),
        (conf(JsonConcat, MB), b" 1", WriteError::NotOneValue),
        (conf(JsonConcat, MB), b"1 2", WriteError::NotOneValue),
        (conf(JsonConcat, MB), b"truefalse", WriteError::NotOneValue),
        (conf(JsonConcat, MB), b"{\"a\":1", WriteError::NotOneValue),
        (conf(JsonSeq, MB), b"[\x1e]", WriteError::NotOneValue),
        (conf(JsonArray, MB), b"{}x", WriteError::NotOneValue),
    ] {
        let mut out = b"kept".to_vec();
        assert_eq!(
            Writer::new(&c).frame(record, &mut out),
            Err(want),
            "{:?} {record:?}",
            c.split
        );
        assert_eq!(out, b"kept");
    }
}

/// A reader that hands out its bytes `chunk` at a time.
struct Chunked<'a> {
    bytes: &'a [u8],
    chunk: usize,
}

impl std::io::Read for Chunked<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.chunk.min(out.len()).min(self.bytes.len());
        out[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        Ok(n)
    }
}

/// What `frames` reads from `bytes` through a buffer of `capacity` filled
/// `chunk` bytes a read.
fn read_frames(c: &StreamConfig, bytes: &[u8], capacity: usize, chunk: usize) -> Vec<Ev> {
    let reader = std::io::BufReader::with_capacity(capacity, Chunked { bytes, chunk });
    frames(reader, c).map(|f| ev(f.unwrap())).collect()
}

/// Real UTF-16 documents, with and without a byte order mark, and the
/// encodings that read each, each with the decoding `encoding_rs` gives the
/// whole file.
fn utf16_samples() -> Vec<(String, Vec<u8>, Vec<StreamEncoding>, String)> {
    use StreamEncoding::{Bom, Utf16Be, Utf16Le};
    let le = encoding_rs::UTF_16LE;
    let be = encoding_rs::UTF_16BE;
    let mut samples = Vec::new();
    for (source, path, encodings, encoding) in [
        (
            "quick-xml-documents",
            "tests/documents/encoding/utf16le-bom.xml",
            vec![Utf16Le, Bom],
            le,
        ),
        (
            "quick-xml-documents",
            "tests/documents/encoding/utf16be-bom.xml",
            vec![Utf16Be, Bom],
            be,
        ),
        (
            "quick-xml-documents",
            "tests/documents/encoding/utf16le.xml",
            vec![Utf16Le],
            le,
        ),
        (
            "quick-xml-documents",
            "tests/documents/encoding/utf16be.xml",
            vec![Utf16Be],
            be,
        ),
        (
            "jsontestsuite",
            "test_parsing/i_string_UTF-16LE_with_BOM.json",
            vec![Utf16Le, Bom],
            le,
        ),
        (
            "jsontestsuite",
            "test_parsing/i_string_utf16BE_no_BOM.json",
            vec![Utf16Be],
            be,
        ),
    ] {
        let bytes = crate::sub::framing::shared_tests::corpus::file_bytes(source, path);
        let text = encoding.decode(&bytes).0.into_owned();
        samples.push((path.to_owned(), bytes, encodings, text));
    }
    samples
}

#[test]
fn a_utf16_stream_frames_as_its_utf8_text_at_any_read_size() {
    for (path, bytes, encodings, text) in utf16_samples() {
        let want = scan(&conf(StreamSplit::Lf, MB), &[text.as_bytes()]).events;
        assert!(!want.is_empty(), "{path}");
        for encoding in encodings {
            let c = StreamConfig {
                encoding,
                ..conf(StreamSplit::Lf, MB)
            };
            for (capacity, chunk) in [(8192, 8192), (1, 1), (64, 7), (16, 3)] {
                assert_eq!(
                    read_frames(&c, &bytes, capacity, chunk),
                    want,
                    "{path} as {encoding:?}, {capacity}/{chunk}"
                );
            }
            // A plan decodes before it splits, for a split with a kernel and one without.
            for (split, each) in [
                (StreamSplit::Lf, false),
                (StreamSplit::JsonConcat, false),
                (StreamSplit::JsonConcat, true),
            ] {
                let records = |c: &StreamConfig, inputs: &[&[u8]]| -> Vec<Vec<u8>> {
                    let framed = planned(c, inputs, each).into_iter();
                    framed.flat_map(|(records, _)| records).collect()
                };
                let want = records(&conf(split, MB), &[text.as_bytes()]);
                let json = path.starts_with("test_parsing/");
                assert!(!want.is_empty() || !json, "{path}");
                let c = StreamConfig {
                    encoding,
                    ..conf(split, MB)
                };
                for chunk in [bytes.len(), 7] {
                    let inputs: Vec<&[u8]> = bytes.chunks(chunk).collect();
                    assert_eq!(
                        records(&c, &inputs),
                        want,
                        "{path} as {encoding:?} {split:?}, {chunk} at a time"
                    );
                }
            }
        }
    }
}

#[test]
fn a_decoder_holds_a_cut_unit_pair_or_mark_and_replaces_a_broken_one() {
    use StreamEncoding::{Bom, Utf8, Utf16Be, Utf16Le};
    // `a`, U+1F600 as a surrogate pair, `b` and LF, in UTF-16LE and UTF-16BE.
    let le: &[u8] = b"a\0\x3d\xd8\x00\xdeb\0\n\0";
    let be: &[u8] = b"\0a\xd8\x3d\xde\x00\0b\0\n";
    let smile = "a\u{1f600}b".as_bytes();
    for (name, encoding, body, want) in [
        ("le, no mark", Utf16Le, le.to_vec(), vec![rec(smile)]),
        ("be, no mark", Utf16Be, be.to_vec(), vec![rec(smile)]),
        (
            "le with its mark",
            Utf16Le,
            [b"\xff\xfe", le].concat(),
            vec![rec(smile)],
        ),
        (
            "bom naming le",
            Bom,
            [b"\xff\xfe", le].concat(),
            vec![rec(smile)],
        ),
        (
            "bom naming be",
            Bom,
            [b"\xfe\xff", be].concat(),
            vec![rec(smile)],
        ),
        (
            "bom naming utf-8",
            Bom,
            b"\xef\xbb\xbfa\nb\n".to_vec(),
            vec![rec(b"a"), rec(b"b")],
        ),
        (
            "bom with no mark reads utf-8",
            Bom,
            b"a\nb".to_vec(),
            vec![rec(b"a"), rec(b"b")],
        ),
        (
            "a utf-8 mark in a utf-16 stream is text",
            Utf16Le,
            b"\xef\xbb\xbf\0\n\0".to_vec(),
            vec![rec("\u{bbef}\u{bf}".as_bytes())],
        ),
        (
            "an odd last byte reads as U+FFFD",
            Utf16Le,
            b"a\0\n\0b".to_vec(),
            vec![rec(b"a"), rec("\u{fffd}".as_bytes())],
        ),
        (
            "a lone high surrogate reads as U+FFFD",
            Utf16Le,
            b"\x3d\xd8".to_vec(),
            vec![rec("\u{fffd}".as_bytes())],
        ),
        (
            "utf-8 is left alone",
            Utf8,
            b"\xff\xfe\n".to_vec(),
            vec![rec(b"\xff\xfe")],
        ),
    ] {
        let c = StreamConfig {
            encoding,
            ..conf(StreamSplit::Lf, MB)
        };
        for (capacity, chunk) in [(64, 64), (1, 1), (2, 2), (3, 3)] {
            assert_eq!(
                read_frames(&c, &body, capacity, chunk),
                want,
                "{name}, {chunk} at a time"
            );
        }
    }
}

/// PowerShell 5.1's own output from the `windows-lab` corpus source, one
/// folder per Windows image.
#[test]
fn powershell_output_frames_in_each_encoding_it_writes() {
    use StreamEncoding::{Bom, Utf16Be, Utf16Le};
    let mut read = 0;
    for (name, encodings) in [
        ("ps_redirect.txt", vec![Utf16Le, Bom]),
        ("ps_outfile_default.txt", vec![Utf16Le, Bom]),
        ("ps_utf16le.txt", vec![Utf16Le, Bom]),
        ("ps_utf16be.txt", vec![Utf16Be, Bom]),
        ("ps_utf8_bom.txt", vec![Bom]),
    ] {
        for (image, bytes) in crate::sub::framing::shared_tests::windows_text::lab(name) {
            read += 1;
            // encoding_rs on the whole file, its mark naming the encoding, is the oracle.
            let text = encoding_rs::UTF_8.decode(&bytes).0.into_owned();
            let want = scan(&conf(StreamSplit::Lf, MB), &[text.as_bytes()]).events;
            assert_eq!(want.first(), Some(&rec(b"alpha line one")), "{name}");
            for &encoding in &encodings {
                let c = StreamConfig {
                    encoding,
                    ..conf(StreamSplit::Lf, MB)
                };
                for (capacity, chunk) in [(8192, 8192), (1, 1), (64, 7)] {
                    let got = read_frames(&c, &bytes, capacity, chunk);
                    let at = format!("{image}/{name} as {encoding:?}, {chunk} at a time");
                    assert_eq!(got, want, "{at}");
                }
            }
        }
    }
    assert!(read > 0, "windows-lab holds no PowerShell samples");
}

#[test]
fn frames_and_write_frames_round_trip_through_any_read_size() {
    for &split in SPLITS {
        let c = conf(split, MB);
        let body = &written_records(split);
        let mut out = Vec::new();
        write_frames(&mut out, &c, body).unwrap();
        let want: Vec<Ev> = body.iter().map(|r| rec(r)).collect();
        for (capacity, chunk) in [(8192, 8192), (1, 1), (64, 7), (16, 1000)] {
            assert_eq!(
                read_frames(&c, &out, capacity, chunk),
                want,
                "{split:?} {capacity}/{chunk}"
            );
        }
        assert_eq!(
            scan(&c, &[&out]).events,
            want,
            "{split:?} through the scanner"
        );
    }
    let refused = write_frames(Vec::new(), &conf(StreamSplit::Lf, MB), [&b"a\nb"[..]]).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(write_error_class(&refused), ErrorClass::Refused);
    let long = write_frames(Vec::new(), &conf(StreamSplit::Lf, 4), [&b"abcdefgh"[..]]).unwrap_err();
    assert_eq!(write_error_class(&long), ErrorClass::Limit);
    let mut full: &mut [u8] = &mut [];
    let broken = write_frames(&mut full, &conf(StreamSplit::Lf, MB), [&b"a"[..]]).unwrap_err();
    assert_eq!(write_error_class(&broken), ErrorClass::External);
}

#[test]
fn a_feed_borrows_what_an_input_holds_whole_and_holds_only_a_cut_frame() {
    let mut feed = Feed::new(&conf(StreamSplit::Lf, MB));
    let mut out: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut emit = |f: StreamFrame<Cow<'_, [u8]>>| {
        if let StreamFrame::Record(bytes) = f {
            out.push((bytes.to_vec(), matches!(bytes, Cow::Borrowed(_))));
        }
    };
    feed.push(b"a\r\nb\nc", false, &mut emit);
    assert_eq!(feed.held(), 1);
    feed.push(b"d\ne", false, &mut emit);
    assert_eq!(feed.held(), 1);
    feed.push(b"", true, &mut emit);
    assert_eq!(
        out,
        [
            (b"a".to_vec(), true),
            (b"b".to_vec(), true),
            (b"cd".to_vec(), false),
            (b"e".to_vec(), false),
        ]
    );
}

/// A `Bom` stream with no mark, and one with a UTF-8 mark, read their first
/// input through the decoder and borrow every record after it.
#[test]
fn a_bom_stream_that_settles_on_utf8_borrows_its_records() {
    for first in [&b"a\nb"[..], b"\xef\xbb\xbfa\nb"] {
        let c = StreamConfig {
            encoding: StreamEncoding::Bom,
            ..conf(StreamSplit::Lf, MB)
        };
        let mut feed = Feed::new(&c);
        let mut out: Vec<(Vec<u8>, bool)> = Vec::new();
        let mut emit = |f: StreamFrame<Cow<'_, [u8]>>| {
            if let StreamFrame::Record(bytes) = f {
                out.push((bytes.to_vec(), matches!(bytes, Cow::Borrowed(_))));
            }
        };
        feed.push(first, false, &mut emit);
        feed.push(b"\nc\nd\n", false, &mut emit);
        feed.push(b"e\n", true, &mut emit);
        assert_eq!(
            out,
            [
                (b"a".to_vec(), false),
                (b"b".to_vec(), false),
                (b"c".to_vec(), true),
                (b"d".to_vec(), true),
                (b"e".to_vec(), true),
            ],
            "{first:?}"
        );
    }
}

/// A stream framing's error as a plan returns it, without its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fail {
    Truncated(u64),
    TooLong(u64),
    Malformed(usize),
}

fn fail(e: &crate::sub::parser::parse::FrameError) -> Fail {
    use crate::sub::parser::parse::FrameError;
    match *e {
        FrameError::Truncated { len } => Fail::Truncated(len),
        FrameError::TooLong { len, .. } => Fail::TooLong(len),
        FrameError::Malformed { offset, .. } => Fail::Malformed(offset),
        ref other => panic!("a stream framing returned {other:?}"),
    }
}

/// The records and the error of one input of a stream, or of its end.
type Framed = (Vec<Vec<u8>>, Option<Fail>);

/// What a plan's stream framing gives for each of `inputs` and then the end
/// of the stream, as the step machine reads them: each input's records, and
/// its first error, a cut first at the end. A malformed offset counts from the
/// stream's start.
fn stepped(c: &StreamConfig, inputs: &[&[u8]]) -> Vec<Framed> {
    let truncated = |e: &Ev| match *e {
        Ev::Over(len, true, _) | Ev::Cut(len) => Some(Fail::Truncated(len)),
        _ => None,
    };
    let group = |events: &[Ev], eof: bool| -> Framed {
        let records = events
            .iter()
            .filter_map(|e| match e {
                Ev::Rec(r) => Some(r.clone()),
                _ => None,
            })
            .collect();
        let first = events.iter().find_map(|e| match *e {
            Ev::Rec(_) => None,
            Ev::Over(len, false, _) => Some(Fail::TooLong(len)),
            Ev::Bad(offset) => Some(Fail::Malformed(usize::try_from(offset).unwrap())),
            _ => truncated(e),
        });
        let cut = if eof {
            events.iter().find_map(truncated)
        } else {
            None
        };
        (records, cut.or(first))
    };
    let mut scanner = Scanner::new(c);
    let mut buf = Vec::new();
    let mut claimed = 0;
    let mut out = Vec::new();
    for input in inputs {
        buf.extend_from_slice(input);
        let mut events = Vec::new();
        drain(&mut scanner, &mut buf, false, &mut events, &mut claimed);
        out.push(group(&events, false));
    }
    let mut events = Vec::new();
    drain(&mut scanner, &mut buf, true, &mut events, &mut claimed);
    out.push(group(&events, true));
    out
}

/// What a plan of `c` gives for each of `inputs` and then the end of the
/// stream, through `frame_each` when `each` and `frame` otherwise.
fn planned(c: &StreamConfig, inputs: &[&[u8]], each: bool) -> Vec<Framed> {
    use crate::sub::framing::frame::{FrameState, FramingConfig, FramingPlan};
    let plan = FramingPlan::new(FramingConfig::Stream(c.clone())).unwrap();
    let mut state = FrameState::default();
    let now = std::time::Instant::now();
    let mut out = Vec::new();
    for input in inputs {
        let mut records = Vec::new();
        let framed = if each {
            plan.frame_each(input, &mut state, now, |f| {
                records.push(f.bytes.into_owned());
            })
        } else {
            let mut got = Vec::new();
            let result = plan.frame(input, &mut state, now, &mut got);
            records = got.into_iter().map(|f| f.bytes.into_owned()).collect();
            result
        };
        out.push((records, framed.err().as_ref().map(fail)));
    }
    let mut got = Vec::new();
    let result = plan.finish(&mut state, &mut got);
    let records = got.into_iter().map(|f| f.bytes.into_owned()).collect();
    out.push((records, result.err().as_ref().map(fail)));
    out
}

/// Check that a plan of `c` gives the step machine's records and errors for
/// `inputs`, through `frame` and `frame_each`.
fn same_as_steps(c: &StreamConfig, inputs: &[&[u8]]) -> Result<(), TestCaseError> {
    let want = stepped(c, inputs);
    for each in [false, true] {
        prop_assert_eq!(
            &planned(c, inputs, each),
            &want,
            "each {} {:?}",
            each,
            inputs
        );
    }
    Ok(())
}

/// `body` read whole, in reads of 1, 7, 64, 65 and 4,096 bytes, and cut in
/// two at every offset up to `cuts`.
fn reads_of(body: &[u8], cuts: usize) -> Vec<Vec<&[u8]>> {
    let mut reads = vec![vec![body]];
    reads.extend([1, 7, 64, 65, 4096].map(|n| body.chunks(n).collect()));
    reads.extend(halves(body).take(cuts + 1).map(Vec::from));
    reads
}

/// Real streams for every split: the corpus's syslog lines as LF and NUL
/// lines and as octet-counted frames mixed with LF lines, its JSON objects
/// as each JSON split, and Fluent Bit's records as a `MessagePack` stream.
fn real_streams() -> Vec<(StreamSplit, Vec<u8>)> {
    use crate::sub::framing::shared_tests::corpus;
    let mut lines: Vec<Vec<u8>> = Vec::new();
    corpus::for_each_record("syslog", |r| {
        if lines.len() < 200 && !r.bytes.iter().any(|b| b"\n\0".contains(b)) {
            lines.push(r.bytes.to_vec());
        }
    });
    let mut objects: Vec<Vec<u8>> = Vec::new();
    corpus::for_each_record_of(&["json", "ndjson"], |r| {
        if objects.len() < 60 && r.bytes.first() == Some(&b'{') {
            objects.push(r.bytes.to_vec());
        }
    });
    assert!(
        lines.len() == 200 && objects.len() == 60,
        "the corpus is short"
    );
    let lf: Vec<u8> = lines
        .iter()
        .flat_map(|l| [&l[..], b"\n"].concat())
        .collect();
    let nul: Vec<u8> = lines
        .iter()
        .flat_map(|l| [&l[..], b"\0"].concat())
        .collect();
    // Every third line goes as an LF line, the rest behind their counts.
    let counted: Vec<u8> = lines
        .iter()
        .enumerate()
        .flat_map(|(n, l)| {
            if n % 3 == 0 {
                [&l[..], b"\n"].concat()
            } else {
                [format!("{} ", l.len()).as_bytes(), l].concat()
            }
        })
        .collect();
    let joined = |sep: &[u8]| objects.join(sep);
    #[cfg_attr(
        not(feature = "format-msgpack"),
        expect(unused_mut, reason = "only the msgpack build adds a stream")
    )]
    let mut streams = vec![
        (StreamSplit::Lf, lf),
        (StreamSplit::Nul, nul),
        (StreamSplit::OctetCounted, counted),
        (StreamSplit::JsonConcat, joined(b"\n")),
        (
            StreamSplit::JsonSeq,
            objects
                .iter()
                .flat_map(|o| [b"\x1e", &o[..], b"\n"].concat())
                .collect(),
        ),
        (
            StreamSplit::JsonArray,
            [b"[", &joined(b",")[..], b"]"].concat(),
        ),
    ];
    #[cfg(feature = "format-msgpack")]
    {
        let fluent =
            corpus::file_bytes("fluent-bit-msgpack", "tests/internal/data/mp/apache_10k.mp");
        streams.push((StreamSplit::Msgpack, fluent[..32 * 1024].to_vec()));
    }
    streams
}

/// Real streams of every split, framed by a plan cut in two at every offset
/// of their first 1,024 bytes, read whole, in reads of 1, 7, 64, 65 and 4,096
/// bytes or at random, and after an empty first read, give the step machine's
/// records and errors, at a cap the records fit under and at one that cuts
/// some. A text stream does the same behind a byte order mark, so the reads
/// after the first frame at rest once the mark is dropped.
#[test]
fn a_plan_frames_real_streams_as_the_step_machine_does() {
    let mut streams = real_streams();
    let marked: Vec<(StreamSplit, Vec<u8>)> = streams
        .iter()
        .filter(|(split, _)| !split.binary())
        .map(|(split, body)| (*split, [&crate::sub::core::UTF8_BOM[..], body].concat()))
        .collect();
    streams.extend(marked);
    for (split, body) in streams {
        for max_bytes in [MB, 64] {
            let c = conf(split, max_bytes);
            let mut reads = reads_of(&body, 1024);
            reads.extend((1..=4).map(|seed| random_cuts(&body, seed)));
            reads.push(vec![&b""[..], &body]);
            for inputs in reads {
                same_as_steps(&c, &inputs).unwrap();
            }
        }
    }
}

/// Delimiters at a block's first and last byte, buffers either side of a
/// block, NUL lines whose last block is padded, a byte order mark whole or
/// cut, and octet counts at the cap, past it and of 20 digits, framed whole
/// and cut anywhere at caps of 1, 63, 64 and 65.
#[test]
fn a_plan_frames_block_edges_marks_and_counts_as_the_step_machine_does() {
    let line = |len: usize, end: &[u8]| [&"x".repeat(len).into_bytes()[..], end].concat();
    let mut bodies: Vec<(Vec<StreamSplit>, Vec<u8>)> = Vec::new();
    let delimited = vec![StreamSplit::Lf, StreamSplit::Nul];
    for len in [0, 1, 2, 62, 63, 64, 65, 126, 127, 128, 129] {
        for end in [&b"\n"[..], b"\0", b"\r\n", b""] {
            bodies.push((delimited.clone(), line(len, end)));
            bodies.push((delimited.clone(), [line(len, end), line(63, end)].concat()));
            bodies.push((delimited.clone(), [&b"\n\0"[..], &line(len, end)].concat()));
        }
    }
    for at in [0, 63, 64, 127] {
        let mut bytes = vec![b'y'; 140];
        bytes[at] = b'\n';
        bytes[139] = b'\0';
        bodies.push((delimited.clone(), bytes));
    }
    let bom = b"\xef\xbb\xbf";
    for body in [
        [&bom[..], b"a\nb\0"].concat(),
        [&bom[..2], b"a\n"].concat(),
        [&bom[..], &bom[..], b"\n"].concat(),
        [&b"a\n"[..], bom, b"b\n"].concat(),
    ] {
        bodies.push((SPLITS.to_vec(), body));
    }
    let counted = vec![StreamSplit::OctetCounted];
    for body in [
        &b"1"[..],
        b"1 ",
        b"1 <",
        b"9 <x",
        b"0 <x\n",
        b"12345678901234567890 <x\n",
        b"1234567890123456789 <x\n",
        b"99999999999999999999999\n",
        b"3 <ab4 <abc",
        b"x\r\n2 <a\r\n",
    ] {
        bodies.push((counted.clone(), body.to_vec()));
    }
    for (splits, body) in &bodies {
        for &split in splits {
            for max_bytes in [1, 63, 64, 65, MB] {
                let c = conf(split, max_bytes);
                for inputs in reads_of(body, body.len()) {
                    same_as_steps(&c, &inputs).unwrap();
                }
            }
        }
    }
    // A count at the trusted limit frames, and one past it reads as an LF line.
    for (limit, body) in [(5, &b"5 <abcd\n"[..]), (4, b"5 <abcd\n"), (4, b"4 <abc")] {
        let c = conf_cap(StreamSplit::OctetCounted, 4, limit);
        for inputs in reads_of(body, body.len()) {
            same_as_steps(&c, &inputs).unwrap();
        }
    }
}

/// A state starts the framing of whatever plan it is used with new when it
/// holds another framing's: a multi-line record, or a stream at rest or
/// mid-frame. A finished state starts new whatever it held.
#[test]
fn a_state_used_under_another_framing_starts_it_new() {
    use crate::sub::framing::frame::{FrameState, FramingConfig, FramingPlan, MultiLineConfig};
    let now = std::time::Instant::now();
    let lf = FramingPlan::new(FramingConfig::Stream(conf(StreamSplit::Lf, MB))).unwrap();
    let multi = FramingPlan::new(FramingConfig::MultiLine(MultiLineConfig::default())).unwrap();
    let bytes = |plan: &FramingPlan, state: &mut FrameState, input: &'static [u8]| {
        let mut out = Vec::new();
        plan.frame(input, state, now, &mut out).unwrap();
        out.into_iter()
            .map(|f| f.bytes.into_owned())
            .collect::<Vec<_>>()
    };
    let mut state = FrameState::default();
    assert_eq!(
        bytes(&multi, &mut state, b"ERROR one"),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(bytes(&lf, &mut state, b"a\nb"), [b"a".to_vec()]);
    assert_eq!(bytes(&lf, &mut state, b"c\n"), [b"bc".to_vec()]);
    assert_eq!(
        bytes(&multi, &mut state, b"ERROR two"),
        Vec::<Vec<u8>>::new()
    );
    let mut last = Vec::new();
    multi.finish(&mut state, &mut last).unwrap();
    assert_eq!(last[0].bytes.as_ref(), b"ERROR two");
    // A finished state, at rest or not, is new: its next stream may start with a mark.
    for input in [&b"a\n"[..], b"a", b""] {
        let mut state = FrameState::default();
        bytes(&lf, &mut state, input);
        lf.finish(&mut state, &mut Vec::new()).unwrap_or_default();
        assert_eq!(bytes(&lf, &mut state, b"\xef\xbb\xbfz\n"), [b"z".to_vec()]);
    }
}

/// A decoded stream drops the one mark at its start, and a second is text.
#[test]
fn a_decoded_stream_drops_one_byte_order_mark() {
    let utf16 = |bytes: fn(u16) -> [u8; 2]| "\u{feff}\u{feff}a\n".encode_utf16().flat_map(bytes);
    for (encoding, body) in [
        (
            StreamEncoding::Bom,
            "\u{feff}\u{feff}a\n".as_bytes().to_vec(),
        ),
        (StreamEncoding::Bom, utf16(u16::to_le_bytes).collect()),
        (StreamEncoding::Utf16Le, utf16(u16::to_le_bytes).collect()),
        (StreamEncoding::Utf16Be, utf16(u16::to_be_bytes).collect()),
    ] {
        let c = StreamConfig {
            encoding,
            ..conf(StreamSplit::Lf, MB)
        };
        for chunk in [1, 100] {
            let want = [rec("\u{feff}a".as_bytes())];
            assert_eq!(read_frames(&c, &body, 64, chunk), want, "{encoding:?}");
            #[cfg(feature = "tokio")]
            assert_eq!(on_tokio::read(&c, &body, chunk), want, "{encoding:?}");
        }
    }
}

/// The read sizes a seeded generator draws: 1 to 97 bytes.
fn random_cuts(body: &[u8], seed: u64) -> Vec<&[u8]> {
    let mut state = seed | 1;
    let mut pieces = Vec::new();
    let mut at = 0;
    while at < body.len() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let n = usize::try_from(state % 97).unwrap_or(0) + 1;
        let end = (at + n).min(body.len());
        pieces.push(&body[at..end]);
        at = end;
    }
    pieces
}

/// The events a scanner gives for the first `end` bytes of `[` then
/// `elements` joined by ` , ` then `]`, at a cap of `max`: each finished
/// element as a record or an oversize, then for an open array the unfinished
/// element's oversize, when past the cap, and a cut of the bytes no event
/// reported. The two lengths add up to the element's bytes before the end.
fn array_prefix_events(elements: &[String], end: usize, max: usize) -> Vec<Ev> {
    let array = format!("[{}]", elements.join(" , "));
    let bytes = array.as_bytes();
    let mut events = Vec::new();
    if end == 0 {
        return events;
    }
    let mut start = 1;
    let mut unfinished = None;
    for element in elements {
        let stop = start + element.len();
        // A number or literal ends at the byte after it.
        let scalar = element
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b't' | b'n'));
        if stop < end || (stop == end && !scalar) {
            events.push(if element.len() > max {
                over(element.len() as u64)
            } else {
                rec(&bytes[start..stop])
            });
        } else if start < end {
            unfinished = Some(end - start);
        }
        start = stop + 3;
    }
    if end == bytes.len() {
        return events;
    }
    let unreported = match unfinished {
        Some(seen) if seen > max => {
            events.push(over_cut(seen as u64));
            0
        }
        Some(seen) => seen,
        None => 0,
    };
    events.push(Ev::Cut(unreported as u64));
    events
}

/// Every way to cut `body` in two.
fn halves(body: &[u8]) -> impl Iterator<Item = [&[u8]; 2]> {
    (0..=body.len()).map(move |i| [&body[..i], &body[i..]])
}

/// Pieces of streams for every split: whole frames, oversize ones, junk and
/// frames that start and don't finish.
const PIECES: [&str; 20] = [
    "[",
    "]",
    ",",
    "1",
    "123456789",
    "\"ab\"",
    "{\"a\":\"0123456789\"}",
    "{\"a\":\"01234567890123",
    "[1,2,3]",
    "\x1e",
    "\n",
    "\r\n",
    "\0",
    "line of text\n",
    "a much longer line of text with no end",
    "5 <2>bb",
    "20 <1>aaaaaaaaaaaaaaaaaaaa",
    "20 <1>",
    "3 <",
    "x",
];

proptest! {
    /// Any pieces of a stream cut at any byte, over every split and a small
    /// cap, give the same events, lengths included, read whole or in any read
    /// sizes. Every frame is reported once: `drain` fails a cut that covers
    /// bytes an error reported or follows a frame still being skipped. Run
    /// `PROPTEST_CASES=1000000` for the long pass.
    #[test]
    fn each_frame_is_reported_once_at_any_read_size(
        pieces in prop::collection::vec(prop::sample::select(PIECES.to_vec()), 0..8),
        cut in any::<prop::sample::Index>(),
        max_bytes in prop::sample::select(vec![4_usize, 8, 16, 64]),
        keep_head in prop::sample::select(vec![0_usize, 1, 3, 100]),
        seed in any::<u64>(),
        split in prop::sample::select(SPLITS.to_vec()),
    ) {
        let all = pieces.concat().into_bytes();
        let bytes = &all[..cut.index(all.len() + 1)];
        let c = conf_head(split, max_bytes, keep_head);
        let tried = |read: &[&[u8]]| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan(&c, read)))
        };
        let whole = tried(&[bytes]);
        prop_assert!(whole.is_ok(), "whole {:?}", bytes);
        let whole: Vec<Ev> = whole.unwrap().events;
        let singles: Vec<&[u8]> = bytes.chunks(1).collect();
        let fives: Vec<&[u8]> = bytes.chunks(5).collect();
        for read in [singles, fives, random_cuts(bytes, seed)] {
            let got = tried(&read);
            prop_assert!(got.is_ok(), "read {:?}", read);
            let got: Vec<Ev> = got.unwrap().events;
            prop_assert_eq!(&got, &whole, "{:?}", read);
        }
    }

    /// Records the writer accepts, the stream then cut anywhere, read back as
    /// themselves.
    #[test]
    fn what_the_writer_frames_the_scanner_reads_back(
        lines in prop::collection::vec("[^\n]{0,12}", 0..6),
        values in prop::collection::vec("(-?[1-9][0-9]{0,3}|true|null|\"[a-z\\[\\]{}\\\\\"\n]{0,6}\"|\\[[0-9,]{0,5}\\]|\\{\\})", 0..5),
        keep in any::<bool>(),
        split in prop::sample::select(SPLITS.to_vec()),
    ) {
        let c = StreamConfig {
            carriage_returns: if keep { CarriageReturns::Keep } else { CarriageReturns::Strip },
            ..conf(split, MB)
        };
        let json = matches!(split, StreamSplit::JsonConcat | StreamSplit::JsonSeq | StreamSplit::JsonArray);
        let candidates: Vec<Vec<u8>> = if json {
            values.iter().map(|v| v.clone().into_bytes()).collect()
        } else if split == StreamSplit::OctetCounted {
            lines.iter().map(|l| format!("<{l}").into_bytes()).collect()
        } else {
            lines.iter().map(|l| l.clone().into_bytes()).collect()
        };
        let mut writer = Writer::new(&c);
        let mut body = Vec::new();
        let mut want = Vec::new();
        for r in &candidates {
            if writer.frame(r, &mut body).is_ok() {
                want.push(rec(r));
            }
        }
        writer.finish(&mut body);
        for inputs in halves(&body) {
            prop_assert_eq!(&scan(&c, &inputs).events, &want, "{:?}", inputs);
        }
        let singles: Vec<&[u8]> = body.chunks(1).collect();
        let got = scan(&c, &singles);
        prop_assert_eq!(&got.events, &want);
        prop_assert_eq!(got.consumed, body.len() as u64, "all consumed before the end of input");
        prop_assert!(!got.mid_frame);
    }

    /// Any bytes, read whole, a byte at a time, in threes or in random sizes,
    /// give the same frames and the same state before the end of input.
    #[test]
    fn any_bytes_frame_the_same_at_any_read_size(
        bytes in prop::collection::vec(prop::sample::select(b"<0123 a{}\"\\[],\n\r\0\x1e".to_vec()), 0..48),
        max_bytes in 1_usize..10,
        max_frame_bytes in 1_usize..30,
        keep in any::<bool>(),
        keep_head in 0_usize..12,
        seed in any::<u64>(),
        split in prop::sample::select(SPLITS.to_vec()),
    ) {
        let c = StreamConfig {
            carriage_returns: if keep { CarriageReturns::Keep } else { CarriageReturns::Strip },
            ..conf_cap_head(split, max_bytes, max_frame_bytes, keep_head)
        };
        let whole = scan(&c, &[&bytes]);
        let whole_events: Vec<Ev> = whole.events.clone();
        let singles: Vec<&[u8]> = bytes.chunks(1).collect();
        let threes: Vec<&[u8]> = bytes.chunks(3).collect();
        for pieces in [singles, threes, random_cuts(&bytes, seed)] {
            let got = scan(&c, &pieces);
            let events: Vec<Ev> = got.events.clone();
            prop_assert_eq!(&events, &whole_events, "{:?}", pieces);
            prop_assert_eq!(got.consumed, whole.consumed);
            prop_assert_eq!(got.mid_frame, whole.mid_frame);
        }
        prop_assert_eq!(whole.consumed_at_end, bytes.len() as u64);
    }

    /// Any bytes through a feed, cut anywhere, hold no more than the cap and
    /// a counted header, and give the records the scanner gives.
    #[test]
    fn a_feed_holds_no_more_than_its_cap(
        bytes in prop::collection::vec(prop::sample::select(b"<0123 a{}\"\\[]\n\r\0\x1e".to_vec()), 0..40),
        max_bytes in 1_usize..10,
        split in prop::sample::select(SPLITS.to_vec()),
    ) {
        let c = conf(split, max_bytes);
        let want: Vec<Ev> = scan(&c, &[&bytes]).events.into_iter().filter(|e| matches!(e, Ev::Rec(_))).collect();
        for pieces in [bytes.chunks(3).collect::<Vec<_>>(), bytes.chunks(1).collect()] {
            let mut feed = Feed::new(&c);
            let mut got = Vec::new();
            for piece in pieces {
                feed.push(piece, false, &mut |f: StreamFrame<Cow<'_, [u8]>>| if let StreamFrame::Record(r) = f { got.push(rec(&r)) });
                prop_assert!(feed.held() <= max_bytes + 22, "{}", feed.held());
            }
            feed.push(b"", true, &mut |f: StreamFrame<Cow<'_, [u8]>>| if let StreamFrame::Record(r) = f { got.push(rec(&r)) });
            prop_assert_eq!(&got, &want);
        }
    }

    /// A JSON array cut at every byte, at any cap, read whole, a byte at a
    /// time or in random sizes, gives the events `array_prefix_events` says,
    /// in order, lengths included.
    #[test]
    fn an_open_arrays_events_add_up_to_its_bytes(
        elements in prop::collection::vec(prop_oneof![
            "-?[1-9][0-9]{0,6}",
            Just("true".to_owned()),
            Just("null".to_owned()),
            "\"[a-z,\\[\\]{} ]{0,8}\"",
            "\\[[1-9](,[1-9]){0,3}\\]",
            "\\{\"[a-z]\":[1-9]\\}",
        ], 0..5),
        max_bytes in 1_usize..24,
        seed in any::<u64>(),
    ) {
        let array = format!("[{}]", elements.join(" , ")).into_bytes();
        let c = conf(StreamSplit::JsonArray, max_bytes);
        for end in 0..=array.len() {
            let bytes = &array[..end];
            let want = array_prefix_events(&elements, end, max_bytes);
            let singles: Vec<&[u8]> = bytes.chunks(1).collect();
            for read in [vec![bytes], singles, random_cuts(bytes, seed)] {
                let got = scan(&c, &read).events;
                prop_assert_eq!(&got, &want, "{:?}", read);
            }
        }
    }

    /// Any bytes past a 64-byte block, a byte order mark first or not,
    /// framed by a plan read whole, a byte at a time, in reads of 7, 64, 65
    /// and 4,096 bytes, cut at random or cut in two anywhere, give the records
    /// and errors the step machine gives, at caps either side of a block.
    #[test]
    fn a_plan_frames_any_bytes_as_the_step_machine_does(
        picks in prop::collection::vec(any::<prop::sample::Index>(), 0..300),
        mark in prop::sample::select(vec![&b""[..], b"\xef", b"\xef\xbb", b"\xef\xbb\xbf"]),
        max_bytes in prop::sample::select(vec![1_usize, 63, 64, 65, MB]),
        keep in any::<bool>(),
        seed in any::<u64>(),
        split in prop::sample::select(SPLITS.to_vec()),
    ) {
        // Mostly line bytes, so lines run past a block as often as not.
        let text = [&[b'a'; 40][..], b"<0123 9{}\"\\[],\n\r\0\x1e\xef\xbb\xbf"].concat();
        #[cfg(feature = "format-msgpack")]
        let alphabet: &[u8] = if split.binary() { &msgpack::BYTES } else { &text };
        #[cfg(not(feature = "format-msgpack"))]
        let alphabet: &[u8] = &text;
        let mut body = mark.to_vec();
        body.extend(picks.iter().map(|i| alphabet[i.index(alphabet.len())]));
        let c = StreamConfig {
            carriage_returns: if keep { CarriageReturns::Keep } else { CarriageReturns::Strip },
            ..conf(split, max_bytes)
        };
        for inputs in reads_of(&body, body.len()) {
            same_as_steps(&c, &inputs)?;
        }
        same_as_steps(&c, &random_cuts(&body, seed))?;
    }

    /// `each` gives the frames `next` gives, a step at a time, with the
    /// buffer drained between batches at any read size. A `MessagePack`
    /// stream is drawn from bytes that start every kind of value, and a cap
    /// of 64 or 1 MB lets most frames through as records.
    #[test]
    fn each_gives_what_next_gives(
        picks in prop::collection::vec(any::<prop::sample::Index>(), 0..48),
        max_bytes in prop_oneof![1_usize..10, Just(64), Just(MB)],
        seed in any::<u64>(),
        split in prop::sample::select(SPLITS.to_vec()),
    ) {
        let text = b"<0123 a{}\"\\[],\n\r\0\x1e";
        #[cfg(feature = "format-msgpack")]
        let alphabet: &[u8] = if split.binary() { &msgpack::BYTES } else { text };
        #[cfg(not(feature = "format-msgpack"))]
        let alphabet: &[u8] = text;
        let bytes: Vec<u8> = picks.iter().map(|i| alphabet[i.index(alphabet.len())]).collect();
        let c = conf(split, max_bytes);
        let want = scan(&c, &random_cuts(&bytes, seed)).events;
        let mut scanner = Scanner::new(&c);
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for piece in random_cuts(&bytes, seed) {
            buf.extend_from_slice(piece);
            let used = scanner.each(&buf, false, |f| got.push(ev(f.map(<[u8]>::to_vec))));
            buf.drain(..used);
        }
        let used = scanner.each(&buf, true, |f| got.push(ev(f.map(<[u8]>::to_vec))));
        prop_assert_eq!(used, buf.len());
        prop_assert_eq!(got, want);
    }
}

/// The array `["a", 1]` in `MessagePack`.
const RECORD: [u8; 4] = [0x92, 0xa1, 0x61, 0x01];

/// Each split of counted bytes under each encoding that changes them.
fn changed_by_decoding() -> Vec<StreamConfig> {
    let mut configs = Vec::new();
    for split in [
        StreamSplit::OctetCounted,
        #[cfg(feature = "format-msgpack")]
        StreamSplit::Msgpack,
    ] {
        for encoding in [
            StreamEncoding::Utf16Le,
            StreamEncoding::Utf16Be,
            StreamEncoding::Bom,
        ] {
            configs.push(StreamConfig {
                encoding,
                ..conf(split, MB)
            });
        }
    }
    configs
}

#[test]
fn a_reader_refuses_a_split_its_encoding_changes() {
    for c in changed_by_decoding() {
        let mut got = frames(&RECORD[..], &c);
        let e = got.next().unwrap().unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{c:?}");
        assert!(got.next().is_none(), "{c:?}");
    }
}

#[cfg(feature = "tokio")]
mod on_tokio {
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use ::tokio::io::{AsyncRead, ReadBuf};
    use bytes::Bytes;
    use futures_core::Stream;

    use super::*;

    /// Run a future to its end. Every reader and writer here is in memory, so
    /// none ever waits.
    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("an in-memory future waited"),
        }
    }

    /// An async reader that hands out its bytes `chunk` at a time.
    struct Chunks<'a> {
        bytes: &'a [u8],
        chunk: usize,
    }

    impl AsyncRead for Chunks<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let n = self.chunk.min(out.remaining()).min(self.bytes.len());
            out.put_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Poll::Ready(Ok(()))
        }
    }

    /// A stream of the items of an iterator.
    struct Items<I>(I);

    impl<I: Iterator + Unpin> Stream for Items<I> {
        type Item = I::Item;

        fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<I::Item>> {
            Poll::Ready(self.0.next())
        }
    }

    /// What `tokio::frames` reads from `bytes` read `chunk` bytes at a time.
    pub(super) fn read(c: &StreamConfig, bytes: &[u8], chunk: usize) -> Vec<Ev> {
        let mut stream = pin!(super::super::tokio::frames(Chunks { bytes, chunk }, c));
        let mut cx = Context::from_waker(Waker::noop());
        let mut got = Vec::new();
        loop {
            match stream.as_mut().poll_next(&mut cx) {
                Poll::Ready(Some(frame)) => {
                    got.push(ev(frame.unwrap().map(|b: Bytes| b.to_vec())));
                }
                Poll::Ready(None) => return got,
                Poll::Pending => panic!("an in-memory reader waited"),
            }
        }
    }

    /// A read of many tiny records is framed a part at a time, and one record
    /// longer than a part is still one record.
    #[test]
    fn a_decoder_frames_a_large_read_a_part_at_a_time() {
        use tokio_util::codec::Decoder;
        let long = "x".repeat(100_000);
        let body = ["1\n".repeat(MB / 2), long.clone(), "\n2\n".to_owned()].concat();
        let mut codec = super::super::tokio::StreamCodec::new(&conf(StreamSplit::Lf, MB));
        let mut buf = bytes::BytesMut::from(body.as_str());
        let mut records = 0;
        while let Some(frame) = codec.decode(&mut buf).unwrap() {
            records += 1;
            if records == 1 {
                assert!(codec.scanner().consumed() <= 16 * 1024);
            }
            if records == MB / 2 + 1 {
                assert_eq!(frame, StreamFrame::Record(Bytes::from(long.clone())));
            }
        }
        assert_eq!((records, buf.len()), (MB / 2 + 2, 0));
    }

    #[test]
    fn a_tokio_reader_refuses_a_split_its_encoding_changes() {
        use tokio_util::codec::Decoder;
        for c in changed_by_decoding() {
            let mut stream = pin!(super::super::tokio::frames(&RECORD[..], &c));
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(Some(Err(e))) = stream.as_mut().poll_next(&mut cx) else {
                panic!("{c:?} gave no error");
            };
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{c:?}");
            let mut codec = super::super::tokio::StreamCodec::new(&c);
            let mut buf = bytes::BytesMut::from(&RECORD[..]);
            for _ in 0..2 {
                let e = codec.decode(&mut buf).unwrap_err();
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{c:?}");
            }
        }
    }

    /// UTF-16 that decodes to several parts in one read gives each record in
    /// turn, with no more input to prompt it.
    #[test]
    fn a_decoder_frames_a_large_utf16_read() {
        use tokio_util::codec::Decoder;
        let body: Vec<u8> = (0..20_000)
            .flat_map(|i| format!("{i}\n").encode_utf16().collect::<Vec<_>>())
            .flat_map(u16::to_le_bytes)
            .collect();
        let c = StreamConfig {
            encoding: StreamEncoding::Utf16Le,
            ..conf(StreamSplit::Lf, MB)
        };
        let mut codec = super::super::tokio::StreamCodec::new(&c);
        let mut buf = bytes::BytesMut::from(body.as_slice());
        for i in 0..20_000 {
            let want = StreamFrame::Record(Bytes::from(i.to_string()));
            assert_eq!(codec.decode(&mut buf).unwrap(), Some(want));
        }
        assert_eq!(codec.decode_eof(&mut buf).unwrap(), None);
    }

    #[test]
    fn a_tokio_stream_reads_and_writes_what_the_sync_helpers_do() {
        for &split in SPLITS {
            let body = &written_records(split);
            for max in [MB, 40] {
                let c = conf(split, MB);
                let mut sync = Vec::new();
                write_frames(&mut sync, &c, body).unwrap();
                let mut written = Vec::new();
                ready(super::super::tokio::write_frames(
                    &mut written,
                    &c,
                    Items(body.iter()),
                ))
                .unwrap();
                assert_eq!(written, sync, "{split:?}");
                let capped = conf(split, max);
                let want: Vec<Ev> = scan(&capped, &[&sync]).events;
                for chunk in [1, 7, 4096, sync.len()] {
                    let got: Vec<Ev> = read(&capped, &sync, chunk);
                    assert_eq!(
                        got, want,
                        "{split:?} capped at {max}, read {chunk} at a time"
                    );
                }
            }
        }
        let refused = ready(super::super::tokio::write_frames(
            Vec::new(),
            &conf(StreamSplit::Lf, MB),
            Items([&b"a"[..], b"b\nc"].into_iter()),
        ))
        .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(write_error_class(&refused), ErrorClass::Refused);
    }

    /// A `MessagePack` stream with oversize values, a malformed marker and the
    /// end of input inside a value reads through tokio as the scanner reads it.
    #[cfg(feature = "format-msgpack")]
    #[test]
    fn a_tokio_stream_reads_msgpack_as_the_scanner_does() {
        let entries: Vec<Vec<u8>> = (0..60_u8)
            .map(|n| {
                let head = [
                    0x92, 0xd7, 0, 0, 0, 0, 0, 0, 0, 0, n, 0x81, 0xa1, b'k', 0xd9, n,
                ];
                [&head[..], &vec![b'v'; usize::from(n)]].concat()
            })
            .collect();
        let mut cut = entries.concat();
        cut.extend([0x92, 0x01]);
        let mut bad = entries[..5].concat();
        bad.push(0xc1);
        bad.extend(entries.concat());
        for body in [cut, bad] {
            for max in [MB, 40] {
                let c = conf(StreamSplit::Msgpack, max);
                let want: Vec<Ev> = scan(&c, &[&body]).events;
                for chunk in [1, 7, 4096, body.len()] {
                    assert_eq!(
                        read(&c, &body, chunk),
                        want,
                        "capped at {max}, read {chunk} at a time"
                    );
                }
            }
        }
    }

    #[test]
    fn a_tokio_stream_decodes_utf16_as_the_sync_reader_does() {
        for (path, bytes, encodings, _) in utf16_samples() {
            for encoding in encodings {
                let c = StreamConfig {
                    encoding,
                    ..conf(StreamSplit::Lf, MB)
                };
                let want = read_frames(&c, &bytes, 8192, 8192);
                for chunk in [1, 7, 4096] {
                    assert_eq!(
                        read(&c, &bytes, chunk),
                        want,
                        "{path} as {encoding:?}, {chunk} at a time"
                    );
                }
            }
        }
    }

    /// PowerShell's UTF-8 output, with its mark and with it cut off, read as
    /// `Bom`: the codec drops its decoder once the stream settles on UTF-8,
    /// and reads what the sync reader reads at any read size.
    #[test]
    fn a_tokio_stream_reads_a_utf8_bom_stream_as_the_sync_reader_does() {
        let mut read_n = 0;
        for (image, bytes) in
            crate::sub::framing::shared_tests::windows_text::lab("ps_utf8_bom.txt")
        {
            let bare = bytes
                .strip_prefix(crate::sub::core::UTF8_BOM)
                .unwrap_or(&bytes);
            for body in [&bytes[..], bare] {
                read_n += 1;
                let c = StreamConfig {
                    encoding: StreamEncoding::Bom,
                    ..conf(StreamSplit::Lf, MB)
                };
                let want = read_frames(&c, body, 8192, 8192);
                for chunk in [1, 2, 7, 4096] {
                    assert_eq!(read(&c, body, chunk), want, "{image}, {chunk} at a time");
                }
            }
        }
        assert!(read_n > 0, "windows-lab holds no PowerShell samples");
    }

    /// Real files that open with a byte order mark, and junk, oversize and
    /// cut frames, read through the codec at any read size.
    #[test]
    fn a_tokio_stream_gives_every_frame_kind_the_scanner_does() {
        let csv = crate::sub::framing::shared_tests::corpus::file_bytes(
            "jc",
            "tests/fixtures/generic/csv-utf-8-bom.csv",
        );
        let junk = [&b"{\"a\":1}"[..], &[b'x'; 300], b"{\"b\":2}{\"c\":"].concat();
        for (c, body) in [
            (conf(StreamSplit::Lf, MB), csv.clone()),
            (conf(StreamSplit::Lf, 8), csv),
            (conf(StreamSplit::JsonConcat, MB), junk),
            (
                conf(StreamSplit::JsonArray, 4),
                b"[\"abcdef\",1,[2]".to_vec(),
            ),
            (
                conf(StreamSplit::OctetCounted, 8),
                b"20 <1>aaaaaaaaaaaaaaaaa5 <2>bb9 <1>a".to_vec(),
            ),
        ] {
            let want: Vec<Ev> = scan(&c, &[&body]).events;
            for chunk in [1, 3, 64, body.len()] {
                let got: Vec<Ev> = read(&c, &body, chunk);
                assert_eq!(got, want, "{:?} read {chunk} at a time", c.split);
            }
        }
    }
}

/// A reader that fails again and again gives each failure as an item. The
/// second in a row ends the stream, with the record the data left cut at the
/// end read as the end of input, unless the failure is one of waiting.
#[test]
fn a_reader_that_keeps_failing_ends_the_stream_unless_it_only_waits() {
    use std::io::ErrorKind::{ConnectionReset, TimedOut, WouldBlock};

    struct Steps(std::collections::VecDeque<Result<&'static [u8], std::io::ErrorKind>>);
    impl std::io::Read for Steps {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            unreachable!("frames reads through fill_buf")
        }
    }
    impl BufRead for Steps {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            match self.0.front() {
                Some(&Ok(bytes)) => Ok(bytes),
                Some(_) => Err(self.0.pop_front().unwrap().unwrap_err().into()),
                None => Ok(&[]),
            }
        }
        fn consume(&mut self, _: usize) {
            self.0.pop_front();
        }
    }
    let read = |kind| {
        let steps = [
            Ok(&b"a\nb"[..]),
            Err(kind),
            Err(kind),
            Err(kind),
            Ok(b"c\n"),
        ];
        frames(Steps(steps.into()), &StreamConfig::default())
            .map(|item| match item {
                Ok(StreamFrame::Record(bytes)) => String::from_utf8(bytes).unwrap(),
                Ok(other) => format!("{other:?}"),
                Err(e) => format!("{:?}", e.kind()),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(read(ConnectionReset), ["a", "ConnectionReset", "b"]);
    for kind in [WouldBlock, TimedOut] {
        let failed = format!("{kind:?}");
        let failed = failed.as_str();
        assert_eq!(read(kind), ["a", failed, failed, failed, "bc"]);
    }
}

/// The `MessagePack` split: no byte frames a value, so it ends where its
/// markers and lengths say, and what can't be framed ends the stream.
#[cfg(feature = "format-msgpack")]
mod msgpack {
    use super::*;
    use crate::sub::json::json::MAX_DEPTH;

    const PACK: StreamSplit = StreamSplit::Msgpack;

    /// A Forward entry, `[EventTime, {"log": text}]`, of `text` under 32 bytes.
    fn entry(text: &str) -> Vec<u8> {
        let mut bytes = vec![
            0x92, 0xd7, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0x81, 0xa3, b'l', b'o', b'g',
        ];
        bytes.push(0xa0 | u8::try_from(text.len()).unwrap());
        bytes.extend_from_slice(text.as_bytes());
        bytes
    }

    /// `depth` one-item arrays around nil.
    fn nested(depth: usize) -> Vec<u8> {
        let mut bytes = vec![0x91; depth];
        bytes.push(0xc0);
        bytes
    }

    /// The split under a depth limit and a value budget.
    fn conf_limits(max_depth: usize, max_values: usize) -> StreamConfig {
        StreamConfig {
            max_depth,
            max_values,
            ..conf(PACK, MB)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one table, a case a frame")]
    fn a_msgpack_scanner_reports_each_frame_as_its_spec_says() {
        let (a, b, nil) = (entry("a"), entry("bb"), vec![0xc0]);
        assert_eq!((a.len(), b.len()), (18, 19));
        let empties = [
            0x90, 0x80, 0xa0, 0xc4, 0x00, 0xd9, 0x00, 0xc7, 0x00, 0x05, 0xc0,
        ];
        let bom_like = [&[0xef, 0xbb, 0xbf][..], &[0; 26]].concat();
        let cases: Vec<(&str, StreamConfig, Vec<u8>, Vec<Ev>)> = vec![
            (
                "values back to back",
                conf(PACK, MB),
                [a.clone(), b.clone(), nil.clone()].concat(),
                vec![rec(&a), rec(&b), rec(&nil)],
            ),
            (
                "empty containers, strings, binaries and extensions are values",
                conf(PACK, MB),
                empties.to_vec(),
                vec![
                    rec(&[0x90]),
                    rec(&[0x80]),
                    rec(&[0xa0]),
                    rec(&[0xc4, 0]),
                    rec(&[0xd9, 0]),
                    rec(&[0xc7, 0, 5]),
                    rec(&[0xc0]),
                ],
            ),
            (
                "the bytes of a UTF-8 mark are values, not a mark",
                conf(PACK, MB),
                bom_like.clone(),
                vec![rec(&[0xef]), rec(&bom_like[1..])],
            ),
            (
                "the end of input inside a value is a cut with its bytes",
                conf(PACK, MB),
                a[..7].to_vec(),
                vec![Ev::Cut(7)],
            ),
            (
                "the end of input after a whole value and inside the next",
                conf(PACK, MB),
                [a.clone(), b[..3].to_vec()].concat(),
                vec![rec(&a), Ev::Cut(3)],
            ),
            (
                "the reserved marker drops it and the rest of the stream",
                conf(PACK, MB),
                [a.clone(), vec![0x92, 0x01, 0xc1], b.clone()].concat(),
                vec![rec(&a), Ev::Bad(20)],
            ),
            (
                "the reserved marker first",
                conf(PACK, MB),
                [vec![0xc1], a.clone()].concat(),
                vec![Ev::Bad(0)],
            ),
            (
                "64 containers deep is framed",
                conf(PACK, MB),
                [nested(64), a.clone()].concat(),
                vec![rec(&nested(64)), rec(&a)],
            ),
            (
                "65 containers deep is malformed and drops the rest of the stream",
                conf(PACK, MB),
                [a.clone(), nested(65), a.clone()].concat(),
                vec![rec(&a), Ev::Bad(18 + 64)],
            ),
            (
                "a depth limit of 3 frames 3 containers deep",
                conf_limits(3, usize::MAX),
                [nested(3), a.clone()].concat(),
                vec![rec(&nested(3)), rec(&a)],
            ),
            (
                "a depth limit of 3 drops the rest of the stream at the 4th container",
                conf_limits(3, usize::MAX),
                [a.clone(), nested(4), a.clone()].concat(),
                vec![rec(&a), Ev::Bad(18 + 3)],
            ),
            (
                "a depth limit past 64 frames what the default drops",
                conf_limits(200, usize::MAX),
                [nested(200), a.clone()].concat(),
                vec![rec(&nested(200)), rec(&a)],
            ),
            (
                "a depth limit of 200 drops the rest of the stream at the 201st container",
                conf_limits(200, usize::MAX),
                [a.clone(), nested(201), a.clone()].concat(),
                vec![rec(&a), Ev::Bad(18 + 200)],
            ),
            (
                "a budget of 5 values frames a Forward entry, which holds 5",
                conf_limits(MAX_DEPTH, 5),
                [a.clone(), b.clone(), nil.clone()].concat(),
                vec![rec(&a), rec(&b), rec(&nil)],
            ),
            (
                "a budget of 4 drops the rest of the stream at the entry's map",
                conf_limits(MAX_DEPTH, 4),
                [nil.clone(), a.clone(), b.clone()].concat(),
                vec![rec(&nil), Ev::Bad(12)],
            ),
            (
                "a header that declares more than the budget is malformed before its items arrive",
                conf_limits(MAX_DEPTH, 1_000),
                vec![0xdd, 0xff, 0xff, 0xff, 0xff],
                vec![Ev::Bad(0)],
            ),
            (
                "a value over the cap that is past the budget is malformed, not oversize",
                StreamConfig {
                    max_values: 3,
                    ..conf(PACK, 8)
                },
                [nil.clone(), a.clone(), nil.clone()].concat(),
                vec![rec(&nil), Ev::Bad(1 + 11)],
            ),
            (
                "a value over the cap that holds its budget is oversize",
                StreamConfig {
                    max_values: 5,
                    ..conf(PACK, 8)
                },
                [a.clone(), nil.clone()].concat(),
                vec![over(18), rec(&nil)],
            ),
            (
                "a value over the cap is reported at its end with its whole length",
                conf(PACK, 8),
                [b.clone(), nil.clone(), a.clone(), nil.clone()].concat(),
                vec![over(19), rec(&nil), over(18), rec(&nil)],
            ),
            (
                "the end of input inside a value over the cap",
                conf(PACK, 8),
                a[..12].to_vec(),
                vec![over_cut(12)],
            ),
            (
                "the end of input inside a marker the skip had read up to",
                conf(PACK, 2),
                vec![0x93, 0x01, 0x01, 0xcd, 0x01],
                vec![over_cut(5)],
            ),
            (
                "the end of input inside a numeric header that crosses the cap",
                conf(PACK, 1),
                vec![0xcd, 0x00],
                vec![over_cut(2)],
            ),
            (
                "the end of input inside a length header that crosses the cap",
                conf(PACK, 1),
                vec![0xda, 0x00],
                vec![over_cut(2)],
            ),
            (
                "the end of input inside an extension header that crosses the cap",
                conf(PACK, 1),
                vec![0xc7, 0x05],
                vec![over_cut(2)],
            ),
            (
                "the end of input inside a header after items under the cap",
                conf(PACK, 2),
                vec![0x92, 0xcd, 0x01],
                vec![over_cut(3)],
            ),
            (
                "the end of input inside a header that fits the cap is a cut",
                conf(PACK, 2),
                vec![0xcd, 0x00],
                vec![Ev::Cut(2)],
            ),
            (
                "the head of a header cut over the cap",
                conf_head(PACK, 1, 4),
                vec![0xcd, 0x00],
                vec![over_head(2, true, &[0xcd])],
            ),
            (
                "a count of 2^32 - 1 items counts down and holds nothing",
                conf(PACK, 16),
                [vec![0xdd, 0xff, 0xff, 0xff, 0xff], vec![0xc0; 20]].concat(),
                vec![over_cut(25)],
            ),
            (
                "a 4 GiB string counts down and holds nothing",
                conf(PACK, 16),
                [vec![0xdb, 0xff, 0xff, 0xff, 0xff], vec![b'x'; 20]].concat(),
                vec![over_cut(25)],
            ),
            (
                "the reserved marker in a value over the cap is malformed, not oversize",
                conf(PACK, 8),
                [vec![0x9f, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xc1], a.clone()].concat(),
                vec![Ev::Bad(10)],
            ),
            (
                "the head of a value over the cap",
                conf_head(PACK, 8, 4),
                a.clone(),
                vec![over_head(18, false, &a[..4])],
            ),
        ];
        for (name, c, bytes, want) in cases {
            for (how, pieces) in [
                ("whole", vec![&bytes[..]]),
                ("a byte at a time", bytes.chunks(1).collect()),
                ("in threes", bytes.chunks(3).collect()),
            ] {
                let got = scan(&c, &pieces);
                assert_eq!(got.events, want, "{name}, {how}");
                assert_eq!(got.consumed_at_end, bytes.len() as u64, "{name}, {how}");
            }
        }
    }

    /// A malformed value after whole ones is reported at its offset in the
    /// stream, which counts the bytes of those values: the first records of
    /// Fluent Bit's stream, then the reserved marker.
    #[test]
    fn a_plan_reports_a_malformed_offset_past_the_values_before_it() {
        use crate::sub::framing::frame::{FrameState, FramingConfig, FramingPlan};
        use crate::sub::framing::shared_tests::corpus;
        use crate::sub::parser::parse::FrameError;
        let fluent =
            corpus::file_bytes("fluent-bit-msgpack", "tests/internal/data/mp/apache_10k.mp");
        let (values, _) = rmpv_reads(&fluent[..4096]);
        assert!(
            values.len() > 4,
            "4 KiB of Fluent Bit holds {} records",
            values.len()
        );
        let plan = FramingPlan::new(FramingConfig::Stream(conf(PACK, MB))).unwrap();
        let now = std::time::Instant::now();
        let bad = [values[1], values[2], values[3], &[0xc1]].concat();
        let offset: usize = values[..4].iter().map(|v| v.len()).sum();
        for each in [false, true] {
            let mut state = FrameState::default();
            let mut got: Vec<Vec<u8>> = Vec::new();
            let mut frame = |input: &[u8], got: &mut Vec<Vec<u8>>| {
                if each {
                    plan.frame_each(input, &mut state, now, |f| got.push(f.bytes.to_vec()))
                } else {
                    let mut out = Vec::new();
                    let result = plan.frame(input, &mut state, now, &mut out);
                    got.extend(out.iter().map(|f| f.bytes.to_vec()));
                    result
                }
            };
            frame(values[0], &mut got).unwrap();
            let failed = frame(&bad, &mut got);
            assert!(
                matches!(failed, Err(FrameError::Malformed { offset: at, .. }) if at == offset),
                "each {each}: {failed:?}, want offset {offset}"
            );
            assert_eq!(got, values[..4], "each {each}");
        }
    }

    #[test]
    fn a_msgpack_scanner_says_what_it_holds_and_discards() {
        let a = entry("a");
        let mut scanner = Scanner::new(&conf(PACK, 8));
        assert_eq!(scanner.next(&a[..2], false), ScanStep::Need);
        assert_eq!(scanner.partial_len(), 2);
        assert!(!scanner.discarding());
        // Past the cap the scanner drops what it has read.
        assert_eq!(
            scanner.next(&a[..13], false),
            ScanStep::Skip { consume: 13 }
        );
        assert!(scanner.discarding());
        assert_eq!(scanner.consumed(), 13);
        assert_eq!(
            scanner.next(&a[13..16], false),
            ScanStep::Skip { consume: 3 }
        );
        let step = scanner.next(&a[16..], false);
        assert!(
            matches!(step, ScanStep::Oversize { len: 18, .. }),
            "{step:?}"
        );
        assert!(!scanner.discarding());
        assert_eq!(scanner.consumed(), 18);
        // A marker the buffer cuts waits at its front.
        let mut scanner = Scanner::new(&conf(PACK, 2));
        let held = [0x93, 0x01, 0x01, 0xcd, 0x01];
        assert_eq!(scanner.next(&held, false), ScanStep::Skip { consume: 3 });
        assert_eq!(scanner.next(&held[3..], false), ScanStep::Need);
        assert_eq!(scanner.partial_len(), 2);
        assert!(scanner.discarding());
    }

    #[test]
    fn a_msgpack_writer_frames_one_value_as_it_is_and_refuses_the_rest() {
        let (a, nil) = (entry("a"), [0xc0]);
        let mut writer = Writer::new(&conf(PACK, MB));
        let mut out = Vec::new();
        writer.frame(&a, &mut out).unwrap();
        writer.frame(&nil, &mut out).unwrap();
        writer.finish(&mut out);
        assert_eq!(out, [a.clone(), nil.to_vec()].concat());
        for (c, record, want) in [
            (conf(PACK, MB), &b""[..], WriteError::Empty),
            (conf(PACK, MB), &[0xc0, 0xc0], WriteError::NotOneValue),
            (conf(PACK, MB), &a[..5], WriteError::NotOneValue),
            (conf(PACK, MB), &[0xc1], WriteError::NotOneValue),
            (
                conf(PACK, 4),
                &a[..],
                WriteError::TooLong { len: 18, max: 4 },
            ),
        ] {
            let mut out = b"kept".to_vec();
            assert_eq!(
                Writer::new(&c).frame(record, &mut out),
                Err(want),
                "{record:?}"
            );
            assert_eq!(out, b"kept");
        }
        assert_eq!(
            Writer::new(&conf(PACK, MB)).frame(&nested(65), &mut Vec::new()),
            Err(WriteError::NotOneValue)
        );
        // The writer rejects what a scanner with the same limits would drop,
        // and a rejected record leaves the budget whole for the next.
        let mut budget = Writer::new(&conf_limits(MAX_DEPTH, 5));
        // The 6 values, the 3rd past the budget, after 2 of them spent it.
        let six = [0x92, 0x93, 1, 2, 3, 4];
        for (record, ok) in [(&a[..], true), (&six, false), (&a[..], true), (&six, false)] {
            assert_eq!(budget.frame(record, &mut Vec::new()).is_ok(), ok);
        }
        for (c, record, ok) in [
            (conf_limits(3, usize::MAX), nested(3), true),
            (conf_limits(3, usize::MAX), nested(4), false),
            (conf_limits(200, usize::MAX), nested(200), true),
            (conf_limits(MAX_DEPTH, 5), a.clone(), true),
            (conf_limits(MAX_DEPTH, 4), a.clone(), false),
        ] {
            let got = Writer::new(&c).frame(&record, &mut Vec::new());
            assert_eq!(got.is_ok(), ok, "{} bytes under {c:?}", record.len());
        }
    }

    /// Bytes that start every kind of value, and the reserved marker.
    pub(super) const BYTES: [u8; 27] = [
        0x00, 0x01, 0x7f, 0x80, 0x81, 0x90, 0x91, 0x92, 0xa0, 0xa1, 0xa3, 0xc0, 0xc1, 0xc4, 0xc5,
        0xc7, 0xca, 0xcc, 0xcd, 0xd4, 0xd7, 0xd9, 0xdb, 0xdc, 0xde, 0xe0, 0xff,
    ];

    /// [`BYTES`] without the reserved marker, which rmpv reads as nil.
    fn plain() -> Vec<u8> {
        BYTES.iter().copied().filter(|&b| b != 0xc1).collect()
    }

    /// What rmpv reads from the front of `bytes`: each value's bytes, and how
    /// many bytes it couldn't finish.
    fn rmpv_reads(bytes: &[u8]) -> (Vec<&[u8]>, usize) {
        let mut values = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let before = rest;
            if rmpv::decode::read_value_ref(&mut rest).is_err() {
                return (values, before.len());
            }
            values.push(&before[..before.len() - rest.len()]);
        }
        (values, 0)
    }

    proptest! {
        /// Any bytes frame the same at any read size: the cap, the head kept
        /// and the end of input included.
        #[test]
        fn msgpack_frames_the_same_at_any_read_size(
            bytes in prop::collection::vec(prop::sample::select(BYTES.to_vec()), 0..64),
            max_bytes in 1_usize..24,
            keep_head in 0_usize..12,
            seed in any::<u64>(),
        ) {
            let c = conf_head(PACK, max_bytes, keep_head);
            let whole = scan(&c, &[&bytes]);
            let singles: Vec<&[u8]> = bytes.chunks(1).collect();
            let threes: Vec<&[u8]> = bytes.chunks(3).collect();
            for pieces in [singles, threes, random_cuts(&bytes, seed)] {
                let got = scan(&c, &pieces);
                prop_assert_eq!(&got.events, &whole.events, "{:?}", pieces);
                prop_assert_eq!(got.consumed, whole.consumed);
                prop_assert_eq!(got.mid_frame, whole.mid_frame);
            }
            prop_assert_eq!(whole.consumed_at_end, bytes.len() as u64);
        }

        /// Limits no value in the stream reaches change nothing: the events are
        /// the default scan's, at any read size.
        #[test]
        fn msgpack_limits_that_cannot_bite_frame_as_the_default_does(
            bytes in prop::collection::vec(prop::sample::select(BYTES.to_vec()), 0..64),
            max_bytes in 1_usize..24,
            keep_head in 0_usize..12,
            seed in any::<u64>(),
        ) {
            let plain = conf_head(PACK, max_bytes, keep_head);
            let wide = StreamConfig {
                max_depth: 1_000,
                max_values: 1_000_000,
                ..plain
            };
            let want = scan(&plain, &[&bytes]);
            let singles: Vec<&[u8]> = bytes.chunks(1).collect();
            for pieces in [vec![&bytes[..]], singles, random_cuts(&bytes, seed)] {
                let got = scan(&wide, &pieces);
                prop_assert_eq!(&got.events, &want.events, "{:?}", pieces);
                prop_assert_eq!(got.consumed, want.consumed);
                prop_assert_eq!(got.mid_frame, want.mid_frame);
            }
        }

        /// Values end where rmpv's reader ends them, and a tail rmpv can't
        /// finish is a cut of its bytes.
        #[test]
        fn msgpack_values_end_where_rmpv_reads_them_to_end(
            bytes in prop::collection::vec(prop::sample::select(plain()), 0..48),
            seed in any::<u64>(),
        ) {
            let (values, tail) = rmpv_reads(&bytes);
            let mut want: Vec<Ev> = values.iter().map(|v| rec(v)).collect();
            if tail > 0 {
                want.push(Ev::Cut(tail as u64));
            }
            let c = conf(PACK, MB);
            prop_assert_eq!(&scan(&c, &[&bytes]).events, &want);
            prop_assert_eq!(&scan(&c, &random_cuts(&bytes, seed)).events, &want);
        }

        /// The writer takes each value rmpv reads, and the scanner reads the
        /// stream back whole when it is cut anywhere.
        #[test]
        fn what_the_msgpack_writer_frames_the_scanner_reads_back(
            bytes in prop::collection::vec(prop::sample::select(plain()), 0..48),
        ) {
            let c = conf(PACK, MB);
            let (values, _) = rmpv_reads(&bytes);
            let mut writer = Writer::new(&c);
            let mut body = Vec::new();
            for value in &values {
                prop_assert!(writer.frame(value, &mut body).is_ok(), "{:?}", value);
            }
            let want: Vec<Ev> = values.iter().map(|v| rec(v)).collect();
            for inputs in halves(&body) {
                prop_assert_eq!(&scan(&c, &inputs).events, &want, "{:?}", inputs);
            }
        }
    }
}

#[test]
fn a_count_past_the_input_stops_the_run_under_the_widest_cap() {
    // 4294967295 is usize::MAX on a 32-bit target, where its end overflows.
    for buf in [&b"4294967295 <x"[..], b"9999999999999999999 <x"] {
        let mut records = 0;
        let (at, _) = split::counted(buf, false, usize::MAX, u64::MAX, |_| records += 1);
        assert_eq!((at, records), (0, 0), "{}", String::from_utf8_lossy(buf));
    }
}

/// The lines of `buf` a byte-at-a-time loop ends at `delimiter`, and where it
/// stops: a line over `max` stops the run at its start.
fn lines_by_hand(buf: &[u8], delimiter: u8, strip: bool, max: usize) -> (Vec<&[u8]>, split::Stop) {
    let mut records = Vec::new();
    let mut start = 0;
    for end in (0..buf.len()).filter(|&at| buf[at] == delimiter) {
        let line = &buf[start..end];
        if line.len() > max {
            return (records, (start, 0));
        }
        start = end + 1;
        let kept = if strip {
            line.len() - line.iter().rev().take_while(|&&b| b == b'\r').count()
        } else {
            line.len()
        };
        if kept > 0 {
            records.push(&line[..kept]);
        }
    }
    (records, (start, buf.len() - start))
}

/// `split::delimited` over `buf`, with the lines it gives.
fn lines_split(buf: &[u8], delimiter: u8, strip: bool, max: usize) -> (Vec<&[u8]>, split::Stop) {
    let mut records = Vec::new();
    let stop = split::delimited(buf, delimiter, strip, max, |line| records.push(line));
    (records, stop)
}

/// Line lengths at the edges of a 64-byte block, of the first line a long run
/// takes, and of the 256-byte step it reads.
const EDGE_LENS: [usize; 18] = [
    0, 1, 2, 63, 64, 65, 127, 128, 255, 256, 257, 300, 511, 512, 513, 700, 1500, 2100,
];

#[test]
fn the_delimiter_split_ends_long_and_short_lines_as_a_byte_loop_does() {
    let line = |len: usize, end: &[u8]| [&"x".repeat(len).into_bytes()[..], end].concat();
    for delimiter in [b'\n', 0] {
        let ends: [&[u8]; 4] = [
            &[delimiter],
            &[b'\r', delimiter],
            &[delimiter, delimiter],
            &[b'\r', b'\r', delimiter],
        ];
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        for len in EDGE_LENS {
            for end in ends {
                bodies.push(line(len, end));
                // A long line, then short ones, then another long one.
                bodies.push([line(len, end), line(5, end), line(0, end), line(len, end)].concat());
            }
        }
        // A long line, a run of short lines that hands the rest to masks, and long lines again.
        for shorts in 1..8 {
            let mut body = line(300, ends[1]);
            for n in 0..shorts {
                body.extend(line(n * 40, ends[0]));
            }
            body.extend(line(900, ends[1]));
            body.extend(line(700, ends[0]));
            bodies.push(body);
        }
        // Delimiters at the edges of the 256-byte step and of the blocks inside it.
        for at in [255, 256, 287, 288, 319, 320, 511, 512, 1023, 1024] {
            let mut body = vec![b'y'; 1100];
            body[at] = delimiter;
            bodies.push(body.clone());
            body[1099] = delimiter;
            bodies.push(body);
        }
        // Every long body, cut at offsets 37 bytes apart in its first 600.
        let cuts: Vec<Vec<u8>> = bodies
            .iter()
            .filter(|b| b.len() > 256)
            .flat_map(|b| (0..600.min(b.len())).step_by(37).map(|n| b[..n].to_vec()))
            .collect();
        bodies.extend(cuts);
        for body in &bodies {
            for strip in [true, false] {
                for max in [1, 64, 255, 256, 300, 700, 1 << 20] {
                    assert_eq!(
                        lines_split(body, delimiter, strip, max),
                        lines_by_hand(body, delimiter, strip, max),
                        "{} bytes, delimiter {delimiter}, strip {strip}, cap {max}",
                        body.len()
                    );
                }
            }
        }
    }
}
