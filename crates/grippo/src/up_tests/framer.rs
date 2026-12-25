// Project:   grippo
// File:      crates/grippo/src/up_tests/framer.rs
// Purpose:   Spec cases and split properties for the stream, container and JSON pointer framers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fmt::Write as _;
use std::sync::Arc;

use proptest::prelude::*;

use std::borrow::Cow;
use std::time::{Duration, Instant};

use crate::Tier;
use crate::framing::{
    CarriageReturns, ContainerConfig, ContainerFormat, FrameError, FrameState, FramingConfig,
    FramingPlan, JsonPointer, JsonPointerConfig, MultiLineConfig, PointerError, StreamConfig,
    StreamEncoding, StreamFrame, StreamSplit, frames,
};
use crate::parse::{FieldSink, ParseConfig, ParseError, ParsePlan, Parsed, Parser, Parsers};
use crate::strmatch::Signature;

/// What a run of inputs gave: each record, then each input's error.
#[derive(Debug, PartialEq, Eq)]
struct Got {
    records: Vec<Vec<u8>>,
    errors: Vec<String>,
}

fn kind(e: &FrameError) -> String {
    match e {
        FrameError::TooLong { len, .. } => format!("too long {len}"),
        FrameError::Malformed { .. } => "malformed".to_owned(),
        other => format!("{other}"),
    }
}

/// `c` built into the plan that frames with it.
fn framer(c: &FramingConfig) -> FramingPlan {
    FramingPlan::new(c.clone()).unwrap()
}

/// Feed `inputs` in order, all at one time, then end the stream.
fn run(c: &FramingConfig, inputs: &[&[u8]]) -> Got {
    through(&framer(c), &mut FrameState::default(), inputs)
}

/// [`run`] on a state that may have framed a stream before.
fn through(c: &FramingPlan, state: &mut FrameState, inputs: &[&[u8]]) -> Got {
    let now = Instant::now();
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    for input in inputs {
        if let Err(e) = c.frame(input, state, now, &mut out) {
            errors.push(kind(&e));
        }
    }
    let mut held = Vec::new();
    if let Err(e) = c.finish(state, &mut held) {
        errors.push(kind(&e));
    }
    let records = out.iter().chain(&held).map(|f| f.bytes.to_vec()).collect();
    Got { records, errors }
}

fn conf(split: StreamSplit, max_bytes: usize) -> StreamConfig {
    StreamConfig {
        split,
        max_bytes,
        ..StreamConfig::default()
    }
}

fn conf_keep(split: StreamSplit, max_bytes: usize) -> StreamConfig {
    let mut value = conf(split, max_bytes);
    value.carriage_returns = CarriageReturns::Keep;
    value
}

fn conf_cap(split: StreamSplit, max_bytes: usize, max_frame_bytes: usize) -> StreamConfig {
    {
        let mut value = conf(split, max_bytes);
        value.max_frame_bytes = max_frame_bytes;
        value
    }
}

fn stream(split: StreamSplit, max_bytes: usize) -> FramingConfig {
    FramingConfig::Stream(conf(split, max_bytes))
}

fn container(format: ContainerFormat, max_bytes: usize) -> FramingConfig {
    FramingConfig::Container(ContainerConfig {
        format,
        max_bytes,
        ..ContainerConfig::default()
    })
}

fn pointer(text: &str) -> FramingConfig {
    FramingConfig::JsonPointer(JsonPointerConfig {
        pointer: text.parse().unwrap(),
        ..JsonPointerConfig::default()
    })
}

fn pointer_array(text: &str) -> FramingConfig {
    FramingConfig::JsonPointer(JsonPointerConfig {
        pointer: text.parse().unwrap(),
        require_array: true,
    })
}

type Case<'c> = (
    &'c str,
    FramingConfig,
    &'c [&'c [u8]],
    &'c [&'c [u8]],
    &'c [&'c str],
);

fn check(cases: &[Case<'_>]) {
    for (name, c, inputs, records, errors) in cases {
        let got = run(c, inputs);
        let want = Got {
            records: records.iter().map(|r| r.to_vec()).collect(),
            errors: errors.iter().map(|&e| e.to_owned()).collect(),
        };
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn a_stream_splits_as_its_spec_says() {
    use StreamSplit::{Lf, Nul, OctetCounted};
    const MB: usize = 1 << 20;
    check(&[
        (
            "lf: CR LF, an empty line and a last line with no LF",
            stream(Lf, MB),
            &[b"a\nb\r\n\r\n\nc"],
            &[b"a", b"b", b"c"],
            &[],
        ),
        (
            "lf: a line cut across feeds",
            stream(Lf, MB),
            &[b"ab", b"c\r", b"\nd\n"],
            &[b"abc", b"d"],
            &[],
        ),
        (
            "lf: a NUL inside an LF line stays in it",
            stream(Lf, MB),
            &[b"a\0b\nc\n"],
            &[b"a\0b", b"c"],
            &[],
        ),
        (
            "lf: a line over the cap is skipped",
            stream(Lf, 4),
            &[b"abcdef\nok\n"],
            &[b"ok"],
            &["too long 7"],
        ),
        (
            "lf: a line over the cap across feeds is reported at its LF, with its whole length",
            stream(Lf, 4),
            &[b"abc", b"def", b"gh\nok\n"],
            &[b"ok"],
            &["too long 9"],
        ),
        (
            "octet: counted frames mixed with an LF line",
            stream(OctetCounted, MB),
            &[b"5 <1>ab6 <2>c d<3>lf line\n"],
            &[b"<1>ab", b"<2>c d", b"<3>lf line"],
            &[],
        ),
        (
            "octet: the docs example, a frame cut across reads",
            stream(OctetCounted, MB),
            &[b"15 <13>hello w", b"orld<14>bye\n"],
            &[b"<13>hello world", b"<14>bye"],
            &[],
        ),
        (
            "octet: a counted frame holds an LF",
            stream(OctetCounted, MB),
            &[b"7 <1>a\nb\n<2>c\n"],
            &[b"<1>a\nb\n", b"<2>c"],
            &[],
        ),
        (
            "octet: a count cut across feeds",
            stream(OctetCounted, MB),
            &[b"1", b"0 ", b"<1>abcdef", b"g3 <2>"],
            &[b"<1>abcdefg", b"<2>"],
            &[],
        ),
        (
            "octet: what isn't a count is an LF line",
            stream(OctetCounted, MB),
            &[b"12x<1>a\n0 <1>b\n5 c\n2026-11-30 d\n"],
            &[b"12x<1>a", b"0 <1>b", b"5 c", b"2026-11-30 d"],
            &[],
        ),
        (
            "octet: a count past the cap is skipped whole",
            stream(OctetCounted, 8),
            &[b"20 <1>aaaaaaaaaaaaaaaaa5 <2>bb"],
            &[b"<2>bb"],
            &["too long 23"],
        ),
        (
            "octet: a count past the cap that the end of input cuts short is truncated",
            stream(OctetCounted, 8),
            &[b"5 <2>bb\n20 <1>aaaaaa"],
            &[b"<2>bb"],
            &["the stream ended inside a frame of 23 bytes"],
        ),
        (
            "octet: a count past the cap with the end of input right behind it",
            stream(OctetCounted, 8),
            &[b"20 <1>"],
            &[],
            &["the stream ended inside a frame of 23 bytes"],
        ),
        (
            "octet: a count past the cap cut across feeds",
            stream(OctetCounted, 8),
            &[b"2", b"0 <1>aaaa", b"aaaaaaaaaaaaa5 <2>bb"],
            &[b"<2>bb"],
            &["too long 23"],
        ),
        (
            "octet: a count no integer holds is an LF line",
            stream(OctetCounted, MB),
            &[b"99999999999999999999 <1>a\n"],
            &[b"99999999999999999999 <1>a"],
            &[],
        ),
        (
            "octet: a frame the stream ends inside is dropped and reported",
            stream(OctetCounted, MB),
            &[b"9 <1>ab"],
            &[],
            &["the stream ended inside a frame of 7 bytes"],
        ),
        (
            "nul: an LF inside a frame, an empty frame and a last frame",
            stream(Nul, MB),
            &[b"{\"a\":1}\0\0{\"b\":\n2}\0", b"ta", b"il"],
            &[b"{\"a\":1}", b"{\"b\":\n2}", b"tail"],
            &[],
        ),
        (
            "nul: a CR stays in the frame",
            stream(Nul, MB),
            &[b"a\r\0"],
            &[b"a\r"],
            &[],
        ),
        (
            "nul: a frame over the cap",
            stream(Nul, 3),
            &[b"abcd\0ef\0"],
            &[b"ef"],
            &["too long 5"],
        ),
    ]);
}

#[test]
fn a_last_line_past_the_cap_is_whole_so_too_long() {
    use StreamSplit::{Lf, Nul, OctetCounted};
    check(&[
        (
            "octet: an LF line",
            stream(OctetCounted, 4),
            &[b"abcdefgh"],
            &[],
            &["too long 8"],
        ),
        ("nul", stream(Nul, 3), &[b"abcd"], &[], &["too long 4"]),
        ("lf", stream(Lf, 3), &[b"abcd"], &[], &["too long 4"]),
    ]);
}

#[test]
fn a_stream_trims_strips_and_trusts_counts_as_its_spec_says() {
    use StreamSplit::{Lf, Nul, OctetCounted};
    const MB: usize = 1 << 20;
    check(&[
        (
            "nul: a last frame is read as a NUL followed it, whitespace and all",
            stream(Nul, MB),
            &[b"a\0 b \r"],
            &[b"a", b" b \r"],
            &[],
        ),
        (
            "lf: every CR before the LF is dropped, and a line of only CRs is no record",
            stream(Lf, MB),
            &[b"a\r\r\n\r\r\n\r\nb\r\n"],
            &[b"a", b"b"],
            &[],
        ),
        (
            "lf keep: CRs stay and a line of only CRs is a record",
            FramingConfig::Stream(conf_keep(Lf, MB)),
            &[b"a\r\r\n\r\r\n\r\n\nb\r\n"],
            &[b"a\r\r", b"\r\r", b"\r", b"b\r"],
            &[],
        ),
        (
            "lf: a last line is read as an LF followed it: its CRs go, its spaces stay",
            stream(Lf, MB),
            &[b"a\n  b \t", b"\n \r \t", b"\n x ", b" \r"],
            &[b"a", b"  b \t", b" \r \t", b" x  "],
            &[],
        ),
        (
            "lf: a last line of only CRs is no record",
            stream(Lf, MB),
            &[b"a\n\r\r"],
            &[b"a"],
            &[],
        ),
        (
            "lf: a mix of CR LF, blank lines and a last line",
            stream(Lf, MB),
            &[b"a\r\n\r\n\nb\r\r\n c \nlast"],
            &[b"a", b"b", b" c ", b"last"],
            &[],
        ),
        (
            "octet: LF lines among counted frames, a blank line and a CR LF",
            stream(OctetCounted, MB),
            &[b"4 <1>a5 <2>bc\n6 <3>def<4>lf line\r\n"],
            &[b"<1>a", b"<2>bc", b"<3>def", b"<4>lf line"],
            &[],
        ),
        (
            "octet: a leading zero or a count with no `<` is an LF line",
            stream(OctetCounted, MB),
            &[b"05 <1>ab\n0 \n2026 Oct 11 10:00:00 host msg\n4 <1>a"],
            &[
                b"05 <1>ab",
                b"0 ",
                b"2026 Oct 11 10:00:00 host msg",
                b"<1>a",
            ],
            &[],
        ),
        (
            "octet: the end of input after a count and its space is a last line",
            stream(OctetCounted, MB),
            &[b"4 "],
            &[b"4 "],
            &[],
        ),
        (
            "octet: a last line keeps its whitespace on both sides",
            stream(OctetCounted, MB),
            &[b"<1>a \n  x  "],
            &[b"<1>a ", b"  x  "],
            &[],
        ),
        (
            "octet: whitespace after the last counted frame is a last line",
            stream(OctetCounted, MB),
            &[b"4 <1>a \t "],
            &[b"<1>a", b" \t "],
            &[],
        ),
        (
            "octet: a counted frame the end cuts short is dropped and reported after the lines before it",
            stream(OctetCounted, MB),
            &[b"<1>a\n10 <short"],
            &[b"<1>a"],
            &["the stream ended inside a frame of 9 bytes"],
        ),
        (
            "octet keep: CRs stay in LF lines, a last line's included",
            FramingConfig::Stream(conf_keep(OctetCounted, MB)),
            &[b"<1>a\r\n\r\n\n4 <2>b<3>c\r\r\n <4>d\r"],
            &[b"<1>a\r", b"\r", b"<2>b", b"<3>c\r\r", b" <4>d\r"],
            &[],
        ),
        (
            "octet strip: CRs go from LF lines",
            stream(OctetCounted, MB),
            &[b"<1>a\r\n\r\n\n4 <2>b<3>c\r\r\n <4>d\r"],
            &[b"<1>a", b"<2>b", b"<3>c", b" <4>d"],
            &[],
        ),
        (
            "octet: a count over max_frame_bytes reads as an LF line, and counting resumes after it",
            FramingConfig::Stream(conf_cap(OctetCounted, 8, 16)),
            &[b"20 <1>aaaaaaaaaaaaaaaaa\n5 <2>bb"],
            &[b"<2>bb"],
            &["too long 24"],
        ),
        (
            "octet: a count over max_frame_bytes, small, is a line",
            FramingConfig::Stream(conf_cap(OctetCounted, 16, 16)),
            &[b"17 <1>a\nok\n"],
            &[b"17 <1>a", b"ok"],
            &[],
        ),
        (
            "octet: a count of 20 digits does not eat the stream",
            stream(OctetCounted, 8),
            &[b"99999999999999999999 <1>a\nok\n"],
            &[b"ok"],
            &["too long 26"],
        ),
        (
            "octet: a count of 20 digits cut across feeds does not eat the stream",
            stream(OctetCounted, 8),
            &[b"9999999999", b"9999999999 <", b"1>a\nok\n"],
            &[b"ok"],
            &["too long 26"],
        ),
        (
            "octet: a count at max_frame_bytes is skipped whole",
            FramingConfig::Stream(conf_cap(OctetCounted, 4, 8)),
            &[b"8 <1>aaaaa4 <2>b"],
            &[b"<2>b"],
            &["too long 10"],
        ),
    ]);
}

#[test]
fn a_json_stream_splits_as_its_spec_says() {
    use StreamSplit::{JsonConcat, JsonSeq};
    const MB: usize = 1 << 20;
    check(&[
        (
            "concat: values with and without space between",
            stream(JsonConcat, MB),
            &[b"{\"a\":1}{\"b\":[1,{\"c\":\"}\"}]} \n 42 \"s\\\"\" true[]"],
            &[
                b"{\"a\":1}",
                b"{\"b\":[1,{\"c\":\"}\"}]}",
                b"42",
                b"\"s\\\"\"",
                b"true",
                b"[]",
            ],
            &[],
        ),
        (
            "concat: values cut across feeds, an escape included",
            stream(JsonConcat, MB),
            &[b"{\"a\":\"x\\", b"\"y\"}[1", b",2]1", b"2"],
            &[b"{\"a\":\"x\\\"y\"}", b"[1,2]", b"12"],
            &[],
        ),
        (
            "concat: a byte no value starts with",
            stream(JsonConcat, MB),
            &[b"{}],{}"],
            &[b"{}", b"{}"],
            &["malformed"],
        ),
        (
            "concat: a value the stream ends inside is dropped and reported",
            stream(JsonConcat, MB),
            &[b"{\"a\":"],
            &[],
            &["the stream ended inside a frame of 5 bytes"],
        ),
        (
            "concat: a value over the cap that the stream ends inside is truncated",
            stream(JsonConcat, 8),
            &[b"{}{\"a\":\"0123", b"456789"],
            &[b"{}"],
            &["the stream ended inside a frame of 16 bytes"],
        ),
        (
            "concat: a number over the cap that the stream ends in is reported once, as too long",
            stream(JsonConcat, 8),
            &[b"{}1234", b"56789"],
            &[b"{}"],
            &["too long 9"],
        ),
        (
            "concat: a value over the cap, reported at its end with its whole length",
            stream(JsonConcat, 8),
            &[b"{\"a\":\"0123", b"456789\"}{}"],
            &[b"{}"],
            &["too long 18"],
        ),
        (
            "seq: RS before and LF after, RS doubled",
            stream(JsonSeq, MB),
            &[b"\x1e{\"a\":1}\n\x1e\x1e[2]\n\x1e3\n"],
            &[b"{\"a\":1}", b"[2]", b"3"],
            &[],
        ),
        (
            "seq: a text an RS cuts short is dropped",
            stream(JsonSeq, MB),
            &[b"\x1e{\"a\":", b"\x1e{\"b\":2}\n"],
            &[b"{\"b\":2}"],
            &["malformed"],
        ),
        (
            "seq: a number with no whitespace after it is dropped",
            stream(JsonSeq, MB),
            &[b"\x1e123\x1e{}\n\x1e4", b"5\n"],
            &[b"{}", b"45"],
            &["malformed"],
        ),
        (
            "seq: text before an RS is skipped to it",
            stream(JsonSeq, MB),
            &[b"x y\x1e{}\n"],
            &[b"{}"],
            &["malformed"],
        ),
        (
            "seq: a number the stream ends on is dropped and reported",
            stream(JsonSeq, MB),
            &[b"\x1e12"],
            &[],
            &["the stream ended inside a frame of 2 bytes"],
        ),
    ]);
}

#[test]
fn a_json_array_stream_splits_as_its_spec_says() {
    use StreamSplit::JsonArray;
    const MB: usize = 1 << 20;
    check(&[
        ("array: empty", stream(JsonArray, MB), &[b"[]"], &[], &[]),
        (
            "array: empty with whitespace around it",
            stream(JsonArray, MB),
            &[b"  [  ]  "],
            &[],
            &[],
        ),
        (
            "array: scalars",
            stream(JsonArray, MB),
            &[b"[1, 2, 3]"],
            &[b"1", b"2", b"3"],
            &[],
        ),
        (
            "array: whitespace and newlines around elements",
            stream(JsonArray, MB),
            &[b"\n\t [\n  {\"a\":1}  ,  {\"b\":2}\n] \n"],
            &[b"{\"a\":1}", b"{\"b\":2}"],
            &[],
        ),
        (
            "array: strings holding delimiters and brackets",
            stream(JsonArray, MB),
            &[br#"["a,b[c]{d}", "plain"]"#],
            &[br#""a,b[c]{d}""#, br#""plain""#],
            &[],
        ),
        (
            "array: escaped quotes",
            stream(JsonArray, MB),
            &[br#"["he said \"hi\", then left", 7]"#],
            &[br#""he said \"hi\", then left""#, b"7"],
            &[],
        ),
        (
            "array: a trailing backslash string",
            stream(JsonArray, MB),
            &[br#"["path\\", 1]"#],
            &[br#""path\\""#, b"1"],
            &[],
        ),
        (
            "array: nested arrays and objects are single elements",
            stream(JsonArray, MB),
            &[br#"[[1,2],[3],{"k":[4,5]},[{"a":{"b":{"c":[1,{"d":2}]}}}]]"#],
            &[
                b"[1,2]",
                b"[3]",
                br#"{"k":[4,5]}"#,
                br#"[{"a":{"b":{"c":[1,{"d":2}]}}}]"#,
            ],
            &[],
        ),
        (
            "array: elements cut across reads",
            stream(JsonArray, MB),
            &[b"  [{\"a\":", b"1}, [2", b",3] ,", b"4", b"2 ]"],
            &[b"{\"a\":1}", b"[2,3]", b"42"],
            &[],
        ),
        (
            "array: bytes before the bracket are malformed and the rest is dropped",
            stream(JsonArray, MB),
            &[b"x[1]"],
            &[],
            &["malformed"],
        ),
        (
            "array: bytes after the bracket are malformed",
            stream(JsonArray, MB),
            &[b"[1] x", b"[2]"],
            &[b"1"],
            &["malformed"],
        ),
        (
            "array: no comma between elements",
            stream(JsonArray, MB),
            &[b"[1 2]"],
            &[b"1", b"2"],
            &["malformed"],
        ),
        (
            "array: a doubled comma",
            stream(JsonArray, MB),
            &[b"[1,,2]"],
            &[b"1", b"2"],
            &["malformed"],
        ),
        (
            "array: a leading comma",
            stream(JsonArray, MB),
            &[b"[,1]"],
            &[b"1"],
            &["malformed"],
        ),
        (
            "array: a trailing comma",
            stream(JsonArray, MB),
            &[b"[1,]"],
            &[b"1"],
            &["malformed"],
        ),
        (
            "array: an element over the cap is skipped and the rest goes on",
            stream(JsonArray, 4),
            &[b"[\"abcdef\",1,\"gh", b"ijkl\",2]"],
            &[b"1", b"2"],
            &["too long 8", "too long 8"],
        ),
        (
            "array: an oversize element the stream ends inside is truncated",
            stream(JsonArray, 8),
            &[b"[{\"a\":\"0123456789"],
            &[],
            &["the stream ended inside a frame of 16 bytes"],
        ),
        (
            "array: an oversize element the stream ends inside, read in two",
            stream(JsonArray, 8),
            &[b"[{\"a\":\"0123", b"456789"],
            &[],
            &["the stream ended inside a frame of 16 bytes"],
        ),
        (
            "array: an oversize number the stream ends in leaves the array open, so truncated",
            stream(JsonArray, 4),
            &[b"[123456"],
            &[],
            &["the stream ended inside a frame of 6 bytes"],
        ),
        (
            "array: a stream that ends before the bracket gives the elements it had and reports the cut",
            stream(JsonArray, MB),
            &[b"[1,2", b",3"],
            &[b"1", b"2"],
            &["the stream ended inside a frame of 1 bytes"],
        ),
    ]);
}

#[test]
fn a_json_array_element_goes_out_when_it_is_complete() {
    let c = framer(&stream(StreamSplit::JsonArray, 1 << 20));
    let (mut state, now) = (FrameState::default(), Instant::now());
    let mut out = Vec::new();
    c.frame(b"[{\"a\":1},{\"b\"", &mut state, now, &mut out)
        .unwrap();
    assert_eq!(out.len(), 1);
    assert!(matches!(out[0].bytes, Cow::Borrowed(b"{\"a\":1}")));
    c.frame(b":2}", &mut state, now, &mut out).unwrap();
    assert_eq!(out.len(), 2, "the second element ends at its brace");
    c.frame(b",3", &mut state, now, &mut out).unwrap();
    assert_eq!(out.len(), 2, "a number ends at the byte after it");
    c.frame(b"]", &mut state, now, &mut out).unwrap();
    assert_eq!(out.len(), 3);
}

/// An array the stream ends inside is truncated whatever its last frame was:
/// one still open, one too long, or an error. A stream with no `[` opened no
/// array, so it finishes clean.
#[test]
fn an_open_json_array_at_the_end_of_a_stream_is_truncated() {
    use StreamSplit::JsonArray;
    check(&[
        ("an empty stream", stream(JsonArray, 4), &[b""], &[], &[]),
        (
            "white space only",
            stream(JsonArray, 4),
            &[b"  \n"],
            &[],
            &[],
        ),
        (
            "an oversize last element that ends at the end of the stream",
            stream(JsonArray, 4),
            &[b"[\"abcdef\""],
            &[],
            &["too long 8", "the stream ended inside a frame of 0 bytes"],
        ),
        (
            "white space after it",
            stream(JsonArray, 4),
            &[b"[\"abcdef\"", b" \n"],
            &[],
            &["too long 8", "the stream ended inside a frame of 0 bytes"],
        ),
        (
            "an error that runs to the end of the stream",
            stream(JsonArray, 4),
            &[b"[,"],
            &[],
            &["malformed", "the stream ended inside a frame of 0 bytes"],
        ),
    ]);
}

#[cfg(feature = "format-msgpack")]
#[test]
fn a_msgpack_stream_splits_as_its_spec_says() {
    use StreamSplit::Msgpack;
    const MB: usize = 1 << 20;
    check(&[
        (
            "values back to back",
            stream(Msgpack, MB),
            &[b"\x92\x01\x02\xc0\xa1x"],
            &[b"\x92\x01\x02", b"\xc0", b"\xa1x"],
            &[],
        ),
        (
            "a value cut across inputs, in a length and in a body",
            stream(Msgpack, MB),
            &[b"\xd9", b"\x02a", b"b\xcd\x01", b"\x00\xc0"],
            &[b"\xd9\x02ab", b"\xcd\x01\x00", b"\xc0"],
            &[],
        ),
        (
            "the reserved marker is malformed and the rest of the stream is dropped",
            stream(Msgpack, MB),
            &[b"\xc0\xc1\xc0", b"\xc0"],
            &[b"\xc0"],
            &["malformed"],
        ),
        (
            "a value the stream ends inside is dropped and reported",
            stream(Msgpack, MB),
            &[b"\x92\x01"],
            &[],
            &["the stream ended inside a frame of 2 bytes"],
        ),
        (
            "a value over the cap is reported at its end with its whole length",
            stream(Msgpack, 8),
            &[b"\xc0\xd9\x10", b"0123456789abcdef\xc0"],
            &[b"\xc0", b"\xc0"],
            &["too long 18"],
        ),
        (
            "values inside the limits are framed, cut across inputs or not",
            FramingConfig::Stream(StreamConfig {
                max_depth: 2,
                max_values: 3,
                ..conf(Msgpack, MB)
            }),
            &[b"\x92\x01", b"\x02\xc0\x91\x01"],
            &[b"\x92\x01\x02", b"\xc0", b"\x91\x01"],
            &[],
        ),
        (
            "a value past the budget is malformed and the rest of the stream is dropped",
            FramingConfig::Stream(StreamConfig {
                max_values: 3,
                ..conf(Msgpack, MB)
            }),
            &[b"\x92\x01\x02\x93\x01\x02\x03\xc0", b"\xc0"],
            &[b"\x92\x01\x02"],
            &["malformed"],
        ),
        (
            "a value past the depth limit is malformed and the rest of the stream is dropped",
            FramingConfig::Stream(StreamConfig {
                max_depth: 2,
                ..conf(Msgpack, MB)
            }),
            &[b"\xc0\x91\x91\x91\xc0", b"\xc0"],
            &[b"\xc0"],
            &["malformed"],
        ),
    ]);
}

#[cfg(feature = "format-msgpack")]
#[test]
fn a_msgpack_split_loads_from_config_and_needs_a_utf8_stream() {
    use serde_json::json;
    let framing = json!({"kind": "stream", "split": "msgpack"});
    assert!(compile(&framing).is_ok());
    assert!(build(&framing).is_ok());
    let utf16 = json!({"kind": "stream", "split": "msgpack", "encoding": "utf16le"});
    let want = "msgpack can't split a stream whose encoding isn't utf8";
    assert!(compile(&utf16).map(|_| ()).unwrap_err().contains(want));
    assert!(build(&utf16).map(|_| ()).unwrap_err().contains(want));
}

#[test]
fn container_pieces_join_as_their_spec_says() {
    use ContainerFormat::{Cri, JsonFile};
    const MB: usize = 1 << 20;
    check(&[
        (
            "cri: P pieces join to the F, with the first piece's time",
            container(Cri, MB),
            &[b"T1 stdout P ab\n", b"T2 stdout P cd\nT3 stdout F ef\n"],
            &[b"T1 stdout F abcdef"],
            &[],
        ),
        (
            "cri: stdout and stderr join apart",
            container(Cri, MB),
            &[b"T stdout P a\nT stderr F err\nT stdout F b\n"],
            &[b"T stderr F err", b"T stdout F ab"],
            &[],
        ),
        (
            "cri: tags after a colon join the line, each once and in order",
            container(Cri, MB),
            &[b"T stdout P:x a\n", b"T stdout F:y b"],
            &[b"T stdout F:x:y ab"],
            &[],
        ),
        (
            "cri: a whole line goes on as it came, and so does one not in the format",
            container(Cri, MB),
            &[b"T stdout F x:y z\nnot cri\nT stdin F x\nT stdout Q x\n stdout F x\n"],
            &[
                b"T stdout F x:y z",
                b"not cri",
                b"T stdin F x",
                b"T stdout Q x",
                b" stdout F x",
            ],
            &[],
        ),
        (
            "cri: a P line with no F before the stream ends is released as a piece",
            container(Cri, MB),
            &[b"T stdout P a\n", b"T stdout P b\n"],
            &[b"T stdout P ab"],
            &[],
        ),
        (
            "cri: a line that would pass the cap is released as it stands",
            container(Cri, 24),
            &[b"T stdout P 0123456789\nT stdout P 0123456789\nT stdout F z\n"],
            &[b"T stdout P 0123456789", b"T stdout F 0123456789z"],
            &[],
        ),
        (
            "cri: a piece longer than the cap is a record alone",
            container(Cri, 8),
            &[b"T stdout P 0123456789\nT stdout F z\n"],
            &[b"T stdout P 0123456789", b"T stdout F z"],
            &[],
        ),
        (
            "json-file: pieces join in the log string, with the first line's time",
            container(JsonFile, MB),
            &[
                br#"{"log":"ab","stream":"stdout","time":"t1"}"#,
                br#"{"log":"cd\n","stream":"stdout","time":"t2"}"#,
            ],
            &[br#"{"log":"abcd\n","stream":"stdout","time":"t1"}"#],
            &[],
        ),
        (
            "json-file: an escaped backslash before n is no newline",
            container(JsonFile, MB),
            &[br#"{"log":"a\\n","stream":"stderr"}
{"log":"x\n","stream":"stderr"}"#],
            &[br#"{"log":"a\\nx\n","stream":"stderr"}"#],
            &[],
        ),
        (
            "json-file: streams join apart and a whole line goes on as it came",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"e\n","stream":"stderr"}
{"log":"b\n","stream":"stdout"}"#],
            &[
                br#"{"log":"e\n","stream":"stderr"}"#,
                br#"{"log":"ab\n","stream":"stdout"}"#,
            ],
            &[],
        ),
        (
            "json-file: a line not in the format goes on whole",
            container(JsonFile, MB),
            &[br#"not json
{"log":1,"stream":"stdout"}
{"msg":"x"}
{"log":"a","stream":"stdin"}
{"log":"a" "stream":"stdout"}
{"log":"a","stream":"stdout"} x
{"log":"a","stream":"stdout",}"#],
            &[
                b"not json",
                br#"{"log":1,"stream":"stdout"}"#,
                br#"{"msg":"x"}"#,
                br#"{"log":"a","stream":"stdin"}"#,
                br#"{"log":"a" "stream":"stdout"}"#,
                br#"{"log":"a","stream":"stdout"} x"#,
                br#"{"log":"a","stream":"stdout",}"#,
            ],
            &[],
        ),
        (
            "json-file: a value past `log` and `stream` isn't checked, so its line joins",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"b\n","stream":"stdout","n":tru}"#],
            &[br#"{"log":"ab\n","stream":"stdout"}"#],
            &[],
        ),
        (
            "json-file: a piece with no last piece is released at the end",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}"#],
            &[br#"{"log":"a","stream":"stdout"}"#],
            &[],
        ),
    ]);
}

/// A json-file record names its stream by its `stream` string when the line is
/// one whole JSON object, whether or not it can join. Any other line names none
/// and releases the lines held on both streams.
#[test]
fn a_json_file_record_names_its_stream_apart_from_joining() {
    use ContainerFormat::JsonFile;
    const MB: usize = 1 << 20;
    check(&[
        (
            "json-file: a record that names a stream but can't join leaves the other stream's line whole",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"stream":"stderr"}
{"log":"b\n","stream":"stdout"}"#],
            &[
                br#"{"stream":"stderr"}"#,
                br#"{"log":"ab\n","stream":"stdout"}"#,
            ],
            &[],
        ),
        (
            "json-file: an escaped stream name still names its stream",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"c","stream":"stderr"}
{"stream":"std\u0065rr"}
{"log":"b\n","stream":"stdout"}
{"log":"d\n","stream":"stderr"}"#],
            &[
                br#"{"log":"c","stream":"stderr"}"#,
                br#"{"stream":"std\u0065rr"}"#,
                br#"{"log":"ab\n","stream":"stdout"}"#,
                br#"{"log":"d\n","stream":"stderr"}"#,
            ],
            &[],
        ),
        (
            "json-file: a trailing comma names no stream",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"c","stream":"stderr"}
{"stream":"stderr",}
{"log":"b\n","stream":"stdout"}
{"log":"d\n","stream":"stderr"}"#],
            &[
                br#"{"log":"a","stream":"stdout"}"#,
                br#"{"log":"c","stream":"stderr"}"#,
                br#"{"stream":"stderr",}"#,
                br#"{"log":"b\n","stream":"stdout"}"#,
                br#"{"log":"d\n","stream":"stderr"}"#,
            ],
            &[],
        ),
        (
            "json-file: text after the object names no stream",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"c","stream":"stderr"}
{"stream":"stderr"}x
{"log":"b\n","stream":"stdout"}
{"log":"d\n","stream":"stderr"}"#],
            &[
                br#"{"log":"a","stream":"stdout"}"#,
                br#"{"log":"c","stream":"stderr"}"#,
                br#"{"stream":"stderr"}x"#,
                br#"{"log":"b\n","stream":"stdout"}"#,
                br#"{"log":"d\n","stream":"stderr"}"#,
            ],
            &[],
        ),
        (
            "json-file: a malformed nested value names no stream",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"c","stream":"stderr"}
{"stream":"stderr","n":{"a":tru}}
{"log":"b\n","stream":"stdout"}
{"log":"d\n","stream":"stderr"}"#],
            &[
                br#"{"log":"a","stream":"stdout"}"#,
                br#"{"log":"c","stream":"stderr"}"#,
                br#"{"stream":"stderr","n":{"a":tru}}"#,
                br#"{"log":"b\n","stream":"stdout"}"#,
                br#"{"log":"d\n","stream":"stderr"}"#,
            ],
            &[],
        ),
        (
            "json-file: a line that names no stream releases the lines of both",
            container(JsonFile, MB),
            &[br#"{"log":"a","stream":"stdout"}
{"log":"c","stream":"stderr"}
not json
{"log":"b\n","stream":"stdout"}"#],
            &[
                br#"{"log":"a","stream":"stdout"}"#,
                br#"{"log":"c","stream":"stderr"}"#,
                b"not json",
                br#"{"log":"b\n","stream":"stdout"}"#,
            ],
            &[],
        ),
    ]);
}

#[test]
fn a_container_piece_waits_its_timeout_and_no_longer() {
    let c = framer(&FramingConfig::Container(ContainerConfig {
        timeout_ms: 5,
        ..ContainerConfig::default()
    }));
    let base = Instant::now();
    let at = |ms| base + Duration::from_millis(ms);
    let mut state = FrameState::default();
    let mut out = Vec::new();
    c.frame(b"T stdout P a", &mut state, at(0), &mut out)
        .unwrap();
    c.frame(b"T stdout F b", &mut state, at(5), &mut out)
        .unwrap();
    let got: Vec<&[u8]> = out.iter().map(|f| f.bytes.as_ref()).collect();
    assert_eq!(got, [&b"T stdout P a"[..], b"T stdout F b"]);
    let mut held = Vec::new();
    c.frame(b"T stderr P c", &mut state, at(10), &mut Vec::new())
        .unwrap();
    c.flush(&mut state, at(14), &mut held);
    assert_eq!(held.len(), 0);
    c.flush(&mut state, at(15), &mut held);
    assert_eq!(held[0].bytes.as_ref(), b"T stderr P c");
}

#[test]
fn a_json_pointer_finds_the_records_in_a_document() {
    const DOC: &[u8] = br#" {"items": [{"id":"a"} , {"id":"b"}], "next": "k", "none": null, "a/b": {"m~n": [7]}} "#;
    check(&[
        (
            "an array's elements",
            pointer("/items"),
            &[DOC],
            &[br#"{"id":"a"}"#, br#"{"id":"b"}"#],
            &[],
        ),
        (
            "an array deep in the document, with siblings after it",
            pointer("/a/items"),
            &[br#"{"a":{"items":[1,{"x":[2]}],"z":[2,{"q":"]}"}]},"b":4}"#],
            &[b"1", br#"{"x":[2]}"#],
            &[],
        ),
        (
            "one element",
            pointer("/items/1"),
            &[DOC],
            &[br#"{"id":"b"}"#],
            &[],
        ),
        (
            "a member through escapes",
            pointer("/a~1b/m~0n"),
            &[DOC],
            &[b"7"],
            &[],
        ),
        (
            "a value that isn't an array is one record",
            pointer("/next"),
            &[DOC],
            &[br#""k""#],
            &[],
        ),
        (
            "nothing at the pointer",
            pointer("/missing"),
            &[DOC, br#"{"items":null}"#, b"[1]"],
            &[],
            &[],
        ),
        ("null", pointer("/none"), &[DOC], &[], &[]),
        (
            "an index with a leading zero",
            pointer("/items/01"),
            &[DOC],
            &[],
            &[],
        ),
        ("past the end", pointer("/items/2"), &[DOC], &[], &[]),
        ("through a string", pointer("/next/0"), &[DOC], &[], &[]),
        (
            "a key with a JSON escape",
            pointer("/items"),
            &[br#"{"\u0069tems":[1, 2]}"#],
            &[b"1", b"2"],
            &[],
        ),
        (
            "the whole document",
            pointer(""),
            &[b"[1, \"two\"]", br#"{"a":1}"#],
            &[b"1", b"\"two\"", br#"{"a":1}"#],
            &[],
        ),
        (
            "a document cut short, with text after it, empty, or missing a comma",
            pointer("/items"),
            &[
                br#"{"items":[1,"#,
                br#"{"items":[1]} x"#,
                b"",
                br#"{"items":[1 2]}"#,
                br#"{"items" [1]}"#,
                br#"{"items":[1]"#,
                br#"{"items":[1], "b" 2}"#,
                br#"{"items":[1],]"#,
                br#"{"items":[1,]}"#,
                br#"{"items":[1],}"#,
                br#"{"items":[1 , ] }"#,
            ],
            &[],
            &["malformed"; 11],
        ),
    ]);
    let mut out = Vec::new();
    framer(&pointer("/items"))
        .frame(DOC, &mut FrameState::default(), Instant::now(), &mut out)
        .unwrap();
    assert!(out.iter().all(|f| matches!(f.bytes, Cow::Borrowed(_))));
}

#[test]
fn a_json_pointer_that_requires_an_array_fails_what_is_not_one() {
    const DOC: &[u8] = br#" {"items": [{"id":"a"} , {"id":"b"}], "next": "k", "none": null, "empty": [], "obj": {"a": 1}} "#;
    check(&[
        (
            "an array's elements and an empty array are as they were",
            pointer_array("/items"),
            &[DOC],
            &[br#"{"id":"a"}"#, br#"{"id":"b"}"#],
            &[],
        ),
        ("an empty array", pointer_array("/empty"), &[DOC], &[], &[]),
        (
            "the whole document when it is an array",
            pointer_array(""),
            &[b"[1, \"two\"]"],
            &[b"1", b"\"two\""],
            &[],
        ),
        (
            "nothing at the pointer, in a member, past the end, through a string or a scalar",
            pointer_array("/missing"),
            &[DOC, br#"{"items":null}"#, b"[1]", b"1", b"\"s\""],
            &[],
            &["malformed"; 5],
        ),
        (
            "an index with a leading zero reaches nothing",
            pointer_array("/items/01"),
            &[DOC],
            &[],
            &["malformed"],
        ),
        (
            "an element that isn't an array",
            pointer_array("/items/1"),
            &[DOC],
            &[],
            &["malformed"],
        ),
        (
            "a string where an array should be",
            pointer_array("/next"),
            &[DOC],
            &[],
            &["malformed"],
        ),
        ("null", pointer_array("/none"), &[DOC], &[], &["malformed"]),
        (
            "an object",
            pointer_array("/obj"),
            &[DOC, br#"{"a":1}"#],
            &[],
            &["malformed", "malformed"],
        ),
        (
            "a document that is broken is still malformed",
            pointer_array("/items"),
            &[br#"{"items":[1,"#, br#"{"items":[1]} x"#, b""],
            &[],
            &["malformed"; 3],
        ),
    ]);
    for (pointer, doc, want) in [
        ("/missing", DOC, "the JSON pointer reaches nothing"),
        ("/next", DOC, "the value at the JSON pointer isn't an array"),
    ] {
        let mut out = Vec::new();
        let got = framer(&pointer_array(pointer)).frame(
            doc,
            &mut FrameState::default(),
            Instant::now(),
            &mut out,
        );
        let Err(FrameError::Malformed { reason, .. }) = got else {
            panic!("{pointer}: {got:?}");
        };
        assert_eq!(reason, want, "{pointer}");
        assert_eq!(out.len(), 0, "{pointer}");
    }
    let config: serde_json::Value = serde_json::to_value(pointer_array("/items")).unwrap();
    assert_eq!(config["require_array"], true);
    let plain = serde_json::to_string(&pointer("/items")).unwrap();
    assert_eq!(plain, r#"{"kind":"json_pointer","pointer":"/items"}"#);
    let loaded: FramingConfig =
        serde_json::from_str(r#"{"kind":"json_pointer","pointer":"/items","require_array":true}"#)
            .unwrap();
    assert_eq!(loaded, pointer_array("/items"));
}

#[test]
fn a_json_pointer_is_read_as_rfc_6901_says() {
    for (text, want) in [
        ("", Ok(vec![])),
        ("/", Ok(vec![""])),
        ("/a/0", Ok(vec!["a", "0"])),
        ("/~01/~10", Ok(vec!["~1", "/0"])),
        ("items", Err(PointerError::NoSlash("items".to_owned()))),
        ("/a~2", Err(PointerError::Tilde { offset: 2 })),
        ("/ab/c~", Err(PointerError::Tilde { offset: 5 })),
    ] {
        let got = text.parse::<JsonPointer>().map(|p| p.tokens().to_vec());
        let want = want.map(|w| w.into_iter().map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(got, want, "{text}");
    }
    assert_eq!("/a~1b".parse::<JsonPointer>().unwrap().to_string(), "/a~1b");
}

/// A parser that takes any input, for compiling plans.
struct Any(Signature);

impl Parser for Any {
    fn name(&self) -> &'static str {
        "any"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        Ok(Parsed::Done)
    }
}

/// A registry of [`Any`] alone.
fn registry() -> Parsers {
    let mut parsers = Parsers::new();
    parsers
        .register(Arc::new(Any(Signature::builder().build().unwrap())))
        .unwrap();
    parsers
}

fn compile(framing: &serde_json::Value) -> Result<ParsePlan, String> {
    let config: ParseConfig =
        serde_json::from_value(serde_json::json!({"chain": "any", "framing": framing}))
            .map_err(|e| e.to_string())?;
    ParsePlan::compile(&config, &registry()).map_err(|e| e.to_string())
}

/// `framing` loaded and built on its own, as a consumer with no plan does.
fn build(framing: &serde_json::Value) -> Result<FramingPlan, String> {
    let config: FramingConfig =
        serde_json::from_value(framing.clone()).map_err(|e| e.to_string())?;
    FramingPlan::new(config).map_err(|e| e.to_string())
}

/// Each config loads and builds alike in a plan and on its own.
#[test]
fn framing_config_loads_and_its_bounds_are_checked() {
    use serde_json::json;
    for framing in [
        json!({"kind": "stream"}),
        json!({"kind": "stream", "split": "octet_counted", "max_bytes": 8192}),
        json!({"kind": "stream", "split": "json_seq"}),
        json!({"kind": "stream", "split": "json_array"}),
        json!({"kind": "stream", "carriage_returns": "keep", "max_frame_bytes": 4096}),
        json!({"kind": "stream", "split": "nul", "strip_bom": false}),
        json!({"kind": "stream", "encoding": "utf16le"}),
        json!({"kind": "stream", "encoding": "bom"}),
        json!({"kind": "container", "format": "json_file", "timeout_ms": 50}),
        json!({"kind": "json_pointer", "pointer": "/items"}),
        json!({"kind": "multi_line", "start": r"\d{4}-\d{2}-\d{2} "}),
    ] {
        assert!(compile(&framing).is_ok(), "{framing}");
        assert!(build(&framing).is_ok(), "{framing}");
    }
    for (framing, want) in [
        (
            json!({"kind": "multi_line", "start": "("}),
            "the multi-line start pattern: ",
        ),
        (
            json!({"kind": "multi_line", "max_lines": 0}),
            "framing.max_lines must be at least 1",
        ),
        (
            json!({"kind": "stream", "max_bytes": 0}),
            "framing.max_bytes must be at least 1",
        ),
        (
            json!({"kind": "container", "max_bytes": 0}),
            "framing.max_bytes must be at least 1",
        ),
        (
            json!({"kind": "container", "timeout_ms": 0}),
            "framing.timeout_ms must be at least 1",
        ),
        (
            json!({"kind": "stream", "splt": "lf"}),
            "unknown field `splt`",
        ),
        (
            json!({"kind": "stream", "split": "crlf"}),
            "unknown variant `crlf`",
        ),
        (
            json!({"kind": "stream", "carriage_returns": "drop"}),
            "unknown variant `drop`",
        ),
        (
            json!({"kind": "json_pointer", "pointer": "items"}),
            "a JSON pointer is empty or starts with `/`",
        ),
    ] {
        let err = compile(&framing).map(|_| ()).unwrap_err();
        assert!(err.contains(want), "{framing}: {err}");
        let alone = build(&framing).map(|_| ()).unwrap_err();
        assert!(alone.contains(want), "{framing}: {alone}");
    }
    let config = conf(StreamSplit::OctetCounted, 9);
    let text = serde_json::to_string(&FramingConfig::Stream(config.clone())).unwrap();
    assert_eq!(
        text,
        r#"{"kind":"stream","split":"octet_counted","max_bytes":9,"carriage_returns":"strip","max_frame_bytes":16777216,"strip_bom":true,"encoding":"utf8","keep_head":0}"#
    );
    let back: FramingConfig = serde_json::from_str(&text).unwrap();
    assert_eq!(back, FramingConfig::Stream(config));
}

/// The `MessagePack` depth limit and value budget load, are checked for the
/// split that reads them, and are written out only when they aren't the default.
#[cfg(feature = "format-msgpack")]
#[test]
fn msgpack_limits_load_are_checked_and_round_trip() {
    use serde_json::json;
    let msgpack = |extra: serde_json::Value| {
        let mut framing = json!({"kind": "stream", "split": "msgpack"});
        framing
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        framing
    };
    for framing in [
        msgpack(json!({})),
        msgpack(json!({"max_depth": 200, "max_values": 1_000_000})),
        msgpack(json!({"max_depth": 1})),
        json!({"kind": "stream", "split": "lf", "max_depth": 0, "max_values": 0}),
    ] {
        assert!(compile(&framing).is_ok(), "{framing}");
        assert!(build(&framing).is_ok(), "{framing}");
    }
    for (framing, want) in [
        (
            msgpack(json!({"max_depth": 0})),
            "framing.max_depth must be at least 1",
        ),
        (
            msgpack(json!({"max_values": 0})),
            "framing.max_values must be at least 1",
        ),
        (
            msgpack(json!({"max_values": -1})),
            "invalid value: integer `-1`",
        ),
    ] {
        let err = compile(&framing).map(|_| ()).unwrap_err();
        assert!(err.contains(want), "{framing}: {err}");
        let alone = build(&framing).map(|_| ()).unwrap_err();
        assert!(alone.contains(want), "{framing}: {alone}");
    }
    let plain = FramingConfig::Stream(conf(StreamSplit::Msgpack, 9));
    let text = serde_json::to_string(&plain).unwrap();
    assert!(
        !text.contains("max_depth") && !text.contains("max_values"),
        "{text}"
    );
    let limited = FramingConfig::Stream(StreamConfig {
        max_depth: 200,
        max_values: 1_000_000,
        ..conf(StreamSplit::Msgpack, 9)
    });
    let text = serde_json::to_string(&limited).unwrap();
    assert!(
        text.ends_with(r#""max_depth":200,"max_values":1000000}"#),
        "{text}"
    );
    assert_eq!(
        serde_json::from_str::<FramingConfig>(&text).unwrap(),
        limited
    );
}

/// A framing loaded from YAML frames real syslog and NDJSON files as the
/// plan with the same `framing` key does, and a stream split gives the
/// records `frames` gives with the split built in code. Streams go in 4,096
/// bytes at a time, and multi-line framing a line at a time.
#[test]
fn a_framing_plan_from_yaml_frames_real_streams_as_the_plan_does() {
    use crate::shared_tests::corpus;
    // The corpus tag, the framing as YAML, and the same split built in code.
    let rows = [
        ("syslog", "{kind: stream}", Some(StreamConfig::default())),
        (
            "syslog",
            "{kind: stream, split: octet_counted, max_bytes: 4096}",
            Some(conf(StreamSplit::OctetCounted, 4096)),
        ),
        ("syslog", r"{kind: multi_line, start: '<\d{1,3}>'}", None),
        (
            "ndjson",
            "{kind: stream, split: lf}",
            Some(StreamConfig::default()),
        ),
        (
            "ndjson",
            "{kind: stream, split: json_concat}",
            Some(conf(StreamSplit::JsonConcat, 1 << 20)),
        ),
    ];
    for (tag, yaml, split) in rows {
        let loaded: FramingConfig = serde_saphyr::from_str(yaml).unwrap();
        let alone = FramingPlan::new(loaded).unwrap();
        let config: ParseConfig =
            serde_saphyr::from_str(&format!("chain: any\nframing: {yaml}\n")).unwrap();
        let plan = ParsePlan::compile(&config, &registry()).unwrap();
        assert_eq!(alone.config(), plan.framing().config(), "{yaml}");
        let mut records = 0;
        for (source, file, bytes) in corpus::files(tag) {
            let at = format!("{yaml} over {}/{}", source.id, file.path);
            let inputs: Vec<&[u8]> = if split.is_some() {
                bytes.chunks(4096).collect()
            } else {
                corpus::lines(&bytes).map(|(_, line)| line).collect()
            };
            let got = through(&alone, &mut FrameState::default(), &inputs);
            assert_eq!(
                got,
                through(plan.framing(), &mut FrameState::default(), &inputs),
                "{at}"
            );
            if let Some(split) = &split {
                let coded: Vec<Vec<u8>> = frames(&bytes[..], split)
                    .filter_map(|frame| match frame.unwrap() {
                        StreamFrame::Record(record) => Some(record),
                        _ => None,
                    })
                    .collect();
                assert_eq!(got.records, coded, "{at}");
            }
            records += got.records.len();
        }
        assert!(records > 0, "{yaml}: no {tag} records");
    }
}

#[test]
fn a_plan_frames_a_stream_and_reports_the_frame_too_long() {
    let plan =
        compile(&serde_json::json!({"kind": "stream", "split": "nul", "max_bytes": 4})).unwrap();
    let mut state = FrameState::default();
    let mut out = Vec::new();
    let err = plan
        .frame(b"ok\0toolong\0b", &mut state, Instant::now(), &mut out)
        .unwrap_err();
    assert_eq!(err.to_string(), "a frame of 8 bytes is over max_bytes 4");
    let mut last = Vec::new();
    plan.finish(&mut state, &mut last).unwrap();
    let got: Vec<&[u8]> = out.iter().chain(&last).map(|f| f.bytes.as_ref()).collect();
    assert_eq!(got, [&b"ok"[..], b"b"]);
}

/// PowerShell's UTF-16LE output from the `windows-lab` corpus, cut one byte
/// into its last character. The decoder writes a 3-byte U+FFFD for that byte
/// at the end of the stream, which takes the last line one byte over
/// `max_bytes`: `finish` reports it and the lines before it stay.
#[test]
fn powershell_output_cut_mid_unit_reports_its_last_line_at_the_end() {
    use crate::shared_tests::windows_text::lab;
    let mut read = 0;
    for (image, bytes) in lab("ps_utf16le.txt") {
        read += 1;
        let whole = bytes
            .strip_suffix(b"\r\0\n\0")
            .unwrap_or_else(|| panic!("{image}: the sample ends in CRLF"));
        let cut = &whole[..whole.len() - 1];
        let units: Vec<u16> = cut
            .strip_prefix(b"\xff\xfe")
            .unwrap_or(cut)
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&u| u16::from_le_bytes(u))
            .collect();
        let text = String::from_utf16_lossy(&units) + "\u{fffd}";
        let lines: Vec<&str> = text.split("\r\n").collect();
        let (last, before) = lines.split_last().unwrap();
        let max = last.len() - 1;
        assert!(before.iter().all(|l| l.len() < max), "{image}: {before:?}");
        let plan = compile(&serde_json::json!(
            {"kind": "stream", "split": "lf", "max_bytes": max, "encoding": "utf16le"}
        ))
        .unwrap();
        let mut state = FrameState::default();
        let mut out = Vec::new();
        plan.frame(cut, &mut state, Instant::now(), &mut out)
            .unwrap_or_else(|e| panic!("{image}: {e}"));
        let mut last_out = Vec::new();
        let err = plan.finish(&mut state, &mut last_out).unwrap_err();
        assert_eq!(
            err,
            FrameError::TooLong {
                len: u64::try_from(last.len()).unwrap(),
                max
            },
            "{image}"
        );
        let got: Vec<&[u8]> = out
            .iter()
            .chain(&last_out)
            .map(|f| f.bytes.as_ref())
            .collect();
        let want: Vec<&[u8]> = before.iter().map(|l| l.as_bytes()).collect();
        assert_eq!(got, want, "{image}");
    }
    assert!(read > 0, "windows-lab holds no ps_utf16le.txt");
}

/// The smallest form of the case above: `ab` and an odd byte pass
/// `max_bytes` 4 only when the end of the stream writes U+FFFD.
#[test]
fn the_end_of_a_stream_reports_a_last_record_over_the_cap() {
    let plan = compile(&serde_json::json!(
        {"kind": "stream", "split": "lf", "max_bytes": 4, "encoding": "utf16le"}
    ))
    .unwrap();
    let input = b"x\0\n\0a\0b\0c";
    let mut state = FrameState::default();
    let mut out = Vec::new();
    plan.frame(input, &mut state, Instant::now(), &mut out)
        .unwrap();
    let mut last = Vec::new();
    let err = plan.finish(&mut state, &mut last).unwrap_err();
    assert_eq!(err, FrameError::TooLong { len: 5, max: 4 });
    let got: Vec<&[u8]> = out.iter().chain(&last).map(|f| f.bytes.as_ref()).collect();
    assert_eq!(got, [&b"x"[..]]);
    // The same bytes through the config, as the run helper reads them.
    let c = FramingConfig::Stream({
        let mut s = conf(StreamSplit::Lf, 4);
        s.encoding = StreamEncoding::Utf16Le;
        s
    });
    let got = run(&c, &[input]);
    assert_eq!(got.records, [b"x".to_vec()]);
    assert_eq!(got.errors, ["too long 5"]);
}

/// A count past the cap that the stream ends inside is truncated as well as
/// too long, and `finish` says so.
#[test]
fn the_end_of_a_stream_inside_an_oversize_frame_is_truncated() {
    let c = stream(StreamSplit::OctetCounted, 3);
    let plan = framer(&c);
    let mut state = FrameState::default();
    let mut out = Vec::new();
    plan.frame(b"10 <abc", &mut state, Instant::now(), &mut out)
        .unwrap();
    let mut last = Vec::new();
    let err = plan.finish(&mut state, &mut last).unwrap_err();
    assert_eq!(err, FrameError::Truncated { len: 13 });
    assert!(out.is_empty() && last.is_empty());
}

/// After `finish`, failed or not, a state frames the next stream as a fresh
/// one does, and a second `finish` with nothing fed gives nothing.
#[test]
fn a_finished_state_frames_the_next_stream_as_a_fresh_one() {
    use crate::shared_tests::corpus::file_bytes;
    use crate::shared_tests::windows_text::lab;
    /// The case, its framing, the first stream, the second, and the first's errors.
    type Row<'a> = (
        &'a str,
        FramingConfig,
        Vec<&'a [u8]>,
        Vec<&'a [u8]>,
        &'a [&'a str],
    );
    let duo = |path: &str| file_bytes("logtriage", &format!("samples/duo/{path}"));
    let (normal, attack) = (
        duo("benign/duo_normal.json"),
        duo("malicious/duo_attack.json"),
    );
    let first = |file: &str| lab(file).swap_remove(0).1;
    let (utf16, utf8_bom) = (first("ps_utf16le.txt"), first("ps_utf8_bom.txt"));
    // The UTF-16LE sample cut one byte into its last character: its last line
    // passes 48 bytes only when the end writes U+FFFD.
    let cut = &utf16[..utf16.len() - 5];
    let with = |split, max, encoding| {
        let mut s = conf(split, max);
        s.encoding = encoding;
        FramingConfig::Stream(s)
    };
    let cri = FramingConfig::Container(ContainerConfig::default());
    let rows: [Row<'_>; 5] = [
        (
            "a json array ends, the next starts",
            stream(StreamSplit::JsonArray, 1 << 20),
            vec![&normal],
            vec![&attack],
            &[],
        ),
        (
            "a utf-16 mark doesn't name the next stream's encoding",
            with(StreamSplit::Lf, 1 << 20, StreamEncoding::Bom),
            vec![&utf16],
            vec![&utf8_bom],
            &[],
        ),
        (
            "after a last line over the cap",
            with(StreamSplit::Lf, 48, StreamEncoding::Bom),
            vec![cut],
            vec![&utf16],
            &["too long 49"],
        ),
        (
            "a container line's pieces",
            cri,
            vec![b"T stdout P a", b"T stderr P b"],
            vec![b"T stdout F c"],
            &[],
        ),
        (
            "a multi-line record",
            FramingConfig::MultiLine(MultiLineConfig::default()),
            vec![b"ERROR boom", b" at x"],
            vec![b" at y", b"INFO next"],
            &[],
        ),
    ];
    for (name, config, a, b, a_errors) in rows {
        let c = framer(&config);
        let mut state = FrameState::default();
        let got = through(&c, &mut state, &a);
        assert_eq!(got.errors, a_errors, "{name}");
        let mut out = Vec::new();
        assert_eq!(c.finish(&mut state, &mut out), Ok(()), "{name}");
        assert!(out.is_empty(), "{name}: {out:?}");
        let fresh = run(&config, &b);
        assert!(!fresh.records.is_empty(), "{name}");
        assert_eq!(through(&c, &mut state, &b), fresh, "{name}");
    }
}

/// A finished W3C state forgets its `#Fields:` line, so the next stream's
/// data lines with no header of their own are refused as a fresh state refuses them.
#[test]
fn a_finished_w3c_state_forgets_its_header() {
    let c = framer(&FramingConfig::W3c);
    let mut state = FrameState::default();
    let first = through(
        &c,
        &mut state,
        &[b"#Fields: date time", b"2026-12-05 10:00:00"],
    );
    assert_eq!(first.records.len(), 1);
    let mut out = Vec::new();
    assert_eq!(c.finish(&mut state, &mut out), Ok(()));
    let next: &[&[u8]] = &[b"2026-12-05 10:00:01"];
    let after = through(&c, &mut state, next);
    assert_eq!(after, run(&FramingConfig::W3c, next));
    assert_eq!(after.records.len(), 0, "{after:?}");
    assert_eq!(after.errors.len(), 1, "{after:?}");
}

#[test]
fn a_record_an_input_holds_whole_is_a_slice_of_it() {
    let c = framer(&stream(StreamSplit::Lf, 1 << 20));
    let (mut state, now) = (FrameState::default(), Instant::now());
    let mut out = Vec::new();
    c.frame(b"a\r\nb\nc", &mut state, now, &mut out).unwrap();
    c.frame(b"d\n", &mut state, now, &mut out).unwrap();
    let owned: Vec<bool> = out
        .iter()
        .map(|f| matches!(f.bytes, Cow::Owned(_)))
        .collect();
    assert_eq!(owned, [false, false, true]);
}

/// Every way to cut `body` in two.
fn halves(body: &[u8]) -> impl Iterator<Item = [&[u8]; 2]> {
    (0..=body.len()).map(move |i| [&body[..i], &body[i..]])
}

/// A JSON value of a few levels, as text.
fn json_value() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        "-?[1-9][0-9]{0,3}(\\.[0-9]{1,2})?",
        Just("true".to_owned()),
        Just("null".to_owned()),
        "[a-z{}\\[\\]\"\\\\\n]{0,6}".prop_map(|s| serde_json::to_string(&s).unwrap()),
    ];
    leaf.prop_recursive(3, 16, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(|v| format!("[{}]", v.join(","))),
            prop::collection::vec(("[a-z]{1,3}", inner), 0..4).prop_map(|v| {
                let members: Vec<String> = v.iter().map(|(k, v)| format!("\"{k}\": {v}")).collect();
                format!("{{{}}}", members.join(","))
            }),
        ]
    })
}

fn scalar(value: &str) -> bool {
    value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b't' | b'n'))
}

/// `body` cut in two every way gives `want` and no error.
fn same_every_cut(c: &FramingConfig, body: &[u8], want: &[Vec<u8>]) -> Result<(), TestCaseError> {
    for inputs in halves(body) {
        let got = run(c, &inputs);
        prop_assert_eq!(&got.records, want, "{:?}", inputs);
        prop_assert!(got.errors.is_empty(), "{:?}: {:?}", inputs, got.errors);
    }
    Ok(())
}

proptest! {
    /// Records framed for each split, the stream then cut anywhere, give
    /// the records back.
    #[test]
    fn a_framed_stream_cut_anywhere_gives_its_records(
        // A byte order mark opening the stream is dropped, so no record holds one.
        lines in prop::collection::vec("[^\n\r\u{feff}]{1,12}", 0..6),
        nul in prop::collection::vec("[^\0\u{feff}]{1,12}", 0..6),
        counted in prop::collection::vec((any::<bool>(), "<[a-z0-9 \n]{0,10}"), 0..6),
        values in prop::collection::vec(json_value(), 0..5),
        crlf in any::<bool>(),
    ) {
        const MB: usize = 1 << 20;
        let end = if crlf { "\r\n" } else { "\n" };
        let body: String = lines.iter().flat_map(|l| [l.as_str(), end]).collect();
        let want: Vec<Vec<u8>> = lines.iter().map(|l| l.clone().into_bytes()).collect();
        same_every_cut(&stream(StreamSplit::Lf, MB), body.as_bytes(), &want)?;

        let body: String = nul.iter().flat_map(|r| [r.as_str(), "\0"]).collect();
        let want: Vec<Vec<u8>> = nul.iter().map(|r| r.clone().into_bytes()).collect();
        same_every_cut(&stream(StreamSplit::Nul, MB), body.as_bytes(), &want)?;

        let mut body = String::new();
        let mut want = Vec::new();
        for (count, text) in &counted {
            if *count {
                write!(body, "{} {text}", text.len()).unwrap();
                want.push(text.clone().into_bytes());
            } else {
                let line = text.replace('\n', " ");
                writeln!(body, "{line}").unwrap();
                want.push(line.into_bytes());
            }
        }
        same_every_cut(&stream(StreamSplit::OctetCounted, MB), body.as_bytes(), &want)?;

        let want: Vec<Vec<u8>> = values.iter().map(|v| v.clone().into_bytes()).collect();
        let concat: String = values
            .iter()
            .map(|v| if scalar(v) { format!("{v} ") } else { v.clone() })
            .collect();
        same_every_cut(&stream(StreamSplit::JsonConcat, MB), concat.as_bytes(), &want)?;
        let seq: String = values.iter().flat_map(|v| ["\x1e", v.as_str(), "\n"]).collect();
        same_every_cut(&stream(StreamSplit::JsonSeq, MB), seq.as_bytes(), &want)?;
        let array = format!("[{}]", values.join(" , "));
        same_every_cut(&stream(StreamSplit::JsonArray, MB), array.as_bytes(), &want)?;

        let document = format!("{{\"x\": 1, \"items\": [{}]}}", values.join(" , "));
        let got = run(&pointer("/items"), &[document.as_bytes()]);
        prop_assert_eq!(got.records, want);
        prop_assert!(got.errors.is_empty());
    }

    /// A JSON array, or a document a pointer frames, cut short anywhere and
    /// read in two at any cap is an error, and only the whole one finishes
    /// with none. An array's is `Truncated` with the bytes of the element
    /// the end came inside, 0 between elements, and an empty stream opened
    /// no array, so it finishes clean too.
    #[test]
    fn only_a_whole_container_finishes_clean(
        values in prop::collection::vec(json_value(), 0..5),
        max_bytes in 1_usize..24,
        at in any::<prop::sample::Index>(),
    ) {
        let array = format!("[{}]", values.join(" , ")).into_bytes();
        // Each element's start and end in `array`, and whether a byte after
        // it is what ends it.
        let mut spans = Vec::new();
        let mut start = 1;
        for v in &values {
            spans.push((start, start + v.len(), scalar(v)));
            start += v.len() + 3;
        }
        let plan = framer(&stream(StreamSplit::JsonArray, max_bytes));
        for end in 0..=array.len() {
            let cut = &array[..end];
            let halves: [&[u8]; 2] = cut.split_at(at.index(end + 1)).into();
            let mut state = FrameState::default();
            for input in halves {
                let _ = plan.frame(input, &mut state, Instant::now(), &mut Vec::new());
            }
            let done = plan.finish(&mut state, &mut Vec::new());
            let shown = String::from_utf8_lossy(cut);
            if end == 0 || end == array.len() {
                prop_assert_eq!(done, Ok(()), "{}", shown);
            } else {
                let inside = spans
                    .iter()
                    .find(|&&(s, e, scalar)| s < end && (end < e || (end == e && scalar)));
                let len = inside.map_or(0, |&(s, _, _)| end - s);
                let len = u64::try_from(len).unwrap();
                prop_assert_eq!(done, Err(FrameError::Truncated { len }), "{}", shown);
            }
        }

        let document = format!("{{\"items\": [{}]}}", values.join(" , ")).into_bytes();
        let c = pointer("/items");
        for end in 1..=document.len() {
            let got = run(&c, &[&document[..end]]);
            let shown = String::from_utf8_lossy(&document[..end]);
            prop_assert_eq!(got.errors.is_empty(), end == document.len(), "{}", shown);
        }
    }

    /// Any bytes in any cuts, at a small cap: the held record never passes
    /// the cap and a counted header, and cutting never changes the records
    /// or the errors.
    #[test]
    fn a_stream_holds_no_more_than_its_cap(
        bytes in prop::collection::vec(prop::sample::select(b"<0123 a{}\"\\[]\n\r\0\x1e".to_vec()), 0..40),
        max_bytes in 1_usize..10,
        split in prop::sample::select(vec![
            StreamSplit::Lf,
            StreamSplit::Nul,
            StreamSplit::OctetCounted,
            StreamSplit::JsonConcat,
            StreamSplit::JsonSeq,
            StreamSplit::JsonArray,
        ]),
    ) {
        let c = stream(split, max_bytes);
        let plan = framer(&c);
        let mut state = FrameState::default();
        let now = Instant::now();
        for piece in bytes.chunks(3) {
            let _ = plan.frame(piece, &mut state, now, &mut Vec::new());
            prop_assert!(state.stream_held() <= max_bytes + 22, "{}", state.stream_held());
        }
        let whole = run(&c, &[&bytes]);
        for inputs in halves(&bytes) {
            let got = run(&c, &inputs);
            prop_assert_eq!(&got.records, &whole.records, "{:?}", inputs);
        }
    }

    /// A container line cut into pieces anywhere joins back into the line.
    #[test]
    fn a_container_line_cut_anywhere_joins_back(
        message in "[a-z \"\\\\]{1,24}",
        cuts in prop::collection::btree_set(1_usize..24, 0..4),
    ) {
        let cuts: Vec<usize> = cuts.into_iter().filter(|&c| c < message.len()).collect();
        let mut pieces = Vec::new();
        let mut from = 0;
        for &cut in cuts.iter().chain([&message.len()]) {
            pieces.push(&message[from..cut]);
            from = cut;
        }
        let last = pieces.len() - 1;
        let cri: Vec<String> = pieces
            .iter()
            .enumerate()
            .map(|(n, p)| format!("T{n} stdout {} {p}\n", if n == last { 'F' } else { 'P' }))
            .collect();
        let got = run(&container(ContainerFormat::Cri, 1 << 20), &[cri.concat().as_bytes()]);
        prop_assert_eq!(got.records, vec![format!("T0 stdout F {message}").into_bytes()]);

        let escaped = |text: &str| serde_json::to_string(text).unwrap();
        let docker: Vec<String> = pieces
            .iter()
            .enumerate()
            .map(|(n, p)| {
                let text = if n == last { format!("{p}\n") } else { (*p).to_owned() };
                format!("{{\"log\":{},\"stream\":\"stderr\",\"time\":\"t{n}\"}}\n", escaped(&text))
            })
            .collect();
        let got = run(&container(ContainerFormat::JsonFile, 1 << 20), &[docker.concat().as_bytes()]);
        let joined = docker.concat().len();
        prop_assert_eq!(got.records.len(), 1, "{}", joined);
        let record: serde_json::Value = serde_json::from_slice(&got.records[0]).unwrap();
        prop_assert_eq!(&record["log"], &serde_json::Value::String(format!("{message}\n")));
        prop_assert_eq!(&record["time"], "t0");
    }
}

/// A line the runtime split keeps the tags of its pieces, as they wrote them
/// and in order. The parser reads them from the joined line as it reads an
/// unsplit one.
#[cfg(feature = "format-cri")]
#[test]
fn a_joined_cri_line_keeps_the_tags_of_its_pieces() {
    use crate::format::cri::Cri;

    let pieces: [&[u8]; 2] = [
        b"2026-11-26T00:22:33Z stdout P:t1:t2 hel\n2026-11-26T00:22:33Z stdout P:t2:t3 lo \n",
        b"2026-11-26T00:22:33Z stdout F:t3:t4 world\n2026-11-26T00:22:33Z stdout P:z a\n2026-11-26T00:22:33Z stdout F b\n",
    ];
    let got = run(&container(ContainerFormat::Cri, 1 << 20), &pieces);
    assert_eq!(
        got.records,
        [
            b"2026-11-26T00:22:33Z stdout F:t1:t2:t2:t3:t3:t4 hello world".to_vec(),
            b"2026-11-26T00:22:33Z stdout F:z ab".to_vec()
        ]
    );
    for (record, tags, message) in [
        (&got.records[0], Some("t1:t2:t2:t3:t3:t4"), "hello world"),
        (&got.records[1], Some("z"), "ab"),
    ] {
        let mut out = crate::parse::Fields::new();
        let parsed = Cri::new().parse(record, &mut out).unwrap();
        assert!(matches!(parsed, Parsed::Body { .. }), "{parsed:?}");
        let text = |name: &str| {
            out.get(name)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
        };
        assert_eq!(text("tags").as_deref(), tags);
        assert_eq!(text("message").as_deref(), Some(message));
        assert_eq!(text("partial").as_deref(), Some("false"));
    }
    // A split line with no tags, and an unsplit one, read the same.
    let plain = run(
        &container(ContainerFormat::Cri, 1 << 20),
        &[b"T stdout P a\nT stdout F b\n"],
    );
    assert_eq!(plain.records, [b"T stdout F ab".to_vec()]);
}

/// A line released before its `F`, by the end of the stream, a timeout or the
/// size limit, carries the tags of the pieces it holds and keeps `P`.
#[test]
fn a_released_cri_line_carries_its_tags() {
    const T: &str = "2026-11-26T00:22:33Z";
    let line = |flag: &str, text: &str| format!("{T} stdout {flag} {text}\n");
    let late = line("F:c", "late");

    // The end of the stream.
    let pieces = [line("P:a", "first"), line("P:b", "second")].concat();
    let got = run(
        &container(ContainerFormat::Cri, 1 << 20),
        &[pieces.as_bytes()],
    );
    assert_eq!(
        got.records,
        [format!("{T} stdout P:a:b firstsecond").into_bytes()]
    );

    // A timeout, by a flush and by the next piece.
    let plan = framer(&container(ContainerFormat::Cri, 1 << 20));
    let (mut state, now) = (FrameState::default(), Instant::now());
    let mut out = Vec::new();
    plan.frame(pieces.as_bytes(), &mut state, now, &mut out)
        .unwrap();
    assert_eq!(out, Vec::new());
    let mut flushed = Vec::new();
    plan.flush(&mut state, now + Duration::from_secs(2), &mut flushed);
    assert_eq!(flushed.len(), 1);
    assert_eq!(
        &*flushed[0].bytes,
        format!("{T} stdout P:a:b firstsecond").as_bytes()
    );
    plan.frame(pieces.as_bytes(), &mut state, now, &mut out)
        .unwrap();
    plan.frame(
        late.as_bytes(),
        &mut state,
        now + Duration::from_secs(2),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        &*out[0].bytes,
        format!("{T} stdout P:a:b firstsecond").as_bytes()
    );
    assert_eq!(&*out[1].bytes, format!("{T} stdout F:c late").as_bytes());

    // The size limit: the held line goes out as it stands, with its tags.
    let small = 55;
    let pieces = [
        line("P:a", "0123456789"),
        line("P:b", "0123456789"),
        line("F:c", "z"),
    ]
    .concat();
    let got = run(
        &container(ContainerFormat::Cri, small),
        &[pieces.as_bytes()],
    );
    assert_eq!(
        got.records[0],
        format!("{T} stdout P:a:b 01234567890123456789").into_bytes()
    );
}

/// The framer reads a tag field as the CRI parser does. A line whose field has
/// no space after it isn't a CRI line and passes through alone, and the tags
/// of a joined line are its pieces' as written, empty ones and repeats
/// included.
#[test]
fn the_framer_reads_a_tag_field_as_the_parser_does() {
    const T: &str = "2026-11-26T00:22:33Z";
    let cri = container(ContainerFormat::Cri, 1 << 20);

    let cut = format!("{T} stdout P:tag\n{T} stdout F x\n");
    let got = run(&cri, &[cut.as_bytes()]);
    assert_eq!(
        got.records,
        [
            format!("{T} stdout P:tag").into_bytes(),
            format!("{T} stdout F x").into_bytes()
        ]
    );

    let empty = format!("{T} stdout P: a\n{T} stdout F b\n");
    let got = run(&cri, &[empty.as_bytes()]);
    assert_eq!(got.records, [format!("{T} stdout F: ab").into_bytes()]);

    let gaps = format!("{T} stdout P:a::b x\n{T} stdout F:a::c y\n");
    let got = run(&cri, &[gaps.as_bytes()]);
    assert_eq!(
        got.records,
        [format!("{T} stdout F:a::b:a::c xy").into_bytes()]
    );

    let late = format!("{T} stdout P a\n{T} stdout F: b\n");
    let got = run(&cri, &[late.as_bytes()]);
    assert_eq!(got.records, [format!("{T} stdout F: ab").into_bytes()]);
}

/// Tags count against `max_bytes`: many partial lines with short messages and
/// long tags release by size, never as a frame over the limit, and a line holds
/// at most 64 tags. A bound releases the line held and starts the next with
/// the piece that didn't fit, so no tag is dropped.
#[test]
fn tags_are_bounded_by_max_bytes_and_by_count() {
    use std::fmt::Write as _;

    const T: &str = "2026-11-26T00:22:33Z";
    let max = 400;
    let mut input = String::new();
    for n in 0..200 {
        writeln!(input, "{T} stdout P:{n}{} x", "t".repeat(60)).unwrap();
    }
    writeln!(input, "{T} stdout F y").unwrap();
    let got = run(&container(ContainerFormat::Cri, max), &[input.as_bytes()]);
    assert!(got.records.len() > 1);
    for record in &got.records {
        assert!(record.len() <= max, "{} bytes", record.len());
    }
    // Many short tags stop at the count, whatever max_bytes allows, and every
    // tag comes out once in order.
    let mut input = String::new();
    for n in 0..200 {
        writeln!(input, "{T} stdout P:t{n} x").unwrap();
    }
    writeln!(input, "{T} stdout F y").unwrap();
    let got = run(
        &container(ContainerFormat::Cri, 1 << 20),
        &[input.as_bytes()],
    );
    assert_eq!(got.records.len(), 4);
    let mut seen = Vec::new();
    for record in &got.records {
        let tags = record.split(|&b| b == b' ').nth(2).unwrap();
        assert!(memchr::memchr_iter(b':', tags).count() <= 64);
        seen.extend(tags.split(|&b| b == b':').skip(1).map(<[u8]>::to_vec));
    }
    let want: Vec<Vec<u8>> = (0..200).map(|n| format!("t{n}").into_bytes()).collect();
    assert_eq!(seen, want);
}

/// A piece with more tags than a joined line holds goes out as it came in,
/// whole, with every tag, and is not held for the pieces after it.
#[test]
fn a_piece_with_many_tags_keeps_them_all() {
    const T: &str = "2026-11-26T00:22:33Z";
    let tags = (0..70).fold(String::new(), |mut s, n| {
        write!(s, ":t{n}").unwrap();
        s
    });
    let line = format!("{T} stdout P{tags} x");
    let got = run(
        &container(ContainerFormat::Cri, 1 << 20),
        &[format!("{line}\n").as_bytes()],
    );
    assert_eq!(got.records, [line.into_bytes()]);

    // A first piece of 100K empty tags is out as soon as it is framed, with
    // nothing left to finish.
    let line = format!("{T} stdout P{} x", ":".repeat(100_000));
    let plan = framer(&container(ContainerFormat::Cri, 1 << 20));
    let (mut state, mut out) = (FrameState::default(), Vec::new());
    let input = format!("{line}\n");
    plan.frame(input.as_bytes(), &mut state, Instant::now(), &mut out)
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(&*out[0].bytes, line.as_bytes());
    let mut held = Vec::new();
    plan.finish(&mut state, &mut held).unwrap();
    assert_eq!(held.len(), 0);
}

/// A line that can't join comes out after the lines it could have interrupted
/// and before the pieces after it: its own stream's, or both when it names no
/// stream.
#[test]
fn a_line_that_cannot_join_releases_the_lines_it_interrupts() {
    const T: &str = "2026-11-26T00:22:33Z";
    let cri = container(ContainerFormat::Cri, 1 << 20);
    // The same stream, a tag with no space after it.
    let input = format!("{T} stdout P a\n{T} stdout F:tag\n{T} stdout F b\n");
    let got = run(&cri, &[input.as_bytes()]);
    assert_eq!(
        got.records,
        [
            format!("{T} stdout P a").into_bytes(),
            format!("{T} stdout F:tag").into_bytes(),
            format!("{T} stdout F b").into_bytes(),
        ]
    );
    // A line of the other stream leaves the line held alone.
    let input = format!("{T} stdout P a\n{T} stderr X b\n{T} stdout F c\n");
    let got = run(&cri, &[input.as_bytes()]);
    assert_eq!(
        got.records,
        [
            format!("{T} stderr X b").into_bytes(),
            format!("{T} stdout F ac").into_bytes(),
        ]
    );
    // No stream: both lines held go first, the earlier one first.
    let input = format!("{T} stderr P a\n{T} stdout P b\nnot a line\n{T} stdout F c\n");
    let got = run(&cri, &[input.as_bytes()]);
    assert_eq!(
        got.records,
        [
            format!("{T} stderr P a").into_bytes(),
            format!("{T} stdout P b").into_bytes(),
            b"not a line".to_vec(),
            format!("{T} stdout F c").into_bytes(),
        ]
    );
}

/// A line held on one stream is released when the next line of either stream
/// finds it past its timeout, so a stream with nothing more to say isn't held
/// by the other's traffic. Two released together come out in the order they
/// began. A line within its timeout stays held.
#[test]
fn traffic_on_one_stream_releases_the_expired_line_on_the_other() {
    const T: &str = "2026-11-26T00:22:33Z";
    let plan = framer(&container(ContainerFormat::Cri, 1 << 20));
    let t0 = Instant::now();
    let feed = |state: &mut FrameState, ms: u64, text: String| {
        let mut out = Vec::new();
        let at = t0 + Duration::from_millis(ms);
        plan.frame(text.as_bytes(), state, at, &mut out).unwrap();
        out.iter()
            .map(|f| String::from_utf8(f.bytes.to_vec()).unwrap())
            .collect::<Vec<_>>()
    };

    let mut state = FrameState::default();
    assert_eq!(feed(&mut state, 0, format!("{T} stdout P a\n")).len(), 0);
    let within = feed(&mut state, 400, format!("{T} stderr F x\n"));
    assert_eq!(within, [format!("{T} stderr F x")]);
    let past = feed(&mut state, 1100, format!("{T} stderr F y\n"));
    assert_eq!(past, [format!("{T} stdout P a"), format!("{T} stderr F y")]);

    let mut state = FrameState::default();
    assert_eq!(feed(&mut state, 0, format!("{T} stdout P a\n")).len(), 0);
    assert_eq!(feed(&mut state, 100, format!("{T} stderr P b\n")).len(), 0);
    let both = feed(&mut state, 1200, format!("{T} stderr F c\n"));
    assert_eq!(
        both,
        [
            format!("{T} stdout P a"),
            format!("{T} stderr P b"),
            format!("{T} stderr F c"),
        ]
    );

    let mut state = FrameState::default();
    assert_eq!(feed(&mut state, 0, format!("{T} stderr P a\n")).len(), 0);
    assert_eq!(feed(&mut state, 100, format!("{T} stdout P b\n")).len(), 0);
    let both = feed(&mut state, 1200, format!("{T} stdout F c\n"));
    assert_eq!(
        both,
        [
            format!("{T} stderr P a"),
            format!("{T} stdout P b"),
            format!("{T} stdout F c"),
        ]
    );
}

/// One CRI line: its stream, flag, tags and message, or `None` for a line that
/// isn't a piece. This reads a line without the framer's own parts.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cri {
    time: String,
    stream: String,
    flag: char,
    tags: Vec<String>,
    message: String,
}

fn read_cri(line: &str) -> Option<Cri> {
    let (time, rest) = line.split_once(' ')?;
    let (stream, rest) = rest.split_once(' ')?;
    let (field, message) = rest.split_once(' ')?;
    let mut parts = field.split(':');
    let flag = match parts.next()? {
        "P" => 'P',
        "F" => 'F',
        _ => return None,
    };
    (!time.is_empty() && (stream == "stdout" || stream == "stderr")).then(|| Cri {
        time: time.to_owned(),
        stream: stream.to_owned(),
        flag,
        tags: parts.map(str::to_owned).collect(),
        message: message.to_owned(),
    })
}

/// The stream a line names in its first two words, when it names one.
fn named_stream(line: &str) -> Option<&'static str> {
    let (time, rest) = line.split_once(' ')?;
    let (stream, _) = rest.split_once(' ')?;
    match (time.is_empty(), stream) {
        (false, "stdout") => Some("stdout"),
        (false, "stderr") => Some("stderr"),
        _ => None,
    }
}

/// A line the reference model is holding.
#[derive(Clone)]
struct Held {
    time: String,
    stream: String,
    tags: Vec<String>,
    message: String,
    order: usize,
}

impl Held {
    /// The record this line is released as, marked `flag`.
    fn record(&self, flag: char) -> String {
        let tags = self.tags.iter().fold(String::new(), |mut s, t| {
            write!(s, ":{t}").unwrap();
            s
        });
        format!(
            "{} {} {flag}{tags} {}",
            self.time, self.stream, self.message
        )
    }
}

/// The records the container framer should give for `lines`, worked out one
/// record at a time from the rules in docs/framing.md and nothing of the
/// framer's code: the first piece's time and stream, every piece's tags in
/// order, the messages joined, `F` only when the last piece arrived, at most 64
/// tags and `max_bytes` bytes to a joined line, and a line that isn't a piece
/// after the lines it could have interrupted. No timer runs, so every held line
/// is released by the rules above or at the end, the earlier first.
fn expected_records(lines: &[&str], max_bytes: usize) -> Vec<String> {
    const MAX_TAGS: usize = 64;
    let stream_of = |name: &str| usize::from(name == "stderr");
    let mut out = Vec::new();
    let mut held: [Option<Held>; 2] = [None, None];
    let mut begun = 0;
    for line in lines {
        let Some(piece) = read_cri(line) else {
            let named = named_stream(line).map(stream_of);
            let mut open: Vec<Held> = (0..2)
                .filter(|&s| named.is_none_or(|n| n == s))
                .filter_map(|s| held[s].take())
                .collect();
            open.sort_by_key(|h| h.order);
            out.extend(open.iter().map(|h| h.record('P')));
            out.push((*line).to_owned());
            continue;
        };
        let slot = &mut held[stream_of(&piece.stream)];
        if let Some(run) = slot.as_mut() {
            let mut next = run.clone();
            next.tags.extend(piece.tags.iter().cloned());
            next.message.push_str(&piece.message);
            if next.record('P').len() > max_bytes || next.tags.len() > MAX_TAGS {
                out.push(run.record('P'));
                *slot = None;
            }
        }
        match slot {
            None if piece.flag == 'F' || line.len() > max_bytes || piece.tags.len() > MAX_TAGS => {
                out.push((*line).to_owned());
            }
            None => {
                *slot = Some(Held {
                    time: piece.time,
                    stream: piece.stream,
                    tags: piece.tags,
                    message: piece.message,
                    order: begun,
                });
                begun += 1;
            }
            Some(run) => {
                run.tags.extend(piece.tags);
                run.message.push_str(&piece.message);
                if piece.flag == 'F' {
                    out.push(run.record('F'));
                    *slot = None;
                }
            }
        }
    }
    let mut open: Vec<Held> = held.into_iter().flatten().collect();
    open.sort_by_key(|h| h.order);
    out.extend(open.iter().map(|h| h.record('P')));
    out
}

fn piece_strategy() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec!["2026-11-26T00:22:33Z", "2026-11-26T00:22:34.5Z"]),
        prop::sample::select(vec!["stdout", "stderr"]),
        prop::sample::select(vec!['P', 'P', 'F']),
        prop_oneof![
            8 => prop::collection::vec(
                prop::sample::select(vec!["", "a", "bb", "t1", "t1", "long-tag"]),
                0..5,
            ),
            1 => prop::collection::vec(prop::sample::select(vec!["", "a", "t1"]), 30..70),
        ],
        "[a-z ]{0,6}",
    )
        .prop_map(|(time, stream, flag, tags, message)| {
            let tags = tags.iter().fold(String::new(), |mut s, t| {
                write!(s, ":{t}").unwrap();
                s
            });
            format!("{time} {stream} {flag}{tags} {message}")
        })
}

fn line_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        9 => piece_strategy(),
        1 => prop::sample::select(vec![
            "2026-11-26T00:22:33Z stdout F:tag",
            "2026-11-26T00:22:33Z stderr P",
            "2026-11-26T00:22:33Z stderr P:a:b",
            "hello world",
            "2026-11-26T00:22:33Z other F x",
            "2026-11-26T00:22:33Z stdout X x",
            "2026-11-26T00:22:33Z stdout PP a",
            "x",
        ]).prop_map(str::to_owned),
    ]
}

proptest! {
    /// Random CRI streams, a last line cut at any byte, fed whole or in any
    /// groups of lines: the records are the ones `expected_records` works out,
    /// one by one, and the output is the same however the lines are grouped.
    /// Run `PROPTEST_CASES=1000000` for the long pass.
    #[test]
    fn a_cri_stream_joins_without_losing_or_reordering_a_byte(
        lines in prop::collection::vec(line_strategy(), 1..40),
        cut in any::<prop::sample::Index>(),
        max_bytes in prop::sample::select(vec![60_usize, 120, 1 << 20]),
        seed in any::<u64>(),
    ) {
        let mut text = lines.join("\n");
        text.push('\n');
        text.truncate(cut.index(text.len() + 1));
        let input: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
        let c = container(ContainerFormat::Cri, max_bytes);
        let whole = run(&c, &[text.as_bytes()]);
        prop_assert!(whole.errors.is_empty());
        // Whole lines in groups of 1 to 4.
        let mut state = seed | 1;
        let mut groups: Vec<String> = Vec::new();
        let mut rest = text.as_str();
        while !rest.is_empty() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let take = usize::try_from(state % 4).unwrap_or(0) + 1;
            let mut end = 0;
            for _ in 0..take {
                end += rest[end..].find('\n').map_or(rest.len() - end, |i| i + 1);
                if end == rest.len() { break; }
            }
            groups.push(rest[..end].to_owned());
            rest = &rest[end..];
        }
        let inputs: Vec<&[u8]> = groups.iter().map(String::as_bytes).collect();
        prop_assert_eq!(&run(&c, &inputs).records, &whole.records);

        let output: Vec<String> = whole
            .records
            .iter()
            .map(|r| String::from_utf8(r.clone()).unwrap())
            .collect();
        prop_assert_eq!(&output, &expected_records(&input, max_bytes));
        let out: Vec<&str> = output.iter().map(String::as_str).collect();
        for line in &out {
            prop_assert!(line.len() <= max_bytes || input.contains(line), "{} bytes", line.len());
        }
    }
}

/// The W3C framer and `format::w3c::W3c` read a line the same way: the same
/// names and values, a `-` empty, a quoted value whole, a repeated column kept.
#[cfg(all(feature = "format-w3c", feature = "format-ndjson"))]
#[test]
fn the_w3c_framer_and_the_w3c_reader_write_the_same_fields() {
    use crate::format::Formats;
    use crate::format::w3c::{W3c, W3cLine};
    use crate::parse::Fields;

    let rows: &[(&str, &str)] = &[
        ("#Fields: date time cs-method", "2026-12-05 10:00:00 GET"),
        (
            "#Fields: date cs-uri-query cs(User-Agent)",
            "2026-12-05 - -",
        ),
        (
            "#Fields: date cs(User-Agent) sc-status",
            r#"2026-12-05 "Mozilla/5.0 (X11; ""Linux"")" 200"#,
        ),
        ("#Fields: a a", "1 2"),
        ("#Fields: a.b c[d]", "1 2"),
        ("#Fields: a", r#""""#),
        (
            "#Software: Microsoft Internet Information Services 10.0\n#Fields: a b c",
            r#"";print(md5(x));$a=" "y z""#,
        ),
    ];
    let ndjson = ParsePlan::from_chain("ndjson", &Formats::stock()).unwrap();
    for (header, line) in rows {
        let lines: Vec<&[u8]> = (header.lines().chain([*line])).map(str::as_bytes).collect();
        let got = run(&FramingConfig::W3c, &lines);
        assert_eq!(got.records.len(), 1, "{line}: {got:?}");
        let mut framed = Fields::new();
        ndjson.parse(&got.records[0], &mut framed);

        let mut reader = W3c::new();
        let mut read = Fields::new();
        for directive in header.lines() {
            reader.line(directive.as_bytes(), &mut read).unwrap();
        }
        assert_eq!(
            reader
                .line(line.as_bytes(), &mut read)
                .map(|l| l != W3cLine::Directive),
            Ok(true)
        );

        let rows = |f: &Fields<'_>| -> Vec<(String, Vec<u8>)> {
            f.iter()
                .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
                .collect()
        };
        assert_eq!(rows(&framed), rows(&read), "{header} / {line}");
    }
}
