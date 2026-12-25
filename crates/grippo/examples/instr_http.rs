// Project:   grippo
// File:      crates/grippo/examples/instr_http.rs
// Purpose:   The HTTP parser against httparse, the crate it wraps, over the corpus messages
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One iteration reads every HTTP message in the corpus files tagged `http`
//! and sums the bytes of its fields:
//!
//! - `grippo`: `Http` reading a message, a body shorter than its
//!   `Content-Length` handed on.
//! - `httparse`: the crate alone writing the same fields to the same sink,
//!   header names lower-cased into one reused buffer.
//!
//! A message is a block between blank lines that httparse reads as a
//! complete request or response head. Before either arm runs, the two are
//! held to the same fields. Run `instr_http grippo 100000` under
//! `perf stat -e instructions:u`, or
//! `scripts/bench_optimised.py --instructions instr_http --features format-http`.

#![allow(
    clippy::unwrap_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/count.rs"]
mod count;
#[path = "common/instr.rs"]
mod instr;

use std::borrow::Cow;
use std::hint::black_box;
use std::process::ExitCode;

use count::{Collect, Count};
use grippo::format::http::{Http, HttpConfig, MAX_HEADERS};
use grippo::number::Number;
use grippo::parse::{FieldSink, FieldValue, Hint, Parsed, Parser};
use grippo::path::key_part;
use grippo_testkit::corpus;
use httparse::{EMPTY_HEADER, Header, Request, Response};
use instr::{Arm, Iteration};

fn complete(message: &[u8]) -> bool {
    let mut list = [EMPTY_HEADER; MAX_HEADERS];
    let status = if message.starts_with(b"HTTP/") {
        Response::new(&mut list).parse(message)
    } else {
        Request::new(&mut list).parse(message)
    };
    status.is_ok_and(|s| s.is_complete())
}

fn messages() -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    for (_, _, body) in corpus::files("http") {
        for head in String::from_utf8(body).unwrap().split("\n\n") {
            let message = format!("{head}\n\n").into_bytes();
            if complete(&message) {
                messages.push(message);
            }
        }
    }
    messages
}

fn parser() -> Http {
    let mut config = HttpConfig::default();
    config.incomplete_body = true;
    Http::from_config("http", &config).unwrap()
}

/// The body format a media type names, matched without a lowercase copy.
fn body_kind(content_type: &[u8]) -> Option<&'static str> {
    const KINDS: [(&[u8], &str); 15] = [
        (b"application/json", "ndjson"),
        (b"application/x-ndjson", "ndjson"),
        (b"application/jsonl", "ndjson"),
        (b"application/xml", "xml"),
        (b"text/xml", "xml"),
        (b"text/csv", "csv"),
        (b"application/yaml", "yaml"),
        (b"application/x-yaml", "yaml"),
        (b"text/yaml", "yaml"),
        (b"application/toml", "toml"),
        (b"application/msgpack", "msgpack"),
        (b"application/x-msgpack", "msgpack"),
        (b"application/vnd.msgpack", "msgpack"),
        (b"application/x-protobuf", "protobuf"),
        (b"application/protobuf", "protobuf"),
    ];
    let essence = content_type.split(|&b| b == b';').next()?.trim_ascii();
    let ends = |suffix: &[u8]| {
        essence.len() >= suffix.len()
            && essence[essence.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    KINDS
        .iter()
        .find(|(name, _)| essence.eq_ignore_ascii_case(name))
        .map(|&(_, kind)| kind)
        .or_else(|| ends(b"+json").then_some("ndjson"))
        .or_else(|| ends(b"+xml").then_some("xml"))
}

/// What the headers say of the body: its format, whether it is chunked, and
/// its length.
type Found = (Option<&'static str>, bool, Option<usize>);

/// Writes each header as grippo does and reads the three that bound the body.
/// `None` for a `Content-Length` that isn't one number.
fn write_headers<'a>(
    list: &[Header<'a>],
    name: &mut String,
    out: &mut dyn FieldSink<'a>,
) -> Option<Found> {
    let (mut kind, mut chunked, mut length) = (None, false, None);
    out.push_prefix("headers.");
    for h in list {
        name.clear();
        name.push_str(h.name);
        name.make_ascii_lowercase();
        match name.as_str() {
            "content-type" => kind = body_kind(h.value),
            "transfer-encoding" => {
                chunked |= h
                    .value
                    .split(|&b| b == b',')
                    .any(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked"));
            }
            "content-length" => {
                let n = std::str::from_utf8(h.value.trim_ascii())
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok());
                match (n, length) {
                    (Some(n), None) => length = Some(n),
                    (Some(n), Some(seen)) if n == seen => {}
                    _ => return None,
                }
            }
            _ => {}
        }
        out.field(
            &key_part(Cow::Borrowed(name.as_str())),
            FieldValue::borrowed(h.value, Hint::Text),
        );
    }
    out.pop_prefix();
    Some((kind, chunked, length))
}

/// The body after a head of `head` bytes, a `Content-Length` past the end
/// clamped to the message.
fn body(
    message: &[u8],
    head: usize,
    (kind, chunked, length): Found,
    out: &mut dyn FieldSink<'_>,
) -> Parsed {
    if chunked {
        out.field("chunked", FieldValue::borrowed(b"true", Hint::Bool));
        return Parsed::Done;
    }
    let end = length.map_or(message.len(), |n| head.saturating_add(n).min(message.len()));
    if end == head {
        return Parsed::Done;
    }
    Parsed::Body {
        span: head..end,
        format: kind,
    }
}

fn version(minor: Option<u8>) -> &'static [u8] {
    if minor == Some(0) { b"1.0" } else { b"1.1" }
}

/// One message through httparse alone, into `out`.
fn httparse_read<'a>(message: &'a [u8], name: &mut String, out: &mut dyn FieldSink<'a>) -> Parsed {
    let mut list = [EMPTY_HEADER; MAX_HEADERS];
    if message.starts_with(b"HTTP/") {
        let mut res = Response::new(&mut list);
        let head = res.parse(message).unwrap().unwrap();
        out.field(
            "version",
            FieldValue::borrowed(version(res.version), Hint::Text),
        );
        let code = res.code.unwrap();
        out.number("status", Number::Int(i64::from(code)));
        let reason = res.reason.unwrap().as_bytes();
        out.field("reason", FieldValue::borrowed(reason, Hint::Text));
        let found = write_headers(res.headers, name, out).unwrap();
        if matches!(code, 100..=199 | 204 | 304) {
            assert_eq!(head, message.len(), "bytes after a response with no body");
            return Parsed::Done;
        }
        body(message, head, found, out)
    } else {
        let mut req = Request::new(&mut list);
        let head = req.parse(message).unwrap().unwrap();
        out.field(
            "method",
            FieldValue::borrowed(req.method.unwrap().as_bytes(), Hint::Text),
        );
        out.field(
            "path",
            FieldValue::borrowed(req.path.unwrap().as_bytes(), Hint::Text),
        );
        out.field(
            "version",
            FieldValue::borrowed(version(req.version), Hint::Text),
        );
        let found = write_headers(req.headers, name, out).unwrap();
        body(message, head, found, out)
    }
}

/// Holds httparse alone to grippo's fields and outcome, message by message, before
/// either arm is counted.
fn same_fields() {
    let (http, messages) = (parser(), messages());
    assert_ne!(messages.len(), 0, "the corpus has no input");
    let mut name = String::new();
    for message in &messages {
        let (mut ours, mut theirs) = (Collect::default(), Collect::default());
        let parsed = http.parse(message, &mut ours).unwrap();
        let read = httparse_read(message, &mut name, &mut theirs);
        let shown = String::from_utf8_lossy(message);
        assert_eq!(ours, theirs, "{shown}");
        assert_eq!(parsed, read, "{shown}");
    }
}

fn main() -> ExitCode {
    corpus::committed_only();
    same_fields();
    let arms = vec![
        Arm::new("grippo", || {
            let (http, messages) = (parser(), messages());
            eprintln!("grippo reads {} messages", messages.len());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for message in &messages {
                    black_box(http.parse(message, &mut out).unwrap());
                }
                out.0
            });
            iteration
        }),
        Arm::new("httparse", || {
            let (messages, mut name) = (messages(), String::new());
            eprintln!("httparse reads {} messages", messages.len());
            let iteration: Iteration = Box::new(move |_| {
                let mut out = Count::default();
                for message in &messages {
                    black_box(httparse_read(message, &mut name, &mut out));
                }
                out.0
            });
            iteration
        }),
    ];
    instr::run("instr_http", &arms)
}
