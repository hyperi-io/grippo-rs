// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/http.rs
// Purpose:   HTTP/1.x messages and RFC 822 header blocks: headers as fields, the body handed on
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! HTTP/1.x messages and RFC 822 header blocks, read with httparse.
//!
//! A message is an envelope: its start line and headers are fields, and its
//! body goes on to the next hop as [`Parsed::Body`], with the format
//! its `Content-Type` names.
//!
//! - A request writes `method`, `path` and `version`, a response `version`,
//!   `status` and `reason`. Each header writes `headers.<name>`, the name in
//!   lower case, its value borrowed. A repeated header writes again.
//! - `Content-Length` bounds the body, and one longer than the input is
//!   `Malformed`. A `1xx`, `204` or `304` response has no body, whatever the
//!   settings say: it is `Done` after its headers, and bytes after them are
//!   `Malformed`. A response to `HEAD`, or a capture cut short, has a length
//!   with no body behind it: `incomplete_body` hands on what is there, for a
//!   message that may carry a body. With no length the body runs to the end
//!   of the input.
//! - A chunked body can't be handed on as one span: the headers are written,
//!   `chunked` is `true`, and the parser returns [`Parsed::Done`].
//! - `headers` reads a header block alone, a blank line or the end of the
//!   input closing it, and checks no body: what follows is the body, whatever
//!   `Content-Length` says. A folded header line is `Malformed`.
//!
//! httparse is SIMD-tuned and well used, so grippo keeps no header scanner of
//! its own: headers are an envelope, read once a message.

use std::mem::MaybeUninit;

use httparse::{EMPTY_HEADER, Header, ParserConfig, Request, Response, Status};
use serde::{Deserialize, Serialize};

use crate::sub::core::Brief;
use crate::sub::core::fold::{ends_with_fold, find_fold};
use crate::sub::core::number::Number;
use crate::sub::core::path::key_part;
use crate::sub::core::tier::Tier;
use crate::sub::kernel::kernel::digits;
use crate::sub::kernel::kernel::lower::{FOLD_BYTES, lower_part};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// Most headers one message may hold.
pub const MAX_HEADERS: usize = 128;

/// An HTTP parser's settings. The name picks what it reads, `http` or `headers`, and a key other
/// than these settings is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct HttpConfig {
    /// Hand on the body that is there when it is shorter than
    /// `Content-Length`, for a response to `HEAD` or a capture cut short.
    /// Off, a short body is `Malformed`.
    pub incomplete_body: bool,
}

/// Why an [`HttpConfig`] didn't build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpConfigError {
    /// The name's format isn't `http` or `headers`.
    #[error("parser name {:?} is not `http` or `headers`, with or without an instance", Brief(.0))]
    Name(String),
}

/// What an [`Http`] parser reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpKind {
    /// An HTTP/1.x request or response, registered as `http`.
    Message,
    /// A header block alone, registered as `headers`.
    Headers,
}

/// The HTTP message parser.
#[derive(Debug, Clone)]
pub struct Http {
    kind: HttpKind,
    incomplete_body: bool,
    signature: Signature,
}

impl Http {
    /// A parser for `kind`.
    ///
    /// # Panics
    ///
    /// Never: an empty signature always builds.
    #[must_use]
    pub fn new(kind: HttpKind) -> Self {
        let signature = super::empty_signature();
        Self {
            kind,
            incomplete_body: false,
            signature,
        }
    }

    /// The parser for `name`, such as `headers:mail`, its format picking
    /// what it reads.
    ///
    /// # Errors
    ///
    /// [`HttpConfigError::Name`] for a name of another format.
    pub fn from_config(name: &str, config: &HttpConfig) -> Result<Self, HttpConfigError> {
        let kind = match crate::sub::parser::parse::format_of(name) {
            "http" => HttpKind::Message,
            "headers" => HttpKind::Headers,
            _ => return Err(HttpConfigError::Name(name.to_owned())),
        };
        Ok(Self {
            incomplete_body: config.incomplete_body,
            ..Self::new(kind)
        })
    }
}

/// The grippo parser for a body of media type `content_type`, when it is one
/// a layer reads.
#[must_use]
pub fn body_format(content_type: &[u8]) -> Option<&'static str> {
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
    let essence = content_type
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    find_fold(&KINDS, essence)
        .or_else(|| ends_with_fold(essence, b"+json").then_some("ndjson"))
        .or_else(|| ends_with_fold(essence, b"+xml").then_some("xml"))
}

/// Whether `input` opens as an HTTP/1.x message: `HTTP/` for a response, or
/// a method of capitals, hyphens in it, and a space for a request.
fn opens_http(input: &[u8]) -> bool {
    if input.starts_with(b"HTTP/") {
        return true;
    }
    let method = |b: &u8| b.is_ascii_uppercase() || *b == b'-';
    let end = input.iter().position(|b| !method(b)).unwrap_or_default();
    input.first() != Some(&b'-') && end > 0 && input[end] == b' '
}

const fn malformed(reason: &'static str) -> ParseError {
    ParseError::Malformed { offset: 0, reason }
}

const fn http_error(e: httparse::Error) -> ParseError {
    match e {
        httparse::Error::TooManyHeaders => ParseError::Limit {
            what: "more than 128 headers in one message",
        },
        _ => malformed("an HTTP message or header block that doesn't parse"),
    }
}

/// Write each header under `headers.`, returning the body's format and whether
/// it is chunked, and its declared length, unread under [`Bound::None`].
fn headers<'a>(
    list: &[Header<'a>],
    bound: Bound,
    out: &mut dyn FieldSink<'a>,
) -> Result<(Option<&'static str>, bool, Option<usize>), ParseError> {
    let (mut format, mut chunked, mut length) = (None, false, None);
    out.push_prefix("headers.");
    let mut buf = [0_u8; FOLD_BYTES];
    for h in list {
        let (name, plain) = lower_part(h.name, &mut buf);
        match &*name {
            "content-type" => format = body_format(h.value),
            "transfer-encoding" => {
                chunked |= h
                    .value
                    .split(|&b| b == b',')
                    .any(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked"));
            }
            "content-length" if bound != Bound::None => match (content_length(h.value), length) {
                (Some(n), None) => length = Some(n),
                (Some(n), Some(seen)) if n == seen => {}
                _ => {
                    out.pop_prefix();
                    return Err(malformed("a Content-Length that isn't one number"));
                }
            },
            _ => {}
        }
        let value = FieldValue::borrowed(h.value, Hint::Text);
        if plain {
            out.field(&name, value);
        } else {
            out.field(&key_part(name), value);
        }
    }
    out.pop_prefix();
    Ok((format, chunked, length))
}

/// A `Content-Length` value as `str::parse::<usize>` reads it: digits through
/// [`digits::read`], anything else (a leading `+`, 20 digits) through `parse`.
fn content_length(value: &[u8]) -> Option<usize> {
    let value = value.trim_ascii();
    digits::read(value).map_or_else(|| content_length_std(value), |n| usize::try_from(n).ok())
}

/// `str::parse::<usize>` for the text [`content_length`] leaves to it.
#[cold]
#[inline(never)]
fn content_length_std(value: &[u8]) -> Option<usize> {
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// How the body after a head is bounded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// A header block alone: what follows is the body.
    None,
    /// A `Content-Length` longer than the input is `Malformed`.
    Strict,
    /// A `Content-Length` longer than the input hands on what is there.
    Clamp,
}

/// Whether a response of `status` has no body, whatever its headers say.
const fn bodyless(status: u16) -> bool {
    matches!(status, 100..=199 | 204 | 304)
}

/// The body after the head of `head` bytes, as [`Parsed`].
fn body<'a>(
    input: &'a [u8],
    head: usize,
    (format, chunked, length): (Option<&'static str>, bool, Option<usize>),
    bound: Bound,
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    if chunked {
        out.field("chunked", FieldValue::borrowed(b"true", Hint::Bool));
        return Ok(Parsed::Done);
    }
    let end = match length {
        Some(n) if bound != Bound::None => {
            let end = head.saturating_add(n);
            if end > input.len() && bound == Bound::Strict {
                return Err(malformed("a body shorter than its Content-Length"));
            }
            end.min(input.len())
        }
        _ => input.len(),
    };
    if end == head {
        return Ok(Parsed::Done);
    }
    Ok(Parsed::Body {
        span: head..end,
        format,
    })
}

fn message<'a>(
    input: &'a [u8],
    incomplete_body: bool,
    out: &mut dyn FieldSink<'a>,
) -> Result<Parsed, ParseError> {
    let mut list = [MaybeUninit::<Header<'a>>::uninit(); MAX_HEADERS];
    let config = ParserConfig::default();
    let bound = if incomplete_body {
        Bound::Clamp
    } else {
        Bound::Strict
    };
    if input.starts_with(b"HTTP/") {
        let mut res = Response::new(&mut []);
        let Status::Complete(head) = config
            .parse_response_with_uninit_headers(&mut res, input, &mut list)
            .map_err(http_error)?
        else {
            return Err(malformed("an HTTP head with no blank line after it"));
        };
        write_version(res.version, out);
        if let Some(code) = res.code {
            out.number("status", Number::Int(i64::from(code)));
        }
        if let Some(reason) = res.reason {
            let reason = match reason.as_bytes() {
                b"" => reason_past_ascii(input),
                reason => reason,
            };
            out.field("reason", FieldValue::borrowed(reason, Hint::Text));
        }
        let found = headers(res.headers, bound, out)?;
        if res.code.is_some_and(bodyless) {
            return if head < input.len() {
                Err(malformed("bytes after a response that has no body"))
            } else {
                Ok(Parsed::Done)
            };
        }
        body(input, head, found, bound, out)
    } else {
        let mut req = Request::new(&mut []);
        let Status::Complete(head) = config
            .parse_request_with_uninit_headers(&mut req, input, &mut list)
            .map_err(http_error)?
        else {
            return Err(malformed("an HTTP head with no blank line after it"));
        };
        for (name, value) in [("method", req.method), ("path", req.path)] {
            if let Some(value) = value {
                out.field(name, FieldValue::borrowed(value.as_bytes(), Hint::Text));
            }
        }
        write_version(req.version, out);
        let found = headers(req.headers, bound, out)?;
        body(input, head, found, bound, out)
    }
}

/// The reason on the status line `input` opens with, which httparse gives as empty when it holds a
/// byte past ASCII.
fn reason_past_ascii(input: &[u8]) -> &[u8] {
    let line = input.split(|b| matches!(b, b'\r' | b'\n')).next();
    let mut parts = line.unwrap_or_default().splitn(3, |&b| b == b' ');
    parts.nth(2).unwrap_or_default()
}

fn write_version(minor: Option<u8>, out: &mut dyn FieldSink<'_>) {
    let version: &'static [u8] = match minor {
        Some(0) => b"1.0",
        Some(1) => b"1.1",
        _ => return,
    };
    out.field("version", FieldValue::borrowed(version, Hint::Text));
}

/// A header block alone. One the input ends without a blank line after is
/// read from a copy with the blank line added, its values still borrowed
/// from the input at the same offsets.
fn block<'a>(input: &'a [u8], out: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
    let mut list = [EMPTY_HEADER; MAX_HEADERS];
    if let Status::Complete((head, found)) =
        httparse::parse_headers(input, &mut list).map_err(http_error)?
    {
        let found = headers(found, Bound::None, out)?;
        return body(input, head, found, Bound::None, out);
    }
    let mut closed: Vec<u8> = Vec::with_capacity(input.len() + 2);
    closed.extend_from_slice(input);
    if !input.ends_with(b"\n") {
        closed.push(b'\n');
    }
    closed.push(b'\n');
    let mut list = [EMPTY_HEADER; MAX_HEADERS];
    let Status::Complete((_, found)) =
        httparse::parse_headers(&closed, &mut list).map_err(http_error)?
    else {
        return Err(malformed("a header block that doesn't end"));
    };
    let lent: Vec<Header<'a>> = found
        .iter()
        .map(|h| {
            let value = closed.subslice_range(h.value).unwrap_or_default();
            let end = value.end.min(input.len());
            Header {
                name: lend_name(input, closed.subslice_range(h.name.as_bytes())),
                value: &input[value.start.min(end)..end],
            }
        })
        .collect();
    let found = headers(&lent, Bound::None, out)?;
    body(input, input.len(), found, Bound::None, out)
}

/// The header name at `at`, read back from the input.
fn lend_name(input: &[u8], at: Option<std::range::Range<usize>>) -> &str {
    at.and_then(|at| input.get(at))
        .and_then(|n| std::str::from_utf8(n).ok())
        .unwrap_or_default()
}

impl Parser for Http {
    fn name(&self) -> &'static str {
        match self.kind {
            HttpKind::Message => "http",
            HttpKind::Headers => "headers",
        }
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        if self.kind == HttpKind::Message && !opens_http(input) {
            return Ok(Parsed::NoMatch);
        }
        let mark = out.mark();
        let read = match self.kind {
            HttpKind::Message => message(input, self.incomplete_body, out),
            HttpKind::Headers => block(input, out),
        };
        if read.is_err() {
            out.rollback(mark);
        }
        read
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    type Want = Result<
        (
            &'static [(&'static str, &'static str)],
            Option<(&'static str, Option<&'static str>)>,
        ),
        &'static str,
    >;

    fn read(kind: HttpKind, input: &[u8]) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        out.push_prefix("outer.");
        let got = Http::new(kind).parse(input, &mut out);
        out.pop_prefix();
        out.field("after", FieldValue::borrowed(b"1", Hint::Int));
        let mut rows: Vec<(String, String)> = out
            .iter()
            .enumerate()
            .map(|(i, (n, v))| {
                assert!(out.lent_at(i) || n == "outer.status", "{n} copied");
                (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned())
            })
            .collect();
        assert_eq!(rows.pop().map(|r| r.0), Some("after".to_owned()));
        (got, rows)
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one table of messages")]
    fn messages_write_their_head_and_hand_on_the_body() {
        let cases: &[(HttpKind, &[u8], Want)] = &[
            (
                HttpKind::Message,
                b"POST /api/v1?x=1 HTTP/1.1\r\nHost: web01\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 7\r\nX-A: 1\r\nx-a: 2\r\n\r\n{\"a\":1}tail",
                Ok((
                    &[
                        ("outer.method", "POST"),
                        ("outer.path", "/api/v1?x=1"),
                        ("outer.version", "1.1"),
                        ("outer.headers.host", "web01"),
                        ("outer.headers.content-type", "application/json; charset=utf-8"),
                        ("outer.headers.content-length", "7"),
                        ("outer.headers.x-a", "1"),
                        ("outer.headers.x-a", "2"),
                    ],
                    Some(("{\"a\":1}", Some("ndjson"))),
                )),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.0 404 Not Found\nContent-Type: text/xml\n\n<a/>",
                Ok((
                    &[
                        ("outer.version", "1.0"),
                        ("outer.status", "404"),
                        ("outer.reason", "Not Found"),
                        ("outer.headers.content-type", "text/xml"),
                    ],
                    Some(("<a/>", Some("xml"))),
                )),
            ),
            (
                HttpKind::Message,
                b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
                Ok((
                    &[("outer.method", "GET"), ("outer.path", "/"), ("outer.version", "1.1"), ("outer.headers.host", "h")],
                    None,
                )),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                Ok((
                    &[
                        ("outer.version", "1.1"),
                        ("outer.status", "200"),
                        ("outer.reason", "OK"),
                        ("outer.headers.transfer-encoding", "gzip, chunked"),
                        ("outer.chunked", "true"),
                    ],
                    None,
                )),
            ),
            (
                HttpKind::Headers,
                b"From: a@example.com\r\nSubject: hi\r\nContent-Type: text/csv\r\n\r\na,b\r\n",
                Ok((
                    &[
                        ("outer.headers.from", "a@example.com"),
                        ("outer.headers.subject", "hi"),
                        ("outer.headers.content-type", "text/csv"),
                    ],
                    Some(("a,b\r\n", Some("csv"))),
                )),
            ),
            (
                HttpKind::Headers,
                b"Received: by mx1\nX-Spam: no",
                Ok((&[("outer.headers.received", "by mx1"), ("outer.headers.x-spam", "no")], None)),
            ),
            // SSDP's search, one of the methods with a hyphen.
            (
                HttpKind::Message,
                b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\n\r\n",
                Ok((
                    &[
                        ("outer.method", "M-SEARCH"),
                        ("outer.path", "*"),
                        ("outer.version", "1.1"),
                        ("outer.headers.host", "239.255.255.250:1900"),
                        ("outer.headers.st", "ssdp:all"),
                    ],
                    None,
                )),
            ),
            (HttpKind::Message, b"-X / HTTP/1.1\r\n\r\n", Err("no match")),
            // A reason past ASCII, in UTF-8 and in Latin-1, and none.
            (
                HttpKind::Message,
                "HTTP/1.1 200 R\u{e9}ussi\r\n\r\n".as_bytes(),
                Ok((
                    &[("outer.version", "1.1"), ("outer.status", "200"), ("outer.reason", "R\u{e9}ussi")],
                    None,
                )),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 404 Non trouv\xe9\n\n",
                Ok((
                    &[("outer.version", "1.1"), ("outer.status", "404"), ("outer.reason", "Non trouv\u{fffd}")],
                    None,
                )),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 200\r\n\r\n",
                Ok((&[("outer.version", "1.1"), ("outer.status", "200"), ("outer.reason", "")], None)),
            ),
            (HttpKind::Message, b"hello world", Err("no match")),
            (HttpKind::Message, b"get / HTTP/1.1\r\n\r\n", Err("no match")),
            (HttpKind::Message, b"GET / HTTP/1.1\r\nHost: h\r\n", Err("malformed")),
            (HttpKind::Message, b"GET / HTTP/9.9\r\n\r\n", Err("malformed")),
            (HttpKind::Message, b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n", Err("malformed")),
            // A length past the input is malformed for a request and an
            // ordinary response, and a header block checks none.
            (
                HttpKind::Message,
                b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nshort",
                Err("malformed"),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1234\r\n\r\n",
                Err("malformed"),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
                Err("malformed"),
            ),
            // A response that has no body takes no length check and hands on none.
            (
                HttpKind::Message,
                b"HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\nabc",
                Err("malformed"),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 304 Not Modified\r\n\r\n\r\n",
                Err("malformed"),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\n",
                Ok((
                    &[
                        ("outer.version", "1.1"),
                        ("outer.status", "204"),
                        ("outer.reason", "No Content"),
                        ("outer.headers.content-length", "12"),
                    ],
                    None,
                )),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n",
                Ok((
                    &[
                        ("outer.version", "1.1"),
                        ("outer.status", "304"),
                        ("outer.reason", "Not Modified"),
                        ("outer.headers.content-length", "12"),
                    ],
                    None,
                )),
            ),
            (
                HttpKind::Message,
                b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 12\r\n\r\n",
                Ok((
                    &[
                        ("outer.version", "1.1"),
                        ("outer.status", "101"),
                        ("outer.reason", "Switching Protocols"),
                        ("outer.headers.content-length", "12"),
                    ],
                    None,
                )),
            ),
            // The whole body at its length is read as it was.
            (
                HttpKind::Message,
                b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nshort",
                Ok((
                    &[
                        ("outer.method", "POST"),
                        ("outer.path", "/"),
                        ("outer.version", "1.1"),
                        ("outer.headers.content-length", "5"),
                    ],
                    Some(("short", None)),
                )),
            ),
            // A length is read as `str::parse::<usize>` reads it: a sign, leading zeros past 19
            // digits and a letter or an overflow included.
            (
                HttpKind::Message,
                b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\nshort",
                Ok((
                    &[
                        ("outer.method", "POST"),
                        ("outer.path", "/"),
                        ("outer.version", "1.1"),
                        ("outer.headers.content-length", "+5"),
                    ],
                    Some(("short", None)),
                )),
            ),
            (
                HttpKind::Message,
                b"POST / HTTP/1.1\r\nContent-Length: 000000000000000000005\r\n\r\nshort",
                Ok((
                    &[
                        ("outer.method", "POST"),
                        ("outer.path", "/"),
                        ("outer.version", "1.1"),
                        ("outer.headers.content-length", "000000000000000000005"),
                    ],
                    Some(("short", None)),
                )),
            ),
            (
                HttpKind::Message,
                b"POST / HTTP/1.1\r\nContent-Length: 5x\r\n\r\nshort",
                Err("malformed"),
            ),
            (
                HttpKind::Message,
                b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\nshort",
                Err("malformed"),
            ),
            (
                HttpKind::Headers,
                b"Content-Type: application/json\nContent-Length: 42",
                Ok((
                    &[
                        ("outer.headers.content-type", "application/json"),
                        ("outer.headers.content-length", "42"),
                    ],
                    None,
                )),
            ),
            // A header block enforces no length, so one that is no number is text.
            (
                HttpKind::Headers,
                b"Content-Length: unknown\r\nContent-Length: 2\r\n\r\nabc",
                Ok((
                    &[
                        ("outer.headers.content-length", "unknown"),
                        ("outer.headers.content-length", "2"),
                    ],
                    Some(("abc", None)),
                )),
            ),
            // A header name holding a `.` is one name part, not two.
            (
                HttpKind::Headers,
                b"X.Custom: 1\nX-A: 2",
                Ok((
                    &[
                        ("outer.headers[\"x.custom\"]", "1"),
                        ("outer.headers.x-a", "2"),
                    ],
                    None,
                )),
            ),
            (HttpKind::Message, b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", Err("malformed")),
            (HttpKind::Headers, b"Subject: a\r\n folded\r\n\r\n", Err("malformed")),
        ];
        for &(kind, input, want) in cases {
            let shown = String::from_utf8_lossy(input);
            let (got, rows) = read(kind, input);
            match (got, want) {
                (Ok(parsed), Ok((fields, body))) => {
                    let rows: Vec<(&str, &str)> =
                        rows.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                    assert_eq!(rows, fields, "{shown}");
                    let got = match parsed {
                        Parsed::Body { span, format } => {
                            Some((std::str::from_utf8(&input[span]).unwrap(), format))
                        }
                        Parsed::Done => None,
                        other => panic!("{shown}: {other:?}"),
                    };
                    assert_eq!(got, body, "{shown}");
                }
                (Ok(Parsed::NoMatch), Err("no match"))
                | (Err(ParseError::Malformed { .. }), Err("malformed")) => {
                    assert!(rows.is_empty(), "{shown} wrote {rows:?}");
                }
                (got, want) => panic!("{shown}: {got:?}, want {want:?}"),
            }
        }
    }

    /// `incomplete_body` hands on what is there where a length is not met,
    /// for a response to `HEAD` and a capture cut short.
    #[test]
    fn incomplete_body_hands_on_a_short_body() {
        let http = Http::from_config(
            "http",
            &HttpConfig {
                incomplete_body: true,
                ..HttpConfig::default()
            },
        )
        .unwrap();
        for (input, body) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"[..],
                None,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nshort",
                Some("short"),
            ),
        ] {
            let mut out = Fields::new();
            let parsed = http.parse(input, &mut out).unwrap();
            let got = match parsed {
                Parsed::Body { span, .. } => Some(std::str::from_utf8(&input[span]).unwrap()),
                Parsed::Done => None,
                other => panic!("{other:?}"),
            };
            assert_eq!(got, body, "{}", String::from_utf8_lossy(input));
        }
        let strict = Http::new(HttpKind::Message);
        let mut out = Fields::new();
        assert!(
            strict
                .parse(
                    b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nshort",
                    &mut out
                )
                .is_err()
        );
    }

    /// `incomplete_body` relaxes the length check of a message that may carry
    /// a body, and a response that has none stays bodyless.
    #[test]
    fn incomplete_body_leaves_a_bodyless_status_bodyless() {
        let http = Http::from_config(
            "http",
            &HttpConfig {
                incomplete_body: true,
                ..HttpConfig::default()
            },
        )
        .unwrap();
        for status in ["100 Continue", "204 No Content", "304 Not Modified"] {
            let bare = format!("HTTP/1.1 {status}\r\nContent-Length: 12\r\n\r\n");
            let mut out = Fields::new();
            assert_eq!(http.parse(bare.as_bytes(), &mut out).unwrap(), Parsed::Done);
            let trailing = format!("{bare}abc");
            let mut out = Fields::new();
            assert!(
                matches!(
                    http.parse(trailing.as_bytes(), &mut out),
                    Err(ParseError::Malformed { .. })
                ),
                "{status}"
            );
        }
    }

    /// The status is a number, and its text is the one a plain sink holds.
    #[test]
    fn the_status_is_written_natively() {
        let http = Http::new(HttpKind::Message);
        for (head, status) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], 200),
            (b"HTTP/1.0 404 Not Found\r\n\r\n", 404),
        ] {
            let numbers = crate::sub::formats::format::native_sink::agree(&http, head);
            assert_eq!(numbers, [Number::Int(status)]);
        }
        let request =
            crate::sub::formats::format::native_sink::agree(&http, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(request.len(), 0);
    }

    #[test]
    fn too_many_headers_is_a_limit() {
        let mut msg = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            msg.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        msg.extend_from_slice(b"\r\n");
        let (got, rows) = read(HttpKind::Message, &msg);
        assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
        assert_eq!(rows.len(), 0);
    }

    /// Every header name in the `http` corpus files reads the same through
    /// the stack fold as through a lower-case copy and `key_part`.
    #[test]
    fn header_names_fold_as_a_heap_copy_does() {
        let mut buf = [0_u8; FOLD_BYTES];
        let mut seen = 0;
        for (_, _, body) in grippo_testkit::corpus::files("http") {
            for head in String::from_utf8_lossy(&body).split("\n\n") {
                let message = format!("{head}\n\n");
                let mut list = [EMPTY_HEADER; MAX_HEADERS];
                let names: Vec<&str> = if message.starts_with("HTTP/") {
                    let mut res = Response::new(&mut list);
                    match res.parse(message.as_bytes()) {
                        Ok(Status::Complete(_)) => res.headers.iter().map(|h| h.name).collect(),
                        _ => continue,
                    }
                } else {
                    let mut req = Request::new(&mut list);
                    match req.parse(message.as_bytes()) {
                        Ok(Status::Complete(_)) => req.headers.iter().map(|h| h.name).collect(),
                        _ => continue,
                    }
                };
                for name in names {
                    let (lowered, plain) = lower_part(name, &mut buf);
                    let part = if plain { lowered } else { key_part(lowered) };
                    assert_eq!(part, key_part(name.to_ascii_lowercase().into()), "{name}");
                    seen += 1;
                }
            }
        }
        assert!(seen >= 24, "{seen} header names in the corpus");
    }

    #[test]
    fn content_types_name_the_body_format() {
        for (ct, want) in [
            (&b"application/json"[..], Some("ndjson")),
            (b"Application/Problem+JSON; charset=utf-8", Some("ndjson")),
            (b"application/atom+xml", Some("xml")),
            (b"application/x-msgpack", Some("msgpack")),
            (b"text/plain", None),
            (b"", None),
        ] {
            assert_eq!(body_format(ct), want, "{}", String::from_utf8_lossy(ct));
        }
    }
}
