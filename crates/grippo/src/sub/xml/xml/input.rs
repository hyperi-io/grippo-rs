// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/input.rs
// Purpose:   Bytes as they arrive, turned to UTF-8 by the declared encoding
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first bytes decide the encoding: a UTF-16 byte order mark, else the XML
//! declaration's `encoding`, else UTF-8. A document in another encoding is
//! decoded as it streams, its declaration dropped since it no longer describes
//! the bytes. A byte sequence that doesn't decode is an error, never replaced.

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::sub::xml::charset::{Charset, OnMalformed, TranscodeError, Transcoder};

use super::XmlError;

/// The longest XML declaration read before deciding.
const DECL_MAX: usize = 1024;

#[derive(Debug)]
pub(super) enum Input {
    /// Not yet decided: the bytes so far.
    Sniff(Vec<u8>),
    /// UTF-8, passed through.
    Utf8,
    /// Another encoding, decoded as it arrives. `strip` while the decoded
    /// text may still open with the declaration.
    Decode { decoder: Transcoder, strip: bool },
    /// The document has ended.
    Done,
}

impl Input {
    /// Append `chunk`, as UTF-8, to `buf`. `last` when no more will come.
    /// `max` is the record cap, reported when a chunk is too long to decode.
    /// On an error `buf` holds what decoded before it.
    pub fn push(
        &mut self,
        chunk: &[u8],
        last: bool,
        buf: &mut Vec<u8>,
        max: usize,
    ) -> Result<(), XmlError> {
        if let Self::Sniff(raw) = self {
            raw.extend_from_slice(chunk);
            let Some(decided) = sniff(raw, last)? else {
                return Ok(());
            };
            let raw = std::mem::take(raw);
            *self = decided;
            return self.push(&raw, last, buf, max);
        }
        match self {
            Self::Done if !chunk.is_empty() => return Err(XmlError::Finished),
            Self::Sniff(_) | Self::Utf8 | Self::Done => buf.extend_from_slice(chunk),
            Self::Decode { decoder, strip } => {
                let seen = buf.len();
                let decoded = transcode(decoder, chunk, last, buf, max);
                // Until the declaration is dropped nothing is read, so it
                // sits at the start of the buffer.
                if *strip && !buf.is_empty() {
                    *strip = !drop_declaration(buf, seen, last);
                }
                decoded?;
            }
        }
        if last {
            *self = Self::Done;
        }
        Ok(())
    }
}

/// The encoding, once the first bytes say. `None` asks for more.
pub(super) fn sniff(raw: &[u8], last: bool) -> Result<Option<Input>, XmlError> {
    let decode = |charset: Charset| Input::Decode {
        decoder: Transcoder::new(charset, OnMalformed::Reject),
        strip: true,
    };
    match raw {
        [0xFF, 0xFE, ..] => return Ok(Some(decode(Charset::UTF_16LE))),
        [0xFE, 0xFF, ..] => return Ok(Some(decode(Charset::UTF_16BE))),
        [_] | [] if !last => return Ok(None),
        _ => {}
    }
    if !raw.starts_with(b"<?xml") {
        return Ok((last || raw.len() >= 5 || !b"<?xml".starts_with(raw)).then_some(Input::Utf8));
    }
    let Some(end) = memchr::memmem::find(raw, b"?>") else {
        return Ok((last || raw.len() > DECL_MAX).then_some(Input::Utf8));
    };
    let Some(label) = declared(&raw[..end + 2]) else {
        return Ok(Some(Input::Utf8));
    };
    match Charset::for_label(&label) {
        Some(charset) if charset == Charset::UTF_8 => Ok(Some(Input::Utf8)),
        Some(charset) => Ok(Some(decode(charset))),
        None => Err(XmlError::Encoding { label }),
    }
}

/// The encoding `decl` declares, when it is an XML declaration and no other
/// instruction.
fn declared(decl: &[u8]) -> Option<String> {
    let Ok(Event::Decl(decl)) = Reader::from_reader(decl).read_event() else {
        return None;
    };
    Some(decl.encoding()?.ok()?.into_owned())
}

/// Decode `src` onto the end of `buf`.
fn transcode(
    decoder: &mut Transcoder,
    src: &[u8],
    last: bool,
    buf: &mut Vec<u8>,
    max: usize,
) -> Result<(), XmlError> {
    decoder.push(src, last, buf).map_err(|e| match e {
        TranscodeError::Malformed { charset, offset } => XmlError::Malformed {
            offset,
            reason: format!("bytes that don't decode as {charset}"),
        },
        TranscodeError::TooLarge => XmlError::RecordTooLarge { max },
        TranscodeError::Finished => XmlError::Finished,
    })
}

/// Drop a leading XML declaration from `buf`. `true` once settled: dropped,
/// or the text clearly holds none. The first `seen` bytes held no end.
fn drop_declaration(buf: &mut Vec<u8>, seen: usize, last: bool) -> bool {
    let text = &buf[..];
    if !text.starts_with(b"<?xml") {
        return last || text.len() >= 5 || !b"<?xml".starts_with(text);
    }
    let from = seen.saturating_sub(1);
    #[cfg(test)]
    super::stream::READ.set(super::stream::READ.get() + text.len() - from);
    let close = memchr::memmem::find(&text[from..], b"?>");
    close.map_or(last, |end| {
        buf.drain(..from + end + 2);
        true
    })
}
