// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/held.rs
// Purpose:   JSON held in a string, scrubbed through the JSON layer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A JSON document held in a string, as the `{\"password\":\"x\"}` of
//! `{"msg":"{\"password\":\"x\"}"}`, is scrubbed through the JSON layer and
//! written back in the string's own escaping, out of sight of the text layers.

use std::ops::Range;

use memchr::memmem;

use super::closed::Unread;
use super::field::backslash_run;
use super::record::EditMiss;
use super::{Report, ScrubScratch, Scrubber};
use crate::sub::json::json::depth_within;

/// The deepest a held document is read through the JSON layer, a document in
/// a string in a string counting two. A deeper one is read as text.
const HELD_DEPTH_MAX: u8 = 8;

/// The nesting bound a held document is read under, as any untrusted JSON.
const HELD_NESTING_MAX: usize = 64;

/// The private-use character that opens a placeholder, then one character a
/// hex digit of its index, then [`PLACE_CLOSE`].
const PLACE_OPEN: char = '\u{E000}';

/// The character after a placeholder's digits.
const PLACE_CLOSE: char = '\u{E011}';

/// What [`Scrubber::whole_document`] makes of a text.
pub(super) enum Whole {
    /// It isn't a JSON document whole.
    NotDocument,
    /// It is one, and the JSON layer leaves it as it was.
    Kept,
    /// It is one, and this is what the JSON layer writes.
    Scrubbed(Vec<u8>),
}

/// A text with each held document's contents set aside behind a placeholder.
pub(super) struct Held {
    /// The text, each held document's contents replaced by its placeholder.
    text: Vec<u8>,
    /// Each held document's contents as they go back, and whether the JSON
    /// layer changed them.
    contents: Vec<(Vec<u8>, bool)>,
}

impl Held {
    /// The text the other layers read.
    pub(super) fn text(&self) -> &[u8] {
        &self.text
    }

    /// What the layers wrote over [`Held::text`], `None` for nothing, with each
    /// held document's contents back at its placeholder, or `None` when
    /// nothing changed. A placeholder a layer masked stays masked.
    pub(super) fn restore(&self, layered: Option<&[u8]>) -> Option<Vec<u8>> {
        if layered.is_none() && !self.contents.iter().any(|(_, changed)| *changed) {
            return None;
        }
        let base = layered.unwrap_or(&self.text);
        let room: usize = self.contents.iter().map(|(content, _)| content.len()).sum();
        let mut out = Vec::with_capacity(base.len() + room);
        let mut copied = 0;
        let mut place = String::new();
        for (k, (content, _)) in self.contents.iter().enumerate() {
            place.clear();
            placeholder(k, &mut place);
            if let Some(at) = memmem::find(&base[copied..], place.as_bytes()) {
                out.extend_from_slice(&base[copied..copied + at]);
                out.extend_from_slice(content);
                copied += at + place.len();
            }
        }
        out.extend_from_slice(&base[copied..]);
        Some(out)
    }
}

/// Whether `text` opens with `{` or `[` past white space, as a JSON document whole does.
#[inline]
pub(super) const fn opens_document(text: &[u8]) -> bool {
    matches!(text.trim_ascii_start().first(), Some(b'{' | b'['))
}

/// Appends the placeholder of the `k`th held document to `out`.
fn placeholder(k: usize, out: &mut String) {
    out.push(PLACE_OPEN);
    let digits = k.bit_width().div_ceil(4).max(1);
    for shift in (0..digits).rev() {
        let digit = u32::try_from((k >> (4 * shift)) & 0xf).unwrap_or(0);
        out.push(char::from_u32(0xE001 + digit).unwrap_or(PLACE_CLOSE));
    }
    out.push(PLACE_CLOSE);
}

/// Whether `text` holds a character a placeholder is made of.
fn holds_placeholder_chars(text: &[u8]) -> bool {
    // U+E000 to U+E011 encode as EE 80 80 to EE 80 91.
    memchr::memchr_iter(0xEE, text).any(|at| {
        text.get(at + 1) == Some(&0x80)
            && text
                .get(at + 2)
                .is_some_and(|&b| (0x80..=0x91).contains(&b))
    })
}

impl Scrubber {
    /// `text` with each of its strings that holds a JSON document set aside,
    /// each decoded and scrubbed through the JSON layer, or `None` when it
    /// holds none.
    pub(super) fn held_documents(
        &self,
        text: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Held> {
        // A string with no escape reads the same decoded, so a text with no `\` holds none.
        if scratch.held_depth >= HELD_DEPTH_MAX || memchr::memchr(b'\\', text).is_none() {
            return None;
        }
        let mut held = Held {
            text: Vec::new(),
            contents: Vec::new(),
        };
        let mut copied = 0;
        let mut from = 0;
        let mut place = String::new();
        let mut checked = false;
        // A held document opens its string with `{` or `[`, so only those bytes are looked at.
        while let Some(at) = memchr::memchr2(b'{', b'[', &text[from..]).map(|i| from + i) {
            from = at + 1;
            let Some(open) = string_open_before(text, copied, at) else {
                continue;
            };
            if !checked {
                if holds_placeholder_chars(text) {
                    return None;
                }
                checked = true;
            }
            let Some(close) = string_close(text, open + 1) else {
                continue;
            };
            let content = &text[open + 1..close];
            // A string before a separator is a key, which the text layers read as one.
            let after = text[close + 1..].trim_ascii_start();
            if after.starts_with(b":") || after.starts_with(b"=") {
                from = close + 1;
                continue;
            }
            let Some(scrubbed) = self.held_content(content, scratch, report) else {
                continue;
            };
            let changed = scrubbed != content;
            place.clear();
            placeholder(held.contents.len(), &mut place);
            held.text.extend_from_slice(&text[copied..=open]);
            held.text.extend_from_slice(place.as_bytes());
            held.contents.push((scrubbed, changed));
            copied = close;
            from = close + 1;
        }
        if held.contents.is_empty() {
            return None;
        }
        held.text.extend_from_slice(&text[copied..]);
        Some(held)
    }

    /// `text`, a record's value or a held string's decoded text, scrubbed
    /// through the JSON layer when it is a JSON document whole.
    pub(super) fn whole_document(
        &self,
        text: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Whole {
        let body = text.trim_ascii();
        if scratch.held_depth >= HELD_DEPTH_MAX
            || !matches!(body.first(), Some(b'{' | b'['))
            || memchr::memchr(b'"', body).is_none()
            || !depth_within(body, HELD_NESTING_MAX)
        {
            return Whole::NotDocument;
        }
        let depth = scratch.held_depth;
        scratch.held_depth = depth + 1;
        let edits = self.counted(scratch, report, |scratch, report| {
            self.json_edits(text, scratch, report).map(|edits| {
                edits
                    .into_iter()
                    .map(|(at, value)| (text.subslice_range(at.as_bytes()).map(Range::from), value))
                    .collect::<Vec<_>>()
            })
        });
        scratch.held_depth = depth;
        let edits = match edits {
            Err(EditMiss::Unwalked) => return Whole::NotDocument,
            Ok(edits) if edits.iter().all(|(span, _)| span.is_some()) => edits,
            _ => {
                let mut masked = Vec::new();
                return if self.fail_closed(Unread::Json, text, report, &mut masked) {
                    Whole::Scrubbed(masked)
                } else {
                    Whole::Kept
                };
            }
        };
        if edits.is_empty() {
            return Whole::Kept;
        }
        let mut out = Vec::with_capacity(text.len() + 32 * edits.len());
        let mut copied = 0;
        for (span, value) in edits {
            let Some(span) = span else { continue };
            out.extend_from_slice(&text[copied..span.start]);
            string_literal(&value, &mut out);
            copied = span.end;
        }
        out.extend_from_slice(&text[copied..]);
        Whole::Scrubbed(out)
    }

    /// The contents of the string `raw`, written as it is between its quotes,
    /// decoded, scrubbed through the JSON layer and escaped again. `None` when
    /// they don't hold a JSON document.
    fn held_content(
        &self,
        raw: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        // A document with no string in it has no name or text to mask.
        if !opens_container(raw) || memmem::find(raw, b"\\\"").is_none() {
            return None;
        }
        let (decoded, raw_at) = decode(raw)?;
        if !depth_within(&decoded, HELD_NESTING_MAX) {
            return None;
        }
        let depth = scratch.held_depth;
        scratch.held_depth = depth + 1;
        let edits = self.counted(scratch, report, |scratch, report| {
            self.json_edits(&decoded, scratch, report).map(|edits| {
                edits
                    .into_iter()
                    .map(|(at, value)| {
                        (
                            decoded.subslice_range(at.as_bytes()).map(Range::from),
                            value,
                        )
                    })
                    .collect::<Vec<_>>()
            })
        });
        scratch.held_depth = depth;
        let edits = match edits {
            Err(EditMiss::Unwalked) => return None,
            Ok(edits) if edits.iter().all(|(span, _)| span.is_some()) => edits,
            _ => return Some(self.held_closed(raw, &decoded, report)),
        };
        let mut out = Vec::with_capacity(raw.len() + 32 * edits.len());
        let mut copied = 0;
        let mut literal = Vec::new();
        for (span, value) in edits {
            let Some(span) = span else { continue };
            let (start, end) = (raw_at[span.start], raw_at[span.end]);
            out.extend_from_slice(&raw[copied..start]);
            literal.clear();
            string_literal(&value, &mut literal);
            escape_into(&literal, &mut out);
            copied = end;
        }
        out.extend_from_slice(&raw[copied..]);
        Some(out)
    }

    /// A held document the layers can't write back, masked as a record that
    /// doesn't read is, in the string's escaping: `raw` as it was under observe.
    #[cold]
    #[inline(never)]
    fn held_closed(&self, raw: &[u8], decoded: &[u8], report: &mut Report) -> Vec<u8> {
        let mut masked = Vec::new();
        if !self.fail_closed(Unread::Json, decoded, report, &mut masked) {
            return raw.to_vec();
        }
        let mut out = Vec::with_capacity(masked.len() + 16);
        escape_into(&masked, &mut out);
        out
    }
}

/// Where the string whose contents start at `from` closes: the next `"` no
/// `\` escapes, on its line. `None` when a line break or the text's end comes
/// first, since a JSON string holds neither raw.
fn string_close(text: &[u8], mut from: usize) -> Option<usize> {
    while let Some(i) = memchr::memchr3(b'"', b'\\', b'\n', &text[from..]) {
        let at = from + i;
        match text[at] {
            b'"' => return Some(at),
            b'\\' if text.get(at + 1).is_some_and(|&b| b != b'\n') => from = at + 2,
            _ => return None,
        }
    }
    None
}

/// The `"` no `\` escapes that opens a string whose contents reach the `{` or
/// `[` at `at` past JSON white space and its escapes, no further back than
/// `floor`.
fn string_open_before(text: &[u8], floor: usize, at: usize) -> Option<usize> {
    let mut end = at;
    loop {
        match text.get(floor..end)? {
            [.., b'\\', b'n' | b'r' | b't'] => end -= 2,
            [.., b' ' | b'\t'] => end -= 1,
            [.., b'"'] => break,
            _ => return None,
        }
    }
    let open = end - 1;
    backslash_run(&text[..open])
        .is_multiple_of(2)
        .then_some(open)
}

/// Whether the string contents `raw` open with a JSON object or array, past
/// JSON white space and its escapes.
fn opens_container(raw: &[u8]) -> bool {
    let mut at = 0;
    loop {
        match raw.get(at..) {
            Some([b' ' | b'\t', ..]) => at += 1,
            Some([b'\\', b'n' | b'r' | b't', ..]) => at += 2,
            Some([b'{' | b'[', ..]) => return true,
            _ => return false,
        }
    }
}

/// The string contents `raw` decoded, and for each decoded byte the place in
/// `raw` its escape or character starts, one more for the end. `None` for an
/// escape JSON doesn't have.
fn decode(raw: &[u8]) -> Option<(Vec<u8>, Vec<usize>)> {
    let mut out = Vec::with_capacity(raw.len());
    let mut raw_at = Vec::with_capacity(raw.len() + 1);
    let mut at = 0;
    while at < raw.len() {
        let Some(i) = memchr::memchr(b'\\', &raw[at..]) else {
            raw_at.extend(at..raw.len());
            out.extend_from_slice(&raw[at..]);
            break;
        };
        raw_at.extend(at..at + i);
        out.extend_from_slice(&raw[at..at + i]);
        at += i;
        let byte = match raw.get(at + 1)? {
            b'"' => b'"',
            b'\\' => b'\\',
            b'/' => b'/',
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let (c, len) = unicode_escape(&raw[at..])?;
                let mut buf = [0; 4];
                let bytes = c.encode_utf8(&mut buf).as_bytes();
                raw_at.extend(std::iter::repeat_n(at, bytes.len()));
                out.extend_from_slice(bytes);
                at += len;
                continue;
            }
            _ => return None,
        };
        raw_at.push(at);
        out.push(byte);
        at += 2;
    }
    raw_at.push(raw.len());
    Some((out, raw_at))
}

/// The character a `\uXXXX` escape at the start of `raw` writes, a surrogate
/// pair's two escapes as one, and how many bytes the escapes take.
fn unicode_escape(raw: &[u8]) -> Option<(char, usize)> {
    let unit = |at: usize| -> Option<u32> {
        let hex = raw.get(at + 2..at + 6)?;
        u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    };
    let high = unit(0)?;
    if !(0xD800..0xDC00).contains(&high) {
        return Some((char::from_u32(high)?, 6));
    }
    if raw.get(6..8) != Some(b"\\u") {
        return None;
    }
    let low = unit(6).filter(|low| (0xDC00..0xE000).contains(low))?;
    let c = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
    Some((char::from_u32(c)?, 12))
}

/// Appends `value` as a JSON string literal, quotes included, invalid UTF-8
/// as U+FFFD.
fn string_literal(value: &[u8], out: &mut Vec<u8>) {
    let text = String::from_utf8_lossy(value);
    if serde_json::to_writer(&mut *out, text.as_ref()).is_err() {
        out.extend_from_slice(b"\"\"");
    }
}

/// Appends `bytes` escaped as the contents of a JSON string.
fn escape_into(bytes: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0..0x20 => out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[usize::from(b >> 4)],
                HEX[usize::from(b & 0xf)],
            ]),
            _ => out.push(b),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_decodes_with_each_byte_placed_in_its_raw_escape() {
        let raw = br#"{\"a\":\"\u00e9\"}"#;
        let (decoded, at) = decode(raw).unwrap();
        assert_eq!(decoded, "{\"a\":\"\u{e9}\"}".as_bytes());
        assert_eq!(at.len(), decoded.len() + 1);
        assert_eq!(at[1], 1);
        assert_eq!(*at.last().unwrap(), raw.len());
    }

    #[test]
    fn placeholders_differ_and_hold_only_their_own_characters() {
        let (mut a, mut b) = (String::new(), String::new());
        placeholder(1, &mut a);
        placeholder(17, &mut b);
        assert_ne!(a, b);
        assert!(holds_placeholder_chars(a.as_bytes()));
        assert!(!holds_placeholder_chars("plain \u{e012}".as_bytes()));
    }
}
