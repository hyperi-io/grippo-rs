// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/json.rs
// Purpose:   JSON values found by their brackets and quotes, and the records at a pointer
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Where a JSON value ends, found by its brackets and quotes with no parse,
//! and the records at an RFC 6901 pointer in one document.
//!
//! Structure only: `[1,nul]` frames as two records, and the parser that runs
//! next refuses the second. Bracket pairs aren't matched by type.

use std::fmt;
use std::ops::Range;
use std::str::FromStr;

use memchr::{memchr2, memchr3};
use serde::{Deserialize, Serialize};

use super::Frame;
use crate::sub::core::space::skip_space;
use crate::sub::json::json::{Closed, Closer};
use crate::sub::parser::parse::FrameError;

/// The byte RFC 7464 puts before each text of a sequence.
pub const RS: u8 = 0x1e;

/// Bytes a scan inside a container stops at.
const STRUCTURAL: [bool; 256] = {
    let mut table = [false; 256];
    table[b'"' as usize] = true;
    table[b'{' as usize] = true;
    table[b'[' as usize] = true;
    table[b'}' as usize] = true;
    table[b']' as usize] = true;
    table[RS as usize] = true;
    table
};

/// An RFC 6901 JSON Pointer, such as `/data/items`. Each `/` steps into an
/// object's member by name or an array's element by position, `~1` reads as
/// `/` and `~0` as `~`, and `""`, the default, names the whole document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(with = "String"))]
pub struct JsonPointer {
    text: String,
    tokens: Vec<String>,
}

/// Why text isn't a JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PointerError {
    /// It's neither empty nor starts with `/`.
    #[error("a JSON pointer is empty or starts with `/`: {0:?}")]
    NoSlash(String),
    /// A `~` not followed by `0` or `1`.
    #[error("a `~` at byte {offset} of a JSON pointer is followed by neither `0` nor `1`")]
    Tilde {
        /// Its byte offset in the pointer.
        offset: usize,
    },
}

impl JsonPointer {
    /// The pointer as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    #[doc(hidden)]
    pub fn tokens(&self) -> &[String] {
        &self.tokens
    }
}

impl FromStr for JsonPointer {
    type Err = PointerError;

    fn from_str(text: &str) -> Result<Self, PointerError> {
        let mut tokens = Vec::new();
        if !text.is_empty() {
            let Some(rest) = text.strip_prefix('/') else {
                return Err(PointerError::NoSlash(text.to_owned()));
            };
            let mut at = 1;
            for segment in rest.split('/') {
                tokens.push(unescape(segment, at)?);
                at += segment.len() + 1;
            }
        }
        Ok(Self {
            text: text.to_owned(),
            tokens,
        })
    }
}

/// A reference token with `~0` read as `~` and `~1` as `/`. `offset` is
/// where the segment starts in the pointer, for the error.
fn unescape(segment: &str, offset: usize) -> Result<String, PointerError> {
    let mut token = String::with_capacity(segment.len());
    let mut rest = segment;
    while let Some(i) = rest.find('~') {
        token.push_str(&rest[..i]);
        match rest.as_bytes().get(i + 1) {
            Some(b'0') => token.push('~'),
            Some(b'1') => token.push('/'),
            _ => {
                return Err(PointerError::Tilde {
                    offset: offset + segment.len() - rest.len() + i,
                });
            }
        }
        rest = &rest[i + 2..];
    }
    token.push_str(rest);
    Ok(token)
}

impl TryFrom<String> for JsonPointer {
    type Error = PointerError;

    fn try_from(text: String) -> Result<Self, PointerError> {
        text.parse()
    }
}

impl From<JsonPointer> for String {
    fn from(pointer: JsonPointer) -> Self {
        pointer.text
    }
}

impl fmt::Display for JsonPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Settings for [`FramingConfig::JsonPointer`](super::FramingConfig::JsonPointer).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct JsonPointerConfig {
    /// Where the records sit in each document.
    pub pointer: JsonPointer,
    /// Fail a document whose pointer reaches nothing, or a value that isn't an
    /// array, with [`FrameError::Malformed`], where by default the first gives
    /// no records and the second is one record.
    #[serde(skip_serializing_if = "super::is_false")]
    pub require_array: bool,
}

/// Where a scan stands inside one value, so a value cut across inputs is
/// scanned on from where the last input ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scan {
    depth: u32,
    string: bool,
    escape: bool,
    scalar: bool,
}

/// What a scan came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The value ends just before this offset.
    End(usize),
    /// The input ended first.
    More,
    /// An RS at this offset cut a sequence text short.
    Cut(usize),
}

impl Scan {
    /// The scan of a value that starts with `first`, or `None` when no
    /// value starts with it.
    pub const fn open(first: u8) -> Option<Self> {
        let mut scan = Self {
            depth: 0,
            string: false,
            escape: false,
            scalar: false,
        };
        match first {
            b'{' | b'[' => scan.depth = 1,
            b'"' => scan.string = true,
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => scan.scalar = true,
            _ => return None,
        }
        Some(scan)
    }

    /// Whether the value is a number or a literal, which only the byte
    /// after it ends.
    pub const fn scalar(self) -> bool {
        self.scalar
    }

    /// Scan `buf` from `at` for the value's end. Under `seq` an RS outside a
    /// string's escape cuts the value short.
    ///
    /// Inside a container or a string it reads 64 bytes a step, and a block
    /// with a backslash outside a string, with the bytes after the last whole
    /// block, are read a byte at a time as a string or a scalar is.
    pub fn run(&mut self, buf: &[u8], mut at: usize, seq: bool) -> Step {
        if self.escape {
            if at >= buf.len() {
                return Step::More;
            }
            self.escape = false;
            at += 1;
        }
        if self.depth > 0 {
            let depth = usize::try_from(self.depth).unwrap_or(usize::MAX);
            let mut closer = Closer::new(depth, self.string, false);
            match closer.blocks(buf.get(at..).unwrap_or_default(), seq.then_some(RS)) {
                Closed::At(i) => {
                    *self = Self::done();
                    return Step::End(at + i + 1);
                }
                Closed::Cut(i) => return Step::Cut(at + i),
                Closed::Through(n) | Closed::Irregular(n) => {
                    self.depth = u32::try_from(closer.depth()).unwrap_or(u32::MAX);
                    self.string = closer.in_string();
                    self.escape = closer.escaped();
                    at += n;
                }
            }
        } else if self.string {
            let mut closer = Closer::new(1, true, false);
            match closer.string_end(buf.get(at..).unwrap_or_default(), seq.then_some(RS)) {
                Closed::At(i) => {
                    *self = Self::done();
                    return Step::End(at + i + 1);
                }
                Closed::Cut(i) => return Step::Cut(at + i),
                Closed::Through(n) | Closed::Irregular(n) => {
                    self.escape = closer.escaped();
                    at += n;
                }
            }
        }
        self.run_bytes(buf, at, seq)
    }

    /// A finished scan.
    const fn done() -> Self {
        Self {
            depth: 0,
            string: false,
            escape: false,
            scalar: false,
        }
    }

    /// [`Self::run`] a byte or a search at a time.
    fn run_bytes(&mut self, buf: &[u8], mut at: usize, seq: bool) -> Step {
        loop {
            if self.escape {
                if at >= buf.len() {
                    return Step::More;
                }
                self.escape = false;
                at += 1;
            }
            let rest = buf.get(at..).unwrap_or_default();
            if self.string {
                let hit = if seq {
                    memchr3(b'"', b'\\', RS, rest)
                } else {
                    memchr2(b'"', b'\\', rest)
                };
                let Some(i) = hit else {
                    return Step::More;
                };
                at += i;
                match buf[at] {
                    b'\\' => self.escape = true,
                    b'"' => {
                        self.string = false;
                        if self.depth == 0 {
                            return Step::End(at + 1);
                        }
                    }
                    _ => return Step::Cut(at),
                }
                at += 1;
                continue;
            }
            if self.scalar {
                let Some(i) = rest.iter().position(|&b| !scalar_byte(b)) else {
                    return Step::More;
                };
                self.scalar = false;
                return Step::End(at + i);
            }
            let Some(i) = rest.iter().position(|&b| STRUCTURAL[usize::from(b)]) else {
                return Step::More;
            };
            at += i;
            match buf[at] {
                b'"' => self.string = true,
                b'{' | b'[' => self.depth = self.depth.saturating_add(1),
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                    if self.depth == 0 {
                        return Step::End(at + 1);
                    }
                }
                _ if seq => return Step::Cut(at),
                _ => {}
            }
            at += 1;
        }
    }
}

/// A byte that can go on a number or a literal.
const fn scalar_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// The offset past the value that starts at `at`, in a buffer that holds it
/// whole: the end of the buffer ends a number or a literal.
pub(super) fn value_end(buf: &[u8], at: usize) -> Option<usize> {
    let mut scan = Scan::open(*buf.get(at)?)?;
    match scan.run(buf, at + 1, false) {
        Step::End(end) => Some(end),
        Step::More if scan.scalar() => Some(buf.len()),
        Step::More | Step::Cut(_) => None,
    }
}

/// Whether a member's key, quotes included, is `name` once decoded.
pub(super) fn key_is(quoted: &[u8], name: &str) -> bool {
    let inner = quoted
        .get(1..quoted.len().saturating_sub(1))
        .unwrap_or_default();
    if memchr::memchr(b'\\', inner).is_none() {
        return inner == name.as_bytes();
    }
    serde_json::from_slice::<String>(quoted).is_ok_and(|key| key == name)
}

/// The members of the object whose `{` is at `open`: each key's range,
/// quotes included, and its value's range. An item is `Err` where the
/// object isn't well formed, and nothing follows it.
pub(super) const fn members(buf: &[u8], open: usize) -> Entries<'_> {
    Entries {
        buf,
        at: open + 1,
        object: true,
        done: false,
        failed: false,
    }
}

/// The elements of the array whose `[` is at `open`, as [`members`] gives
/// an object's, each with an empty key.
pub(super) const fn elements(buf: &[u8], open: usize) -> Entries<'_> {
    Entries {
        buf,
        at: open + 1,
        object: false,
        done: false,
        failed: false,
    }
}

/// An object's members or an array's elements, from [`members`] or
/// [`elements`].
pub(super) struct Entries<'b> {
    buf: &'b [u8],
    /// Where the next entry starts, and once `done`, the closing bracket.
    at: usize,
    object: bool,
    done: bool,
    failed: bool,
}

/// One entry: its key's range, empty in an array, and its value's range.
type Entry = (Range<usize>, Range<usize>);

impl Iterator for Entries<'_> {
    type Item = Result<Entry, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        let Ok((key, value)) = self.start()? else {
            return Some(Err(()));
        };
        let Some(end) = value_end(self.buf, value) else {
            return Some(self.fail());
        };
        Some(self.after(end).map(|()| (key, value..end)))
    }
}

impl Entries<'_> {
    const fn close(&self) -> u8 {
        if self.object { b'}' } else { b']' }
    }

    const fn fail<T>(&mut self) -> Result<T, ()> {
        self.done = true;
        self.failed = true;
        Err(())
    }

    /// The next entry's key and where its value starts, or `None` at the
    /// closing bracket.
    fn start(&mut self) -> Option<Result<(Range<usize>, usize), ()>> {
        if self.done {
            return None;
        }
        let buf = self.buf;
        let at = skip_space(buf, self.at);
        if buf.get(at) == Some(&self.close()) {
            self.at = at;
            self.done = true;
            return None;
        }
        if !self.object {
            return Some(Ok((at..at, at)));
        }
        let key_end = (buf.get(at) == Some(&b'"'))
            .then(|| value_end(buf, at))
            .flatten();
        let colon = key_end
            .map(|end| skip_space(buf, end))
            .filter(|&colon| buf.get(colon) == Some(&b':'));
        match (key_end, colon) {
            (Some(end), Some(colon)) => Some(Ok((at..end, skip_space(buf, colon + 1)))),
            _ => Some(self.fail()),
        }
    }

    /// Step past the value that ends at `end`, to the next entry or the
    /// closing bracket.
    fn after(&mut self, end: usize) -> Result<(), ()> {
        let next = skip_space(self.buf, end);
        match self.buf.get(next) {
            Some(b',') => self.at = next + 1,
            Some(&b) if b == self.close() => self.at = next,
            _ => return self.fail(),
        }
        Ok(())
    }

    /// The offset past the closing bracket, once the entries left are read.
    fn close_end(&mut self) -> Result<usize, ()> {
        for entry in self.by_ref() {
            entry?;
        }
        if self.failed {
            return Err(());
        }
        Ok(self.at + 1)
    }
}

/// An RFC 6901 reference token read as an array index: `0`, or digits with
/// no leading zero.
fn index(token: &str) -> Option<usize> {
    let digits = !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit());
    if !digits || (token.len() > 1 && token.starts_with('0')) {
        return None;
    }
    token.parse().ok()
}

/// The records at the pointer of `config` in the document `input`: each
/// element of an array, or the value alone. A pointer that reaches nothing,
/// or `null`, gives no records, and with `require_array` is an error, as is
/// any value that isn't an array. An array of more than `max` elements is
/// [`FrameError::TooMany`]. On an error `out` is as it was.
pub(super) fn at_pointer<'a>(
    config: &JsonPointerConfig,
    input: &'a [u8],
    max: usize,
    out: &mut Vec<Frame<'a>>,
) -> Result<(), FrameError> {
    let mark = out.len();
    let read = walk(config, input, max, out);
    if read.is_err() {
        out.truncate(mark);
    }
    read
}

/// Step down `pointer` without reading past the value it reaches, frame
/// that value, then read the rest of the document to check it's whole: one
/// pass over the bytes. The element past `max` is refused.
fn walk<'a>(
    config: &JsonPointerConfig,
    input: &'a [u8],
    max: usize,
    out: &mut Vec<Frame<'a>>,
) -> Result<(), FrameError> {
    let pointer = &config.pointer;
    let full = out.len().saturating_add(max);
    let broken = |offset| FrameError::Malformed {
        offset,
        reason: "a JSON object or array that isn't well formed",
    };
    let root = skip_space(input, 0);
    let mut parents = Vec::with_capacity(pointer.tokens.len());
    let mut at = root;
    // Where the value the pointer missed in ends, once it has.
    let mut missed = None;
    for token in &pointer.tokens {
        let mut entries = match input.get(at) {
            Some(b'{') => members(input, at),
            Some(b'[') => elements(input, at),
            _ => {
                missed = Some(value_end(input, at).ok_or_else(|| broken(at))?);
                break;
            }
        };
        let want = index(token);
        let mut n = 0;
        let found = loop {
            let Some(entry) = entries.start() else {
                break None;
            };
            let (key, value) = entry.map_err(|()| broken(at))?;
            let hit = if entries.object {
                key_is(&input[key], token)
            } else {
                Some(n) == want
            };
            if hit {
                break Some(value);
            }
            let end = value_end(input, value).ok_or_else(|| broken(value))?;
            entries.after(end).map_err(|()| broken(at))?;
            n += 1;
        };
        let Some(value) = found else {
            missed = Some(entries.close_end().map_err(|()| broken(at))?);
            break;
        };
        parents.push((at, entries));
        at = value;
    }
    if config.require_array && (missed.is_some() || input.get(at) != Some(&b'[')) {
        return Err(FrameError::Malformed {
            offset: at,
            reason: if missed.is_some() {
                "the JSON pointer reaches nothing"
            } else {
                "the value at the JSON pointer isn't an array"
            },
        });
    }
    let mut end = if let Some(end) = missed {
        end
    } else if input.get(at) == Some(&b'[') {
        let mut entries = elements(input, at);
        for entry in entries.by_ref() {
            let (_, value) = entry.map_err(|()| broken(at))?;
            if out.len() == full {
                return Err(FrameError::TooMany { max });
            }
            out.push(Frame::new(&input[value]));
        }
        entries.close_end().map_err(|()| broken(at))?
    } else {
        let end = value_end(input, at).ok_or_else(|| broken(at))?;
        if &input[at..end] != b"null" {
            out.push(Frame::new(&input[at..end]));
        }
        end
    };
    while let Some((open, mut entries)) = parents.pop() {
        entries.after(end).map_err(|()| broken(open))?;
        end = entries.close_end().map_err(|()| broken(open))?;
    }
    trailing(input, end)
}

/// Nothing but whitespace after the document, which ends at `end`.
fn trailing(input: &[u8], end: usize) -> Result<(), FrameError> {
    if skip_space(input, end) == input.len() {
        Ok(())
    } else {
        Err(FrameError::Malformed {
            offset: end,
            reason: "text after the JSON document",
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The bytes a container scan has to tell apart, and filler.
    const ALPHABET: &[u8] = b"{}[]\"\\\x1e a1\n,:";

    /// A block with a backslash outside a string is read a byte at a time from
    /// the state the whole blocks before it left, an open string and an
    /// escape that ends the first block included.
    #[test]
    fn an_irregular_block_resumes_from_the_state_before_it() {
        let mut buf = vec![b'{', b'"'];
        buf.extend(std::iter::repeat_n(b'x', 62));
        buf.push(b'\\');
        buf.extend_from_slice(b"{\"");
        buf.extend(std::iter::repeat_n(b' ', 30));
        buf.extend_from_slice(b"{{\\{[ ");
        buf.extend(std::iter::repeat_n(b'{', 40));
        let mut slow = Scan::open(b'{').unwrap();
        let mut fast = slow;
        assert_eq!(fast.run(&buf, 1, false), slow.run_bytes(&buf, 1, false));
        assert_eq!(fast, slow);
        assert_eq!(slow.depth, 1 + 3 + 1 + 40);
    }

    proptest! {
        /// A scan that starts a few brackets under the `u32` ceiling saturates
        /// as the byte scan does, whole or cut.
        #[test]
        fn the_block_scan_saturates_as_the_byte_scan_does(
            below in 0_u32..70,
            tail in prop::collection::vec(prop::sample::select(b"{{{{[[}]\" a".to_vec()), 0..300),
        ) {
            let mut buf = vec![b'{'];
            buf.extend(tail);
            let mut slow = Scan::open(b'{').unwrap();
            slow.depth = u32::MAX - below;
            let mut fast = slow;
            let want = slow.run_bytes(&buf, 1, false);
            prop_assert_eq!(fast.run(&buf, 1, false), want);
            prop_assert_eq!(fast, slow);
        }

        /// Reading a container or a string 64 bytes a step gives the step and
        /// the state the byte scan does, whole or fed in pieces.
        #[test]
        fn the_block_scan_agrees_with_the_byte_scan(
            open in prop::sample::select(b"{\"".to_vec()),
            tail in prop::collection::vec(prop::sample::select(ALPHABET), 0..700),
            seq in any::<bool>(),
            mut cuts in prop::collection::vec(0_usize..700, 0..4),
        ) {
            let mut buf = vec![open];
            buf.extend(tail);
            let mut slow = Scan::open(open).unwrap();
            let want = slow.run_bytes(&buf, 1, seq);

            cuts.sort_unstable();
            let mut fast = Scan::open(open).unwrap();
            let (mut at, mut got) = (1, Step::More);
            for end in cuts.into_iter().map(|c| c.min(buf.len())).chain([buf.len()]) {
                if end < at {
                    continue;
                }
                got = fast.run(&buf[..end], at, seq);
                if got != Step::More {
                    break;
                }
                at = end;
            }
            prop_assert_eq!(got, want);
            if want == Step::More {
                prop_assert_eq!(fast, slow);
            }
        }
    }

    #[test]
    fn a_pointer_that_misses_refuses_a_malformed_parent() {
        let pointer = JsonPointerConfig {
            pointer: "/a/b".parse().unwrap(),
            ..JsonPointerConfig::default()
        };
        for doc in [&br#"{"a": {"b": 1} garbage}"#[..], br#"{"a": 1 garbage}"#] {
            let mut out = Vec::new();
            let got = at_pointer(&pointer, doc, 10, &mut out);
            assert!(got.is_err(), "{}: {got:?}", String::from_utf8_lossy(doc));
        }
    }
}
