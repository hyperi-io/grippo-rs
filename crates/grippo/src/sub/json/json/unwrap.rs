// Project:   grippo
// File:      crates/grippo/src/sub/json/json/unwrap.rs
// Purpose:   The strings of a JSON record that hold a JSON object or array, replaced by what they hold
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Strings that hold JSON, written as the JSON they hold.
//!
//! Some APIs send an object as a string inside an object, such as a `CloudTrail`
//! event's `policyDocument`. [`unwrap_strings`] splices each such string's
//! value into the record where the string was and copies every other byte as
//! it came, so a number keeps its digits and a member keeps its spelling.
//!
//! ```
//! use grippo::json::unwrap_strings;
//!
//! let record = br#"{"id":123456789012345678901234,"event":"{\"user\":\"a\"}"}"#;
//! let mut out = Vec::new();
//! let spliced = unwrap_strings(record, 3, &mut out)?;
//! assert_eq!(
//!     spliced.bytes(),
//!     br#"{"id":123456789012345678901234,"event":{"user":"a"}}"#
//! );
//! # Ok::<(), grippo::json::KeyError>(())
//! ```

use std::borrow::Cow;

use super::MAX_DEPTH;
use super::keys::{KeyError, Spliced, key_end};
use super::paths::{Kind, Raw, checked, kind_of, valid, value_end};
use crate::sub::core::space::{json_space as is_space, skip_space as space};

/// `json` with each string that holds a JSON object or array replaced by that
/// value, appended to `out`, or `json` as it came when no string does.
///
/// A string qualifies when it is the value of a member or the element of an
/// array, and its text, decoded and less the white space around it, is one
/// JSON object or array read in full. A key never does, nor a string of any
/// other text, a scalar or an unfinished value. The replacement is the text
/// without that white space, and it is read the same way: its own strings
/// that hold JSON are replaced too.
///
/// `depth` counts the containers a string may sit in, the record's own
/// included, and an unwrapped value's containers count from where its string
/// was. A string nested deeper is left as it is, and so is a value that would
/// nest the record past [`MAX_DEPTH`]. A `depth` past `MAX_DEPTH` reads as it.
///
/// The record is read as [`KeyIndex::read`](super::KeyIndex::read) reads one,
/// by the extent of each value, and a record with no string that may hold
/// JSON isn't read at all.
///
/// # Errors
///
/// [`KeyError::Malformed`] at the first token where the record isn't JSON, once
/// it has a string that may hold some.
pub fn unwrap_strings<'a, 'o>(
    json: &'a [u8],
    depth: usize,
    out: &'o mut Vec<u8>,
) -> Result<Spliced<'a, 'o>, KeyError> {
    let at = space(json, 0);
    let root = json.get(at).copied().and_then(kind_of);
    if depth == 0 || !matches!(root, Some(Kind::Map | Kind::List)) || !may_hold_json(json) {
        return Ok(Spliced::Unchanged(json));
    }
    let start = out.len();
    out.reserve(json.len());
    let mut walk = Walk {
        out,
        levels: depth.min(MAX_DEPTH),
        changed: false,
    };
    let mut copied = 0;
    let malformed = |offset| KeyError::Malformed { offset };
    let end = walk.value(json, at, 0, &mut copied).map_err(malformed)?;
    let rest = space(json, end);
    if rest < json.len() {
        return Err(malformed(rest));
    }
    if !walk.changed {
        out.truncate(start);
        return Ok(Spliced::Unchanged(json));
    }
    out.extend_from_slice(&json[copied..]);
    Ok(Spliced::Written(&out[start..]))
}

/// Whether some string of `json` opens on a brace, a bracket or an escape,
/// after any white space: the strings that can decode to JSON.
fn may_hold_json(json: &[u8]) -> bool {
    memchr::memchr_iter(b'"', json).any(|quote| {
        json[quote + 1..]
            .iter()
            .find(|&&b| !is_space(b))
            .is_some_and(|b| matches!(b, b'{' | b'[' | b'\\'))
    })
}

/// A record being copied, its strings that hold JSON written as that JSON.
struct Walk<'o> {
    out: &'o mut Vec<u8>,
    /// The containers a string may sit in.
    levels: usize,
    changed: bool,
}

impl Walk<'_> {
    /// Reads the value at `at` in `src`, its first byte, and gives the offset
    /// just past it. `level` is the containers around it and `copied` how far
    /// `src` is in `out`: the bytes before a string that is replaced go to
    /// `out` when it is, and the rest wait for the next one or the end.
    ///
    /// Errs with the offset of the token that isn't JSON.
    fn value(
        &mut self,
        src: &[u8],
        at: usize,
        level: usize,
        copied: &mut usize,
    ) -> Result<usize, usize> {
        let kind = src.get(at).copied().and_then(kind_of).ok_or(at)?;
        match kind {
            Kind::Map | Kind::List if level < self.levels => {
                self.container(src, at, kind, level, copied)
            }
            Kind::Str if (1..=self.levels).contains(&level) => {
                let end = value_end(src, at, kind).map_err(|_| at)?;
                if let Some(text) = holds_json(&src[at..end], level) {
                    self.out.extend_from_slice(&src[*copied..at]);
                    *copied = end;
                    self.splice(&text, level).map_err(|_| at)?;
                }
                Ok(end)
            }
            _ => value_end(src, at, kind).map_err(|_| at),
        }
    }

    /// The members or elements of the container at `at`, each read as a value
    /// one level down.
    fn container(
        &mut self,
        src: &[u8],
        at: usize,
        kind: Kind,
        level: usize,
        copied: &mut usize,
    ) -> Result<usize, usize> {
        let object = kind == Kind::Map;
        let shut = if object { b'}' } else { b']' };
        let mut at = space(src, at + 1);
        if src.get(at) == Some(&shut) {
            return Ok(at + 1);
        }
        loop {
            if object {
                if src.get(at) != Some(&b'"') {
                    return Err(at);
                }
                let (quote, _) = key_end(src, at).map_err(|_| at)?;
                let colon = space(src, quote + 1);
                if src.get(colon) != Some(&b':') {
                    return Err(colon);
                }
                at = space(src, colon + 1);
            }
            at = self.value(src, at, level + 1, copied)?;
            at = space(src, at);
            match src.get(at) {
                Some(b',') => at = space(src, at + 1),
                Some(&b) if b == shut => return Ok(at + 1),
                _ => return Err(at),
            }
        }
    }

    /// Writes `text`, a value `holds_json` read, in place of its string at
    /// `level`, its own strings that hold JSON unwrapped in turn.
    fn splice(&mut self, text: &str, level: usize) -> Result<(), usize> {
        let json = text.as_bytes();
        let start = space(json, 0);
        let mut copied = start;
        let end = self.value(json, start, level, &mut copied)?;
        self.out.extend_from_slice(&json[copied..end]);
        self.changed = true;
        Ok(())
    }
}

/// The text of the string `raw`, quotes and all, when it decodes to one JSON
/// object or array with white space around it, nested no deeper than a value
/// at `level` may be. The text is cut at the end of the value.
fn holds_json(raw: &[u8], level: usize) -> Option<Cow<'_, str>> {
    let inner = raw.get(1..raw.len().checked_sub(1)?)?;
    let first = inner.iter().find(|&&b| !is_space(b))?;
    if !matches!(first, b'{' | b'[' | b'\\') {
        return None;
    }
    let mut text = Raw::new(checked(Kind::Str, raw)?, Kind::Str, 0).to_str()?;
    let json = text.as_bytes();
    let start = space(json, 0);
    let end = json.len() - json.iter().rev().take_while(|&&b| is_space(b)).count();
    if !matches!(json.get(start), Some(b'{' | b'[')) {
        return None;
    }
    valid(json, start, end, MAX_DEPTH.saturating_sub(level)).ok()?;
    match &mut text {
        Cow::Borrowed(text) => *text = &text[..end],
        Cow::Owned(text) => text.truncate(end),
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `record` unwrapped to `depth`, as text, `None` when it comes back as it was.
    fn unwrapped(record: &str, depth: usize) -> Result<Option<String>, KeyError> {
        let mut out = b"kept".to_vec();
        let got = unwrap_strings(record.as_bytes(), depth, &mut out)?;
        let text = match got {
            Spliced::Unchanged(bytes) => {
                assert_eq!(bytes, record.as_bytes());
                None
            }
            Spliced::Written(bytes) => Some(String::from_utf8(bytes.to_vec()).unwrap()),
        };
        // The buffer keeps what the caller had, and holds nothing for an unchanged record.
        assert!(out.starts_with(b"kept"));
        if text.is_none() {
            assert_eq!(out, b"kept");
        }
        Ok(text)
    }

    #[test]
    fn a_string_holding_an_object_or_array_becomes_that_value() {
        let cases = [
            ("a member", r#"{"a":"{\"x\":1}"}"#, r#"{"a":{"x":1}}"#),
            ("an element", r#"["{\"x\":1}"]"#, r#"[{"x":1}]"#),
            ("an array", r#"{"a":"[1,2]"}"#, r#"{"a":[1,2]}"#),
            (
                "many, the rest as they were",
                r#"{ "a" : "[1]" , "n" : 1.50e2 , "b":"{\"k\":null}" }"#,
                r#"{ "a" : [1] , "n" : 1.50e2 , "b":{"k":null} }"#,
            ),
            (
                "white space around it, raw and escaped",
                r#"{"a":" \n{\"x\":1}\t ","b":"\n [1] \r\n"}"#,
                r#"{"a":{"x":1},"b":[1]}"#,
            ),
            (
                "a number keeps its digits",
                r#"{"a":"{\"x\":123456789012345678901234}","b":123456789012345678901234}"#,
                r#"{"a":{"x":123456789012345678901234},"b":123456789012345678901234}"#,
            ),
            (
                "a string inside it keeps its escapes",
                r#"{"a":"{\"s\":\"q\\\"uote \\u00e9\"}"}"#,
                r#"{"a":{"s":"q\"uote \u00e9"}}"#,
            ),
            (
                "an escaped brace opens it",
                r#"{"a":"\u007b\u0022x\u0022:1\u007d"}"#,
                r#"{"a":{"x":1}}"#,
            ),
            (
                "inside containers",
                r#"{"o":{"a":["[1]"]}}"#,
                r#"{"o":{"a":[[1]]}}"#,
            ),
            (
                "empty ones",
                r#"{"a":"{}","b":"[ ]"}"#,
                r#"{"a":{},"b":[ ]}"#,
            ),
        ];
        for (name, record, want) in cases {
            let got = unwrapped(record, 3).unwrap();
            assert_eq!(got.as_deref(), Some(want), "{name}");
        }
    }

    #[test]
    fn a_string_that_isnt_one_object_or_array_stays_a_string() {
        let cases = [
            ("a plain string", r#"{"a":"text"}"#),
            (
                "a scalar's text",
                r#"{"a":"1","b":"true","c":"null","d":"\"s\"","e":""}"#,
            ),
            (
                "an unfinished value",
                r#"{"a":"{\"x\":1","b":"[1,","c":"{"}"#,
            ),
            (
                "a value and more",
                r#"{"a":"{} x","b":"[1] [2]","c":"{}{}"}"#,
            ),
            (
                "not JSON inside the braces",
                r#"{"a":"{'x':1}","b":"[1,]","c":"{\"a\":01}","d":"[::1]","e":"{\"a\":1e999}"}"#,
            ),
            ("a lone surrogate", r#"{"a":"{\"x\":\"\ud800\"}"}"#),
            ("a key", r#"{"{\"x\":1}":1,"[1]":2}"#),
            (
                "a string with a bad escape",
                r#"{"a":"{\"x\":\"\\q\"}","b":"\q{}"}"#,
            ),
        ];
        for (name, record) in cases {
            assert_eq!(unwrapped(record, 3).unwrap(), None, "{name}");
        }
    }

    #[test]
    fn what_a_string_holds_is_unwrapped_in_turn_down_to_the_depth() {
        // A string in a string in a string, each a level inside the one before.
        let record = r#"{"a":"{\"b\":\"{\\\"c\\\":\\\"[1]\\\"}\"}"}"#;
        for (depth, want) in [
            (0, None),
            (1, Some(r#"{"a":{"b":"{\"c\":\"[1]\"}"}}"#)),
            (2, Some(r#"{"a":{"b":{"c":"[1]"}}}"#)),
            (3, Some(r#"{"a":{"b":{"c":[1]}}}"#)),
            (4, Some(r#"{"a":{"b":{"c":[1]}}}"#)),
        ] {
            let got = unwrapped(record, depth).unwrap();
            assert_eq!(got.as_deref(), want, "depth {depth}");
        }
        // A string deeper than the depth waits, even beside one that doesn't.
        let record = r#"{"a":"[1]","o":{"o":{"s":"[2]"}}}"#;
        let got = unwrapped(record, 2).unwrap();
        assert_eq!(got.as_deref(), Some(r#"{"a":[1],"o":{"o":{"s":"[2]"}}}"#));
        let got = unwrapped(record, 3).unwrap();
        assert_eq!(got.as_deref(), Some(r#"{"a":[1],"o":{"o":{"s":[2]}}}"#));
        assert_eq!(unwrapped(r#"{"o":{"s":"[2]"}}"#, 1).unwrap(), None);
    }

    #[test]
    fn a_value_that_would_nest_the_record_past_the_bound_stays_a_string() {
        let record = |n: usize| format!(r#"{{"a":"{}{}"}}"#, "[".repeat(n), "]".repeat(n));
        // The record's own object is a level, so 63 more fit.
        let fits = unwrapped(&record(MAX_DEPTH - 1), MAX_DEPTH).unwrap();
        assert!(fits.is_some());
        assert_eq!(unwrapped(&record(MAX_DEPTH), MAX_DEPTH).unwrap(), None);
        // A depth past the bound reads as the bound.
        assert_eq!(unwrapped(&record(MAX_DEPTH), usize::MAX).unwrap(), None);
    }

    #[test]
    fn a_record_that_isnt_an_object_or_array_comes_back_as_it_was() {
        for record in [
            "",
            " ",
            "1",
            "null",
            r#""{\"x\":1}""#,
            r#" "[1]" "#,
            "{}",
            "[]",
            r#"{"a":1}"#,
        ] {
            assert_eq!(unwrapped(record, 3).unwrap(), None, "{record:?}");
        }
    }

    #[test]
    fn a_record_with_a_string_that_may_hold_json_is_read_and_refused_where_it_fails() {
        // Each has a string that opens on a brace, so the record is read.
        let cases = [
            (r#"{"a":"{}",}"#, 10),
            (r#"{"a":"{}" "b":1}"#, 10),
            (r#"{"a":"{}","b"}"#, 13),
            (r#"{"a":"{}","b":}"#, 14),
            (r#"{"a":"{}"} x"#, 11),
            (r#"{"a":"{}","b":[1,}"#, 17),
            (r#"{"a":"{}",1:2}"#, 10),
            (r#"{"a\q":"{}"}"#, 1),
            (r#"{"a":"{}","\ud800":1}"#, 10),
            ("{\"a\":\"{}\",\"\t\":1}", 10),
            (r#"{"a":"{}","b":"c}"#, 14),
        ];
        for (record, offset) in cases {
            assert_eq!(
                unwrapped(record, 3),
                Err(KeyError::Malformed { offset }),
                "{record}"
            );
        }
        // With no string that may hold JSON the record isn't read.
        assert_eq!(unwrapped(r#"{"a":1,}"#, 3).unwrap(), None);
    }

    #[test]
    fn a_string_that_cannot_hold_json_is_never_decoded() {
        // A string that opens on anything but white space, a brace, a bracket or a
        // backslash is passed on its first byte, however long it is.
        let long = "x".repeat(1 << 16);
        let record = format!(r#"{{"a":"{long}","b":"[1]"}}"#);
        let want = format!(r#"{{"a":"{long}","b":[1]}}"#);
        let got = unwrapped(&record, 3).unwrap();
        assert_eq!(got.as_deref(), Some(want.as_str()));
    }
}
