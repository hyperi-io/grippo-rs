// Project:   grippo
// File:      crates/grippo/src/sub/core/path.rs
// Purpose:   One field path grammar for the crate: JSON paths and the names parsers write
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Field paths, and the field names grippo's parsers write in the same
//! grammar.
//!
//! `a.b.c` steps through three keys. An empty key, or one holding `.`, `[`,
//! `]` or `"`, is written as a JSON string in brackets, `labels["app.kind"]`,
//! so the record `{"a.b":1}` writes the name `["a.b"]` and `{"a":{"b":1}}`
//! writes `a.b`. Every other key is written as it is.
//!
//! ```
//! use grippo::path::Path;
//!
//! assert_eq!(Path::parse(r#"labels["app.kind"]"#)?, Path::from_keys(["labels", "app.kind"])?);
//! assert_ne!(Path::parse(r#"["a.b"]"#)?, Path::parse("a.b")?);
//! # Ok::<(), grippo::path::PathError>(())
//! ```

use std::borrow::Cow;
use std::ops::Range;
use std::str::FromStr;

use memchr::{memchr, memchr2};
use thiserror::Error;

use crate::sub::core::hex;

/// The most dotted parts a whole-key-first path may have: a path of `n` parts
/// has `2^(n-1)` readings.
pub const MAX_DOTTED_PARTS: usize = 8;

/// One field path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path {
    reading: Reading,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Reading {
    /// One step per key or index.
    Steps(Vec<Step>),
    /// The text as one key, then each dot as a step, left to right.
    WholeKeyFirst(String),
}

/// One step down a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum Step {
    /// A key of an object.
    Key(String),
    /// An element of an array, by position.
    Index(usize),
    /// A key of an object or an element of an array, as a JSON Pointer's
    /// numeric segment is read.
    Either(String, usize),
}

/// One step of a [`Path`], as [`Path::to_steps`] lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathStep<'a> {
    /// A key of an object.
    Key(&'a str),
    /// An element of an array, by position.
    Index(usize),
}

/// Why a path can't be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PathError {
    /// A path with no keys.
    #[error("a path needs at least one key")]
    Empty,
    /// [`Path::parse`] text that isn't a path.
    #[error("{reason} at byte {offset}")]
    Syntax {
        /// The byte offset where reading stopped.
        offset: usize,
        /// What was expected there.
        reason: &'static str,
    },
    /// A whole-key-first path with more than [`MAX_DOTTED_PARTS`] parts.
    #[error("{parts} dotted parts, past the {max} a whole-key-first path takes", max = MAX_DOTTED_PARTS)]
    TooManyParts {
        /// The parts the text has.
        parts: usize,
    },
}

impl Path {
    /// A path in text: `a.b.c` steps through three keys, `["a.b"]` is one key
    /// with a dot in it, written as a JSON string, `a[0]` is the first element
    /// of the array at `a`, and `a["b.c"][2].d` mixes them.
    ///
    /// # Errors
    ///
    /// [`PathError::Empty`] for empty text, [`PathError::Syntax`] for an empty
    /// name, a bracket holding neither one JSON string nor an index, or text
    /// after a `]` that isn't `.` or `[`.
    pub fn parse(text: &str) -> Result<Self, PathError> {
        if text.is_empty() {
            return Err(PathError::Empty);
        }
        let bytes = text.as_bytes();
        let mut keys = Vec::new();
        let mut at = 0;
        let mut after_dot = false;
        loop {
            if bytes.get(at) == Some(&b'[') && !after_dot {
                let (step, next) = if bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
                    bracketed_index(bytes, at)?
                } else {
                    let (key, next) = quoted(bytes, at)?;
                    (Step::Key(key), next)
                };
                keys.push(step);
                at = next;
            } else {
                let len = bytes[at..]
                    .iter()
                    .position(|&b| b == b'.' || b == b'[')
                    .unwrap_or(bytes.len() - at);
                if len == 0 {
                    return Err(syntax(at, "a key name"));
                }
                keys.push(Step::Key(text[at..at + len].to_owned()));
                at += len;
            }
            after_dot = false;
            match bytes.get(at) {
                None => return Ok(Self::steps(keys)),
                Some(b'.') => {
                    at += 1;
                    after_dot = true;
                }
                Some(b'[') => {}
                Some(_) => return Err(syntax(at, "`.` or `[` after `]`")),
            }
        }
    }

    /// The keys as given, one step each, with no reading of dots or brackets.
    ///
    /// # Errors
    ///
    /// [`PathError::Empty`] when there are no keys.
    pub fn from_keys<I, K>(keys: I) -> Result<Self, PathError>
    where
        I: IntoIterator<Item = K>,
        K: Into<String>,
    {
        let keys: Vec<Step> = keys.into_iter().map(|k| Step::Key(k.into())).collect();
        if keys.is_empty() {
            return Err(PathError::Empty);
        }
        Ok(Self::steps(keys))
    }

    /// A JSON Pointer (RFC 6901): `/data/0/message` steps through `data`, `0`
    /// and `message`, with `~1` read as `/` and `~0` as `~`. A segment that's
    /// an array index, `0` or digits with no leading zero, is read as a key
    /// in an object and a position in an array. `""` is the root: the whole
    /// record, with no steps.
    ///
    /// # Errors
    ///
    /// [`PathError::Syntax`] for text that doesn't start with `/` or a `~`
    /// not followed by `0` or `1`.
    pub fn from_pointer(text: &str) -> Result<Self, PathError> {
        if text.is_empty() {
            return Ok(Self::steps(Vec::new()));
        }
        let step = |key: String| match index(&key) {
            Some(i) => Step::Either(key, i),
            None => Step::Key(key),
        };
        let steps = pointer_keys(text, step).map_err(|at| match at {
            0 => syntax(0, "`/` to start a pointer"),
            _ => syntax(at, "`~0` or `~1`"),
        })?;
        Ok(Self::steps(steps))
    }

    /// Dotted text read whole key first: `a.b.c` is tried as the one key
    /// `a.b.c`, then with each dot from the left as a step, the rest read the
    /// same way inside that key's object. The first reading that finds a value
    /// wins, so `a`, `b.c` comes before `a`, `b`, `c`, which comes before
    /// `a.b`, `c`. That reads literal dotted keys at any depth.
    ///
    /// # Errors
    ///
    /// [`PathError::TooManyParts`] past [`MAX_DOTTED_PARTS`] parts.
    pub fn whole_key_first(text: &str) -> Result<Self, PathError> {
        let parts = text.split('.').count();
        if parts > MAX_DOTTED_PARTS {
            return Err(PathError::TooManyParts { parts });
        }
        Ok(Self {
            reading: Reading::WholeKeyFirst(text.to_owned()),
        })
    }

    /// The steps of the path, in order. `None` for a path that has no one list
    /// of steps: [`Path::whole_key_first`], and a pointer with a numeric
    /// segment, which is a key or an index by what it finds.
    #[must_use]
    pub fn to_steps(&self) -> Option<Vec<PathStep<'_>>> {
        let Reading::Steps(steps) = &self.reading else {
            return None;
        };
        steps
            .iter()
            .map(|step| match step {
                Step::Key(key) => Some(PathStep::Key(key)),
                Step::Index(at) => Some(PathStep::Index(*at)),
                Step::Either(..) => None,
            })
            .collect()
    }

    #[doc(hidden)]
    pub const fn steps(steps: Vec<Step>) -> Self {
        Self {
            reading: Reading::Steps(steps),
        }
    }

    /// Each step list this path is read as, in the order tried, and the one
    /// whose miss is reported when none finds a value.
    #[doc(hidden)]
    pub fn readings(&self) -> (Vec<Cow<'_, [Step]>>, usize) {
        match &self.reading {
            Reading::Steps(steps) => (vec![Cow::Borrowed(steps)], 0),
            Reading::WholeKeyFirst(text) => {
                let parts: Vec<&str> = text.split('.').collect();
                let readings: Vec<Cow<'_, [Step]>> = groupings(&parts)
                    .into_iter()
                    .map(|keys| keys.into_iter().map(Step::Key).collect())
                    .collect();
                let plain = readings
                    .iter()
                    .position(|keys| keys.len() == parts.len())
                    .unwrap_or(0);
                (readings, plain)
            }
        }
    }
}

/// The keys of a JSON pointer that isn't `""`, with `~1` read as `/` and `~0`
/// as `~`, or the offset where it isn't one: 0 for text that doesn't start
/// with `/`, else a `~` not followed by `0` or `1`.
pub(crate) fn pointer_keys<T>(text: &str, made: impl Fn(String) -> T) -> Result<Vec<T>, usize> {
    let rest = text.strip_prefix('/').ok_or(0_usize)?;
    let mut at = 1;
    let mut keys = Vec::new();
    for segment in rest.split('/') {
        let mut key = String::with_capacity(segment.len());
        for (i, part) in segment.split('~').enumerate() {
            let (spelled, plain) = match part.as_bytes().first() {
                _ if i == 0 => ("", part),
                Some(b'0') => ("~", &part[1..]),
                Some(b'1') => ("/", &part[1..]),
                _ => return Err(at - 1),
            };
            key.push_str(spelled);
            key.push_str(plain);
            at += part.len() + 1;
        }
        keys.push(made(key));
    }
    Ok(keys)
}

/// A key read as an array index: `0`, or digits with no leading zero. One past
/// `usize` reads as its end, which is past any array's.
pub(crate) fn index(key: &str) -> Option<usize> {
    let digits = !key.is_empty() && key.bytes().all(|b| b.is_ascii_digit());
    let plain = digits && (key == "0" || !key.starts_with('0'));
    plain.then(|| key.parse().unwrap_or(usize::MAX))
}

/// The `[N]` at `at`, and the offset just past its `]`.
fn bracketed_index(bytes: &[u8], at: usize) -> Result<(Step, usize), PathError> {
    let digits = bytes[at + 1..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let text = &bytes[at + 1..at + 1 + digits];
    if text.len() > 1 && text[0] == b'0' {
        return Err(syntax(at + 1, "an index with no leading zero"));
    }
    let index = std::str::from_utf8(text)
        .ok()
        .and_then(|t| t.parse::<usize>().ok())
        .ok_or_else(|| syntax(at + 1, "an index that fits a usize"))?;
    if bytes.get(at + 1 + digits) != Some(&b']') {
        return Err(syntax(at + 1 + digits, "`]` after the index"));
    }
    Ok((Step::Index(index), at + 2 + digits))
}

/// The path as text for a message or a log, in the grammar [`Path::parse`]
/// reads: keys joined by `.`, a key that is empty or holds `.`, `[`, `]` or
/// `"` quoted, an index as `[n]`. A path from [`Path::parse`] or
/// [`Path::from_keys`] reads back as it was. This is no serialization for
/// the others: a pointer's step that reads as a key or an index shows as the
/// key, a whole-key-first path shows as its text, and the root, from
/// [`Path::from_pointer`] with `""`, is the empty text, which `parse` rejects.
/// [`Debug`](std::fmt::Debug) shows every step as it is.
impl std::fmt::Display for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let steps = match &self.reading {
            Reading::WholeKeyFirst(text) => return f.write_str(text),
            Reading::Steps(steps) => steps,
        };
        let mut out = String::new();
        for step in steps {
            match step {
                Step::Key(key) | Step::Either(key, _) => push_key(&mut out, key),
                Step::Index(i) => std::fmt::Write::write_fmt(&mut out, format_args!("[{i}]"))?,
            }
        }
        f.write_str(&out)
    }
}

impl FromStr for Path {
    type Err = PathError;

    fn from_str(text: &str) -> Result<Self, PathError> {
        Self::parse(text)
    }
}

const fn syntax(at: usize, why: &'static str) -> PathError {
    PathError::Syntax {
        offset: at,
        reason: why,
    }
}

/// The key in the `["..."]` at `at`, and the offset just past its `]`.
fn quoted(bytes: &[u8], at: usize) -> Result<(String, usize), PathError> {
    if bytes.get(at + 1) != Some(&b'"') {
        return Err(syntax(at + 1, "a JSON string after `[`"));
    }
    let (end, _) = string_end(bytes, at + 2).map_err(|_| syntax(at + 1, "a closing quote"))?;
    let key = unescaped(&bytes[at + 2..end])
        .ok()
        .and_then(|key| String::from_utf8(key).ok())
        .ok_or_else(|| syntax(at + 1, "a JSON string"))?;
    if bytes.get(end + 1) != Some(&b']') {
        return Err(syntax(end + 1, "`]` after the key"));
    }
    Ok((key, end + 2))
}

/// Every grouping of `parts` into dotted keys, in the whole-key-first order.
fn groupings(parts: &[&str]) -> Vec<Vec<String>> {
    let mut out = vec![vec![parts.join(".")]];
    for cut in 1..parts.len() {
        let head = parts[..cut].join(".");
        for rest in groupings(&parts[cut..]) {
            let mut keys = Vec::with_capacity(rest.len() + 1);
            keys.push(head.clone());
            keys.extend(rest);
            out.push(keys);
        }
    }
    out
}

/// Whether `key` is written quoted in a field name: it is empty or holds
/// `.`, `[`, `]` or `"`.
#[inline]
pub fn needs_quotes(key: &str) -> bool {
    key.is_empty() || key.bytes().any(|b| matches!(b, b'.' | b'[' | b']' | b'"'))
}

/// `key` as one part of a field name: as it is, or `["..."]` when it is empty
/// or holds `.`, `[`, `]` or `"`.
#[inline]
pub fn key_part(key: Cow<'_, str>) -> Cow<'_, str> {
    if needs_quotes(&key) {
        Cow::Owned(key_in_brackets(&key))
    } else {
        key
    }
}

/// `key` in `["..."]`, out of line so a plain key saves no registers for it.
#[cold]
#[inline(never)]
fn key_in_brackets(key: &str) -> String {
    let mut part = String::with_capacity(key.len() + 4);
    push_quoted(&mut part, key);
    part
}

/// [`key_part`] of a non-empty `key` whose caller has already found whether it
/// holds a byte that [`needs_quotes`] quotes, so a plain key is not read twice.
pub(crate) fn key_part_flagged(key: &str, quoted: bool) -> Cow<'_, str> {
    debug_assert_eq!(quoted, needs_quotes(key), "the flag reads {key:?} wrongly");
    if quoted {
        Cow::Owned(key_in_brackets(key))
    } else {
        Cow::Borrowed(key)
    }
}

/// The keys of one run of bytes read as text. The run is checked as UTF-8 once, and
/// a key of a valid run is a slice of it. A key the run can't slice, or any key of a
/// run that isn't valid, is checked alone.
pub(crate) struct KeyRun<'a> {
    bytes: &'a [u8],
    text: Option<&'a str>,
}

impl<'a> KeyRun<'a> {
    #[inline]
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            text: std::str::from_utf8(bytes).ok(),
        }
    }

    /// `at` of the run as text, `None` where that isn't UTF-8 or isn't in the run.
    #[inline]
    pub(crate) fn key(&self, at: Range<usize>) -> Option<&'a str> {
        self.text
            .and_then(|text| text.get(at.clone()))
            .or_else(|| key_alone(self.bytes, at))
    }
}

#[cold]
#[inline(never)]
fn key_alone(bytes: &[u8], at: Range<usize>) -> Option<&str> {
    std::str::from_utf8(bytes.get(at)?).ok()
}

/// Appends `key` to the field name `name`: after a `.`, or quoted.
pub fn push_key(name: &mut String, key: &str) {
    if needs_quotes(key) {
        push_quoted(name, key);
    } else {
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(key);
    }
}

fn push_quoted(out: &mut String, key: &str) {
    out.push_str("[\"");
    let mut rest = key;
    while let Some(at) = rest
        .bytes()
        .position(|b| matches!(b, b'"' | b'\\' | 0..=0x1f))
    {
        out.push_str(&rest[..at]);
        match rest.as_bytes()[at] {
            b @ (b'"' | b'\\') => out.extend(['\\', char::from(b)]),
            b => {
                let [hi, lo] = hex::lower(b);
                out.push_str("\\u00");
                out.extend([char::from(hi), char::from(lo)]);
            }
        }
        rest = &rest[at + 1..];
    }
    out.push_str(rest);
    out.push_str("\"]");
}

/// The name with every quoted key that needs no quotes written plain, so two
/// spellings of one name compare equal. Text with no `["` is returned as it is.
pub fn canonical(name: &str) -> Cow<'_, str> {
    if !name.contains("[\"") {
        return Cow::Borrowed(name);
    }
    let mut out = String::with_capacity(name.len());
    for key in keys(name) {
        push_key(&mut out, &key);
    }
    Cow::Owned(out)
}

/// The key a quoted part at the start of `text` spells, and its length, when
/// `text` opens with a whole `["..."]` followed by its end, `.` or `[`.
fn quoted_part(text: &str) -> Option<(String, usize)> {
    if !text.starts_with("[\"") {
        return None;
    }
    let (key, end) = quoted(text.as_bytes(), 0).ok()?;
    matches!(text.as_bytes().get(end), None | Some(b'.' | b'[')).then_some((key, end))
}

/// Whether [`quoted_part`] reads a key at the start of `text`, found without decoding it.
fn opens_with_a_part(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with("[\"")
        && string_end(bytes, 2).is_ok_and(|(end, _)| {
            unescape(&bytes[2..end], |_| ()).is_ok()
                && matches!(bytes[end + 1..], [b']'] | [b']', b'.' | b'[', ..])
        })
}

/// The first key of a field name, decoded, and what follows it.
///
/// What follows is nothing, or text from a `.` or a quoted part. A name is
/// read leniently: a `[` that opens no quoted part is part of its key, as a
/// parser that doesn't quote writes it.
pub fn first_key(name: &str) -> (Cow<'_, str>, &str) {
    if let Some((key, end)) = quoted_part(name) {
        return (Cow::Owned(key), &name[end..]);
    }
    let bytes = name.as_bytes();
    let mut at = usize::from(name.starts_with('['));
    let end = loop {
        let Some(i) = bytes.get(at..).and_then(|rest| memchr2(b'.', b'[', rest)) else {
            break bytes.len();
        };
        let j = at + i;
        if bytes[j] == b'.' || opens_with_a_part(&name[j..]) {
            break j;
        }
        at = j + 1;
    };
    (Cow::Borrowed(&name[..end]), &name[end..])
}

/// The text after a key's separator, `None` when the name ends there.
pub fn after_key(rest: &str) -> Option<&str> {
    if rest.is_empty() {
        None
    } else {
        Some(rest.strip_prefix('.').unwrap_or(rest))
    }
}

/// Whether `rest`, what follows a name's prefix, starts a key below it: the
/// text after its `.`, or the quoted part it opens with.
pub fn below(rest: &str) -> Option<&str> {
    rest.strip_prefix('.')
        .or_else(|| opens_with_a_part(rest).then_some(rest))
}

/// Every key of a field name a parser wrote, decoded.
///
/// A name with no quoted part splits at every `.`, and a quoted part is one
/// key with its JSON escapes undone, so a flat consumer gets the key as the
/// input spelled it.
///
/// ```
/// use grippo::path::keys;
///
/// let flat: Vec<_> = keys(r#"["say \"hi\""]"#).collect();
/// assert_eq!(flat, [r#"say "hi""#]);
/// assert_eq!(keys(r#"["a.b"]"#).collect::<Vec<_>>(), ["a.b"]);
/// assert_eq!(keys("a.b").collect::<Vec<_>>(), ["a", "b"]);
/// assert_eq!(keys(r#"labels["app.kind"]"#).collect::<Vec<_>>(), ["labels", "app.kind"]);
/// ```
pub fn keys(name: &str) -> impl Iterator<Item = Cow<'_, str>> {
    let mut rest = Some(name);
    std::iter::from_fn(move || {
        let (key, after) = first_key(rest?);
        rest = after_key(after);
        Some(key)
    })
}

/// `a == b`, by 8-byte words where a call to `memcmp` costs more than the
/// compare on a key or a field value a few words long.
#[doc(hidden)]
#[inline]
#[must_use]
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    // Under a word, two loads that overlap cover every length.
    if n < 2 {
        return n == 0 || a[0] == b[0];
    }
    if n < 4 {
        let pair = |s: &[u8], at: usize| u16::from_ne_bytes([s[at], s[at + 1]]);
        return pair(a, 0) == pair(b, 0) && pair(a, n - 2) == pair(b, n - 2);
    }
    if n < 8 {
        let quad = |s: &[u8], at: usize| {
            let mut w = [0; 4];
            w.copy_from_slice(&s[at..at + 4]);
            u32::from_ne_bytes(w)
        };
        return quad(a, 0) == quad(b, 0) && quad(a, n - 4) == quad(b, n - 4);
    }
    let word = |s: &[u8], at: usize| {
        let mut w = [0; 8];
        w.copy_from_slice(&s[at..at + 8]);
        u64::from_ne_bytes(w)
    };
    let mut at = 0;
    while at + 8 < n {
        if word(a, at) != word(b, at) {
            return false;
        }
        at += 8;
    }
    word(a, n - 8) == word(b, n - 8)
}

/// The record ends, or holds something its format doesn't allow, where a read
/// needs more.
#[derive(Debug)]
#[doc(hidden)]
pub struct Malformed;

/// The offset of the quote closing the string whose contents start at `from`,
/// and whether the string holds a backslash.
#[inline]
#[doc(hidden)]
pub fn string_end(json: &[u8], from: usize) -> Result<(usize, bool), Malformed> {
    // Reading through `escape::quote_end` costs a record read by path 2% to 4% more.
    let mut at = from;
    let mut escaped = false;
    loop {
        let rest = json.get(at..).ok_or(Malformed)?;
        let i = memchr2(b'"', b'\\', rest).ok_or(Malformed)?;
        if rest[i] == b'"' {
            return Ok((at + i, escaped));
        }
        escaped = true;
        at += i + 2;
    }
}

/// Decodes a JSON string's contents, between its quotes, handing each piece
/// to `out`. A raw control character, a bad escape or a lone surrogate is
/// malformed.
#[doc(hidden)]
pub fn unescape(mut raw: &[u8], mut out: impl FnMut(&[u8])) -> Result<(), Malformed> {
    loop {
        let run = memchr(b'\\', raw).unwrap_or(raw.len());
        let (text, rest) = raw.split_at(run);
        if text.iter().any(|&b| b < 0x20) {
            return Err(Malformed);
        }
        out(text);
        let Some((_, rest)) = rest.split_first() else {
            return Ok(());
        };
        if let Some((&letter, rest)) = rest.split_first()
            && let Some(byte) = one_byte(letter)
        {
            raw = rest;
            out(&[byte]);
            continue;
        }
        let (c, rest) = escaped(rest)?;
        raw = rest;
        out(c.encode_utf8(&mut [0; 4]).as_bytes());
    }
}

/// The byte an escape spells by the letter after its backslash, for all but `\u`.
#[inline]
const fn one_byte(letter: u8) -> Option<u8> {
    Some(match letter {
        b'"' | b'\\' | b'/' => letter,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        _ => return None,
    })
}

/// The character an escape spells, from the byte after its backslash, and what follows it.
pub(crate) fn escaped(raw: &[u8]) -> Result<(char, &[u8]), Malformed> {
    let (&letter, rest) = raw.split_first().ok_or(Malformed)?;
    match one_byte(letter) {
        Some(byte) => Ok((char::from(byte), rest)),
        None if letter == b'u' => code_point(rest),
        None => Err(Malformed),
    }
}

/// A JSON string's contents as [`unescape`] decodes them, in one allocation: decoding never makes
/// text longer.
pub(crate) fn unescaped(raw: &[u8]) -> Result<Vec<u8>, Malformed> {
    let mut out = Vec::with_capacity(raw.len());
    unescape(raw, |part| out.extend_from_slice(part))?;
    Ok(out)
}

/// Whether every escape in the contents of a JSON string, from its first backslash on, is one JSON
/// has, each `\u` pair of surrogates whole. A raw control character isn't looked for. `raw` starts
/// with a backslash.
#[doc(hidden)]
#[must_use]
pub fn escapes_ok(mut raw: &[u8]) -> bool {
    while let [b'\\', escape, rest @ ..] = raw {
        raw = match escape {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => rest,
            b'u' => match code_point(rest) {
                Ok((_, rest)) => rest,
                Err(Malformed) => return false,
            },
            _ => return false,
        };
        match memchr(b'\\', raw) {
            Some(next) => raw = &raw[next..],
            None => return true,
        }
    }
    raw.is_empty()
}

/// The character a `\u` escape spells, from its first hex digit, and what
/// follows it. A high surrogate takes the `\u` low surrogate after it.
pub(crate) fn code_point(raw: &[u8]) -> Result<(char, &[u8]), Malformed> {
    let high = hex4(raw)?;
    let mut rest = &raw[4..];
    let code = match high {
        0xD800..=0xDBFF => {
            let low = hex4(rest.strip_prefix(b"\\u").ok_or(Malformed)?)?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(Malformed);
            }
            rest = &rest[6..];
            0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00)
        }
        0xDC00..=0xDFFF => return Err(Malformed),
        code => code,
    };
    let code = u32::try_from(code).map_err(|_| Malformed)?;
    Ok((char::from_u32(code).ok_or(Malformed)?, rest))
}

fn hex4(raw: &[u8]) -> Result<u64, Malformed> {
    raw.get(..4).and_then(hex::value).ok_or(Malformed)
}

#[cfg(test)]
mod tests;
