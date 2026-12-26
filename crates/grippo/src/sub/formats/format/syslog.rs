// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/syslog.rs
// Purpose:   The syslog parser: RFC 5424 and BSD RFC 3164 headers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `<PRI>` then RFC 5424 when a version `1 ` follows, else the BSD form.
//!
//! A sender that writes the version and then a shorter header still parses:
//! timestamp, hostname, an app name when the next word could be one, then the
//! message. No line with a valid `<PRI>` is refused.
//!
//! A line with no `<PRI>` writes no `pri`, `facility` or `severity`. `syslog`
//! takes one only as a file holds it, `Mmm dd hh:mm:ss host tag: message`,
//! which is safe to detect. `syslog_nopri` takes any line with a timestamp the
//! BSD reader knows, and is never detected: an application's own log line
//! starts the same way.
//!
//! The header becomes fields, the message is written as `message` and handed
//! back as the body from its first non-space byte, with the format `cef`,
//! `leef` or `ndjson` when it starts that way, so a nested format parses
//! without a copy.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::sub::core::escape::{quote_end, undo_by};
use crate::sub::core::path::{key_part, key_part_flagged};
use crate::sub::core::terminal::{ESC, after_codes, after_codes_capped, trim_end_codes};
use crate::sub::core::tier::Tier;
use crate::sub::field::field::{Scan, field, ipv6_valid};
use crate::sub::formats::format::NameBudget;
use crate::sub::kernel::kernel::quoted;
use crate::sub::parser::parse::{
    FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, Scope, trim_end_by,
};
use crate::sub::signature::signature::{Signature, Specificity};

/// The syslog parser: `syslog`, or `syslog_nopri` from [`Syslog::pri_optional`].
#[derive(Debug, Clone)]
pub struct Syslog {
    signature: Signature,
    /// A body is syslog only with a `<PRI>`: a month alone opens plain text.
    body: Signature,
    no_pri: NoPri,
    levels: Levels,
    cisco: bool,
}

/// A syslog parser's settings, as a chain's `settings` holds them:
///
/// ```yaml
/// syslog_nopri:fw:
///   levels: names
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct SyslogConfig {
    /// How `facility` and `severity` are written. Default `numbers`.
    pub levels: Levels,
    /// Build [`Syslog::pri_optional`]'s parser, `syslog_nopri`: a line with
    /// no `<PRI>` reads when it starts with any timestamp the BSD reader
    /// knows. Off by default, and set by the name `syslog_nopri`.
    pub pri_optional: bool,
    /// Read Cisco's header forms, as docs/formats-logs-reference.md describes.
    /// Off by default: the check for Cisco evidence costs every line that
    /// opens like one of those headers.
    pub cisco: bool,
}

/// How the parser writes `facility` and `severity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Levels {
    /// Their codes, `20` and `5`.
    #[default]
    Numbers,
    /// Their names from [`FACILITIES`] and [`SEVERITIES`], `local4` and `notice`.
    Names,
}

/// Facility names, indexed by their RFC 5424 code.
pub const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clockd", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

/// Severity names, indexed by their RFC 5424 code.
pub const SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// Severity words, indexed by their RFC 5424 code, the long form GELF
/// receivers write for a numeric `level`.
pub const SEVERITY_WORDS: [&str; 8] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "informational",
    "debug",
];

/// The severity word for a code, or `None` past 7.
#[must_use]
pub fn severity_word(code: u8) -> Option<&'static str> {
    SEVERITY_WORDS.get(usize::from(code)).copied()
}

/// The facility name for a code, or `None` past 23.
#[must_use]
pub fn facility_name(code: u8) -> Option<&'static str> {
    FACILITIES.get(usize::from(code)).copied()
}

/// The severity name for a code, or `None` past 7.
#[must_use]
pub fn severity_name(code: u8) -> Option<&'static str> {
    SEVERITIES.get(usize::from(code)).copied()
}

/// The code for a facility name, exact and lower case.
#[must_use]
pub fn facility_code(name: &str) -> Option<u8> {
    FACILITIES
        .iter()
        .position(|f| *f == name)
        .and_then(|i| u8::try_from(i).ok())
}

/// The code for a severity name, exact and lower case.
#[must_use]
pub fn severity_code(name: &str) -> Option<u8> {
    SEVERITIES
        .iter()
        .position(|s| *s == name)
        .and_then(|i| u8::try_from(i).ok())
}

/// The highest `<PRI>`: facility 23 and severity 7.
pub const MAX_PRI: u16 = 191;

/// A PRI, facility or severity out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PriError {
    /// A PRI over [`MAX_PRI`].
    #[error("syslog PRI {0} is over 191")]
    Pri(u16),
    /// A facility over 23.
    #[error("syslog facility {0} is over 23")]
    Facility(u8),
    /// A severity over 7.
    #[error("syslog severity {0} is over 7")]
    Severity(u8),
}

/// The `(facility, severity)` a PRI holds, as `facility * 8 + severity`
/// (RFC 5424 Section 6.2.1).
///
/// # Errors
///
/// [`PriError::Pri`] for a PRI over [`MAX_PRI`].
pub fn split_pri(pri: u16) -> Result<(u8, u8), PriError> {
    let code = u8::try_from(pri)
        .ok()
        .filter(|&code| u16::from(code) <= MAX_PRI)
        .ok_or(PriError::Pri(pri))?;
    Ok((code / 8, code % 8))
}

/// The PRI for a facility and a severity, as `facility * 8 + severity`.
///
/// # Errors
///
/// [`PriError::Facility`] for a facility over 23, else
/// [`PriError::Severity`] for a severity over 7.
pub fn join_pri(facility: u8, severity: u8) -> Result<u16, PriError> {
    if facility > 23 {
        return Err(PriError::Facility(facility));
    }
    if severity > 7 {
        return Err(PriError::Severity(severity));
    }
    Ok(u16::from(facility) * 8 + u16::from(severity))
}

/// What a line with no `<PRI>` has to be for the parser to take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoPri {
    /// The header a file holds, whole: timestamp, hostname, tag.
    FileHeader,
    /// Any timestamp the BSD reader knows.
    AnyStamp,
}

impl Default for Syslog {
    fn default() -> Self {
        Self::new()
    }
}

impl Syslog {
    /// The parser `auto` can pick: a line with a `<PRI>`, or one a file
    /// holds, `Mmm dd hh:mm:ss host tag: message`.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored(std::iter::once("<").chain(MONTHS))
            .after_codes(true)
            .verify(|span, _| {
                let rest = after_codes(span);
                // Behind a code, the reader drops the codes that close a line.
                pri(rest).is_some()
                    || file_header(if rest.len() < span.len() {
                        trim_end_codes(rest)
                    } else {
                        rest
                    })
                    .is_some()
            })
            .specificity(Specificity::Generic)
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: the literals are non-empty"));
        let body = Signature::builder()
            .anchored(["<"])
            .after_codes(true)
            .verify(|span, _| pri(after_codes(span)).is_some())
            .specificity(Specificity::Generic)
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: `<` is a non-empty literal"));
        Self {
            signature,
            body,
            no_pri: NoPri::FileHeader,
            levels: Levels::Numbers,
            cisco: false,
        }
    }

    /// The parser for a source known to send syslog with no `<PRI>`: any
    /// line that starts with a timestamp is read as a BSD header. It has no
    /// signature, so `auto` never picks it.
    ///
    /// # Panics
    ///
    /// Never: an empty signature always builds.
    #[must_use]
    pub fn pri_optional() -> Self {
        let signature = super::empty_signature();
        Self {
            body: signature.clone(),
            signature,
            no_pri: NoPri::AnyStamp,
            levels: Levels::Numbers,
            cisco: false,
        }
    }

    /// The parser `config` describes: `syslog_nopri` with `pri_optional` on,
    /// else `syslog`.
    #[must_use]
    pub fn from_config(config: &SyslogConfig) -> Self {
        let parser = if config.pri_optional {
            Self::pri_optional()
        } else {
            Self::new()
        };
        parser.levels(config.levels).cisco(config.cisco)
    }

    /// This parser, writing `facility` and `severity` as `levels` says.
    #[must_use]
    pub const fn levels(mut self, levels: Levels) -> Self {
        self.levels = levels;
        self
    }

    /// This parser, reading Cisco's header forms when `on`: an origin id,
    /// counters, a time of day, an IOS XR node, and a router with its task.
    /// Each is read only with Cisco evidence, and the check for it costs
    /// every line that opens like one of those headers, so it is off by
    /// default.
    #[must_use]
    pub const fn cisco(mut self, on: bool) -> Self {
        self.cisco = on;
        self
    }
}

/// The month names a header with no `<PRI>` may start with.
const MONTHS: [&str; 12] = [
    "Jan ", "Feb ", "Mar ", "Apr ", "May ", "Jun ", "Jul ", "Aug ", "Sep ", "Oct ", "Nov ", "Dec ",
];

/// `min` to `max` digits at `i`: their value, and where they end.
fn digits(h: &[u8], i: usize, min: usize, max: usize) -> Option<(u16, usize)> {
    let run = h.get(i..)?;
    let n = run
        .iter()
        .take(max)
        .take_while(|b| b.is_ascii_digit())
        .count();
    let value = run[..n]
        .iter()
        .fold(0_u16, |v, &d| v * 10 + u16::from(d - b'0'));
    (n >= min).then_some((value, i + n))
}

/// Where `Mmm dd hh:mm:ss` at the start ends, or that with a four-digit year
/// after the day. Stricter than the field primitives, which read `9:00` as a
/// time: nothing else says this line is syslog.
fn file_stamp(h: &[u8]) -> Option<usize> {
    let month = h.get(..4)?;
    if !MONTHS.iter().any(|m| m.as_bytes() == month) {
        return None;
    }
    let padded = usize::from(h.get(4) == Some(&b' '));
    let (day, mut at) = digits(h, 4 + padded, 1, 2 - padded)?;
    if let Some((_, year)) = digits(h, at + 1, 4, 4).filter(|_| h.get(at) == Some(&b' ')) {
        at = year;
    }
    let (hour, colon) = digits(h, at + 1, 2, 2).filter(|_| h.get(at) == Some(&b' '))?;
    let (minute, at) = digits(h, colon + 1, 2, 2).filter(|_| h.get(colon) == Some(&b':'))?;
    let (second, end) = digits(h, at + 1, 2, 2).filter(|_| h.get(at) == Some(&b':'))?;
    ((1..=31).contains(&day) && hour < 24 && minute < 60 && second < 61).then_some(end)
}

/// The header of a line with no `<PRI>`: where its timestamp and its hostname
/// end. A tag or a nested format has to follow the hostname, so prose that
/// starts with a date isn't taken.
fn file_header(h: &[u8]) -> Option<(usize, usize)> {
    let stamp = file_stamp(h)?;
    let name = h
        .get(stamp + 1..)?
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        .count();
    let mut host = stamp + 1 + name;
    if h.get(host) == Some(&b':') {
        host = ipv6_host_end(h, stamp + 1)?;
    }
    if h[stamp] != b' ' || host == stamp + 1 || h.get(host) != Some(&b' ') {
        return None;
    }
    (body_format(&h[host + 1..], after_codes).is_some() || file_tag(&h[host + 1..]))
        .then_some((stamp, host))
}

/// Where the token at `from` ends when it is an IPv6 address, which the
/// hostname characters stop short of at its first `:`.
fn ipv6_host_end(h: &[u8], from: usize) -> Option<usize> {
    let token = h.get(from..)?.split(|&b| b == b' ').next()?;
    ipv6_valid(token).then_some(from + token.len())
}

/// A tag as a file's header holds one, `name:` or `name[pid]:`, with no
/// space and no `=` in it. The BSD reader's looser tag is for a line a
/// `<PRI>` or the caller has already called syslog.
fn file_tag(rest: &[u8]) -> bool {
    let name = rest
        .iter()
        .take_while(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-' | b'(' | b')' | b'@')
        })
        .count();
    let mut end = name;
    if rest.get(end) == Some(&b'[') {
        let pid = rest[end + 1..]
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            .count();
        if pid == 0 || rest.get(end + 1 + pid) != Some(&b']') {
            return false;
        }
        end += pid + 2;
    }
    (1..=48).contains(&name)
        && rest.get(end) == Some(&b':')
        && rest.get(end + 1).is_none_or(|&b| b == b' ')
}

/// `<PRI>` at the start: the value, up to [`MAX_PRI`], and where the header
/// resumes.
fn pri(span: &[u8]) -> Option<(u16, usize)> {
    if span.first() != Some(&b'<') {
        return None;
    }
    let n = span[1..]
        .iter()
        .take(4)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if !(1..=3).contains(&n) || span.get(1 + n) != Some(&b'>') {
        return None;
    }
    let value = span[1..=n]
        .iter()
        .fold(0_u16, |v, &d| v * 10 + u16::from(d - b'0'));
    (value <= MAX_PRI).then_some((value, n + 2))
}

const fn text(bytes: &[u8]) -> FieldValue<'_> {
    FieldValue::borrowed(bytes, Hint::Text)
}

/// The numbers 0 to [`MAX_PRI`] written out in order: one digit each for 0 to
/// 9, two for 10 to 99, three after, so a `<PRI>` and the two fields it makes
/// borrow their text and allocate nothing.
const PRI_TEXT: &str = "0123456789101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899100101102103104105106107108109110111112113114115116117118119120121122123124125126127128129130131132133134135136137138139140141142143144145146147148149150151152153154155156157158159160161162163164165166167168169170171172173174175176177178179180181182183184185186187188189190191";

/// `n` as text, from [`PRI_TEXT`] up to [`MAX_PRI`].
fn pri_text(n: u16) -> Option<&'static str> {
    let (at, len) = match n {
        0..=9 => (usize::from(n), 1),
        10..=99 => (10 + (usize::from(n) - 10) * 2, 2),
        100..=MAX_PRI => (190 + (usize::from(n) - 100) * 3, 3),
        _ => return None,
    };
    PRI_TEXT.get(at..at + len)
}

/// `n`, at most [`MAX_PRI`], as a value borrowing its text from [`PRI_TEXT`].
fn number(n: u16) -> FieldValue<'static> {
    FieldValue::borrowed(pri_text(n).unwrap_or_default().as_bytes(), Hint::Int)
}

/// The token from `i` to the next space, and where the next token starts.
fn token(h: &[u8], i: usize) -> Option<(&[u8], usize)> {
    let rest = h.get(i..)?;
    let n = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
    (n > 0).then(|| (&rest[..n], (i + n + 1).min(h.len())))
}

/// The format a message starts with, when it names one. `CEF:` and `LEEF:` may
/// follow terminal control sequences, which `skip` reads past. The hint for a
/// nested parser skips as far as that parser does, the first 16 KiB, and the
/// recognition of a line's own header skips them all.
fn body_format(message: &[u8], skip: impl Fn(&[u8]) -> &[u8]) -> Option<&'static str> {
    if message.starts_with(b"CEF:") {
        Some("cef")
    } else if message.starts_with(b"LEEF:") {
        Some("leef")
    } else if message.first() == Some(&b'{') {
        Some("ndjson")
    } else if message.first() == Some(&ESC) {
        let rest = skip(message);
        if rest.starts_with(b"LEEF:") {
            Some("leef")
        } else if rest.starts_with(b"CEF:") {
            Some("cef")
        } else {
            None
        }
    } else {
        None
    }
}

/// A byte that ends an SD-ID: a space or `]`.
const SD_ID: u8 = 1;
/// The byte that ends a PARAM-NAME: `=`.
const SD_NAME: u8 = 2;
/// A byte [`key_part`] quotes a name for.
const SD_QUOTE: u8 = 4;

/// Each byte's [`SD_ID`], [`SD_NAME`] and [`SD_QUOTE`] bits.
static SD_CLASS: [u8; 256] = {
    let mut table = [0; 256];
    table[b' ' as usize] = SD_ID;
    table[b']' as usize] = SD_ID | SD_QUOTE;
    table[b'=' as usize] = SD_NAME;
    table[b'.' as usize] = SD_QUOTE;
    table[b'[' as usize] = SD_QUOTE;
    table[b'"' as usize] = SD_QUOTE;
    table
};

/// How far [`sd_name`] reads a byte at a time before it hands the rest of a
/// long name to memchr.
const SD_SHORT: usize = 16;

/// The name from `i` to the first byte with a `stop` bit, as one part of a
/// field name, and where it ends. `None` when no such byte follows or the
/// name isn't UTF-8.
fn sd_name(h: &[u8], i: usize, stop: u8) -> Option<(Cow<'_, str>, usize)> {
    let short = h.len().min(i + SD_SHORT);
    let mut end = i;
    let mut seen = 0;
    while end < short {
        let class = SD_CLASS[usize::from(h[end])];
        if class & stop != 0 {
            break;
        }
        seen |= class;
        end += 1;
    }
    if end == short {
        let tail = &h[short..];
        let n = if stop == SD_NAME {
            memchr::memchr(b'=', tail)
        } else {
            memchr::memchr2(b' ', b']', tail)
        }?;
        let tail = &tail[..n];
        if memchr::memchr3(b'.', b'[', b']', tail)
            .or_else(|| memchr::memchr(b'"', tail))
            .is_some()
        {
            seen |= SD_QUOTE;
        }
        end = short + n;
    }
    let name = quoted::text(h.get(i..end)?)?;
    let part = if name.is_empty() {
        key_part(Cow::Borrowed(name))
    } else {
        key_part_flagged(name, seen & SD_QUOTE != 0)
    };
    Some((part, end))
}

/// The byte an escape in an RFC 5424 PARAM-VALUE stands for.
const fn sd_escape(b: u8) -> Option<u8> {
    match b {
        b'"' | b'\\' | b']' => Some(b),
        _ => None,
    }
}

/// One SD-ELEMENT's params from `j`, the space after its id: writes each and
/// returns where the closing `]` should be. A value with no `\"`, `\\` or `\]` is
/// borrowed as written, a backslash that escapes nothing included, so a
/// write-back finds it where it sits. Each param is written under the id, of `id`
/// bytes, so each charges it to `ids`, and one past what the line allows ends the read.
fn sd_params<'a>(
    h: &'a [u8],
    mut j: usize,
    id: usize,
    ids: &mut NameBudget,
    out: &mut dyn FieldSink<'a>,
) -> Option<usize> {
    while h.get(j) == Some(&b' ') {
        ids.charge(id).then_some(())?;
        let (name, eq) = sd_name(h, j + 1, SD_NAME)?;
        if h.get(eq + 1) != Some(&b'"') {
            return None;
        }
        let (close, escaped) = quote_end(h, eq + 2, b'"', sd_escape)?;
        let raw = &h[eq + 2..close];
        if escaped {
            out.field_with(&name, Hint::Text, raw.len(), &mut |buf| {
                undo_by(raw, sd_escape, buf);
            });
        } else {
            out.field(&name, text(raw));
        }
        j = close + 1;
    }
    Some(j)
}

/// RFC 5424 STRUCTURED-DATA from `i`: writes `structured_data.<id>.<param>`,
/// or `structured_data.<id>` as an empty value for an element with no params, and
/// returns the end, or `None` when it is malformed. A `-` that starts a word is
/// no structured data, so the end is the `-`.
fn structured_data<'a>(h: &'a [u8], mut i: usize, out: &mut dyn FieldSink<'a>) -> Option<usize> {
    if h.get(i) == Some(&b'-') {
        // A word such as `-42` is the message of a header with no structured data.
        let after = &h[i + 1..];
        let word = !after.starts_with(crate::sub::core::UTF8_BOM)
            && after
                .first()
                .is_some_and(|b| b.is_ascii_graphic() || !b.is_ascii());
        return Some(if word { i } else { i + 1 });
    }
    let (mark, start) = (out.mark(), i);
    let mut seen = false;
    let mut ids = NameBudget::new(h.len());
    while h.get(i) == Some(&b'[') {
        seen = true;
        let (id, id_end) = sd_name(h, i + 1, SD_ID)?;
        out.push_prefix("structured_data.");
        out.push_scope(&id, Scope::First);
        let params = sd_params(h, id_end, id.len(), &mut ids, out);
        out.pop_scope();
        out.pop_prefix();
        // Past what the line allows, the header stands and the message starts at the first `[`.
        if !ids.charge(0) {
            out.rollback(mark);
            return Some(start);
        }
        let j = params?;
        if h.get(j) != Some(&b']') {
            return None;
        }
        // An element with no params, `[exampleSDID@32473]`, is still there.
        if j == id_end {
            out.push_prefix("structured_data.");
            out.field(&id, FieldValue::borrowed(b"", Hint::Text));
            out.pop_prefix();
        }
        i = j + 1;
    }
    seen.then_some(i)
}

/// Whether `word` reads as a process id: a number, or `-` for none.
fn is_procid(word: &[u8]) -> bool {
    word == b"-" || word.iter().all(u8::is_ascii_digit)
}

/// The header some senders write after the version: a timestamp and a
/// hostname, then an app name when the next word could be one, then the
/// message. `None` unless a timestamp starts it.
fn short_header<'a>(h: &'a [u8], start: usize, out: &mut dyn FieldSink<'a>) -> Option<usize> {
    let (stamp, at) = token(h, start)?;
    let dated = stamp.first().is_some_and(u8::is_ascii_digit)
        && stamp
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'T' | b'Z' | b':' | b'.' | b'+' | b'-'));
    if !dated && stamp != b"-" {
        return None;
    }
    let (host, mut at) = token(h, at)?;
    if dated {
        out.field("timestamp", text(stamp));
    }
    if host != b"-" {
        out.field("hostname", text(host));
    }
    let named = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/');
    if let Some((app, next)) = token(h, at)
        && next < h.len()
        && app.len() <= 48
        && app.iter().all(named)
    {
        out.field("appname", text(app));
        at = next;
        // Senders that stop before the structured data still write a process
        // id and a nil message id.
        if let Some((pid, after_pid)) = token(h, at)
            && is_procid(pid)
            && let Some(([b'-'], after_msgid)) = token(h, after_pid)
            && after_msgid < h.len()
        {
            if pid != b"-" {
                out.field("procid", text(pid));
            }
            at = after_msgid;
        }
    }
    Some(at)
}

/// The header after `<PRI>1 `: RFC 5424 in full, else the short form, else
/// `None` for a line that only looks versioned.
fn rfc5424<'a>(h: &'a [u8], start: usize, out: &mut dyn FieldSink<'a>) -> Option<usize> {
    let version = text(&h[start - 2..start - 1]);
    let mark = out.mark();
    out.field("version", version.clone());
    if let Some(end) = full_header(h, start, out) {
        return Some(end);
    }
    out.rollback(mark);
    out.field("version", version);
    let end = short_header(h, start, out);
    if end.is_none() {
        out.rollback(mark);
    }
    end
}

/// The full RFC 5424 header from `start`: five fields, then structured data.
fn full_header<'a>(h: &'a [u8], start: usize, out: &mut dyn FieldSink<'a>) -> Option<usize> {
    let mut i = start;
    let mut ids = [&b""[..]; 2];
    for name in ["timestamp", "hostname", "appname", "procid", "msgid"] {
        let (tok, next) = token(h, i)?;
        if tok != b"-" {
            out.field(name, text(tok));
        }
        ids = [ids[1], tok];
        i = next;
    }
    let end = structured_data(h, i, out)?;
    // A word such as `-D` can be the sixth of any text, so the ids before it have to read as ids.
    if end == i && h[i] == b'-' && !is_procid(ids[0]) && ids[1] != b"-" {
        return None;
    }
    Some(if h.get(end) == Some(&b' ') {
        end + 1
    } else {
        end
    })
}

/// A field's scan, as the field module has it.
type Scanner = fn(&[u8], usize) -> Scan;

/// The field scans the BSD header reads its timestamp with, looked up once.
struct Scanners {
    syslog_timestamp: Scanner,
    iso8601: Scanner,
    month: Scanner,
    monthday: Scanner,
    year: Scanner,
    time: Scanner,
}

static SCANNERS: LazyLock<Scanners> = LazyLock::new(|| {
    let by = |name: &str| {
        field(name).map_or_else(
            || unreachable!("invariant: {name} is a built-in field"),
            |f| f.scan,
        )
    };
    Scanners {
        syslog_timestamp: by("SYSLOGTIMESTAMP"),
        iso8601: by("TIMESTAMP_ISO8601"),
        month: by("MONTH"),
        monthday: by("MONTHDAY"),
        year: by("YEAR"),
        time: by("TIME"),
    }
});

/// Where `scan` ends a match at `at`, if it matches.
fn matched(scan: Scanner, h: &[u8], at: usize) -> Option<usize> {
    match scan(h, at) {
        Scan::Match(end) => Some(end),
        _ => None,
    }
}

/// `MMM DD YYYY HH:MM:SS`, Cisco's form with the year.
fn with_year(h: &[u8], i: usize) -> Option<usize> {
    let scanners = &*SCANNERS;
    let month = matched(scanners.month, h, i)?;
    let day = Some(skip_spaces(h, month))
        .filter(|&at| at > month)
        .and_then(|at| matched(scanners.monthday, h, at))?;
    let year = matched(scanners.year, h, day + 1).filter(|_| h.get(day) == Some(&b' '))?;
    matched(scanners.time, h, year + 1).filter(|_| h.get(year) == Some(&b' '))
}

/// Where a BSD, ISO 8601 or Cisco timestamp at `i` ends, when a space or
/// `: ` follows it.
fn stamp_end(h: &[u8], i: usize) -> Option<usize> {
    let end = matched(SCANNERS.syslog_timestamp, h, i)
        .or_else(|| matched(SCANNERS.iso8601, h, i))
        .or_else(|| with_year(h, i))?;
    match h.get(end) {
        Some(b' ') => Some(end),
        Some(b':') if h.get(end + 1).is_none_or(|&b| b == b' ') => Some(end),
        _ => None,
    }
}

/// [`stamp_end`], reading a month in any case, such as `OCT`, as `Oct`.
fn timestamp_end(h: &[u8], i: usize) -> Option<usize> {
    stamp_end(h, i).or_else(|| {
        let rest = h.get(i..)?;
        let letters = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
        if letters < 3 {
            return None;
        }
        let mut buf = [0_u8; 40];
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        buf[0].make_ascii_uppercase();
        buf[1..letters.min(len)].make_ascii_lowercase();
        (buf[..len] != rest[..len])
            .then(|| stamp_end(&buf[..len], 0))
            .flatten()
            .map(|end| i + end)
    })
}

fn skip_spaces(h: &[u8], i: usize) -> usize {
    i + h[i..].iter().take_while(|&&b| b == b' ').count()
}

/// The width of the clock marker at `i`: 1 for the `*` Cisco writes when its
/// clock isn't set or the `.` when it isn't synced, before a month, else 0.
fn clock_marker(h: &[u8], i: usize) -> usize {
    usize::from(
        matches!(h.get(i), Some(b'*' | b'.')) && h.get(i + 1).is_some_and(u8::is_ascii_alphabetic),
    )
}

/// Whether the word at `at` may be a header field: a hostname, router or tag.
/// A vendor's message code, Cisco's `%LINK-5-CHANGED:` or Huawei's
/// `%%01MOD/4/BRIEF(l):`, belongs to the message. Any other `%` word reads
/// as a tag, up to its `:`, `[` or space.
#[inline]
fn is_field(h: &[u8], at: usize) -> bool {
    h.get(at) != Some(&b'%') || !(huawei_code(&h[at..]) || cisco_name_len(&h[at..]).is_some())
}

/// Whether `rest` opens with a whole Huawei message code: `%%`, digits, a
/// module, a severity of 0 to 7, a mnemonic and a class in brackets, as in
/// `%%01SHELL/4/X(l)`, then the end, a space, a `:` or a `[`.
fn huawei_code(rest: &[u8]) -> bool {
    let Some(code) = rest.strip_prefix(b"%%") else {
        return false;
    };
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let digits = code.iter().take_while(|b| b.is_ascii_digit()).count();
    let code = &code[digits..];
    let module = code.iter().take_while(|b| word(b)).count();
    let Some(code) = code[module..].strip_prefix(b"/") else {
        return false;
    };
    let [severity, b'/', code @ ..] = code else {
        return false;
    };
    let mnemonic = code.iter().take_while(|b| word(b)).count();
    let Some(code) = code[mnemonic..].strip_prefix(b"(") else {
        return false;
    };
    let class = code.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    let Some(code) = code[class..].strip_prefix(b")") else {
        return false;
    };
    digits > 0
        && module > 0
        && matches!(severity, b'0'..=b'7')
        && mnemonic > 0
        && class > 0
        && code.first().is_none_or(|b| matches!(b, b' ' | b':' | b'['))
}

/// Whether a timestamp the BSD reader knows could start here, after a clock
/// marker if there is one: a digit, or a month's first three letters in any
/// case.
fn stamp_could_start(rest: &[u8]) -> bool {
    let rest = &rest[clock_marker(rest, 0)..];
    rest.first().is_some_and(u8::is_ascii_digit)
        || rest.get(..3).is_some_and(|start| {
            MONTHS
                .iter()
                .any(|month| month.as_bytes()[..3].eq_ignore_ascii_case(start))
        })
}

/// Zone names a device writes after its timestamp, as Cisco IOS does under
/// `show-timezone`, `UTC` in `Mar  1 00:04:11.123 UTC: %SYS-5-CONFIG_I: ...`.
const ZONES: [&str; 40] = [
    "UTC", "GMT", "BST", "IST", "WET", "WEST", "CET", "CEST", "EET", "EEST", "MSK", "EST", "EDT",
    "CST", "CDT", "MST", "MDT", "PST", "PDT", "AKST", "AKDT", "HST", "NST", "NDT", "AST", "ADT",
    "JST", "KST", "HKT", "SGT", "SST", "WIB", "WITA", "WIT", "PKT", "ICT", "NZST", "NZDT", "AEST",
    "AEDT",
];

/// The zone name that follows a timestamp ending at `end`, `: ` after it, and
/// where the header goes on past that colon.
fn zone_after(h: &[u8], end: usize) -> Option<(&[u8], usize)> {
    if h.get(end) != Some(&b' ') {
        return None;
    }
    let rest = &h[end + 1..];
    let n = rest.iter().take_while(|b| b.is_ascii_uppercase()).count();
    let colon = rest.get(n) == Some(&b':') && rest.get(n + 1).is_none_or(|&b| b == b' ');
    if !colon || !(3..=4).contains(&n) {
        return None;
    }
    let zone = &rest[..n];
    let named = std::str::from_utf8(zone).is_ok_and(|z| ZONES.contains(&z));
    named.then_some((zone, end + 1 + n + 1))
}

/// Whether the BSD reader gives up when it finds no timestamp.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stamp {
    /// A `<PRI>` already said syslog.
    IfThere,
    /// Nothing else has.
    Needed,
}

/// A tag at `i`, `name:` or `name[pid]:`: the name, the pid, and where the
/// message starts.
fn tag(h: &[u8], i: usize) -> Option<(&[u8], Option<&[u8]>, usize)> {
    let len = h
        .get(i..)?
        .iter()
        .take_while(|&&b| b.is_ascii_graphic() && !matches!(b, b'[' | b':' | b'{' | b'"'))
        .count();
    if len == 0 || !is_field(h, i) {
        return None;
    }
    let mut j = i + len;
    let mut procid = None;
    if h.get(j) == Some(&b'[')
        && let Some(close) = h[j..].iter().position(|&b| b == b']')
    {
        procid = Some(&h[j + 1..j + close]);
        j += close + 1;
    }
    (h.get(j) == Some(&b':') && h.get(j + 1).is_none_or(|&b| b == b' '))
        .then(|| (&h[i..i + len], procid, (j + 2).min(h.len())))
}

/// A run of digits and a colon at `i`: where the digits end, and where the
/// header goes on after the colon and the spaces behind it.
fn counter_at(h: &[u8], i: usize) -> Option<(usize, usize)> {
    let digits = h
        .get(i..)?
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    (digits > 0 && h.get(i + digits) == Some(&b':'))
        .then(|| (i + digits, skip_spaces(h, i + digits + 1)))
}

/// The numbers a header opens with: a counter, and when `cisco` allows it a
/// device sequence number of at least three digits after that. A lone number
/// needs a space after its colon, so a time of day isn't read as one.
struct Counters {
    first: Range<usize>,
    second: Option<Range<usize>>,
    next: usize,
}

fn counters(h: &[u8], start: usize) -> Option<Counters> {
    let (end, next) = counter_at(h, start)?;
    match counter_at(h, next) {
        Some((end2, next2)) if end2 - next >= 3 => Some(Counters {
            first: start..end,
            second: Some(next..end2),
            next: next2,
        }),
        _ if h.get(end + 1) == Some(&b' ') => Some(Counters {
            first: start..end,
            second: None,
            next,
        }),
        _ => None,
    }
}

/// A Cisco `logging origin-id` at `i`, which the device puts at the start of
/// the message: a hostname, IPv4 or IPv6 address and a colon, `router1: `.
/// Returns the origin's range and where the header goes on. A timestamp or a
/// time of day has to follow, after any counters, so a tag such as `su: ` is
/// left alone.
fn origin_id(h: &[u8], i: usize) -> Option<(Range<usize>, usize)> {
    let (word, next) = token(h, i)?;
    let name = word.strip_suffix(b":")?;
    let plain = name
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !name.iter().all(u8::is_ascii_digit);
    if name.is_empty() || !(plain || ipv6_valid(name)) || !is_field(h, i) {
        return None;
    }
    let next = skip_spaces(h, next);
    let after = counters(h, next).map_or(next, |c| c.next);
    let at = after + clock_marker(h, after);
    timestamp_end(h, at).or_else(|| time_only_end(h, at))?;
    Some((i..i + name.len(), next))
}

/// An IOS XR node id, `RP/0/RP1/CPU0`, at `i`: where it ends, at its colon.
fn node_end(h: &[u8], i: usize) -> Option<usize> {
    let len = h
        .get(i..)?
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_'))
        .count();
    let node = &h[i..i + len];
    let cpu = node.rsplit(|&b| b == b'/').next()?;
    let slashes = memchr::memchr_iter(b'/', node).count();
    (h.get(i + len) == Some(&b':')
        && slashes >= 2
        && cpu.len() > 3
        && cpu.starts_with(b"CPU")
        && cpu[3..].iter().all(u8::is_ascii_digit))
    .then_some(i + len)
}

/// A time of day with no date, `02:18:37`, which a numbered Cisco header or
/// one led by an origin id may carry as its timestamp. It ends at a `:`.
fn time_only_end(h: &[u8], i: usize) -> Option<usize> {
    matched(SCANNERS.time, h, i).filter(|&end| h.get(end) == Some(&b':'))
}

/// The length of the `FACILITY-SEVERITY-MNEMONIC` after the `%` that opens
/// `rest`, with a severity of 0 to 7, as in `%LINK-5-CHANGED`.
fn cisco_name_len(rest: &[u8]) -> Option<usize> {
    let code = rest.strip_prefix(b"%")?;
    // The last two dashes split the name: the facility, a one digit severity
    // and the mnemonic.
    let (mut last, mut before) = (usize::MAX, usize::MAX);
    let mut len = 0;
    for &b in code {
        match b {
            b'-' => (before, last) = (last, len),
            b'_' => {}
            b if b.is_ascii_alphanumeric() => {}
            _ => break,
        }
        len += 1;
    }
    (before != usize::MAX
        && before > 0
        && last == before + 2
        && matches!(code[before + 1], b'0'..=b'7')
        && len > last + 1)
        .then_some(len)
}

/// Whether `rest` opens with a Cisco message code, `%FACILITY-SEVERITY-MNEMONIC`
/// and a `:` or ` :` after it, as in `%LINK-5-CHANGED:` and
/// `%OS-SYSLOG-1-LOG_ALERT_OWNER_PLANE :`.
fn cisco_code(rest: &[u8]) -> bool {
    cisco_name_len(rest).is_some_and(|len| {
        let after = &rest[1 + len..];
        after.starts_with(b":") || after.starts_with(b" :")
    })
}

/// The hostname at `i`, and where the header goes on. A tag, a vendor's code and the last word
/// aren't one. No hostname holds a comma, a quote or a bracket, so JSON starts the message, and `<`
/// starts a level some relays write.
#[inline]
fn hostname(h: &[u8], i: usize) -> Option<(&[u8], usize)> {
    let (tok, next) = token(h, i)?;
    let named = (!tok.ends_with(b":") || ipv6_valid(tok))
        && !tok.starts_with(b"<")
        && is_field(h, i)
        && !tok
            .iter()
            .any(|b| matches!(b, b'[' | b'|' | b',' | b'{' | b'"'))
        && next < h.len();
    named.then(|| (tok, skip_spaces(h, next)))
}

/// What follows the hostname: a lone `:`, or a tag. Returns where the message
/// starts.
fn after_host<'a>(h: &'a [u8], i: usize, put: &mut impl Put<'a>) -> usize {
    if h.get(i) == Some(&b':') && h.get(i + 1).is_none_or(|&b| b == b' ') {
        return (i + 2).min(h.len());
    }
    let Some((name, procid, message)) = tag(h, i) else {
        return i;
    };
    put.put(Slot::Appname, name);
    if let Some(p) = procid {
        put.put(Slot::Procid, p);
    }
    message
}

/// A header field, in the order a header holds them.
#[derive(Clone, Copy)]
enum Slot {
    Origin,
    Counter,
    Sequence,
    Node,
    Router,
    Timestamp,
    Timezone,
    Hostname,
    Appname,
    Procid,
}

impl Slot {
    const ALL: [Self; 10] = [
        Self::Origin,
        Self::Counter,
        Self::Sequence,
        Self::Node,
        Self::Router,
        Self::Timestamp,
        Self::Timezone,
        Self::Hostname,
        Self::Appname,
        Self::Procid,
    ];

    /// The field's name. The origin id, a router and the hostname after a
    /// timestamp are each the `hostname`, and a header holds one of them.
    const fn name(self) -> &'static str {
        match self {
            Self::Origin | Self::Router | Self::Hostname => "hostname",
            Self::Counter => "counter",
            Self::Sequence => "sequence",
            Self::Node => "node",
            Self::Timestamp => "timestamp",
            Self::Timezone => "timezone",
            Self::Appname => "appname",
            Self::Procid => "procid",
        }
    }
}

/// Where [`scan`] puts what it reads.
trait Put<'a> {
    fn put(&mut self, slot: Slot, value: &'a [u8]);
}

/// Writes each field as it is read.
struct Direct<'o, 'a>(&'o mut dyn FieldSink<'a>);

impl<'a> Put<'a> for Direct<'_, 'a> {
    fn put(&mut self, slot: Slot, value: &'a [u8]) {
        self.0.field(slot.name(), text(value));
    }
}

/// Holds each field a read found, to write after the read is judged.
#[derive(Default)]
struct Held<'a>([Option<&'a [u8]>; 10]);

impl<'a> Put<'a> for Held<'a> {
    fn put(&mut self, slot: Slot, value: &'a [u8]) {
        self.0[slot as usize] = Some(value);
    }
}

impl<'a> Held<'a> {
    fn emit(&self, out: &mut dyn FieldSink<'a>) {
        for (slot, value) in Slot::ALL.into_iter().zip(self.0) {
            if let Some(value) = value {
                out.field(slot.name(), text(value));
            }
        }
    }
}

/// What a [`scan`] found besides the fields.
struct Scanned {
    /// Where the message starts, or `None` when a timestamp is needed and
    /// there is none.
    body: Option<usize>,
    /// A form only Cisco writes was read: an origin id, a second counter, an
    /// XR node, a router and task with no timestamp, or a time of day with no
    /// date.
    cisco_form: bool,
    /// A `*` or `.` clock marker stands before the timestamp.
    marked: bool,
}

/// The position of the first space or colon in `window`. The first eight bytes
/// are tested together, which settles a short word with no search call.
fn first_space_or_colon(window: &[u8]) -> Option<usize> {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    // A set high bit marks a zero byte, and the lowest one marked is a real one.
    let zero = |v: u64| v.wrapping_sub(ONES) & !v & HIGHS;
    let Some(chunk) = window.first_chunk::<8>() else {
        return memchr::memchr2(b' ', b':', window);
    };
    let word = u64::from_le_bytes(*chunk);
    let hits = zero(word ^ (ONES * u64::from(b' '))) | zero(word ^ (ONES * u64::from(b':')));
    if hits == 0 {
        let rest = &window[8..window.len().min(256)];
        return memchr::memchr2(b' ', b':', rest).map(|p| p + 8);
    }
    Some(hits.trailing_zeros() as usize / 8)
}

/// Whether the header at `at` could open the way only Cisco does, an origin
/// id, a counter or an XR node. Each starts with a letter, a digit or a colon
/// and has a colon in its first word, so a month and a space, or any other
/// line, is answered on its first bytes.
#[inline]
fn cisco_shaped(h: &[u8], at: usize) -> bool {
    let Some(&first) = h.get(at) else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b':')
        || (h.get(at + 3) == Some(&b' ') && !h[at..at + 3].contains(&b':'))
    {
        return false;
    }
    let window = &h[at..];
    let Some(colon) = first_space_or_colon(window).filter(|&p| window[p] == b':') else {
        return false;
    };
    if window.get(colon + 1).is_none_or(|&b| b == b' ') || first.is_ascii_digit() {
        return true;
    }
    let word_end = memchr::memchr(b' ', &window[colon..]).map_or(window.len(), |p| colon + p);
    window[word_end - 1] == b':' || memchr::memchr(b'/', &window[..colon]).is_some()
}

/// Whether the line holds what Cisco evidence is made of: a `*` or `.` before
/// a letter, or a `%` that opens a message code. A line with neither has none,
/// and is read as plain RFC 3164 without reading the Cisco forms first.
fn cisco_evidence_possible(h: &[u8], at: usize) -> bool {
    let mut from = at;
    let mut hit = memchr::memchr3(b'%', b'*', b'.', &h[at..]);
    while let Some(p) = hit {
        let rest = &h[from + p..];
        let found = if rest[0] == b'%' {
            cisco_code(rest)
        } else {
            rest.get(1).is_some_and(u8::is_ascii_alphabetic)
        };
        if found {
            return true;
        }
        from += p + 1;
        // A short remainder is quicker to walk than to hand to a search.
        let rest = &h[from..];
        hit = if rest.len() < 24 {
            rest.iter().position(|b| matches!(b, b'%' | b'*' | b'.'))
        } else {
            memchr::memchr3(b'%', b'*', b'.', rest)
        };
    }
    false
}

/// The BSD header from `start`: where the message starts, or `None` with
/// nothing written when a timestamp is needed and there is none.
///
/// With `cisco` on, Cisco devices add to it, and a line takes those forms
/// only with Cisco evidence: a clock marker before its timestamp, or a
/// `%FAC-SEV-MNEMONIC:` code opening the message. The evidence is found
/// before anything is written. Without it, or with `cisco` off, the header is
/// plain RFC 3164, as it would be with no Cisco form at all.
fn rfc3164<'a>(
    h: &'a [u8],
    start: usize,
    stamp: Stamp,
    cisco: bool,
    out: &mut dyn FieldSink<'a>,
) -> Option<usize> {
    let start = skip_spaces(h, start);
    if cisco && cisco_shaped(h, start) && cisco_evidence_possible(h, start) {
        cisco_header(h, start, stamp, out)
    } else {
        plain_header(h, start, stamp, out)
    }
}

/// The header of a line that may carry Cisco evidence: the Cisco forms are
/// read and held, and written only when the evidence is there.
#[inline(never)]
fn cisco_header<'a>(
    h: &'a [u8],
    start: usize,
    stamp: Stamp,
    out: &mut dyn FieldSink<'a>,
) -> Option<usize> {
    let mut held = Held::default();
    let read = scan(h, start, stamp, &mut held);
    if !read.cisco_form {
        held.emit(out);
        return read.body;
    }
    let coded = read
        .body
        .is_some_and(|body| cisco_code(&h[skip_spaces(h, body.min(h.len()))..]));
    if read.marked || coded {
        held.emit(out);
        read.body
    } else {
        plain_header(h, start, stamp, out)
    }
}

/// The plain RFC 3164 header from `start`: an IOS sequence number, a clock
/// marker, a timestamp, a hostname and a tag.
fn plain_header<'a>(
    h: &'a [u8],
    start: usize,
    stamp: Stamp,
    out: &mut dyn FieldSink<'a>,
) -> Option<usize> {
    let seq = h[start..].iter().take_while(|b| b.is_ascii_digit()).count();
    let numbered = seq > 0 && h.get(start + seq..start + seq + 2) == Some(b": ");
    let mut i = if numbered {
        skip_spaces(h, start + seq + 2)
    } else {
        start
    };
    let marker = clock_marker(h, i);
    i += marker;
    // A line that isn't syslog leaves here on its first bytes, before the
    // three timestamp scans.
    if stamp == Stamp::Needed && !stamp_could_start(&h[i.min(h.len())..]) {
        return None;
    }
    let end = timestamp_end(h, i);
    if stamp == Stamp::Needed && end.is_none() {
        return None;
    }
    if numbered {
        out.field("sequence", text(&h[start..start + seq]));
    }
    if let Some(end) = end {
        out.field("timestamp", text(&h[i..end]));
        if let Some((zone, after)) = zone_after(h, end) {
            out.field("timezone", text(zone));
            i = skip_spaces(h, after);
        } else {
            i = skip_spaces(h, end + usize::from(h.get(end) == Some(&b':')));
        }
    } else {
        i -= marker;
    }
    // A hostname follows a timestamp: without one, the first word is the
    // message's.
    if end.is_some()
        && let Some((tok, next)) = hostname(h, i)
    {
        out.field("hostname", text(tok));
        i = next;
    }
    Some(after_host(h, i, &mut Direct(out)))
}

/// Read the BSD header from `start` with the Cisco forms.
///
/// IOS opens with a sequence number, `81: `, and a relay puts a counter before
/// that: `24: 000024: `. A device's `logging origin-id` puts its name first,
/// `router1: `. IOS XR names the node and the router before the timestamp,
/// `RP/0/0/CPU0:router:Nov 28 ...`, and the task after it, `: config[65710]: `.
/// A relay's counter may lead a router and its task with no timestamp at all,
/// `326: ROUTER-TEST TELNETD_[65778]: `.
fn scan<'a>(h: &'a [u8], start: usize, stamp: Stamp, put: &mut Held<'a>) -> Scanned {
    let start = skip_spaces(h, start);
    let origin = origin_id(h, start);
    let start = origin.as_ref().map_or(start, |(_, next)| *next);
    let numbers = counters(h, start);
    let mut i = numbers.as_ref().map_or(start, |c| c.next);
    // An XR node id, and the router's name when a timestamp follows it.
    let mut node = None;
    let mut router = None;
    if let Some(colon) = node_end(h, i) {
        node = Some(i..colon);
        i = colon + 1;
        let len = h[i..]
            .iter()
            .take_while(|b| !matches!(b, b' ' | b':' | b'/'))
            .count();
        if len > 0
            && is_field(h, i)
            && h.get(i + len) == Some(&b':')
            && stamp_could_start(&h[(i + len + 1).min(h.len())..])
        {
            router = Some(i..i + len);
            i += len + 1;
        }
    }
    let mut read = Scanned {
        body: None,
        cisco_form: origin.is_some()
            || node.is_some()
            || numbers.as_ref().is_some_and(|c| c.second.is_some()),
        marked: false,
    };
    let marker = clock_marker(h, i);
    i += marker;
    // A router and its task after a counter: a token with no `%`, `:`, `[` or
    // `<`, and a tag with a pid after it. It reads as the header only when no
    // timestamp does, so a router named like a month or a number still reads.
    let host_task_shape = if numbers.is_some() && node.is_none() {
        token(h, i)
            .filter(|(host, _)| {
                is_field(h, i) && !host.iter().any(|b| matches!(b, b':' | b'[' | b'<'))
            })
            .filter(|&(_, next)| tag(h, next).is_some_and(|(_, procid, _)| procid.is_some()))
    } else {
        None
    };
    // A line that isn't syslog leaves here on its first bytes, before the
    // three timestamp scans.
    if stamp == Stamp::Needed
        && host_task_shape.is_none()
        && !stamp_could_start(&h[i.min(h.len())..])
    {
        return read;
    }
    let dated = timestamp_end(h, i);
    let end = dated.or_else(|| {
        (node.is_none() && (numbers.is_some() || origin.is_some()))
            .then(|| time_only_end(h, i))
            .flatten()
    });
    let host_task = host_task_shape.filter(|_| end.is_none());
    read.cisco_form |= host_task.is_some() || (end.is_some() && dated.is_none());
    if stamp == Stamp::Needed && end.is_none() && host_task.is_none() {
        return read;
    }
    if let Some((range, _)) = origin.clone() {
        put.put(Slot::Origin, &h[range]);
    }
    if let Some(c) = &numbers {
        // A lone number before a timestamp is IOS's sequence number, and
        // before an XR header or a router and task it is the relay's counter.
        match &c.second {
            Some(second) => {
                put.put(Slot::Counter, &h[c.first.clone()]);
                put.put(Slot::Sequence, &h[second.clone()]);
            }
            None if node.is_some() || host_task.is_some() => {
                put.put(Slot::Counter, &h[c.first.clone()]);
            }
            None => put.put(Slot::Sequence, &h[c.first.clone()]),
        }
    }
    if let Some(range) = node.clone() {
        put.put(Slot::Node, &h[range]);
    }
    if let Some(range) = router.clone() {
        put.put(Slot::Router, &h[range]);
    }
    if let Some((host, next)) = host_task {
        put.put(Slot::Router, host);
        read.body = Some(after_host(h, next, put));
        return read;
    }
    if let Some(end) = end {
        put.put(Slot::Timestamp, &h[i..end]);
        read.marked = marker > 0;
        // IOS XR puts a lone colon between the timestamp and the task.
        let spaced = node.is_some()
            && h.get(end) == Some(&b' ')
            && h.get(end + 1) == Some(&b':')
            && h.get(end + 2).is_none_or(|&b| b == b' ');
        if spaced {
            i = skip_spaces(h, end + 2);
        } else if let Some((zone, after)) = zone_after(h, end) {
            put.put(Slot::Timezone, zone);
            i = skip_spaces(h, after);
        } else {
            i = skip_spaces(h, end + usize::from(h.get(end) == Some(&b':')));
        }
    } else {
        i -= marker;
    }
    // A hostname follows a timestamp: without one, the first word is the
    // message's.
    if end.is_some()
        && router.is_none()
        && origin.is_none()
        && let Some((tok, next)) = hostname(h, i)
    {
        put.put(Slot::Hostname, tok);
        i = next;
    }
    read.body = Some(after_host(h, i, put));
    read
}

impl Parser for Syslog {
    fn name(&self) -> &'static str {
        match self.no_pri {
            NoPri::FileHeader => "syslog",
            NoPri::AnyStamp => "syslog_nopri",
        }
    }

    /// The stock settings: levels written as their codes, and no Cisco header forms.
    fn is_stock(&self) -> bool {
        self.levels == Levels::Numbers && !self.cisco
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn body_signature(&self) -> &Signature {
        &self.body
    }

    /// An SD-PARAM value, between `="` and `"`, escapes `"`, `\` and `]` as
    /// RFC 5424 has it, and so does a value asked for with no record around
    /// it. A header field has no escape and goes in as it is.
    fn escape_value(
        &self,
        input: &[u8],
        _field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let param = input.is_empty()
            || (at
                .start
                .checked_sub(2)
                .and_then(|open| input.get(open..at.start))
                == Some(b"=\"")
                && input.get(at.end) == Some(&b'"'));
        for &b in value {
            if param && matches!(b, b'"' | b'\\' | b']') {
                out.push(b'\\');
            }
            out.push(b);
        }
        Some(at)
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        Ok(if input.first() == Some(&ESC) {
            self.coloured(input, out)
        } else {
            self.read(input, out)
        })
    }
}

impl Syslog {
    /// A line that opens with terminal control sequences, read as the line
    /// without them and without any that close it. Its fields and its body
    /// borrow from `input`, and the body's range is the line's.
    #[cold]
    #[inline(never)]
    fn coloured<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) -> Parsed {
        let rest = after_codes(input);
        let skipped = input.len() - rest.len();
        if skipped == 0 {
            return self.read(input, out);
        }
        match self.read(trim_end_codes(rest), out) {
            Parsed::Body { span, format } => Parsed::Body {
                span: span.start + skipped..span.end + skipped,
                format,
            },
            other => other,
        }
    }

    /// Reads `input` as a syslog line. It never fails: a line is a syslog
    /// line, or isn't.
    fn read<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) -> Parsed {
        let body = if let Some((value, at)) = pri(input) {
            out.field("pri", number(value));
            match self.levels {
                Levels::Numbers => {
                    out.field("facility", number(value / 8));
                    out.field("severity", number(value % 8));
                }
                Levels::Names => {
                    let facility = u8::try_from(value / 8).ok().and_then(facility_name);
                    let severity = u8::try_from(value % 8).ok().and_then(severity_name);
                    if let Some(name) = facility {
                        out.field(
                            "facility",
                            FieldValue::borrowed(name.as_bytes(), Hint::Text),
                        );
                    }
                    if let Some(name) = severity {
                        out.field(
                            "severity",
                            FieldValue::borrowed(name.as_bytes(), Hint::Text),
                        );
                    }
                }
            }
            let versioned = (input.get(at..at + 2) == Some(b"1 "))
                .then(|| rfc5424(input, at + 2, out))
                .flatten();
            versioned
                .or_else(|| rfc3164(input, at, Stamp::IfThere, self.cisco, out))
                .unwrap_or(at)
        } else if self.no_pri == NoPri::AnyStamp {
            let Some(body) = rfc3164(input, 0, Stamp::Needed, self.cisco, out) else {
                return Parsed::NoMatch;
            };
            body
        } else if let Some((stamp, host)) = file_header(input) {
            out.field("timestamp", text(&input[..stamp]));
            out.field("hostname", text(&input[stamp + 1..host]));
            after_host(input, host + 1, &mut Direct(out))
        } else {
            return Parsed::NoMatch;
        };
        let mut body = skip_spaces(input, body.min(input.len()));
        // RFC 5424 6.4: a BOM marks the message as UTF-8 and isn't part of it.
        if input[body..].starts_with(crate::sub::core::UTF8_BOM) {
            body = skip_spaces(input, body + 3);
        }
        // A NUL ends a frame on some TCP senders.
        let end = body + trim_end_by(&input[body..], b"\n\r\0").len();
        let message = &input[body.min(end)..end];
        out.body_field("message", text(message));
        Parsed::Body {
            span: body.min(end)..end,
            format: body_format(message, after_codes_capped),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    /// Real syslog from the corpus with a colour code before its header, and
    /// with one round the whole line, reads as the plain line does: the same
    /// fields, the body in the same place, and the signatures say the same.
    #[test]
    fn a_colour_code_before_the_header_changes_nothing_a_reader_sees() {
        use grippo_testkit::corpus;

        fn read(parser: &Syslog, line: &[u8], shift: usize) -> (String, Vec<(String, Vec<u8>)>) {
            let mut out = Fields::new();
            let outcome = match parser.parse(line, &mut out) {
                Ok(Parsed::Body { span, format }) => {
                    format!("Body {:?} {format:?}", span.start + shift..span.end + shift)
                }
                other => format!("{other:?}"),
            };
            let fields = out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec()));
            (outcome, fields.collect())
        }

        let open = b"\x1b[01;32m\x1b[K";
        let check = |line: &[u8], at: String| {
            let whole = [&open[..], line, b"\x1b[0m"].concat();
            let before = [&open[..], line].concat();
            for parser in [Syslog::new(), Syslog::pri_optional()] {
                let want = read(&parser, line, open.len());
                for coloured in [&before, &whole] {
                    assert_eq!(read(&parser, coloured, 0), want, "{at}");
                    assert_eq!(
                        parser.signature().may_match(coloured),
                        parser.signature().may_match(line),
                        "{at}"
                    );
                    assert_eq!(
                        parser.body_signature().may_match(coloured),
                        parser.body_signature().may_match(line),
                        "{at}"
                    );
                }
            }
        };
        // A file's header that ends on its tag, which a closing code follows.
        for line in [
            "Jan 15 09:00:01 relay01 app:",
            "Jan 15 09:00:01 relay01 app[42]:",
            "Jan 15 09:00:01 2001:db8::1 sshd:",
            "<13>",
            "<134>Oct 30 16:05:55 fw01 app:",
            "<165>1 2026-11-30T10:00:00Z h a - - -",
        ] {
            check(line.as_bytes(), format!("{line:?}"));
        }
        let mut lines = 0;
        for tag in ["syslog", "mixed", "leef"] {
            corpus::for_each_record(tag, |r| {
                if r.bytes.contains(&ESC) {
                    return;
                }
                check(r.bytes, r.at());
                lines += 1;
            });
        }
        assert!(lines > 0, "no syslog record in the corpus");
    }

    /// A code opens a line, and nothing after it is a header: the line isn't
    /// syslog, and a code that doesn't end is text.
    #[test]
    fn a_colour_code_before_something_that_is_not_a_header_is_no_header() {
        for line in [
            "\x1b[32mjust words",
            "\x1b[0m",
            "\x1b[32",
            "\x1b[32m<999>Oct 30 16:05:55 fw01 app: x",
        ] {
            let (parsed, fields) = parse(line);
            assert!(
                matches!(parsed, Ok(Parsed::NoMatch)),
                "{line:?}: {parsed:?}"
            );
            assert!(fields.is_empty(), "{line:?}");
        }
        let (parsed, fields) = parse("\x1b[32m<134>Oct 30 16:05:55 fw01 app: x\x1b[0m");
        assert!(matches!(parsed, Ok(Parsed::Body { .. })), "{parsed:?}");
        assert_eq!(get(&fields, "message"), Some("x"));
        assert_eq!(get(&fields, "pri"), Some("134"));
    }

    /// The reader skips every code that opens a line, however many, so both
    /// signatures say the line may match whenever it reads: the cap on a CEF
    /// or LEEF header's codes doesn't bind syslog.
    #[test]
    fn a_run_of_codes_before_a_header_is_accepted_as_far_as_it_is_read() {
        let parser = Syslog::new();
        for codes in [1, 1024, 1025, 3000] {
            for header in ["<13>message", "<134>Oct 30 16:05:55 fw01 app: x"] {
                let line = format!("{}{header}", "\x1b[1m".repeat(codes));
                let (parsed, fields) = parse(&line);
                assert!(
                    !matches!(parsed, Ok(Parsed::NoMatch)),
                    "{codes} codes, {header}: {parsed:?}"
                );
                assert!(get(&fields, "pri").is_some(), "{codes} codes, {header}");
                assert!(
                    parser.signature().may_match(line.as_bytes()),
                    "signature, {codes} codes, {header}"
                );
                assert!(
                    parser.body_signature().may_match(line.as_bytes()),
                    "body, {codes} codes, {header}"
                );
            }
        }
    }

    /// The hint for a CEF or LEEF body names the format only while the codes in
    /// front of its marker fit the 16 KiB those parsers read past. The
    /// syslog line around it is read, and its signature takes it, with any
    /// number of codes, with a `<PRI>` or with a file's header.
    #[test]
    fn a_nested_formats_hint_stops_at_the_cap_and_the_line_around_it_does_not() {
        let parser = Syslog::new();
        for (head, host) in [
            ("<165>1 2026-11-30T10:00:00Z h a - - - ", "h"),
            ("Jan 15 09:00:01 relay01 ", "relay01"),
        ] {
            for (body, format) in [
                ("CEF:0|v|p|1|id|n|5|src=1.2.3.4", "cef"),
                ("LEEF:1.0|V|P|1|E|a=1", "leef"),
            ] {
                let cap = crate::sub::core::terminal::HEADER_MAX;
                for (bytes, want) in [(0, Some(format)), (cap, Some(format)), (cap + 4, None)] {
                    let line = format!("{head}{}{body}", "\x1b[1m".repeat(bytes / 4));
                    let shown = format!("{head:?} {format}, {bytes} bytes of codes");
                    let (parsed, fields) = parse(&line);
                    let Ok(Parsed::Body { format: got, .. }) = parsed else {
                        panic!("{shown}: {parsed:?}")
                    };
                    assert_eq!(got, want, "{shown}");
                    assert_eq!(get(&fields, "hostname"), Some(host), "{shown}");
                    assert!(parser.signature().may_match(line.as_bytes()), "{shown}");
                }
            }
        }
    }

    fn parse(line: &str) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        let p = Syslog::new().parse(line.as_bytes(), &mut out);
        let fields = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (p, fields)
    }

    fn parse_cisco(line: &str) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        let p = Syslog::new().cisco(true).parse(line.as_bytes(), &mut out);
        let fields = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (p, fields)
    }

    fn get<'f>(fields: &'f [(String, String)], name: &str) -> Option<&'f str> {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    #[cfg(feature = "record")]
    #[test]
    fn a_dotted_sd_id_and_param_are_written_quoted_and_read_back_whole() {
        let line =
            r#"<165>1 2026-11-26T11:22:33.003Z host app - ID47 [ex.id@1 k.v="x" plain="y"] msg"#;
        for (name, value) in [
            (r#"structured_data["ex.id@1"]["k.v"]"#, "x"),
            (r#"structured_data["ex.id@1"].plain"#, "y"),
        ] {
            let mut out = Fields::new();
            Syslog::new().parse(line.as_bytes(), &mut out).unwrap();
            let got = out
                .get(name)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
            assert_eq!(got.as_deref(), Some(value), "{name}");
            {
                use crate::sub::record::record::Record;
                let keys: Vec<_> = crate::sub::core::path::keys(name).collect();
                let at = (&out).find(&keys[..]).unwrap();
                assert_eq!((&out).text(at).unwrap(), value, "{name}");
            }
        }
    }

    #[test]
    fn levels_as_names_write_the_names_receivers_write() {
        let cases = [
            (
                "<165>1 2026-11-30T10:00:00Z h a - - - m",
                "local4",
                "notice",
            ),
            ("<0>Nov 30 10:00:00 h a: m", "kern", "emerg"),
            ("<13>Nov 30 10:00:00 h a: m", "user", "notice"),
            ("<191>Nov 30 10:00:00 h a: m", "local7", "debug"),
            ("<36>m", "auth", "warning"),
        ];
        for (line, facility, severity) in cases {
            let mut out = Fields::new();
            let p = Syslog::new()
                .levels(Levels::Names)
                .parse(line.as_bytes(), &mut out);
            assert!(p.is_ok(), "{line}: {p:?}");
            let fields: Vec<(String, String)> = out
                .iter()
                .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
                .collect();
            assert_eq!(get(&fields, "facility"), Some(facility), "{line}");
            assert_eq!(get(&fields, "severity"), Some(severity), "{line}");
            assert_eq!(
                get(&fields, "pri"),
                Some(line[1..].split('>').next().unwrap_or("")),
                "{line}"
            );
        }
        for code in 0..=u8::MAX {
            match facility_name(code) {
                Some(name) => assert_eq!(facility_code(name), Some(code)),
                None => assert!(code > 23),
            }
            match severity_name(code) {
                Some(name) => assert_eq!(severity_code(name), Some(code)),
                None => assert!(code > 7),
            }
        }
        assert_eq!(severity_word(6), Some("informational"));
        assert_eq!(severity_word(8), None);
        for bad in ["", "LOCAL4", "local8", "warn", "Notice"] {
            assert_eq!(facility_code(bad), None, "{bad}");
            assert_eq!(severity_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_pri_splits_to_a_facility_and_severity_and_joins_back() {
        for pri in 0..=MAX_PRI {
            let (facility, severity) = split_pri(pri).unwrap();
            assert_eq!(u16::from(facility) * 8 + u16::from(severity), pri);
            assert!(facility < 24 && severity < 8, "{pri}");
            assert_eq!(join_pri(facility, severity), Ok(pri), "{pri}");
        }
        for facility in 0..24 {
            for severity in 0..8 {
                let pri = join_pri(facility, severity).unwrap();
                assert_eq!(split_pri(pri), Ok((facility, severity)));
            }
        }
        // RFC 5424 Section 6.5 writes <34> and <165>, and Section 6.2.1 the sums.
        for (pri, facility, severity) in [
            (0, "kern", "emerg"),
            (34, "auth", "crit"),
            (165, "local4", "notice"),
            (191, "local7", "debug"),
        ] {
            let (f, s) = split_pri(pri).unwrap();
            assert_eq!(facility_name(f), Some(facility), "{pri}");
            assert_eq!(severity_name(s), Some(severity), "{pri}");
        }
        for pri in (MAX_PRI + 1)..=u16::MAX {
            assert_eq!(split_pri(pri), Err(PriError::Pri(pri)));
        }
        for facility in 24..=u8::MAX {
            assert_eq!(join_pri(facility, 0), Err(PriError::Facility(facility)));
        }
        for severity in 8..=u8::MAX {
            assert_eq!(join_pri(0, severity), Err(PriError::Severity(severity)));
        }
        assert_eq!(join_pri(24, 8), Err(PriError::Facility(24)));
        assert_eq!(
            split_pri(192).unwrap_err().to_string(),
            "syslog PRI 192 is over 191"
        );
    }

    /// Each PRI in the public sample lines splits to the facility and severity
    /// the parser writes for that line, as codes and as names.
    #[test]
    fn the_pri_of_a_public_sample_line_splits_to_what_the_parse_reports() {
        let text = include_str!("../../../../../../tests/fixtures/public/lines.jsonl");
        let mut seen = 0;
        for record in text.lines() {
            let record: serde_json::Value = serde_json::from_str(record).unwrap();
            let line = record["line"].as_str().unwrap();
            let (_, fields) = parse(line);
            let Some(pri) = get(&fields, "pri") else {
                continue;
            };
            let (facility, severity) = split_pri(pri.parse().unwrap()).unwrap();
            let want = (facility.to_string(), severity.to_string());
            assert_eq!(get(&fields, "facility"), Some(want.0.as_str()), "{line}");
            assert_eq!(get(&fields, "severity"), Some(want.1.as_str()), "{line}");
            let mut out = Fields::new();
            let named = Syslog::new().levels(Levels::Names);
            named.parse(line.as_bytes(), &mut out).unwrap();
            let name = |field: &str| {
                out.get(field)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            assert_eq!(
                name("facility").as_deref(),
                facility_name(facility),
                "{line}"
            );
            assert_eq!(
                name("severity").as_deref(),
                severity_name(severity),
                "{line}"
            );
            seen += 1;
        }
        assert!(seen >= 10, "{seen} sample lines have a PRI");
    }

    #[test]
    fn rfc5424_with_structured_data() {
        let line = r#"<165>1 2026-11-26T11:22:33.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="App\"lication"][x@1 a="b"] An application event"#;
        let (p, f) = parse(line);
        let Ok(Parsed::Body { span, format }) = p else {
            panic!("{p:?}")
        };
        assert_eq!(&line[span], "An application event");
        assert_eq!(format, None);
        assert_eq!(get(&f, "facility"), Some("20"));
        assert_eq!(get(&f, "severity"), Some("5"));
        assert_eq!(get(&f, "hostname"), Some("mymachine.example.com"));
        assert_eq!(get(&f, "procid"), None, "a nil field writes nothing");
        assert_eq!(get(&f, "msgid"), Some("ID47"));
        assert_eq!(
            get(&f, "structured_data.exampleSDID@32473.eventSource"),
            Some("App\"lication")
        );
        assert_eq!(get(&f, "structured_data.x@1.a"), Some("b"));
    }

    /// Names past the byte-at-a-time window, plain and needing quotes.
    #[test]
    fn long_sd_names_read_like_short_ones() {
        for (id, param) in [
            ("averyveryverylongsdid@32473", "alongplainparameter"),
            ("averyveryverylongsdid@32473", "alongparameter.with.dot"),
            ("averyveryverylongsd.id@32473", "alongparameter[0]"),
            ("averyveryverylongsdid@32473", "alongparameter\"quote"),
        ] {
            let line = format!("<165>1 - host app - ID47 [{id} {param}=\"v\"] msg");
            let (p, f) = parse(&line);
            assert!(p.is_ok(), "{line}: {p:?}");
            let (id, param) = (key_part(id.into()), key_part(param.into()));
            let sd: Vec<_> = f
                .iter()
                .filter(|(n, _)| n.starts_with("structured_data"))
                .collect();
            let [(name, value)] = &sd[..] else {
                panic!("{line}: {sd:?}")
            };
            assert!(
                name.contains(&*id) && name.ends_with(&*param),
                "{line}: {name}"
            );
            assert_eq!(value, "v", "{line}");
        }
        // jc's test line, whose second param has a name of 20,012 bytes.
        let bytes = grippo_testkit::corpus::file_bytes(
            "jc",
            "tests/fixtures/generic/syslog-5424-long-sd.out",
        );
        let (_, line) = grippo_testkit::corpus::lines(&bytes).next().unwrap();
        let line = std::str::from_utf8(line).unwrap();
        let (_, sd) = line.split_once(r#"iut="3" "#).unwrap();
        let (param, _) = sd.split_once('=').unwrap();
        assert_eq!(param.len(), 20_012);
        let (_, f) = parse(line);
        let name = format!("structured_data.exampleSDID@32473.{param}");
        assert_eq!(get(&f, &name), Some("Application"));
    }

    /// `value` written over `at` of `record`: the record after.
    fn written(record: &str, at: Range<usize>, value: &str) -> String {
        let mut text = Vec::new();
        let span = Syslog::new()
            .escape_value(record.as_bytes(), 0, at, value.as_bytes(), &mut text)
            .unwrap();
        let text = String::from_utf8(text).unwrap();
        [&record[..span.start], &text, &record[span.end..]].concat()
    }

    #[test]
    fn an_sd_param_value_escapes_and_a_header_field_does_not() {
        let line = r#"<165>1 - host app - - [x@1 a="b" c="d"] msg"#;
        let sd = line.find("\"b\"").unwrap() + 1;
        let host = line.find("host").unwrap();
        let cases: &[(Range<usize>, &str, &str)] = &[
            (sd..sd + 1, r#"q"b\s]"#, r#"[x@1 a="q\"b\\s\]" c="d"]"#),
            (sd..sd + 1, "", r#"[x@1 a="" c="d"]"#),
            (host..host + 4, r#"h"\]"#, r#"<165>1 - h"\] app"#),
        ];
        for (at, value, want) in cases {
            let after = written(line, at.clone(), value);
            assert!(after.contains(want), "{after}");
        }
        let mut out = Vec::new();
        Syslog::new().escape_value(b"", 0, 0..0, br#"a"b"#, &mut out);
        assert_eq!(out, br#"a\"b"#);
    }

    proptest::proptest! {
        /// An escaped SD-PARAM value reads back as written, the params either
        /// side unchanged.
        #[test]
        fn an_escaped_sd_param_reads_back(value in r#"[a-z "\\\]=\[]{0,10}"#) {
            let line = r#"<165>1 - host app - - [x@1 a="1" b="v" c="2"] msg"#;
            let sd = line.find("\"v\"").unwrap() + 1;
            let after = written(line, sd..sd + 1, &value);
            let (p, f) = parse(&after);
            proptest::prop_assert!(p.is_ok());
            proptest::prop_assert_eq!(get(&f, "structured_data.x@1.a"), Some("1"));
            proptest::prop_assert_eq!(get(&f, "structured_data.x@1.b"), Some(value.as_str()));
            proptest::prop_assert_eq!(get(&f, "structured_data.x@1.c"), Some("2"));
        }
    }

    #[test]
    fn bsd_syslog_with_tag_and_pid() {
        let line = "<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed\n";
        let (p, f) = parse(line);
        let Ok(Parsed::Body { span, .. }) = p else {
            panic!("{p:?}")
        };
        assert_eq!(&line[span], "'su root' failed");
        assert_eq!(get(&f, "timestamp"), Some("Oct 11 22:14:15"));
        assert_eq!(get(&f, "hostname"), Some("mymachine"));
        assert_eq!(get(&f, "appname"), Some("su"));
        assert_eq!(get(&f, "procid"), Some("123"));
    }

    #[test]
    fn bsd_syslog_without_a_hostname_carries_a_cef_body() {
        let line = "<13>Nov  6 08:01:02 CEF:0|v|p|1|id|n|5|src=1.2.3.4";
        let (p, f) = parse(line);
        let Ok(Parsed::Body { span, format }) = p else {
            panic!("{p:?}")
        };
        assert_eq!(&line[span], "CEF:0|v|p|1|id|n|5|src=1.2.3.4");
        assert_eq!(format, Some("cef"));
        assert_eq!(get(&f, "hostname"), None);
        assert_eq!(get(&f, "appname"), None);
    }

    /// BSD headers seen in the wild: (line, timestamp, hostname,
    /// appname, procid, message).
    #[test]
    fn bsd_header_variants() {
        type Row = (
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            &'static str,
        );
        let rows: [Row; 12] = [
            (
                "<34>Oct 11 22:14:15 : a message",
                Some("Oct 11 22:14:15"),
                None,
                None,
                None,
                "a message",
            ),
            (
                "<34>OCT 11 22:14:15 : a message",
                Some("OCT 11 22:14:15"),
                None,
                None,
                None,
                "a message",
            ),
            (
                "<34>october 11 22:14:15 host app: m",
                Some("october 11 22:14:15"),
                Some("host"),
                Some("app"),
                None,
                "m",
            ),
            (
                "<54> 1970-01-01T00:01:31+00:00 host :",
                Some("1970-01-01T00:01:31+00:00"),
                Some("host"),
                None,
                None,
                "",
            ),
            (
                "<34>2020-10-11T22:14:15.00Z mymachine app[323]: a message",
                Some("2020-10-11T22:14:15.00Z"),
                Some("mymachine"),
                Some("app"),
                Some("323"),
                "a message",
            ),
            (
                r#"<134>Oct 30 16:05:54 opsaudit  {"username": "admin"}"#,
                Some("Oct 30 16:05:54"),
                Some("opsaudit"),
                None,
                None,
                r#"{"username": "admin"}"#,
            ),
            // A tag needs its colon, so a bare word after the host is message.
            (
                "<131>Jun 8 11:54:08 master apache_error [Tue Jun 08 2021] [php7:emerg] rest",
                Some("Jun 8 11:54:08"),
                Some("master"),
                None,
                None,
                "apache_error [Tue Jun 08 2021] [php7:emerg] rest",
            ),
            // One word then a colon is a tag, as from a local socket.
            (
                "<34>Oct 11 22:14:15 mymachine: a message",
                Some("Oct 11 22:14:15"),
                None,
                Some("mymachine"),
                None,
                "a message",
            ),
            // No timestamp, so no hostname: the first word is the message's.
            (
                "<34>Oxt 11 22:14:15 host app: m",
                None,
                None,
                None,
                None,
                "Oxt 11 22:14:15 host app: m",
            ),
            (
                "<14>Application started successfully",
                None,
                None,
                None,
                None,
                "Application started successfully",
            ),
            // An IPv6 host that ends in `::` is no tag.
            (
                "<34>Oct 11 22:14:15 2001:db8:: su[7]: m",
                Some("Oct 11 22:14:15"),
                Some("2001:db8::"),
                Some("su"),
                Some("7"),
                "m",
            ),
            (
                "<34>Oct 11 22:14:15 2001:db8::1 su: m",
                Some("Oct 11 22:14:15"),
                Some("2001:db8::1"),
                Some("su"),
                None,
                "m",
            ),
        ];
        for (line, timestamp, hostname, appname, procid, message) in rows {
            let (p, f) = parse(line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(get(&f, "timestamp"), timestamp, "{line}");
            assert_eq!(get(&f, "hostname"), hostname, "{line}");
            assert_eq!(get(&f, "appname"), appname, "{line}");
            assert_eq!(get(&f, "procid"), procid, "{line}");
        }
    }

    /// A `<PRI>` and the fields it makes read from static text, for every
    /// value up to the largest, and the text is the number's.
    #[test]
    fn every_pri_value_has_its_static_text() {
        for n in 0..=MAX_PRI {
            assert_eq!(pri_text(n), Some(n.to_string().as_str()), "{n}");
            let line = format!("<{n}>m");
            let (_, f) = parse(&line);
            assert_eq!(get(&f, "pri"), Some(n.to_string().as_str()));
        }
        assert_eq!(pri_text(MAX_PRI + 1), None);
        assert!(matches!(number(MAX_PRI).bytes, Cow::Borrowed(_)));
    }

    /// Cisco IOS: (line, sequence, timestamp, hostname, appname, message). A
    /// `%FAC-SEV-MNEMONIC:` code is never the appname: it opens the message.
    /// The `SYS` and `LINK` messages are IOS's:
    /// <https://www.cisco.com/c/en/us/td/docs/switches/metro/me3400e/software/release/12-2_58_ex/configuration/guide/Book_ME3400e/swlog.html>.
    #[test]
    fn cisco_headers() {
        let rows = [
            (
                "<189>81: *Mar  1 00:04:11.123: %SYS-5-CONFIG_I: Configured from console",
                Some("81"),
                "Mar  1 00:04:11.123",
                None,
                None,
                "%SYS-5-CONFIG_I: Configured from console",
            ),
            (
                "<187>Dec 28 2008 16:49:07 router1 %LINK-3-UPDOWN: Interface down",
                None,
                "Dec 28 2008 16:49:07",
                Some("router1"),
                None,
                "%LINK-3-UPDOWN: Interface down",
            ),
            (
                "<34>.Dec 28 16:49:07: host app: m",
                None,
                "Dec 28 16:49:07",
                Some("host"),
                Some("app"),
                "m",
            ),
            (
                "<189>*Nov 14 08:30:56.699: %LINK-5-CHANGED: Interface Gi2, changed state",
                None,
                "Nov 14 08:30:56.699",
                None,
                None,
                "%LINK-5-CHANGED: Interface Gi2, changed state",
            ),
            (
                "<185>Dec  1 10:00:00 sw1 %%01SHELL/4/UTCCLOCKCHANGE(l):CID=0x1;changed",
                None,
                "Dec  1 10:00:00",
                Some("sw1"),
                None,
                "%%01SHELL/4/UTCCLOCKCHANGE(l):CID=0x1;changed",
            ),
        ];
        for (line, sequence, timestamp, hostname, appname, message) in rows {
            let (p, f) = parse_cisco(line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(get(&f, "sequence"), sequence, "{line}");
            assert_eq!(get(&f, "timestamp"), Some(timestamp), "{line}");
            assert_eq!(get(&f, "hostname"), hostname, "{line}");
            assert_eq!(get(&f, "appname"), appname, "{line}");
        }
    }

    /// The syslog examples in Cisco's own documentation, a line each, with
    /// the counter, sequence number, node, hostname, timestamp, task and pid
    /// they carry, and the message after the header.
    ///
    /// - ESM guide:
    ///   <https://www.cisco.com/c/en/us/td/docs/ios/netmgmt/configuration/guide/12_2sr/nm_12_2sr_book/nm_esm_syslog.html>
    /// - IOS XR logging guide, "Format of System Logging Messages" and the
    ///   duplicate suppression excerpts:
    ///   <https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/system_monitoring/configuration/guide/b_sysmon_cg43xxr12k/b_sysmon_cg43xr12k_chapter_0101.pdf>
    ///
    /// The server excerpts there put the collector's own time and the
    /// device's address before the counter, `Dec 3 05:01:58 [12.24.50.70.2.2]
    /// `, which is no part of what the device sent, so the lines start at the
    /// counter. A line the document wraps is joined with one space. The ESM
    /// example's timestamp is a time with no date, so it has no date field.
    #[test]
    fn cisco_documentation_examples() {
        type Row = (
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            &'static str,
        );
        let rows: [Row; 4] = [
            (
                "24:000024:02:18:37:%SYS-5-CONFIG_I:Configured from console by console",
                Some("24"),
                Some("000024"),
                None,
                None,
                "02:18:37",
                None,
                None,
                "%SYS-5-CONFIG_I:Configured from console by console",
            ),
            (
                "RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[65710]: %SYS-5-CONFIG_I : Configured from console by console",
                None,
                None,
                Some("RP/0/0/CPU0"),
                Some("router"),
                "Nov 28 23:56:53.826",
                Some("config"),
                Some("65710"),
                "%SYS-5-CONFIG_I : Configured from console by console",
            ),
            (
                "663230: RP/0/RP1/CPU0:Dec 3 12:52:09.773 : logger[65786]: %OS-SYSLOG-1-LOG_ALERT_OWNER_PLANE : LOGGING SUPRESS DUPLICATE TESTING",
                Some("663230"),
                None,
                Some("RP/0/RP1/CPU0"),
                None,
                "Dec 3 12:52:09.773",
                Some("logger"),
                Some("65786"),
                "%OS-SYSLOG-1-LOG_ALERT_OWNER_PLANE : LOGGING SUPRESS DUPLICATE TESTING",
            ),
            (
                "326: ROUTER-TEST TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT : Failed to obtain a VTY for a session: ''tty-server' detected the 'resource not available' condition 'There are no TTYs available",
                Some("326"),
                None,
                None,
                Some("ROUTER-TEST"),
                "",
                Some("TELNETD_"),
                Some("65778"),
                "%IP-TELNETD-3-ERR_CONNECT : Failed to obtain a VTY for a session: ''tty-server' detected the 'resource not available' condition 'There are no TTYs available",
            ),
        ];
        for parser in [Syslog::pri_optional().cisco(true)] {
            for (line, counter, sequence, node, hostname, timestamp, appname, procid, message) in
                rows
            {
                let mut out = Fields::new();
                let parsed = parser.parse(line.as_bytes(), &mut out);
                let Ok(Parsed::Body { span, .. }) = parsed else {
                    panic!("{line}: {parsed:?}")
                };
                let field = |name: &str| {
                    out.get(name)
                        .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
                };
                let want = |value: Option<&str>| value.map(str::to_owned);
                assert_eq!(&line[span], message, "{line}");
                assert_eq!(field("counter"), want(counter), "{line}");
                assert_eq!(field("sequence"), want(sequence), "{line}");
                assert_eq!(field("node"), want(node), "{line}");
                assert_eq!(field("hostname"), want(hostname), "{line}");
                assert_eq!(field("appname"), want(appname), "{line}");
                assert_eq!(field("procid"), want(procid), "{line}");
                let stamp = (!timestamp.is_empty()).then(|| timestamp.to_owned());
                assert_eq!(field("timestamp"), stamp, "{line}");
            }
        }
    }

    /// A relay counter, a router and its task with no timestamp read as a
    /// header when a Cisco `%` code opens the message, whatever the router's
    /// name starts with. A `%` code before the task-like token is the
    /// message's, never the router.
    #[test]
    fn a_router_and_task_with_no_timestamp_read_by_their_shape() {
        let rows: [(&str, Option<&str>, Option<&str>, Option<&str>, &str); 7] = [
            (
                "326: ROUTER-TEST TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT: message",
                Some("326"),
                Some("ROUTER-TEST"),
                Some("TELNETD_"),
                "%IP-TELNETD-3-ERR_CONNECT: message",
            ),
            (
                "326: 3COM-ROUTER TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT: message",
                Some("326"),
                Some("3COM-ROUTER"),
                Some("TELNETD_"),
                "%IP-TELNETD-3-ERR_CONNECT: message",
            ),
            (
                "326: MAY-ROUTER TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT: message",
                Some("326"),
                Some("MAY-ROUTER"),
                Some("TELNETD_"),
                "%IP-TELNETD-3-ERR_CONNECT: message",
            ),
            (
                "<189>326: MAY-ROUTER TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT: message",
                Some("326"),
                Some("MAY-ROUTER"),
                Some("TELNETD_"),
                "%IP-TELNETD-3-ERR_CONNECT: message",
            ),
            (
                "<189>326: 12-ROUTER TELNETD_[65778]: %IP-TELNETD-3-ERR_CONNECT: message",
                Some("326"),
                Some("12-ROUTER"),
                Some("TELNETD_"),
                "%IP-TELNETD-3-ERR_CONNECT: message",
            ),
            (
                "<189>326: %LINK-5-CHANGED task[1]: details",
                None,
                None,
                None,
                "%LINK-5-CHANGED task[1]: details",
            ),
            (
                "<189>326: %%01SHELL/4/X(l) task[1]: details",
                None,
                None,
                None,
                "%%01SHELL/4/X(l) task[1]: details",
            ),
        ];
        for (line, counter, hostname, appname, message) in rows {
            let parser = if line.starts_with('<') {
                Syslog::new().cisco(true)
            } else {
                Syslog::pri_optional().cisco(true)
            };
            let mut out = Fields::new();
            let parsed = parser.parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = parsed else {
                panic!("{line}: {parsed:?}")
            };
            let field = |name: &str| {
                out.get(name)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let want = |value: Option<&str>| value.map(str::to_owned);
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(field("hostname"), want(hostname), "{line}");
            assert_eq!(field("appname"), want(appname), "{line}");
            assert_eq!(
                field("counter").or_else(|| field("sequence")),
                want(counter).or_else(|| Some("326".to_owned())),
                "{line}"
            );
        }
    }

    /// An XR node and router before a timestamp, and the clock markers `*` and
    /// `.` in front of it, read as the header. A `%` code after the node is the
    /// message's, even with a timestamp behind it.
    #[test]
    fn an_xr_router_reads_by_a_timestamp_with_or_without_a_clock_marker() {
        let rows: [(&str, Option<&str>, Option<&str>, Option<&str>, &str); 4] = [
            (
                "RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[1]: %SYS-5-CONFIG_I : details",
                Some("router"),
                Some("Nov 28 23:56:53.826"),
                Some("config"),
                "%SYS-5-CONFIG_I : details",
            ),
            (
                "RP/0/0/CPU0:router:*Nov 28 23:56:53.826 : config[1]: %SYS-5-CONFIG_I : details",
                Some("router"),
                Some("Nov 28 23:56:53.826"),
                Some("config"),
                "%SYS-5-CONFIG_I : details",
            ),
            (
                "RP/0/0/CPU0:router:.Nov 28 23:56:53.826 : config[1]: %SYS-5-CONFIG_I : details",
                Some("router"),
                Some("Nov 28 23:56:53.826"),
                Some("config"),
                "%SYS-5-CONFIG_I : details",
            ),
            (
                "RP/0/0/CPU0:%SYS-5-CONFIG_I:Nov 28 23:56:53.826 : config[1]: details",
                None,
                None,
                None,
                "%SYS-5-CONFIG_I:Nov 28 23:56:53.826 : config[1]: details",
            ),
        ];
        let parser = Syslog::pri_optional().cisco(true);
        for (line, hostname, timestamp, appname, message) in rows {
            let mut out = Fields::new();
            let full = format!("<189>{line}");
            let parsed = parser.parse(full.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = parsed else {
                panic!("{line}: {parsed:?}")
            };
            let field = |name: &str| {
                out.get(name)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let want = |value: Option<&str>| value.map(str::to_owned);
            assert_eq!(&full[span], message, "{line}");
            assert_eq!(field("node").as_deref(), Some("RP/0/0/CPU0"), "{line}");
            assert_eq!(field("hostname"), want(hostname), "{line}");
            assert_eq!(field("timestamp"), want(timestamp), "{line}");
            assert_eq!(field("appname"), want(appname), "{line}");
        }
    }

    /// `logging origin-id` puts the device's hostname or address first, and the
    /// header goes on after it as it would without one. Cisco's command
    /// reference says the origin is "added to the beginning of all system
    /// logging (syslog) messages sent to remote hosts":
    /// <https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/esm/command/esm-cr-book/esm-cr-a1.html>
    #[test]
    fn a_cisco_origin_id_before_the_header_is_the_hostname() {
        type Row = (
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            &'static str,
        );
        let rows: [Row; 6] = [
            (
                "<189>router1: *Nov 14 08:30:56.699: %LINK-5-CHANGED: Interface Gi2, changed state",
                Some("router1"),
                None,
                Some("Nov 14 08:30:56.699"),
                None,
                "%LINK-5-CHANGED: Interface Gi2, changed state",
            ),
            (
                "<189>router1: .Nov 14 08:30:56.699: %LINK-5-CHANGED: down",
                Some("router1"),
                None,
                Some("Nov 14 08:30:56.699"),
                None,
                "%LINK-5-CHANGED: down",
            ),
            (
                "<189>10.1.1.1: Nov 14 08:30:56 %LINK-5-CHANGED: down",
                Some("10.1.1.1"),
                None,
                Some("Nov 14 08:30:56"),
                None,
                "%LINK-5-CHANGED: down",
            ),
            (
                "<189>2001:db8::1: *Nov 14 08:30:56.699: %SYS-5-CONFIG_I: x",
                Some("2001:db8::1"),
                None,
                Some("Nov 14 08:30:56.699"),
                None,
                "%SYS-5-CONFIG_I: x",
            ),
            (
                "<189>router1: 24: 000024: *Mar  1 00:04:11.123: %SYS-5-CONFIG_I: x",
                Some("router1"),
                Some("24"),
                Some("Mar  1 00:04:11.123"),
                None,
                "%SYS-5-CONFIG_I: x",
            ),
            // A tag that no timestamp follows stays a tag.
            (
                "<34>su: 12345 failed login",
                None,
                None,
                None,
                Some("su"),
                "12345 failed login",
            ),
        ];
        for (line, hostname, counter, timestamp, appname, message) in rows {
            let mut out = Fields::new();
            let parsed = Syslog::new().cisco(true).parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = parsed else {
                panic!("{line}: {parsed:?}")
            };
            let field = |name: &str| {
                out.get(name)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let want = |value: Option<&str>| value.map(str::to_owned);
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(field("hostname"), want(hostname), "{line}");
            assert_eq!(field("counter"), want(counter), "{line}");
            assert_eq!(field("timestamp"), want(timestamp), "{line}");
            assert_eq!(field("appname"), want(appname), "{line}");
        }
    }

    /// An origin id leads a header whose timestamp is a time of day with no
    /// date, with the counters the device writes before it or none.
    #[test]
    fn a_cisco_origin_id_before_a_time_only_header_is_the_hostname() {
        let rows: [(&str, Option<&str>, Option<&str>, Option<&str>, &str); 5] = [
            (
                "<189>router1: 02:18:37: %LINK-5-CHANGED: up",
                None,
                None,
                Some("02:18:37"),
                "%LINK-5-CHANGED: up",
            ),
            (
                "10.1.1.1: 02:18:37: %LINK-3-UPDOWN: Interface down",
                None,
                None,
                Some("02:18:37"),
                "%LINK-3-UPDOWN: Interface down",
            ),
            (
                "<189>router1: 81: 02:18:37: %LINK-5-CHANGED: down",
                None,
                Some("81"),
                Some("02:18:37"),
                "%LINK-5-CHANGED: down",
            ),
            (
                "<189>router1: 24: 000024:02:18:37: %SYS-5-CONFIG_I: x",
                Some("24"),
                Some("000024"),
                Some("02:18:37"),
                "%SYS-5-CONFIG_I: x",
            ),
            (
                "10.1.1.1: 7: 02:18:37: %LINK-3-UPDOWN: Interface down",
                None,
                Some("7"),
                Some("02:18:37"),
                "%LINK-3-UPDOWN: Interface down",
            ),
        ];
        for (line, counter, sequence, timestamp, message) in rows {
            let mut out = Fields::new();
            let parsed = Syslog::pri_optional()
                .cisco(true)
                .parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = parsed else {
                panic!("{line}: {parsed:?}")
            };
            let field = |name: &str| {
                out.get(name)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let want = |value: Option<&str>| value.map(str::to_owned);
            let origin = line
                .split(':')
                .next()
                .map(|o| o.trim_start_matches("<189>"));
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(field("hostname").as_deref(), origin, "{line}");
            assert_eq!(field("counter"), want(counter), "{line}");
            assert_eq!(field("sequence"), want(sequence), "{line}");
            assert_eq!(field("timestamp"), want(timestamp), "{line}");
        }
    }

    /// A tag that starts with `%` and is no vendor message code is the
    /// appname, plain or after a hostname. A `%FAC-SEV-MNEMONIC` with a
    /// severity past 7 is no Cisco code either, and a real one stays in the
    /// message.
    #[test]
    fn a_percent_tag_is_an_appname_unless_it_is_a_message_code() {
        let rows: [(&str, Option<&str>, Option<&str>, &str); 10] = [
            ("<34>%worker: started", None, Some("%worker"), "started"),
            (
                "<34>Dec  1 10:00:00 host %%weird: started",
                Some("host"),
                Some("%%weird"),
                "started",
            ),
            (
                "<34>Dec  1 10:00:00 host %%01SHELL: started",
                Some("host"),
                Some("%%01SHELL"),
                "started",
            ),
            (
                "<34>Dec  1 10:00:00 host %%01SHELL/9/X(l): started",
                Some("host"),
                Some("%%01SHELL/9/X(l)"),
                "started",
            ),
            (
                "<34>Dec  1 10:00:00 host %worker[7]: started",
                Some("host"),
                Some("%worker"),
                "started",
            ),
            (
                "<34>Dec  1 10:00:00 host %LINK-9-X: started",
                Some("host"),
                Some("%LINK-9-X"),
                "started",
            ),
            (
                "<34>Dec  1 10:00:00 host %LINK-5-CHANGED: started",
                Some("host"),
                None,
                "%LINK-5-CHANGED: started",
            ),
            (
                "<34>Dec  1 10:00:00 host %%01SHELL/4/X(l): started",
                Some("host"),
                None,
                "%%01SHELL/4/X(l): started",
            ),
            (
                "<34>Dec  1 10:00:00 host %%01SHELL/4/X(l)[0]: started",
                Some("host"),
                None,
                "%%01SHELL/4/X(l)[0]: started",
            ),
            (
                "<34>Dec  1 10:00:00 %worker: started",
                None,
                Some("%worker"),
                "started",
            ),
        ];
        for (cisco, (line, hostname, appname, message)) in [false, true]
            .into_iter()
            .flat_map(|c| rows.map(|row| (c, row)))
        {
            let mut out = Fields::new();
            let parsed = Syslog::new().cisco(cisco).parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = parsed else {
                panic!("{line}: {parsed:?}")
            };
            let field = |name: &str| {
                out.get(name)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let want = |value: Option<&str>| value.map(str::to_owned);
            assert_eq!(&line[span], message, "cisco {cisco} {line}");
            assert_eq!(field("hostname"), want(hostname), "cisco {cisco} {line}");
            assert_eq!(field("appname"), want(appname), "cisco {cisco} {line}");
        }
    }

    /// Cisco's header forms are read only when the parser is asked for them,
    /// by `cisco(true)` or `cisco: true` in its settings. Without it a line
    /// with all the evidence reads as plain RFC 3164.
    #[test]
    fn cisco_forms_are_read_only_when_asked() {
        let rows: [(&str, &str); 3] = [
            (
                "<189>router1: *Nov 14 08:30:56.699: %LINK-5-CHANGED: down",
                "%LINK-5-CHANGED: down",
            ),
            (
                "<189>24: 000024: *Mar  1 00:04:11.123: %SYS-5-CONFIG_I: x",
                "%SYS-5-CONFIG_I: x",
            ),
            (
                "<189>RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[1]: %SYS-5-CONFIG_I : x",
                "%SYS-5-CONFIG_I : x",
            ),
        ];
        let configured = Syslog::from_config(&SyslogConfig {
            cisco: true,
            ..SyslogConfig::default()
        });
        for (line, on_message) in rows {
            let read = |parser: &Syslog| {
                let mut out = Fields::new();
                let parsed = parser.parse(line.as_bytes(), &mut out);
                let Ok(Parsed::Body { span, .. }) = parsed else {
                    panic!("{line}: {parsed:?}")
                };
                let has = |name: &str| out.get(name).is_some();
                (line[span].to_owned(), has("timestamp"), has("hostname"))
            };
            let off = read(&Syslog::new());
            assert_eq!(
                read(&Syslog::from_config(&SyslogConfig::default())),
                off,
                "{line}"
            );
            assert_ne!(off.0, on_message, "off {line}");
            let on = read(&configured);
            assert_eq!(on.0, on_message, "on {line}");
            assert_eq!(read(&Syslog::new().cisco(true)), on, "{line}");
            assert!(on.1, "no timestamp on {line}");
        }
    }

    /// A line that has the shape of a Cisco header and no Cisco evidence, a
    /// `%FAC-SEV-MNEMONIC:` code opening the message or a clock marker before
    /// the timestamp, reads as RFC 3164 does without any Cisco form: the
    /// leading word is the tag, and a lone number is the sequence number.
    #[test]
    fn a_cisco_form_without_cisco_evidence_reads_as_plain_rfc_3164() {
        type Row = (
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            &'static str,
        );
        let rows: [Row; 8] = [
            // A tag, then a date in the message, not an origin id.
            (
                "<34>su: Nov 14 08:30:56 login failed",
                None,
                None,
                None,
                None,
                Some("su"),
                "Nov 14 08:30:56 login failed",
            ),
            // A number and a word with a pid, not a counter, router and task.
            (
                "<34>326: failed sshd[123]: authentication failure",
                None,
                Some("326"),
                None,
                None,
                None,
                "failed sshd[123]: authentication failure",
            ),
            // The same shapes with a code that isn't Cisco's: severity 8.
            (
                "<34>su: Nov 14 08:30:56 %LINK-8-CHANGED: down",
                None,
                None,
                None,
                None,
                Some("su"),
                "Nov 14 08:30:56 %LINK-8-CHANGED: down",
            ),
            // Two numbers and no code or marker: the second is a tag.
            (
                "<34>24: 000024: Mar  1 00:04:11 sw1 sshd[1]: accepted",
                None,
                Some("24"),
                None,
                None,
                Some("000024"),
                "Mar  1 00:04:11 sw1 sshd[1]: accepted",
            ),
            // An XR node with no code or marker.
            (
                "<34>RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[1]: details",
                None,
                None,
                None,
                None,
                None,
                "RP/0/0/CPU0:router:Nov 28 23:56:53.826 : config[1]: details",
            ),
            // A time of day for a stamp after two numbers.
            (
                "<34>24: 000024: 02:18:37: details",
                None,
                Some("24"),
                None,
                None,
                Some("000024"),
                "02:18:37: details",
            ),
            // A code that is not at the start of the message.
            (
                "<34>router1: Nov 14 08:30:56 login %LINK-5-CHANGED: down",
                None,
                None,
                None,
                None,
                Some("router1"),
                "Nov 14 08:30:56 login %LINK-5-CHANGED: down",
            ),
            // A code with no colon after it.
            (
                "<34>router1: Nov 14 08:30:56 %LINK-5-CHANGED down",
                None,
                None,
                None,
                None,
                Some("router1"),
                "Nov 14 08:30:56 %LINK-5-CHANGED down",
            ),
        ];
        for (line, hostname, sequence, counter, timestamp, appname, message) in rows {
            let parser = if line.starts_with('<') {
                Syslog::new().cisco(true)
            } else {
                Syslog::pri_optional().cisco(true)
            };
            let mut out = Fields::new();
            let parsed = parser.parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = parsed else {
                panic!("{line}: {parsed:?}")
            };
            let field = |name: &str| {
                out.get(name)
                    .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
            };
            let want = |value: Option<&str>| value.map(str::to_owned);
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(field("hostname"), want(hostname), "{line}");
            assert_eq!(field("sequence"), want(sequence), "{line}");
            assert_eq!(field("counter"), want(counter), "{line}");
            assert_eq!(field("timestamp"), want(timestamp), "{line}");
            assert_eq!(field("appname"), want(appname), "{line}");
            assert_eq!(field("node"), None, "{line}");
        }
        // With no pri, a router and task are no timestamp: not syslog.
        let mut out = Fields::new();
        let line = "326: ROUTER-TEST TELNETD_[65778]: message";
        let parsed = Syslog::pri_optional()
            .cisco(true)
            .parse(line.as_bytes(), &mut out);
        assert!(matches!(parsed, Ok(Parsed::NoMatch)), "{line}: {parsed:?}");
    }

    /// The header of a line, as every field it wrote and where the message
    /// starts.
    fn read_header(
        line: &[u8],
        read: impl for<'a> Fn(&'a [u8], &mut Fields<'a>) -> Option<usize>,
    ) -> (Option<usize>, Vec<(String, Vec<u8>)>) {
        let mut out = Fields::new();
        let body = read(line, &mut out);
        let fields = out
            .iter()
            .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
            .collect();
        (body, fields)
    }

    /// The shape and evidence tests only skip the Cisco read for a line it
    /// could not change, so reading every line the Cisco way and judging it
    /// gives the same header.
    #[test]
    fn the_prefilters_never_change_a_read() {
        use grippo_testkit::corpus::for_each_record_of;

        let mut compared = 0_usize;
        let mut differ: Vec<String> = Vec::new();
        for_each_record_of(&["syslog", "mixed", "cef", "leef", "access", "text"], |r| {
            for prefix in ["", "<34>"] {
                let line = [prefix.as_bytes(), r.bytes].concat();
                let at = prefix.len();
                for stamp in [Stamp::IfThere, Stamp::Needed] {
                    let fast = read_header(&line, |h, out| rfc3164(h, at, stamp, true, out));
                    let full = read_header(&line, |h, out| {
                        cisco_header(h, skip_spaces(h, at), stamp, out)
                    });
                    compared += 1;
                    if fast != full && differ.len() < 5 {
                        differ.push(String::from_utf8_lossy(&line).into_owned());
                    }
                }
            }
        });
        assert!(compared > 1000, "{compared} compared");
        assert!(differ.is_empty(), "{differ:#?}");
    }

    /// A Cisco code needs `%FACILITY-SEVERITY-MNEMONIC`, a severity of 0 to 7,
    /// and a `:` or ` :` after it.
    #[test]
    fn a_cisco_code_has_a_facility_a_severity_and_a_mnemonic() {
        for (rest, code) in [
            ("%LINK-5-CHANGED: down", true),
            ("%SYS-5-CONFIG_I : Configured", true),
            ("%OS-SYSLOG-1-LOG_ALERT_OWNER_PLANE : x", true),
            ("%ASA-6-302013: Built inbound", true),
            ("%LINK-0-X:", true),
            ("%LINK-7-X:", true),
            ("%LINK-8-X: down", false),
            ("%LINK-5-X down", false),
            ("%LINK-5-: down", false),
            ("%-5-X: down", false),
            ("%LINK-X: down", false),
            ("%LINK: down", false),
            ("%%01SHELL/4/X(l):CID=1", false),
            ("LINK-5-CHANGED: down", false),
            ("", false),
        ] {
            assert_eq!(cisco_code(rest.as_bytes()), code, "{rest}");
        }
    }

    /// RFC 5424's ABNF (line 434) allows an SD-ELEMENT with no params. It is
    /// written as an empty text value, so its presence survives and a later
    /// layer has nothing to detect in it.
    #[test]
    fn an_sd_element_with_no_params_is_an_empty_value() {
        let line = "<165>1 2026-11-26T11:22:33.003Z host app - ID47 [exampleSDID@32473][x@1 a=\"b\"][y@2] msg";
        let mut out = Fields::new();
        let parsed = Syslog::new().parse(line.as_bytes(), &mut out);
        let Ok(Parsed::Body { span, .. }) = parsed else {
            panic!("{parsed:?}")
        };
        assert_eq!(&line[span], "msg");
        for id in ["exampleSDID@32473", "y@2"] {
            let value = out.get(&format!("structured_data.{id}")).unwrap();
            assert_eq!(&*value.bytes, b"", "{id}");
            assert_eq!(value.hint, Hint::Text, "{id}");
        }
        let param = out.get("structured_data.x@1.a").unwrap();
        assert_eq!(&*param.bytes, b"b");
        assert!(out.get("structured_data.x@1").is_none());
    }

    /// Header forms with a `%` code where the next header field or the message
    /// would start: the code opens the message, and no field takes it.
    const HEADERS: [&str; 17] = [
        "",
        "81: ",
        "24: 000024: ",
        "326: ",
        "326: ROUTER-TEST TELNETD_[65778]: ",
        "Dec 28 16:49:07 ",
        "Dec 28 16:49:07: ",
        "Dec 28 16:49:07 router1 ",
        "Dec 28 2008 16:49:07 router1 ",
        "81: *Mar  1 00:04:11.123: ",
        "81: .Mar  1 00:04:11.123: ",
        "RP/0/0/CPU0:",
        "RP/0/0/CPU0:router:Nov 28 23:56:53.826 : ",
        "RP/0/0/CPU0:router:*Nov 28 23:56:53.826 : ",
        "router1: *Nov 14 08:30:56.699: ",
        "10.1.1.1: Nov 14 08:30:56 ",
        "router1: 24: 000024: .Mar  1 00:04:11.123: ",
    ];

    proptest::proptest! {
        #[test]
        fn a_percent_code_opens_the_message_after_any_header(
            header in proptest::sample::select(&HEADERS[..]),
            code in "%[A-Z]{2,5}-[0-5]-[A-Z_]{3,8}",
            tail in proptest::sample::select(&[
                ": details",
                " : details",
                ":Nov 28 23:56:53.826 : config[1]: details",
            ][..]),
            pri in proptest::bool::ANY,
        ) {
            let body = format!("{header}{code}{tail}");
            let (line, parser) = if pri {
                (format!("<189>{body}"), Syslog::new().cisco(true))
            } else {
                (body, Syslog::pri_optional().cisco(true))
            };
            let mut out = Fields::new();
            if let Ok(Parsed::Body { span, .. }) = parser.parse(line.as_bytes(), &mut out) {
                let message = &line[span];
                proptest::prop_assert!(message.starts_with(&code), "{line}: {message}");
                for (name, value) in out.iter().filter(|(n, _)| *n != "message") {
                    proptest::prop_assert!(
                        !value.bytes.starts_with(b"%"),
                        "{line}: {name} took {}",
                        String::from_utf8_lossy(&value.bytes)
                    );
                }
            }
        }
    }

    /// A time of day or a plain number before a message is not a Cisco header.
    #[test]
    fn a_line_without_a_cisco_header_stays_whole() {
        let parser = Syslog::pri_optional().cisco(true);
        for line in [
            "12:30:45 host app[1]: hello",
            "5: a message with no host and task",
            "326 ROUTER-TEST TELNETD_[65778]: nothing numbered",
            "RP/0/CPU0:router: not a node id",
        ] {
            let mut out = Fields::new();
            let parsed = parser.parse(line.as_bytes(), &mut out);
            assert!(matches!(parsed, Ok(Parsed::NoMatch)), "{line}: {parsed:?}");
            assert!(out.is_empty(), "{line}");
        }
    }

    /// (line, timestamp, hostname, appname, procid, message, format).
    type NoPriRow = (
        &'static str,
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
        &'static str,
        Option<&'static str>,
    );

    fn reads(parser: &Syslog, rows: &[NoPriRow]) {
        for &(line, timestamp, hostname, appname, procid, message, want) in rows {
            let mut out = Fields::new();
            let p = parser.parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, format }) = p else {
                panic!("{line}: {p:?}")
            };
            let field = |name: &str| {
                let i = (0..out.len()).find(|&i| out.name_at(i) == Some(name));
                i.and_then(|i| out.bytes_at(i))
            };
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(format, want, "{line}");
            assert_eq!(field("timestamp"), Some(timestamp.as_bytes()), "{line}");
            assert_eq!(field("hostname"), hostname.map(str::as_bytes), "{line}");
            assert_eq!(field("appname"), appname.map(str::as_bytes), "{line}");
            assert_eq!(field("procid"), procid.map(str::as_bytes), "{line}");
            for absent in ["pri", "facility", "severity"] {
                assert_eq!(field(absent), None, "{line}");
            }
        }
    }

    const FILE_LINES: &[NoPriRow] = &[
        (
            "Mar 15 08:00:01 web-01 sshd[1234]: Accepted publickey for deploy from 10.10.1.5",
            "Mar 15 08:00:01",
            Some("web-01"),
            Some("sshd"),
            Some("1234"),
            "Accepted publickey for deploy from 10.10.1.5",
            None,
        ),
        (
            "Nov  6 08:01:02 gw01 kernel: [BLOCK] IN=eth0 OUT= SRC=198.51.100.26",
            "Nov  6 08:01:02",
            Some("gw01"),
            Some("kernel"),
            None,
            "[BLOCK] IN=eth0 OUT= SRC=198.51.100.26",
            None,
        ),
        (
            "Jan 5 23:59:60 10.0.0.7 postfix/smtpd[77]: connect from mail.example.com",
            "Jan 5 23:59:60",
            Some("10.0.0.7"),
            Some("postfix/smtpd"),
            Some("77"),
            "connect from mail.example.com",
            None,
        ),
        (
            "Jan 15 2024 09:00:01 fw-01 sshd[1]: a year after the day",
            "Jan 15 2024 09:00:01",
            Some("fw-01"),
            Some("sshd"),
            Some("1"),
            "a year after the day",
            None,
        ),
        (
            "Jan 15 09:00:01 relay01 LEEF:1.0|Acme|Gate|7.3|Allow|src=203.0.113.10\tdst=10.0.0.50",
            "Jan 15 09:00:01",
            Some("relay01"),
            None,
            None,
            "LEEF:1.0|Acme|Gate|7.3|Allow|src=203.0.113.10\tdst=10.0.0.50",
            Some("leef"),
        ),
        (
            "Oct 11 22:14:15 app01 {\"a\":1}",
            "Oct 11 22:14:15",
            Some("app01"),
            None,
            None,
            "{\"a\":1}",
            Some("ndjson"),
        ),
        (
            "Oct 11 22:14:15 app01 cron: ",
            "Oct 11 22:14:15",
            Some("app01"),
            Some("cron"),
            None,
            "",
            None,
        ),
        (
            "Dec  2 10:00:00 2001:db8::1 sshd[1]: hello",
            "Dec  2 10:00:00",
            Some("2001:db8::1"),
            Some("sshd"),
            Some("1"),
            "hello",
            None,
        ),
        (
            "Mar  8 15:18:40 127:0:ab::1 sshd: unauthorized request",
            "Mar  8 15:18:40",
            Some("127:0:ab::1"),
            Some("sshd"),
            None,
            "unauthorized request",
            None,
        ),
        (
            "Dec  2 10:00:00 :: kernel: all zero",
            "Dec  2 10:00:00",
            Some("::"),
            Some("kernel"),
            None,
            "all zero",
            None,
        ),
        (
            "Dec  2 10:00:00 fe80::1%eth0 {\"a\":1}",
            "Dec  2 10:00:00",
            Some("fe80::1%eth0"),
            None,
            None,
            "{\"a\":1}",
            Some("ndjson"),
        ),
    ];

    #[test]
    fn a_file_header_with_no_pri_is_read() {
        reads(&Syslog::new(), FILE_LINES);
        for row in FILE_LINES {
            let fires = Syslog::new().signature().may_match(row.0.as_bytes());
            assert!(fires, "{}", row.0);
        }
    }

    /// The one real line the corpus holds with an IPv6 host.
    #[test]
    fn a_real_line_with_an_ipv6_host_is_read() {
        use grippo_testkit::corpus::{file_bytes, lines};
        let bytes = file_bytes("jc", "tests/fixtures/generic/syslog-3164.out");
        let line = lines(&bytes)
            .map(|(_, l)| std::str::from_utf8(l).unwrap())
            .find(|l| l.contains("127:0:ab::1"))
            .expect("the corpus line is gone");
        let (p, f) = parse(line);
        assert!(matches!(p, Ok(Parsed::Body { .. })), "{p:?}");
        assert_eq!(get(&f, "hostname"), Some("127:0:ab::1"));
        assert_eq!(get(&f, "appname"), Some("sshd"));
    }

    /// With no `<PRI>`, `syslog` wants the whole file header. The signature
    /// agrees with the parser on every line, since either may run first.
    #[test]
    fn syslog_takes_no_other_line_that_lacks_a_pri() {
        for line in [
            "2026-11-28T09:30:00+11:00 web-01 sshd[1234]: Accepted publickey",
            "2026-11-28T09:30:00Z ERROR main: connection lost",
            "2026-11-26T00:22:33.123456789Z stdout F a container line",
            "Jan",
            "Jan 15",
            "Jan 15 09:00:01",
            "Jan 15 09:00:01 ",
            "Jan 15 09:00:01  \r\n",
            "Jan 15 09:00:01 web-01",
            "Jan 15 09:00:01 web-01 ",
            "Jan 15 09:00:01: no host",
            "Jan 15 09:00:01 INFO Starting service",
            "Jan 15 09:00:01 GET /health HTTP/1.1",
            "Jan 15 09:00:01 Disk full on /var",
            "Jan 15 09:00:01 devname=\"HQ-01\" action=deny",
            "Jan 15 09:00:01 {\"x\":1, \"y\":2}",
            "Jan 15 09:00:01 [pool-1] accepting sessions",
            "Jan 15 09:00:01 sshd[1234]: no hostname",
            "Jan 15 09:00:01 backup: sshd[1]: not an address",
            "Jan 15 09:00:01 1::2::3 sshd[1]: not an address",
            "Jan 15 09:00:01 12345::1 sshd[1]: not an address",
            "Jan 15 09:00:01 2001:db8::1 ",
            "Jan 15 09:00:01 Disk error[read failed]: retrying",
            "Jan 15 09:00:01 backup status=failed: retrying",
            "Jan 15 09:00:01 fw-01 %GATE-6-302013: Built inbound TCP connection",
            "Jan 15 09:00:01 web-01 sshd[]: an empty pid",
            "Jan 15 09:00:01 web-01 sshd[12: an open bracket",
            "Jan 15 2024 09:00:01 fw-01 devname=\"HQ-01\" type=\"traffic\"",
            "Jan 15 2024 09:00:01 fw-02 : %GATE-6-302013: Built inbound TCP connection",
            "Jan 15 09:00:01 1,2024/01/15 09:00:01,0072,TRAFFIC",
            "January 15 09:00:01 web-01 sshd[1]: x",
            "JAN 15 09:00:01 web-01 sshd[1]: x",
            "jan 15 09:00:01 web-01 sshd[1]: x",
            "Janet 15 09:00:01 web-01 sshd[1]: x",
            "Jan 15 9:00 web-01 sshd[1]: x",
            "Jan 15 9:00:01 web-01 sshd[1]: x",
            "Jan 15 09:00 web-01 sshd[1]: x",
            "Jan 15 09:00:01.123 web-01 sshd[1]: x",
            "Jan 99 09:00:01 web-01 sshd[1]: x",
            "Jan 0 09:00:01 web-01 sshd[1]: x",
            "Jan 15 24:00:01 web-01 sshd[1]: x",
            "Jan 15 09:60:01 web-01 sshd[1]: x",
            "Jan 15 24 09:00:01 web-01 sshd[1]: x",
            "Jan   5 09:00:01 web-01 sshd[1]: x",
            " Jan 15 09:00:01 web-01 sshd[1]: x",
            "Mon Jan 15 09:00:01 2024 web-01 x",
            "May 4 10:30 meeting notes",
            "March 15 notes",
        ] {
            assert!(matches!(parse(line).0, Ok(Parsed::NoMatch)), "{line}");
            let fires = Syslog::new().signature().may_match(line.as_bytes());
            assert!(!fires, "{line}");
        }
    }

    /// The header's layout can't tell a hostname from a level an application
    /// wrote there. This is the line the rule gets wrong.
    #[test]
    fn a_level_where_the_hostname_goes_is_read_as_one() {
        let (p, f) = parse("Jan 15 09:00:01 ERROR main: lost connection");
        assert!(matches!(p, Ok(Parsed::Body { .. })));
        assert_eq!(get(&f, "hostname"), Some("ERROR"));
        assert_eq!(get(&f, "appname"), Some("main"));
    }

    #[test]
    fn the_pri_optional_parser_reads_any_line_with_a_timestamp() {
        let parser = Syslog::pri_optional();
        assert_eq!(parser.name(), "syslog_nopri");
        reads(&parser, FILE_LINES);
        reads(
            &parser,
            &[
                (
                    "2026-11-28T09:30:00.123456+11:00 web-01 sshd[1234]: Accepted publickey",
                    "2026-11-28T09:30:00.123456+11:00",
                    Some("web-01"),
                    Some("sshd"),
                    Some("1234"),
                    "Accepted publickey",
                    None,
                ),
                (
                    "Jan 15 2024 09:00:01 fw-01 devname=\"HQ-01\" type=\"traffic\"",
                    "Jan 15 2024 09:00:01",
                    Some("fw-01"),
                    None,
                    None,
                    "devname=\"HQ-01\" type=\"traffic\"",
                    None,
                ),
                (
                    "Jan 15 2024 09:00:01 fw-02 : %GATE-6-302013: Built inbound TCP connection",
                    "Jan 15 2024 09:00:01",
                    Some("fw-02"),
                    None,
                    None,
                    "%GATE-6-302013: Built inbound TCP connection",
                    None,
                ),
                (
                    "Jan 15 2024 09:00:01: %GATE-6-302013: Built inbound TCP connection",
                    "Jan 15 2024 09:00:01",
                    None,
                    None,
                    None,
                    "%GATE-6-302013: Built inbound TCP connection",
                    None,
                ),
                (
                    "*Mar  1 00:04:11.123: %SYS-5-CONFIG_I: Configured from console",
                    "Mar  1 00:04:11.123",
                    None,
                    None,
                    None,
                    "%SYS-5-CONFIG_I: Configured from console",
                    None,
                ),
                (
                    "Jan 15 09:00:01 1,2024/01/15 09:00:01,0072,TRAFFIC,end",
                    "Jan 15 09:00:01",
                    None,
                    None,
                    None,
                    "1,2024/01/15 09:00:01,0072,TRAFFIC,end",
                    None,
                ),
                (
                    "Jan 15 09:00:01 fw-03 1,2024/01/15 09:00:01,0072,TRAFFIC,end",
                    "Jan 15 09:00:01",
                    Some("fw-03"),
                    None,
                    None,
                    "1,2024/01/15 09:00:01,0072,TRAFFIC,end",
                    None,
                ),
                (
                    "Jan 15 09:00:01 <local0.info> 10.1.2.3 CEF:0|Acme|Gate|1|100|n|5|src=10.0.0.1",
                    "Jan 15 09:00:01",
                    None,
                    None,
                    None,
                    "<local0.info> 10.1.2.3 CEF:0|Acme|Gate|1|100|n|5|src=10.0.0.1",
                    None,
                ),
            ],
        );
        reads(
            &parser,
            &[(
                "OCT 11 22:14:15 gw01 su[123]: a month in capitals",
                "OCT 11 22:14:15",
                Some("gw01"),
                Some("su"),
                Some("123"),
                "a month in capitals",
                None,
            )],
        );
        for line in [
            "",
            "no stamp here",
            "ERROR main: lost",
            "{\"a\":1}",
            "<999>x",
            "Ja",
            "Janitor started the sweep",
            "9 lives",
        ] {
            let got = parser.parse(line.as_bytes(), &mut Fields::new());
            assert!(matches!(got, Ok(Parsed::NoMatch)), "{line}");
        }
    }

    /// A `<PRI>` line reads the same through either parser.
    #[test]
    fn both_parsers_read_a_line_with_a_pri_alike() {
        for line in [
            "<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed",
            "<165>1 2026-11-26T11:22:33.003Z host.example.com evntslog - ID47 - An event",
            "<13>Nov  6 08:01:02 CEF:0|v|p|1|id|n|5|src=1.2.3.4",
            "<189>81: *Mar  1 00:04:11.123: %SYS-5-CONFIG_I: Configured from console",
        ] {
            let (mut plain, mut optional) = (Fields::new(), Fields::new());
            let a = Syslog::new().parse(line.as_bytes(), &mut plain);
            let b = Syslog::pri_optional().parse(line.as_bytes(), &mut optional);
            assert_eq!(format!("{a:?}"), format!("{b:?}"), "{line}");
            assert_eq!(plain, optional, "{line}");
        }
    }

    /// A word with a comma, or a level in angle brackets, is no hostname,
    /// with a `<PRI>` or without.
    #[test]
    fn a_token_no_hostname_could_be_starts_the_message() {
        let line = "<14>Jan 15 09:00:01 1,2024/01/15 09:00:01,0072,TRAFFIC,end";
        let (p, f) = parse(line);
        let Ok(Parsed::Body { span, .. }) = p else {
            panic!("{p:?}")
        };
        assert_eq!(&line[span], "1,2024/01/15 09:00:01,0072,TRAFFIC,end");
        assert_eq!(get(&f, "hostname"), None);
        for message in [
            "<local0.info> 10.1.2.3 text",
            r#"{"msg":"hello world"}"#,
            r#"msg="hello world" n=1"#,
        ] {
            let line = format!("<14>Jan 15 09:00:01 {message}");
            for parser in [Syslog::new(), Syslog::new().cisco(true)] {
                let mut out = Fields::new();
                let Ok(Parsed::Body { span, format }) = parser.parse(line.as_bytes(), &mut out)
                else {
                    panic!("{line}")
                };
                assert_eq!(&line[span], message);
                let json = message.starts_with('{').then_some("ndjson");
                assert_eq!(format, json, "{line}");
                assert!(out.get("hostname").is_none(), "{line}");
            }
        }
    }

    #[test]
    fn a_bad_pri_is_no_match() {
        assert!(matches!(parse("<999>x").0, Ok(Parsed::NoMatch)));
        assert!(matches!(parse("no pri").0, Ok(Parsed::NoMatch)));
        assert!(!Syslog::new().signature().may_match(b"<x>"));
    }

    /// Senders that write the version and then fewer fields than RFC 5424
    /// asks for: the record still parses, and the message starts where the
    /// header stops.
    #[test]
    fn a_short_versioned_header_still_parses() {
        // (line, timestamp, hostname, appname, message)
        let cases = [
            (
                "<134>1 1717986314.507218360 edge01 flows src=10.7.4.21 dst=10.7.9.8 protocol=udp",
                Some("1717986314.507218360"),
                Some("edge01"),
                Some("flows"),
                "src=10.7.4.21 dst=10.7.9.8 protocol=udp",
            ),
            (
                r#"<5>1 2021-06-14T09:41:27Z vault01 {"format":"x","n":1}"#,
                Some("2021-06-14T09:41:27Z"),
                Some("vault01"),
                None,
                r#"{"format":"x","n":1}"#,
            ),
            (
                r#"<13>1 2026-11-28T01:02:03Z host app 1 id [x@1 a="unterminated"#,
                Some("2026-11-28T01:02:03Z"),
                Some("host"),
                Some("app"),
                r#"1 id [x@1 a="unterminated"#,
            ),
            ("<13>1 - host01 lone", None, Some("host01"), None, "lone"),
        ];
        for (line, timestamp, hostname, appname, message) in cases {
            let (p, f) = parse(line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(get(&f, "version"), Some("1"), "{line}");
            assert!(get(&f, "pri").is_some(), "{line}");
            assert_eq!(get(&f, "timestamp"), timestamp, "{line}");
            assert_eq!(get(&f, "hostname"), hostname, "{line}");
            assert_eq!(get(&f, "appname"), appname, "{line}");
            assert_eq!(get(&f, "procid"), None, "{line}");
        }
    }

    #[test]
    fn five_header_fields_and_no_structured_data() {
        let line = "<30>1 2026-11-28T08:00:01.000Z web01 sshd 1234 - accepted key for deploy";
        let (p, f) = parse(line);
        let Ok(Parsed::Body { span, .. }) = p else {
            panic!("{p:?}")
        };
        assert_eq!(&line[span], "accepted key for deploy");
        assert_eq!(get(&f, "appname"), Some("sshd"));
        assert_eq!(get(&f, "procid"), Some("1234"));

        let line = "<30>1 2026-11-28T08:00:01.000Z web01 cron - - job done";
        let (p, f) = parse(line);
        let Ok(Parsed::Body { span, .. }) = p else {
            panic!("{p:?}")
        };
        assert_eq!(&line[span], "job done");
        assert_eq!(get(&f, "appname"), Some("cron"));
        assert_eq!(get(&f, "procid"), None);

        // A message that opens with a dash isn't a nil structured data.
        for (head, rest, message) in [
            ("7 -", "-42", "-42"),
            ("7 -", "-", ""),
            ("7 -", "-\n", ""),
            ("7 -", "- -42", "-42"),
            ("7 -", "-éteint", "-éteint"),
            // With no structured data at all, the header is still five fields.
            ("123 ID47", "-42", "-42"),
            ("123 ID47", "-éteint", "-éteint"),
            ("worker-1 -", "-42", "-42"),
            ("7 -", "-\u{FEFF}m", "m"),
        ] {
            let line = format!("<13>1 2026-01-01T00:00:00Z h a {head} {rest}");
            let (p, f) = parse(&line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line:?}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line:?}");
            let (procid, msgid) = head.split_once(' ').unwrap();
            assert_eq!(get(&f, "procid"), Some(procid), "{line:?}");
            assert_eq!(
                get(&f, "msgid"),
                Some(msgid).filter(|&m| m != "-"),
                "{line:?}"
            );
        }
        // The words before a flag or a negative number are a short header's message.
        for message in ["started with -D flag", "exit code -1", "run cmd --verbose"] {
            let line = format!("<13>1 2026-01-01T00:00:00Z web01 sshd {message}");
            let (p, f) = parse(&line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line:?}: {p:?}")
            };
            assert_eq!(&line[span], message);
            let got = ["appname", "procid", "msgid"].map(|name| get(&f, name));
            assert_eq!(got, [Some("sshd"), None, None], "{line:?}");
        }
    }

    /// An id is written with each of its params, so a long one over many of them stays in the
    /// message, and a long one over a few reads as any other.
    #[test]
    fn a_structured_data_id_is_bounded_by_what_its_params_write() {
        for (len, params, read) in [
            (32, 4096, true),
            (256, 4096, true),
            (257, 4096, false),
            (4096, 4096, false),
            (4096, 200, true),
        ] {
            let elements = format!("[{}{}]", "x".repeat(len), r#" k="""#.repeat(params));
            let line = format!("<13>1 - h a 123 ID47 {elements} m");
            let mut out = Fields::new();
            let got = Syslog::new().parse(line.as_bytes(), &mut out);
            let Ok(Parsed::Body { span, .. }) = got else {
                panic!("{len}: {got:?}")
            };
            let named = out.iter().filter(|(n, _)| n.contains("xx")).count();
            assert_eq!(named, if read { params } else { 0 }, "{len}");
            // Past the bound the header still reads and the message starts at the `[`.
            let message = if read {
                "m".to_owned()
            } else {
                format!("{elements} m")
            };
            assert_eq!(&line[span], message, "{len}");
            for (name, value) in [("procid", "123"), ("msgid", "ID47")] {
                let written =
                    |(n, v): (&str, FieldValue<'_>)| n == name && *v.bytes == *value.as_bytes();
                assert!(out.iter().any(written), "{len}: {name}");
            }
        }
    }

    #[test]
    fn a_one_that_starts_no_header_is_read_as_bsd() {
        for line in [
            "<13>1 apples and pears",
            "<13>1 apples and pears in basket -2",
        ] {
            let (p, f) = parse(line);
            assert!(matches!(p, Ok(Parsed::Body { .. })), "{p:?}");
            assert_eq!(get(&f, "version"), None, "{line}");
            assert_eq!(get(&f, "pri"), Some("13"), "{line}");
        }
    }

    #[test]
    fn the_message_starts_at_its_first_byte_and_ends_before_framing() {
        let cases = [
            (
                "<174>May 24 13:09:53 gw01 uvm[0]:  {\"login\":\"admin\"}",
                "{\"login\":\"admin\"}",
                Some("ndjson"),
            ),
            (
                "<13>1 - h a - - - \u{FEFF}  {\"x\":1}",
                "{\"x\":1}",
                Some("ndjson"),
            ),
            (
                "<165>1 2026-11-30T10:00:00Z h a - - - \u{FEFF}CEF:0|v|p|1|1|n|5|",
                "CEF:0|v|p|1|1|n|5|",
                Some("cef"),
            ),
            (
                "<165>1 2026-11-30T10:00:00Z h a - - - \u{FEFF}plain",
                "plain",
                None,
            ),
            ("<13>Nov 30 10:00:00 h a: m\0", "m", None),
            ("<13>Nov 30 10:00:00 h a: m\r\n\0", "m", None),
            (
                "<13>Nov 30 10:00:00 h a: \u{FEFF}{\"a\":1}\0\n",
                "{\"a\":1}",
                Some("ndjson"),
            ),
        ];
        for (line, message, want) in cases {
            let (p, f) = parse(line);
            let Ok(Parsed::Body { span, format }) = p else {
                panic!("{line:?}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line:?}");
            assert_eq!(format, want, "{line:?}");
            assert_eq!(get(&f, "message"), Some(message), "{line:?}");
        }
        let (_, f) = parse(r#"<174>May 24 13:09:53 gw01 uvm[0]:  {"login":"admin"}"#);
        assert_eq!(get(&f, "appname"), Some("uvm"));
    }

    #[test]
    fn broken_structured_data_leaves_no_prefix_on_the_sink() {
        let mut out = Fields::new();
        let line = br#"<13>1 2026-11-28T01:02:03Z host app 1 id [x@1 a="unterminated"#;
        let parsed = Syslog::new().parse(line, &mut out);
        assert!(matches!(parsed, Ok(Parsed::Body { .. })));
        out.field("after", text(b"1"));
        let last = out.len().checked_sub(1).and_then(|i| out.name_at(i));
        assert_eq!(last, Some("after"));
        assert!(out.iter().all(|(n, _)| !n.starts_with("structured_data.")));
    }

    /// Cisco IOS writes its zone between the time and the colon: it is a
    /// field of its own, and no app name. The `%` code stays in the message.
    #[test]
    fn a_zone_after_the_timestamp_is_its_own_field() {
        let rows = [
            (
                "<189>29: *Mar  1 00:04:11.123 UTC: %SYS-5-CONFIG_I: Configured from console",
                "Mar  1 00:04:11.123",
                "UTC",
                "%SYS-5-CONFIG_I: Configured from console",
            ),
            (
                "<190>Oct 1 14:41:27.785 IST: %CLIENT_ORCH_LOG-7-CLIENT_MOVED_TO_RUN_STATE: ok",
                "Oct 1 14:41:27.785",
                "IST",
                "%CLIENT_ORCH_LOG-7-CLIENT_MOVED_TO_RUN_STATE: ok",
            ),
        ];
        for (line, timestamp, zone, message) in rows {
            let (p, f) = parse(line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line}");
            assert_eq!(get(&f, "timestamp"), Some(timestamp), "{line}");
            assert_eq!(get(&f, "timezone"), Some(zone), "{line}");
            assert_eq!(get(&f, "appname"), None, "{line}");
            assert_eq!(get(&f, "hostname"), None, "{line}");
        }
        // A tag that looks like a zone isn't one unless it is a zone name.
        let (_, f) = parse("<13>Oct 11 22:14:15 SSH: login");
        assert_eq!(get(&f, "timezone"), None);
        assert_eq!(get(&f, "appname"), Some("SSH"));
        let (_, f) = parse("<13>Oct 11 22:14:15 UTC host app: m");
        assert_eq!(get(&f, "timezone"), None);
    }

    /// A packet with a `<PRI>` and free text has no header: Python's
    /// `SysLogHandler` sends it with a NUL after, and rsyslog's `pmlastmsg`
    /// is for the repeat notice.
    #[test]
    fn a_pri_then_free_text_is_all_message() {
        for (line, message) in [
            ("<14>User alice logged in\0", "User alice logged in"),
            (
                "<13>last message repeated 5 times",
                "last message repeated 5 times",
            ),
            // The clock marker of a timestamp that isn't there.
            ("<14>.NET started", ".NET started"),
            ("<14>*Oct is not a time", "*Oct is not a time"),
        ] {
            let (p, f) = parse(line);
            let Ok(Parsed::Body { span, .. }) = p else {
                panic!("{line:?}: {p:?}")
            };
            assert_eq!(&line[span], message, "{line:?}");
            assert_eq!(get(&f, "hostname"), None, "{line:?}");
            assert_eq!(get(&f, "appname"), None, "{line:?}");
            assert_eq!(get(&f, "message"), Some(message), "{line:?}");
        }
    }
}
