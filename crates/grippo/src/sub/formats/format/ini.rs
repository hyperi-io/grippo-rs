// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/ini.rs
// Purpose:   INI files, Java .properties and .env files, one document an input
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The INI family: INI, Java `.properties` and `.env`, one file an input.
//!
//! These are config files, read once, so they don't need grippo's speed: INI
//! goes through configparser, and `.properties` and `.env` are short line
//! scans no maintained crate does safely.
//!
//! - `ini`: a key under `[section]` writes `section.key`, a key before any
//!   section writes `key`. Keys keep their case, `=` or `:` splits a pair, and
//!   `;` or `#` opens a comment line. A key with no value writes nothing.
//! - `properties`: Java's `Properties.load` reading. `=`, `:` or white space
//!   ends a key, `#` or `!` opens a comment line, a trailing `\` joins the next
//!   line, and `\t`, `\n`, `\r`, `\f` and `\uXXXX` are undone.
//! - `dotenv`: `KEY=value` lines, `export` allowed in front. A value is
//!   single-quoted and kept as written, double-quoted with `\n`, `\r`, `\t`,
//!   `\\`, `\"` and `\$` undone, or bare up to a ` #` comment. `$NAME` is kept
//!   as written: nothing reads the host's environment.
//!
//! A key holding `.`, `[`, `]` or `"` is written quoted, as
//! [`crate::path`] reads it. The last of a repeated key wins. `ini` copies
//! each value, and the other two borrow one unless an escape was undone. A
//! document that fails anywhere writes nothing.

use std::borrow::Cow;
use std::cell::Cell;

use hashbrown::HashSet;
use memchr::{memchr, memchr_iter};

use super::NameBudget;
use crate::sub::core::escape::{quote_end, undo_by};
use crate::sub::core::lease::{Lease, recycle};
use crate::sub::core::path::key_part;
use crate::sub::core::tier::Tier;
use crate::sub::core::{Brief, hex};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, Scope};
use crate::sub::signature::signature::Signature;

pub use settings::IniConfig;

#[allow(
    clippy::empty_enums,
    reason = "serde's derive for a struct with no fields writes an empty enum"
)]
mod settings {
    use serde::{Deserialize, Serialize};

    /// An INI-family parser's settings. The name picks the syntax and nothing
    /// else is set, so a chain's `settings` holds `{}` for `ini`,
    /// `properties` or `dotenv`, and any key is refused.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default, deny_unknown_fields)]
    #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
    #[non_exhaustive]
    pub struct IniConfig {}
}

/// Why an [`IniConfig`] didn't build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IniConfigError {
    /// The name's format isn't `ini`, `properties` or `dotenv`.
    #[error("parser name {:?} is not `ini`, `properties` or `dotenv`, with or without an instance", Brief(.0))]
    Name(String),
}

/// Which file format a [`Ini`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IniSyntax {
    /// INI with `[section]` headers, registered as `ini`.
    Ini,
    /// Java `.properties`, registered as `properties`.
    Properties,
    /// `.env` files, registered as `dotenv`.
    Dotenv,
}

/// A parser for one [`IniSyntax`] of the INI family.
#[derive(Debug, Clone)]
pub struct Ini {
    dialect: IniSyntax,
    signature: Signature,
}

impl Ini {
    /// A parser for `dialect`.
    ///
    /// # Panics
    ///
    /// Never: an empty signature always builds.
    #[must_use]
    pub fn new(dialect: IniSyntax) -> Self {
        let signature = super::empty_signature();
        Self { dialect, signature }
    }

    /// The parser for `name`, such as `dotenv:app`, its format picking the
    /// syntax.
    ///
    /// # Errors
    ///
    /// [`IniConfigError::Name`] for a name of another format.
    pub fn from_config(name: &str, config: &IniConfig) -> Result<Self, IniConfigError> {
        let IniConfig {} = config;
        let dialect = match crate::sub::parser::parse::format_of(name) {
            "ini" => IniSyntax::Ini,
            "properties" => IniSyntax::Properties,
            "dotenv" => IniSyntax::Dotenv,
            _ => return Err(IniConfigError::Name(name.to_owned())),
        };
        Ok(Self::new(dialect))
    }

    /// The dialect it reads.
    #[must_use]
    pub const fn dialect(&self) -> IniSyntax {
        self.dialect
    }
}

/// The section name configparser holds keys before any header under. A
/// header can't hold a line end, so no file names it.
const NO_SECTION: &str = "\n";

impl Parser for Ini {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        match self.dialect {
            IniSyntax::Ini => "ini",
            IniSyntax::Properties => "properties",
            IniSyntax::Dotenv => "dotenv",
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
        let text = std::str::from_utf8(input).map_err(|e| ParseError::Malformed {
            offset: e.valid_up_to(),
            reason: "text that isn't UTF-8",
        })?;
        out.input_text(text);
        match self.dialect {
            IniSyntax::Ini => ini(text, out)?,
            IniSyntax::Properties => last_of_each(text, properties, out)?,
            IniSyntax::Dotenv => last_of_each(text, dotenv, out)?,
        }
        Ok(Parsed::Done)
    }
}

/// Takes a file's keys and values, in its order.
type Each<'e, 'a> = &'e mut dyn FnMut(Cow<'a, str>, Cow<'a, [u8]>);

/// A key, its value, and whether no later pair has the same key.
type Pair<'a> = (Cow<'a, str>, Cow<'a, [u8]>, bool);

thread_local! {
    /// The allocation [`last_of_each`] holds a file's pairs in, empty between calls.
    static PAIRS: Cell<Vec<Pair<'static>>> = const { Cell::new(Vec::new()) };
}

/// The most keys [`last_of_each`] compares without a table.
const FEW: usize = 64;

/// Writes what `read` finds in `text`, a repeated key where it stands last.
#[expect(
    clippy::iter_with_drain,
    reason = "the allocation goes back to the thread"
)]
fn last_of_each<'a>(
    text: &'a str,
    read: fn(&'a str, Each<'_, 'a>) -> Result<(), ParseError>,
    out: &mut dyn FieldSink<'a>,
) -> Result<(), ParseError> {
    let mut lease = Lease::take(&PAIRS);
    let mut pairs: Vec<Pair<'a>> = recycle(std::mem::take(&mut *lease));
    let done = read(text, &mut |key, bytes| pairs.push((key, bytes, true)));
    if done.is_ok() {
        mark_last(&mut pairs);
        let hint = Hint::Text;
        for (key, bytes, _) in pairs.drain(..).filter(|pair| pair.2) {
            out.field(&key_part(key), FieldValue { bytes, hint });
        }
    }
    *lease = recycle(pairs);
    done
}

/// Marks each pair whose key a later one has as not the last.
fn mark_last(pairs: &mut [Pair<'_>]) {
    if pairs.len() > FEW {
        let hasher = ahash::RandomState::new();
        let mut later = HashSet::with_capacity_and_hasher(pairs.len(), hasher);
        for (key, _, last) in pairs.iter_mut().rev() {
            *last = later.insert(&**key);
        }
        return;
    }
    for at in 1..pairs.len() {
        let (before, after) = pairs.split_at_mut(at);
        for (_, _, last) in before.iter_mut().filter(|pair| pair.0 == after[0].0) {
            *last = false;
        }
    }
}

/// Whether the section names `text` has each key written under come to no more than it allows.
/// configparser hashes a name for each key too, so this is settled before it reads.
fn names_fit(text: &str) -> bool {
    let budget = NameBudget::new(text.len());
    let (mut rest, mut longest) = (text.as_bytes(), 0);
    while let Some(at) = memchr(b'[', rest) {
        let line = &rest[at..];
        let len = memchr(b'\n', line).unwrap_or(line.len());
        (rest, longest) = (&line[len..], longest.max(len));
    }
    // Few documents could pass it with their longest name on every line.
    let lines = 1 + memchr_iter(b'\n', text.as_bytes()).count();
    let (mut most, mut names, mut section) = (budget, budget, 0);
    most.charge(longest.saturating_mul(lines))
        || text.lines().all(|line| {
            // As configparser reads a line, a comment ends it.
            let line = line.trim_start();
            match line.as_bytes().first() {
                Some(b'[') => {
                    let name = line.find([';', '#']).map_or(line, |at| &line[..at]);
                    section = name.trim_end().len();
                    true
                }
                None | Some(b';' | b'#') => true,
                Some(_) => names.charge(section),
            }
        })
}

fn ini(text: &str, out: &mut dyn FieldSink<'_>) -> Result<(), ParseError> {
    if !names_fit(text) {
        return Err(ParseError::Limit {
            what: "field names longer in total than the document allows",
        });
    }
    let mut reader = configparser::ini::Ini::new_cs();
    reader.set_default_section(NO_SECTION);
    let sections = reader
        .read(text.to_owned())
        .map_err(|_| ParseError::Malformed {
            offset: 0,
            reason: "an INI section header or key that doesn't parse",
        })?;
    for (section, pairs) in sections {
        let prefix = (section != NO_SECTION).then(|| key_part(Cow::Borrowed(&section)));
        if let Some(prefix) = &prefix {
            out.push_scope(prefix, Scope::First);
        }
        for (key, value) in pairs {
            if let Some(value) = value {
                let value = FieldValue::owned(value.into_bytes(), Hint::Text);
                out.field(&key_part(Cow::Borrowed(&key)), value);
            }
        }
        if prefix.is_some() {
            out.pop_scope();
        }
    }
    Ok(())
}

/// Java's white space between a key and its value.
const fn java_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\x0c')
}

/// A `.properties` logical line: its text, borrowed when it is one natural
/// line, and the byte offset it starts at.
fn logical_lines(text: &str) -> impl Iterator<Item = (Cow<'_, str>, usize)> {
    let mut rest = text;
    let mut at = 0_usize;
    std::iter::from_fn(move || {
        loop {
            if rest.is_empty() {
                return None;
            }
            let (line, next) = split_line(rest);
            let start = at;
            at += rest.len() - next.len();
            rest = next;
            let body = line.trim_start_matches(java_space);
            if body.is_empty() || body.starts_with(['#', '!']) {
                continue;
            }
            if !continues(body) {
                return Some((Cow::Borrowed(body), start));
            }
            let mut joined = body[..body.len() - 1].to_owned();
            while !rest.is_empty() {
                let (line, next) = split_line(rest);
                at += rest.len() - next.len();
                rest = next;
                let line = line.trim_start_matches(java_space);
                if continues(line) {
                    joined.push_str(&line[..line.len() - 1]);
                } else {
                    joined.push_str(line);
                    break;
                }
            }
            return Some((Cow::Owned(joined), start));
        }
    })
}

/// The first natural line of `text`, and what follows its line end.
fn split_line(text: &str) -> (&str, &str) {
    text.find(['\n', '\r']).map_or((text, ""), |end| {
        let next = if text[end..].starts_with("\r\n") {
            end + 2
        } else {
            end + 1
        };
        (&text[..end], &text[next..])
    })
}

/// Whether a line ends in an odd run of `\`, which joins the next line.
fn continues(line: &str) -> bool {
    line.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

fn properties<'a>(text: &'a str, each: Each<'_, 'a>) -> Result<(), ParseError> {
    for (line, at) in logical_lines(text) {
        let key_end = escaped_end(&line, |c| c == '=' || c == ':' || java_space(c));
        let after = line[key_end..].trim_start_matches(java_space);
        let value = after
            .strip_prefix(['=', ':'])
            .map_or(after, |v| v.trim_start_matches(java_space));
        let value_at = line.len() - value.len();
        let key = unescape_java(&line, 0..key_end, at)?;
        let value = unescape_java(&line, value_at..line.len(), at)?;
        each(key, value_bytes(value));
    }
    Ok(())
}

/// The end of the text before the first unescaped char `stop` accepts.
fn escaped_end(line: &str, stop: impl Fn(char) -> bool) -> usize {
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if stop(c) {
            return i;
        }
    }
    line.len()
}

/// `line[range]` with Java's escapes undone, borrowed from the input when
/// `line` is and holds none.
fn unescape_java<'a>(
    line: &Cow<'a, str>,
    range: std::ops::Range<usize>,
    at: usize,
) -> Result<Cow<'a, str>, ParseError> {
    let part = &line[range.clone()];
    if !part.contains('\\') {
        return Ok(match line {
            Cow::Borrowed(whole) => Cow::Borrowed(&whole[range]),
            Cow::Owned(_) => Cow::Owned(part.to_owned()),
        });
    }
    let bad = || ParseError::Malformed {
        offset: at,
        reason: "a `\\u` escape that isn't four hex digits",
    };
    let mut text = String::with_capacity(part.len());
    let mut chars = part.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => text.push('\t'),
            Some('n') => text.push('\n'),
            Some('r') => text.push('\r'),
            Some('f') => text.push('\x0c'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let unit = four_hex(&hex).ok_or_else(bad)?;
                if (0xd800..0xdc00).contains(&unit) && chars.as_str().starts_with("\\u") {
                    let low = chars.as_str().get(2..6).and_then(four_hex);
                    if let Some(low @ 0xdc00..0xe000) = low {
                        chars.nth(5);
                        let pair = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                        text.push(char::from_u32(pair).unwrap_or(char::REPLACEMENT_CHARACTER));
                        continue;
                    }
                }
                text.push(char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            Some(other) => text.push(other),
            None => {}
        }
    }
    Ok(Cow::Owned(text))
}

/// Four hex digits as a number.
fn four_hex(digits: &str) -> Option<u32> {
    let digits: &[u8; 4] = digits.as_bytes().try_into().ok()?;
    u32::try_from(hex::value(digits)?).ok()
}

fn value_bytes(value: Cow<'_, str>) -> Cow<'_, [u8]> {
    match value {
        Cow::Borrowed(v) => Cow::Borrowed(v.as_bytes()),
        Cow::Owned(v) => Cow::Owned(v.into_bytes()),
    }
}

/// Whether `key` is a `.env` key: letters, digits, `_` and `.`.
fn dotenv_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn dotenv<'a>(text: &'a str, each: Each<'_, 'a>) -> Result<(), ParseError> {
    let malformed = |offset, reason| ParseError::Malformed { offset, reason };
    let mut rest = text;
    while !rest.is_empty() {
        let at = text.len() - rest.len();
        let (line, next) = split_line(rest);
        let body = line.trim_start();
        if body.is_empty() || body.starts_with('#') {
            rest = next;
            continue;
        }
        let body = body
            .strip_prefix("export")
            .filter(|b| b.starts_with([' ', '\t']))
            .map_or(body, str::trim_start);
        let Some((key, value)) = body.split_once('=') else {
            return Err(malformed(at, "a `.env` line with no `=`"));
        };
        let key = key.trim_end();
        if !dotenv_key(key) {
            return Err(malformed(
                at,
                "a `.env` key of other than letters, digits, `_` and `.`",
            ));
        }
        // A comment follows a blank, which may be the one after the `=`.
        let comment = value
            .as_bytes()
            .windows(2)
            .position(|pair| matches!(pair, [b' ' | b'\t', b'#']));
        let bare = comment.map_or(value, |end| &value[..end]);
        let value = value.trim_start_matches([' ', '\t']);
        let value_at = text.len() - rest.len() + (line.len() - value.len());
        let (value, after) = if let Some(&quote @ (b'\'' | b'"')) = value.as_bytes().first() {
            quoted(text, value_at, quote)?
        } else {
            let bare = bare.trim_start_matches([' ', '\t']).trim_end();
            (Cow::Borrowed(bare.as_bytes()), next)
        };
        each(Cow::Borrowed(key), value);
        rest = after;
    }
    Ok(())
}

/// The quoted `.env` value that opens at `at`, and the text after its line.
fn quoted(text: &str, at: usize, quote: u8) -> Result<(Cow<'_, [u8]>, &str), ParseError> {
    let malformed = |reason| ParseError::Malformed { offset: at, reason };
    let open = &text[at + 1..];
    // A single-quoted value takes no escape.
    let (close, escaped) = if quote == b'"' {
        quote_end(open.as_bytes(), 0, quote, Some)
    } else {
        open.find(char::from(quote)).map(|close| (close, false))
    }
    .ok_or_else(|| malformed("a `.env` quote that isn't closed"))?;
    let inner = &open.as_bytes()[..close];
    let value = if escaped {
        let mut out = Vec::with_capacity(inner.len());
        undo_by(inner, dotenv_escape, &mut out);
        Cow::Owned(out)
    } else {
        Cow::Borrowed(inner)
    };
    let (tail, next) = split_line(&open[close + 1..]);
    let tail = tail.trim_start();
    if !(tail.is_empty() || tail.starts_with('#')) {
        return Err(malformed("text after a closing quote in a `.env` value"));
    }
    Ok((value, next))
}

/// The byte an escape in a double-quoted `.env` value stands for.
const fn dotenv_escape(b: u8) -> Option<u8> {
    match b {
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        b'\\' | b'"' | b'$' => Some(b),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    /// A field as written: name, text, and whether it was borrowed.
    type Row = (String, String, bool);

    fn read(dialect: IniSyntax, text: &str) -> Result<Vec<Row>, ParseError> {
        let mut out = Fields::new();
        out.push_prefix("outer.");
        Ini::new(dialect).parse(text.as_bytes(), &mut out)?;
        out.pop_prefix();
        out.field("after", FieldValue::borrowed(b"1", Hint::Int));
        let rows: Vec<Row> = out
            .iter()
            .enumerate()
            .map(|(i, (name, v))| {
                (
                    name.to_owned(),
                    String::from_utf8_lossy(&v.bytes).into_owned(),
                    out.lent_at(i),
                )
            })
            .collect();
        assert_eq!(
            rows.last().map(|r| r.0.as_str()),
            Some("after"),
            "prefixes popped"
        );
        Ok(rows[..rows.len() - 1].to_vec())
    }

    fn names(rows: &[Row]) -> Vec<(&str, &str)> {
        rows.iter()
            .map(|(n, v, _)| (n.as_str(), v.as_str()))
            .collect()
    }

    /// Each dialect's documents: the fields they write, or the error.
    #[test]
    fn documents_read_into_fields_or_fail_whole() {
        type Want = Result<&'static [(&'static str, &'static str)], &'static str>;
        let cases: &[(IniSyntax, &str, Want)] = &[
            (
                IniSyntax::Ini,
                "top = 1\n; note\n[server]\nHost = web01\nport: 8080\nflag\n\n[a.b]\n# c\nk=v=w\n",
                Ok(&[
                    ("outer.top", "1"),
                    ("outer.server.Host", "web01"),
                    ("outer.server.port", "8080"),
                    ("outer[\"a.b\"].k", "v=w"),
                ]),
            ),
            (IniSyntax::Ini, "[s]\nk = \n", Ok(&[("outer.s.k", "")])),
            (IniSyntax::Ini, "", Ok(&[])),
            (IniSyntax::Ini, "[s]\nk=1\nk=2\n", Ok(&[("outer.s.k", "2")])),
            (IniSyntax::Ini, "[open\nk=1\n", Err("section")),
            (IniSyntax::Ini, "[s]\n=1\n", Err("key")),
            (
                IniSyntax::Properties,
                "# c\n! c\nserver.port=8080\nname : web \\\n    01\nempty\nsp key\\ two  value\ntab\\tkey=\\u0041\\=b\nsmile=\\uD83D\\uDE00\\uD83D\n  \n",
                Ok(&[
                    ("outer[\"server.port\"]", "8080"),
                    ("outer.name", "web 01"),
                    ("outer.empty", ""),
                    ("outer.sp", "key two  value"),
                    ("outer.tab\tkey", "A=b"),
                    ("outer.smile", "\u{1F600}\u{FFFD}"),
                ]),
            ),
            (
                IniSyntax::Properties,
                "a=1\\\\\nb=2\r\nc=\\\r\n  3\\\n",
                Ok(&[("outer.a", "1\\"), ("outer.b", "2"), ("outer.c", "3")]),
            ),
            (IniSyntax::Properties, "a=\\u00zz\n", Err("\\u")),
            (IniSyntax::Properties, "a=\\u12\n", Err("\\u")),
            (IniSyntax::Properties, "k=\\u+041\n", Err("\\u")),
            (IniSyntax::Properties, "k=\\uD83D\\u+E00\n", Err("\\u")),
            (
                IniSyntax::Dotenv,
                "KEY=foo\t# comment # more\n",
                Ok(&[("outer.KEY", "foo")]),
            ),
            (
                IniSyntax::Properties,
                "mode=old\nport=1\nm\\u006fde=new\n",
                Ok(&[("outer.port", "1"), ("outer.mode", "new")]),
            ),
            (
                IniSyntax::Dotenv,
                "A=1\nB=2\nA=\"3\"\n",
                Ok(&[("outer.B", "2"), ("outer.A", "3")]),
            ),
            (
                IniSyntax::Dotenv,
                "A= # note\nB=\t# note\nC=#literal\nD= #\nE= x\n",
                Ok(&[
                    ("outer.A", ""),
                    ("outer.B", ""),
                    ("outer.C", "#literal"),
                    ("outer.D", ""),
                    ("outer.E", "x"),
                ]),
            ),
            (
                IniSyntax::Dotenv,
                "# c\nexport HOST=web01\nPORT = 8080 # comment\nQ='$HOME \\n'\nD=\"a\\nb \\$X \\q\"\nM=\"one\ntwo\" # c\nE=\nexporter=1\nA.B=x#y\n",
                Ok(&[
                    ("outer.HOST", "web01"),
                    ("outer.PORT", "8080"),
                    ("outer.Q", "$HOME \\n"),
                    ("outer.D", "a\nb $X \\q"),
                    ("outer.M", "one\ntwo"),
                    ("outer.E", ""),
                    ("outer.exporter", "1"),
                    ("outer[\"A.B\"]", "x#y"),
                ]),
            ),
            (IniSyntax::Dotenv, "NOEQUALS\n", Err("no `=`")),
            (IniSyntax::Dotenv, "BAD KEY=1\n", Err("key")),
            (IniSyntax::Dotenv, "Q='open\n", Err("closed")),
            (
                IniSyntax::Dotenv,
                "Q=\"a\" b\n",
                Err("after a closing quote"),
            ),
        ];
        for &(dialect, text, want) in cases {
            let got = read(dialect, text);
            match (got, want) {
                (Ok(rows), Ok(want)) => assert_eq!(names(&rows), want, "{dialect:?} {text:?}"),
                (Err(ParseError::Malformed { reason, offset }), Err(want)) => {
                    assert!(reason.contains(want), "{dialect:?} {text:?}: {reason}");
                    assert!(offset <= text.len());
                }
                (got, want) => panic!("{dialect:?} {text:?}: {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn a_failed_document_writes_nothing_and_bad_bytes_fail() {
        for (dialect, text) in [
            (IniSyntax::Dotenv, &b"A=1\nB\n"[..]),
            (IniSyntax::Properties, b"a=1\nb=\\u12"),
            (IniSyntax::Ini, b"\xff=1"),
            (IniSyntax::Dotenv, b"A=\xc3"),
        ] {
            let mut out = Fields::new();
            let got = Ini::new(dialect).parse(text, &mut out);
            assert!(
                matches!(got, Err(ParseError::Malformed { .. })),
                "{dialect:?}"
            );
            assert!(out.is_empty(), "{dialect:?}");
        }
    }

    /// Each key is written under its section's name, so a long name over many keys is refused
    /// before configparser reads it.
    #[test]
    fn a_long_section_name_over_many_keys_is_a_limit() {
        let keys = "k=v\n".repeat(8192);
        for (section, keyed, reads) in [
            (100, "", true),
            (32_768, "", false),
            // A long name with no key of its own.
            (32_768, "[s]\n", true),
        ] {
            let text = format!("[{}]\n{keyed}{keys}", "s".repeat(section));
            let mut out = Fields::new();
            let got = Ini::new(IniSyntax::Ini).parse(text.as_bytes(), &mut out);
            let limit = matches!(got, Err(ParseError::Limit { .. }));
            assert_eq!((got.is_ok(), limit), (reads, !reads), "{section}: {got:?}");
            assert_eq!(out.len(), usize::from(reads), "{section}");
        }
        // A value in brackets is no section, and a long name counts only up to the next section.
        let value = format!("[s]\nlong=[{}]\n{keys}", "v".repeat(32_768));
        assert!(
            names_fit(&value) && names_fit(&format!("  [{}]\n[s]\n{keys}", "s".repeat(32_768)))
        );
        assert!(!names_fit(&format!("  [{}]\n{keys}", "s".repeat(32_768))));
        // A comment is no part of a name, after a section or on a line of its own.
        for (text, fields) in [
            (
                format!("[app] ;{}\n{}", "=".repeat(193), "k=v\n".repeat(6000)),
                1,
            ),
            (
                format!("[app] #{}\n{}", "=".repeat(193), "k=v\n".repeat(6000)),
                1,
            ),
            (
                format!("[{}]\n{}", "s".repeat(200), "; note\n".repeat(10_000)),
                0,
            ),
        ] {
            let mut out = Fields::new();
            let got = Ini::new(IniSyntax::Ini).parse(text.as_bytes(), &mut out);
            assert!(got.is_ok(), "{got:?}");
            assert_eq!(out.len(), fields);
        }
    }

    /// Past the keys that are compared as they come, the last still wins.
    #[test]
    fn a_long_file_takes_the_last_of_a_repeated_key() {
        for keys in [FEW - 1, FEW, FEW + 1, 1000] {
            let mut want: Vec<(String, String)> = (0..keys)
                .map(|n| (format!("outer.K{n}"), n.to_string()))
                .collect();
            let text = |rows: &[(String, String)]| -> String {
                let line =
                    |(k, v): &(String, String)| [&k["outer.".len()..], "=", v, "\n"].concat();
                rows.iter().map(line).collect()
            };
            let (once, again) = (text(&want), text(&want) + "K0=last\n");
            for (text, repeats) in [(once, false), (again, true)] {
                if repeats {
                    want.remove(0);
                    want.push(("outer.K0".into(), "last".into()));
                }
                let rows = read(IniSyntax::Dotenv, &text).unwrap();
                let got: Vec<_> = rows.into_iter().map(|r| (r.0, r.1)).collect();
                assert_eq!(got, want, "{keys} {repeats}");
            }
        }
    }

    #[test]
    fn plain_values_are_borrowed_and_escaped_ones_owned() {
        let rows = read(IniSyntax::Properties, "a=plain\nb=x\\ty\n").unwrap();
        assert_eq!(rows.iter().map(|r| r.2).collect::<Vec<_>>(), [true, false]);
        let rows = read(IniSyntax::Dotenv, "A=plain\nB='q'\nC=\"x\\ny\"\n").unwrap();
        assert_eq!(
            rows.iter().map(|r| r.2).collect::<Vec<_>>(),
            [true, true, false]
        );
    }

    #[test]
    fn each_dialect_has_its_own_name() {
        let parsers = [IniSyntax::Ini, IniSyntax::Properties, IniSyntax::Dotenv].map(Ini::new);
        let got: Vec<&str> = parsers.iter().map(Parser::name).collect();
        assert_eq!(got, ["ini", "properties", "dotenv"]);
        for (name, p) in got.iter().zip(&parsers) {
            assert!(crate::sub::parser::parse::valid_parser_name(name));
            assert_eq!(Ini::new(p.dialect()).name(), *name);
        }
    }
}
