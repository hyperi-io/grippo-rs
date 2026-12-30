// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/replace.rs
// Purpose:   Read JavaScript, Python and sed replacement templates into parts
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A replacement template read the way JavaScript's `String.replace`,
//! Python's `re.sub` and GNU sed's `s` read it, as a list of text and the
//! match's pieces the matcher writes out for each match.

use std::mem;
use std::ops::Range;

use regex_automata::util::interpolate;

use super::Match;
use super::dialect::{digit_run, java_group, number};
use super::ops::ReplaceError;

/// A replacement read once against one matcher's groups.
#[derive(Debug, Clone)]
pub struct Replacement {
    parts: Box<[Part]>,
    /// Whether it names a group past group 0.
    pub(super) groups: bool,
}

/// One piece of a replacement.
#[derive(Debug, Clone)]
enum Part {
    /// UTF-8 text, which a replace over a `str` writes unchecked.
    Str(Box<str>),
    /// Text that isn't UTF-8.
    Bytes(Box<[u8]>),
    /// A capture group, `0` for the whole match.
    Group(usize),
    /// The haystack before the match.
    Before,
    /// The haystack after the match.
    After,
}

impl Part {
    /// Where the piece is in a haystack of `len` bytes, `None` for text and for a group that took
    /// no part.
    fn span(&self, len: usize, group: &impl Fn(usize) -> Option<Match>) -> Option<Range<usize>> {
        Some(match self {
            Self::Str(_) | Self::Bytes(_) => return None,
            Self::Group(index) => group(*index).map(|m| m.start..m.end)?,
            Self::Before => 0..group(0)?.start,
            Self::After => group(0)?.end..len,
        })
    }
}

impl Replacement {
    /// Append the replacement for the match `group` gives the groups of. A group `hay` doesn't
    /// reach writes nothing.
    pub(super) fn write(
        &self,
        hay: &[u8],
        group: impl Fn(usize) -> Option<Match>,
        dst: &mut Vec<u8>,
    ) {
        for part in &self.parts {
            dst.extend_from_slice(match part {
                Part::Str(text) => text.as_bytes(),
                Part::Bytes(text) => text,
                _ => {
                    let at = part.span(hay.len(), &group);
                    at.and_then(|at| hay.get(at)).unwrap_or_default()
                }
            });
        }
    }

    /// [`Self::write`] into a `String`. `false` when a text isn't UTF-8 or a group's span splits a
    /// character of `hay`.
    pub(super) fn write_str(
        &self,
        hay: &str,
        group: impl Fn(usize) -> Option<Match>,
        dst: &mut String,
    ) -> bool {
        self.parts.iter().all(|part| {
            let text = match part {
                Part::Str(text) => Some(&**text),
                Part::Bytes(_) => None,
                _ => part
                    .span(hay.len(), &group)
                    .map_or(Some(""), |at| hay.get(at)),
            };
            text.map(|text| dst.push_str(text)).is_some()
        })
    }
}

/// The parts of a template read so far, with adjacent text joined.
#[derive(Default)]
struct Parts {
    done: Vec<Part>,
    text: Vec<u8>,
}

impl Parts {
    fn text(&mut self, bytes: &[u8]) {
        // Most templates are one text, which is then as long as its room.
        if self.text.is_empty() {
            self.text.reserve_exact(bytes.len());
        }
        self.text.extend_from_slice(bytes);
    }

    /// The character `digits` name in octal, `0o377` at most, or that one byte.
    fn octal(&mut self, digits: &[u8], bytes: bool) {
        let value = low_byte(digits, 8);
        if bytes {
            self.text(&[value]);
        } else {
            self.text(char::from(value).encode_utf8(&mut [0; 4]).as_bytes());
        }
    }

    fn push(&mut self, part: Part) {
        self.end_text();
        self.done.push(part);
    }

    fn end_text(&mut self) {
        if self.text.is_empty() {
            return;
        }
        self.done
            .push(match String::from_utf8(mem::take(&mut self.text)) {
                Ok(text) => Part::Str(text.into()),
                Err(error) => Part::Bytes(error.into_bytes().into()),
            });
    }

    fn finish(mut self) -> Replacement {
        self.done.reserve_exact(usize::from(!self.text.is_empty()));
        self.end_text();
        Replacement {
            groups: self.done.iter().any(|p| matches!(p, Part::Group(1..))),
            parts: self.done.into(),
        }
    }
}

/// What a replacement template refers to in the matcher it's read for.
pub(super) struct Groups<'g> {
    /// How many groups the pattern has, counting group 0.
    pub(super) len: usize,
    /// The index of the group a name stands for.
    pub(super) index_of: &'g dyn Fn(&str) -> Option<usize>,
    /// Whether the pattern has any named group.
    pub(super) named: bool,
}

/// `text` up to the first of `marks`.
fn plain<'t>(text: &'t [u8], marks: &[u8]) -> &'t [u8] {
    let end = text.iter().position(|b| marks.contains(b));
    &text[..end.unwrap_or(text.len())]
}

/// `text` written as it is.
pub(super) fn literal(text: &[u8]) -> Replacement {
    let mut out = Parts::default();
    out.text(text);
    out.finish()
}

/// A replacement in the regex crate's syntax, which never fails.
pub(super) fn rust(text: &[u8], groups: &Groups<'_>) -> Replacement {
    let (mut out, mut tail) = (Parts::default(), Vec::new());
    let group = |index: usize, text: &mut Vec<u8>| {
        out.text(text);
        text.clear();
        out.push(Part::Group(index));
    };
    interpolate::bytes(text, group, groups.index_of, &mut tail);
    out.text(&tail);
    out.finish()
}

/// A Java `Matcher.replaceAll` replacement. `thrown` takes the error at each place Java throws:
/// where it gives `Ok` the `$` or `\` there is text, and a group the pattern lacks writes nothing.
///
/// # Errors
///
/// What `thrown` gives.
pub(super) fn java(
    text: &[u8],
    groups: &Groups<'_>,
    thrown: impl Fn(ReplaceError) -> Result<(), ReplaceError>,
) -> Result<Replacement, ReplaceError> {
    let mut out = Parts::default();
    let mut i = 0;
    while i < text.len() {
        let run = plain(&text[i..], br"\$");
        out.text(run);
        i += run.len();
        let offset = i;
        let after = text.get(i + 1);
        i += match text.get(i) {
            None => 0,
            Some(b'\\') => {
                if after.is_none() {
                    thrown(ReplaceError::TrailingBackslash { offset })?;
                }
                out.text(&[*after.unwrap_or(&b'\\')]);
                2
            }
            Some(_) => match after {
                Some(b'0'..=b'9') => {
                    let digits = digit_run(&text[i + 1..], 10, usize::MAX);
                    let (number, taken) = java_group(digits, groups.len);
                    if number >= groups.len {
                        thrown(ReplaceError::NoGroup { number, offset })?;
                    }
                    out.push(Part::Group(number));
                    1 + taken
                }
                Some(b'{') => java_named(text, i, groups, &thrown, &mut out)?,
                _ => {
                    thrown(match after {
                        None => ReplaceError::MissingGroup { offset },
                        Some(_) => ReplaceError::IllegalReference { offset },
                    })?;
                    out.text(b"$");
                    1
                }
            },
        };
    }
    Ok(out.finish())
}

/// `${name}` at `offset`. Returns how many bytes it took.
fn java_named(
    text: &[u8],
    offset: usize,
    groups: &Groups<'_>,
    thrown: &impl Fn(ReplaceError) -> Result<(), ReplaceError>,
    out: &mut Parts,
) -> Result<usize, ReplaceError> {
    let rest = &text[offset + 2..];
    let held = |b: &&u8| b.is_ascii_alphanumeric() || **b == b'_';
    let name = &rest[..rest.iter().take_while(held).count()];
    let closed = rest.get(name.len()) == Some(&b'}') && !name.is_empty();
    // Java's own names start with a letter and hold no `_`.
    if !closed || !name[0].is_ascii_alphabetic() || name.contains(&b'_') {
        thrown(ReplaceError::BadName { offset })?;
    }
    if !closed {
        out.text(b"$");
        return Ok(1);
    }
    let width = name.len() + 3;
    let name = String::from_utf8_lossy(name);
    match name.parse().ok().or_else(|| (groups.index_of)(&name)) {
        Some(index) => out.push(Part::Group(index)),
        None => thrown(ReplaceError::NoGroupNamed {
            name: name.into_owned(),
            offset,
        })?,
    }
    Ok(width)
}

/// A JavaScript `String.prototype.replace` template, which never fails: text
/// that isn't a reference is written as it is.
pub(super) fn javascript(text: &[u8], groups: &Groups<'_>) -> Replacement {
    let captures = groups.len - 1;
    // Looked for once, as a `$<` with none after it is text.
    let close = || text.iter().rposition(|&b| b == b'>');
    let last_close = groups.named.then(close).flatten();
    let mut out = Parts::default();
    let mut i = 0;
    while i < text.len() {
        let run = plain(&text[i..], b"$");
        if !run.is_empty() {
            out.text(run);
            i += run.len();
            continue;
        }
        i += match text.get(i + 1) {
            Some(b'$') => {
                out.text(b"$");
                2
            }
            Some(b'&') => {
                out.push(Part::Group(0));
                2
            }
            Some(b'`') => {
                out.push(Part::Before);
                2
            }
            Some(b'\'') => {
                out.push(Part::After);
                2
            }
            Some(d) if d.is_ascii_digit() => digits(text, i, captures, &mut out),
            Some(b'<') if last_close > Some(i) => named(&text[i + 2..], groups, &mut out),
            _ => {
                out.text(b"$");
                1
            }
        };
    }
    out.finish()
}

/// `$n` or `$nn` at `at`: two digits when they name a group, else one.
/// Returns how many bytes it took.
fn digits(text: &[u8], at: usize, captures: usize, out: &mut Parts) -> usize {
    let one = usize::from(text[at + 1] - b'0');
    let two = text
        .get(at + 2)
        .filter(|d| d.is_ascii_digit())
        .map(|d| one * 10 + usize::from(d - b'0'));
    match (two, one) {
        (Some(n), _) if (1..=captures).contains(&n) => {
            out.push(Part::Group(n));
            3
        }
        (_, n) if (1..=captures).contains(&n) => {
            out.push(Part::Group(n));
            2
        }
        (Some(_), _) => {
            out.text(&text[at..at + 3]);
            3
        }
        _ => {
            out.text(&text[at..at + 2]);
            2
        }
    }
}

/// The `name>` of a `$<name>`, which starts `text`: the group's text, or nothing for a name no
/// group has. Returns how many bytes the whole took.
fn named(text: &[u8], groups: &Groups<'_>, out: &mut Parts) -> usize {
    let name = plain(text, b">");
    if let Some(index) = (groups.index_of)(&String::from_utf8_lossy(name)) {
        out.push(Part::Group(index));
    }
    name.len() + 3
}

/// A Python `re.sub` template, as `re._parser.parse_template` reads it. An octal
/// escape is a character, or one byte when `bytes`.
///
/// # Errors
///
/// The [`ReplaceError`] for the first place `re` raises.
pub(super) fn python(
    text: &[u8],
    groups: &Groups<'_>,
    bytes: bool,
) -> Result<Replacement, ReplaceError> {
    let mut out = Parts::default();
    let mut i = 0;
    while i < text.len() {
        let run = plain(&text[i..], br"\");
        if !run.is_empty() {
            out.text(run);
            i += run.len();
            continue;
        }
        let Some(&c) = text.get(i + 1) else {
            return Err(ReplaceError::TrailingBackslash { offset: i });
        };
        i += match c {
            b'g' => python_named(text, i, groups, &mut out)?,
            b'0' => {
                let digits = digit_run(&text[i + 2..], 8, 2);
                out.octal(digits, bytes);
                2 + digits.len()
            }
            b'1'..=b'9' => python_digits(text, i, groups, bytes, &mut out)?,
            b'\\' => {
                out.text(b"\\");
                2
            }
            _ => match control(c) {
                Some(byte) => {
                    out.text(&[byte]);
                    2
                }
                None if c.is_ascii_alphabetic() => {
                    return Err(ReplaceError::BadEscape { offset: i });
                }
                None => {
                    out.text(b"\\");
                    1
                }
            },
        };
    }
    Ok(out.finish())
}

/// The control character `c` names after a `\`.
const fn control(c: u8) -> Option<u8> {
    Some(match c {
        b'a' => 7,
        b'b' => 8,
        b't' => b'\t',
        b'n' => b'\n',
        b'v' => 11,
        b'f' => 12,
        b'r' => b'\r',
        _ => return None,
    })
}

/// The low byte of the number `digits` spell in `radix`.
fn low_byte(digits: &[u8], radix: u32) -> u8 {
    number(digits, radix).unwrap_or(0).to_le_bytes()[0]
}

/// `\1` to `\99`, or `\ddd` as an octal character, at `at`.
fn python_digits(
    text: &[u8],
    at: usize,
    groups: &Groups<'_>,
    bytes: bool,
    out: &mut Parts,
) -> Result<usize, ReplaceError> {
    let first = text[at + 1];
    let second = text.get(at + 2).filter(|d| d.is_ascii_digit()).copied();
    let Some(second) = second else {
        return numbered(usize::from(first - b'0'), at, 2, groups, out);
    };
    let octal = digit_run(&text[at + 1..], 8, 3);
    if octal.len() == 3 {
        if first > b'3' {
            return Err(ReplaceError::BadEscape { offset: at });
        }
        out.octal(octal, bytes);
        return Ok(4);
    }
    let number = usize::from(first - b'0') * 10 + usize::from(second - b'0');
    numbered(number, at, 3, groups, out)
}

/// Write group `number`, read from `width` bytes at `at`, or fail for a group
/// the pattern lacks.
fn numbered(
    number: usize,
    at: usize,
    width: usize,
    groups: &Groups<'_>,
    out: &mut Parts,
) -> Result<usize, ReplaceError> {
    if number >= groups.len {
        return Err(ReplaceError::GroupRef { number, offset: at });
    }
    out.push(Part::Group(number));
    Ok(width)
}

/// `\g<name>` or `\g<number>` at `at`.
fn python_named(
    text: &[u8],
    at: usize,
    groups: &Groups<'_>,
    out: &mut Parts,
) -> Result<usize, ReplaceError> {
    if text.get(at + 2) != Some(&b'<') {
        return Err(ReplaceError::BadReference { offset: at });
    }
    let rest = &text[at + 3..];
    let name = plain(rest, b">");
    if name.is_empty() || name.len() == rest.len() {
        return Err(ReplaceError::BadReference { offset: at });
    }
    let width = name.len() + 4;
    if name.iter().all(u8::is_ascii_digit) {
        let number = std::str::from_utf8(name).map_or(Ok(usize::MAX), str::parse);
        let number = number.unwrap_or(usize::MAX);
        return numbered(number, at, width, groups, out);
    }
    let valid = |name: &&str| {
        name.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !name.starts_with(|c: char| c.is_ascii_digit())
    };
    let Some(name) = std::str::from_utf8(name).ok().filter(valid) else {
        return Err(ReplaceError::BadReference { offset: at });
    };
    if let Some(index) = (groups.index_of)(name) {
        out.push(Part::Group(index));
        return Ok(width);
    }
    Err(ReplaceError::UnknownName {
        name: name.to_owned(),
        offset: at,
    })
}

/// A GNU sed `s` replacement, as `sed -E` reads it. The case conversions
/// `\L \U \l \u \E` aren't read.
///
/// # Errors
///
/// The [`ReplaceError`] for the first place sed fails, or for a case
/// conversion.
pub(super) fn sed(text: &[u8], groups: &Groups<'_>) -> Result<Replacement, ReplaceError> {
    let mut out = Parts::default();
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'&' => {
                out.push(Part::Group(0));
                i += 1;
            }
            b'\n' => return Err(ReplaceError::BadEscape { offset: i }),
            b'\\' => i += sed_escape(text, i, groups, &mut out)?,
            _ => {
                let run = plain(&text[i..], b"&\\\n");
                out.text(run);
                i += run.len();
            }
        }
    }
    Ok(out.finish())
}

/// The escape at `at`, written to `out`. Returns how many bytes it took.
fn sed_escape(
    text: &[u8],
    at: usize,
    groups: &Groups<'_>,
    out: &mut Parts,
) -> Result<usize, ReplaceError> {
    let Some(&c) = text.get(at + 1) else {
        return Err(ReplaceError::TrailingBackslash { offset: at });
    };
    match c {
        b'0'..=b'9' => numbered(usize::from(c - b'0'), at, 2, groups, out),
        b'L' | b'U' | b'l' | b'u' | b'E' => Err(ReplaceError::BadEscape { offset: at }),
        b'c' => match text.get(at + 2) {
            Some(b'\\') if text.get(at + 3) == Some(&b'\\') => {
                out.text(&[0x1C]);
                Ok(4)
            }
            Some(&x) if x != b'\\' && x.is_ascii_graphic() => {
                out.text(&[x.to_ascii_uppercase() ^ 0x40]);
                Ok(3)
            }
            _ => Err(ReplaceError::BadEscape { offset: at }),
        },
        b'd' | b'o' | b'x' => {
            let (radix, most) = match c {
                b'd' => (10, 3),
                b'o' => (8, 3),
                _ => (16, 2),
            };
            let run = digit_run(&text[at + 2..], radix, most);
            if run.is_empty() {
                out.text(&[c]);
            } else {
                out.text(&[low_byte(run, radix)]);
            }
            Ok(2 + run.len())
        }
        // sed has no `\b`.
        _ => {
            out.text(&[control(c).filter(|_| c != b'b').unwrap_or(c)]);
            Ok(2)
        }
    }
}
