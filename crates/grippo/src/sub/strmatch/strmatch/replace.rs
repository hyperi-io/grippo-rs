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

use super::ops::ReplaceError;

/// One piece of a replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Part {
    /// Text written as it is.
    Text(Vec<u8>),
    /// A capture group, `0` for the whole match.
    Group(usize),
    /// The haystack before the match.
    Before,
    /// The haystack after the match.
    After,
}

/// The parts of a template, with adjacent text joined.
#[derive(Default)]
struct Parts(Vec<Part>);

impl Parts {
    fn text(&mut self, bytes: &[u8]) {
        if let Some(Part::Text(last)) = self.0.last_mut() {
            last.extend_from_slice(bytes);
        } else {
            self.0.push(Part::Text(bytes.to_vec()));
        }
    }

    fn char(&mut self, c: char) {
        let mut buf = [0; 4];
        self.text(c.encode_utf8(&mut buf).as_bytes());
    }

    fn push(&mut self, part: Part) {
        self.0.push(part);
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

/// A JavaScript `String.prototype.replace` template, which never fails: text
/// that isn't a reference is written as it is.
pub(super) fn javascript(text: &[u8], groups: &Groups<'_>) -> Vec<Part> {
    let captures = groups.len - 1;
    let mut out = Parts::default();
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'$' {
            let end = text[i..]
                .iter()
                .position(|b| *b == b'$')
                .map_or(text.len(), |n| i + n);
            out.text(&text[i..end]);
            i = end;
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
            Some(b'<') if groups.named => named(text, i, groups, &mut out),
            _ => {
                out.text(b"$");
                1
            }
        };
    }
    out.0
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

/// `$<name>` at `at`, for a pattern with named groups: the group's text, or
/// nothing for a name no group has. Without a closing `>` it's text.
fn named(text: &[u8], at: usize, groups: &Groups<'_>, out: &mut Parts) -> usize {
    let Some(close) = text[at + 2..].iter().position(|b| *b == b'>') else {
        out.text(b"$<");
        return 2;
    };
    let name = String::from_utf8_lossy(&text[at + 2..at + 2 + close]);
    if let Some(index) = (groups.index_of)(&name) {
        out.push(Part::Group(index));
    }
    close + 3
}

/// A Python `re.sub` template, as `re._parser.parse_template` reads it.
///
/// # Errors
///
/// The [`ReplaceError`] for the first place `re` raises.
pub(super) fn python(text: &[u8], groups: &Groups<'_>) -> Result<Vec<Part>, ReplaceError> {
    let mut out = Parts::default();
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'\\' {
            let end = text[i..]
                .iter()
                .position(|b| *b == b'\\')
                .map_or(text.len(), |n| i + n);
            out.text(&text[i..end]);
            i = end;
            continue;
        }
        let Some(&c) = text.get(i + 1) else {
            return Err(ReplaceError::TrailingBackslash { offset: i });
        };
        i += match c {
            b'g' => python_named(text, i, groups, &mut out)?,
            b'0' => {
                let digits = octal_run(&text[i + 2..], 2);
                let value = digits
                    .iter()
                    .fold(0_u32, |v, d| v * 8 + u32::from(d - b'0'));
                out.char(char::from_u32(value & 0xFF).unwrap_or_default());
                2 + digits.len()
            }
            b'1'..=b'9' => python_digits(text, i, groups, &mut out)?,
            b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' | b'\\' => {
                let byte = match c {
                    b'a' => 7,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 11,
                    _ => b'\\',
                };
                out.text(&[byte]);
                2
            }
            _ if c.is_ascii_alphabetic() => return Err(ReplaceError::BadEscape { offset: i }),
            _ => {
                out.text(b"\\");
                1
            }
        };
    }
    Ok(out.0)
}

/// The leading octal digits of `text`, at most `most`.
fn octal_run(text: &[u8], most: usize) -> &[u8] {
    let n = text
        .iter()
        .take(most)
        .take_while(|d| (b'0'..=b'7').contains(*d))
        .count();
    &text[..n]
}

/// `\1` to `\99`, or `\ddd` as an octal character, at `at`.
fn python_digits(
    text: &[u8],
    at: usize,
    groups: &Groups<'_>,
    out: &mut Parts,
) -> Result<usize, ReplaceError> {
    let first = text[at + 1];
    let second = text.get(at + 2).filter(|d| d.is_ascii_digit()).copied();
    let Some(second) = second else {
        return python_group(usize::from(first - b'0'), at, 2, groups, out);
    };
    let third = text
        .get(at + 3)
        .filter(|d| (b'0'..=b'7').contains(*d))
        .copied();
    if let Some(third) = third
        && (b'0'..=b'7').contains(&first)
        && (b'0'..=b'7').contains(&second)
    {
        let value = [first, second, third]
            .iter()
            .fold(0_u32, |v, d| v * 8 + u32::from(d - b'0'));
        if value > 0o377 {
            return Err(ReplaceError::BadEscape { offset: at });
        }
        out.char(char::from_u32(value).unwrap_or_default());
        return Ok(4);
    }
    let number = usize::from(first - b'0') * 10 + usize::from(second - b'0');
    python_group(number, at, 3, groups, out)
}

/// Write group `number`, read from `width` bytes at `at`, or fail as `re`
/// does for a group the pattern lacks.
fn python_group(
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
    let close = rest
        .iter()
        .position(|b| *b == b'>')
        .ok_or(ReplaceError::BadReference { offset: at })?;
    let name = &rest[..close];
    let width = 3 + close + 1;
    if name.is_empty() {
        return Err(ReplaceError::BadReference { offset: at });
    }
    if name.iter().all(u8::is_ascii_digit) {
        let number: usize = std::str::from_utf8(name)
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(usize::MAX);
        return python_group(number, at, width, groups, out);
    }
    let name = String::from_utf8_lossy(name);
    let valid = name.chars().all(|c| c.is_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if !valid {
        return Err(ReplaceError::BadReference { offset: at });
    }
    if let Some(index) = (groups.index_of)(&name) {
        out.push(Part::Group(index));
        return Ok(width);
    }
    Err(ReplaceError::UnknownName {
        name: name.into_owned(),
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
pub(super) fn sed(text: &[u8], groups: &Groups<'_>) -> Result<Vec<Part>, ReplaceError> {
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
                let end = text[i..]
                    .iter()
                    .position(|b| matches!(b, b'&' | b'\\' | b'\n'))
                    .map_or(text.len(), |n| i + n);
                out.text(&text[i..end]);
                i = end;
            }
        }
    }
    Ok(out.0)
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
    let digits = |from: usize, most: usize, radix: u32| -> &[u8] {
        let n = text[from..]
            .iter()
            .take(most)
            .take_while(|d| char::from(**d).is_digit(radix))
            .count();
        &text[from..from + n]
    };
    let value = |run: &[u8], radix: u32| -> u8 {
        let v = run.iter().fold(0_u32, |v, d| {
            v * radix + char::from(*d).to_digit(radix).unwrap_or(0)
        });
        u8::try_from(v & 0xFF).unwrap_or(0)
    };
    match c {
        b'0'..=b'9' => {
            let number = usize::from(c - b'0');
            if number >= groups.len {
                return Err(ReplaceError::GroupRef { number, offset: at });
            }
            out.push(Part::Group(number));
            Ok(2)
        }
        b'n' | b't' | b'a' | b'f' | b'v' | b'r' => {
            let byte = match c {
                b'n' => b'\n',
                b't' => b'\t',
                b'a' => 7,
                b'f' => 12,
                b'v' => 11,
                _ => b'\r',
            };
            out.text(&[byte]);
            Ok(2)
        }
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
            let run = digits(at + 2, most, radix);
            if run.is_empty() {
                out.text(&[c]);
            } else {
                out.text(&[value(run, radix)]);
            }
            Ok(2 + run.len())
        }
        _ => {
            out.text(&[c]);
            Ok(2)
        }
    }
}
