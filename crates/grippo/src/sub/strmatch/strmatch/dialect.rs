// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/dialect.rs
// Purpose:   Pattern and replacement readings other regex dialects expect
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Rewrites applied once at build time so matching pays nothing: ASCII-only
//! `\d \w \s`, ASCII-only case folding of a parsed pattern, Java's `$` and
//! `.`, and the Java reading of a replacement translated to the regex crate's
//! syntax.

use std::borrow::Cow;
use std::fmt::Write as _;

use super::ops::ReplaceError;
use regex_syntax::ast::{
    self, AssertionKind, Ast, ClassAsciiKind, ClassBracketed, ClassSet, ClassSetItem,
    ClassSetRange, ClassSetUnion, ClassUnicodeKind, Group, GroupKind, LiteralKind, Span,
};
use regex_syntax::hir::translate::TranslatorBuilder;
use regex_syntax::hir::{
    Capture, Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, Hir, HirKind,
    Look, Repetition,
};

/// Why [`ascii_classes`] refused a pattern.
pub(super) const VERBOSE_REFUSED: &str =
    "verbose mode (the x flag) is not supported with ascii_classes; drop the flag and its comments";

/// Why [`java_line_ends`] refused a multi-line `$`.
pub(super) const MULTILINE_END_REFUSED: &str = "a multi-line `$` can't be read as Java's, which also \
     holds before \\r, U+0085, U+2028 and U+2029: drop the m flag, or build without java_line_end";

/// Why [`java_line_ends`] refused a `$` with more pattern after it.
pub(super) const NOT_LAST_END_REFUSED: &str = "a `$` followed by more pattern that can match \
     text or test a position can't be read at linear cost: end its branch with the \
     `$`, or turn on backtracking (the backtracking feature)";

/// Why [`java_line_ends_text`] refused a verbose pattern.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
pub(super) const VERBOSE_END_REFUSED: &str = "verbose mode (the x flag) is not supported with \
     java_line_end on the backtracking tier: drop the flag and its comments";

/// Why [`java_dots_text`] refused a verbose pattern.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
pub(super) const VERBOSE_DOT_REFUSED: &str = "verbose mode (the x flag) is not supported with \
     java_dot on the backtracking tier: drop the flag and its comments";

/// Java's `$` as a lookahead, for the backtracking tier.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
const JAVA_END_LOOKAHEAD: &str = r"(?:\z|(?=(?:\r\n|(?<!\r)\n|[\r\x{85}\x{2028}\x{2029}])\z))";

/// `$` before a final `\n` as a lookahead, for the backtracking tier.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
const LF_END_LOOKAHEAD: &str = r"(?:\z|(?=\n\z))";

/// An ASCII `\b` as lookaround, for the backtracking tier.
pub(super) const WORD_BOUNDARY_LOOKAROUND: &str = r"(?:(?<=(?-i:[0-9A-Za-z_]))(?!(?-i:[0-9A-Za-z_]))|(?<!(?-i:[0-9A-Za-z_]))(?=(?-i:[0-9A-Za-z_])))";

/// An ASCII `\B` as lookaround, for the backtracking tier.
pub(super) const NOT_WORD_BOUNDARY_LOOKAROUND: &str = r"(?:(?<=(?-i:[0-9A-Za-z_]))(?=(?-i:[0-9A-Za-z_]))|(?<!(?-i:[0-9A-Za-z_]))(?!(?-i:[0-9A-Za-z_])))";

/// A pattern in a dialect's syntax, written in the regex crate's.
pub(super) struct Read {
    /// The pattern in the regex crate's syntax.
    pub(super) text: String,
    /// Why the pattern runs only on the backtracking tier, when it does.
    pub(super) backtrack: Option<&'static str>,
    /// The empty-retry refusal is left to the engine's parse of `text`, which
    /// reads the tree the check would.
    pub(super) empty_retry: bool,
}

/// The line terminators a `$` stands before at the end of a haystack.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Terminators {
    /// Java's: `\r\n`, `\n` not after `\r`, `\r`, U+0085, U+2028 and U+2029.
    #[default]
    Java,
    /// A final `\n` alone, as PCRE2 reads it with its default newline.
    Lf,
}

impl Terminators {
    /// Where the terminator that ends `hay` starts, or `None` when it ends
    /// in none.
    #[inline]
    pub(super) fn final_in(self, hay: &[u8]) -> Option<usize> {
        match self {
            Self::Java => final_terminator(hay),
            Self::Lf => hay.ends_with(b"\n").then(|| hay.len() - 1),
        }
    }

    /// How many kinds of final terminator there are: Java's six, or one.
    pub(super) const fn kinds(self) -> usize {
        match self {
            Self::Java => KINDS,
            Self::Lf => 1,
        }
    }

    /// Which kind of terminator starts at `t`, where [`Self::final_in`]
    /// found it in `hay`: an index into [`Ending::chars`]' table.
    #[inline]
    pub(super) const fn kind(self, hay: &[u8], t: usize) -> usize {
        match self {
            Self::Lf => 0,
            Self::Java => match (hay.len() - t, hay.last()) {
                (1, Some(b'\n')) => 0,
                (1, _) => 1,
                (2, Some(b'\n')) => 2,
                (2, _) => 3,
                (3, Some(0xA8)) => 4,
                _ => 5,
            },
        }
    }
}

/// The kinds of terminator Java's `$` stands before.
pub(super) const KINDS: usize = 6;

/// One kind of final terminator: `\n`, `\r`, `\r\n`, U+0085, U+2028 and U+2029
/// in that order under Java, `\n` alone under [`Terminators::Lf`].
#[derive(Debug, Clone, Copy)]
pub(super) struct Ending {
    terminators: Terminators,
    kind: usize,
}

impl Ending {
    pub(super) const fn new(terminators: Terminators, kind: usize) -> Self {
        Self { terminators, kind }
    }

    /// The characters of the terminator.
    const fn chars(self) -> &'static [char] {
        match (self.terminators, self.kind) {
            (Terminators::Lf, _) | (Terminators::Java, 0) => &['\n'],
            (Terminators::Java, 1) => &['\r'],
            (Terminators::Java, 2) => &['\r', '\n'],
            (Terminators::Java, 3) => &['\u{85}'],
            (Terminators::Java, 4) => &['\u{2028}'],
            (Terminators::Java, _) => &['\u{2029}'],
        }
    }

    /// The bytes of the terminator's UTF-8.
    const fn bytes(self) -> &'static [u8] {
        match (self.terminators, self.kind) {
            (Terminators::Lf, _) | (Terminators::Java, 0) => b"\n",
            (Terminators::Java, 1) => b"\r",
            (Terminators::Java, 2) => b"\r\n",
            (Terminators::Java, 3) => &[0xC2, 0x85],
            (Terminators::Java, 4) => &[0xE2, 0x80, 0xA8],
            (Terminators::Java, _) => &[0xE2, 0x80, 0xA9],
        }
    }
}

/// Java's `.` without DOTALL, for the backtracking tier.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
const JAVA_DOT_CLASS: &str = r"[^\n\r\x{85}\x{2028}\x{2029}]";

/// The line terminators Java's `.` leaves out besides `\n`.
const DOT_TERMINATORS: [char; 4] = ['\r', '\u{85}', '\u{2028}', '\u{2029}'];

/// Rewrite `\d \D \w \W \s \S` to their ASCII sets, inside a class or out.
///
/// `Err` names the reason when the pattern turns on verbose mode, where a
/// comment can hold an unbalanced bracket this scan would misread.
pub(super) fn ascii_classes(pattern: &str) -> Result<Cow<'_, str>, &'static str> {
    rewrite_text(pattern, |spot| match spot {
        Spot::Escape(c, in_class) => Ok(ascii_set(c, in_class)),
        Spot::Flags(on) if on.verbose => Err(VERBOSE_REFUSED),
        _ => Ok(None),
    })
}

/// `pattern` with each `$` read as Java's, for fancy-regex, which has the
/// lookahead the linear engines lack. A multi-line `$` under
/// [`Terminators::Lf`] stays, as the regex crate's is PCRE2's.
///
/// `Err` names the reason when the pattern turns on verbose mode, or
/// multi-line mode with Java's terminators.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
pub(super) fn java_line_ends_text(
    pattern: &str,
    terminators: Terminators,
) -> Result<Cow<'_, str>, &'static str> {
    rewrite_text(pattern, |spot| match spot {
        Spot::Dollar { multi_line: false } => Ok(Some(match terminators {
            Terminators::Java => JAVA_END_LOOKAHEAD,
            Terminators::Lf => LF_END_LOOKAHEAD,
        })),
        Spot::Flags(on) if on.verbose => Err(VERBOSE_END_REFUSED),
        Spot::Flags(on) if on.multi_line && terminators == Terminators::Java => {
            Err(MULTILINE_END_REFUSED)
        }
        _ => Ok(None),
    })
}

/// `pattern` with each `.` read as Java's, for fancy-regex.
///
/// `Err` names the reason when the pattern turns on verbose mode.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
pub(super) fn java_dots_text(pattern: &str) -> Result<Cow<'_, str>, &'static str> {
    rewrite_text(pattern, |spot| match spot {
        Spot::Dot { dot_all: false } => Ok(Some(JAVA_DOT_CLASS)),
        Spot::Flags(on) if on.verbose => Err(VERBOSE_DOT_REFUSED),
        _ => Ok(None),
    })
}

/// A place in a pattern's text that a rewrite may replace or refuse.
enum Spot {
    /// A backslash and the byte after it, and whether it sits in a class.
    Escape(u8, bool),
    /// A `$` outside a class, and whether the m flag is on there.
    Dollar {
        #[cfg_attr(
            not(any(feature = "backtracking", feature = "format-kv-patterns")),
            expect(dead_code, reason = "only the backtracking tier's rewrite reads it")
        )]
        multi_line: bool,
    },
    /// A `.` outside a class, and whether the s flag is on there.
    Dot {
        #[cfg_attr(
            not(any(feature = "backtracking", feature = "format-kv-patterns")),
            expect(dead_code, reason = "only the backtracking tier's rewrite reads it")
        )]
        dot_all: bool,
    },
    /// The s, m and x flags a `(?` turns on.
    Flags(Modes),
    /// An ASCII word boundary group, `(?-u:\b)`, or `(?-u:\B)` when `not`.
    Boundary {
        #[cfg_attr(
            not(any(feature = "backtracking", feature = "format-kv-patterns")),
            expect(dead_code, reason = "only the backtracking tier's rewrite reads it")
        )]
        not: bool,
    },
}

/// `pattern` with each ASCII word boundary group written as lookaround, for
/// fancy-regex, which refuses `(?-u:\b)`.
#[cfg(any(feature = "backtracking", feature = "format-kv-patterns"))]
pub(super) fn ascii_boundaries_text(pattern: &str) -> Cow<'_, str> {
    let read = rewrite_text(pattern, |spot| {
        Ok(match spot {
            Spot::Boundary { not: false } => Some(WORD_BOUNDARY_LOOKAROUND),
            Spot::Boundary { not: true } => Some(NOT_WORD_BOUNDARY_LOOKAROUND),
            _ => None,
        })
    });
    read.unwrap_or(Cow::Borrowed(pattern))
}

/// The s, m and x flags.
#[derive(Clone, Copy, Default)]
struct Modes {
    dot_all: bool,
    multi_line: bool,
    verbose: bool,
}

impl Modes {
    /// Sets the flag `letter` names, when it is s, m or x.
    const fn set(&mut self, letter: u8, on: bool) {
        match letter {
            b's' => self.dot_all = on,
            b'm' => self.multi_line = on,
            b'x' => self.verbose = on,
            _ => {}
        }
    }
}

/// `pattern` with each spot `edit` returns text for replaced by that text.
/// Classes, groups, flag runs and comments read as fancy-regex 0.20 parses
/// them, as the backtracking tier is the one that sees x-flag text.
fn rewrite_text(
    pattern: &str,
    mut edit: impl FnMut(Spot) -> Result<Option<&'static str>, &'static str>,
) -> Result<Cow<'_, str>, &'static str> {
    let b = pattern.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    let mut depth = 0_usize;
    // The flags, and their values outside each open group: a flag group such
    // as `(?s)` holds to the end of the group it sits in.
    let mut modes = Modes::default();
    let mut outer: Vec<Modes> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let skip = if depth == 0 {
            past_space(pattern, i, modes.verbose) - i
        } else {
            0
        };
        let (spot, width) = match b[i] {
            _ if skip > 0 => (None, skip),
            b'\\' => {
                let Some(&c) = b.get(i + 1) else { break };
                (Some(Spot::Escape(c, depth > 0)), 2)
            }
            b'[' => {
                depth += 1;
                i += 1;
                if b.get(i) == Some(&b'^') {
                    i += 1;
                }
                // A `]` first in a class is a literal.
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
                continue;
            }
            b']' if depth > 0 => {
                depth -= 1;
                (None, 1)
            }
            b'(' if depth == 0 => {
                // Under x, space and comments may sit between `(` and `?`.
                let at = past_space(pattern, i + 1, modes.verbose);
                let after = &b[at..];
                if let Some(not) = [br"?-u:\b)", br"?-u:\B)"]
                    .iter()
                    .position(|group| after.starts_with(*group))
                {
                    (Some(Spot::Boundary { not: not == 1 }), at - i + 7)
                } else if let Some(len) = name_len(after) {
                    outer.push(modes);
                    (None, at + len - i)
                } else {
                    outer.push(modes);
                    if after.first() != Some(&b'?') {
                        i += 1;
                        continue;
                    }
                    let (on, then, end) = flag_run(pattern, at + 1, modes);
                    edit(Spot::Flags(on))?;
                    modes = then;
                    // A flag group such as `(?s)` opens no group, so its `)` is
                    // read here and never closes the group it sits in.
                    if b.get(end) == Some(&b')') {
                        outer.pop();
                        (None, end + 1 - i)
                    } else {
                        (None, end - i)
                    }
                }
            }
            b')' if depth == 0 => {
                if let Some(was) = outer.pop() {
                    modes = was;
                }
                (None, 1)
            }
            b'$' if depth == 0 => (
                Some(Spot::Dollar {
                    multi_line: modes.multi_line,
                }),
                1,
            ),
            b'.' if depth == 0 => (
                Some(Spot::Dot {
                    dot_all: modes.dot_all,
                }),
                1,
            ),
            _ => (None, 1),
        };
        if let Some(spot) = spot
            && let Some(with) = edit(spot)?
        {
            out.push_str(&pattern[copied..i]);
            out.push_str(with);
            copied = i + width;
        }
        i += width;
    }
    if copied == 0 {
        return Ok(Cow::Borrowed(pattern));
    }
    out.push_str(&pattern[copied..]);
    Ok(Cow::Owned(out))
}

/// The offset in `pattern` past what fancy-regex skips at `at`: `(?#...)`
/// comments, and under x space, tab, line ends and `#` comments.
fn past_space(pattern: &str, mut at: usize, verbose: bool) -> usize {
    let b = pattern.as_bytes();
    loop {
        at = match b.get(at) {
            Some(b' ' | b'\t' | b'\n' | b'\r') if verbose => at + 1,
            Some(b'#') if verbose => b[at..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |n| at + n + 1),
            Some(b'(') if b[at..].starts_with(b"(?#") => {
                // The comment ends at its first `)` not escaped.
                let mut end = at + 3;
                while end < b.len() && b[end] != b')' {
                    end += if b[end] == b'\\' { 2 } else { 1 };
                }
                (end + 1).min(b.len())
            }
            _ => return at,
        };
    }
}

/// The length of the group name that opens `text`, the part after a `(`,
/// through its closing byte. fancy-regex reads any byte but that one as part
/// of the name.
fn name_len(text: &[u8]) -> Option<usize> {
    if text.starts_with(b"?<=") || text.starts_with(b"?<!") {
        return None;
    }
    let forms: [(&[u8], u8); 3] = [(b"?<", b'>'), (b"?'", b'\''), (b"?P<", b'>')];
    let (open, close) = forms.into_iter().find(|(open, _)| text.starts_with(open))?;
    let name = text[open.len()..].iter().position(|&c| c == close)?;
    Some(open.len() + name + 1)
}

/// The flag run after a `(?`, read from `at` as fancy-regex reads it: each
/// flag holds from where it sits, so under x space and comments may follow
/// it. Returns the flags the run turns on, the modes after it and the offset
/// of the byte that ends it.
fn flag_run(pattern: &str, mut at: usize, mut modes: Modes) -> (Modes, Modes, usize) {
    let mut on = Modes::default();
    let mut negate = false;
    loop {
        at = past_space(pattern, at, modes.verbose);
        match pattern.as_bytes().get(at) {
            Some(b'-') => negate = true,
            Some(&flag) if flag.is_ascii_alphabetic() => {
                modes.set(flag, !negate);
                if !negate {
                    on.set(flag, true);
                }
            }
            _ => return (on, modes, at),
        }
        at += 1;
    }
}

/// The flags after a `(?`, split into those turned on, those turned off after
/// a `-`, and the text after them.
fn flag_runs(text: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let letters = |t: &[u8]| t.iter().take_while(|f| f.is_ascii_alphabetic()).count();
    let (on, rest) = text.split_at(letters(text));
    match rest.split_first() {
        Some((b'-', after)) => {
            let (off, rest) = after.split_at(letters(after));
            (on, off, rest)
        }
        _ => (on, &[], rest),
    }
}

/// The ASCII set for a Perl class letter, in the form its position needs.
/// The space is `\x20`, as verbose mode drops a literal one even in a class.
pub const fn ascii_set(letter: u8, in_class: bool) -> Option<&'static str> {
    Some(match (letter, in_class) {
        (b'd', false) => "[0-9]",
        (b'd', true) => "0-9",
        (b'w', false) => "[0-9A-Za-z_]",
        (b'w', true) => "0-9A-Za-z_",
        (b's', false) => r"[\t\n\x0B\x0C\r\x20]",
        (b's', true) => r"\t\n\x0B\x0C\r\x20",
        (b'D', _) => "[^0-9]",
        (b'W', _) => "[^0-9A-Za-z_]",
        (b'S', _) => r"[^\t\n\x0B\x0C\r\x20]",
        _ => return None,
    })
}

/// `pattern` parsed for the engines, read the ways `reading` asks.
pub(super) fn parse(pattern: &str, reading: Reading) -> Result<Hir, Box<regex_syntax::Error>> {
    read(pattern, reading, false)
}

/// How [`parse`] reads a pattern beyond the regex crate's syntax.
#[derive(Debug, Clone, Copy)]
pub(super) struct Reading {
    /// Every ASCII letter also matches its other case, and nothing else
    /// folds, the reading aho-corasick's `ascii_case_insensitive` gives. The
    /// fold is applied before translation, so a negated class folds before it
    /// negates, as `(?i)` does: `[^a]` matches neither `a` nor `A`.
    pub(super) fold: bool,
    /// Each `.` without the s flag leaves out Java's line terminators.
    pub(super) java_dot: bool,
    /// The terminators a `$` stands before.
    pub(super) terminators: Terminators,
    /// `\r\n`, `\n` and a lone `\r` end a line, as the regex crate's `(?R)`
    /// flag reads them: `.` leaves out `\r` and `\n`, and a multi-line `^`
    /// and `$` never hold between the two bytes of a `\r\n`.
    pub(super) crlf: bool,
}

fn read(
    pattern: &str,
    reading: Reading,
    mark_dollars: bool,
) -> Result<Hir, Box<regex_syntax::Error>> {
    let mut ast = parse_ast(pattern)?;
    if reading.fold {
        fold_ast(&mut ast, pattern);
    }
    if reading.java_dot {
        mark(&mut ast, DOT_MARK, &|a| matches!(a, Ast::Dot(_)));
    }
    if mark_dollars {
        mark(
            &mut ast,
            MARK,
            &|a| matches!(a, Ast::Assertion(x) if x.kind == AssertionKind::EndLine),
        );
    }
    let hir = translate(pattern, &ast, reading.crlf)?;
    if !reading.java_dot {
        return Ok(hir);
    }
    Ok(rebuild(&hir, &|c, sub| {
        if c.index == DOT_MARK {
            java_dot(sub)
        } else {
            Hir::capture(Capture {
                index: c.index,
                name: c.name.clone(),
                sub: Box::new(sub),
            })
        }
    }))
}

/// `dot`, a translated `.`, without Java's line terminators, unless it
/// matches `\n` as the s flag makes it. A byte-level `.` leaves out `\r`.
fn java_dot(dot: Hir) -> Hir {
    match dot.kind() {
        HirKind::Class(Class::Unicode(set))
            if !set
                .ranges()
                .iter()
                .any(|r| r.start() <= '\n' && '\n' <= r.end()) =>
        {
            let mut set = set.clone();
            set.difference(&ClassUnicode::new(
                DOT_TERMINATORS.map(|c| ClassUnicodeRange::new(c, c)),
            ));
            Hir::class(Class::Unicode(set))
        }
        HirKind::Class(Class::Bytes(set))
            if !set
                .ranges()
                .iter()
                .any(|r| r.start() <= b'\n' && b'\n' <= r.end()) =>
        {
            let mut set = set.clone();
            set.difference(&ClassBytes::new([ClassBytesRange::new(b'\r', b'\r')]));
            Hir::class(Class::Bytes(set))
        }
        _ => dot,
    }
}

fn parse_ast(pattern: &str) -> Result<Ast, Box<regex_syntax::Error>> {
    ast::parse::Parser::new()
        .parse(pattern)
        .map_err(|e| Box::new(e.into()))
}

/// The translation `regex_syntax::ParserBuilder` makes with `utf8(false)`, and
/// `crlf` set when asked.
fn translate(pattern: &str, ast: &Ast, crlf: bool) -> Result<Hir, Box<regex_syntax::Error>> {
    TranslatorBuilder::new()
        .utf8(false)
        .crlf(crlf)
        .build()
        .translate(pattern, ast)
        .map_err(|e| Box::new(e.into()))
}

/// The capture index a `$` is wrapped in to find it again after translation,
/// where `$` and `\z` are both `Look::End`. No pattern reaches it.
const MARK: u32 = u32::MAX;

/// The capture index a `.` is wrapped in, to read after translation whether
/// the s flag was on, which `.` and `[^\n]` can't otherwise show.
const DOT_MARK: u32 = u32::MAX - 1;

/// What stops [`java_line_ends`] reading a pattern.
pub(super) enum EndRefusal {
    /// A `$` has more pattern after it that matches text or tests a position.
    NotLast,
    /// A `$` is multi-line.
    Multiline,
}

/// A pattern with each `$` found, to read as Java's.
pub(super) struct JavaEnds {
    /// The pattern, each `$` wrapped in a group of index [`MARK`].
    hir: Hir,
    /// The terminators each `$` stands before.
    pub(super) terminators: Terminators,
    /// How many `$` it has.
    pub(super) count: usize,
}

/// [`parse`] with each `$` marked, for [`java_line_ends`].
pub(super) fn parse_marked(
    pattern: &str,
    reading: Reading,
) -> Result<Hir, Box<regex_syntax::Error>> {
    read(pattern, reading, true)
}

/// `marked`, from [`parse_marked`], as [`parse`] reads it, and its `$`.
/// `None` when it has none.
///
/// Java's `$` holds at the end and before a line terminator that ends the
/// haystack. With nothing after it that reads the haystack, it reads as an
/// optional terminator then `\z`, the terminator marked so the match ends
/// before it. Anything after it that matches text or tests a position would
/// see the terminator consumed, so that form is refused. A multi-line `$` is
/// refused under Java's terminators and left as it is under
/// [`Terminators::Lf`], as the regex crate's is PCRE2's, or with `crlf` the
/// reading that option names.
pub(super) fn java_line_ends(
    marked: Hir,
    terminators: Terminators,
) -> Result<(Hir, Option<JavaEnds>), EndRefusal> {
    let mut hir = marked;
    if terminators == Terminators::Lf {
        hir = rebuild(&hir, &|c, sub| {
            if c.index == MARK && matches!(sub.kind(), HirKind::Look(Look::EndLF | Look::EndCRLF)) {
                return sub;
            }
            Hir::capture(Capture {
                index: c.index,
                name: c.name.clone(),
                sub: Box::new(sub),
            })
        });
    }
    let mut count = 0;
    check_ends(&hir, false, &mut count)?;
    if count == 0 {
        // No mark is left, so the tree is the unmarked one.
        return Ok((hir, None));
    }
    let plain = rebuild(&hir, &|c, sub| {
        if c.index == MARK {
            sub
        } else {
            Hir::capture(Capture {
                index: c.index,
                name: c.name.clone(),
                sub: Box::new(sub),
            })
        }
    });
    Ok((
        plain,
        Some(JavaEnds {
            hir,
            terminators,
            count,
        }),
    ))
}

impl JavaEnds {
    /// The pattern with each `$` read as Java's, its terminator in group
    /// `marker`, the pattern's own groups kept or dropped.
    pub(super) fn rewrite(&self, marker: u32, keep_groups: bool) -> Hir {
        rewrite_ends(&self.hir, marker, keep_groups, self.terminators)
    }

    /// The pattern with each `$` as [`Look::EndLF`] and its groups dropped:
    /// PCRE2's `$` read wider, holding before every `\n`, not only a final one.
    pub(super) fn rewrite_eol(&self) -> Hir {
        rebuild(&self.hir, &|c, sub| {
            if c.index == MARK {
                Hir::look(Look::EndLF)
            } else {
                sub
            }
        })
    }

    /// Whether no match can take a byte of the `kind` of terminator that
    /// ends a haystack, nor test the haystack's end but by a `$`. Such a
    /// pattern with no empty match finds on the haystack cut before the
    /// terminator what it finds on all of it.
    pub(super) fn cuttable(&self, kind: usize) -> bool {
        terminator_free(&self.hir, Ending::new(self.terminators, kind))
    }

    /// Whether each `$` is reached only after a greedy, unbounded repeat of a
    /// class holding every character of the `kind` of terminator stops,
    /// through groups, branches and skippable repeats, as in `[^ ]+$` or
    /// `^[^,]+(?:,[^,]+)*$`. The repeat takes a final terminator of that kind
    /// before `$` can stop short of it, so `$` holds at the end alone.
    pub(super) fn whole(&self, kind: usize) -> bool {
        ends_whole(&self.hir, Ending::new(self.terminators, kind))
    }

    /// `Some(tie_long)` when the pattern is a prefix of one length that takes
    /// no terminator, a class or a repeat of one, then its one `$`, as
    /// `k=[^ ]+?$` is. A match from one start then ends at the final
    /// terminator or at the end, and the loop's greed picks: a lazy or
    /// fixed-count loop takes the terminator's end if it can, and otherwise
    /// the end wins a tie (`tie_long`).
    pub(super) fn ordered(&self, kind: usize) -> Option<bool> {
        if self.count != 1 {
            return None;
        }
        let bare = rebuild(&self.hir, &|c, sub| {
            if c.index == MARK {
                Hir::capture(Capture {
                    index: c.index,
                    name: c.name.clone(),
                    sub: Box::new(sub),
                })
            } else {
                sub
            }
        });
        let HirKind::Concat(parts) = bare.kind() else {
            return None;
        };
        let [prefix @ .., tail, end] = parts.as_slice() else {
            return None;
        };
        if !matches!(end.kind(), HirKind::Capture(c) if c.index == MARK) {
            return None;
        }
        let tie_long = match tail.kind() {
            HirKind::Class(_) => false,
            HirKind::Repetition(rep) if matches!(rep.sub.kind(), HirKind::Class(_)) => {
                rep.greedy && rep.max != Some(rep.min)
            }
            _ => return None,
        };
        let prefix = Hir::concat(prefix.to_vec());
        let props = prefix.properties();
        let ending = Ending::new(self.terminators, kind);
        (props.minimum_len() == props.maximum_len() && terminator_free(&prefix, ending))
            .then_some(tie_long)
    }
}

/// Whether `hir` takes no byte of the `ending` and tests the end only
/// through a marked `$`. A word boundary stays, as every terminator is a
/// non-word character.
fn terminator_free(hir: &Hir, ending: Ending) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Capture(c) => c.index == MARK || terminator_free(&c.sub, ending),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => {
            parts.iter().all(|p| terminator_free(p, ending))
        }
        HirKind::Repetition(r) => terminator_free(&r.sub, ending),
        HirKind::Look(look) => !matches!(
            look,
            Look::End | Look::EndLF | Look::EndCRLF | Look::StartCRLF
        ),
        HirKind::Literal(lit) => std::str::from_utf8(&lit.0).map_or_else(
            |_| !lit.0.iter().any(|b| ending.bytes().contains(b)),
            |text| !text.chars().any(|c| ending.chars().contains(&c)),
        ),
        HirKind::Class(class) => terminators_held(class, ending).0 == 0,
    }
}

/// How many of the `ending`'s characters `class` holds, or of their bytes for
/// a byte class, and how many there are.
fn terminators_held(class: &Class, ending: Ending) -> (usize, usize) {
    match class {
        Class::Unicode(class) => {
            let chars = ending.chars();
            let held = chars.iter().filter(|c| {
                class
                    .ranges()
                    .iter()
                    .any(|r| r.start() <= **c && **c <= r.end())
            });
            (held.count(), chars.len())
        }
        Class::Bytes(class) => {
            let bytes = ending.bytes();
            let held = bytes.iter().filter(|b| {
                class
                    .ranges()
                    .iter()
                    .any(|r| r.start() <= **b && **b <= r.end())
            });
            (held.count(), bytes.len())
        }
    }
}

/// Whether every marked `$` in `hir` holds at the end alone: on every path
/// to it, the last step that read the haystack was a taker deciding to stop.
/// That taker would rather take a final terminator, so `$` can't stop short
/// of one.
fn ends_whole(hir: &Hir, ending: Ending) -> bool {
    after(hir, false, ending).is_some()
}

/// The [`ends_whole`] state after `hir`, from `taker` before it: true when
/// a taker stopped last on every path. `None` when a marked `$` is reached
/// while it is false.
fn after(hir: &Hir, taker: bool, ending: Ending) -> Option<bool> {
    match hir.kind() {
        HirKind::Empty => Some(taker),
        HirKind::Look(_) | HirKind::Literal(_) | HirKind::Class(_) => Some(false),
        HirKind::Capture(c) if c.index == MARK => taker.then_some(true),
        HirKind::Capture(c) => after(&c.sub, taker, ending),
        HirKind::Concat(parts) => parts
            .iter()
            .try_fold(taker, |state, part| after(part, state, ending)),
        HirKind::Alternation(branches) => branches.iter().try_fold(true, |all, branch| {
            let state = after(branch, taker, ending)?;
            Some(all && state)
        }),
        HirKind::Repetition(rep) if is_taker(rep, ending) => Some(true),
        HirKind::Repetition(rep) if rep.max == Some(0) => Some(taker),
        HirKind::Repetition(rep) => {
            let first = after(&rep.sub, taker, ending)?;
            if rep.max != Some(1) {
                after(&rep.sub, first, ending)?;
            }
            Some(if rep.min > 0 { first } else { taker && first })
        }
    }
}

/// Whether `rep` is a taker: a greedy, unbounded repeat of a class holding
/// every character of the `ending`, as in `[^ ]+`.
fn is_taker(rep: &Repetition, ending: Ending) -> bool {
    let mut sub = &*rep.sub;
    while let HirKind::Capture(c) = sub.kind()
        && c.index != MARK
    {
        sub = &c.sub;
    }
    let HirKind::Class(class) = sub.kind() else {
        return false;
    };
    let (held, all) = terminators_held(class, ending);
    rep.greedy && rep.max.is_none() && held == all
}

/// Wrap each node `hit` picks in a group of capture index `index`.
fn mark(node: &mut Ast, index: u32, hit: &impl Fn(&Ast) -> bool) {
    if hit(node) {
        let span = *node.span();
        let inner = std::mem::replace(node, Ast::empty(span));
        *node = Ast::group(Group {
            span,
            kind: GroupKind::CaptureIndex(index),
            ast: Box::new(inner),
        });
        return;
    }
    match node {
        Ast::Repetition(r) => mark(&mut r.ast, index, hit),
        Ast::Group(g) => mark(&mut g.ast, index, hit),
        Ast::Alternation(a) => a.asts.iter_mut().for_each(|n| mark(n, index, hit)),
        Ast::Concat(c) => c.asts.iter_mut().for_each(|n| mark(n, index, hit)),
        _ => {}
    }
}

/// `hir` rebuilt with each capture replaced by what `capture` makes of it and
/// its rebuilt sub.
fn rebuild(hir: &Hir, capture: &impl Fn(&Capture, Hir) -> Hir) -> Hir {
    match hir.kind() {
        HirKind::Capture(c) => capture(c, rebuild(&c.sub, capture)),
        HirKind::Concat(parts) => Hir::concat(parts.iter().map(|p| rebuild(p, capture)).collect()),
        HirKind::Alternation(branches) => {
            Hir::alternation(branches.iter().map(|b| rebuild(b, capture)).collect())
        }
        HirKind::Repetition(r) => Hir::repetition(Repetition {
            min: r.min,
            max: r.max,
            greedy: r.greedy,
            sub: Box::new(rebuild(&r.sub, capture)),
        }),
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => hir.clone(),
    }
}

/// Count the marked `$`, refusing one `followed` by something that reads the
/// haystack after it, or one the m flag made multi-line.
fn check_ends(hir: &Hir, followed: bool, count: &mut usize) -> Result<(), EndRefusal> {
    match hir.kind() {
        HirKind::Capture(c) if c.index == MARK => match c.sub.kind() {
            HirKind::Look(Look::End) if followed => Err(EndRefusal::NotLast),
            HirKind::Look(Look::End) => {
                *count += 1;
                Ok(())
            }
            _ => Err(EndRefusal::Multiline),
        },
        HirKind::Capture(c) => check_ends(&c.sub, followed, count),
        HirKind::Concat(parts) => {
            let mut followed = followed;
            for part in parts.iter().rev() {
                check_ends(part, followed, count)?;
                followed |= reads_on(part);
            }
            Ok(())
        }
        HirKind::Alternation(branches) => branches
            .iter()
            .try_for_each(|b| check_ends(b, followed, count)),
        HirKind::Repetition(r) => {
            let again = r.max.is_none_or(|max| max > 1) && reads_on(&r.sub);
            check_ends(&r.sub, followed || again, count)
        }
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => Ok(()),
    }
}

/// Whether `hir`, after a `$` that consumed the terminator, would answer
/// differently from Java, where the `$` consumed nothing: it can match text,
/// or it asserts anything but another `$`.
fn reads_on(hir: &Hir) -> bool {
    hir.properties().maximum_len() != Some(0)
        || (!hir.properties().look_set().is_empty() && asserts(hir))
}

fn asserts(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(_) => true,
        HirKind::Capture(c) => c.index != MARK && asserts(&c.sub),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => parts.iter().any(asserts),
        HirKind::Repetition(r) => asserts(&r.sub),
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) => false,
    }
}

fn rewrite_ends(hir: &Hir, marker: u32, keep: bool, terminators: Terminators) -> Hir {
    rebuild(hir, &|c, sub| {
        if c.index == MARK {
            java_end(marker, terminators)
        } else if keep {
            Hir::capture(Capture {
                index: c.index,
                name: c.name.clone(),
                sub: Box::new(sub),
            })
        } else {
            sub
        }
    })
}

/// `(T)?\z`, with T in group `marker`: the terminators Java's `$` stands
/// before. `\n` needs no `\r` before it, as Java's `$` never holds between the
/// two, which `Look::EndCRLF` checks.
fn java_end(marker: u32, terminators: Terminators) -> Hir {
    let terminator = match terminators {
        Terminators::Java => Hir::alternation(vec![
            Hir::literal(*b"\r\n"),
            Hir::literal(*b"\r"),
            Hir::concat(vec![Hir::look(Look::EndCRLF), Hir::literal(*b"\n")]),
            Hir::literal("\u{85}".as_bytes()),
            Hir::literal("\u{2028}".as_bytes()),
            Hir::literal("\u{2029}".as_bytes()),
        ]),
        Terminators::Lf => Hir::literal(*b"\n"),
    };
    let group = Hir::capture(Capture {
        index: marker,
        name: None,
        sub: Box::new(terminator),
    });
    Hir::concat(vec![
        Hir::repetition(Repetition {
            min: 0,
            max: Some(1),
            greedy: true,
            sub: Box::new(group),
        }),
        Hir::look(Look::End),
    ])
}

/// Where the line terminator that ends `hay` starts, as Java's `$` reads one,
/// or `None` when it ends in none. `\r\n` is one terminator. U+0085, U+2028
/// and U+2029 count in UTF-8 only.
#[inline]
pub(super) fn final_terminator(hay: &[u8]) -> Option<usize> {
    let n = hay.len();
    match hay.last()? {
        b'\n' if n >= 2 && hay[n - 2] == b'\r' => Some(n - 2),
        b'\n' | b'\r' => Some(n - 1),
        0x85 if hay[..n - 1].ends_with(&[0xC2]) => Some(n - 2),
        0xA8 | 0xA9 if hay[..n - 1].ends_with(&[0xE2, 0x80]) => Some(n - 3),
        _ => None,
    }
}

fn fold_ast(node: &mut Ast, pattern: &str) {
    match node {
        Ast::Literal(lit) if lit.c.is_ascii_alphabetic() => {
            let span = lit.span;
            *node = Ast::class_bracketed(ClassBracketed {
                span,
                negated: false,
                kind: ClassSet::Item(both_cases(lit)),
            });
        }
        Ast::ClassBracketed(class) => fold_set(&mut class.kind, pattern),
        Ast::ClassUnicode(class) => {
            if let Some(folded) = fold_unicode(class, pattern) {
                *node = Ast::class_bracketed(folded);
            }
        }
        Ast::Repetition(r) => fold_ast(&mut r.ast, pattern),
        Ast::Group(g) => fold_ast(&mut g.ast, pattern),
        Ast::Alternation(a) => a.asts.iter_mut().for_each(|n| fold_ast(n, pattern)),
        Ast::Concat(c) => c.asts.iter_mut().for_each(|n| fold_ast(n, pattern)),
        _ => {}
    }
}

fn fold_set(set: &mut ClassSet, pattern: &str) {
    match set {
        ClassSet::Item(item) => fold_item(item, pattern),
        ClassSet::BinaryOp(op) => {
            fold_set(&mut op.lhs, pattern);
            fold_set(&mut op.rhs, pattern);
        }
    }
}

fn fold_item(item: &mut ClassSetItem, pattern: &str) {
    match item {
        ClassSetItem::Literal(lit) if lit.c.is_ascii_alphabetic() => {
            *item = both_cases(lit);
        }
        ClassSetItem::Range(range) => {
            let extra: Vec<ClassSetItem> =
                other_case(u32::from(range.start.c), u32::from(range.end.c))
                    .map(|(a, z)| range_item(range.span, a, z))
                    .collect();
            if !extra.is_empty() {
                let mut items = vec![ClassSetItem::Range(range.clone())];
                items.extend(extra);
                *item = ClassSetItem::Union(ClassSetUnion {
                    span: range.span,
                    items,
                });
            }
        }
        ClassSetItem::Ascii(ascii) => {
            if matches!(ascii.kind, ClassAsciiKind::Upper | ClassAsciiKind::Lower) {
                ascii.kind = ClassAsciiKind::Alpha;
            }
        }
        ClassSetItem::Unicode(class) => {
            if let Some(folded) = fold_unicode(class, pattern) {
                *item = ClassSetItem::Bracketed(Box::new(folded));
            }
        }
        ClassSetItem::Bracketed(class) => fold_set(&mut class.kind, pattern),
        ClassSetItem::Union(union) => union.items.iter_mut().for_each(|i| fold_item(i, pattern)),
        _ => {}
    }
}

/// `lit` and its other case, as one class item.
fn both_cases(lit: &ast::Literal) -> ClassSetItem {
    let mut other = lit.clone();
    other.kind = LiteralKind::Verbatim;
    other.c = if lit.c.is_ascii_lowercase() {
        lit.c.to_ascii_uppercase()
    } else {
        lit.c.to_ascii_lowercase()
    };
    ClassSetItem::Union(ClassSetUnion {
        span: lit.span,
        items: vec![
            ClassSetItem::Literal(lit.clone()),
            ClassSetItem::Literal(other),
        ],
    })
}

fn range_item(span: Span, a: u8, z: u8) -> ClassSetItem {
    let literal = |c: u8| ast::Literal {
        span,
        kind: LiteralKind::Verbatim,
        c: char::from(c),
    };
    ClassSetItem::Range(ClassSetRange {
        span,
        start: literal(a),
        end: literal(z),
    })
}

/// A Unicode class with the other case of its ASCII letters added, negated
/// after the fold when the class is, `\P{..}` or `\p{name!=value}` alike.
/// `None` when it holds no ASCII letter.
fn fold_unicode(class: &ast::ClassUnicode, pattern: &str) -> Option<ClassBracketed> {
    let mut positive = class.clone();
    positive.negated = false;
    let mut negated = class.negated;
    if let ClassUnicodeKind::NamedValue { op, .. } = &mut positive.kind
        && *op == ast::ClassUnicodeOpKind::NotEqual
    {
        *op = ast::ClassUnicodeOpKind::Equal;
        negated = !negated;
    }
    let text = &pattern[class.span.start.offset..class.span.end.offset];
    let parsed = regex_syntax::ParserBuilder::new()
        .build()
        .parse(text)
        .ok()?;
    let HirKind::Class(Class::Unicode(mut set)) = parsed.into_kind() else {
        return None;
    };
    if negated {
        set.negate();
    }
    let extra: Vec<ClassSetItem> = set
        .iter()
        .flat_map(|r| other_case(u32::from(r.start()), u32::from(r.end())))
        .map(|(a, z)| range_item(class.span, a, z))
        .collect();
    if extra.is_empty() {
        return None;
    }
    let mut items = vec![ClassSetItem::Unicode(positive)];
    items.extend(extra);
    Some(ClassBracketed {
        span: class.span,
        negated,
        kind: ClassSet::Item(ClassSetItem::Union(ClassSetUnion {
            span: class.span,
            items,
        })),
    })
}

/// The ASCII letters inside `lo..=hi`, as the other case's range.
fn other_case(lo: u32, hi: u32) -> impl Iterator<Item = (u8, u8)> {
    [
        (u32::from(b'a'), u32::from(b'z')),
        (u32::from(b'A'), u32::from(b'Z')),
    ]
    .into_iter()
    .filter_map(move |(a, z)| {
        let (from, to) = (lo.max(a), hi.min(z));
        let from = u8::try_from(from).ok()?;
        let to = u8::try_from(to).ok()?;
        (from <= to).then_some((from ^ 0x20, to ^ 0x20))
    })
}

/// A Java `Matcher.replaceAll` replacement, written in the regex crate's
/// syntax for a pattern with `group_len` groups counting group 0.
///
/// Where Java throws (a group that doesn't exist, a bare `$`, a trailing
/// backslash) the text is kept as written, and a missing group writes nothing.
pub(super) fn java_replacement(text: &[u8], group_len: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len() + 8);
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'\\' => {
                match text.get(i + 1) {
                    Some(b'$') => out.extend_from_slice(b"$$"),
                    Some(&c) => out.push(c),
                    None => out.push(b'\\'),
                }
                i += 2;
            }
            b'$' => i = java_reference(text, i + 1, group_len, &mut out),
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The first place Java's `Matcher.replaceAll` throws on `text`, for a
/// pattern with `group_len` groups counting group 0 and `named` saying
/// whether a group has a name.
pub(super) fn java_replacement_check(
    text: &[u8],
    group_len: usize,
    named: impl Fn(&str) -> bool,
) -> Result<(), ReplaceError> {
    let mut i = 0;
    while i < text.len() {
        i = match text[i] {
            b'\\' if i + 1 == text.len() => {
                return Err(ReplaceError::TrailingBackslash { offset: i });
            }
            b'\\' => i + 2,
            b'$' => java_reference_check(text, i, group_len, &named)?,
            _ => i + 1,
        };
    }
    Ok(())
}

/// Check the reference after the `$` at `at`, returning where the text
/// resumes. Digits after the first extend the number or are text, as Java
/// reads them, so neither throws.
fn java_reference_check(
    text: &[u8],
    at: usize,
    group_len: usize,
    named: &impl Fn(&str) -> bool,
) -> Result<usize, ReplaceError> {
    match text.get(at + 1) {
        None => Err(ReplaceError::MissingGroup { offset: at }),
        Some(d) if d.is_ascii_digit() => {
            let number = usize::from(d - b'0');
            if number < group_len {
                Ok(at + 2)
            } else {
                Err(ReplaceError::NoGroup { number, offset: at })
            }
        }
        Some(b'{') => {
            let name = &text[at + 2..];
            let name = &name[..name
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .count()];
            let close = at + 2 + name.len();
            if !name.first().is_some_and(u8::is_ascii_alphabetic) || text.get(close) != Some(&b'}')
            {
                return Err(ReplaceError::BadName { offset: at });
            }
            let name = String::from_utf8_lossy(name);
            if named(&name) {
                Ok(close + 1)
            } else {
                Err(ReplaceError::NoGroupNamed {
                    name: name.into_owned(),
                    offset: at,
                })
            }
        }
        Some(_) => Err(ReplaceError::IllegalReference { offset: at }),
    }
}

/// Read the reference after a `$` at `at`, returning where the text resumes.
fn java_reference(text: &[u8], at: usize, group_len: usize, out: &mut Vec<u8>) -> usize {
    match text.get(at) {
        Some(d) if d.is_ascii_digit() => {
            // The first digit always binds. Java keeps taking digits while the
            // number still names a group it has.
            let mut number = usize::from(d - b'0');
            let mut end = at + 1;
            while let Some(next) = text.get(end).filter(|c| c.is_ascii_digit()) {
                let longer = number * 10 + usize::from(next - b'0');
                if longer >= group_len {
                    break;
                }
                number = longer;
                end += 1;
            }
            out.extend_from_slice(b"${");
            out.extend_from_slice(&text[at..end]);
            out.push(b'}');
            end
        }
        Some(b'{') => {
            let name_len = text[at + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                .count();
            let close = at + 1 + name_len;
            if name_len > 0 && text.get(close) == Some(&b'}') {
                out.extend_from_slice(&text[at - 1..=close]);
                close + 1
            } else {
                out.extend_from_slice(b"$$");
                at
            }
        }
        _ => {
            out.extend_from_slice(b"$$");
            at
        }
    }
}

/// Java's `\h`, the horizontal whitespace, as the inside of a class.
const JAVA_H: &str = r"\x20\t\xA0\x{1680}\x{180E}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}";

/// Java's `\v`, the vertical whitespace, as the inside of a class.
const JAVA_V: &str = r"\n\x0B\f\r\x85\x{2028}\x{2029}";

/// Java's `\R`: `\r\n`, else one character of `\v`, tried in that order.
const JAVA_LINEBREAK: &str = r"(?:\r\n|[\n\x0B\f\r\x85\x{2028}\x{2029}])";

/// Java's POSIX property names, each ASCII-only as Java reads them, and the
/// regex crate's ASCII class of the same set.
const JAVA_POSIX: [(&str, &str); 13] = [
    ("Lower", "lower"),
    ("Upper", "upper"),
    ("ASCII", "ascii"),
    ("Alpha", "alpha"),
    ("Digit", "digit"),
    ("Alnum", "alnum"),
    ("Punct", "punct"),
    ("Graph", "graph"),
    ("Print", "print"),
    ("Blank", "blank"),
    ("Cntrl", "cntrl"),
    ("XDigit", "xdigit"),
    ("Space", "space"),
];

/// The Unicode general categories both engines name the same way. `Cs` is
/// left out, as no UTF-8 text holds a surrogate.
pub(super) const JAVA_CATEGORIES: &[&str] = &[
    "L", "Lu", "Ll", "Lt", "Lm", "Lo", "M", "Mn", "Mc", "Me", "N", "Nd", "Nl", "No", "P", "Pc",
    "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "S", "Sm", "Sc", "Sk", "So", "Z", "Zs", "Zl", "Zp", "C",
    "Cc", "Cf", "Co", "Cn",
];

/// The Unicode scripts read by name, which Java matches without regard to
/// case.
pub(super) const JAVA_SCRIPTS: &[&str] = &[
    "Arabic",
    "Armenian",
    "Bengali",
    "Bopomofo",
    "Cherokee",
    "Common",
    "Cyrillic",
    "Devanagari",
    "Ethiopic",
    "Georgian",
    "Greek",
    "Gujarati",
    "Gurmukhi",
    "Han",
    "Hangul",
    "Hebrew",
    "Hiragana",
    "Inherited",
    "Kannada",
    "Katakana",
    "Khmer",
    "Lao",
    "Latin",
    "Malayalam",
    "Mongolian",
    "Myanmar",
    "Oriya",
    "Sinhala",
    "Syriac",
    "Tamil",
    "Telugu",
    "Thaana",
    "Thai",
    "Tibetan",
    "Yi",
];

/// Why a pattern with a leading `(?i)` and a property class is refused.
const FOLD_PROPERTY: &str = "under Java's (?i) a \\p{...} class takes the other cases of its \
     members, which isn't read: drop the (?i) or the \\p{...}";

/// How deep groups and classes may nest, so reading a pattern can't run out
/// of stack.
pub(super) const NEST_LIMIT: usize = 128;

/// Why a pattern nested past [`NEST_LIMIT`] is refused.
pub(super) const TOO_DEEP: &str = "groups and classes nested more than 128 deep";

/// Why a repeated `\R` is refused: Java repeats it without giving back the
/// `\n` of a `\r\n` it took, which only an atomic group reads.
pub(super) const LINEBREAK_REPEATED: &str = "a repeated Java \\R, alone or in a group, which never \
     gives back the \\n of a \\r\\n it took";

/// Why a pattern whose empty match a non-empty one may follow is refused.
pub(super) const EMPTY_RETRY: &str = "a pattern that can match empty and has a lazy repeat or \
     an alternation with an empty branch before another, where PCRE2 and Python look for a \
     non-empty match at the place an empty one was found: make the pattern need at least one \
     character";

/// Whether `hir` can match empty and [`empty_retry`] holds: PCRE2 and Python
/// would look past an empty match for a longer one at the same place.
pub(super) fn retries_empty(hir: &Hir) -> bool {
    hir.properties().minimum_len() == Some(0) && empty_retry(hir)
}

/// Whether `hir` has a lazy repeat that may match nothing before text, or an
/// alternation with an empty-capable branch before one that reads text, where
/// a search that gave an empty match could still give a longer one at the same
/// place.
pub(super) fn empty_retry(hir: &Hir) -> bool {
    let reads = |h: &Hir| h.properties().maximum_len() != Some(0);
    match hir.kind() {
        HirKind::Repetition(r) => (!r.greedy && r.min == 0 && reads(&r.sub)) || empty_retry(&r.sub),
        HirKind::Alternation(branches) => {
            let empty_then_reads = branches.iter().enumerate().any(|(i, b)| {
                b.properties().minimum_len() == Some(0) && branches[i + 1..].iter().any(reads)
            });
            empty_then_reads || branches.iter().any(empty_retry)
        }
        HirKind::Capture(c) => empty_retry(&c.sub),
        HirKind::Concat(parts) => parts.iter().any(empty_retry),
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => false,
    }
}

/// Why a possessive quantifier needs the backtracking tier.
pub(super) const POSSESSIVE: &str = "a possessive quantifier, *+ ++ ?+ or {n,m}+, runs only on the \
     backtracking tier: turn on StrMatcherBuilder::backtracking (the backtracking \
     feature)";

/// Why an atomic group needs the backtracking tier.
pub(super) const ATOMIC: &str = "an atomic group, (?>...), runs only on the backtracking tier: turn on \
     StrMatcherBuilder::backtracking (the backtracking feature)";

/// Why lookaround needs the backtracking tier.
pub(super) const LOOKAROUND: &str = "lookaround, (?=...) (?!...) (?<=...) (?<!...), runs only on the \
     backtracking tier: turn on StrMatcherBuilder::backtracking (the backtracking \
     feature)";

/// Why a backreference needs the backtracking tier.
pub(super) const BACKREFERENCE: &str = "a backreference, \\1 or \\k<name>, runs only on the backtracking \
     tier: turn on StrMatcherBuilder::backtracking (the backtracking feature)";

/// A Java pattern in the regex crate's syntax, and what the rest of the build
/// needs to read it as Java does.
pub(super) struct JavaPattern {
    /// The pattern in the regex crate's syntax.
    pub(super) text: String,
    /// A leading `(?i)` asked for Java's ASCII-only case folding.
    pub(super) fold: bool,
    /// Why the pattern runs only on the backtracking tier, when it does.
    pub(super) backtrack: Option<&'static str>,
}

/// `pattern` in Java's syntax rewritten to the regex crate's.
///
/// The pass reads an allowlist of Java's grammar: literals, the escapes Java
/// and the regex crate share or that have a rewrite, classes without the
/// regex crate's extra set operators, groups, the s flag, and quantifiers.
/// `Err` names the first construct outside it.
pub(super) fn java_syntax(pattern: &str) -> Result<JavaPattern, &'static str> {
    if pattern.starts_with("(?iu)") || pattern.starts_with("(?ui)") {
        return Err(
            "Java's (?iu) folds case by Java's own Unicode rules, which aren't read: \
             drop the u, or the flag",
        );
    }
    let (body, fold) = pattern
        .strip_prefix("(?i)")
        .map_or((pattern, false), |rest| (rest, true));
    let mut java = read_java(body, false)?;
    if java.backtrack.is_some() && java.boundary {
        java = read_java(body, true)?;
    }
    if fold && java.property {
        return Err(FOLD_PROPERTY);
    }
    Ok(JavaPattern {
        text: java.out,
        fold,
        backtrack: java.backtrack,
    })
}

/// `body` read once. `lookaround_boundary` writes `\b` and `\B` as lookaround,
/// which fancy-regex reads where it refuses `(?-u:\b)`.
fn read_java(body: &str, lookaround_boundary: bool) -> Result<Java<'_>, &'static str> {
    let mut java = Java {
        src: body,
        at: 0,
        out: String::with_capacity(body.len() + 16),
        groups: 0,
        backtrack: None,
        property: false,
        names: Vec::new(),
        depth: 0,
        linebreaks: Vec::new(),
        opened: Vec::new(),
        last_group: None,
        lookaround_boundary,
        boundary: false,
    };
    java.sequence()?;
    Ok(java)
}

/// Make each iteration of the possessive repeat atomic, as Java and `CPython`
/// read `X{2}+`: `(?:aa|a){2}+b` finds no match in "aab", where PCRE2 finds one.
/// `group` and `quantifier` are where the group and its quantifier start in `out`.
pub(super) fn atomic_iterations(out: &mut String, group: usize, quantifier: usize) {
    out.insert(quantifier, ')');
    out.insert_str(group, "(?>");
}

/// The reader's place in a Java pattern and the text written so far.
struct Java<'p> {
    src: &'p str,
    at: usize,
    out: String,
    /// The capture groups opened so far, which bound a numbered backreference.
    groups: usize,
    backtrack: Option<&'static str>,
    /// A `\p` or `\P` was read.
    property: bool,
    /// The group names given so far.
    names: Vec<&'p str>,
    /// The groups and classes open around the reader.
    depth: usize,
    /// For each group open around the reader, whether it holds a `\R`.
    linebreaks: Vec<bool>,
    /// For each group open around the reader, where it opens in the output.
    opened: Vec<usize>,
    /// Where the group just closed opens in the output, when it is the last
    /// thing written.
    last_group: Option<usize>,
    /// Write `\b` and `\B` as lookaround.
    lookaround_boundary: bool,
    /// A `\b` or `\B` was read.
    boundary: bool,
}

/// What a class item was, for the `-` or `&&` after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Start,
    Char,
    Range,
    Set,
    And,
}

impl<'p> Java<'p> {
    fn byte(&self, ahead: usize) -> Option<u8> {
        self.src.as_bytes().get(self.at + ahead).copied()
    }

    fn rest(&self) -> &'p str {
        &self.src[self.at..]
    }

    fn push(&mut self, text: &str, width: usize) {
        self.out.push_str(text);
        self.at += width;
    }

    /// Read the whole pattern outside a class. A quantifier needs an atom
    /// before it, so one after `(`, `|`, an anchor or another quantifier is
    /// refused.
    fn sequence(&mut self) -> Result<(), &'static str> {
        let mut atom = false;
        while let Some(b) = self.byte(0) {
            let now = match b {
                b'\\' => self.escape()?,
                b'[' => {
                    self.class()?;
                    Some(true)
                }
                b'(' => {
                    self.group()?;
                    Some(false)
                }
                b')' => {
                    self.close_group()?;
                    Some(true)
                }
                b'.' => {
                    self.push(".", 1);
                    Some(true)
                }
                b'|' | b'^' | b'$' => {
                    let src = self.src;
                    self.push(&src[self.at..=self.at], 1);
                    Some(false)
                }
                b'*' | b'+' | b'?' | b'{' if !atom => {
                    return Err(
                        "a quantifier with nothing before it to repeat, or after an \
                                anchor or another quantifier",
                    );
                }
                b'*' | b'+' | b'?' | b'{' => {
                    self.quantifier()?;
                    Some(false)
                }
                _ => {
                    let c = self.rest().chars().next().unwrap_or_default();
                    literal(c, &mut self.out);
                    self.at += c.len_utf8();
                    Some(true)
                }
            };
            if let Some(now) = now {
                atom = now;
                if b != b')' {
                    self.last_group = None;
                }
            }
        }
        Ok(())
    }

    /// Read `* + ? {n} {n,} {n,m}` and a lazy `?` or possessive `+` after it.
    fn quantifier(&mut self) -> Result<(), &'static str> {
        let quantifier = self.out.len();
        let mut min = u32::from(self.byte(0) == Some(b'+'));
        if self.byte(0) == Some(b'{') {
            let rest = self.rest().as_bytes();
            let digits = |from: usize| {
                rest[from..]
                    .iter()
                    .take_while(|d| d.is_ascii_digit())
                    .count()
            };
            let low = digits(1);
            let mut end = 1 + low;
            if rest.get(end) == Some(&b',') {
                end += 1 + digits(end + 1);
            }
            if low == 0 || rest.get(end) != Some(&b'}') {
                return Err(
                    "a { that isn't a Java interval {n}, {n,} or {n,m}: write \\{ for the \
                            brace",
                );
            }
            let interval = &self.rest()[..=end];
            min = interval[1..=low].parse().unwrap_or(u32::MAX);
            self.push(interval, end + 1);
        } else {
            let q = &self.rest()[..1];
            self.push(q, 1);
        }
        match self.byte(0) {
            Some(b'?') => self.push("?", 1),
            Some(b'+') => {
                self.backtrack = Some(POSSESSIVE);
                if min >= 2
                    && let Some(group) = self.last_group
                {
                    atomic_iterations(&mut self.out, group, quantifier);
                }
                self.push("+", 1);
            }
            _ => {}
        }
        Ok(())
    }

    /// Read a group's opening: `(`, `(?:`, `(?<name>`, lookaround, an atomic
    /// group, or a flag group of the s flag alone.
    fn group(&mut self) -> Result<(), &'static str> {
        self.enter()?;
        self.linebreaks.push(false);
        self.opened.push(self.out.len());
        if self.byte(1) != Some(b'?') {
            self.groups += 1;
            self.push("(", 1);
            return Ok(());
        }
        match (self.byte(2), self.byte(3)) {
            (Some(b':'), _) => self.push("(?:", 3),
            (Some(b'='), _) => self.backtracking("(?=", 3, LOOKAROUND),
            (Some(b'!'), _) => self.backtracking("(?!", 3, LOOKAROUND),
            (Some(b'>'), _) => self.backtracking("(?>", 3, ATOMIC),
            (Some(b'<'), Some(b'=')) => self.backtracking("(?<=", 4, LOOKAROUND),
            (Some(b'<'), Some(b'!')) => self.backtracking("(?<!", 4, LOOKAROUND),
            (Some(b'<'), _) => {
                let name = group_name(&self.rest()[3..])?;
                if self.names.contains(&name) {
                    return Err("a group name used twice, which Java rejects");
                }
                self.names.push(name);
                let open = format!("(?<{name}>");
                self.groups += 1;
                self.push(&open, 4 + name.len());
            }
            (Some(b'P'), _) => {
                return Err("Java names a group (?<name>...), and has no (?P<name>...)");
            }
            _ => self.flags()?,
        }
        Ok(())
    }

    fn backtracking(&mut self, text: &str, width: usize, why: &'static str) {
        self.backtrack = Some(why);
        self.push(text, width);
    }

    /// Read a flag group, `(?s)`, `(?-s:` and the like. The s flag reads the
    /// same in both engines, and every other Java flag is refused by name.
    fn flags(&mut self) -> Result<(), &'static str> {
        let (on, off, rest) = flag_runs(&self.rest().as_bytes()[2..]);
        if let Some(hint) = [on, off].iter().find_map(|f| java_flag_refusal(f)) {
            return Err(hint);
        }
        let close = match rest.first() {
            Some(b')' | b':') if !on.is_empty() || !off.is_empty() => rest[0],
            _ => return Err("a (? construct Java's regex doesn't have"),
        };
        let width = self.rest().len() - rest.len() + 1;
        if close == b')' {
            self.depth -= 1;
            self.linebreaks.pop();
            self.opened.pop();
        }
        let text = format!(
            "(?{}{}{}{}",
            String::from_utf8_lossy(on),
            if off.is_empty() { "" } else { "-" },
            String::from_utf8_lossy(off),
            char::from(close),
        );
        self.push(&text, width);
        Ok(())
    }

    /// Read the escape at the reader, returning whether it is an atom a
    /// quantifier may follow, or `None` when it writes nothing.
    fn escape(&mut self) -> Result<Option<bool>, &'static str> {
        if let Some((c, width)) = escaped_char(self.rest())? {
            literal(c, &mut self.out);
            self.at += width;
            return Ok(Some(true));
        }
        let Some(letter) = self.byte(1) else {
            return Err("a pattern can't end in a backslash");
        };
        match letter {
            b'Q' => return Ok(self.quote().then_some(true)),
            b'E' => {
                self.at += 2;
                return Ok(None);
            }
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                let class = &self.rest()[..2];
                self.push(class, 2);
            }
            b'h' | b'H' | b'v' | b'V' => self.space(letter),
            b'R' if self.quantified(2) => return Err(LINEBREAK_REPEATED),
            b'R' => {
                if let Some(last) = self.linebreaks.last_mut() {
                    *last = true;
                }
                self.push(JAVA_LINEBREAK, 2);
            }
            b'p' | b'P' => self.property(false)?,
            b'1'..=b'9' => self.backreference(),
            b'k' => self.named_backreference()?,
            _ => return self.anchor(letter).map(|()| Some(false)),
        }
        Ok(Some(true))
    }

    /// Read an anchor escape, `\A \z \Z \b \B`, or refuse the escape.
    fn anchor(&mut self, letter: u8) -> Result<(), &'static str> {
        match letter {
            b'A' => self.push(r"\A", 2),
            b'z' => self.push(r"\z", 2),
            // Java's \Z is its $ without MULTILINE, which the dialect refuses.
            b'Z' => self.push("$", 2),
            b'b' | b'B' if self.byte(2) == Some(b'{') => {
                return Err("Java's \\b{g} grapheme boundary isn't read");
            }
            b'b' | b'B' => {
                self.boundary = true;
                let text = match (self.lookaround_boundary, letter) {
                    (false, b'b') => r"(?-u:\b)",
                    (false, _) => r"(?-u:\B)",
                    (true, b'b') => WORD_BOUNDARY_LOOKAROUND,
                    (true, _) => NOT_WORD_BOUNDARY_LOOKAROUND,
                };
                self.push(text, 2);
            }
            b'G' => return Err("Java's \\G, the end of the last match, isn't read"),
            b'X' => return Err("Java's \\X grapheme cluster isn't read"),
            b'N' => return Err("Java's \\N{name} named character isn't read"),
            _ => {
                return Err(
                    "a backslash before a letter or digit Java's regex has no escape \
                            for, or one this dialect doesn't read",
                );
            }
        }
        Ok(())
    }

    /// Write `\h \H \v \V` as a bracketed class, so `&&` in a class takes it
    /// whole.
    fn space(&mut self, letter: u8) {
        let set = if matches!(letter, b'h' | b'H') {
            JAVA_H
        } else {
            JAVA_V
        };
        let caret = if letter.is_ascii_uppercase() { "^" } else { "" };
        let class = format!("[{caret}{set}]");
        self.push(&class, 2);
    }

    /// Read `\Q...\E`, or to the end, writing each character as itself.
    /// Returns whether it wrote any.
    fn quote(&mut self) -> bool {
        let text = &self.src[self.at + 2..];
        let end = text.find("\\E").unwrap_or(text.len());
        let quoted = &text[..end];
        for c in quoted.chars() {
            literal(c, &mut self.out);
        }
        let wrote = !quoted.is_empty();
        self.at += 2 + end + if end < text.len() { 2 } else { 0 };
        wrote
    }

    /// Read `\p{name}`, `\P{name}`, `\pL` or `\PL`.
    fn property(&mut self, in_class: bool) -> Result<(), &'static str> {
        let negated = self.byte(1) == Some(b'P');
        let (name, width) = if self.byte(2) == Some(b'{') {
            let close = self.rest()[3..].find('}').ok_or("a \\p{ with no }")?;
            (&self.rest()[3..3 + close], 4 + close)
        } else {
            match self.byte(2) {
                Some(c) if c.is_ascii_alphabetic() => (&self.rest()[2..3], 3),
                _ => return Err("a \\p with no name after it"),
            }
        };
        let class = java_property(name, negated, in_class)?;
        self.property = true;
        self.push(&class, width);
        Ok(())
    }

    /// Read `\n`, `\nn` and on: Java takes the first digit, then each next
    /// digit while the number still names a group opened before it.
    fn backreference(&mut self) {
        let digits = self.rest().as_bytes()[1..]
            .iter()
            .take_while(|d| d.is_ascii_digit())
            .count();
        let mut number = usize::from(self.rest().as_bytes()[1] - b'0');
        let mut len = 1;
        while len < digits {
            let longer = number * 10 + usize::from(self.rest().as_bytes()[1 + len] - b'0');
            if longer > self.groups {
                break;
            }
            number = longer;
            len += 1;
        }
        // The group keeps a digit after it from joining the number.
        let text = format!(r"(?:\{number})");
        self.backtrack = Some(BACKREFERENCE);
        self.push(&text, 1 + len);
    }

    /// Read `\k<name>`.
    fn named_backreference(&mut self) -> Result<(), &'static str> {
        if self.byte(2) != Some(b'<') {
            return Err("Java's \\k needs a group name in <>");
        }
        let name = group_name(&self.rest()[3..])?;
        let text = format!(r"(?:\k<{name}>)");
        self.backtrack = Some(BACKREFERENCE);
        self.push(&text, 4 + name.len());
        Ok(())
    }

    /// Read a class from its `[` to its `]`, nested classes and `&&`
    /// included. The regex crate's `--` and `~~` are refused, as are a `-`
    /// either engine could read as a range or an operator, and a nested
    /// class inside a negated one, where Java's negation reads differently.
    fn class(&mut self) -> Result<(), &'static str> {
        self.enter()?;
        self.at += 1;
        let negated = self.byte(0) == Some(b'^');
        if negated {
            self.at += 1;
        }
        self.out.push_str(if negated { "[^" } else { "[" });
        let mut last = Item::Start;
        loop {
            let Some(b) = self.byte(0) else {
                return Err("a [ with no ] to close it");
            };
            last = match b {
                b']' if last != Item::Start => break,
                b'[' if negated => {
                    return Err("a class nested in a negated class, which Java reads \
                                differently: write the negation inside the nested class");
                }
                b'[' => {
                    self.class()?;
                    Item::Set
                }
                b'&' if self.byte(1) == Some(b'&') => self.and(last, negated)?,
                b'~' if self.byte(1) == Some(b'~') => {
                    return Err("~~ in a class, which the regex crate reads as symmetric \
                                difference: escape the ~");
                }
                b'-' if last != Item::Start && self.byte(1) != Some(b']') => {
                    return Err(
                        "a - in a class after a range, a class or &&, which Java and \
                                the regex crate read differently: escape it as \\-",
                    );
                }
                b'\\' => self.class_escape()?,
                _ => {
                    let c = self.rest().chars().next().unwrap_or_default();
                    self.at += c.len_utf8();
                    self.class_char(c)?
                }
            };
        }
        self.depth -= 1;
        self.push("]", 1);
        Ok(())
    }

    /// Whether a quantifier starts `ahead` bytes on.
    fn quantified(&self, ahead: usize) -> bool {
        matches!(self.byte(ahead), Some(b'*' | b'+' | b'?' | b'{'))
    }

    /// Read a group's `)`. A repeated group holding a `\R` is refused, and
    /// the `\R` counts for the group around it too.
    fn close_group(&mut self) -> Result<(), &'static str> {
        self.depth = self.depth.saturating_sub(1);
        let linebreak = self.linebreaks.pop().unwrap_or(false);
        if linebreak && self.quantified(1) {
            return Err(LINEBREAK_REPEATED);
        }
        if linebreak && let Some(outer) = self.linebreaks.last_mut() {
            *outer = true;
        }
        self.push(")", 1);
        self.last_group = self.opened.pop();
        Ok(())
    }

    /// Count one more group or class open, refusing past [`NEST_LIMIT`].
    const fn enter(&mut self) -> Result<(), &'static str> {
        self.depth += 1;
        if self.depth > NEST_LIMIT {
            return Err(TOO_DEEP);
        }
        Ok(())
    }

    /// Read `&&`, which needs a class on both sides.
    fn and(&mut self, last: Item, negated: bool) -> Result<Item, &'static str> {
        if matches!(last, Item::Start | Item::And) || self.byte(2) == Some(b']') {
            return Err("an && with no class on one side, which Java reads loosely");
        }
        if negated {
            return Err("an && in a negated class, which Java reads differently");
        }
        self.push("&&", 2);
        Ok(Item::And)
    }

    /// Read an escape in a class.
    fn class_escape(&mut self) -> Result<Item, &'static str> {
        if let Some((c, width)) = escaped_char(self.rest())? {
            self.at += width;
            return self.class_char(c);
        }
        let Some(letter) = self.byte(1) else {
            return Err("a pattern can't end in a backslash");
        };
        match letter {
            b'Q' => {
                self.quote();
                if self.byte(0) == Some(b'-') && self.byte(1) != Some(b']') {
                    return Err("a range from a \\Q...\\E quote, which isn't read");
                }
                return Ok(Item::Char);
            }
            b'E' => {
                self.at += 2;
                return Ok(Item::Char);
            }
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                let class = &self.rest()[..2];
                self.push(class, 2);
            }
            b'h' | b'H' | b'v' | b'V' => self.space(letter),
            b'p' | b'P' => self.property(true)?,
            _ => {
                return Err(
                    "an escape Java doesn't read in a class, such as \\R, \\Z, \\b or \
                            a backreference",
                );
            }
        }
        if self.byte(0) == Some(b'-') && self.byte(1) != Some(b']') {
            return Err(
                "a class escape such as \\v or \\h as a range end, which Java reads \
                        as a single character",
            );
        }
        Ok(Item::Set)
    }

    /// Write `c`, read already, and the range it opens when a `-` follows.
    fn class_char(&mut self, c: char) -> Result<Item, &'static str> {
        literal(c, &mut self.out);
        let next = match (self.byte(0), self.byte(1)) {
            (Some(b'-'), Some(next)) if next != b']' => next,
            _ => return Ok(Item::Char),
        };
        let end = match next {
            b'-' => return Err("-- in a class, which the regex crate reads as set difference"),
            b'[' => return Err("a - before a nested class, which Java reads as a literal"),
            b'\\' => {
                let Some((end, width)) = escaped_char(&self.rest()[1..])? else {
                    return Err(
                        "a class escape such as \\v or \\h as a range end, which Java \
                                reads as a single character",
                    );
                };
                self.at += 1 + width;
                end
            }
            _ => {
                let end = self.rest()[1..].chars().next().unwrap_or_default();
                self.at += 1 + end.len_utf8();
                end
            }
        };
        self.out.push('-');
        literal(end, &mut self.out);
        Ok(Item::Range)
    }
}

/// A Java group name, `[A-Za-z][A-Za-z0-9]*`, at the start of `text` and
/// closed by `>`.
fn group_name(text: &str) -> Result<&str, &'static str> {
    let len = text.bytes().take_while(u8::is_ascii_alphanumeric).count();
    let name = &text[..len];
    if !name.starts_with(|c: char| c.is_ascii_alphabetic())
        || text.as_bytes().get(len) != Some(&b'>')
    {
        return Err("a Java group name is an ASCII letter then letters and digits, closed by >");
    }
    Ok(name)
}

/// The one character the escape at the start of `text` stands for and the
/// escape's length, or `None` when it stands for something else.
fn escaped_char(text: &str) -> Result<Option<(char, usize)>, &'static str> {
    let b = text.as_bytes();
    let Some(&letter) = b.get(1) else {
        return Ok(None);
    };
    let simple = match letter {
        b't' => '\t',
        b'n' => '\n',
        b'r' => '\r',
        b'f' => '\u{c}',
        b'a' => '\u{7}',
        b'e' => '\u{1b}',
        b'x' => return hex_escape(text).map(Some),
        b'u' => return unicode_escape(text).map(Some),
        b'0' => return octal_escape(b).map(Some),
        b'c' => {
            return match b.get(2) {
                Some(&x) if x.is_ascii() => Ok(Some((char::from(x ^ 0x40), 3))),
                _ => Err("Java's \\c needs an ASCII character after it"),
            };
        }
        _ if letter.is_ascii_alphanumeric() => return Ok(None),
        _ => {
            let c = text[1..].chars().next().unwrap_or_default();
            return Ok(Some((c, 1 + c.len_utf8())));
        }
    };
    Ok(Some((simple, 2)))
}

/// `\xhh` or `\x{h...h}`.
fn hex_escape(text: &str) -> Result<(char, usize), &'static str> {
    let b = text.as_bytes();
    let (digits, width) = if b.get(2) == Some(&b'{') {
        let close = text[3..].find('}').ok_or("a \\x{ with no }")?;
        (&text[3..3 + close], 4 + close)
    } else {
        (text.get(2..4).unwrap_or_default(), 4)
    };
    let valid = !digits.is_empty() && digits.bytes().all(|d| d.is_ascii_hexdigit());
    let value = if valid {
        u32::from_str_radix(digits, 16).ok()
    } else {
        None
    };
    let c = value
        .and_then(char::from_u32)
        .ok_or("Java's \\x needs two hex digits, or hex digits naming a character in {}")?;
    Ok((c, width))
}

/// `\uhhhh`, and a surrogate pair written as two of them.
fn unicode_escape(text: &str) -> Result<(char, usize), &'static str> {
    let unit = |at: usize| {
        text.get(at..at + 4)
            .filter(|d| d.bytes().all(|x| x.is_ascii_hexdigit()))
            .and_then(|d| u32::from_str_radix(d, 16).ok())
    };
    let first = unit(2).ok_or("Java's \\u needs four hex digits")?;
    if let Some(c) = char::from_u32(first) {
        return Ok((c, 6));
    }
    let low = text
        .get(6..8)
        .filter(|u| *u == "\\u")
        .and_then(|_| unit(8))
        .filter(|low| (0xDC00..=0xDFFF).contains(low));
    match low {
        Some(low) if (0xD800..=0xDBFF).contains(&first) => {
            let c = char::from_u32(0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00))
                .ok_or("a \\u surrogate pair that names no character")?;
            Ok((c, 12))
        }
        _ => Err("a \\u surrogate without its other half"),
    }
}

/// `\0n`, `\0nn` or `\0mnn` with m at most 3, the longest that fits.
fn octal_escape(b: &[u8]) -> Result<(char, usize), &'static str> {
    let octal = |at: usize| b.get(at).filter(|d| (b'0'..=b'7').contains(*d)).copied();
    let Some(first) = octal(2) else {
        return Err("Java's \\0 needs an octal digit after it");
    };
    let mut value = u32::from(first - b'0');
    let mut len = 1;
    if let Some(second) = octal(3) {
        value = value * 8 + u32::from(second - b'0');
        len = 2;
        if first <= b'3'
            && let Some(third) = octal(4)
        {
            value = value * 8 + u32::from(third - b'0');
            len = 3;
        }
    }
    let c = char::from_u32(value).unwrap_or_default();
    Ok((c, 2 + len))
}

/// Write `c` so the regex crate reads it as that one character, in a class or
/// out: ASCII punctuation, space and controls as `\x{..}`.
pub(super) fn literal(c: char, out: &mut String) {
    if c.is_ascii_alphanumeric() || !c.is_ascii() {
        out.push(c);
    } else {
        let _ = write!(out, "\\x{{{:X}}}", u32::from(c));
    }
}

/// Why a flag group's letters can't be read the Java way, if they can't.
fn java_flag_refusal(flags: &[u8]) -> Option<&'static str> {
    flags.iter().find_map(|f| match f {
        b's' => None,
        b'i' => Some(
            "Java's (?i) folds ASCII alone: only a (?i) on its own at the start of the pattern \
             is read, so move the flag there",
        ),
        b'u' => Some("Java's (?u) folds case by Java's own Unicode rules, which aren't read"),
        b'U' => Some(
            "Java's (?U) makes the classes Unicode, where the regex crate's swaps greed: \
             build without the Java dialect and write the classes as wanted",
        ),
        b'd' => Some("Java's (?d) UNIX_LINES isn't read: drop it"),
        b'm' => Some(
            "Java's (?m) also holds ^ and $ at \\r, U+0085, U+2028 and U+2029: drop the m flag",
        ),
        b'x' => Some("Java's (?x) isn't read: drop it and its comments"),
        b'c' => Some("Java's (?c) canonical equivalence isn't read"),
        _ => Some("a flag Java's regex doesn't have"),
    })
}

/// Java's `\p{name}`, negated when `negated`, written the regex crate's way.
///
/// Three namespaces, each by allowlist: the bare POSIX names are ASCII, the
/// general categories and `Is` scripts are Unicode as in the regex crate, and
/// anything else, the `Is` POSIX names, binary properties, blocks and most
/// `java` names among them, is refused.
fn java_property(name: &str, negated: bool, in_class: bool) -> Result<String, &'static str> {
    let p = if negated { 'P' } else { 'p' };
    if let Some((_, class)) = JAVA_POSIX.iter().find(|(java, _)| *java == name) {
        let caret = if negated { "^" } else { "" };
        return Ok(if in_class {
            format!("[:{caret}{class}:]")
        } else {
            format!("[[:{caret}{class}:]]")
        });
    }
    match name {
        "javaLowerCase" => return Ok(format!("\\{p}{{Lowercase}}")),
        "javaUpperCase" => return Ok(format!("\\{p}{{Uppercase}}")),
        _ if name.starts_with("java") => return Err("this \\p{java...} class isn't read"),
        _ if name.starts_with("In") || name.starts_with("blk=") || name.starts_with("block=") => {
            return Err("Java's Unicode block classes, \\p{In...}, aren't read");
        }
        _ => {}
    }
    let found = match name.split_once('=') {
        Some(("gc" | "general_category", value)) => category(value),
        Some(("sc" | "script", value)) => script(value),
        Some(_) => None,
        None => match name.strip_prefix("Is") {
            Some(base)
                if JAVA_POSIX
                    .iter()
                    .any(|(java, _)| java.eq_ignore_ascii_case(base)) =>
            {
                return Err(
                    "Java's \\p{Is...} POSIX names are Unicode classes of Java's own, \
                            which aren't read: use the ASCII \\p{Alpha} form or a category",
                );
            }
            Some(base) => category(base).or_else(|| script(base)),
            None => category(name),
        },
    };
    found
        .map(|canonical| format!("\\{p}{{{canonical}}}"))
        .ok_or("a \\p{...} name outside the categories and scripts the Java dialect reads")
}

fn category(name: &str) -> Option<&'static str> {
    JAVA_CATEGORIES.iter().find(|c| **c == name).copied()
}

fn script(name: &str) -> Option<&'static str> {
    JAVA_SCRIPTS
        .iter()
        .find(|s| s.eq_ignore_ascii_case(name))
        .copied()
}
