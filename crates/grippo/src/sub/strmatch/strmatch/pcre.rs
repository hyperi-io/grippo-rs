// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/pcre.rs
// Purpose:   Read a PCRE2 pattern as pcre2test reads it, or refuse it by name
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED
//
// AUTOPOSSTAB is copied from PCRE2 10.49, src/pcre2_auto_possess.c lines 75-93, which is
// BSD-3-Clause, Copyright (c) 1997-2007 University of Cambridge and (c) 2007-2024 Philip Hazel.
// The notice is in LICENSES/pcre2-BSD-3-Clause.txt.

//! The PCRE2 dialect: a pattern read in UTF mode without UCP, with the
//! default newline (LF) and `\R` as every Unicode line break. The pass reads
//! an allowlist of PCRE2's grammar and writes the regex crate's syntax, or
//! `fancy-regex`'s for what only backtracking reads. Anything outside the
//! list is refused with the construct's name.

use std::sync::LazyLock;

use regex_syntax::hir::{Hir, HirKind, Look};

use super::charset::{self, Set};
use super::dialect::{
    self, ATOMIC, BACKREFERENCE, JAVA_CATEGORIES, JAVA_SCRIPTS, LOOKAROUND, NEST_LIMIT, POSSESSIVE,
    Read, TOO_DEEP, literal,
};

/// The most a PCRE2 interval's count may be.
const INTERVAL_MAX: u32 = 65535;

/// Why a multi-line `^` that may end a match needs the backtracking tier.
const MULTILINE: &str = "a multi-line ^ that may end a match runs only on the backtracking tier, \
     since PCRE2's ^ skips the end after a final newline: turn on \
     StrMatcherBuilder::backtracking (the backtracking feature)";

/// Why `\R` needs the backtracking tier.
const LINEBREAK: &str = "\\R is atomic in PCRE2, which gives back nothing of a \\r\\n it took, \
     and only the backtracking tier reads that: turn on StrMatcherBuilder::backtracking (the \
     backtracking feature)";

/// Why a repeat PCRE2 makes possessive needs the backtracking tier.
const AUTO_POSSESSIVE: &str = "a repeat PCRE2 makes possessive, since it reads what follows as \
     sharing no character with it when some are shared, and only the backtracking tier reads \
     that: turn on StrMatcherBuilder::backtracking (the backtracking feature)";

/// Why a repeat PCRE2 may make possessive is refused.
const AUTO_POSSESSIVE_UNREAD: &str = "a repeat of ., \\R, \\S, \\h or \\v that PCRE2 may make \
     possessive, before a lookbehind's end, a possessive group or the end of a group PCRE2 \
     copies for a count such as {2} or {1,3}, which this dialect doesn't follow: write the \
     repeat as a possessive one, or the group another way";

/// Why a repeat PCRE2 may stop checking partway is refused.
const AUTO_POSSESSIVE_LIMIT: &str = "a repeat of ., \\R, \\S, \\h or \\v that PCRE2 may make \
     possessive, in a pattern long enough that PCRE2's check may stop at its 999-step limit \
     before it, which this dialect can't count exactly: write the repeat as a possessive one, \
     or split the pattern";

/// PCRE2's table of the character types a repeat of the row's type may be
/// made possessive before, a `1` where it may. Rows and columns are, in
/// order: `\D \d \S \s \W \w . .(s) \C \P \p \R \H \h \V \v \X`, and the
/// columns go on with `\Z \z $ $(m)`.
#[rustfmt::skip]
const AUTOPOSSTAB: [[u8; 21]; 17] = [
/* \D \d \S \s \W \w  . .+ \C \P \p \R \H \h \V \v \X \Z \z  $ $M */
  [ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* \D */
  [ 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1 ],  /* \d */
  [ 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1 ],  /* \S */
  [ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* \s */
  [ 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* \W */
  [ 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1 ],  /* \w */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* .  */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* .+ */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* \C */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ],  /* \P */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 ],  /* \p */
  [ 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0 ],  /* \R */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0 ],  /* \H */
  [ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0 ],  /* \h */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0 ],  /* \V */
  [ 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0 ],  /* \v */
  [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 ],  /* \X */
];

/// AUTOPOSSTAB's index for `.`, and for `.` under the s flag.
const ANY: usize = 6;
const ALL_ANY: usize = 7;
/// AUTOPOSSTAB's index for `\S`.
const NOT_SPACE: usize = 2;
/// AUTOPOSSTAB's index for `\R`.
const ANY_NEWLINE: usize = 11;
/// AUTOPOSSTAB's column for `\Z`, then `\z`, `$` and `$` under the m flag.
const END_OR_NEWLINE: usize = 17;
const END: usize = 18;
const DOLLAR: usize = 19;

/// How many walk steps the repeats of one pattern may take: PCRE2's
/// `rec_limit` of 1000 lets 999 through, and a repeat past them stays plain.
const WALK_LIMIT: u32 = 999;

/// A walk count past [`WALK_LIMIT`], for one that can't be bounded.
const UNBOUNDED: u64 = WALK_LIMIT as u64 + 1;

/// AUTOPOSSTAB's index for the class escape `letter`.
const fn type_index(letter: u8) -> usize {
    match letter {
        b'D' => 0,
        b'd' => 1,
        b'S' => 2,
        b's' => 3,
        b'W' => 4,
        b'w' => 5,
        b'H' => 12,
        b'h' => 13,
        b'V' => 14,
        _ => 15,
    }
}

/// The characters AUTOPOSSTAB's type `t` matches, `None` for one this
/// dialect doesn't read or an anchor.
fn type_set(t: usize) -> Option<Set> {
    match t {
        0..=5 => Some(space_set(b"DdSsWw"[t])),
        ANY => Some(charset::negated(charset::single('\n'))),
        ALL_ANY => Some(charset::negated(Set::empty())),
        ANY_NEWLINE => Some(charset::vertical_space()),
        12..=15 => Some(space_set(b"HhVv"[t - 12])),
        _ => None,
    }
}

/// Whether two sets share a character.
fn meet(a: &Set, b: &Set) -> bool {
    let mut both = a.clone();
    both.intersect(b);
    both.iter().next().is_some()
}

/// The AUTOPOSSTAB cells whose two types share a character, where a
/// possessive repeat matches differently.
static OVERLAPS: LazyLock<[[bool; 21]; 17]> = LazyLock::new(|| {
    let sets: Vec<Option<Set>> = (0..21).map(type_set).collect();
    let mut cells = [[false; 21]; 17];
    for (row, cells) in cells.iter_mut().enumerate() {
        for (column, cell) in cells.iter_mut().enumerate() {
            *cell = AUTOPOSSTAB[row][column] == 1
                && matches!((&sets[row], &sets[column]), (Some(a), Some(b)) if meet(a, b));
        }
    }
    cells
});

/// What an item is to PCRE2's possessive check.
enum Op {
    /// A character type, by its AUTOPOSSTAB index.
    Type(usize),
    /// A literal character, with its other cases under the i flag.
    Chars(Set),
    /// A class of more than one character, all ASCII white space.
    Spaces,
    /// Anything else, which the check never reads past.
    Other,
}

/// How a group is repeated, for PCRE2's possessive check.
#[derive(Clone, Copy)]
enum Rep {
    /// A count with an upper bound, as `?` or `{1,3}`.
    Once,
    /// A count with none, as `+` or `{2,}`.
    Many,
    /// `{0}`.
    Zero,
    /// A possessive group.
    Unread,
}

/// What kind of group a `(` opens.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    Atomic,
    Ahead,
    Behind,
}

/// The reader's record of the pattern, for PCRE2's possessive check.
enum Tok {
    /// An item, `empty` when its repeat can match nothing.
    Item { op: Op, empty: bool },
    /// A group's `(`, with the index of its `)`, whether it may be skipped,
    /// how it is repeated, whether PCRE2 copies it for its count and how
    /// many copies it writes at most.
    Open {
        kind: Kind,
        close: usize,
        zero: bool,
        rep: Rep,
        copied: bool,
        copies: u64,
    },
    /// A `|`, and the index of its group's `(`, `None` at the top.
    Alt { open: Option<usize> },
    /// A group's `)`, and the index of its `(`.
    Close { open: usize },
}

/// A repeated item that isn't possessive, which PCRE2's check may walk from.
struct Repeat {
    /// Its item's index.
    tok: usize,
    /// The end of its quantifier in the output.
    end: usize,
    lazy: bool,
    /// Its count has a range, as `+` or `{2,5}` do and `{3}` doesn't.
    variable: bool,
}

/// What PCRE2's check of a repeat finds.
enum Walk {
    /// The repeat stays as written.
    No,
    /// PCRE2 makes the repeat possessive, `true` when a cell whose types
    /// share a character took part.
    Yes(bool),
    /// The check reached a part this dialect doesn't follow.
    Unread,
}

/// Whether PCRE2 reads `op` as sharing no character with the repeated
/// type `base`, and if so whether the two do share one. A port of the
/// character tests in `compare_opcodes`, `src/pcre2_auto_possess.c`.
fn apart(base: usize, op: &Op) -> Option<bool> {
    match op {
        Op::Type(t) => (AUTOPOSSTAB[base][*t] == 1).then(|| OVERLAPS[base][*t]),
        Op::Chars(chars) => match type_set(base) {
            Some(set) if base != ANY && base != ALL_ANY && !meet(&set, chars) => Some(false),
            _ => None,
        },
        Op::Spaces => (base == NOT_SPACE).then_some(false),
        Op::Other => None,
    }
}

/// PCRE2's walk from one repeat over what can follow it.
struct Walker<'t> {
    toks: &'t [Tok],
    /// The repeat's token.
    from: usize,
    /// The repeated type, or `None` for the widest walk, which reads every
    /// item as sharing no character with the repeat.
    base: Option<usize>,
    lazy: bool,
    steps: &'t mut u32,
}

impl Walker<'_> {
    /// A port of `compare_opcodes`, `src/pcre2_auto_possess.c`, from the token
    /// at `at`.
    fn walk(&mut self, mut at: usize) -> Walk {
        if *self.steps == 0 {
            return Walk::No;
        }
        *self.steps -= 1;
        let (mut entered, mut overlap) = (false, false);
        // Each copied group's `(` the walk went back to, and the steps left then.
        let mut passes: Vec<(usize, u32)> = Vec::new();
        loop {
            let Some(tok) = self.toks.get(at) else {
                return if self.lazy {
                    Walk::No
                } else {
                    Walk::Yes(overlap)
                };
            };
            match tok {
                Tok::Alt { open: None } => at = self.toks.len(),
                Tok::Alt { open: Some(open) } => match self.toks.get(*open) {
                    Some(Tok::Open { close, .. }) => at = *close,
                    _ => return Walk::Unread,
                },
                Tok::Close { open } => {
                    let Some(Tok::Open {
                        kind, rep, copied, ..
                    }) = self.toks.get(*open)
                    else {
                        return Walk::Unread;
                    };
                    // The `)` of a group around the repeat that PCRE2 copies for its count.
                    let copy = *copied && (*open..at).contains(&self.from);
                    let stop = self.lazy || (entered && *kind != Kind::Plain);
                    match (rep, kind) {
                        (Rep::Unread, _) => return Walk::Unread,
                        _ if stop => return Walk::No,
                        // A plain copy's `)` leads into the next copy, and PCRE2
                        // reads the repeat in each copy apart.
                        (_, Kind::Plain) if copy => {
                            if self.base.is_some() {
                                return Walk::Unread;
                            }
                            // A pass through a copy that took no steps takes none
                            // in every later copy, so the walk leaves after the last.
                            let left = *self.steps;
                            match passes.iter_mut().find(|(o, _)| o == open) {
                                Some((_, was)) if *was == left => {
                                    if matches!(rep, Rep::Many) {
                                        return Walk::No;
                                    }
                                    at += 1;
                                }
                                Some((_, was)) => {
                                    *was = left;
                                    at = *open;
                                }
                                None => {
                                    passes.push((*open, left));
                                    at = *open;
                                }
                            }
                        }
                        // The copies of `(?>...){2,}` end at an atomic `)` and the
                        // last at a repeating one, which PCRE2 reads differently.
                        (Rep::Many, Kind::Atomic | Kind::Ahead) if copy => return Walk::Unread,
                        // PCRE2 doesn't walk past a repeating `)`.
                        (Rep::Many, _) => return Walk::No,
                        (_, Kind::Plain) => at += 1,
                        (_, Kind::Atomic | Kind::Ahead) => return Walk::Yes(overlap),
                        (_, Kind::Behind) => return Walk::Unread,
                    }
                }
                Tok::Open {
                    kind,
                    close,
                    zero,
                    rep,
                    ..
                } => {
                    match (rep, kind) {
                        (Rep::Unread, _) => return Walk::Unread,
                        (Rep::Zero, _) | (_, Kind::Ahead | Kind::Behind) => return Walk::No,
                        _ => {}
                    }
                    let (open, close) = (at, *close);
                    if *zero {
                        match self.walk(close + 1) {
                            Walk::Yes(o) => overlap |= o,
                            other => return other,
                        }
                    }
                    let mut start = open + 1;
                    for i in open + 1..close {
                        if matches!(self.toks[i], Tok::Alt { open: Some(o) } if o == open) {
                            match self.walk(start) {
                                Walk::Yes(o) => overlap |= o,
                                other => return other,
                            }
                            start = i + 1;
                        }
                    }
                    entered = true;
                    at = start;
                }
                Tok::Item { op, empty } => {
                    let Some(o) = self.base.map_or(Some(false), |base| apart(base, op)) else {
                        return Walk::No;
                    };
                    overlap |= o;
                    if !empty {
                        return Walk::Yes(overlap);
                    }
                    at += 1;
                }
            }
        }
    }
}

/// A quantifier's counts and suffix.
struct Count {
    min: u32,
    /// `None` when unbounded.
    max: Option<u32>,
    lazy: bool,
    possessive: bool,
}

/// Flags a pattern can switch with `(?...)`.
#[derive(Clone, Copy, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one switch per flag a pattern can set"
)]
struct Flags {
    i: bool,
    m: bool,
    s: bool,
    x: bool,
}

/// What the reader holds for a group that is open.
struct Open {
    /// The flags in force outside the group, back again at its `)`.
    outer: Flags,
    kind: Kind,
    /// The capture group's number, `0` for a group that isn't one.
    number: usize,
    /// The index of its `(` token.
    tok: usize,
}

/// A class member, read one at a time.
enum Member {
    /// One character, which a `-` may make a range start.
    Char(char),
    /// A set, whole: a class escape, a property or a POSIX class.
    Set(Set),
    /// Nothing, such as an `\E`.
    None,
}

/// `pattern` in PCRE2's syntax rewritten to the regex crate's, a lookaround
/// `^` taking a lone `\r` as a line end too when `crlf`.
pub(super) fn syntax(pattern: &str, crlf: bool) -> Result<Read, &'static str> {
    let (first, seen) = read(pattern, Asserts::default(), crlf)?;
    let fancy = first.backtrack.is_some();
    let caret = seen.caret && (fancy || caret_ends(&first.text));
    let looks = Asserts {
        boundary: seen.boundary && (fancy || caret),
        caret,
    };
    let mut read = if looks.boundary || looks.caret {
        read(pattern, looks, crlf)?.0
    } else {
        first
    };
    check_empty_retry(&mut read)?;
    Ok(read)
}

/// Refuse a pattern that can match empty where PCRE2's search would try
/// again for a non-empty match at the place it found an empty one. A pattern
/// that is its own proxy and runs on the linear tiers is left to the
/// engine's parse, marked in `read`.
pub(super) fn check_empty_retry(read: &mut Read) -> Result<(), &'static str> {
    let proxy = proxy_of(&read.text);
    if read.backtrack.is_none() && proxy == read.text {
        read.empty_retry = true;
        return Ok(());
    }
    refuse_empty_retry(&proxy)
}

/// [`check_empty_retry`] on `proxy` now.
pub(super) fn refuse_empty_retry(proxy: &str) -> Result<(), &'static str> {
    let hir = regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(proxy)
        .map_err(|_| dialect::EMPTY_RETRY)?;
    if dialect::retries_empty(&hir) {
        return Err(dialect::EMPTY_RETRY);
    }
    Ok(())
}

/// `text`, written for fancy-regex, as the regex crate can parse it with the
/// same shortest match: lookaround repeated zero times, atomic groups plain,
/// possessive repeats greedy and backreferences empty. The reader writes
/// every literal ASCII punctuation as `\x{..}`, so a bare `*`, `+` or `?` is a
/// quantifier.
pub(super) fn proxy_of(text: &str) -> String {
    proxy_with(text, None)
}

/// What a JavaScript check needs from [`proxy_with`] beyond [`proxy_of`].
pub(super) struct JsProxy<'a> {
    /// The text for a backreference to the group it names, `1` or `k<name>`.
    pub(super) backref: &'a dyn Fn(&str) -> &'static str,
    /// The text after a lookaround that holds a capture, given the body's
    /// start and whether the lookaround is negative.
    pub(super) marker: &'a dyn Fn(usize, bool) -> &'static str,
    /// Where the text starts in the whole pattern, added to every range.
    pub(super) offset: usize,
    /// Gets the byte range of every lookaround body in the text, at any
    /// depth, innermost first.
    pub(super) bodies: &'a mut Vec<std::ops::Range<usize>>,
}

/// [`proxy_of`], or with `js` each backreference written as its `backref`, each
/// lookaround body's range kept, and its `marker` after a lookaround holding a
/// capture, so a check still sees that capture.
pub(super) fn proxy_with(text: &str, mut js: Option<JsProxy<'_>>) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut look: Vec<Option<(usize, bool, bool)>> = Vec::new();
    let mark_captures = |look: &mut Vec<Option<(usize, bool, bool)>>| {
        for (_, _, captures) in look.iter_mut().flatten() {
            *captures = true;
        }
    };
    let (mut i, mut after_quantifier) = (0, false);
    while i < b.len() {
        let was_quantifier = std::mem::take(&mut after_quantifier);
        match b[i] {
            b'\\' => {
                let end = if b.get(i + 1) == Some(&b'x') && b.get(i + 2) == Some(&b'{') {
                    text[i..].find('}').map_or(b.len(), |n| i + n + 1)
                } else {
                    i + 2
                };
                out.push_str(&text[i..end.min(b.len())]);
                i = end;
            }
            b'[' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b']' {
                    j += if b[j] == b'\\' && b.get(j + 1) == Some(&b'x') {
                        text[j..].find('}').map_or(b.len() - j, |n| n + 1)
                    } else {
                        1
                    };
                }
                out.push_str(&text[i..(j + 1).min(b.len())]);
                i = j + 1;
            }
            b'(' => {
                let rest = &text[i..];
                if rest.starts_with("(?:\\")
                    && (rest[4..].starts_with(|c: char| c.is_ascii_digit())
                        || rest[4..].starts_with("k<"))
                {
                    let close = rest.find(')').unwrap_or(rest.len() - 1);
                    out.push_str(
                        js.as_ref()
                            .map_or("(?:)", |js| (js.backref)(&rest[4..close])),
                    );
                    i += close + 1;
                    continue;
                }
                let lookaround = ["(?=", "(?!", "(?<=", "(?<!"]
                    .iter()
                    .find(|p| rest.starts_with(**p));
                if let Some(p) = lookaround {
                    out.push_str("(?:");
                    i += p.len();
                    look.push(Some((i, p.contains('!'), false)));
                } else if rest.starts_with("(?>") {
                    out.push_str("(?:");
                    look.push(None);
                    i += 3;
                } else if rest.starts_with("(?") {
                    let end = rest.find([')', ':', '>']).map_or(rest.len(), |n| n + 1);
                    out.push_str(&rest[..end]);
                    if !rest[..end].ends_with(')') {
                        look.push(None);
                    }
                    if rest.starts_with("(?<") || rest.starts_with("(?P<") {
                        mark_captures(&mut look);
                    }
                    i += end;
                } else {
                    out.push('(');
                    mark_captures(&mut look);
                    look.push(None);
                    i += 1;
                }
            }
            b')' => {
                if let Some((start, negative, captures)) = look.pop().flatten() {
                    out.push_str("){0}");
                    if let Some(js) = js.as_mut() {
                        js.bodies.push(js.offset + start..js.offset + i);
                        if captures {
                            out.push_str((js.marker)(js.offset + start, negative));
                        }
                    }
                } else {
                    out.push(')');
                }
                i += 1;
            }
            b'+' if was_quantifier => i += 1,
            b'?' if was_quantifier => {
                out.push('?');
                i += 1;
            }
            c @ (b'*' | b'+' | b'?') => {
                out.push(char::from(c));
                after_quantifier = true;
                i += 1;
            }
            b'}' => {
                out.push('}');
                after_quantifier = true;
                i += 1;
            }
            _ => {
                let c = text[i..].chars().next().unwrap_or_default();
                out.push(c);
                i += c.len_utf8();
            }
        }
    }
    out
}

/// The assertions the regex crate reads differently from fancy-regex or
/// PCRE2, which a second read may write as lookaround.
#[derive(Clone, Copy, Default)]
struct Asserts {
    /// `\b` or `\B`: fancy-regex refuses `(?-u:\b)`.
    boundary: bool,
    /// A multi-line `^`: the regex crate's takes the end after a final newline.
    caret: bool,
}

/// Whether `text`, in the regex crate's syntax, can match to a multi-line `^`
/// with nothing after it, where that `^` may stand at the end.
fn caret_ends(text: &str) -> bool {
    fn ends(hir: &Hir) -> bool {
        let empty = |h: &Hir| h.properties().minimum_len() == Some(0);
        match hir.kind() {
            HirKind::Look(look) => *look == Look::StartLF,
            HirKind::Concat(parts) => {
                (0..parts.len()).any(|i| ends(&parts[i]) && parts[i + 1..].iter().all(empty))
            }
            HirKind::Alternation(branches) => branches.iter().any(ends),
            HirKind::Repetition(r) => r.max != Some(0) && ends(&r.sub),
            HirKind::Capture(c) => ends(&c.sub),
            HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) => false,
        }
    }
    regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(text)
        .map_or(true, |hir| ends(&hir))
}

/// `pattern` read once, writing `looks` as lookaround, and the assertions it
/// has.
fn read(pattern: &str, looks: Asserts, crlf: bool) -> Result<(Read, Asserts), &'static str> {
    let mut p = Pcre {
        toks: Vec::new(),
        repeats: Vec::new(),
        looks,
        crlf,
        seen: Asserts::default(),
        src: pattern,
        at: 0,
        out: String::with_capacity(pattern.len() + 16),
        flags: Flags::default(),
        open: Vec::new(),
        closed: Vec::new(),
        names: Vec::new(),
        backtrack: None,
    };
    p.sequence()?;
    if !p.open.is_empty() {
        return Err("a ( with no ) to close it");
    }
    p.possess()?;
    Ok((
        Read {
            text: p.out,
            backtrack: p.backtrack,
            empty_retry: false,
        },
        p.seen,
    ))
}

struct Pcre<'p> {
    /// The pattern as PCRE2's possessive check reads it.
    toks: Vec<Tok>,
    /// The repeats the check may make possessive.
    repeats: Vec<Repeat>,
    /// The assertions to write as lookaround.
    looks: Asserts,
    /// The assertions read.
    seen: Asserts,
    /// A lone `\r` also ends a line.
    crlf: bool,
    src: &'p str,
    at: usize,
    out: String,
    flags: Flags,
    open: Vec<Open>,
    /// For each capture group opened, whether it has closed.
    closed: Vec<bool>,
    /// A name and its group's number, for each named group opened.
    names: Vec<(&'p str, usize)>,
    backtrack: Option<&'static str>,
}

impl<'p> Pcre<'p> {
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

    /// Write `set` so no `(?i)` around it folds it again.
    fn push_set(&mut self, set: &Set) {
        if self.flags.i {
            self.out.push_str(&charset::render_exact(set));
        } else {
            self.out.push_str(&charset::render(set));
        }
    }

    fn need_backtracking(&mut self, why: &'static str) {
        self.backtrack.get_or_insert(why);
    }

    /// Record an item for PCRE2's possessive check.
    fn item(&mut self, op: Op) {
        self.toks.push(Tok::Item { op, empty: false });
    }

    /// Record the literal `c`, with its other cases under the i flag.
    fn char_item(&mut self, c: char) {
        let set = charset::single(c);
        let set = if self.flags.i {
            charset::folded(set)
        } else {
            set
        };
        self.item(Op::Chars(set));
    }

    /// Record a `(` of `kind` and return its index.
    fn open_tok(&mut self, kind: Kind) -> usize {
        self.toks.push(Tok::Open {
            kind,
            close: 0,
            zero: false,
            rep: Rep::Once,
            copied: false,
            copies: 1,
        });
        self.toks.len() - 1
    }

    /// Apply the quantifier just read to the last item or group recorded.
    fn repeat_last(&mut self, count: &Count) {
        let index = self.toks.len().saturating_sub(1);
        match self.toks.last_mut() {
            Some(Tok::Item { .. }) if count.max == Some(0) => {
                self.toks.pop();
            }
            Some(Tok::Item { empty, .. }) => {
                *empty = count.min == 0;
                if !count.possessive && (count.min, count.max) != (1, Some(1)) {
                    self.repeats.push(Repeat {
                        tok: index,
                        end: self.out.len(),
                        lazy: count.lazy,
                        variable: count.max != Some(count.min),
                    });
                }
            }
            Some(Tok::Close { open }) => {
                let open = *open;
                // PCRE2 writes `{2,4}` as two copies then two optional ones,
                // which a repeat before the group reads as `{1}` would.
                let (zero, rep, copied) = match (count.min, count.max) {
                    _ if count.possessive => (false, Rep::Unread, false),
                    (0, Some(0)) => (true, Rep::Zero, false),
                    (min, Some(max)) => (min == 0, Rep::Once, max > 1),
                    (min, None) => (min == 0, Rep::Many, min > 1),
                };
                // `{n,}` is written as n copies, the last repeating, and `+` and
                // `*` as one.
                let most = count.max.unwrap_or(count.min);
                if let Some(Tok::Open {
                    zero: z,
                    rep: r,
                    copied: c,
                    copies,
                    ..
                }) = self.toks.get_mut(open)
                {
                    *z = zero;
                    *r = rep;
                    *c = copied;
                    *copies = u64::from(most.max(1));
                }
            }
            _ => {}
        }
    }

    /// Make possessive each repeat PCRE2 makes possessive where that
    /// changes what it matches, or refuse the pattern where the check
    /// can't be followed.
    ///
    /// PCRE2 walks from every repeat against one budget of 999 steps, and
    /// a repeat it reaches with none left stays plain. `before` bounds the
    /// steps taken before a repeat's first copy from below and `high` those
    /// before its last from above: one past `before` stays plain, one inside
    /// `high` is read exactly, and between them it's refused.
    fn possess(&mut self) -> Result<(), &'static str> {
        let (copies, outer) = self.copies();
        let mut sum = 0u64;
        let widest: Vec<u64> = self
            .repeats
            .iter()
            .map(|repeat| {
                if sum > u64::from(WALK_LIMIT) {
                    return UNBOUNDED;
                }
                let w = self.widest_walk(repeat);
                sum = sum.saturating_add(copies[repeat.tok].saturating_mul(w));
                w
            })
            .collect();
        let (mut low, mut high) = (0u32, 0u64);
        // A copied group's copies are walked in turn, so only the first copy of
        // an earlier repeat in it comes before a repeat's first copy.
        let (mut group, mut start, mut first) = (None, 0u32, 0u32);
        let mut ends: Vec<(usize, bool)> = Vec::new();
        for (i, repeat) in self.repeats.iter().enumerate() {
            let Some(Tok::Item { op, .. }) = self.toks.get(repeat.tok) else {
                continue;
            };
            let times = copies[repeat.tok];
            // Each copy's walk takes a step at least.
            let count = u32::try_from(times).unwrap_or(u32::MAX);
            if outer[repeat.tok] != group {
                (group, start, first) = (outer[repeat.tok], low, 0);
            }
            let before = start.saturating_add(first);
            let base = match op {
                Op::Type(t) if *t < AUTOPOSSTAB.len() && repeat.variable => *t,
                _ => {
                    // PCRE2 walks from every variable repeat of a character or a class.
                    let walks = repeat.variable && matches!(op, Op::Chars(_) | Op::Spaces);
                    low = low.saturating_add(count * u32::from(walks));
                    first = first.saturating_add(u32::from(walks));
                    high = high.saturating_add(times.saturating_mul(widest[i]));
                    continue;
                }
            };
            let mut steps = WALK_LIMIT.saturating_sub(before);
            let budget = steps;
            let mut walker = Walker {
                toks: &self.toks,
                from: repeat.tok,
                base: Some(base),
                lazy: repeat.lazy,
                steps: &mut steps,
            };
            let walk = walker.walk(repeat.tok + 1);
            let used = budget - steps;
            low = low
                .saturating_add(used)
                .saturating_add(count.saturating_sub(1));
            first = first.saturating_add(used);
            let taken = match walk {
                Walk::Yes(true) => {
                    // Every copy's walk comes before the outermost copied group ends.
                    let later = outer[repeat.tok].map_or(0, |close| {
                        self.repeats[i + 1..]
                            .iter()
                            .zip(&widest[i + 1..])
                            .take_while(|(r, _)| r.tok < close)
                            .map(|(r, w)| copies[r.tok].saturating_mul(*w))
                            .fold(0, u64::saturating_add)
                    });
                    let need = high
                        .saturating_add(times.saturating_mul(used.into()))
                        .saturating_add(later);
                    if need > u64::from(WALK_LIMIT) {
                        return Err(AUTO_POSSESSIVE_LIMIT);
                    }
                    ends.push((repeat.end, repeat.lazy));
                    u64::from(used)
                }
                Walk::Yes(false) => u64::from(used),
                Walk::Unread if OVERLAPS[base].iter().any(|cell| *cell) => {
                    return Err(AUTO_POSSESSIVE_UNREAD);
                }
                Walk::No | Walk::Unread => widest[i].max(used.into()),
            };
            high = high.saturating_add(times.saturating_mul(taken));
        }
        if !ends.is_empty() {
            self.need_backtracking(AUTO_POSSESSIVE);
        }
        for (end, lazy) in ends.into_iter().rev() {
            if lazy {
                self.out.replace_range(end - 1..end, "+");
            } else {
                self.out.insert(end, '+');
            }
        }
        Ok(())
    }

    /// The most steps PCRE2's walk from `repeat` can take, past
    /// [`WALK_LIMIT`] where it can't be bounded.
    fn widest_walk(&self, repeat: &Repeat) -> u64 {
        let mut steps = WALK_LIMIT + 1;
        let mut walker = Walker {
            toks: &self.toks,
            from: repeat.tok,
            base: None,
            lazy: repeat.lazy,
            steps: &mut steps,
        };
        match walker.walk(repeat.tok + 1) {
            Walk::Unread => UNBOUNDED,
            _ => u64::from(WALK_LIMIT + 1 - steps),
        }
    }

    /// For each token, how many copies PCRE2 writes of it at most, and the
    /// `)` of the outermost group around it written more than once.
    fn copies(&self) -> (Vec<u64>, Vec<Option<usize>>) {
        let mut around: Vec<(u64, usize)> = Vec::new();
        let (mut copies, mut outer) = (Vec::new(), Vec::new());
        for tok in &self.toks {
            if let Tok::Close { .. } = tok {
                around.pop();
            }
            let times = around.iter().fold(1u64, |n, (c, _)| n.saturating_mul(*c));
            copies.push(times);
            outer.push(around.iter().find(|(c, _)| *c > 1).map(|&(_, close)| close));
            if let Tok::Open {
                copies: c, close, ..
            } = tok
            {
                around.push((*c, *close));
            }
        }
        (copies, outer)
    }

    /// Read the whole pattern outside a class.
    fn sequence(&mut self) -> Result<(), &'static str> {
        let mut atom = false;
        while let Some(b) = self.byte(0) {
            if self.flags.x && self.skip_extended()? {
                continue;
            }
            let now = match b {
                b'\\' => self.escape()?,
                b'[' => Some(self.class()?),
                b'(' => self.group()?,
                b')' => self.close_group()?,
                b'.' => {
                    self.item(Op::Type(if self.flags.s { ALL_ANY } else { ANY }));
                    self.push(".", 1);
                    Some(true)
                }
                b'|' => {
                    let open = self.open.last().map(|o| o.tok);
                    self.toks.push(Tok::Alt { open });
                    self.push("|", 1);
                    Some(false)
                }
                b'^' => {
                    self.item(Op::Other);
                    self.caret();
                    Some(false)
                }
                b'$' => {
                    self.item(Op::Type(DOLLAR + usize::from(self.flags.m)));
                    self.dollar(false);
                    Some(false)
                }
                b'*' | b'+' | b'?' if !atom => {
                    return Err(
                        "a quantifier with nothing before it to repeat, or after an \
                                anchor, a flag group or another quantifier",
                    );
                }
                b'*' | b'+' | b'?' => {
                    let count = self.quantifier();
                    self.repeat_last(&count);
                    Some(false)
                }
                b'{' => match self.interval()? {
                    Some(_) if !atom => {
                        return Err("a quantifier with nothing before it to repeat, or after \
                                    an anchor, a flag group or another quantifier");
                    }
                    Some(count) => {
                        self.repeat_last(&count);
                        Some(false)
                    }
                    None => {
                        self.char_item('{');
                        self.push("\\x{7B}", 1);
                        Some(true)
                    }
                },
                _ => {
                    let c = self.rest().chars().next().unwrap_or_default();
                    self.char_item(c);
                    literal(c, &mut self.out);
                    self.at += c.len_utf8();
                    Some(true)
                }
            };
            if let Some(now) = now {
                atom = now;
            }
        }
        Ok(())
    }

    /// Skip white space and a `#` comment where the x flag is on. Returns
    /// whether it skipped any.
    fn skip_extended(&mut self) -> Result<bool, &'static str> {
        let Some(c) = self.rest().chars().next() else {
            return Ok(false);
        };
        match c {
            ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r' => {
                self.at += 1;
                Ok(true)
            }
            '#' => {
                let end = self
                    .rest()
                    .find('\n')
                    .map_or_else(|| self.rest().len(), |n| n + 1);
                self.at += end;
                Ok(true)
            }
            '\u{85}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' => Err(
                "a Unicode white space character in an x-flag pattern, which PCRE2 skips as \
                 white space only in some builds: write it as \\x{...}",
            ),
            _ => Ok(false),
        }
    }

    /// `^`, read as PCRE2's: the start, or after each newline but the final
    /// one when the m flag is on.
    fn caret(&mut self) {
        if !self.flags.m {
            self.push(r"\A", 1);
        } else if self.looks.caret {
            self.need_backtracking(MULTILINE);
            let text = if self.crlf {
                r"(?:\A|(?:(?<=\n)|(?<=\r)(?!\n))(?!\z))"
            } else {
                r"(?:\A|(?<=\n)(?!\z))"
            };
            self.push(text, 1);
        } else {
            self.seen.caret = true;
            self.push("(?m:^)", 1);
        }
    }

    /// `$`, or `\Z` (`z_upper`, which the m flag leaves at the end or before
    /// a final newline). PCRE2's multi-line `$` is the regex crate's.
    fn dollar(&mut self, z_upper: bool) {
        let width = if z_upper { 2 } else { 1 };
        let text = if self.flags.m && !z_upper {
            "(?m:$)"
        } else {
            "(?-m:$)"
        };
        self.push(text, width);
    }

    /// Read `* + ?` and a lazy `?` or possessive `+` after it.
    fn quantifier(&mut self) -> Count {
        let (min, max) = match self.byte(0) {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            _ => (0, Some(1)),
        };
        let q = &self.rest()[..1];
        self.push(q, 1);
        let (lazy, possessive) = self.suffix();
        Count {
            min,
            max,
            lazy,
            possessive,
        }
    }

    /// Read the `?` or `+` after a quantifier, returning whether it was
    /// lazy and whether it was possessive.
    fn suffix(&mut self) -> (bool, bool) {
        match self.byte(0) {
            Some(b'?') => {
                self.push("?", 1);
                (true, false)
            }
            Some(b'+') => {
                self.need_backtracking(POSSESSIVE);
                self.push("+", 1);
                (false, true)
            }
            _ => (false, false),
        }
    }

    /// Read `{n}`, `{n,}` or `{n,m}` and its suffix. `None` when the `{`
    /// opens no interval, which PCRE2 reads as the brace.
    fn interval(&mut self) -> Result<Option<Count>, &'static str> {
        let rest = self.rest().as_bytes();
        let digits = |from: usize| {
            rest[from..]
                .iter()
                .take_while(|d| d.is_ascii_digit())
                .count()
        };
        let low = digits(1);
        let mut end = 1 + low;
        let mut high = None;
        if rest.get(end) == Some(&b',') {
            let n = digits(end + 1);
            high = Some(&rest[end + 1..end + 1 + n]);
            end += 1 + n;
        }
        if rest.get(end) != Some(&b'}') || (low == 0 && high.is_none_or(<[u8]>::is_empty)) {
            if rest
                .get(1)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b','))
            {
                return Err(
                    "a { followed by a space or a comma that PCRE2 reads as an interval \
                            in some versions and as the brace in others: write \\{ for the \
                            brace, or {n,m} with no spaces",
                );
            }
            return Ok(None);
        }
        if low == 0 {
            return Err(
                "an interval with no lower count, {,m}, which PCRE2 reads as an \
                        interval from version 10.43 and as text before: write {0,m}",
            );
        }
        let number = |bytes: &[u8]| -> u32 {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|t| t.parse().ok())
                .unwrap_or(u32::MAX)
        };
        let (n, m) = (
            number(&rest[1..=low]),
            high.filter(|h| !h.is_empty()).map(number),
        );
        if n > INTERVAL_MAX || m.is_some_and(|m| m > INTERVAL_MAX || m < n) {
            return Err("an interval count past 65535, or an upper count under the lower");
        }
        let max = if high.is_some() { m } else { Some(n) };
        let interval = &self.rest()[..=end];
        self.push(interval, end + 1);
        let (lazy, possessive) = self.suffix();
        Ok(Some(Count {
            min: n,
            max,
            lazy,
            possessive,
        }))
    }

    /// Read a group's opening and push its state. Returns whether a
    /// quantifier may follow what it wrote: `Some(false)`, as it opens.
    fn group(&mut self) -> Result<Option<bool>, &'static str> {
        if self.open.len() >= NEST_LIMIT {
            return Err(TOO_DEEP);
        }
        let outer = self.flags;
        if self.byte(1) == Some(b'*') {
            return Err("a PCRE2 verb, (*NAME), which isn't read");
        }
        if self.byte(1) != Some(b'?') {
            let number = self.capture();
            let tok = self.open_tok(Kind::Plain);
            self.open.push(Open {
                outer,
                kind: Kind::Plain,
                number,
                tok,
            });
            self.push("(", 1);
            return Ok(Some(false));
        }
        let (a, b) = (self.byte(2), self.byte(3));
        let (text, width, kind, backtrack) = match (a, b) {
            (Some(b':'), _) => ("(?:", 3, Kind::Plain, None),
            (Some(b'='), _) => ("(?=", 3, Kind::Ahead, Some(LOOKAROUND)),
            (Some(b'!'), _) => ("(?!", 3, Kind::Ahead, Some(LOOKAROUND)),
            (Some(b'>'), _) => ("(?>", 3, Kind::Atomic, Some(ATOMIC)),
            (Some(b'<'), Some(b'=')) => ("(?<=", 4, Kind::Behind, Some(LOOKAROUND)),
            (Some(b'<'), Some(b'!')) => ("(?<!", 4, Kind::Behind, Some(LOOKAROUND)),
            (Some(b'#'), _) => return self.comment(),
            (Some(b'<' | b'\''), _) => return self.named(3, a == Some(b'\'')),
            (Some(b'P'), Some(b'<')) => return self.named(4, false),
            (Some(b'P'), Some(b'=')) => return self.python_backreference(),
            (Some(b'P'), Some(b'>')) => {
                return Err("a recursion or subroutine call, (?P>name), which isn't read");
            }
            (Some(b'|'), _) => return Err("a branch reset group, (?|...), which isn't read"),
            (Some(b'('), _) => return Err("a conditional group, (?(...)...), which isn't read"),
            (Some(b'R' | b'&' | b'0'..=b'9' | b'+'), _) => {
                return Err(
                    "a recursion or subroutine call, such as (?R) or (?1), which isn't read",
                );
            }
            (Some(b'-'), Some(b'0'..=b'9')) => {
                return Err("a relative subroutine call, (?-1), which isn't read");
            }
            (Some(b'C'), _) => return Err("a callout, (?C...), which isn't read"),
            (Some(b'^'), _) => return Err("(?^), which resets every flag, isn't read"),
            _ => return self.flags_group(),
        };
        if let Some(why) = backtrack {
            self.need_backtracking(why);
        }
        let tok = self.open_tok(kind);
        self.open.push(Open {
            outer,
            kind,
            number: 0,
            tok,
        });
        self.push(text, width);
        Ok(Some(false))
    }

    /// The next capture group's number, with its room made.
    fn capture(&mut self) -> usize {
        self.closed.push(false);
        self.closed.len()
    }

    /// Skip a `(?#...)` comment.
    fn comment(&mut self) -> Result<Option<bool>, &'static str> {
        let end = self.rest().find(')').ok_or("a (?# comment with no )")?;
        self.at += end + 1;
        Ok(None)
    }

    /// Read `(?<name>` or `(?'name'` or `(?P<name>`, the name starting
    /// `skip` bytes in.
    fn named(&mut self, skip: usize, quoted: bool) -> Result<Option<bool>, &'static str> {
        let close = if quoted { '\'' } else { '>' };
        let (name, width) = group_name(&self.rest()[skip..], close)?;
        if self.names.iter().any(|(n, _)| *n == name) {
            return Err("a group name used twice, which PCRE2 allows only under (?J)");
        }
        let number = self.capture();
        self.names.push((name, number));
        let tok = self.open_tok(Kind::Plain);
        self.open.push(Open {
            outer: self.flags,
            kind: Kind::Plain,
            number,
            tok,
        });
        let open = format!("(?<{name}>");
        self.push(&open, skip + width);
        Ok(Some(false))
    }

    /// Read `(?P=name)`.
    fn python_backreference(&mut self) -> Result<Option<bool>, &'static str> {
        let rest = &self.rest()[4..];
        let close = rest.find(')').ok_or("a (?P= with no )")?;
        let name = &rest[..close];
        let width = 4 + close + 1;
        self.named_backreference(name, width)
    }

    /// Read `(?i)`, `(?i-s:`, and the like. The i and s flags go on to the
    /// regex crate and the m and x flags are applied here.
    fn flags_group(&mut self) -> Result<Option<bool>, &'static str> {
        let rest = &self.rest()[2..];
        let end = rest
            .find([')', ':'])
            .ok_or("a (? construct PCRE2 doesn't have")?;
        let (on, off) = match rest[..end].split_once('-') {
            Some((on, off)) => (on, off),
            None => (&rest[..end], ""),
        };
        let mut flags = self.flags;
        let mut regex_on = String::new();
        let mut regex_off = String::new();
        for (letters, set, into) in [(on, true, &mut regex_on), (off, false, &mut regex_off)] {
            for f in letters.chars() {
                match f {
                    'i' => {
                        flags.i = set;
                        into.push('i');
                    }
                    's' => {
                        flags.s = set;
                        into.push('s');
                    }
                    'm' => flags.m = set,
                    'x' if letters.matches('x').count() > 1 => {
                        return Err("PCRE2's (?xx) flag isn't read: use (?x)");
                    }
                    'x' => flags.x = set,
                    'J' => return Err("PCRE2's (?J) duplicate names flag isn't read"),
                    'U' => return Err("PCRE2's (?U) ungreedy flag isn't read"),
                    'n' => return Err("PCRE2's (?n) no-auto-capture flag isn't read"),
                    _ => {
                        return Err("a flag PCRE2's regex doesn't have, or a (? construct it \
                                     doesn't have");
                    }
                }
            }
        }
        if on.is_empty() && off.is_empty() {
            return Err("a (? construct PCRE2's regex doesn't have");
        }
        let closes = rest.as_bytes()[end] == b')';
        let mut text = String::from("(?");
        text.push_str(&regex_on);
        if !regex_off.is_empty() {
            text.push('-');
            text.push_str(&regex_off);
        }
        let width = 2 + end + 1;
        if closes {
            if regex_on.is_empty() && regex_off.is_empty() {
                text.clear();
            } else {
                text.push(')');
            }
            self.flags = flags;
            self.out.push_str(&text);
            self.at += width;
            return Ok(Some(false));
        }
        if self.open.len() >= NEST_LIMIT {
            return Err(TOO_DEEP);
        }
        let outer = self.flags;
        text.push(':');
        if regex_on.is_empty() && regex_off.is_empty() {
            text = String::from("(?:");
        }
        self.flags = flags;
        let tok = self.open_tok(Kind::Plain);
        self.open.push(Open {
            outer,
            kind: Kind::Plain,
            number: 0,
            tok,
        });
        self.out.push_str(&text);
        self.at += width;
        Ok(Some(false))
    }

    /// Read a group's `)`.
    fn close_group(&mut self) -> Result<Option<bool>, &'static str> {
        let Some(open) = self.open.pop() else {
            return Err("a ) with no ( before it");
        };
        self.flags = open.outer;
        if open.number > 0 {
            self.closed[open.number - 1] = true;
        }
        let close = self.toks.len();
        self.toks.push(Tok::Close { open: open.tok });
        if let Some(Tok::Open { close: c, .. }) = self.toks.get_mut(open.tok) {
            *c = close;
        }
        self.push(")", 1);
        Ok(Some(!matches!(open.kind, Kind::Ahead | Kind::Behind)))
    }

    /// Read the escape at the reader, returning whether it is an atom a
    /// quantifier may follow, or `None` when it writes nothing.
    fn escape(&mut self) -> Result<Option<bool>, &'static str> {
        if let Some((c, width)) = escaped_char(self.rest())? {
            self.char_item(c);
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
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'h' | b'H' | b'v' | b'V' => {
                self.item(Op::Type(type_index(letter)));
                let set = space_set(letter);
                self.push_set(&set);
                self.at += 2;
            }
            b'N' if self.byte(2) == Some(b'{') => {
                return Err("PCRE2's \\N{...} named character isn't read");
            }
            b'N' => {
                self.item(Op::Type(ANY));
                self.push(r"[^\n]", 2);
            }
            b'R' => {
                self.item(Op::Type(ANY_NEWLINE));
                self.need_backtracking(LINEBREAK);
                self.push(r"(?>\r\n|[\n\x0B\f\r\x85\x{2028}\x{2029}])", 2);
            }
            b'p' | b'P' => {
                self.item(Op::Other);
                let set = self.property()?;
                self.push_set(&set);
            }
            b'1'..=b'9' => self.backreference()?,
            b'k' => self.k_backreference()?,
            b'g' => self.g_backreference()?,
            _ => return self.anchor(letter).map(|()| Some(false)),
        }
        Ok(Some(true))
    }

    /// Read an anchor escape, `\A \z \Z \b \B`, or refuse the escape.
    fn anchor(&mut self, letter: u8) -> Result<(), &'static str> {
        match letter {
            b'A' => {
                self.item(Op::Other);
                self.push(r"\A", 2);
            }
            b'z' => {
                self.item(Op::Type(END));
                self.push(r"\z", 2);
            }
            b'Z' => {
                self.item(Op::Type(END_OR_NEWLINE));
                self.dollar(true);
            }
            b'b' | b'B' => {
                self.item(Op::Other);
                self.word_boundary(letter == b'B');
            }
            b'G' => return Err("PCRE2's \\G, where the last match ended, isn't read"),
            b'K' => return Err("PCRE2's \\K, which resets the match start, isn't read"),
            b'X' => return Err("PCRE2's \\X grapheme cluster isn't read"),
            b'C' => return Err("PCRE2's \\C single code unit isn't read"),
            _ => {
                return Err(
                    "a backslash before a letter or digit PCRE2 has no escape for, or \
                            one this dialect doesn't read",
                );
            }
        }
        Ok(())
    }

    /// Write `\b`, or `\B` when `not`, as an ASCII word boundary.
    fn word_boundary(&mut self, not: bool) {
        self.seen.boundary = true;
        let text = match (self.looks.boundary, not) {
            (false, false) => r"(?-u:\b)",
            (false, true) => r"(?-u:\B)",
            (true, false) => dialect::WORD_BOUNDARY_LOOKAROUND,
            (true, true) => dialect::NOT_WORD_BOUNDARY_LOOKAROUND,
        };
        self.push(text, 2);
    }

    /// Read `\Q...\E`, or to the end, writing each character as itself.
    /// Returns whether it wrote any.
    fn quote(&mut self) -> bool {
        let text = &self.src[self.at + 2..];
        let end = text.find("\\E").unwrap_or(text.len());
        let quoted = &text[..end];
        for c in quoted.chars() {
            self.char_item(c);
            literal(c, &mut self.out);
        }
        let wrote = !quoted.is_empty();
        self.at += 2 + end + if end < text.len() { 2 } else { 0 };
        wrote
    }

    /// Read `\p{name}`, `\P{name}`, `\pL` or `\PL`, and `\p{^name}`.
    fn property(&mut self) -> Result<Set, &'static str> {
        let mut negated = self.byte(1) == Some(b'P');
        let (name, width) = if self.byte(2) == Some(b'{') {
            let close = self.rest()[3..].find('}').ok_or("a \\p{ with no }")?;
            (&self.rest()[3..3 + close], 4 + close)
        } else {
            match self.byte(2) {
                Some(c) if c.is_ascii_alphabetic() => (&self.rest()[2..3], 3),
                _ => return Err("a \\p with no name after it"),
            }
        };
        if name.starts_with('^') {
            negated = !negated;
        }
        let name = name.strip_prefix('^').unwrap_or(name);
        let name = match name {
            "Lu" | "Ll" | "Lt" if self.flags.i => "L&",
            _ => name,
        };
        let set = property_set(name)?;
        self.at += width;
        Ok(if negated { charset::negated(set) } else { set })
    }

    /// Read `\1` to `\9`.
    fn backreference(&mut self) -> Result<(), &'static str> {
        if self.byte(2).is_some_and(|d| d.is_ascii_digit()) {
            return Err(
                "a backslash and two or more digits, which PCRE2 reads as a \
                        backreference or an octal character by how many groups the pattern \
                        has: write \\g{n} or \\o{...}",
            );
        }
        let number = usize::from(self.byte(1).unwrap_or(b'1') - b'0');
        self.numbered_backreference(number, 2)
    }

    fn numbered_backreference(&mut self, number: usize, width: usize) -> Result<(), &'static str> {
        if self.flags.i {
            return Err(CASELESS_BACKREFERENCE);
        }
        if !self.closed.get(number - 1).copied().unwrap_or(false) {
            return Err("a backreference to a group that isn't closed before it");
        }
        self.need_backtracking(BACKREFERENCE);
        self.item(Op::Other);
        let text = format!(r"(?:\{number})");
        self.push(&text, width);
        Ok(())
    }

    fn named_backreference(
        &mut self,
        name: &str,
        width: usize,
    ) -> Result<Option<bool>, &'static str> {
        if self.flags.i {
            return Err(CASELESS_BACKREFERENCE);
        }
        let known = self
            .names
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, number)| *number);
        if !known.is_some_and(|n| self.closed[n - 1]) {
            return Err("a backreference to a name no closed group has");
        }
        self.need_backtracking(BACKREFERENCE);
        self.item(Op::Other);
        let text = format!(r"(?:\k<{name}>)");
        self.push(&text, width);
        Ok(Some(true))
    }

    /// Read `\k<name>`, `\k'name'` and `\k{name}`.
    fn k_backreference(&mut self) -> Result<(), &'static str> {
        let close = match self.byte(2) {
            Some(b'<') => '>',
            Some(b'\'') => '\'',
            Some(b'{') => '}',
            _ => return Err("PCRE2's \\k needs a group name in <>, '' or {}"),
        };
        let (name, width) = group_name(&self.rest()[3..], close)?;
        self.named_backreference(name, 3 + width).map(|_| ())
    }

    /// Read `\g{n}`, `\g{-n}` and `\g{name}`.
    fn g_backreference(&mut self) -> Result<(), &'static str> {
        if self.byte(2) != Some(b'{') {
            return Err(
                "PCRE2's \\g outside the braced form \\g{n}, \\g{-n} or \\g{name} isn't \
                        read",
            );
        }
        let (inner, width) = group_name_loose(&self.rest()[3..])?;
        let width = 3 + width;
        if let Some(relative) = inner.strip_prefix('-') {
            let back: usize = relative.parse().map_err(|_| "a \\g{-n} with no number")?;
            let number = (self.closed.len() + 1)
                .checked_sub(back)
                .filter(|n| back > 0 && *n > 0)
                .ok_or("a relative backreference before the first group")?;
            return self.numbered_backreference(number, width);
        }
        if inner.bytes().all(|d| d.is_ascii_digit()) && !inner.is_empty() {
            let number: usize = inner.parse().map_err(|_| "a \\g{n} count too large")?;
            if number == 0 {
                return Err("a \\g{0}, which is a recursion in PCRE2");
            }
            return self.numbered_backreference(number, width);
        }
        self.named_backreference(inner, width).map(|_| ())
    }

    /// Read a class from its `[` to its `]`, or the word-start and word-end
    /// markers `[[:<:]]` and `[[:>:]]`. Returns whether a quantifier may
    /// follow.
    fn class(&mut self) -> Result<bool, &'static str> {
        if self.open.len() >= NEST_LIMIT {
            return Err(TOO_DEEP);
        }
        for (text, look) in [
            (
                "[[:<:]]",
                r"(?:(?<!(?-i:[0-9A-Za-z_]))(?=(?-i:[0-9A-Za-z_])))",
            ),
            (
                "[[:>:]]",
                r"(?:(?<=(?-i:[0-9A-Za-z_]))(?!(?-i:[0-9A-Za-z_])))",
            ),
        ] {
            if self.rest().starts_with(text) {
                self.item(Op::Other);
                self.need_backtracking(LOOKAROUND);
                self.push(look, text.len());
                return Ok(false);
            }
        }
        let start = self.at;
        self.at += 1;
        let negated = self.byte(0) == Some(b'^');
        if negated {
            self.at += 1;
        }
        let mut literal_ranges = Vec::new();
        let mut exact_ranges = Vec::new();
        let mut first = true;
        let mut after_set = false;
        loop {
            let Some(c) = self.rest().chars().next() else {
                return Err("a [ with no ] to close it");
            };
            if c == ']' && !first {
                self.at += 1;
                break;
            }
            first = false;
            let member = self.member(c)?;
            let hyphen = c == '-';
            match member {
                Member::None => {}
                Member::Set(set) => {
                    exact_ranges.extend(set.ranges().iter().map(|r| (r.start(), r.end())));
                    after_set = true;
                    continue;
                }
                Member::Char(_) if hyphen && after_set && self.byte(0) != Some(b']') => {
                    return Err("a - after a class such as \\d or [:alpha:], which PCRE2 \
                                rejects as an invalid range: escape it as \\-");
                }
                Member::Char(a) => {
                    let end = self.range_end(a)?;
                    literal_ranges.push((a, end));
                }
            }
            after_set = false;
        }
        let mut literal_part = charset::from_ranges(&literal_ranges);
        let exact = charset::from_ranges(&exact_ranges);
        let body = &self.src[start..self.at];
        if body.starts_with("[:") && body.ends_with(":]") && body.len() > 4 {
            return Err(
                "a POSIX class name outside a class, [:name:], which PCRE2 rejects: \
                        write [[:name:]]",
            );
        }
        let single = match literal_part.ranges() {
            [only] if only.start() == only.end() && exact.ranges().is_empty() && !negated => {
                Some(only.start())
            }
            _ => None,
        };
        if self.flags.i {
            literal_part = charset::folded(literal_part);
        }
        literal_part.union(&exact);
        let set = if negated {
            charset::negated(literal_part)
        } else {
            literal_part
        };
        match single {
            Some(c) => self.char_item(c),
            None if !negated
                && !set.ranges().is_empty()
                && type_set(NOT_SPACE).is_some_and(|not_space| !meet(&set, &not_space)) =>
            {
                self.item(Op::Spaces);
            }
            None => self.item(Op::Other),
        }
        self.push_set(&set);
        Ok(true)
    }

    /// The end of the range `a` starts when a `-` and a character follow,
    /// else `a` itself, which then stands for one character.
    fn range_end(&mut self, a: char) -> Result<char, &'static str> {
        if self.byte(0) != Some(b'-') || self.byte(1) == Some(b']') || self.byte(1).is_none() {
            return Ok(a);
        }
        self.at += 1;
        let Some(c) = self.rest().chars().next() else {
            return Err("a [ with no ] to close it");
        };
        match self.member(c)? {
            Member::Char(z) if z >= a => Ok(z),
            Member::Char(_) => Err("a class range whose end comes before its start"),
            Member::Set(_) | Member::None => Err("a range whose end is a class such as \\d or \
                                                   [:alpha:], which PCRE2 rejects"),
        }
    }

    /// Read one class member starting with `c` at the reader.
    fn member(&mut self, c: char) -> Result<Member, &'static str> {
        match c {
            '[' => self.posix_class(),
            '\\' => self.class_escape(),
            _ => {
                self.at += c.len_utf8();
                Ok(Member::Char(c))
            }
        }
    }

    /// Read `[:name:]` or `[:^name:]` at a `[` in a class, or the bracket.
    fn posix_class(&mut self) -> Result<Member, &'static str> {
        match self.byte(1) {
            Some(b'.' | b'=') => {
                return Err(
                    "a POSIX collating element or equivalence class, [.x.] or [=x=], \
                            which PCRE2 rejects",
                );
            }
            Some(b':') => {}
            _ => {
                self.at += 1;
                return Ok(Member::Char('['));
            }
        }
        let rest = &self.rest()[2..];
        let Some(close) = rest.find(":]") else {
            self.at += 1;
            return Ok(Member::Char('['));
        };
        let (negated, name) = rest[..close]
            .strip_prefix('^')
            .map_or_else(|| (false, &rest[..close]), |name| (true, name));
        if !name.bytes().all(|b| b.is_ascii_alphabetic()) {
            self.at += 1;
            return Ok(Member::Char('['));
        }
        let name = if self.flags.i && matches!(name, "upper" | "lower") {
            "alpha"
        } else {
            name
        };
        let set = charset::posix(name).ok_or(
            "a POSIX class name PCRE2 doesn't have, or \
                                               [[:<:]] and [[:>:]], which aren't read",
        )?;
        self.at += 2 + close + 2;
        Ok(Member::Set(if negated {
            charset::negated(set)
        } else {
            set
        }))
    }

    /// Read an escape in a class.
    fn class_escape(&mut self) -> Result<Member, &'static str> {
        let Some(letter) = self.byte(1) else {
            return Err("a pattern can't end in a backslash");
        };
        match letter {
            b'Q' => {
                let text = &self.src[self.at + 2..];
                let end = text.find("\\E").unwrap_or(text.len());
                let mut set = Set::empty();
                for c in text[..end].chars() {
                    set.union(&charset::single(c));
                }
                self.at += 2 + end + if end < text.len() { 2 } else { 0 };
                return Ok(if text[..end].is_empty() {
                    Member::None
                } else {
                    Member::Set(set)
                });
            }
            b'E' => {
                self.at += 2;
                return Ok(Member::None);
            }
            b'b' => {
                self.at += 2;
                return Ok(Member::Char('\u{8}'));
            }
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'h' | b'H' | b'v' | b'V' => {
                self.at += 2;
                return Ok(Member::Set(space_set(letter)));
            }
            b'p' | b'P' => return self.property().map(Member::Set),
            b'8' | b'9' => return Err("\\8 or \\9 in a class, which PCRE2 reads as text"),
            b'1'..=b'7' => return self.class_octal(),
            _ => {}
        }
        match escaped_char(self.rest())? {
            Some((c, width)) => {
                self.at += width;
                Ok(Member::Char(c))
            }
            None => Err(
                "an escape PCRE2 doesn't read in a class, such as \\B, \\R, \\X, \\N or \
                         a backreference",
            ),
        }
    }

    /// `\1` to `\377` in a class, each an octal character of up to three
    /// digits.
    fn class_octal(&mut self) -> Result<Member, &'static str> {
        let digits = self.rest().as_bytes()[1..]
            .iter()
            .take(3)
            .take_while(|d| (b'0'..=b'7').contains(*d))
            .count();
        let value = u32::from_str_radix(&self.rest()[1..=digits], 8).unwrap_or(0);
        let c = char::from_u32(value).ok_or("an octal escape that names no character")?;
        self.at += 1 + digits;
        Ok(Member::Char(c))
    }
}

/// The text PCRE2 says when a backreference sits under `(?i)`.
const CASELESS_BACKREFERENCE: &str = "a backreference under (?i), which PCRE2 compares by Unicode \
     case folding and the backtracking tier compares as written: drop the flag or the backreference";

/// The set a class escape letter stands for.
fn space_set(letter: u8) -> Set {
    let positive = match letter.to_ascii_lowercase() {
        b'd' => charset::digits(),
        b'w' => charset::word(),
        b's' => charset::set([('\t', '\r'), (' ', ' ')]),
        b'h' => charset::horizontal_space(),
        _ => charset::vertical_space(),
    };
    if letter.is_ascii_uppercase() {
        charset::negated(positive)
    } else {
        positive
    }
}

/// A group name closed by `close` at the start of `text`, and how many bytes
/// it and the closing character take.
fn group_name(text: &str, close: char) -> Result<(&str, usize), &'static str> {
    let len = text
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let name = &text[..len];
    if name.is_empty()
        || name.len() > 32
        || name.as_bytes()[0].is_ascii_digit()
        || !text[len..].starts_with(close)
    {
        return Err(
            "a PCRE2 group name is ASCII letters, digits and _, not starting with a \
                    digit, up to 32 long, and closed by its bracket",
        );
    }
    Ok((name, len + 1))
}

/// The text of a `\g{...}`, a number, a relative number or a name.
fn group_name_loose(text: &str) -> Result<(&str, usize), &'static str> {
    let close = text.find('}').ok_or("a \\g{ with no }")?;
    Ok((&text[..close], close + 1))
}

/// The set for a PCRE2 property name, from the allowlist.
fn property_set(name: &str) -> Result<Set, &'static str> {
    let canonical = match name {
        "Any" => return Ok(charset::set([('\0', char::MAX)])),
        "L&" => {
            let mut set = charset::property("Lu").unwrap_or_else(Set::empty);
            set.union(&charset::property("Ll").unwrap_or_else(Set::empty));
            set.union(&charset::property("Lt").unwrap_or_else(Set::empty));
            return Ok(set);
        }
        _ if JAVA_CATEGORIES.contains(&name) && name != "Cs" => name.to_owned(),
        _ if JAVA_SCRIPTS.contains(&name) => format!("scx={name}"),
        _ => {
            return Err(
                "a \\p{...} name outside the general categories and scripts the PCRE2 \
                        dialect reads",
            );
        }
    };
    charset::property(&canonical).ok_or("a \\p{...} name the dialect can't read")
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
        b'o' => return braced_octal(text).map(Some),
        b'0' => return Ok(Some(octal_zero(b))),
        b'c' => {
            return match b.get(2) {
                Some(&x) if (0x20..0x7F).contains(&x) => {
                    Ok(Some((char::from(x.to_ascii_uppercase() ^ 0x40), 3)))
                }
                _ => Err("PCRE2's \\c needs a printable ASCII character after it"),
            };
        }
        b'u' | b'U' | b'l' | b'L' | b'F' => {
            return Err("PCRE2 has no \\u, \\U, \\l, \\L or \\F escape");
        }
        _ if letter.is_ascii_alphanumeric() => return Ok(None),
        _ => {
            let c = text[1..].chars().next().unwrap_or_default();
            return Ok(Some((c, 1 + c.len_utf8())));
        }
    };
    Ok(Some((simple, 2)))
}

/// `\xhh` with one or two hex digits, or `\x{h...h}`.
fn hex_escape(text: &str) -> Result<(char, usize), &'static str> {
    let b = text.as_bytes();
    let (digits, width) = if b.get(2) == Some(&b'{') {
        let close = text[3..].find('}').ok_or("a \\x{ with no }")?;
        (&text[3..3 + close], 4 + close)
    } else {
        let n = b[2..]
            .iter()
            .take(2)
            .take_while(|d| d.is_ascii_hexdigit())
            .count();
        (&text[2..2 + n], 2 + n)
    };
    let valid = !digits.is_empty() && digits.bytes().all(|d| d.is_ascii_hexdigit());
    let c = valid
        .then(|| u32::from_str_radix(digits, 16).ok())
        .flatten()
        .and_then(char::from_u32)
        .ok_or("PCRE2's \\x needs hex digits naming a character")?;
    Ok((c, width))
}

/// `\o{o...o}`.
fn braced_octal(text: &str) -> Result<(char, usize), &'static str> {
    if text.as_bytes().get(2) != Some(&b'{') {
        return Err("PCRE2's \\o needs braces, \\o{...}");
    }
    let close = text[3..].find('}').ok_or("an \\o{ with no }")?;
    let digits = &text[3..3 + close];
    let valid = !digits.is_empty() && digits.bytes().all(|d| (b'0'..=b'7').contains(&d));
    let c = valid
        .then(|| u32::from_str_radix(digits, 8).ok())
        .flatten()
        .and_then(char::from_u32)
        .ok_or("PCRE2's \\o needs octal digits naming a character")?;
    Ok((c, 4 + close))
}

/// `\0`, `\0n` or `\0nn`: a character by octal code.
fn octal_zero(b: &[u8]) -> (char, usize) {
    let octal = |at: usize| b.get(at).filter(|d| (b'0'..=b'7').contains(*d)).copied();
    let mut value = 0_u32;
    let mut len = 0;
    for at in [2, 3] {
        let Some(d) = octal(at) else { break };
        value = value * 8 + u32::from(d - b'0');
        len += 1;
    }
    (char::from_u32(value).unwrap_or_default(), 2 + len)
}

#[cfg(test)]
mod tests {
    use super::OVERLAPS;

    /// The AUTOPOSSTAB cells PCRE2 reads as apart whose two types share a
    /// character: `.` and `\R`, `\R` and `.` or `\s`, `\S` and `\R`, `\h` or
    /// `\v`, and `\h` or `\v` and `\S`.
    #[test]
    fn eight_cells_take_types_as_apart_that_share_a_character() {
        let mut cells = Vec::new();
        for (row, columns) in OVERLAPS.iter().enumerate() {
            for (column, overlap) in columns.iter().enumerate() {
                if *overlap {
                    cells.push((row, column));
                }
            }
        }
        assert_eq!(
            cells,
            [
                (2, 11),
                (2, 13),
                (2, 15),
                (6, 11),
                (11, 3),
                (11, 6),
                (13, 2),
                (15, 2)
            ]
        );
    }
}
