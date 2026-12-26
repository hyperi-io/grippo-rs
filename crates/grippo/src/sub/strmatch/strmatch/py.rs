// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/py.rs
// Purpose:   Read a Python re pattern as CPython reads it for a str, or refuse it by name
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Python dialect: a pattern for `re` on a `str`, with the classes
//! Unicode by default and ASCII under `(?a)`. The pass reads an allowlist of
//! the grammar and writes the regex crate's syntax, or `fancy-regex`'s for
//! what only backtracking reads. Classes and case folding are written out
//! from the tables `CPython` generates, so the regex crate's own `\w` and `(?i)`
//! never stand in for Python's. Anything outside the list is refused with the
//! construct's name.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::{LazyLock, OnceLock};

use super::charset::{self, Set};
use super::dialect::{
    self, ATOMIC, BACKREFERENCE, Interval, LOOKAROUND, NEST_LIMIT, POSSESSIVE, Read, TOO_DEEP,
    atomic_iterations, coded, digit_run, literal, word_name,
};
use super::pcre::{check_empty_retry, proxy_of};
use super::python_tables as tables;
use crate::sub::core::escape::{backslash_run, quote_end};

/// `\w`, kept as its ranges take longer to put in a set than to copy.
static WORD: LazyLock<Set> = LazyLock::new(|| charset::set(tables::WORD));

/// Why a Unicode `\b` needs the backtracking tier.
const WORD_BOUNDARY: &str = "a Unicode \\b or \\B is written as lookaround over Python's \\w, \
     which only the backtracking tier reads: turn on StrMatcherBuilder::backtracking (the \
     backtracking feature), or use the a flag for ASCII";

/// Flags a pattern can switch with `(?...)`.
#[derive(Clone, Copy, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one switch per flag a pattern can set"
)]
struct Flags {
    i: bool,
    m: bool,
    x: bool,
    /// `re.ASCII`, set for the whole pattern.
    ascii: bool,
    /// The u flag was written, which the a flag can't join.
    unicode: bool,
}

/// What the reader holds for a group that is open.
struct Open {
    /// The flags in force outside the group, back again at its `)`.
    outer: Flags,
    /// The group is lookaround, which no quantifier may follow.
    look: bool,
    /// The group is a lookbehind, whose body has to be one width.
    behind: bool,
    /// Where the group's body starts in the output.
    start: usize,
    /// Where the group's opening starts in the output.
    at: usize,
    /// The capture group's number, `0` for a group that isn't one.
    number: usize,
}

/// A class member, read one at a time.
enum Member {
    /// One character, which a `-` may make a range start.
    Char(char),
    /// A set, whole: a class escape.
    Set(Set),
}

/// `pattern`, a Python `re` str pattern, in the regex crate's syntax, with its classes in
/// [`Read::sets`] when `sets`.
pub(super) fn syntax(pattern: &str, sets: bool, ascii_classes: bool) -> Result<Read, &'static str> {
    let first = read(pattern, false, sets, ascii_classes)?;
    let mut read = if first.0.backtrack.is_some() && first.1 {
        read(pattern, true, sets, ascii_classes)?.0
    } else {
        first.0
    };
    check_empty_retry(&mut read)?;
    Ok(read)
}

/// `pattern` read once. `lookaround_boundary` writes an ASCII `\b` and `\B`
/// as lookaround, which fancy-regex reads where it refuses `(?-u:\b)`. The
/// boolean says whether the pattern has either.
fn read(
    pattern: &str,
    lookaround_boundary: bool,
    sets: bool,
    ascii_classes: bool,
) -> Result<(Read, bool), &'static str> {
    let mut p = Py {
        ascii_classes,
        lookaround_boundary,
        boundary: false,
        src: pattern,
        at: 0,
        out: String::with_capacity(pattern.len() + 16),
        flags: Flags::default(),
        open: Vec::new(),
        closed: Vec::new(),
        names: HashMap::new(),
        backtrack: None,
        last_group: None,
        looks: Vec::new(),
        lead: 0,
        sets: sets.then(Vec::new),
    };
    p.sequence()?;
    if !p.open.is_empty() {
        return Err("a ( with no ) to close it");
    }
    Ok((
        Read {
            text: p.out,
            backtrack: p.backtrack,
            empty_retry: false,
            sets: p.sets.unwrap_or_default(),
        },
        p.boundary,
    ))
}

struct Py<'p> {
    /// The builder asked for ASCII `\d`, `\w` and `\s`, which leaves `\b` and case folding.
    ascii_classes: bool,
    /// Write an ASCII `\b` and `\B` as lookaround.
    lookaround_boundary: bool,
    /// An ASCII `\b` or `\B` was read.
    boundary: bool,
    src: &'p str,
    at: usize,
    out: String,
    flags: Flags,
    open: Vec<Open>,
    /// For each capture group opened, whether it has closed.
    closed: Vec<bool>,
    /// The number of each named group opened, by name.
    names: HashMap<&'p str, usize>,
    backtrack: Option<&'static str>,
    /// Where the group just closed opens in the output, when it is the last
    /// thing written.
    last_group: Option<usize>,
    /// Where each closed lookaround sits in the output, those inside another
    /// left out.
    looks: Vec<Range<usize>>,
    /// How much of the output is the flag groups that open the pattern.
    lead: usize,
    /// The classes read, where they aren't written out.
    sets: Option<Vec<Set>>,
}

impl<'p> Py<'p> {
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

    fn need_backtracking(&mut self, why: &'static str) {
        self.backtrack.get_or_insert(why);
    }

    fn in_lookbehind(&self) -> bool {
        self.open.iter().any(|o| o.behind)
    }

    /// Write one character, as a class of what it matches under `i`.
    fn push_char(&mut self, c: char) {
        match self.fold_char(c) {
            Some(set) => self.push_set(set),
            None => literal(c, &mut self.out),
        }
    }

    /// Write `set`, whole in a lookbehind, whose width is read from the text.
    fn push_set(&mut self, set: Set) {
        if self.in_lookbehind() {
            self.out.push_str(&charset::render(&set));
        } else {
            charset::write_set(&mut self.out, &mut self.sets, set, false);
        }
    }

    /// What `c` matches under the i flag, or `None` when it matches itself
    /// alone or the flag is off.
    fn fold_char(&self, c: char) -> Option<Set> {
        if !self.flags.i {
            return None;
        }
        if self.flags.ascii {
            return c.is_ascii_alphabetic().then(|| {
                let mut set = charset::single(c.to_ascii_lowercase());
                set.union(&charset::single(c.to_ascii_uppercase()));
                set
            });
        }
        fold_classes().get(&c).map(|class| {
            let mut set = Set::empty();
            for m in *class {
                set.union(&charset::single(*m));
            }
            set
        })
    }

    /// `set` with what each member matches under the i flag added.
    fn folded(&self, set: Set) -> Set {
        if !self.flags.i {
            return set;
        }
        let mut out = set.clone();
        if self.flags.ascii {
            for r in set.iter() {
                for (a, z) in [('a', 'z'), ('A', 'Z')] {
                    let (from, to) = (r.start().max(a), r.end().min(z));
                    if from <= to {
                        let flip = |c: char| char::from_u32(u32::from(c) ^ 0x20).unwrap_or(c);
                        out.union(&charset::set([(flip(from), flip(to))]));
                    }
                }
            }
            return out;
        }
        let folds: Vec<(char, char)> = tables::FOLD
            .iter()
            .filter(|class| class.iter().any(|c| has(&set, *c)))
            .flat_map(|class| class.iter().map(|c| (*c, *c)))
            .collect();
        out.union(&charset::set(&folds));
        out
    }

    /// The set a class escape letter stands for.
    fn class_set(&self, letter: u8) -> Set {
        let ascii = self.flags.ascii || self.ascii_classes;
        let positive = match (letter.to_ascii_lowercase(), ascii) {
            (b'd', true) => charset::digits(),
            (b'd', false) => charset::set(tables::DIGIT),
            (b'w', true) => charset::word(),
            (b'w', false) => WORD.clone(),
            (_, true) => charset::set([('\t', '\r'), (' ', ' ')]),
            (_, false) => charset::set(tables::SPACE),
        };
        if letter.is_ascii_uppercase() {
            charset::negated(positive)
        } else {
            positive
        }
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
                    self.push(".", 1);
                    Some(true)
                }
                b'|' => {
                    self.push("|", 1);
                    Some(false)
                }
                b'^' => {
                    if self.flags.m {
                        self.push("(?m:^)", 1);
                    } else {
                        self.push(r"\A", 1);
                    }
                    Some(false)
                }
                b'$' => {
                    if self.flags.m {
                        // CPython's, before each `\n` and at the end.
                        self.push("(?m:$)", 1);
                    } else {
                        self.push("(?-m:$)", 1);
                    }
                    Some(false)
                }
                b'*' | b'+' | b'?' if !atom => return Err(NOTHING_TO_REPEAT),
                b'*' | b'+' | b'?' => {
                    let quantifier = self.out.len();
                    let q = &self.rest()[..1];
                    self.push(q, 1);
                    self.suffix(quantifier, u32::from(b == b'+'));
                    Some(false)
                }
                b'{' => match self.interval()? {
                    Some(()) if !atom => return Err(NOTHING_TO_REPEAT),
                    Some(()) => Some(false),
                    None => {
                        self.push("\\x{7B}", 1);
                        Some(true)
                    }
                },
                _ => {
                    let c = self.rest().chars().next().unwrap_or_default();
                    self.push_char(c);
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

    /// Skip white space and a `#` comment where the x flag is on. Returns
    /// whether it skipped any.
    fn skip_extended(&mut self) -> Result<bool, &'static str> {
        match self.byte(0) {
            Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) => {
                self.at += 1;
                Ok(true)
            }
            Some(b'#') => {
                self.at = match quote_end(self.src.as_bytes(), self.at, b'\n', |_| None) {
                    Some((end, _)) => end + 1,
                    None if backslash_run(self.rest().as_bytes()).is_multiple_of(2) => {
                        self.src.len()
                    }
                    None => return Err(LONE_BACKSLASH),
                };
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Read the `?` or `+` after the quantifier written at `quantifier`,
    /// whose least count is `min`.
    fn suffix(&mut self, quantifier: usize, min: u32) {
        match self.byte(0) {
            Some(b'?') => self.push("?", 1),
            Some(b'+') => {
                self.need_backtracking(POSSESSIVE);
                if min >= 2
                    && let Some(group) = self.last_group
                {
                    atomic_iterations(&mut self.out, group, quantifier);
                    let inside = self.looks.partition_point(|look| look.start < group);
                    for look in &mut self.looks[inside..] {
                        *look = look.start + "(?>".len()..look.end + "(?>".len();
                    }
                }
                self.push("+", 1);
            }
            _ => {}
        }
    }

    /// Read `{n}`, `{n,}`, `{,m}` or `{n,m}` and its suffix. `None` when the
    /// `{` opens no interval, which Python reads as the brace.
    fn interval(&mut self) -> Result<Option<()>, &'static str> {
        let Some(read) = Interval::read(self.rest().as_bytes(), false) else {
            return Ok(None);
        };
        let from_zero = read.low.is_empty();
        if from_zero && read.high.is_some_and(<[u8]>::is_empty) {
            return Err(
                "an interval {,} with no count, which Python reads as a repeat from \
                        zero: write *",
            );
        }
        let (n, _) = read.small_counts()?;
        let quantifier = self.out.len();
        self.out.push_str(if from_zero { "{0" } else { "{" });
        self.push(&self.rest()[1..=read.end], read.end + 1);
        self.suffix(quantifier, n);
        Ok(Some(()))
    }

    /// Read a group's opening and push its state.
    fn group(&mut self) -> Result<Option<bool>, &'static str> {
        if self.open.len() >= NEST_LIMIT {
            return Err(TOO_DEEP);
        }
        if self.byte(1) != Some(b'?') {
            let number = self.capture();
            self.open_group(false, false, number);
            self.push("(", 1);
            return Ok(Some(false));
        }
        let (a, b) = (self.byte(2), self.byte(3));
        let (text, width, look, behind, backtrack) = match (a, b) {
            (Some(b':'), _) => ("(?:", 3, false, false, None),
            (Some(b'='), _) => ("(?=", 3, true, false, Some(LOOKAROUND)),
            (Some(b'!'), _) => ("(?!", 3, true, false, Some(LOOKAROUND)),
            (Some(b'>'), _) => ("(?>", 3, false, false, Some(ATOMIC)),
            (Some(b'<'), Some(b'=')) => ("(?<=", 4, true, true, Some(LOOKAROUND)),
            (Some(b'<'), Some(b'!')) => ("(?<!", 4, true, true, Some(LOOKAROUND)),
            (Some(b'#'), _) => return self.comment(),
            (Some(b'P'), Some(b'<')) => return self.named(),
            (Some(b'P'), Some(b'=')) => return self.python_backreference(),
            (Some(b'P'), Some(b'>')) => {
                return Err("a (?P> group, which Python rejects");
            }
            (Some(b'('), _) => return Err("a conditional group, (?(...)...), which isn't read"),
            _ => return self.flags_group(),
        };
        if let Some(why) = backtrack {
            self.need_backtracking(why);
        }
        self.open_group(look, behind, 0);
        self.push(text, width);
        if let Some(open) = self.open.last_mut() {
            open.start = self.out.len();
        }
        Ok(Some(false))
    }

    /// Push the state of a group just opened.
    fn open_group(&mut self, look: bool, behind: bool, number: usize) {
        self.open.push(Open {
            outer: self.flags,
            look,
            behind,
            start: self.out.len() + 1,
            at: self.out.len(),
            number,
        });
    }

    /// The next capture group's number, with its room made.
    fn capture(&mut self) -> usize {
        self.closed.push(false);
        self.closed.len()
    }

    /// Skip a `(?#...)` comment.
    fn comment(&mut self) -> Result<Option<bool>, &'static str> {
        let (end, _) = quote_end(self.src.as_bytes(), self.at, b')', |_| None)
            .ok_or("a (?# comment with no )")?;
        self.at = end + 1;
        Ok(None)
    }

    /// Read `(?P<name>`.
    fn named(&mut self) -> Result<Option<bool>, &'static str> {
        let (name, width) = group_name(&self.rest()[4..], '>')?;
        if self.names.contains_key(name) {
            return Err("a group name used twice, which Python rejects");
        }
        let number = self.capture();
        self.names.insert(name, number);
        self.open_group(false, false, number);
        let open = format!("(?<{name}>");
        self.push(&open, 4 + width);
        Ok(Some(false))
    }

    /// Read `(?P=name)`.
    fn python_backreference(&mut self) -> Result<Option<bool>, &'static str> {
        let rest = &self.rest()[4..];
        let close = rest.find(')').ok_or("a (?P= with no )")?;
        let name = &rest[..close];
        let width = 4 + close + 1;
        self.check_backreference()?;
        if !self.names.get(name).is_some_and(|n| self.closed[n - 1]) {
            return Err("a backreference to a name no closed group has");
        }
        self.need_backtracking(BACKREFERENCE);
        let text = format!(r"(?:\k<{name}>)");
        self.push(&text, width);
        Ok(Some(true))
    }

    /// Refuse a backreference where this dialect can't read it.
    fn check_backreference(&self) -> Result<(), &'static str> {
        if self.flags.i {
            return Err(
                "a backreference under the i flag, which Python compares by case \
                        folding and the backtracking tier compares as written",
            );
        }
        if self.in_lookbehind() {
            return Err("a backreference in a lookbehind, which this dialect doesn't read");
        }
        Ok(())
    }

    /// Read a flag group: `(?aimsux)` at the start of the pattern, or
    /// `(?imsx-imsx:...)` anywhere.
    fn flags_group(&mut self) -> Result<Option<bool>, &'static str> {
        let rest = &self.rest()[2..];
        let end = rest
            .find([')', ':'])
            .ok_or("a (? construct Python doesn't have")?;
        let (on, off) = match rest[..end].split_once('-') {
            Some((on, off)) => (on, off),
            None => (&rest[..end], ""),
        };
        let closes = rest.as_bytes()[end] == b')';
        if rest[..end].is_empty() || rest[..end].ends_with('-') {
            return Err("a (? construct Python doesn't have");
        }
        let mut flags = self.flags;
        let mut regex_on = String::new();
        let mut regex_off = String::new();
        for (letters, set) in [(on, true), (off, false)] {
            for f in letters.chars() {
                match f {
                    'i' => flags.i = set,
                    'm' => flags.m = set,
                    'x' => flags.x = set,
                    's' if set => regex_on.push('s'),
                    's' => regex_off.push('s'),
                    'a' if set && closes => flags.ascii = true,
                    'u' if set && closes => flags.unicode = true,
                    'a' | 'u' => {
                        return Err("a flag a or u inside a scoped flag group, which this \
                                    dialect doesn't read: set it for the whole pattern");
                    }
                    'L' => return Err("Python's L flag, which a str pattern rejects"),
                    _ => return Err("a flag Python's regex doesn't have"),
                }
            }
        }
        if flags.ascii && flags.unicode {
            return Err("the a and u flags together, which Python rejects");
        }
        if on.chars().any(|f| off.contains(f)) {
            return Err("a flag turned on and off in one group, which Python rejects");
        }
        if closes && (self.out.len() != self.lead || !self.open.is_empty() || !off.is_empty()) {
            return Err(
                "a flag group in the middle of the pattern, or one that turns a flag \
                        off with no colon, which Python rejects: put the flags first, or \
                        scope them as (?i:...)",
            );
        }
        let mut text = String::from("(?");
        text.push_str(&regex_on);
        if !regex_off.is_empty() {
            text.push('-');
            text.push_str(&regex_off);
        }
        let width = 2 + end + 1;
        if closes {
            self.flags = flags;
            if regex_on.is_empty() {
                text.clear();
            } else {
                text.push(')');
            }
            self.out.push_str(&text);
            self.lead = self.out.len();
            self.at += width;
            return Ok(Some(false));
        }
        text.push(':');
        if regex_on.is_empty() && regex_off.is_empty() {
            text = String::from("(?:");
        }
        self.open_group(false, false, 0);
        self.flags = flags;
        self.out.push_str(&text);
        self.at += width;
        if let Some(open) = self.open.last_mut() {
            open.start = self.out.len();
        }
        Ok(Some(false))
    }

    /// Read a group's `)`.
    fn close_group(&mut self) -> Result<Option<bool>, &'static str> {
        let Some(open) = self.open.pop() else {
            return Err("a ) with no ( before it");
        };
        if open.behind {
            self.check_fixed_width(open.start)?;
        }
        self.flags = open.outer;
        if open.number > 0 {
            self.closed[open.number - 1] = true;
        }
        self.push(")", 1);
        if open.look {
            let inside = self.looks.partition_point(|look| look.start < open.at);
            self.looks.truncate(inside);
            self.looks.push(open.at..self.out.len());
        }
        self.last_group = Some(open.at);
        Ok(Some(!open.look))
    }

    /// Refuse a lookbehind whose body isn't one width, as Python does. The
    /// lookaround in it is checked already and reads nothing, so it is left out.
    fn check_fixed_width(&self, start: usize) -> Result<(), &'static str> {
        let inside = self.looks.partition_point(|look| look.start < start);
        let (mut body, mut at) = (String::new(), start);
        for look in &self.looks[inside..] {
            body.push_str(&self.out[at..look.start]);
            at = look.end;
        }
        body.push_str(&self.out[at..]);
        let body = one_unit_each(&proxy_of(&body));
        let hir = regex_syntax::ParserBuilder::new()
            .utf8(false)
            .build()
            .parse(&body)
            .map_err(|_| FIXED_WIDTH)?;
        let props = hir.properties();
        if props.minimum_len() != props.maximum_len() {
            return Err(FIXED_WIDTH);
        }
        Ok(())
    }

    /// Read the escape at the reader, returning whether it is an atom a
    /// quantifier may follow.
    fn escape(&mut self) -> Result<Option<bool>, &'static str> {
        let Some(letter) = self.byte(1) else {
            return Err(LONE_BACKSLASH);
        };
        match letter {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                let set = self.class_set(letter);
                self.push_set(set);
                self.at += 2;
            }
            b'A' => {
                self.push(r"\A", 2);
                return Ok(Some(false));
            }
            b'Z' | b'z' => {
                self.push(r"\z", 2);
                return Ok(Some(false));
            }
            b'b' | b'B' => {
                self.word_boundary(letter == b'B');
                return Ok(Some(false));
            }
            b'1'..=b'9' => {
                if let Some((c, width)) = octal_escape(self.rest())? {
                    self.push_char(c);
                    self.at += width;
                } else {
                    self.backreference()?;
                }
            }
            b'N' => return Err("Python's \\N{name} named character isn't read"),
            _ => {
                let (c, width) = escaped_char(self.rest(), false)?;
                self.push_char(c);
                self.at += width;
            }
        }
        Ok(Some(true))
    }

    /// Write `\b`, or `\B` when `not`.
    fn word_boundary(&mut self, not: bool) {
        if self.flags.ascii {
            self.boundary = true;
            let text = match (self.lookaround_boundary, not) {
                (false, false) => r"(?-u:\b)",
                (false, true) => r"(?-u:\B)",
                (true, false) => dialect::WORD_BOUNDARY_LOOKAROUND,
                (true, true) => dialect::NOT_WORD_BOUNDARY_LOOKAROUND,
            };
            self.push(text, 2);
            return;
        }
        self.need_backtracking(WORD_BOUNDARY);
        let w = charset::render(&WORD);
        let text = if not {
            format!("(?:(?<={w})(?={w})|(?<!{w})(?!{w}))")
        } else {
            format!("(?:(?<={w})(?!{w})|(?<!{w})(?={w}))")
        };
        self.push(&text, 2);
    }

    /// Read `\1` to `\9`.
    fn backreference(&mut self) -> Result<(), &'static str> {
        if self.byte(2).is_some_and(|d| d.is_ascii_digit()) {
            return Err(
                "a backslash and two digits, which Python reads as a group number, \
                        an octal escape or an error by how many groups the pattern has: \
                        write (?P=name) or \\ooo",
            );
        }
        self.check_backreference()?;
        let number = usize::from(self.byte(1).unwrap_or(b'1') - b'0');
        if !self.closed.get(number - 1).copied().unwrap_or(false) {
            return Err("a backreference to a group that isn't closed before it");
        }
        self.need_backtracking(BACKREFERENCE);
        let text = format!(r"(?:\{number})");
        self.push(&text, 2);
        Ok(())
    }

    /// Read a class from its `[` to its `]`.
    fn class(&mut self) -> Result<bool, &'static str> {
        if self.open.len() >= NEST_LIMIT {
            return Err(TOO_DEEP);
        }
        self.at += 1;
        let negated = self.byte(0) == Some(b'^');
        if negated {
            self.at += 1;
        }
        let mut literal_ranges = Vec::new();
        let mut exact = Set::empty();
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
            match member {
                Member::Set(set) => {
                    charset::add(&mut exact, set);
                    after_set = true;
                    continue;
                }
                Member::Char(_) if c == '-' && after_set && self.byte(0) != Some(b']') => {
                    return Err(
                        "a - after a class such as \\d, which Python rejects as a bad \
                                range: escape it as \\-",
                    );
                }
                Member::Char(a) => {
                    let end = self.range_end(a)?;
                    literal_ranges.push((a, end));
                }
            }
            after_set = false;
        }
        let mut set = self.folded(charset::set(&literal_ranges));
        charset::add(&mut set, exact);
        if negated {
            set.negate();
        }
        self.push_set(set);
        Ok(true)
    }

    /// The end of the range `a` starts when a `-` and a character follow,
    /// else `a` itself.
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
            Member::Set(_) => Err("a range whose end is a class such as \\d, which Python \
                                   rejects"),
        }
    }

    /// Read one class member starting with `c` at the reader.
    fn member(&mut self, c: char) -> Result<Member, &'static str> {
        if c != '\\' {
            self.at += c.len_utf8();
            return Ok(Member::Char(c));
        }
        let Some(letter) = self.byte(1) else {
            return Err(LONE_BACKSLASH);
        };
        match letter {
            b'd' | b'D' | b'w' | b'W' | b's' | b'S' => {
                self.at += 2;
                Ok(Member::Set(self.class_set(letter)))
            }
            b'b' => {
                self.at += 2;
                Ok(Member::Char('\u{8}'))
            }
            b'8' | b'9' => Err("\\8 or \\9 in a class, which Python rejects"),
            b'N' => Err("Python's \\N{name} named character isn't read"),
            _ => {
                let (c, width) = escaped_char(self.rest(), true)?;
                self.at += width;
                Ok(Member::Char(c))
            }
        }
    }
}

const LONE_BACKSLASH: &str = "a pattern can't end in a backslash";

/// Why a quantifier with nothing to repeat is refused.
const NOTHING_TO_REPEAT: &str = "a quantifier with nothing before it to repeat, or after an \
     anchor, a flag group or another quantifier";

/// Why a lookbehind of no fixed width is refused.
const FIXED_WIDTH: &str = "a lookbehind whose body isn't one width, which Python rejects";

/// `text`, the proxy of what the reader wrote, with each class, `\x{..}` escape,
/// dot and non-ASCII character as one `a`, so a regex length in bytes counts
/// the characters Python counts.
fn one_unit_each(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'[' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b']' {
                    j += if b[j] == b'\\' && b.get(j + 1) == Some(&b'x') {
                        text[j..].find('}').map_or(b.len() - j, |n| n + 1)
                    } else {
                        1
                    };
                }
                out.push('a');
                i = j + 1;
            }
            b'\\' if b.get(i + 1) == Some(&b'x') && b.get(i + 2) == Some(&b'{') => {
                out.push('a');
                i += text[i..].find('}').map_or(b.len() - i, |n| n + 1);
            }
            b'\\' => {
                out.push_str(&text[i..(i + 2).min(b.len())]);
                i += 2;
            }
            b'.' => {
                out.push('a');
                i += 1;
            }
            _ => {
                let c = text[i..].chars().next().unwrap_or_default();
                out.push(if c.is_ascii() { c } else { 'a' });
                i += c.len_utf8();
            }
        }
    }
    out
}

/// Whether `set` holds `c`.
fn has(set: &Set, c: char) -> bool {
    set.ranges()
        .binary_search_by(|r| {
            if r.end() < c {
                std::cmp::Ordering::Less
            } else if r.start() > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Each cased character and the class it matches under the i flag.
fn fold_classes() -> &'static HashMap<char, &'static [char]> {
    static CLASSES: OnceLock<HashMap<char, &'static [char]>> = OnceLock::new();
    CLASSES.get_or_init(|| {
        tables::FOLD
            .iter()
            .flat_map(|class| class.iter().map(move |c| (*c, *class)))
            .collect()
    })
}

/// A group name closed by `close` at the start of `text`, and how many bytes
/// it and the closing character take.
fn group_name(text: &str, close: char) -> Result<(&str, usize), &'static str> {
    let name = word_name(text, close).ok_or(
        "a Python group name here is ASCII letters, digits and _, not starting with a digit, \
         closed by its bracket",
    )?;
    Ok((name, name.len() + 1))
}

/// `\ooo` at the start of `text`, where the first digit is 1 to 9: an octal
/// escape when three octal digits follow the backslash, else `None`.
fn octal_escape(text: &str) -> Result<Option<(char, usize)>, &'static str> {
    let b = text.as_bytes();
    let three = digit_run(&b[1..], 8, 3).len() == 3;
    three.then(|| octal_run(b)).transpose()
}

/// The one character the escape at the start of `text` stands for and the
/// escape's length.
fn escaped_char(text: &str, in_class: bool) -> Result<(char, usize), &'static str> {
    let b = text.as_bytes();
    let letter = b[1];
    let simple = match letter {
        b'a' => '\u{7}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'v' => '\u{b}',
        b'x' => return hex_escape(text, 2),
        b'u' => return hex_escape(text, 4),
        b'U' => return hex_escape(text, 8),
        b'0' => return octal_run(b),
        b'1'..=b'7' if in_class => return octal_run(b),
        _ if letter.is_ascii_alphanumeric() => {
            return Err(
                "a backslash before a letter or digit Python has no escape for, or one \
                        this dialect doesn't read",
            );
        }
        _ => {
            let c = text[1..].chars().next().unwrap_or_default();
            return Ok((c, 1 + c.len_utf8()));
        }
    };
    Ok((simple, 2))
}

/// An octal escape of up to three digits after the backslash, the first of
/// which is known to be one.
fn octal_run(b: &[u8]) -> Result<(char, usize), &'static str> {
    let run = digit_run(&b[1..], 8, 3);
    let c = coded(run, 8).filter(|c| u32::from(*c) <= 0o377);
    let c = c.ok_or("an octal escape past \\377, which Python rejects")?;
    Ok((c, 1 + run.len()))
}

/// `\x`, `\u` or `\U` and exactly `digits` hex digits.
fn hex_escape(text: &str, digits: usize) -> Result<(char, usize), &'static str> {
    let run = text.as_bytes().get(2..2 + digits);
    let c = run.and_then(|run| coded(run, 16)).ok_or(
        "a Python \\x, \\u or \\U escape needs its hex digits and names a character a UTF-8 text \
         can hold",
    )?;
    Ok((c, 2 + digits))
}
