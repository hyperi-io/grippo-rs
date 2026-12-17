// Project:   grippo
// File:      crates/grippo/src/sub/text/windows/command.rs
// Purpose:   A Windows command read out of the text it sits in, word by word
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Windows command read out of the text it sits in: where one starts,
//! whether it sits in a JSON string, and its words, each a span of the text.
//!
//! The shell and the string a command sits in are unknown, so this isn't a
//! strict cmd.exe split. It keeps the C runtime's rules where they hold
//! (blanks, the doubled quote, backslashes before a quote) and reads a quote
//! or a separator the leak-safe way where they don't: a run left open stops at
//! a line break or at a separator the next command follows, and a word never
//! takes a JSON string's closing quote. Nothing is allocated.

use std::iter::FusedIterator;
use std::marker::PhantomData;
use std::ops::Range;

/// How the text a command sits in spells its bytes.
pub trait Spelling: sealed::Sealed + Copy + Default + 'static {
    /// The byte at `at` as the command holds it, and the index after it.
    /// `None` at the end.
    fn next(text: &[u8], at: usize) -> Option<(u8, usize)>;

    /// Whether a `\"` is a quote the text decoded, never a JSON string's close.
    const DECODED: bool = false;
}

/// Each byte as written.
#[derive(Debug, Clone, Copy, Default)]
pub struct Plain;

/// A JSON string's body: its escapes read as the bytes they stand for, and a
/// bare `"` or a raw line feed its end.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonString;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Plain {}
    impl Sealed for super::JsonString {}
}

impl Spelling for Plain {
    #[inline]
    fn next(text: &[u8], at: usize) -> Option<(u8, usize)> {
        text.get(at).map(|&b| (b, at + 1))
    }
}

impl Spelling for JsonString {
    const DECODED: bool = true;

    #[inline]
    fn next(text: &[u8], at: usize) -> Option<(u8, usize)> {
        match *text.get(at)? {
            b'"' | b'\n' => None,
            b'\\' => Some(escape(text, at)),
            b => Some((b, at + 1)),
        }
    }
}

/// The byte the escape at `at` stands for, and the index after it. A `\u`
/// escape past ASCII is 0x80, an ordinary word byte, and an escape JSON
/// doesn't have is a `\`.
fn escape(text: &[u8], at: usize) -> (u8, usize) {
    let byte = match text.get(at + 1) {
        Some(&e @ (b'"' | b'\\' | b'/')) => e,
        Some(b'n') => b'\n',
        Some(b'r') => b'\r',
        Some(b't') => b'\t',
        Some(b'b') => 0x08,
        Some(b'f') => 0x0C,
        Some(b'u') => {
            let code = text
                .get(at + 2..at + 6)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u16::from_str_radix(h, 16).ok());
            return code.map_or((b'\\', at + 1), |v| {
                (
                    u8::try_from(v).ok().filter(u8::is_ascii).unwrap_or(0x80),
                    at + 6,
                )
            });
        }
        _ => return (b'\\', at + 1),
    };
    (byte, at + 2)
}

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

const fn is_break(b: u8) -> bool {
    matches!(b, b'\r' | b'\n')
}

/// Whether `lower`, lower-case ASCII, stands at `at`, ASCII case folded.
fn folded_at(text: &[u8], at: usize, lower: &[u8]) -> bool {
    text.get(at..at + lower.len())
        .is_some_and(|t| t.eq_ignore_ascii_case(lower))
}

/// The length of the blank at `at`: a space or tab, or with `escaped` the JSON
/// escape `\t`, `\u0009` or ` `. 0 when there is none.
fn blank_len(text: &[u8], at: usize, escaped: bool) -> usize {
    match text.get(at..) {
        Some([b' ' | b'\t', ..]) => 1,
        Some([b'\\', b't', ..]) if escaped => 2,
        Some(
            [b'\\', b'u', b'0', b'0', b'0', b'9', ..] | [b'\\', b'u', b'0', b'0', b'2', b'0', ..],
        ) if escaped => 6,
        _ => 0,
    }
}

/// The index after `subcommand` when `program`, then `subcommand`, starts a
/// command at `at`, read on the raw bytes. Both are lower-case ASCII.
///
/// Before `at` stands the start of the text, a byte that isn't a word byte, a
/// digit, or an `n`, `r` or `t` in either case, escaped or not, so `internet
/// use` starts a command. After `program` stand an optional `.exe`, an
/// optional closing quote, one or more blanks, then `subcommand` and the end
/// or a byte that isn't a word byte. An empty `subcommand` ends at the blanks.
/// With `escaped`, for text inside a JSON string, a blank may be spelt as its
/// escape.
#[must_use]
pub fn command_at(
    text: &[u8],
    at: usize,
    program: &[u8],
    subcommand: &[u8],
    escaped: bool,
) -> Option<usize> {
    if let Some(prev) = at.checked_sub(1).and_then(|i| text.get(i).copied()) {
        // An `n`, `r` or `t` may end an escape, or a password run into the command.
        let joined = matches!(prev.to_ascii_lowercase(), b'n' | b'r' | b't');
        if is_word(prev) && !prev.is_ascii_digit() && !joined {
            return None;
        }
    }
    if !folded_at(text, at, program) {
        return None;
    }
    let mut i = at + program.len();
    if folded_at(text, i, b".exe") {
        i += 4;
    }
    match text.get(i..) {
        Some([b'\\', b'"', ..]) => i += 2,
        Some([b'"' | b'\'', ..]) => i += 1,
        _ => {}
    }
    let first = i;
    while let len @ 1.. = blank_len(text, i, escaped) {
        i += len;
    }
    if i == first {
        return None;
    }
    if subcommand.is_empty() {
        return Some(i);
    }
    if !folded_at(text, i, subcommand) {
        return None;
    }
    let end = i + subcommand.len();
    match text.get(end) {
        Some(&b) if is_word(b) => None,
        _ => Some(end),
    }
}

/// How far a read that takes its positions in order has gone along a line, so
/// a position on the same line goes on from there and one on another line, or
/// before it, starts that line's read at its first byte.
#[derive(Debug, Clone, Copy, Default)]
pub struct LineCursor(Option<usize>);

impl LineCursor {
    /// A cursor that has read up to `upto`.
    #[must_use]
    pub const fn at(upto: usize) -> Self {
        Self(Some(upto))
    }

    /// Where the read for `at` starts, and whether that is the first byte of a
    /// line the cursor hasn't read.
    #[must_use]
    #[inline]
    pub fn start(self, text: &[u8], at: usize) -> (usize, bool) {
        match self.0 {
            Some(upto) if upto <= at && memchr::memchr(b'\n', &text[upto..at]).is_none() => {
                (upto, false)
            }
            _ => (
                memchr::memrchr(b'\n', &text[..at]).map_or(0, |p| p + 1),
                true,
            ),
        }
    }

    /// How far the cursor has read, `None` before its first position.
    #[must_use]
    pub const fn upto(self) -> Option<usize> {
        self.0
    }

    /// Moves the cursor to `upto`.
    #[inline]
    pub const fn set(&mut self, upto: usize) {
        self.0 = Some(upto);
    }
}

/// Whether a command start sits in a JSON string, walked so each byte of a
/// line is read once across every start on it.
#[derive(Debug, Clone, Default)]
pub struct StringWalk {
    /// Where the walk stands.
    cursor: LineCursor,
    /// The line's first byte past blanks is `"`, or a `{` or `[` a JSON value follows.
    json: bool,
    /// That byte is `{` or `[` and a string or bracket follows, so the line
    /// is JSON rather than a guess.
    sure: bool,
    /// The walk at its cursor is inside a string.
    inside: bool,
}

impl StringWalk {
    /// True when the line holding `at` starts with `"`, with a `{` or `[` a
    /// JSON value or close follows, or holds a `{` or `[` a `"` follows, past
    /// spaces, tabs and CR, and a walk of its strings from there ends inside
    /// one at `at`, or on the byte after an escape's backslash.
    pub fn inside(&mut self, text: &[u8], at: usize) -> bool {
        let (from, fresh) = self.cursor.start(text, at);
        let mut from = if fresh {
            let line = from;
            let lead = text[line..at]
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r'))
                .count();
            let first = (line + lead < at).then(|| text[line + lead]);
            // A bracket opens JSON only when a JSON value or close follows it, so `[INFO]` doesn't.
            let after = text.get(line + lead + 1..at).unwrap_or_default();
            let rest = &after[after
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r'))
                .count()..];
            let value = rest.first().is_some_and(|&b| {
                matches!(b, b'"' | b'{' | b'[' | b']' | b'}' | b'-') || b.is_ascii_digit()
            }) || [&b"true"[..], b"false", b"null"].iter().any(|word| {
                rest.starts_with(word)
                    && !rest.get(word.len()).is_some_and(u8::is_ascii_alphanumeric)
            });
            let bracket = matches!(first, Some(b'{' | b'['));
            self.json = first == Some(b'"') || (bracket && value);
            let word = [&b"true"[..], b"false", b"null"]
                .iter()
                .any(|w| rest.starts_with(w));
            self.sure = bracket && (matches!(rest.first(), Some(b'"' | b'{' | b'[')) || word);
            self.inside = false;
            line + lead
        } else {
            from
        };
        if !self.json {
            // JSON behind a prefix, as a syslog line holds it, starts at its first `{"` or `["`.
            let Some(open) = json_open(text, from, at) else {
                self.cursor.set(at);
                return false;
            };
            (self.json, from) = (true, open);
        }
        let mut i = from;
        while i < at {
            let rest = &text[i..at];
            let hop = if self.inside {
                memchr::memchr2(b'"', b'\\', rest)
            } else {
                memchr::memchr(b'"', rest)
            };
            let Some(hop) = hop else {
                i = at;
                break;
            };
            i += hop;
            if text[i] == b'\\' {
                i += 2;
            } else {
                self.inside = !self.inside;
                i += 1;
            }
        }
        self.cursor.set(i);
        self.inside && i <= at + 1
    }

    /// Whether the line [`Self::inside`] last walked opens on a `{` or `[`
    /// that a string or bracket follows.
    #[must_use]
    pub const fn line_sure(&self) -> bool {
        self.sure
    }
}

/// The first `{` or `[` in `text[from..to]` that a `"` follows past blanks.
fn json_open(text: &[u8], from: usize, to: usize) -> Option<usize> {
    let mut i = from;
    while let Some(hop) = memchr::memchr2(b'{', b'[', &text[i..to]) {
        let p = i + hop;
        let next = text[p + 1..to]
            .iter()
            .find(|&&b| !matches!(b, b' ' | b'\t' | b'\r'));
        if next == Some(&b'"') {
            return Some(p);
        }
        i = p + 1;
    }
    None
}

/// What a word is, read from the bytes its [`Spelling`] gives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags(u8);

impl Flags {
    /// The first byte is `/`.
    pub const SWITCH: Self = Self(1);
    /// The word, cut at its first soft separator, is exactly `*`.
    pub const PROMPT: Self = Self(2);
    /// One closed quoted run with no byte in it and none after it.
    pub const EMPTY: Self = Self(4);
    /// After its opening quote, if it has one, the word starts `\\`.
    pub const UNC: Self = Self(8);
    /// A letter, up to 3 letters or digits, and `:`, as `x:` and `lpt1:` are.
    pub const DRIVE: Self = Self(16);
    /// A quoted run in it never closed, so the word ends the command.
    pub const UNCLOSED: Self = Self(32);

    /// Whether every flag of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    const fn with(self, other: Self, on: bool) -> Self {
        if on { Self(self.0 | other.0) } else { self }
    }
}

/// One word of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// As written, quotes included.
    pub span: Range<usize>,
    /// What the word is.
    pub flags: Flags,
    /// Where a quoted run holding a blank goes on past its first blank: the
    /// first byte past the blanks there, when that is inside the word.
    pub tail: Option<usize>,
    /// The first bare `&` or `|` in it, where cmd starts the next command.
    pub cut: Option<usize>,
    /// Past the one `;` or spelt break it ends on before the next command.
    pub through: Option<usize>,
}

impl Word {
    /// [`Self::tail`] when the run never closed, so what stands after its
    /// first blank is hidden.
    #[must_use]
    pub fn open_tail(&self) -> Option<usize> {
        self.tail.filter(|_| self.flags.contains(Flags::UNCLOSED))
    }

    /// A secret from `start` to this word's end: a password ends at a bare
    /// `&` or `|`, though a share or a run left open goes on, and it keeps the
    /// `;` or spelt break before the next command.
    #[must_use]
    pub fn secret_from(&self, start: usize) -> Range<usize> {
        let runs_on = self.flags.contains(Flags::UNC) || self.flags.contains(Flags::UNCLOSED);
        match self.cut {
            Some(cut) if !runs_on && start < cut => start..cut,
            _ => start..self.through.unwrap_or(self.span.end),
        }
    }

    /// Whether this is a switch named `name`, lower-case ASCII, compared
    /// without ASCII case up to its `:` or end.
    #[must_use]
    pub fn is_switch<S: Spelling>(&self, text: &[u8], name: &[u8]) -> bool {
        if !self.flags.contains(Flags::SWITCH) {
            return false;
        }
        let Some((_, mut at)) = S::next(text, self.span.start) else {
            return false;
        };
        for &want in name {
            match S::next(text, at) {
                Some((b, next)) if at < self.span.end && b.to_ascii_lowercase() == want => {
                    at = next;
                }
                _ => return false,
            }
        }
        at >= self.span.end || S::next(text, at).is_some_and(|(b, _)| b == b':')
    }
}

/// The words of one command. See [`words`].
#[derive(Debug, Clone)]
pub struct Words<'a, S: Spelling> {
    text: &'a [u8],
    pos: usize,
    starts: &'a [usize],
    split: bool,
    done: bool,
    spelling: PhantomData<S>,
}

/// The words of the command whose arguments start at `from`, in order, up to
/// the end of the command. `starts` is every command start in `text`, sorted:
/// a separator one of them follows ends this command.
///
/// With `split`, a quote after a switch's `:` is an ordinary byte, the
/// reading for a quote that was meant to stay open.
#[must_use]
pub const fn words<'a, S: Spelling>(
    text: &'a [u8],
    from: usize,
    starts: &'a [usize],
    split: bool,
) -> Words<'a, S> {
    Words {
        text,
        pos: from,
        starts,
        split,
        done: false,
        spelling: PhantomData,
    }
}

/// How a quoted run opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opener {
    /// `'`: `''` is one literal `'`.
    Single,
    /// `"`: an odd run of backslashes makes a `"` literal, and `""` is a
    /// literal that leaves the run open, as the C runtime reads it.
    Double,
    /// `\"`: the next `"` ends it.
    Escaped,
}

/// A quoted run: where it stopped, whether it closed, and its first blank.
struct Run {
    end: usize,
    closed: bool,
    blank: Option<usize>,
}

impl<S: Spelling> Words<'_, S> {
    /// How far the words read: the end of the command once they are done.
    #[must_use]
    pub const fn read_to(&self) -> usize {
        self.pos
    }

    #[inline]
    fn at(&self, i: usize) -> Option<(u8, usize)> {
        S::next(self.text, i)
    }

    fn byte(&self, i: usize) -> Option<u8> {
        self.at(i).map(|(b, _)| b)
    }

    /// The index after a line break at `i`: CRLF, LF or CR.
    fn after_break(&self, i: usize) -> Option<usize> {
        match self.at(i)? {
            (b'\r', j) => Some(match self.at(j) {
                Some((b'\n', k)) => k,
                _ => j,
            }),
            (b'\n', j) => Some(j),
            _ => None,
        }
    }

    /// The index after a `^` or a backtick and the line break straight after
    /// it, which carry the command on to the next line.
    fn after_join(&self, i: usize) -> Option<usize> {
        match self.at(i)? {
            (b'^' | b'`', j) => self.after_break(j),
            _ => None,
        }
    }

    /// The index after a `\` then `n`, `r` or `t` in either case at `i`, a
    /// separator the text spells out.
    fn after_spelt(&self, i: usize) -> Option<usize> {
        match self.at(i)? {
            (b'\\', j) => match self.at(j)? {
                (b'n' | b'r' | b't' | b'N' | b'R' | b'T', k) => Some(k),
                _ => None,
            },
            _ => None,
        }
    }

    /// The end of the run of `;`, `&`, `|` and spelt separators at `i`, and
    /// whether a command starts past it and the blanks after it.
    fn separators(&self, i: usize) -> (usize, bool) {
        let mut j = i;
        loop {
            match self.at(j) {
                Some((b';' | b'&' | b'|', k)) => j = k,
                _ => match self.after_spelt(j) {
                    Some(k) => j = k,
                    None => break,
                },
            }
        }
        let mut k = j;
        while let Some((b, next)) = self.at(k)
            && is_blank(b)
        {
            k = next;
        }
        (j, self.starts.binary_search(&k).is_ok())
    }

    /// The quoted run `opener` starts at `start`.
    fn run(&self, start: usize, opener: Opener) -> Run {
        let mut i = start;
        let width = if opener == Opener::Escaped { 2 } else { 1 };
        for _ in 0..width {
            i = self.at(i).map_or(i, |(_, j)| j);
        }
        let mut blank = None;
        while let Some((c, j)) = self.at(i) {
            let stops = is_break(c)
                || ((matches!(c, b';' | b'&' | b'|') || self.after_spelt(i).is_some())
                    && self.separators(i).1);
            if stops {
                break;
            }
            if is_blank(c) && blank.is_none() {
                blank = Some(i);
            }
            let closed = |end| Run {
                end,
                closed: true,
                blank,
            };
            match (opener, c) {
                (Opener::Single, b'\'') => match self.at(j) {
                    Some((b'\'', k)) => i = k,
                    _ => return closed(j),
                },
                (Opener::Single, _) => i = j,
                (_, b'\\') => {
                    let (mut k, mut count) = (j, 1_usize);
                    while let Some((b'\\', next)) = self.at(k) {
                        (k, count) = (next, count + 1);
                    }
                    match self.at(k) {
                        Some((b'"', after)) if opener == Opener::Escaped => return closed(after),
                        Some((b'"', after)) if !count.is_multiple_of(2) => i = after,
                        _ => i = k,
                    }
                }
                (Opener::Double, b'"') if self.byte(j) == Some(b'"') => {
                    i = self.at(j).map_or(j, |(_, k)| k);
                }
                (_, b'"') => return closed(j),
                _ => i = j,
            }
        }
        Run {
            end: i,
            closed: false,
            blank,
        }
    }

    /// The quote that opens a run at `i`.
    fn opener(&self, i: usize) -> Option<Opener> {
        match self.at(i)? {
            (b'\'', _) => Some(Opener::Single),
            (b'"', _) => Some(Opener::Double),
            (b'\\', j) if self.byte(j) == Some(b'"') => Some(Opener::Escaped),
            _ => None,
        }
    }

    /// Whether a quote whose next byte is at `i` closes a string the command
    /// sits in. A letter or digit straight after its `,`, `}`, `]` or `:`, as
    /// in `pa",zz`, carries the word on.
    fn closes(&self, i: usize) -> bool {
        match self.at(i) {
            None | Some((b' ' | b'\t' | b'\r' | b'\n', _)) => true,
            Some((b',' | b'}' | b']' | b':', j)) => {
                !self.byte(j).is_some_and(|b| b.is_ascii_alphanumeric())
            }
            Some((b'\\', j)) => self.byte(j) == Some(b'"'),
            Some(_) => false,
        }
    }

    /// The word's flags, read from up to its first 6 bytes.
    fn flags(&self, span: &Range<usize>, soft: Option<usize>, unclosed: bool) -> Flags {
        let mut head = [0_u8; 6];
        let (mut len, mut i, mut after_first) = (0, span.start, span.end);
        while len <= head.len()
            && i < span.end
            && let Some((b, j)) = self.at(i)
        {
            if let Some(slot) = head.get_mut(len) {
                *slot = b;
            }
            if len == 0 {
                after_first = j;
            }
            (len, i) = (len + 1, j);
        }
        let bytes = &head[..len.min(head.len())];
        let unquoted = match bytes {
            [b'\\', b'"', rest @ ..] | [b'"' | b'\'', rest @ ..] | rest => rest,
        };
        let drive = len <= 5
            && matches!(bytes, [first, middle @ .., b':']
                if first.is_ascii_alphabetic() && middle.iter().all(u8::is_ascii_alphanumeric));
        Flags::default()
            .with(Flags::UNCLOSED, unclosed)
            .with(Flags::SWITCH, bytes.first() == Some(&b'/'))
            .with(
                Flags::PROMPT,
                bytes.first() == Some(&b'*')
                    && (after_first == span.end || Some(after_first) == soft),
            )
            .with(
                Flags::EMPTY,
                len <= 4 && matches!(bytes, b"\"\"" | b"''" | b"\\\"\\\""),
            )
            .with(Flags::UNC, unquoted.starts_with(b"\\\\"))
            .with(Flags::DRIVE, drive)
    }

    /// Past the `;` or spelt break a run left open stopped at, which a
    /// command follows.
    fn through_open(&self, run: &Run) -> Option<usize> {
        if run.closed {
            return None;
        }
        match self.at(run.end)? {
            (b';', k) => Some(k),
            _ => self.after_spelt(run.end),
        }
    }

    /// The first byte past the blanks at `blank`, when it is before `end`.
    fn past_blanks(&self, blank: usize, end: usize) -> Option<usize> {
        let mut i = blank;
        while i < end
            && let Some((b, j)) = self.at(i)
            && is_blank(b)
        {
            i = j;
        }
        (i < end).then_some(i)
    }

    /// The next word, `None` once the command has ended.
    pub fn next_word(&mut self) -> Option<Word> {
        if self.done {
            return None;
        }
        self.done = true;
        loop {
            match self.at(self.pos) {
                Some((b, j)) if is_blank(b) => self.pos = j,
                _ => match self.after_join(self.pos) {
                    Some(j) => self.pos = j,
                    None => break,
                },
            }
        }
        let start = self.pos;
        let (c, j) = self.at(start)?;
        if matches!(c, b'\r' | b'\n' | b'&' | b'|' | b'<' | b'>')
            || (c.is_ascii_digit() && matches!(self.byte(j), Some(b'<' | b'>')))
        {
            return None;
        }
        let opener = self.opener(start);
        if opener == Some(Opener::Double) && self.byte(j).is_none_or(is_break) {
            return None;
        }
        let switch = c == b'/';
        let (mut blank, mut soft, mut unclosed, mut ends) = (None, None, false, false);
        let (mut cut, mut through) = (None, None);
        let mut pos = start;
        let mut open = true;
        if let Some(opener) = opener {
            let run = self.run(start, opener);
            (pos, blank, unclosed, open) = (run.end, run.blank, !run.closed, run.closed);
            through = self.through_open(&run);
        }
        // The byte before `pos` as the word reads it, for a quote after a switch's `:`.
        let mut prev = 0_u8;
        // Where a backtick carrying the command on to the next line ends the word.
        let mut joined = None;
        while open && let Some((c, j)) = self.at(pos) {
            if is_blank(c) {
                break;
            }
            // A command run into the word, as in `p4ss5net use`, starts there.
            if pos > start && self.starts.binary_search(&pos).is_ok() {
                ends = true;
                break;
            }
            if c == b'`'
                && let Some(after) = self.after_join(pos)
            {
                (joined, pos) = (Some(pos), after);
                break;
            }
            if c == b'^' {
                (pos, prev) = match (self.after_join(pos), self.at(j)) {
                    (Some(after), _) => (after, 0),
                    (None, Some((b, k))) if !is_blank(b) && !is_break(b) => (k, b),
                    _ => (j, c),
                };
                continue;
            }
            if matches!(c, b'\r' | b'\n' | b'<' | b'>') {
                ends = true;
                break;
            }
            // Inside a word `&` and `|` are mistyped value bytes unless a command follows.
            if matches!(c, b';' | b'&' | b'|') || self.after_spelt(pos).is_some() {
                let (after, follows) = self.separators(pos);
                if follows {
                    ends = true;
                    if pos > start && !matches!(c, b'&' | b'|') {
                        through = if c == b';' {
                            Some(j)
                        } else {
                            self.after_spelt(pos)
                        };
                    }
                    break;
                }
                if matches!(c, b'&' | b'|') {
                    cut = cut.or(Some(pos));
                }
                soft = soft.or(Some(pos));
                (pos, prev) = (after, 0);
                continue;
            }
            let colon = switch && pos > start && prev == b':' && !self.split;
            prev = c;
            let quote = match c {
                // An even run before a `"` is escaped backslashes, so the `"` is bare.
                b'\\' if self.byte(j) == Some(b'\\') => {
                    let (mut last, mut k, mut run) = (pos, j, 1_usize);
                    while let Some((b'\\', next)) = self.at(k) {
                        (last, k, run) = (k, next, run + 1);
                    }
                    let even = run.is_multiple_of(2) && self.byte(k) == Some(b'"');
                    pos = if even { k } else { last };
                    continue;
                }
                b'\'' if colon => Some(Opener::Single),
                b'\\' if self.byte(j) == Some(b'"') => {
                    if colon {
                        Some(Opener::Escaped)
                    } else {
                        let after = self.at(j).map_or(j, |(_, k)| k);
                        if !S::DECODED && self.closes(after) {
                            ends = true;
                            break;
                        }
                        pos = after;
                        continue;
                    }
                }
                b'"' if colon || self.byte(j) == Some(b'"') => Some(Opener::Double),
                b'"' if self.closes(j) => {
                    ends = true;
                    break;
                }
                // A `"` mid-word opens a run the C runtime closes, as it reads it,
                // unless JSON punctuation before it makes the word a JSON fragment.
                b'"' if pos > start
                    && !matches!(self.text[pos - 1], b',' | b':' | b'"' | b'[' | b'{')
                    && !switch
                    && !self.split
                    && self.run(pos, Opener::Double).closed =>
                {
                    Some(Opener::Double)
                }
                _ => None,
            };
            match quote {
                Some(opener) => {
                    let run = self.run(pos, opener);
                    pos = run.end;
                    blank = blank.or(run.blank);
                    unclosed = !run.closed;
                    open = run.closed;
                    through = self.through_open(&run);
                }
                None => pos = j,
            }
        }
        self.pos = pos;
        if pos == start {
            return None;
        }
        self.done = ends || unclosed;
        let span = start..joined.unwrap_or(pos);
        let tail = blank.and_then(|b| self.past_blanks(b, span.end));
        Some(Word {
            flags: self.flags(&span, soft, unclosed),
            span,
            tail,
            cut,
            through,
        })
    }
}

impl Iterator for Words<'_, Plain> {
    type Item = Word;

    fn next(&mut self) -> Option<Word> {
        self.next_word()
    }
}

impl Iterator for Words<'_, JsonString> {
    type Item = Word;

    fn next(&mut self) -> Option<Word> {
        self.next_word()
    }
}

impl FusedIterator for Words<'_, Plain> {}
impl FusedIterator for Words<'_, JsonString> {}

#[cfg(test)]
mod tests;
