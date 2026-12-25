// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/command.rs
// Purpose:   A rule that finds a secret by its place in a command
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A rule keyed on a command's arguments in place of a regex: the secret is
//! the argument at a place, the one after a share, or the one a flag names.
//!
//! The log doesn't say which shell ran the command, so no shell's quoting is
//! followed: where a quote doesn't close, the rest of the command is masked.

use std::ops::Range;

use aho_corasick::MatchKind;

use crate::sub::core::escape::backslash_run;
use crate::sub::kernel::kernel::ByteClass;
use crate::sub::strmatch::strmatch::scan::LiteralScan;
use crate::sub::text::html;

use super::config::CommandSpec;
use super::field::{Open, before_quote};

const BLANKS: u128 = 1 << b' ' | 1 << b'\t' | 1 << b'\n' | 1 << b'\r';
const QUOTES: u128 = 1 << b'"' | 1 << b'\'';
const ESCAPES: u128 = 1 << b'\\' | 1 << b'^' | 1 << b'`';
const CUTS: u128 = 1 << b'>' | 1 << b'<' | 1 << b'|' | 1 << b'&' | 1 << b';';
/// The bytes a command is read by.
static MARKS: ByteClass = ByteClass::new(BLANKS | QUOTES | ESCAPES | CUTS);

/// Where the secret sits.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// This argument, counted from 1, switches not counted.
    Argument(usize),
    /// The argument after the first share. The lower-case switch names a
    /// password can follow with no share.
    AfterShare(Box<[Box<[u8]>]>),
    /// The rest of an argument starting with a `glued` flag, or the argument
    /// after a `next` flag.
    Flags {
        glued: Box<[Box<[u8]>]>,
        next: Box<[Box<[u8]>]>,
    },
}

/// One command rule, compiled.
#[derive(Debug, Clone)]
pub(super) struct CommandRule {
    /// Lower-case, longest first, so `net1` is tried before `net`.
    programs: Box<[Box<[u8]>]>,
    subcommand: Box<[u8]>,
    place: Place,
    /// Every occurrence of a program, without ASCII case.
    pub(super) finder: Box<LiteralScan>,
    /// How far into a program each of the rule's keywords starts, each offset once.
    offsets: Box<[usize]>,
}

/// Where the commands of one text end, read on from command to command so
/// each byte is read once for each of the strings that may hold them.
#[derive(Debug)]
pub(super) struct CommandScan<'o> {
    pub(super) open: &'o mut Open,
    pass: Pass,
    /// The next end a command has, by the strings open at its start.
    ends: [Option<usize>; 8],
    /// How far `'` is read, and whether the last one opened a string.
    apostrophe: (usize, bool),
}

/// How far a flag rule has read the command it's in, left to right.
#[derive(Debug, Default)]
struct Pass {
    at: usize,
    end: usize,
    /// The close of the open quote, empty at the command's end where it never closes.
    close: Range<usize>,
    /// Whether it's in a string of `"`, `'` or `\"`, where such a quote inside is unclear.
    within: [bool; 4],
    /// Where a separator ends the command again, the close of a quote.
    hold: usize,
    /// The end of the last password read.
    read: usize,
}

impl<'o> CommandScan<'o> {
    pub(super) fn new(open: &'o mut Open) -> Self {
        Self {
            open,
            pass: Pass::default(),
            ends: [None; 8],
            apostrophe: (0, false),
        }
    }

    /// Whether the last `'` before `at` opened a string.
    fn apostrophe(&mut self, text: &[u8], at: usize) -> bool {
        let (from, open) = self.apostrophe;
        let last = text
            .get(from..at)
            .and_then(|read| memchr::memrchr(b'\'', read));
        let open = last.map_or(open, |n| {
            let (before, after) = (text[..from + n].last(), &text[from + n + 1..]);
            !stops(after) && before.is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'\'')
        });
        self.apostrophe = (at, open);
        open
    }

    /// The end of the command whose arguments start at `at`: its line's, an
    /// XML element's close, or the close of the innermost string it is in.
    fn end(&mut self, text: &[u8], at: usize) -> usize {
        let open = self.open.at(text, at);
        let (quoted, json, inner) = (open.quoted(), open.json[0], open.inner());
        let known =
            &mut self.ends[usize::from(quoted) | usize::from(json) << 1 | usize::from(inner) << 2];
        known.take_if(|end| *end < at);
        *known.get_or_insert_with(|| {
            let whole = |i: usize| backslash_run(&text[..i]).is_multiple_of(2);
            let flag = |i: usize| matches!(text[..i], [.., b' ', b'-', b'A'..=b'z']);
            let after =
                |i: usize| i == at || flag(i) || matches!(text[i - 1], b' ' | b'\t' | b':' | b'=');
            let argument = |b: &u8| !is_blank(*b) && !b",;)]}>&|".contains(b);
            // For a plain quote and a `\"` one.
            let (mut nested, mut past) = ([false; 2], at);
            let named = |b: &&u8| !(b.is_ascii_alphanumeric() || b"_:.-".contains(b));
            let tag = |i: usize| text[i..].iter().find(named).is_none_or(|&b| b == b'>');
            let mut ends = |i: usize| {
                let len = match (text[i], text.get(i + 1)) {
                    _ if i < past => return false,
                    (b'\n' | b'\r', _) => return !carries_on(&text[..i]),
                    (b'<', Some(b'/')) => return tag(i + 2),
                    (b'\\', Some(b'n' | b'r')) if json && whole(i) => return true,
                    (b'"', _) if quoted && whole(i) => 1,
                    (b'\\', Some(b'"')) if inner && backslash_run(&text[..i]).is_multiple_of(4) => {
                        2
                    }
                    _ => return false,
                };
                let (quote, rest) = text[i..].split_at(len);
                let (nested, next) = (&mut nested[len - 1], rest.first());
                // A doubled quote is one quote of a CSV cell, or an empty argument.
                let doubled = !*nested && rest.starts_with(quote);
                past = i + len + if doubled { len } else { 0 };
                // One written inside the string opens an argument, as in `c="net user "bob" x"`.
                let word = next.is_some_and(u8::is_ascii_alphanumeric);
                // `'"'"'` is one quote a shell hands on.
                let shell = text[..i].ends_with(b"'") && next == Some(&b'\'');
                let opens = !*nested && (word || shell || after(i) && next.is_some_and(argument));
                // A flag straight after it goes on with the command.
                let closes = !(*nested || doubled || opens || rest.starts_with(b" -"));
                *nested = opens && !doubled;
                closes
            };
            let mut to = at + MARKS.until(&text[at..]);
            while to < text.len() && !ends(to) {
                to += 1 + MARKS.until(&text[to + 1..]);
            }
            to
        })
    }
}

/// One word of a command, its quotes included.
struct Word<'a> {
    at: usize,
    bytes: &'a [u8],
    /// The quote it starts with, or nothing.
    quote: &'a [u8],
    /// Where a quote in it opens or closes is unclear. One that doesn't close runs to the
    /// command's end.
    open: bool,
    /// Where a `>`, `<`, `|` or `&` outside its quotes that nothing escapes ends it as a password.
    cut: usize,
    /// Its last character, 0 for one written as an XML reference.
    last: u8,
}

impl<'a> Word<'a> {
    /// The word at `at` past blanks, of a command ending at `end`: up to a
    /// blank outside its quotes. A quote closes at the next one written with
    /// as many backslashes, and the same quote, a letter or a digit straight after makes it
    /// unclear. A flag's password starts at `from`, and a separator past it ends the word.
    fn read(text: &'a [u8], at: usize, end: usize, from: usize) -> Option<Self> {
        let blanks = |&b: &u8| is_blank(b) || matches!(b, b'\n' | b'\r');
        let mut start = at + text[at..end].iter().position(|b| !blanks(b))?;
        while matches!(text[start..end], [b'^' | b'`' | b'\\', b'\n' | b'\r', ..]) {
            start += 1 + text[start + 1..end].iter().position(|b| !blanks(b))?;
        }
        let (mut to, mut open, mut cut, mut last) = (start, false, usize::MAX, 0);
        // An `&` or `|` that starts the password has no other end it.
        let whole = matches!(char_at(text, from), (b'&' | b'|', 1));
        while to < end && !is_blank(text[to]) {
            let plain = MARKS.until(&text[to..end]);
            if plain > 0 {
                to += plain;
                last = text[to - 1];
                continue;
            }
            let (read, len) = char_at(&text[..end], to);
            let quote = &text[to..to + len];
            // Only a quote counts the backslashes before it, so a run of them is read once.
            let run = matches!(read, b'"' | b'\'').then(|| backslash_run(&text[start..to]));
            let close = run
                .and_then(|run| next_quote(&text[..end], to + len, quote, run))
                .map(|n| n + len)
                .filter(|&n| closes(&text[..end], n, read));
            let opens = match read {
                b'"' | b'\'' if to == start || matches!(text[to - 1], b':' | b'=') => true,
                // An apostrophe in a password opens where another closes it.
                b'"' | b'\'' if text[to] != b'"' => {
                    let closed = close.is_some_and(|n| !b" \t=:".contains(&text[n - len - 1]));
                    text[start] == b'-' && (closed || to == start + 2) || from == start && closed
                }
                _ => read == b'"',
            };
            let ends = match read {
                b'>' | b'<' | b'|' | b'&' => len == 1,
                b';' => to >= from && stops(&text[to + 1..end]),
                // A quote closing past a token a scrub wrote is the string's around it.
                b'"' | b'\'' => {
                    let token = to > from && super::redact::is_token(&text[from..to]);
                    token && closes(&text[..end], to + len, read)
                }
                _ => false,
            };
            if to > start && ends && !escaped(&text[..to]) {
                if to < from {
                    cut = cut.min(to);
                } else if !whole {
                    break;
                }
            }
            to += len;
            last = if len == 1 { read } else { 0 };
            if opens {
                // One opened inside a word may be the close of a string the command is in.
                let before = text[start..to - len - run.unwrap_or(0)].last();
                let stray = before.is_some_and(|b| !matches!(b, b':' | b'='));
                let read = &text[to..close.unwrap_or(end)];
                open |= close.is_none() || stray && read.iter().any(|&b| is_blank(b));
                to += read.len();
            }
        }
        let bytes = &text[start..to];
        Some(Self {
            at: start,
            bytes,
            quote: quote(bytes),
            open,
            cut,
            last,
        })
    }

    const fn span(&self) -> Range<usize> {
        self.at..self.at + self.bytes.len()
    }

    /// The word past a quote that opens it.
    fn unquoted(&self) -> &'a [u8] {
        &self.bytes[self.quote.len()..]
    }

    /// What an unclear quote may hide: all past the word's first blank.
    fn hidden(&self) -> Option<Range<usize>> {
        let word = self.open.then_some(self.bytes)?;
        let blank = word.iter().position(|&b| is_blank(b))?;
        let past = word[blank..].iter().position(|&b| !is_blank(b))?;
        Some(self.at + blank + past..self.span().end)
    }

    /// Whether it's a `*` that prompts for the password, or an empty string.
    fn prompts(&self) -> bool {
        self.bytes == b"*" || self.unquoted() == self.quote
    }

    /// Whether it's a redirect, as `<`, `>` and `2>nul` are.
    fn redirects(&self) -> bool {
        let at = usize::from(self.bytes[0].is_ascii_digit());
        matches!(char_at(self.bytes, at).0, b'<' | b'>')
    }

    /// Whether it names a share: `\\host\share`, or a `WebDAV` URL.
    fn is_share(&self) -> bool {
        let word = self.unquoted();
        let (http, rest) = word.split_at_checked(4).unwrap_or_default();
        let http = http.eq_ignore_ascii_case(b"http");
        word.starts_with(b"\\\\") || (http && matches!(rest, [b':', ..] | [_, b':', ..]))
    }

    /// Whether it's a device a share is mounted on, as `x:` and `lpt1:` are.
    const fn is_device(&self) -> bool {
        match self.bytes {
            [drive, b':'] => drive.is_ascii_alphabetic(),
            [port @ .., b'0'..=b'9', b':'] => port.eq_ignore_ascii_case(b"lpt"),
            _ => false,
        }
    }

    /// Whether it's the switch `name`, with a value or not.
    fn switches(&self, name: &[u8]) -> bool {
        let rest = self.unquoted().strip_prefix(b"/").unwrap_or_default();
        let (word, rest) = rest.split_at_checked(name.len()).unwrap_or_default();
        word.eq_ignore_ascii_case(name) && !rest.first().is_some_and(u8::is_ascii_alphanumeric)
    }
}

const fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// Whether a word ends before `rest`: at a blank, a separator, a line's end or the text's.
const fn stops(rest: &[u8]) -> bool {
    matches!(
        rest,
        [] | [b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|', ..]
    )
}

/// Where the next `quote` written with `run` backslashes is, from `at`. No log escapes one 16 deep,
/// and each depth reads on to the end.
fn next_quote(text: &[u8], at: usize, quote: &[u8], run: usize) -> Option<usize> {
    memchr::memchr_iter(quote[0], text.get(at..).filter(|_| run < 16)?)
        .map(|n| at + n)
        .find(|&n| text[n..].starts_with(quote) && backslash_run(&text[..n]) == run)
}

/// Whether a `quote` that ends at `past` closes: a letter, a digit or the same quote straight after
/// it makes it unclear.
fn closes(text: &[u8], past: usize, quote: u8) -> bool {
    let after = char_at(text, past).0;
    !after.is_ascii_alphanumeric() && after != quote
}

/// Whether the line `text` ends in is carried on past its break, by a `^`, a backtick or a `\` with
/// a blank before it.
fn carries_on(text: &[u8]) -> bool {
    let line = text.strip_suffix(b"\r").unwrap_or(text);
    matches!(line, [.., b' ' | b'\t', b'^' | b'`' | b'\\'])
}

/// Whether `text` ends in a `^`, a backtick or a backslash that escapes what follows it.
fn escaped(text: &[u8]) -> bool {
    let run = |b: &u8| text.iter().rev().take_while(|&c| c == b).count();
    let last = text.last().filter(|&b| b"^`\\".contains(b));
    last.is_some_and(|b| !run(b).is_multiple_of(2))
}

const fn is_separator(b: u8) -> bool {
    matches!(b, b';' | b'&' | b'|')
}

/// The byte at `at` and the length it's written in, an XML reference read as its
/// character and a `"` doubled in a CSV cell as one. A character over U+00FF and the
/// text's end are a NUL.
#[inline]
fn char_at(text: &[u8], at: usize) -> (u8, usize) {
    match text.get(at) {
        Some(b'"' | b'&') => written_at(&text[at..]),
        byte => (byte.copied().unwrap_or(0), 1),
    }
}

/// [`char_at`] for the start of `text`, a `"` or an `&`.
fn written_at(text: &[u8]) -> (u8, usize) {
    match text {
        [b'"', b'"', b, ..] if !matches!(b, b'"' | b' ' | b'\t') => (b'"', 2),
        [b'"', ..] => (b'"', 1),
        _ => html::reference(text, 0, usize::MAX)
            .map_or((b'&', 1), |(c, len)| (u8::try_from(c).unwrap_or(0), len)),
    }
}

/// The quote `word` starts with as written, or nothing.
fn quote(word: &[u8]) -> &[u8] {
    let escape = usize::from(word.starts_with(b"\\"));
    match char_at(word, escape) {
        (b'"', len) => &word[..escape + len],
        (b'\'', len) if escape == 0 => &word[..len],
        _ => &[],
    }
}

/// Whether `word` is nothing, or a quote closed straight away.
fn is_empty(word: &[u8]) -> bool {
    let quote = quote(word);
    word.strip_prefix(quote) == Some(quote)
}

fn is_name(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A flag as written: a `-`, then ASCII letters, digits, `-` and `=`.
fn is_flag(flag: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'=');
    let rest = flag.strip_prefix('-').unwrap_or_default();
    !rest.is_empty() && rest.bytes().all(allowed)
}

fn lower(word: &str) -> Box<[u8]> {
    word.to_ascii_lowercase().into_bytes().into_boxed_slice()
}

impl CommandRule {
    /// `spec` compiled, or why it can't run. `keywords` are the rule's,
    /// folded as the keyword gate folds them.
    pub(super) fn new(spec: &CommandSpec, keywords: &[String]) -> Result<Self, String> {
        let flagged = !spec.glued.is_empty() || !spec.next.is_empty();
        let subcommand = (!flagged || !spec.subcommand.is_empty()).then_some(&spec.subcommand);
        let words = spec.programs.iter().chain(&spec.after_switch);
        if let Some(bad) = words.chain(subcommand).find(|w| !is_name(w)) {
            return Err(format!("{bad:?} isn't ASCII letters and digits"));
        }
        if let Some(bad) = spec.glued.iter().chain(&spec.next).find(|f| !is_flag(f)) {
            return Err(format!("{bad:?} isn't a flag"));
        }
        let mut programs: Vec<Box<[u8]>> = spec.programs.iter().map(|p| lower(p)).collect();
        programs.sort_by_key(|p| std::cmp::Reverse(p.len()));
        if programs.is_empty() {
            return Err("it names no program".to_owned());
        }
        let finder = LiteralScan::with_kind(&programs, true, MatchKind::Standard, None)
            .map(Box::new)
            .map_err(|e| e.to_string())?;
        let mut offsets = Vec::new();
        for p in &programs {
            let known = offsets.len();
            for k in keywords {
                offsets.extend(memchr::memmem::find_iter(p, k.as_bytes()));
            }
            if offsets.len() == known && !keywords.is_empty() {
                let p = String::from_utf8_lossy(p);
                return Err(format!("program {p:?} holds none of the rule's keywords"));
            }
        }
        offsets.sort_unstable();
        offsets.dedup();
        let as_written = |flags: &[String]| -> Box<[Box<[u8]>]> {
            flags.iter().map(|f| f.as_bytes().into()).collect()
        };
        let place = match (spec.argument, spec.after_unc) {
            (None, false) if flagged => Place::Flags {
                glued: as_written(&spec.glued),
                next: as_written(&spec.next),
            },
            _ if flagged => return Err("it takes one of argument, afterUnc and flags".to_owned()),
            (Some(0), _) => return Err("argument counts from 1".to_owned()),
            (Some(n), false) if spec.after_switch.is_empty() => Place::Argument(n),
            (Some(_), false) => return Err("afterSwitch needs afterUnc".to_owned()),
            (None, true) => Place::AfterShare(spec.after_switch.iter().map(|s| lower(s)).collect()),
            _ => return Err("it takes one of argument and afterUnc".to_owned()),
        };
        Ok(Self {
            programs: programs.into_boxed_slice(),
            subcommand: lower(&spec.subcommand),
            place,
            finder,
            offsets: offsets.into_boxed_slice(),
        })
    }

    /// Whether the keyword gate's hits give the rule its command starts.
    pub(super) fn reads_hits(&self) -> bool {
        !self.offsets.is_empty()
    }

    /// The fewest bytes a find takes: a program, a blank, the subcommand, a
    /// blank and one byte.
    pub(super) fn shortest(&self) -> usize {
        self.programs.iter().map(|p| p.len()).min().unwrap_or(0) + self.subcommand.len() + 3
    }

    /// The index after the subcommand, or after the program with none, of a
    /// command starting at `at`: the program, `.exe` and a closing quote or
    /// not, then a blank. A digit may run into it, as in `00035net use`, and
    /// so may an escape such as `\n`.
    fn command_at(&self, text: &[u8], at: usize) -> Option<usize> {
        let folded = |at: usize, word: &[u8]| {
            let end = at + word.len();
            text.get(at..end)?.eq_ignore_ascii_case(word).then_some(end)
        };
        let word = |b: u8| b.is_ascii_alphabetic() || b == b'_';
        match text[..at] {
            [.., b'\\', b'n' | b'r' | b't'] => {}
            [.., b] if word(b) => return None,
            _ => {}
        }
        self.programs.iter().find_map(|program| {
            let end = folded(at, program)?;
            let mut end = folded(end, b".exe").unwrap_or(end);
            end += match text[end..] {
                [b'"', b'"', ..] => 2,
                _ => quote(&text[end..]).len(),
            };
            let blanks = text[end..].iter().take_while(|&&b| is_blank(b)).count();
            let end = folded(end + blanks, &self.subcommand).filter(|_| blanks > 0)?;
            let runs_on = |&b: &u8| word(b) || b.is_ascii_digit();
            let whole = self.subcommand.is_empty() || !text.get(end).is_some_and(runs_on);
            whole.then_some(end)
        })
    }

    /// Every command start in `text`, sorted, into `out`. `located` holds
    /// the rule's keyword hits in `text`, as the gate found them.
    pub(super) fn starts(
        &self,
        text: &[u8],
        located: Option<&[(usize, usize)]>,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        match located {
            Some(hits) => {
                for &(_, at) in hits {
                    out.extend(self.offsets.iter().filter_map(|&o| at.checked_sub(o)));
                }
            }
            None => out.extend(self.finder.find_overlapping_iter(text).map(|m| m.start())),
        }
        out.sort_unstable();
        out.dedup();
        out.retain(|&p| self.command_at(text, p).is_some());
    }

    /// The first secret at or after `from` a command holds: the match, from
    /// the program to the secret's end, and the secret. A flag rule reads on
    /// in the command, so each password it names is a match, all but the first
    /// the secret alone.
    pub(super) fn next(
        &self,
        text: &[u8],
        from: usize,
        starts: &[usize],
        scan: &mut CommandScan<'_>,
    ) -> Option<(Range<usize>, Range<usize>)> {
        let mut first = None;
        loop {
            while let Some(secret) = self.secret(text, starts, &mut scan.pass) {
                let secret = before_quote(text, secret);
                if !secret.is_empty() && !is_token(text, &secret) {
                    return Some((first.unwrap_or(secret.start)..secret.end, secret));
                }
            }
            let from = from.max(scan.pass.at);
            let start = *starts.get(starts.partition_point(|&s| s < from))?;
            let at = self.command_at(text, start)?;
            let end = scan.end(text, at);
            let (open, single) = (scan.open.at(text, at), scan.apostrophe(text, start));
            let within = [open.quoted(), single, open.inner(), single];
            let pass = Pass {
                at,
                end,
                within,
                ..Pass::default()
            };
            (scan.pass, first) = (pass, Some(start));
        }
    }

    /// The next secret in the command `pass` is in.
    fn secret(&self, text: &[u8], starts: &[usize], pass: &mut Pass) -> Option<Range<usize>> {
        let Place::Flags { glued, next } = &self.place else {
            return self.placed(text, starts, pass);
        };
        let text = &text[..pass.end];
        while pass.at < text.len() {
            let (at, close) = (pass.at, pass.close.clone());
            if at == close.start {
                // A separator straight after it ends the command.
                (pass.at, pass.read) = (close.end, close.end);
                continue;
            }
            let open = at < close.start;
            let limit = if open { close.start } else { text.len() };
            let first = matches!(text[at - 1], b' ' | b'\t' | b'\n' | b'\r');
            let quoted = quote(&text[at..]);
            let from = at + quoted.len();
            let mut flags = glued.iter().chain(next);
            if first && let Some(flag) = flags.find(|flag| text[from..].starts_with(flag)) {
                let from = from + flag.len();
                pass.at = Word::read(text, at, limit, from)?.span().end;
                pass.read = pass.at;
                let rest = &text[from..pass.at];
                let value = rest.strip_suffix(quoted).unwrap_or(rest);
                if glued.contains(flag) && !is_empty(value) {
                    return Some(from..from + value.len());
                }
                if value.is_empty() && next.contains(flag) {
                    let from = text.len() - text[pass.at..].trim_ascii_start().len();
                    let ends = |w: &Word<'_>| matches!(char_at(w.bytes, 0).0, b'&' | b'|');
                    let word = Word::read(text, from, limit, from);
                    if let Some(word) = word.filter(|w| !w.redirects() && !ends(w)) {
                        (pass.at, pass.read) = (word.span().end, word.span().end);
                        if !word.prompts() {
                            return Some(word.span());
                        }
                    }
                }
                continue;
            }
            let (read, len) = char_at(text, at);
            pass.at += len.max(MARKS.until(&text[at..]));
            match read {
                _ if open => {}
                b'"' | b'\'' if opens(&text[..at], read, &text[at + len..]) => {
                    let (run, body) = (backslash_run(&text[..at]), at + len);
                    let next = next_quote(text, body, &text[at..body], run);
                    (pass.at, pass.hold) = (body, next.unwrap_or(0));
                    let kind = usize::from(read == b'\'') + 2 * usize::from(run > 0);
                    // A path's `\"` or a blank before the close makes it unclear, and every flag counts.
                    let clean = |&n: &usize| {
                        let first = memchr::memchr(text[at], &text[body..]) == Some(n - body);
                        (text[at] == b'&' || first && !pass.within[kind])
                            && (n == body || !is_blank(text[n - 1]))
                            && closes(text, n + len, read)
                    };
                    if let Some(n) = next.filter(clean) {
                        pass.close = n - run..n + len;
                        // A program named in it may take each flag in it.
                        let named = starts.get(starts.partition_point(|&s| s < body));
                        if named.is_none_or(|&s| s >= pass.close.start) {
                            pass.at = pass.close.start;
                        }
                    }
                }
                // The `&` of `&>` and `2>&1` is a redirect.
                b'&' if text[at + 1..].starts_with(b">") || b"<>".contains(&text[at - 1]) => {}
                b';' | b'&' | b'|' if !escaped(&text[..at]) => {
                    let blank = text.get(at + len).is_none_or(u8::is_ascii_whitespace);
                    let within = &text[at.saturating_sub(256)..at];
                    let paren = memchr::memrchr2(b'(', b')', within);
                    let nested = paren.is_some_and(|n| within[..=n].ends_with(b"$("));
                    let ends = first || at == pass.read || len == 1 && blank;
                    if ends && !nested && at >= pass.hold {
                        (pass.at, pass.end) = (at, at);
                        return None;
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The secret the rule's place gives in the words of the command `pass` is at.
    fn placed(&self, text: &[u8], starts: &[usize], pass: &mut Pass) -> Option<Range<usize>> {
        let (mut at, end) = (pass.at, std::mem::replace(&mut pass.end, pass.at));
        let (mut arguments, mut shared, mut ready) = (0, false, false);
        loop {
            let next = starts.get(starts.partition_point(|&s| s < at));
            let next = next.map_or(end, |&next| next.min(end));
            let mut word = Word::read(text, at, end, end).filter(|word| word.at < next)?;
            // A blank past the next command's name is in quotes.
            let reach = word.span().end.max(next);
            let holds = !word.open && text[next..reach].iter().any(|&b| is_blank(b));
            let runs_in = reach > next && !holds;
            if runs_in && !text[word.at..next].contains(&b'"') {
                // The next command runs into this one's last word.
                (word.bytes, word.last) = (&text[word.at..next], text[next - 1]);
            }
            at = word.span().end;
            let separated = is_separator(char_at(word.bytes, 0).0);
            let prompted = matches!(word.bytes, [b'*', b';' | b'&' | b'|' | b'>', ..]);
            if separated || prompted || word.redirects() {
                return None;
            }
            let whole = (!word.prompts()).then(|| word.at..word.span().end.min(word.cut));
            let secret = match &self.place {
                Place::Argument(n) => {
                    arguments += usize::from(!word.bytes.starts_with(b"/"));
                    if arguments == *n {
                        return whole;
                    }
                    word.hidden()
                }
                Place::AfterShare(names) => {
                    let share = !shared && word.is_share();
                    let switch = word.unquoted().starts_with(b"/");
                    if ready && !share && !switch && (shared || !word.is_device()) {
                        whole
                    } else {
                        shared |= share;
                        ready |= share || names.iter().any(|name| word.switches(name));
                        word.hidden()
                    }
                }
                Place::Flags { .. } => None,
            };
            if secret.is_some() {
                return secret;
            }
            if runs_in || !word.open && is_separator(word.last) {
                return None;
            }
        }
    }
}

/// Whether the `quote` between `before` and `after` opens. An apostrophe in a word doesn't, nor
/// does the close of a string the command started in.
const fn opens(before: &[u8], quote: u8, after: &[u8]) -> bool {
    match before {
        [.., b' ' | b'\t' | b'=' | b':'] => true,
        [.., b'-', flag] if flag.is_ascii_alphabetic() => !stops(after),
        [.., b] if quote == b'\'' && (b.is_ascii_alphanumeric() || *b == b'\\') => false,
        _ => !stops(after),
    }
}

/// Whether `secret` is a token a scrub wrote, in the quotes a field mask
/// writes or bare, so a scrubbed line scrubs to itself.
fn is_token(text: &[u8], secret: &Range<usize>) -> bool {
    let bytes = &text[secret.clone()];
    let quote = quote(bytes);
    let bare = bytes[quote.len()..].strip_suffix(quote);
    super::redact::is_token(bare.unwrap_or(bytes))
}

#[cfg(test)]
mod tests;
