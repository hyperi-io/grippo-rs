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
use super::field::Open;

const BLANKS: u128 = 1 << b' ' | 1 << b'\t' | 1 << b'\n' | 1 << b'\r';
const QUOTES: u128 = 1 << b'"' | 1 << b'\'';
const ESCAPES: u128 = 1 << b'\\' | 1 << b'^' | 1 << b'`';
const CUTS: u128 = 1 << b'>' | 1 << b'<' | 1 << b'|' | 1 << b'&';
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
    /// Where the last command asked about starts.
    from: usize,
    /// The next end a command has, by the strings open at its start.
    ends: [Option<usize>; 8],
    /// The command that held the secret found last, its program to its end, where it goes on.
    last: Option<Range<usize>>,
    /// How far one was read past the names its quoted words hold.
    read: usize,
}

impl<'o> CommandScan<'o> {
    pub(super) const fn new(open: &'o mut Open) -> Self {
        Self {
            open,
            from: 0,
            ends: [None; 8],
            last: None,
            read: 0,
        }
    }

    /// The end of the command whose arguments start at `at`: its line's, an
    /// XML element's close, or the close of the innermost string it is in.
    fn end(&mut self, text: &[u8], at: usize) -> usize {
        if at < std::mem::replace(&mut self.from, at) {
            self.ends = Default::default();
        }
        let open = self.open.at(text, at);
        let (quoted, json, inner) = (open.quoted(), open.json[0], open.inner());
        let known =
            &mut self.ends[usize::from(quoted) | usize::from(json) << 1 | usize::from(inner) << 2];
        known.take_if(|end| *end < at);
        *known.get_or_insert_with(|| {
            let whole = |i: usize| backslash_run(&text[..i]).is_multiple_of(2);
            let after = |i: usize| i == at || matches!(text[i - 1], b' ' | b'\t' | b':' | b'=');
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
                let closes = !(*nested || doubled || opens);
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
    /// What its last quotes that close hold.
    within: Range<usize>,
    /// Where a `>`, `<`, `|` or `&` outside its quotes or a `;` at its end, with no `^`, backtick
    /// or backslash before it, ends it as a password.
    cut: usize,
    /// Its last character, 0 for one written as an XML reference.
    last: u8,
}

impl<'a> Word<'a> {
    /// The word at `at` past blanks, of a command ending at `end`: up to a
    /// blank outside its quotes. A quote closes at the next one written with
    /// as many backslashes, and the same quote, a letter or a digit straight after makes it
    /// unclear.
    fn read(text: &'a [u8], at: usize, end: usize) -> Option<Self> {
        let blanks = |&b: &u8| is_blank(b) || matches!(b, b'\n' | b'\r');
        let mut start = at + text[at..end].iter().position(|b| !blanks(b))?;
        while matches!(text[start..end], [b'^' | b'`', b'\n' | b'\r', ..]) {
            start += 1 + text[start + 1..end].iter().position(|b| !blanks(b))?;
        }
        let after = |at: usize| char_at(&text[..end], at).0;
        let (mut to, mut open, mut cut, mut last) = (start, false, usize::MAX, 0);
        let (mut escaped, mut within) = (false, 0..0);
        while to < end && !is_blank(text[to]) {
            let plain = MARKS.until(&text[to..end]);
            if plain > 0 {
                to += plain;
                (last, escaped) = (text[to - 1], false);
                continue;
            }
            let (read, len) = char_at(&text[..end], to);
            let opens = match read {
                b'\'' if to > start => {
                    let flag = text[start] == b'-' && text[to - 1].is_ascii_alphabetic();
                    flag || matches!(text[to - 1], b':' | b'=')
                }
                _ => matches!(read, b'"' | b'\''),
            };
            if to > start && len == 1 && !escaped && b"><|&".contains(&read) {
                cut = cut.min(to);
            }
            let quote = &text[to..to + len];
            to += len;
            escaped = matches!(read, b'^' | b'`' | b'\\') && !(escaped && read == last);
            last = if len == 1 { read } else { 0 };
            if opens {
                let run = backslash_run(&text[start..to - len]);
                // No log escapes a quote this deep, and each depth reads on to the end.
                let body = &text[to..if run < 16 { end } else { to }];
                let close = memchr::memchr_iter(quote[0], body)
                    .find(|&n| body[n..].starts_with(quote) && backslash_run(&body[..n]) == run)
                    .map(|n| to + n + len)
                    .filter(|&n| !matches!(after(n), b if b.is_ascii_alphanumeric() || b == read));
                // One opened inside a word may be the close of a string the command is in.
                let before = text[start..to - len - run].last();
                let stray = before.is_some_and(|b| !matches!(b, b':' | b'='));
                let read = &text[to..close.unwrap_or(end)];
                open |= close.is_none() || stray && read.iter().any(|&b| is_blank(b));
                if close.is_some() {
                    within = to..to + read.len();
                }
                to += read.len();
            }
        }
        let bytes = &text[start..to];
        if !open && matches!(bytes, [.., b, b';'] if last == b';' && !b"^`\\".contains(b)) {
            cut = cut.min(to - 1);
        }
        Some(Self {
            at: start,
            bytes,
            quote: quote(bytes),
            open,
            within,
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

    /// Whether it's `flag` alone, quoted or not.
    fn is_flag(&self, flag: &[u8]) -> bool {
        let rest = self.unquoted().strip_prefix(flag);
        rest.is_some_and(|rest| rest == quote(rest))
    }

    /// The password glued to `flag`, a quote opened before the flag left out.
    fn glued(&self, flag: &[u8]) -> Option<Range<usize>> {
        let rest = self.unquoted().strip_prefix(flag)?;
        let start = self.span().end - rest.len();
        // A bare flag asks for the password, so an `&` or `|` straight after it may start one.
        let opens = matches!(rest.first(), Some(b'&' | b'|'));
        let cut = if opens { usize::MAX } else { self.cut };
        let value = &rest[..rest.len().min(cut.saturating_sub(start))];
        let value = value.strip_suffix(self.quote).unwrap_or(value);
        (!is_empty(value)).then(|| start..start + value.len())
    }
}

const fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// Whether the line `text` ends in is carried on past its break, by a `^` or a
/// backtick with a blank before it.
fn carries_on(text: &[u8]) -> bool {
    let line = text.strip_suffix(b"\r").unwrap_or(text);
    matches!(line, [.., b' ' | b'\t', b'^' | b'`'])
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
    /// in the command before `from`, so each password a command names is a
    /// match, the secret alone its match.
    pub(super) fn next(
        &self,
        text: &[u8],
        mut from: usize,
        starts: &[usize],
        scan: &mut CommandScan<'_>,
    ) -> Option<(Range<usize>, Range<usize>)> {
        let flags = matches!(self.place, Place::Flags { .. });
        loop {
            let first = starts.partition_point(|&s| s < from);
            let last = scan.last.take().filter(|_| flags).into_iter();
            let last = last.map(|last| (first, Some(last)));
            let fresh = (first..starts.len()).map(|n| (n, None));
            let found = last.chain(fresh).find_map(|(n, last)| {
                let (command, at) = if let Some(last) = last {
                    // The word the last secret sat in is read.
                    let rest = text.get(from..last.end)?;
                    (last, from + rest.iter().position(|&b| is_blank(b))?)
                } else {
                    let at = self.command_at(text, starts[n])?;
                    (starts[n]..scan.end(text, at), at)
                };
                let on = command.start < from;
                let past = (on || command.start >= scan.read).then_some(&mut scan.read);
                let (secret, over) = self.secret(text, at, &starts[n..], command.end, past)?;
                let start = if on { secret.start } else { command.start };
                scan.last = (!over).then_some(command);
                Some((start..secret.end, secret))
            })?;
            // A token stands for the secret a scrub took there, so what it hid stays hidden.
            if !is_token(text, &found.1) {
                return Some(found);
            }
            from = found.1.end;
        }
    }

    /// The first secret in the words from `at` of a command that ends at `end` or at the next of
    /// `starts`. One a quoted word holds is read past, `past` keeping how far. Then whether a
    /// separator that ends the secret ends the command too.
    fn secret(
        &self,
        text: &[u8],
        mut at: usize,
        starts: &[usize],
        end: usize,
        mut past: Option<&mut usize>,
    ) -> Option<(Range<usize>, bool)> {
        let after = |at| starts.get(starts.partition_point(|&s| s < at));
        let mut next = after(at).map_or(end, |&next| next.min(end));
        let (mut arguments, mut shared, mut ready) = (0, false, false);
        let flags = matches!(self.place, Place::Flags { .. });
        // The word after a flag is its password, though it names a program.
        while (at < next || flags && ready)
            && let Some(mut word) = Word::read(text, at, end)
            && (word.at < next || flags && ready)
        {
            // An unclear word runs to the end, past every command after it.
            let quoted = if word.open { next } else { word.span().end };
            if word.at < next && word.span().end > next {
                if let Some(past) = past.as_mut().filter(|_| word.within.contains(&next)) {
                    next = after(word.span().end).map_or(end, |&next| next.min(end));
                    **past = next;
                } else if !text[word.at..quoted].contains(&b'"') {
                    // The next command runs into this one's last word.
                    (word.bytes, word.last) = (&text[word.at..next], text[next - 1]);
                }
            }
            at = word.span().end;
            if matches!(word.bytes, [b'*', b';' | b'&' | b'|' | b'>', ..]) {
                return None;
            }
            let first = char_at(word.bytes, 0).0;
            let whole = (!word.prompts()).then(|| word.at..word.span().end.min(word.cut));
            let secret = match &self.place {
                Place::Flags { glued, next } => {
                    let ends = word.redirects() || matches!(first, b'&' | b'|');
                    if ready && whole.is_some() && !ends {
                        ready = false;
                        whole
                    } else if is_separator(first) {
                        return None;
                    } else {
                        ready = next.iter().any(|flag| word.is_flag(flag));
                        let glued = glued.iter().find_map(|flag| word.glued(flag));
                        if glued.is_none() && word.open {
                            // No password starts in it, so a later flag is read.
                            at = word.at + word.bytes.iter().position(|&b| is_blank(b))?;
                        }
                        glued
                    }
                }
                _ if is_separator(first) || word.redirects() => return None,
                Place::Argument(n) => {
                    arguments += usize::from(!word.bytes.starts_with(b"/"));
                    if arguments == *n {
                        return whole.map(|secret| (secret, true));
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
            };
            if let Some(secret) = secret {
                let cut = word.bytes.get(word.cut.wrapping_sub(word.at));
                let over = secret.end <= word.cut && cut.is_some_and(|&b| is_separator(b));
                return Some((secret, over));
            }
            if !word.open && is_separator(word.last) {
                return None;
            }
        }
        None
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
