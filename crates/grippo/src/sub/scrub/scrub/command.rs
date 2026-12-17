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
//! Where the shell's reading and a mistyped quote or separator disagree, the
//! rule masks what both readings take, so neither leaks what was typed as
//! the password.

use std::ops::Range;

use aho_corasick::MatchKind;

use crate::sub::strmatch::strmatch::scan::LiteralScan;
use crate::sub::text::windows::command::{
    Flags, JsonString, LineCursor, Plain, Spelling, StringWalk, Word, Words, command_at, words,
};

use super::config::CommandSpec;
use super::field::backslash_run;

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
    finder: Box<LiteralScan>,
    /// How far into a program each of the rule's keywords starts, each offset once.
    offsets: Box<[usize]>,
}

/// The flags of a [`Place::Flags`]: `glued` and `next`.
type FlagNames<'f> = (&'f [Box<[u8]>], &'f [Box<[u8]>]);

/// One text's read of a rule: the JSON walk and the work left.
#[derive(Debug)]
pub(super) struct CommandScan<'a> {
    walk: StringWalk,
    /// Bytes the commands may still read. Past it the rule fails closed.
    room: usize,
    head: LineHead,
    quotes: Quotes,
    /// The flag command read last, read on as its passwords are served.
    flagged: Option<Flagged<'a>>,
}

/// A flag command's readings, each on from the password it served last, so
/// the command is read once however many passwords it names.
#[derive(Debug)]
struct Flagged<'a> {
    /// Where the command starts.
    at: usize,
    json: Option<Reading<'a, JsonString>>,
    plain: Option<Reading<'a, Plain>>,
}

/// One spelling's reading of a flag command.
#[derive(Debug)]
struct Reading<'a, S: Spelling> {
    words: Words<'a, S>,
    /// The flag read last stood alone, so the next word is its password.
    named: bool,
    /// The next password, read and not yet served. `None` once the command ends.
    ahead: Option<Range<usize>>,
    /// Where a Plain reading's passwords stop, `None` for a JSON one.
    bound: Option<Bound>,
    /// The quotes on the line counted up to the last password.
    parity: Parity,
}

/// Where a Plain reading's password stops: a JSON string's close, when it
/// may sit `inside` one, and `cap`.
#[derive(Debug, Clone, Copy)]
struct Bound {
    inside: bool,
    cap: usize,
}

/// The quotes on a line before `upto`, as the C runtime counts them in the
/// text and in a JSON string's decoded text.
#[derive(Debug, Clone, Copy)]
struct Parity {
    upto: usize,
    /// An odd count of bare `"`.
    plain: bool,
    /// After the last bare `"`, an odd count of the `\"` escapes the C runtime
    /// reads as quotes once decoded.
    json: bool,
}

impl Parity {
    /// Counts on to `at`, giving the last bare `"` passed.
    fn to(&mut self, text: &[u8], at: usize) -> Option<usize> {
        let mut last = None;
        let mut i = self.upto;
        while let Some(hop) = text
            .get(i..at)
            .and_then(|t| memchr::memchr2(b'"', b'\\', t))
        {
            let run = i + hop;
            let end = run + text[run..at].iter().take_while(|&&b| b == b'\\').count();
            if end == at {
                // A run of backslashes is read with the byte after it.
                self.upto = run;
                return last;
            }
            let slashes = end - run;
            match text[end] {
                b'"' if slashes.is_multiple_of(2) => {
                    (self.plain, self.json, last) = (!self.plain, false, Some(end));
                }
                // The backslashes decode to half as many, and an odd count makes the quote literal.
                b'"' if (slashes / 2).is_multiple_of(2) => self.json = !self.json,
                // An escaped line break ends a JSON string's decoded line.
                b'n' | b'r' if !slashes.is_multiple_of(2) => self.json = false,
                _ => {}
            }
            i = end + 1;
        }
        self.upto = self.upto.max(at);
        last
    }

    /// Whether a quote is open, as `S` spells the text.
    const fn open<S: Spelling>(self) -> bool {
        if S::DECODED { self.json } else { self.plain }
    }
}

/// The quotes before each command on a line, counted so each byte of a line
/// is read once across the commands on it.
#[derive(Debug, Default)]
struct Quotes {
    /// `None` before the first count.
    line: Option<Parity>,
    /// The last bare `"`, and whether a `{`, `[`, `,` or key's `:` stands before it past blanks.
    bare: Option<(usize, bool)>,
    /// A `"`'s string, and where it closes as a value on its line.
    close: Option<(usize, Option<usize>)>,
}

impl Quotes {
    /// The quotes before `at` on its line.
    fn at(&mut self, text: &[u8], at: usize) -> Parity {
        let cursor = self
            .line
            .map_or_else(LineCursor::default, |l| LineCursor::at(l.upto));
        let (start, fresh) = cursor.start(text, at);
        let mut line = match self.line {
            Some(line) if !fresh => line,
            _ => {
                self.bare = None;
                Parity {
                    upto: start,
                    plain: false,
                    json: false,
                }
            }
        };
        if let Some(i) = line.to(text, at) {
            let past = |end: usize| {
                text[..end]
                    .iter()
                    .rposition(|&b| !matches!(b, b' ' | b'\t' | b'\r'))
            };
            let value = past(i).is_some_and(|k| match text[k] {
                b'{' | b'[' | b',' => true,
                // A switch's `:`, as in `/user:"bob`, has no blank or quoted key.
                b':' => k + 1 < i || past(k).is_some_and(|j| text[j] == b'"'),
                _ => false,
            });
            self.bare = Some((i, value));
        }
        self.line = Some(line);
        line
    }

    /// Where the string holding `at` closes, when the line holds it as a
    /// JSON value away from its start: its `"` follows `{`, `[`, `,` or a
    /// `:` after a quoted key or before a blank, and its close is followed by
    /// `,`, `}`, `]` or the line's end.
    fn member(&mut self, text: &[u8], at: usize) -> Option<usize> {
        let line = self.at(text, at);
        let (open, value) = self.bare?;
        if !line.plain || !value {
            return None;
        }
        if let Some((string, close)) = self.close
            && string == open
        {
            return close;
        }
        let close = string_close(text, at, Reach::Line).filter(|&c| {
            let after = c
                + 1
                + text[c + 1..]
                    .iter()
                    .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r'))
                    .count();
            matches!(text.get(after), None | Some(b',' | b'}' | b']' | b'\n'))
        });
        self.close = Some((open, close));
        close
    }
}

/// How far a line was read for [`json_close`], so each byte is read once
/// across the secrets on it.
#[derive(Debug, Default)]
struct LineHead {
    /// Read up to here.
    cursor: LineCursor,
    /// The line the cursor is on, which every read on it answers from.
    line: Option<LineOpens>,
}

/// Where the first string a `{` or `[` opens on a line is, found as far as the reads on the line go.
#[derive(Debug)]
struct LineOpens {
    /// The line's first byte.
    start: usize,
    /// The line opens on a `"`.
    quoted: bool,
    /// The `{` and `[` before here have no string after them, or the first that has is `first`.
    scanned: usize,
    /// Where the opening of the first string a `{` or `[` opens, past blanks,
    /// ends: its `"` or `\"` included.
    first: Option<usize>,
}

impl LineOpens {
    /// The line from `start`.
    fn new(text: &[u8], start: usize) -> Self {
        let first = text[start..]
            .iter()
            .find(|&&b| !matches!(b, b' ' | b'\t' | b'\r'));
        Self {
            start,
            quoted: first == Some(&b'"'),
            scanned: start,
            first: None,
        }
    }

    /// Whether a read that ends at `at` on this line finds a string opened.
    ///
    /// The first `{` or `[` a string follows ends its opening soonest, so one
    /// answer serves a read at any position, in any order.
    fn json(&mut self, text: &[u8], at: usize) -> bool {
        if self.quoted {
            return true;
        }
        if self.first.is_none() && self.scanned < at {
            self.first = self.open_before(text, at);
            self.scanned = at;
        }
        self.first.is_some_and(|by| by <= at)
    }

    /// Where the opening ends of the first string a `{` or `[` before `at`
    /// opens, past blanks, from `scanned` on.
    fn open_before(&self, text: &[u8], at: usize) -> Option<usize> {
        memchr::memchr2_iter(b'{', b'[', &text[self.scanned..at]).find_map(|i| {
            let open = self.scanned + i;
            let rest = &text[open + 1..];
            let blanks = rest
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r'))
                .count();
            let after = &rest[blanks..];
            let width = if after.starts_with(b"\"") {
                1
            } else if after.starts_with(b"\\\"") {
                2
            } else {
                return None;
            };
            Some(open + 1 + blanks + width)
        })
    }
}

impl LineHead {
    /// Whether the line holding `at` opens on a `"` or holds a `{` or `[`
    /// before `at` that a `"` or `\"` follows past blanks, as a JSON object or
    /// list opens a string. Any other `{`, as in `{tag}`, leaves the line text.
    fn json(&mut self, text: &[u8], at: usize) -> bool {
        let behind = self
            .line
            .as_ref()
            .zip(self.cursor.upto())
            .is_some_and(|(line, upto)| line.start <= at && at < upto);
        if !behind {
            let (from, fresh) = self.cursor.start(text, at);
            if fresh {
                self.line = Some(LineOpens::new(text, from));
            }
        }
        self.cursor.set(at);
        self.line.as_mut().is_some_and(|line| line.json(text, at))
    }
}

impl CommandScan<'_> {
    /// A read of a text `len` bytes long: its commands read at most four
    /// times the text and 1 KiB.
    pub(super) fn new(len: usize) -> Self {
        Self {
            walk: StringWalk::default(),
            room: 4 * len + 1024,
            head: LineHead::default(),
            quotes: Quotes::default(),
            flagged: None,
        }
    }
}

impl<'a> Flagged<'a> {
    /// The first password from `lo` either reading takes, a token a scrub
    /// wrote passed over for the flags after it.
    fn serve(
        &mut self,
        text: &'a [u8],
        mut lo: usize,
        (starts, flags): (&'a [usize], FlagNames<'_>),
        scan: &mut CommandScan<'a>,
    ) -> Option<Range<usize>> {
        loop {
            let json = self
                .json
                .as_mut()
                .and_then(|r| r.from(text, lo, (starts, flags), scan));
            let plain = self
                .plain
                .as_mut()
                .and_then(|r| r.from(text, lo, (starts, flags), scan));
            let secret = union(json, plain)?;
            if !is_token(text, &secret) {
                return Some(secret);
            }
            lo = secret.end.max(lo + 1);
        }
    }
}

impl<'a, S: Spelling> Reading<'a, S> {
    /// The reading of a command whose arguments start at `q`, `parity`
    /// counted to its start, read up to its first password.
    fn start(
        text: &'a [u8],
        (q, parity): (usize, Parity),
        bound: Option<Bound>,
        names: (&'a [usize], FlagNames<'_>),
        scan: &mut CommandScan<'a>,
    ) -> Self {
        let mut reading = Self {
            words: words::<S>(text, q, names.0, false),
            named: false,
            ahead: None,
            bound,
            parity,
        };
        reading.ahead = reading.read(text, names, scan);
        reading
    }

    /// The first password starting at or after `lo`.
    fn from(
        &mut self,
        text: &'a [u8],
        lo: usize,
        names: (&'a [usize], FlagNames<'_>),
        scan: &mut CommandScan<'a>,
    ) -> Option<Range<usize>> {
        while self.ahead.as_ref().is_some_and(|r| r.start < lo) {
            self.ahead = self.read(text, names, scan);
        }
        self.ahead.clone()
    }

    /// The next password, the bytes read spent from the bound.
    fn read(
        &mut self,
        text: &'a [u8],
        (starts, flags): (&'a [usize], FlagNames<'_>),
        scan: &mut CommandScan<'a>,
    ) -> Option<Range<usize>> {
        loop {
            let before = self.words.read_to();
            let found = flagged(text, &mut self.words, flags, &mut self.named);
            let to = self.words.read_to();
            scan.room = scan.room.saturating_sub(to - before);
            let secret = found?;
            let parity = &mut self.parity;
            let end = run_on::<S>(text, secret.end, starts, || {
                parity.to(text, secret.end);
                parity.open::<S>()
            });
            if end > to && starts.binary_search(&end).is_err() {
                // The reader stopped at the run's opening quote, so it reads on past the argument.
                scan.room = scan.room.saturating_sub(end - to);
                self.words = words::<S>(text, end, starts, false);
                self.named = false;
            }
            let secret = secret.start..end;
            let Some(bound) = self.bound else {
                return Some(secret);
            };
            if secret.start >= bound.cap {
                return None;
            }
            if let Some(secret) = capped(text, &mut scan.head, secret, bound) {
                return Some(secret);
            }
        }
    }
}

fn is_name(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A flag as written: a `-`, then ASCII letters, digits, `-` and `=`.
fn is_flag(flag: &str) -> bool {
    flag.len() > 1
        && flag.starts_with('-')
        && flag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'=')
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
        if let Some(bad) = spec
            .programs
            .iter()
            .chain(subcommand)
            .chain(&spec.after_switch)
            .find(|w| !is_name(w))
        {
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
        let gated = |p: &[u8]| {
            keywords.is_empty()
                || keywords
                    .iter()
                    .any(|k| memchr::memmem::find(p, k.as_bytes()).is_some())
        };
        if let Some(p) = programs.iter().find(|p| !gated(p)) {
            return Err(format!(
                "program {:?} holds none of the rule's keywords",
                String::from_utf8_lossy(p)
            ));
        }
        let mut offsets: Vec<usize> = programs
            .iter()
            .flat_map(|p| {
                keywords
                    .iter()
                    .flat_map(move |k| memchr::memmem::find_iter(p, k.as_bytes()))
            })
            .collect();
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

    /// The index after the subcommand of a command starting at `at`. With
    /// `escaped` a blank may be spelt as its JSON escape.
    fn command_at(&self, text: &[u8], at: usize, escaped: bool) -> Option<usize> {
        self.programs
            .iter()
            .find_map(|p| command_at(text, at, p, &self.subcommand, escaped))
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
        if !out.is_empty() {
            out.sort_unstable();
            out.dedup();
            let (mut walk, mut quotes) = (StringWalk::default(), Quotes::default());
            // A command read with plain blanks reads with escaped ones too.
            out.retain(|&p| {
                self.command_at(text, p, true).is_some()
                    && (self.command_at(text, p, false).is_some()
                        || walk.inside(text, p)
                        || quotes.member(text, p).is_some())
            });
        }
        #[cfg(test)]
        if located.is_some() {
            let mut scanned: Vec<usize> = self
                .finder
                .find_overlapping_iter(text)
                .map(|m| m.start())
                .collect();
            scanned.sort_unstable();
            scanned.dedup();
            let (mut walk, mut quotes) = (StringWalk::default(), Quotes::default());
            scanned.retain(|&p| {
                self.command_at(text, p, false).is_some()
                    || (self.command_at(text, p, true).is_some()
                        && (walk.inside(text, p) || quotes.member(text, p).is_some()))
            });
            assert_eq!(
                *out, scanned,
                "the gate's starts differ from the program scan"
            );
        }
    }

    /// The first secret at or after `from` a command holds: the match, from
    /// the program to the secret's end, and the secret. A flag rule reads on
    /// in the command before `from`, so each password a command names is a
    /// match, the secret alone its match.
    pub(super) fn next<'a>(
        &self,
        text: &'a [u8],
        from: usize,
        starts: &'a [usize],
        scan: &mut CommandScan<'a>,
    ) -> Option<(Range<usize>, Range<usize>)> {
        let first = starts.partition_point(|&s| s < from);
        let names = match &self.place {
            Place::Flags { glued, next } => Some((&glued[..], &next[..])),
            _ => None,
        };
        let matched = |p: usize, secret: Range<usize>| {
            let start = if p < from { secret.start } else { p };
            (start..secret.end, secret)
        };
        let back = first.checked_sub(1).filter(|_| names.is_some());
        for &p in &starts[back.unwrap_or(first)..] {
            if let Some(names) = names {
                // A flag command reads on from the password it served last.
                if let Some(mut flagged) = scan.flagged.take_if(|f| f.at == p) {
                    let secret = flagged.serve(text, from, (starts, names), scan);
                    scan.flagged = Some(flagged);
                    match secret {
                        Some(secret) => return Some(matched(p, secret)),
                        None => continue,
                    }
                }
                if p < from && scan.room == 0 {
                    continue;
                }
            }
            let inside = scan.walk.inside(text, p);
            // A string the line holds as a JSON value away from its start reads as JSON too.
            let member = if inside {
                None
            } else {
                scan.quotes.member(text, p)
            };
            let json = inside || member.is_some();
            let Some(q) = self.command_at(text, p, json) else {
                continue;
            };
            if scan.room == 0 {
                // The bound is spent: each command masks from its first word to
                // the end of the text, or of the JSON string it is in.
                // A command with no word after its subcommand holds no secret.
                let (start, end) = if json {
                    let Some(word) = words::<JsonString>(text, q, starts, false).next_word() else {
                        continue;
                    };
                    let start = word.span.start;
                    (
                        start,
                        string_close(text, start, Reach::Text).unwrap_or(text.len()),
                    )
                } else {
                    let Some(word) = words::<Plain>(text, q, starts, false).next_word() else {
                        continue;
                    };
                    let start = word.span.start;
                    (
                        start,
                        json_close(text, &mut scan.head, start..text.len(), json)
                            .unwrap_or(text.len()),
                    )
                };
                if start < end {
                    return Some((p..end, start..end));
                }
                continue;
            }
            // A line only guessed to be JSON may be text, so what either reading takes masks.
            let raw = if json {
                self.command_at(text, p, false)
                    .filter(|_| member.is_some() || !scan.walk.line_sure())
            } else {
                Some(q)
            };
            let bound = if json {
                // The next command reads its own secret, so a raw read stops at its start.
                let next = starts.get(starts.partition_point(|&s| s <= p)).copied();
                let cap = member.into_iter().chain(next).min();
                Bound {
                    inside: true,
                    cap: cap.unwrap_or(usize::MAX),
                }
            } else {
                Bound {
                    inside: false,
                    cap: usize::MAX,
                }
            };
            let parity = scan.quotes.at(text, p);
            if let Some(names) = names {
                let names = (starts, names);
                let json = json.then(|| Reading::start(text, (q, parity), None, names, scan));
                let plain =
                    raw.map(|r| Reading::start(text, (r, parity), Some(bound), names, scan));
                let mut flagged = Flagged { at: p, json, plain };
                let secret = flagged.serve(text, from, names, scan);
                scan.flagged = Some(flagged);
                match secret {
                    Some(secret) => return Some(matched(p, secret)),
                    None => continue,
                }
            }
            let (mut secret, mut read) = (None, 0);
            if json {
                (secret, read) = self.pick::<JsonString>(text, q, starts, parity);
            }
            if let Some(r) = raw {
                let (other, more) = self.pick::<Plain>(text, r, starts, parity);
                let other = other.and_then(|o| capped(text, &mut scan.head, o, bound));
                (secret, read) = (union(secret, other), read + more);
            }
            scan.room = scan.room.saturating_sub(read);
            if let Some(secret) = secret.filter(|s| !is_token(text, s)) {
                return Some(matched(p, secret));
            }
        }
        None
    }

    /// The secret of a command whose arguments start at `q`, `parity` counted
    /// to its start, and how many bytes its readings read.
    fn pick<S: Spelling>(
        &self,
        text: &[u8],
        q: usize,
        starts: &[usize],
        mut parity: Parity,
    ) -> (Option<Range<usize>>, usize) {
        let read_with = |words: &mut Words<'_, S>| match &self.place {
            Place::Argument(n) => argument(words, *n),
            Place::AfterShare(names) => after_share(text, words, names),
            // A flag command is read once, through its `Reading`s.
            Place::Flags { .. } => (None, false),
        };
        let mut read = words::<S>(text, q, starts, false);
        let (mut secret, doubtful) = read_with(&mut read);
        let mut cost = read.read_to() - q;
        if doubtful {
            // A closed quote holding a blank may have been meant open: read it
            // that way too and mask what either reading takes.
            let mut split = words::<S>(text, q, starts, true);
            let (other, _) = read_with(&mut split);
            (secret, cost) = (union(secret, other), cost + (split.read_to() - q));
        }
        let secret = secret.map(|s| {
            let end = run_on::<S>(text, s.end, starts, || {
                parity.to(text, s.end);
                parity.open::<S>()
            });
            cost += end - s.end;
            s.start..end
        });
        (secret, cost)
    }
}

/// A Plain read secret cut at a JSON string's close and at the bound's cap,
/// `None` when nothing is left.
fn capped(
    text: &[u8],
    head: &mut LineHead,
    secret: Range<usize>,
    bound: Bound,
) -> Option<Range<usize>> {
    let end = json_close(text, head, secret.clone(), bound.inside)
        .unwrap_or(secret.end)
        .min(bound.cap);
    (secret.start < end).then_some(secret.start..end)
}

/// Where a secret ending at `end` ends once read on as the C runtime reads a
/// `"` straight after it, so `pa" zz` is the one argument `pa zz`. `open`
/// says a quote before the secret is open, so that `"` closes it and the
/// secret ends as written. The argument stops at a line break or the next
/// command in `starts`.
fn run_on<S: Spelling>(
    text: &[u8],
    end: usize,
    starts: &[usize],
    open: impl FnOnce() -> bool,
) -> usize {
    // A `"` with nothing after it on the line hides nothing.
    let opens = matches!(S::next(text, end), Some((b'"', next))
        if S::next(text, next).is_some_and(|(b, _)| !matches!(b, b'\r' | b'\n')));
    if !opens || open() {
        return end;
    }
    let cap = starts
        .get(starts.partition_point(|&s| s <= end))
        .copied()
        .unwrap_or(text.len());
    let (mut i, mut quoted, mut slashes) = (end, false, 0_usize);
    while i < cap
        && let Some((b, next)) = S::next(text, i)
        && !matches!(b, b'\r' | b'\n')
        && (quoted || !matches!(b, b' ' | b'\t'))
    {
        i = next;
        if b == b'"' && slashes.is_multiple_of(2) {
            // `""` in a run is a literal `"` that leaves the run open.
            if quoted && let Some((b'"', past)) = S::next(text, i) {
                (i, slashes) = (past, 0);
                continue;
            }
            quoted = !quoted;
        }
        slashes = if b == b'\\' { slashes + 1 } else { 0 };
    }
    i
}

/// Whether `secret` is a token a scrub wrote, `[<STEM>_REDACTED]` or a hashed
/// `[<STEM>_<32 hex>]` with a rule id upper-cased as its stem, in the quotes a
/// field mask writes or bare, so a scrubbed line scrubs to itself. A quote
/// opening the secret may close just past it.
fn is_token(text: &[u8], secret: &Range<usize>) -> bool {
    let bytes = &text[secret.clone()];
    let secret = [&b"\\\""[..], b"\"", b"'"]
        .iter()
        .find_map(|q| {
            let rest = bytes.strip_prefix(*q)?;
            rest.strip_suffix(*q)
                .or_else(|| text[secret.end..].starts_with(q).then_some(rest))
        })
        .unwrap_or(bytes);
    super::redact::is_token(secret)
}

/// The span over both secrets, or the one there is.
fn union(a: Option<Range<usize>>, b: Option<Range<usize>>) -> Option<Range<usize>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.start.min(b.start)..a.end.max(b.end)),
        (a, b) => a.or(b),
    }
}

/// How far [`string_close`] looks for the close.
#[derive(Clone, Copy)]
enum Reach {
    /// To the end of the line.
    Line,
    /// To the end of the text.
    Text,
}

/// The first `"` from `at` no odd run of backslashes escapes, within `reach`.
#[inline]
fn string_close(text: &[u8], at: usize, reach: Reach) -> Option<usize> {
    let mut i = at;
    loop {
        let hop = match reach {
            Reach::Line => memchr::memchr2(b'"', b'\n', &text[i..]),
            Reach::Text => memchr::memchr(b'"', &text[i..]),
        }?;
        let q = i + hop;
        if text[q] == b'\n' {
            return None;
        }
        if backslash_run(&text[..q]).is_multiple_of(2) {
            return Some(q);
        }
        i = q + 1;
    }
}

/// Where a Plain read secret meets a JSON string's close: the first bare `"`
/// in `secret` that `,`, `}`, `]`, `:` or the line's end follows past blanks,
/// on a line [`LineHead::json`] reads as JSON. On a line only the walk found
/// the secret `inside` a JSON string on, a `,` closes it only with a JSON
/// value after it, so `\"pa",ss` stays one password.
fn json_close(
    text: &[u8],
    head: &mut LineHead,
    secret: Range<usize>,
    inside: bool,
) -> Option<usize> {
    let json = head.json(text, secret.start);
    if !json && !inside {
        return None;
    }
    let blanks = |at: usize| {
        at + text[at..]
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r'))
            .count()
    };
    let mut i = secret.start;
    while i < secret.end {
        let q = string_close(&text[..secret.end], i, Reach::Text)?;
        let after = blanks(q + 1);
        let closes = match text.get(after) {
            None | Some(b'}' | b']' | b':' | b'\n') => true,
            Some(b',') => {
                json || text.get(blanks(after + 1)).is_some_and(|&b| {
                    matches!(b, b'"' | b'{' | b'[' | b'-' | b't' | b'f' | b'n')
                        || b.is_ascii_digit()
                })
            }
            _ => false,
        };
        if closes {
            return Some(q);
        }
        i = q + 1;
    }
    None
}

/// The secret is argument `n`, switches not counted, and whether a switch
/// before it held a closed quote with a blank in it. A run left open hides
/// what follows its first blank.
fn argument<S: Spelling>(words: &mut Words<'_, S>, n: usize) -> (Option<Range<usize>>, bool) {
    let (mut count, mut doubtful) = (0, false);
    while let Some(w) = words.next_word() {
        if w.flags.contains(Flags::SWITCH) {
            doubtful |= w.tail.is_some();
        } else {
            count += 1;
            if count == n {
                let none = w.flags.contains(Flags::PROMPT) || w.flags.contains(Flags::EMPTY);
                return ((!none).then_some(w.secret_from(w.span.start)), doubtful);
            }
        }
        if let Some(tail) = w.open_tail() {
            return (Some(w.secret_from(tail)), doubtful);
        }
    }
    (None, doubtful)
}

/// The next secret a flag names: the rest of an argument starting with a
/// `glued` flag, or the argument after a `next` flag. `named` says the word
/// read last was a `next` flag.
fn flagged<S: Spelling>(
    text: &[u8],
    words: &mut Words<'_, S>,
    (glued, next): FlagNames<'_>,
    named: &mut bool,
) -> Option<Range<usize>> {
    while let Some(w) = words.next_word() {
        let rest = |flag: &[u8]| {
            let (at, open) = after_flag::<S>(text, &w.span, flag)?;
            Some((at, open, ends_word::<S>(text, &w.span, at)))
        };
        // A `*` or `""` after a flag, or `""` glued to one, is no password.
        let secret = if std::mem::take(named)
            && !w.flags.contains(Flags::PROMPT)
            && !w.flags.contains(Flags::EMPTY)
        {
            Some(w.secret_from(w.span.start))
        } else if let Some((at, open, _)) = glued
            .iter()
            .find_map(|f| rest(f).filter(|r| !r.2 && !empty_quotes::<S>(text, &w.span, r.0)))
        {
            Some(glued_secret::<S>(text, &w, at, open))
        } else if let Some(tail) = w.open_tail() {
            Some(w.secret_from(tail))
        } else {
            *named = next.iter().any(|f| rest(f).is_some_and(|r| r.2));
            None
        };
        if secret.is_some() {
            return secret;
        }
    }
    None
}

/// Whether nothing but an empty `""` or `''` stands in `word` from `at`.
fn empty_quotes<S: Spelling>(text: &[u8], word: &Range<usize>, at: usize) -> bool {
    let Some((quote @ (b'"' | b'\''), next)) = S::next(text, at) else {
        return false;
    };
    S::next(text, next).is_some_and(|(b, past)| b == quote && past >= word.end)
}

/// The password glued to a flag ending at `at` in `w`, read as a POSIX shell
/// reads quotes across blanks. A quote `open` before the flag closes after
/// the password, outside the mask, and one opening at `at` closes inside it.
/// A quote that never closes runs to the line's end.
fn glued_secret<S: Spelling>(text: &[u8], w: &Word, at: usize, open: Range<usize>) -> Range<usize> {
    let secret = w.secret_from(at);
    let quote = &text[open.clone()];
    let end = if quote.is_empty() {
        quote_close::<S>(text, at).map_or(secret.end, |(_, past)| secret.end.max(past))
    } else if secret.end == w.span.end
        && secret.end > at + quote.len()
        && text[at..secret.end].ends_with(quote)
    {
        secret.end - quote.len()
    } else {
        quote_close::<S>(text, open.start).map_or(secret.end, |(close, _)| secret.end.max(close))
    };
    secret.start..end
}

/// Where the `'` or `"` opening at `open` closes on its line: the closing
/// quote and the index past it, or the line's end for both when it never
/// closes. `None` when no quote opens there.
fn quote_close<S: Spelling>(text: &[u8], open: usize) -> Option<(usize, usize)> {
    let (quote @ (b'\'' | b'"'), mut i) = S::next(text, open)? else {
        return None;
    };
    while let Some((b, next)) = S::next(text, i) {
        if b == quote {
            return Some((i, next));
        }
        if matches!(b, b'\n' | b'\r') {
            break;
        }
        i = next;
    }
    Some((i, i))
}

/// The index past `flag` where `word`, read as `S` spells it and past a
/// leading quote, starts with it, and that quote as written, empty for none.
fn after_flag<S: Spelling>(
    text: &[u8],
    word: &Range<usize>,
    flag: &[u8],
) -> Option<(usize, Range<usize>)> {
    let mut at = word.start;
    match S::next(text, at) {
        Some((b'"' | b'\'', next)) => at = next,
        Some((b'\\', next)) => {
            if let Some((b'"', past)) = S::next(text, next) {
                at = past;
            }
        }
        _ => {}
    }
    let open = word.start..at;
    for &want in flag {
        match S::next(text, at) {
            Some((b, next)) if at < word.end && b == want => at = next,
            _ => return None,
        }
    }
    Some((at, open))
}

/// Whether nothing but a closing quote stands in `word` from `at`.
fn ends_word<S: Spelling>(text: &[u8], word: &Range<usize>, at: usize) -> bool {
    at >= word.end
        || S::next(text, at).is_some_and(|(b, next)| matches!(b, b'"' | b'\'') && next >= word.end)
}

/// Whether `word`, read as `S` spells it and past a leading quote, is a
/// `WebDAV` target `net use` takes as it takes a share.
fn is_url<S: Spelling>(text: &[u8], word: &Range<usize>) -> bool {
    let mut head = [0_u8; 10];
    let (mut len, mut at) = (0, word.start);
    while len < head.len()
        && at < word.end
        && let Some((b, next)) = S::next(text, at)
    {
        head[len] = b;
        (len, at) = (len + 1, next);
    }
    let head = &head[..len];
    let head = [&b"\\\""[..], b"\"", b"'"]
        .iter()
        .find_map(|q| head.strip_prefix(*q))
        .unwrap_or(head);
    [&b"http://"[..], b"https://"].iter().any(|p| {
        head.get(..p.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(p))
    })
}

/// Whether a share may be the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doubt {
    /// It came before the switch, or is a URL: a share.
    No,
    /// After the switch, a plain `\\host\share`: a share, or the password when
    /// nothing follows.
    Last,
    /// After the switch and no plain share: the password, with the word after it.
    Glued,
}

/// Whether `word`, read as `S` spells it, is `\\host\share`, each of ASCII
/// letters, digits, `.`, `-` and `_`, with a `$` ending the share.
fn is_plain_share<S: Spelling>(text: &[u8], word: &Range<usize>) -> bool {
    // 0 and 1 are the two leading backslashes, 2 the host and 3 the share.
    let (mut at, mut part, mut len, mut dollar) = (word.start, 0_u8, 0_usize, false);
    while at < word.end
        && let Some((b, next)) = S::next(text, at)
    {
        at = next;
        match (part, b) {
            (0, b'\\') => part = 1,
            (1, b'\\') => (part, len) = (2, 0),
            (2, b'\\') if len > 0 => (part, len) = (3, 0),
            (2 | 3, b)
                if !dollar && (b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) =>
            {
                len += 1;
            }
            (3, b'$') if len > 0 && !dollar => dollar = true,
            _ => return false,
        }
    }
    part == 3 && len > 0
}

/// The secret after the first share, or after one of `names` with no share,
/// and whether a switch held a closed quote with a blank in it.
///
/// A plain share after the switch is skipped, and the password is the argument
/// after it. Any other UNC after the switch may be the password, so it masks
/// with the argument after it. A quoted switch value holding a blank masks
/// from past the blank, with the password after it, unless a plain share
/// follows it. A drive after the switch masks with the password, or alone when
/// none follows.
fn after_share<S: Spelling>(
    text: &[u8],
    words: &mut Words<'_, S>,
    names: &[Box<[u8]>],
) -> (Option<Range<usize>>, bool) {
    let (mut seen, mut doubtful) = (false, false);
    let mut share: Option<(Range<usize>, Doubt)> = None;
    let mut pending: Option<Range<usize>> = None;
    let mut drive: Option<Range<usize>> = None;
    // A `*` or `""` after the share, read past for a switch and its value.
    let mut prompted = false;
    // That `*` ran on past a separator, as `*;echo` does, so only a switch's value follows.
    let mut ran_on = false;
    let found = loop {
        let Some(w) = words.next_word() else {
            break match (share, drive) {
                (Some((share, Doubt::Last | Doubt::Glued)), _) => Some(share),
                (None, Some(drive)) => Some(drive),
                _ => pending.clone(),
            };
        };
        let flags = w.flags;
        if flags.contains(Flags::SWITCH) {
            if let Some(tail) = w.open_tail() {
                break Some(w.secret_from(tail));
            }
            doubtful |= w.tail.is_some();
            if names.iter().any(|n| w.is_switch::<S>(text, n)) {
                seen = true;
                if let Some(tail) = w.tail {
                    pending.get_or_insert_with(|| w.secret_from(tail));
                }
            }
            continue;
        }
        let none = flags.contains(Flags::PROMPT) || flags.contains(Flags::EMPTY);
        match &share {
            None if flags.contains(Flags::UNC) || is_url::<S>(text, &w.span) => {
                if let Some(tail) = w.open_tail() {
                    break Some(w.secret_from(if seen { w.span.start } else { tail }));
                }
                let doubt = if !seen || !flags.contains(Flags::UNC) {
                    Doubt::No
                } else if is_plain_share::<S>(text, &w.span) {
                    Doubt::Last
                } else {
                    Doubt::Glued
                };
                if seen && doubt != Doubt::Glued {
                    // The password follows the share, so a quoted switch value before it is no password.
                    (pending, doubtful) = (None, false);
                }
                share = Some((w.secret_from(w.span.start), doubt));
            }
            None => {
                if seen && drive.is_none() && flags.contains(Flags::DRIVE) {
                    drive.get_or_insert_with(|| w.secret_from(w.span.start));
                    continue;
                }
                if seen && !none {
                    let start = drive.as_ref().map_or(w.span.start, |d| d.start);
                    break Some(w.secret_from(start));
                }
                if let Some(tail) = w.open_tail() {
                    break Some(w.secret_from(tail));
                }
            }
            Some((share, doubt)) if prompted => {
                if !none && (seen || !ran_on) {
                    let start = if *doubt == Doubt::Glued {
                        share.start
                    } else {
                        w.span.start
                    };
                    break Some(w.secret_from(start));
                }
                if let Some(tail) = w.open_tail() {
                    break Some(w.secret_from(tail));
                }
            }
            Some((share, doubt)) => {
                break match (*doubt == Doubt::Glued, none) {
                    (_, true) => {
                        prompted = true;
                        ran_on = flags.contains(Flags::PROMPT) && w.span.len() > 1;
                        continue;
                    }
                    (true, false) => Some(w.secret_from(share.start)),
                    (false, false) => Some(w.secret_from(w.span.start)),
                };
            }
        }
    };
    let joined = found.map(|r| match &pending {
        Some(p) => p.start.min(r.start)..r.end.max(p.end),
        None => r,
    });
    (joined, doubtful)
}

#[cfg(test)]
mod tests;
