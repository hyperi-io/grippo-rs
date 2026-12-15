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
    Flags, JsonString, Plain, Spelling, StringWalk, Word, Words, command_at, words,
};

use super::config::CommandSpec;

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

/// One text's read of a rule: the JSON walk and the work left.
#[derive(Debug)]
pub(super) struct CommandScan {
    walk: StringWalk,
    /// Bytes the commands may still read. Past it the rule fails closed.
    room: usize,
    head: LineHead,
}

/// How far a line was read for [`json_close`], so each byte is read once
/// across the secrets on it.
#[derive(Debug)]
struct LineHead {
    /// Read up to here, `usize::MAX` before the first read.
    upto: usize,
    /// The line opens on a `"`, or holds a `{` or `[` opening a string before `upto`.
    json: bool,
}

impl LineHead {
    /// Whether the line holding `at` opens on a `"` or holds a `{` or `[`
    /// before `at` that a `"` or `\"` follows past blanks, as a JSON object or
    /// list opens a string. Any other `{`, as in `{tag}`, leaves the line text.
    fn json(&mut self, text: &[u8], at: usize) -> bool {
        if self.upto > at || memchr::memchr(b'\n', &text[self.upto..at]).is_some() {
            let start = memchr::memrchr(b'\n', &text[..at]).map_or(0, |p| p + 1);
            let first = text[start..]
                .iter()
                .find(|&&b| !matches!(b, b' ' | b'\t' | b'\r'));
            *self = Self {
                upto: start,
                json: first == Some(&b'"'),
            };
        }
        let opens_string = |open: usize| {
            let rest = &text[open + 1..at];
            let blanks = rest
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r'))
                .count();
            rest[blanks..].starts_with(b"\"") || rest[blanks..].starts_with(b"\\\"")
        };
        self.json |= memchr::memchr2_iter(b'{', b'[', &text[self.upto..at])
            .any(|i| opens_string(self.upto + i));
        self.upto = at;
        self.json
    }
}

impl CommandScan {
    /// A read of a text `len` bytes long: its commands read at most four
    /// times the text and 1 KiB.
    pub(super) fn new(len: usize) -> Self {
        Self {
            walk: StringWalk::default(),
            room: 4 * len + 1024,
            head: LineHead {
                upto: usize::MAX,
                json: false,
            },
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
            let mut walk = StringWalk::default();
            // A command read with plain blanks reads with escaped ones too.
            out.retain(|&p| {
                self.command_at(text, p, true).is_some()
                    && (self.command_at(text, p, false).is_some() || walk.inside(text, p))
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
            let mut walk = StringWalk::default();
            scanned.retain(|&p| {
                self.command_at(text, p, false).is_some()
                    || (self.command_at(text, p, true).is_some() && walk.inside(text, p))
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
    pub(super) fn next(
        &self,
        text: &[u8],
        from: usize,
        starts: &[usize],
        scan: &mut CommandScan,
    ) -> Option<(Range<usize>, Range<usize>)> {
        let first = starts.partition_point(|&s| s < from);
        let flags = matches!(self.place, Place::Flags { .. });
        let back = first.checked_sub(1).filter(|_| flags && scan.room > 0);
        for &p in &starts[back.unwrap_or(first)..] {
            let inside = scan.walk.inside(text, p);
            let Some(q) = self.command_at(text, p, inside) else {
                continue;
            };
            if scan.room == 0 {
                // The bound is spent: each command masks from its first word to
                // the end of the text, or of the JSON string it is in.
                // A command with no word after its subcommand holds no secret.
                let (start, end) = if inside {
                    let Some(word) = words::<JsonString>(text, q, starts, false).next_word() else {
                        continue;
                    };
                    let start = word.span.start;
                    (start, string_close(text, start).unwrap_or(text.len()))
                } else {
                    let Some(word) = words::<Plain>(text, q, starts, false).next_word() else {
                        continue;
                    };
                    let start = word.span.start;
                    (
                        start,
                        json_close(text, &mut scan.head, start..text.len(), inside)
                            .unwrap_or(text.len()),
                    )
                };
                if start < end {
                    return Some((p..end, start..end));
                }
                continue;
            }
            let plain = |q: usize, lo: usize, head: &mut LineHead| {
                let (secret, read) = self.pick::<Plain>(text, q, starts, lo);
                let capped = secret
                    .map(|r| match json_close(text, head, r.clone(), inside) {
                        Some(close) => r.start..close,
                        None => r,
                    })
                    .filter(|r| !r.is_empty());
                (capped, read)
            };
            let mut lo = from;
            loop {
                let (secret, read) = if inside {
                    let (json, read) = self.pick::<JsonString>(text, q, starts, lo);
                    // A line only guessed to be JSON may be text, so what either
                    // reading takes masks.
                    match self
                        .command_at(text, p, false)
                        .filter(|_| !scan.walk.line_sure())
                    {
                        Some(q) => {
                            let (other, more) = plain(q, lo, &mut scan.head);
                            // The next command reads its own secret, so a raw read stops at its start.
                            let other = match starts.get(starts.partition_point(|&s| s <= p)) {
                                Some(&next) => other
                                    .map(|r| r.start..r.end.min(next))
                                    .filter(|r| !r.is_empty()),
                                None => other,
                            };
                            (union(json, other), read + more)
                        }
                        None => (json, read),
                    }
                } else {
                    plain(q, lo, &mut scan.head)
                };
                scan.room = scan.room.saturating_sub(read);
                let Some(secret) = secret else {
                    break;
                };
                if !is_token(&text[secret.clone()]) {
                    let start = if p < from { secret.start } else { p };
                    return Some((start..secret.end, secret));
                }
                // A token a scrub wrote is passed over for the flags after it.
                if !flags || scan.room == 0 {
                    break;
                }
                lo = secret.end;
            }
        }
        None
    }

    /// The secret of the command whose arguments start at `q`, and how many
    /// bytes its readings read. A flag's password starting before `lo` is
    /// passed over.
    fn pick<S: Spelling>(
        &self,
        text: &[u8],
        q: usize,
        starts: &[usize],
        lo: usize,
    ) -> (Option<Range<usize>>, usize) {
        let read_with = |words: &mut Words<'_, S>| match &self.place {
            Place::Argument(n) => argument(words, *n),
            Place::AfterShare(names) => after_share(text, words, names),
            Place::Flags { glued, next } => (flagged(text, words, (glued, next), lo), false),
        };
        let mut read = words::<S>(text, q, starts, false);
        let (secret, doubtful) = read_with(&mut read);
        let cost = read.read_to() - q;
        if !doubtful {
            return (secret, cost);
        }
        // A closed quote holding a blank may have been meant open: read it
        // that way too and mask what either reading takes.
        let mut split = words::<S>(text, q, starts, true);
        let (other, _) = read_with(&mut split);
        (union(secret, other), cost + (split.read_to() - q))
    }
}

/// Whether `secret` is a token a scrub wrote, `[<STEM>_REDACTED]` or a hashed
/// `[<STEM>_<32 hex>]` with a rule id upper-cased as its stem, in the quotes a
/// field mask writes or bare, so a scrubbed line scrubs to itself.
fn is_token(secret: &[u8]) -> bool {
    let secret = [&b"\\\""[..], b"\"", b"'"]
        .iter()
        .find_map(|q| secret.strip_prefix(*q)?.strip_suffix(*q))
        .unwrap_or(secret);
    let Some(inner) = secret.strip_prefix(b"[").and_then(|s| s.strip_suffix(b"]")) else {
        return false;
    };
    let Some(cut) = memchr::memrchr(b'_', inner) else {
        return false;
    };
    let (stem, suffix) = (&inner[..cut], &inner[cut + 1..]);
    let hex = suffix.len() == 32
        && suffix
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    !stem.is_empty()
        && stem
            .iter()
            .all(|&b| b > b' ' && !b.is_ascii_lowercase() && !matches!(b, b'[' | b']'))
        && (hex || suffix == b"REDACTED")
}

/// The span over both secrets, or the one there is.
fn union(a: Option<Range<usize>>, b: Option<Range<usize>>) -> Option<Range<usize>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.start.min(b.start)..a.end.max(b.end)),
        (a, b) => a.or(b),
    }
}

/// The first `"` from `at` no odd run of backslashes escapes.
fn string_close(text: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    while let Some(hop) = memchr::memchr(b'"', &text[i..]) {
        let q = i + hop;
        if text[..q].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 0 {
            return Some(q);
        }
        i = q + 1;
    }
    None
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
        let q = string_close(text, i).filter(|&q| q < secret.end)?;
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

/// The first secret from `lo` a flag names: the rest of an argument starting
/// with a `glued` flag, or the argument after a `next` flag.
fn flagged<S: Spelling>(
    text: &[u8],
    words: &mut Words<'_, S>,
    (glued, next): (&[Box<[u8]>], &[Box<[u8]>]),
    lo: usize,
) -> Option<Range<usize>> {
    let mut named = false;
    while let Some(w) = words.next_word() {
        let rest = |flag: &[u8]| {
            let (at, open) = after_flag::<S>(text, &w.span, flag)?;
            Some((at, open, ends_word::<S>(text, &w.span, at)))
        };
        // A `*` or `""` after a flag, or `""` glued to one, is no password.
        let secret = if std::mem::take(&mut named)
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
            named = next.iter().any(|f| rest(f).is_some_and(|r| r.2));
            None
        };
        if let Some(secret) = secret.filter(|r| r.start >= lo) {
            return Some(secret);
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

/// The secret after the first share, or after one of `names` with no share,
/// and whether a switch held a closed quote with a blank in it.
///
/// A share after the switch may be a password a JSON string doubled the
/// backslash of, so it masks with what follows. A quoted switch value holding
/// a blank masks from past the blank, with the password after it. A drive
/// after the switch masks with the password, or alone when none follows.
fn after_share<S: Spelling>(
    text: &[u8],
    words: &mut Words<'_, S>,
    names: &[Box<[u8]>],
) -> (Option<Range<usize>>, bool) {
    let (mut seen, mut doubtful) = (false, false);
    // The share, and whether it came after the switch.
    let mut share: Option<(Range<usize>, bool)> = None;
    let mut pending: Option<Range<usize>> = None;
    let mut drive: Option<Range<usize>> = None;
    // A `*` or `""` after the share, read past for a switch and its value.
    let mut prompted = false;
    // That `*` ran on past a separator, as `*;echo` does, so only a switch's value follows.
    let mut ran_on = false;
    let found = loop {
        let Some(w) = words.next_word() else {
            break match (share, drive) {
                (Some((share, true)), _) => Some(share),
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
                let unsure = seen && flags.contains(Flags::UNC);
                share = Some((w.secret_from(w.span.start), unsure));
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
            Some((share, unsure)) if prompted => {
                if !none && (seen || !ran_on) {
                    let start = if *unsure { share.start } else { w.span.start };
                    break Some(w.secret_from(start));
                }
                if let Some(tail) = w.open_tail() {
                    break Some(w.secret_from(tail));
                }
            }
            Some((share, unsure)) => {
                break match (*unsure, none) {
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
