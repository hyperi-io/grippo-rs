// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/kv/esregex.rs
// Purpose:   Java regex delimiters of the Elasticsearch kv reading
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `field_split` and `value_split` as the Java regexes the Elasticsearch `kv`
//! processor reads them as.
//!
//! The linear-time tiers run no lookaround, so a pattern is cut at its edges:
//! lookbehind groups at the start, lookahead groups at the end, and the match
//! between. The match runs on the linear tiers, read as Java reads it
//! ([`Dialect::Java`]), and each lookaround is a short anchored check around
//! it. A candidate that fails a check is skipped and the search goes on from
//! the next character, as Java's `find` goes on.
//!
//! Java backtracks into the match when a lookahead fails, so a match that can
//! take several lengths needs more than a check after the first. The reading
//! takes a lookahead after such a match as one positive lookahead, which runs
//! with the match as a single pattern, and refuses the rest.

use regex_syntax::hir::{Class, Hir, HirKind};

use super::{KvConfigError, Record};
use crate::sub::parser::parse::ParseError;
use crate::sub::strmatch::strmatch::{Dialect, StrMatcher, ascii_set};

/// A Java delimiter regex: the match and the lookaround at its edges.
#[derive(Debug)]
pub(super) struct Delimiter {
    search: Search,
    behind: Box<[Behind]>,
    ahead: Box<[Ahead]>,
}

/// How the match is found.
#[derive(Debug)]
enum Search {
    /// The match alone, then the lookahead checks.
    Match(StrMatcher),
    /// The match and its one positive lookahead as one pattern, the match
    /// being group 1.
    Through(StrMatcher),
}

/// A lookbehind: the text before the match.
#[derive(Debug)]
struct Behind {
    negative: bool,
    /// The body, anchored at the end of the text it reads.
    matcher: StrMatcher,
    /// The most bytes the body can match.
    reach: usize,
}

/// A lookahead: the text after the match.
#[derive(Debug)]
struct Ahead {
    negative: bool,
    /// The body, anchored at the start of the text it reads.
    matcher: StrMatcher,
    /// The bytes the body can match, so it reads a run of them and no more.
    reads: [bool; 256],
}

impl Delimiter {
    /// `pattern`, the Java regex of `which`, or why it can't run.
    pub(super) fn new(which: &'static str, pattern: &str) -> Result<Self, KvConfigError> {
        let refuse = |why: String| KvConfigError::ElasticsearchPattern { which, why };
        let build = |text: &str| {
            StrMatcher::builder()
                .dialect(Dialect::Java)
                .build(text)
                .map_err(|e| refuse(format!("isn't a Java regex grippo can read: {e}")))
        };
        let cut = cut(pattern).map_err(|why| refuse(why.to_owned()))?;
        let flags = cut.flags;
        let core = build(&format!("{flags}{}", cut.core))?;
        if !core.never_empty() {
            return Err(KvConfigError::EmptyMatch { which });
        }
        let fold = flags.contains('i');
        let size = |text: &str| measure(text, fold).map_err(refuse);
        let mut behind = Vec::new();
        for &(negative, body) in &cut.behind {
            let m = size(body)?;
            let Some(reach) = m.max.filter(|_| m.min > 0) else {
                return Err(refuse(
                    "has a lookbehind that can match no bytes or has no longest match".to_owned(),
                ));
            };
            behind.push(Behind {
                negative,
                matcher: build(&format!("{flags}(?:{body})\\z"))?,
                reach,
            });
        }
        let only_core = |search| Self {
            search,
            behind: Box::default(),
            ahead: Box::default(),
        };
        if cut.ahead.is_empty() {
            return Ok(Self {
                behind: behind.into(),
                ..only_core(Search::Match(core))
            });
        }
        let m = size(cut.core)?;
        if m.min == 0 || Some(m.min) != m.max {
            // A match of several lengths: Java's choice among them is the
            // first that its lookahead accepts.
            let [(false, body)] = cut.ahead[..] else {
                return Err(refuse(
                    "has a negative lookahead, or more than one, after a match that varies in \
                     length, where Java may take a shorter match"
                        .to_owned(),
                ));
            };
            let through = build(&format!("{flags}((?:{}))(?:{body})", cut.core))?;
            return Ok(Self {
                behind: behind.into(),
                ..only_core(Search::Through(through))
            });
        }
        let mut ahead = Vec::new();
        for &(negative, body) in &cut.ahead {
            let m = size(body)?;
            if m.min == 0 {
                return Err(refuse("has a lookahead that can match no bytes".to_owned()));
            }
            ahead.push(Ahead {
                negative,
                matcher: build(&format!("{flags}\\A(?:{body})"))?,
                reads: m.reads,
            });
        }
        Ok(Self {
            behind: behind.into(),
            ahead: ahead.into(),
            ..only_core(Search::Match(core))
        })
    }

    /// The first match in `rec.input[from..hi]` that holds its lookaround, as
    /// start and end. A lookbehind reads back to `lo`, and a lookahead on to
    /// `hi`, as Java reads the text it splits.
    pub(super) fn find(
        &self,
        rec: &Record<'_>,
        lo: usize,
        from: usize,
        hi: usize,
    ) -> Result<Option<(usize, usize)>, ParseError> {
        let mut at = from;
        while at < hi {
            let Some((start, end)) = self.search.next(rec, at, hi)? else {
                return Ok(None);
            };
            if self.holds(rec, lo, hi, (start, end))? {
                return Ok(Some((start, end)));
            }
            at = start + 1;
            while at < hi && is_continuation(rec.input[at]) {
                at += 1;
            }
        }
        Ok(None)
    }

    /// Every lookaround of the match holds.
    fn holds(
        &self,
        rec: &Record<'_>,
        lo: usize,
        hi: usize,
        (start, end): (usize, usize),
    ) -> Result<bool, ParseError> {
        for b in &*self.behind {
            let mut from = start.saturating_sub(b.reach).max(lo);
            while from < start && is_continuation(rec.input[from]) {
                from += 1;
            }
            rec.charge(start - from, false)?;
            if b.matcher.is_match(&rec.input[from..start]) == b.negative {
                return Ok(false);
            }
        }
        for a in &*self.ahead {
            let run = rec.input[end..hi]
                .iter()
                .take_while(|&&c| a.reads[usize::from(c)])
                .count();
            rec.charge(run, false)?;
            if a.matcher.is_match(&rec.input[end..end + run]) == a.negative {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Search {
    /// The leftmost match in `rec.input[at..hi]`, charged for the bytes the
    /// search may read.
    fn next(
        &self,
        rec: &Record<'_>,
        at: usize,
        hi: usize,
    ) -> Result<Option<(usize, usize)>, ParseError> {
        match self {
            Self::Match(m) => Ok(rec.search(m, at, hi)?.map(|m| (m.start, m.end))),
            Self::Through(m) => {
                let text = &rec.input[at..hi];
                let mut caps = m.create_captures();
                let found = m.captures_into(text, &mut caps);
                let read = caps
                    .get(0)
                    .filter(|_| found)
                    .map_or(text.len(), |all| all.end);
                rec.charge(read, true)?;
                Ok(caps
                    .get(1)
                    .filter(|_| found)
                    .map(|core| (at + core.start, at + core.end)))
            }
        }
    }
}

/// `b` continues a UTF-8 character.
const fn is_continuation(b: u8) -> bool {
    b & 0xC0 == 0x80
}

/// A pattern cut at its edges.
struct Cut<'p> {
    /// A flag group that opens the pattern, such as `(?i)`.
    flags: &'p str,
    /// Lookbehinds at the start: negative or not, and the body.
    behind: Vec<(bool, &'p str)>,
    core: &'p str,
    /// Lookaheads at the end, in the pattern's order.
    ahead: Vec<(bool, &'p str)>,
}

fn cut(pattern: &str) -> Result<Cut<'_>, &'static str> {
    let flag_len = pattern
        .strip_prefix("(?")
        .and_then(|rest| {
            let letters = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
            (letters > 0 && rest.as_bytes().get(letters) == Some(&b')')).then_some(letters + 3)
        })
        .unwrap_or(0);
    let (flags, rest) = pattern.split_at(flag_len);
    let layout = layout(rest)?;
    if layout.anchored {
        return Err("has an anchor or a word boundary, which means nothing in a split");
    }
    let (mut lo, mut hi) = (0, rest.len());
    let (mut first, mut last) = (0, layout.tops.len());
    let mut behind = Vec::new();
    while let Some(top) = layout.tops.get(first)
        && top.start == lo
        && let Kind::Behind(negative) = top.kind
    {
        behind.push((negative, &rest[top.start + 4..top.end - 1]));
        lo = top.end;
        first += 1;
    }
    let mut ahead = Vec::new();
    while last > first && layout.tops[last - 1].end == hi {
        let top = &layout.tops[last - 1];
        let Kind::Ahead(negative) = top.kind else {
            break;
        };
        ahead.push((negative, &rest[top.start + 3..top.end - 1]));
        hi = top.start;
        last -= 1;
    }
    ahead.reverse();
    if layout.nested_look
        || layout.tops[first..last]
            .iter()
            .any(|t| t.kind != Kind::Other)
    {
        return Err(
            "has lookaround that isn't a lookbehind at its start or a lookahead at its end",
        );
    }
    if layout.alternation && !(behind.is_empty() && ahead.is_empty()) {
        return Err("has a | beside its lookaround, which reads as part of one branch");
    }
    if lo >= hi {
        return Err("is lookaround alone, with nothing to match");
    }
    Ok(Cut {
        flags,
        behind,
        core: &rest[lo..hi],
        ahead,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `(?<=` or `(?<!`, negative where the bool is set.
    Behind(bool),
    /// `(?=` or `(?!`, negative where the bool is set.
    Ahead(bool),
    Other,
}

struct Top {
    start: usize,
    /// One past the closing `)`.
    end: usize,
    kind: Kind,
}

/// A pattern's groups at its top level and what else its text holds.
struct Layout {
    tops: Vec<Top>,
    /// A `|` outside every group.
    alternation: bool,
    /// Lookaround inside another group.
    nested_look: bool,
    /// `^`, `$` or a boundary assertion outside a class.
    anchored: bool,
}

fn layout(text: &str) -> Result<Layout, &'static str> {
    let b = text.as_bytes();
    let mut out = Layout {
        tops: Vec::new(),
        alternation: false,
        nested_look: false,
        anchored: false,
    };
    let (mut depth, mut class, mut i) = (0_usize, 0_usize, 0_usize);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if b.get(i + 1) == Some(&b'Q') {
                    i = text[i + 2..].find("\\E").map_or(b.len(), |n| i + 4 + n);
                } else {
                    out.anchored |=
                        class == 0 && b.get(i + 1).is_some_and(|c| b"bBAzZG".contains(c));
                    i += 2;
                }
                continue;
            }
            b'[' => {
                class += 1;
                i += 1;
                if b.get(i) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
                continue;
            }
            b']' if class > 0 => class -= 1,
            _ if class > 0 => {}
            b'(' => {
                let kind = match &b[i..] {
                    [b'(', b'?', b'=', ..] => Kind::Ahead(false),
                    [b'(', b'?', b'!', ..] => Kind::Ahead(true),
                    [b'(', b'?', b'<', b'=', ..] => Kind::Behind(false),
                    [b'(', b'?', b'<', b'!', ..] => Kind::Behind(true),
                    _ => Kind::Other,
                };
                if depth == 0 {
                    out.tops.push(Top {
                        start: i,
                        end: i,
                        kind,
                    });
                } else {
                    out.nested_look |= kind != Kind::Other;
                }
                depth += 1;
            }
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or("has a ) with no group to close")?;
                if depth == 0
                    && let Some(top) = out.tops.last_mut()
                {
                    top.end = i + 1;
                }
            }
            b'|' if depth == 0 => out.alternation = true,
            b'^' | b'$' => out.anchored = true,
            _ => {}
        }
        i += 1;
    }
    if depth > 0 || class > 0 {
        return Err("has a group or a class that never closes");
    }
    Ok(out)
}

/// What a part of a pattern matches.
struct Measure {
    /// The fewest and most bytes a match holds.
    min: usize,
    max: Option<usize>,
    /// Every byte a match can hold.
    reads: [bool; 256],
}

/// `text` as Java reads it, for what it can match.
fn measure(text: &str, fold: bool) -> Result<Measure, String> {
    let hir = regex_syntax::Parser::new()
        .parse(&ascii_classes(text))
        .map_err(|e| format!("has lookaround around a part grippo can't measure: {e}"))?;
    let props = hir.properties();
    let mut reads = [false; 256];
    mark(&hir, &mut reads);
    if fold {
        for lower in b'a'..=b'z' {
            let upper = lower.to_ascii_uppercase();
            let either = reads[usize::from(lower)] || reads[usize::from(upper)];
            reads[usize::from(lower)] = either;
            reads[usize::from(upper)] = either;
        }
    }
    Ok(Measure {
        min: props.minimum_len().unwrap_or(0),
        max: props.maximum_len(),
        reads,
    })
}

/// `text` with `\d`, `\w`, `\s` and their negations as the ASCII sets Java
/// reads them as.
fn ascii_classes(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut class, mut i) = (0_usize, 0_usize);
    while i < b.len() {
        let mut len = text[i..].chars().next().map_or(1, char::len_utf8);
        match b[i] {
            b'\\' if i + 1 < b.len() => {
                len += text[i + 1..].chars().next().map_or(0, char::len_utf8);
                match ascii_set(b[i + 1], class > 0) {
                    Some(set) => out.push_str(set),
                    None => out.push_str(&text[i..i + len]),
                }
                i += len;
                continue;
            }
            b'[' => class += 1,
            b']' => class = class.saturating_sub(1),
            _ => {}
        }
        out.push_str(&text[i..i + len]);
        i += len;
    }
    out
}

/// Every byte `h` can match.
fn mark(h: &Hir, set: &mut [bool; 256]) {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(lit) => {
            for &b in &*lit.0 {
                set[usize::from(b)] = true;
            }
        }
        HirKind::Class(Class::Bytes(c)) => {
            for r in c.ranges() {
                set[usize::from(r.start())..=usize::from(r.end())].fill(true);
            }
        }
        HirKind::Class(Class::Unicode(c)) => {
            for r in c.ranges() {
                if r.start().is_ascii() {
                    let end = u32::from(r.end()).min(0x7f) as usize;
                    set[u32::from(r.start()) as usize..=end].fill(true);
                }
                if !r.end().is_ascii() {
                    set[0x80..].fill(true);
                }
            }
        }
        HirKind::Repetition(r) => mark(&r.sub, set),
        HirKind::Capture(c) => mark(&c.sub, set),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => {
            for p in parts {
                mark(p, set);
            }
        }
    }
}
