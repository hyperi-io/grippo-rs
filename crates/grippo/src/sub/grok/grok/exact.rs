// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/exact.rs
// Purpose:   What of Oniguruma the grok crate's stand-in refuses
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `grippo::grok_crate` promises Oniguruma's own answer. This names each construct the dialect's
//! reader or an engine here would answer in another way, so the pattern fails to build.

use std::error::Error;

use fancy_regex::{Assertion, Expr, LookAround};

use super::{GrokError, interval, posix};

/// How closely Oniguruma is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::sub::grok) enum Exact {
    /// As the patterns of other grok engines need it.
    #[default]
    No,
    /// As the grok crate's Oniguruma does, or not at all.
    Yes,
    /// [`Exact::Yes`] for a pattern that can end at a `^`, which Oniguruma never matches after a
    /// newline that ends the text.
    LineStarts,
}

/// The most times Oniguruma repeats anything.
const MAX_REPEAT: u32 = 100_000;

/// The groups read here, by how each starts. The last two are grippo's own, which
/// [`super::Expander`] refuses in a pattern.
const GROUPS: [&str; 8] = ["(?:", "(?=", "(?!", "(?<=", "(?<!", "(?>", "(?P<g", "(?P<e"];

/// Why a backreference isn't read.
pub(super) const BACKREFERENCE: &str =
    "a backreference by number, to no group before it or under (?i)";

/// The sets that hold a character `(?i)` reads as two and not each of the two, as `[:alpha:]` has
/// U+0130 but no U+0307. A `[^...]` reads no character as two.
const OPEN_SETS: [&str; 6] = [
    "[:alpha:]",
    "[:alnum:]",
    "[:lower:]",
    "[:upper:]",
    "[:^xdigit:]",
    r"\H",
];

/// The negations of sets that `(?i)` adds to, as it does U+212A to ASCII. Oniguruma adds after it
/// negates, and Rust before.
const FOLDED_SETS: [&str; 3] = ["[:^ascii:]", "[:^lower:]", "[:^upper:]"];

/// The letters one character also stands for under `(?i)`, longest first, and a group that takes
/// either.
const LIGATURES: [(&str, &str); 8] = [
    ("ffi", "(?:ffi|\u{fb03})"),
    ("ffl", "(?:ffl|\u{fb04})"),
    ("sst", "(?:sst|\u{df}t)"),
    ("ff", "(?:ff|\u{fb00})"),
    ("fi", "(?:fi|\u{fb01})"),
    ("fl", "(?:fl|\u{fb02})"),
    ("ss", "(?:ss|\u{df})"),
    ("st", "(?:st|[\u{fb05}\u{fb06}])"),
];

/// The length of what opens the group at the start of `rest`, its name included.
pub(super) fn opener(rest: &str) -> usize {
    let open = GROUPS.iter().find(|g| rest.starts_with(**g));
    let named = |open: &str| {
        if open.contains('P') {
            rest.find('>')
        } else {
            None
        }
    };
    open.map_or(1, |open| named(open).map_or(open.len(), |end| end + 1))
}

/// What `rest` starts with that isn't read as Oniguruma reads it. `class` says `rest` is in a
/// class, and `fold` that `(?i)` is on.
pub(super) fn unread(rest: &str, class: bool, fold: bool) -> Option<&'static str> {
    let mut chars = rest.chars();
    match (chars.next()?, chars.next()) {
        ('\\', None) => Some("a \\ at the end"),
        ('\\', Some(n)) => escape(rest, n, class, fold),
        ('[', Some(':')) if class && posix(rest, Exact::Yes).is_none() => {
            Some("a [: in a class that opens no POSIX bracket")
        }
        ('(', Some('?' | '*')) if !class && !GROUPS.iter().any(|g| rest.starts_with(g)) => {
            let end = rest.find([')', ':']).unwrap_or_default();
            let known = |f: char| matches!(f, 'i' | 'm' | '-');
            let options = end > 2 && rest[2..end].chars().all(known);
            (!options).then_some("a (? or (* group or option")
        }
        ('&', Some('&')) if class && fold => Some("a && in a class under (?i)"),
        ('{', _) if !class && !counts(rest) => {
            Some("a repeat of no times, past 100,000 or from more to fewer")
        }
        (c, _) if fold && !c.is_ascii() => Some("a character past ASCII under (?i)"),
        _ => None,
    }
}

/// [`unread`] for the escape of `n`.
fn escape(rest: &str, n: char, class: bool, fold: bool) -> Option<&'static str> {
    let byte = |at: usize| rest.as_bytes().get(at).copied().unwrap_or_default();
    match n {
        'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'h' | 'H' | 't' | 'n' | 'r' | 'f' | 'v' | 'a' | 'e' => {
            None
        }
        'b' | 'B' | 'A' | 'z' | 'Z' | 'R' if !class => None,
        'k' if !class => fold.then_some(BACKREFERENCE),
        // Past `\x7F` the hex is a byte, and may be part of a character.
        'x' if !fold && (byte(2) == b'{' || byte(2) < b'8' && byte(3).is_ascii_hexdigit()) => None,
        'p' | 'P' if !fold && category(&rest[2..]) => None,
        _ if n.is_ascii() && !n.is_ascii_alphanumeric() => None,
        _ => Some("an escape with no exact reading here"),
    }
}

/// Why the set `rest` starts with can't be read in a class under `(?i)`. `negated` says the class
/// is a `[^...]`.
pub(super) fn folded_set(rest: &str, negated: bool) -> Option<&'static str> {
    let starts = |sets: &[&str]| sets.iter().any(|set| rest.starts_with(set));
    if starts(&FOLDED_SETS) {
        Some("[:^ascii:], [:^lower:] or [:^upper:] in a class under (?i)")
    } else if !negated && starts(&OPEN_SETS) {
        Some("[:alpha:], [:alnum:], [:lower:], [:upper:], [:^xdigit:] or \\H in a class under (?i)")
    } else {
        None
    }
}

/// Whether `text` starts with a general category in braces, as `{Lu}` or `{^L}`.
fn category(text: &str) -> bool {
    let name = text.strip_prefix('{').and_then(|t| t.split_once('}'));
    name.is_some_and(|(name, _)| {
        let name = name.trim_start_matches('^');
        name.starts_with(['L', 'M', 'N', 'P', 'S', 'Z'])
            && name.len() <= 2
            && (name == "LC" || name[1..].chars().all(|c| c.is_ascii_lowercase()))
    })
}

/// Whether the `{` that `rest` starts with opens no interval, or one Oniguruma counts as written.
fn counts(rest: &str) -> bool {
    let Some((end, _)) = interval(rest) else {
        return true;
    };
    let inner = &rest[1..end - 1];
    let (low, high) = inner.split_once(',').unwrap_or((inner, inner));
    // An absent count is no limit.
    let count = |n: &str, absent: u32| {
        if n.is_empty() {
            Some(absent)
        } else {
            n.parse().ok()
        }
    };
    match (count(low, 0), count(high, MAX_REPEAT)) {
        (Some(low), Some(high)) => low <= high && (1..=MAX_REPEAT).contains(&high),
        _ => false,
    }
}

/// The length of the `{n,m}` that `text` starts with.
fn repeat(text: &str) -> Option<usize> {
    let (end, _) = text.starts_with('{').then(|| interval(text)).flatten()?;
    Some(end)
}

/// What follows the repeat of once that `text` starts with, which Oniguruma drops before it folds.
fn once(text: &str) -> Option<&str> {
    let end = repeat(text)?;
    let inner = &text[1..end - 1];
    let (low, high) = inner.split_once(',').unwrap_or((inner, inner));
    let one = |n: &str| n.parse() == Ok(1);
    (one(low) && one(high)).then(|| text[end..].trim_start_matches(['?', '+']))
}

/// Whether `letter` and the first letter of `text` are a pair one character stands for, with
/// ends of groups, `(?:` or repeats of once between them.
fn parted(letter: u8, text: &str) -> bool {
    let mut rest = text;
    while let Some(after) = rest
        .strip_prefix("(?:")
        .or_else(|| rest.strip_prefix(')'))
        .or_else(|| once(rest))
    {
        rest = after;
    }
    let next = rest.bytes().next().unwrap_or_default();
    let pair = [letter, next].map(|b| b.to_ascii_lowercase());
    rest.len() < text.len() && matches!(&pair, b"ss" | b"st" | b"ff" | b"fi" | b"fl")
}

/// The length of the letters at the start of `rest` that one character stands for under `(?i)`,
/// and the group that takes either. An error where they run into more of the same.
pub(super) fn ligature(rest: &str) -> Result<Option<(usize, &'static str)>, &'static str> {
    let here = |text: &str| {
        LIGATURES.into_iter().find(|(run, _)| {
            // A repeat takes the last letter alone.
            let after = text.get(run.len()..).unwrap_or_default();
            text.get(..run.len())
                .is_some_and(|t| t.eq_ignore_ascii_case(run))
                && !after.starts_with(['*', '+', '?'])
                && (repeat(after).is_none() || once(after).is_some())
        })
    };
    let found = here(rest);
    let run = found.map_or(1, |(run, _)| run.len());
    if [1, run]
        .iter()
        .any(|&n| parted(rest.as_bytes()[n - 1], &rest[n..]))
    {
        return Err("a pair such as ss parted by a group or a count under (?i)");
    }
    let Some((_, either)) = found else {
        return Ok(None);
    };
    if once(&rest[run..]).is_some() || here(&rest[run - 1..]).is_some() {
        return Err("a run of f or s under (?i)");
    }
    Ok(Some((run, either)))
}

/// How the pattern whose regex, read as [`Exact::Yes`], is `regex` has to be read, or what in it
/// Oniguruma matches as no engine here does.
pub(in crate::sub::grok) fn exactly(regex: &str) -> Result<Exact, Box<dyn Error>> {
    let tree = Expr::parse_tree(regex)?;
    empties(&tree.expr).map_err(GrokError::Unread)?;
    if star_behind_check(&tree.expr, &mut false) == Some(true) {
        return Err(
            GrokError::Unread("a leading .* behind a check such as \\b or in a (?>...)").into(),
        );
    }
    Ok(if line_starts(&tree.expr).0 {
        Exact::LineStarts
    } else {
        Exact::Yes
    })
}

/// Whether `e` can match nothing, or an error where something that can is repeated.
fn empties(e: &Expr) -> Result<bool, &'static str> {
    Ok(match e {
        Expr::Concat(all) => {
            let mut empty = true;
            for e in all {
                empty &= empties(e)?;
            }
            empty
        }
        Expr::Alt(all) => {
            let mut empty = false;
            for e in all {
                empty |= empties(e)?;
            }
            empty
        }
        Expr::Group(e) => empties(e)?,
        Expr::AtomicGroup(e) => empties(e)?,
        Expr::LookAround(e, look) => {
            if matches!(look, LookAround::LookBehind | LookAround::LookBehindNeg) && holds_group(e)
            {
                return Err("a lookbehind that holds a group, a check on what follows or \\z");
            }
            empties(e)?;
            true
        }
        Expr::Repeat { child, lo, hi, .. } => {
            let empty = empties(child)?;
            if empty && (*hi > 1 || takes_none(child)) {
                return Err("a repeat of what can match nothing");
            }
            *lo == 0 || empty
        }
        Expr::Empty | Expr::Assertion(_) | Expr::Backref { .. } => true,
        _ => false,
    })
}

/// Whether `e` is a check alone, or has a branch that is, which Oniguruma won't repeat.
fn takes_none(e: &Expr) -> bool {
    match e {
        Expr::Assertion(_) | Expr::LookAround(..) => true,
        Expr::Alt(all) => all.iter().any(takes_none),
        Expr::Concat(all) => all.iter().all(takes_none),
        _ => false,
    }
}

fn holds_group(e: &Expr) -> bool {
    matches!(
        e,
        Expr::Group(_) | Expr::LookAround(..) | Expr::Assertion(Assertion::EndText)
    ) || e.children_iter().any(holds_group)
}

/// Whether the first of `e` to take text can be a greedy `.*` behind a check or in an atomic
/// group, which Oniguruma tries at line starts alone. `None` where `e` takes no text, and
/// `checked` is then set by a check it holds.
fn star_behind_check(e: &Expr, checked: &mut bool) -> Option<bool> {
    match e {
        Expr::Concat(all) => all.iter().find_map(|e| star_behind_check(e, checked)),
        Expr::Alt(all) => {
            let before = *checked;
            let mut star = None;
            for e in all {
                let mut here = before;
                star = star.max(star_behind_check(e, &mut here));
                *checked |= here;
            }
            star
        }
        Expr::Group(e) => star_behind_check(e, checked),
        Expr::AtomicGroup(e) => {
            let star = star_behind_check(e, &mut true);
            // A group that takes no text may be a check itself.
            *checked |= star.is_none();
            star
        }
        Expr::Repeat {
            child, hi, greedy, ..
        } if matches!(**child, Expr::Any { .. }) => Some(*greedy && *hi == usize::MAX && *checked),
        Expr::Repeat { child, lo, .. } if *lo > 0 => star_behind_check(child, checked),
        Expr::Assertion(Assertion::StartText | Assertion::StartLine { .. }) | Expr::Empty => None,
        Expr::Assertion(_) | Expr::LookAround(..) => {
            *checked = true;
            None
        }
        _ => Some(false),
    }
}

/// Whether a match of `e` can end at a `^`, and whether `e` holds a check or an atomic group that
/// can, whatever follows it.
fn line_starts(e: &Expr) -> (bool, bool) {
    let all: Vec<(bool, bool)> = e.children_iter().map(line_starts).collect();
    let alone = all.iter().any(|&(_, alone)| alone);
    match e {
        Expr::Assertion(Assertion::StartLine { .. }) => (true, false),
        Expr::Concat(parts) => {
            let last = parts.iter().rposition(|e| empties(e) == Ok(false));
            let ends = all[last.unwrap_or_default()..]
                .iter()
                .any(|&(ends, _)| ends);
            (ends || alone, alone)
        }
        _ => {
            let ends = all.iter().any(|&(ends, _)| ends);
            let check = matches!(e, Expr::AtomicGroup(_) | Expr::LookAround(..));
            (ends, alone || check && ends)
        }
    }
}
