// Project:   grippo
// File:      crates/grippo/src/sub/ua/ua/literals.rs
// Purpose:   ua-parser's pattern rewrite and each rule's required literals
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A rule's regex is read as ua-parser reads it, then walked for the
//! literals any match must contain, as RE2's `FilteredRE2` does: exact string
//! sets up to a size cap, else an AND/OR condition over atoms of at least a
//! minimum length. The condition becomes one literal clause per DNF term.

use std::collections::BTreeSet;

use regex_syntax::hir::{Class, Hir, HirKind};

/// Most strings an exact set holds before it becomes a condition.
const EXACT_CAP: usize = 16;
/// Widest class expanded into its characters.
const CLASS_CAP: usize = 4;
/// Most DNF clauses one rule takes.
pub(super) const DNF_CAP: usize = 64;

/// `re` as ua-parser 0.2.2 reads it: `\d`, `\D`, `\w` and `\W` as their
/// ASCII sets, and `{0,N}` or `{1,N}` outside a class, with N of three
/// digits or more, as `*` or `+`.
pub(super) fn rewrite(re: &str) -> String {
    let chars: Vec<char> = re.chars().collect();
    let mut out = String::with_capacity(re.len());
    // Every unescaped bracket counts, as ua-parser counts them, so `[]` can
    // leave the depth below zero.
    let (mut i, mut escaped, mut class) = (0, false, 0_isize);
    while let Some(&c) = chars.get(i) {
        i += 1;
        if escaped {
            escaped = false;
            match c {
                'd' => out.push_str("[0-9]"),
                'D' => out.push_str("[^0-9]"),
                'w' => out.push_str("[A-Za-z0-9_]"),
                'W' => out.push_str("[^A-Za-z0-9_]"),
                _ => {
                    out.push('\\');
                    out.push(c);
                }
            }
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                continue;
            }
            '[' => class += 1,
            ']' => class -= 1,
            '{' if class == 0 && i > 1 => {
                if let Some((star, len)) = wide_range(&chars[i..]) {
                    out.push_str(star);
                    i += len;
                    continue;
                }
            }
            _ => {}
        }
        out.push(c);
    }
    if escaped {
        out.push('\\');
    }
    out
}

/// After a `{`: `0,N}` or `1,N}` with N of three digits or more, as the
/// repeat it reads as and the characters it spans.
fn wide_range(rest: &[char]) -> Option<(&'static str, usize)> {
    let star = match rest.first()? {
        '0' => "*",
        '1' => "+",
        _ => return None,
    };
    if rest.get(1) != Some(&',') {
        return None;
    }
    let digits = rest[2..].iter().take_while(|c| c.is_ascii_digit()).count();
    (digits >= 3 && rest.get(2 + digits) == Some(&'}')).then_some((star, digits + 3))
}

/// What a match must contain.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cond {
    /// Nothing is required.
    All,
    Atom(Vec<u8>),
    And(Vec<Self>),
    Or(Vec<Self>),
}

/// A sub-expression's exact strings, when there are few enough, else what it
/// requires.
struct Info {
    exact: Option<BTreeSet<Vec<u8>>>,
    cond: Cond,
}

impl Info {
    fn exact(s: &[u8]) -> Self {
        Self {
            exact: Some(BTreeSet::from([s.to_vec()])),
            cond: Cond::All,
        }
    }

    const fn unknown() -> Self {
        Self {
            exact: None,
            cond: Cond::All,
        }
    }

    fn into_cond(self, min: usize) -> Cond {
        match self.exact {
            Some(set) => exact_cond(set, min),
            None => self.cond,
        }
    }
}

fn and(parts: Vec<Cond>) -> Cond {
    let mut out = BTreeSet::new();
    for p in parts {
        match p {
            Cond::All => {}
            Cond::And(inner) => out.extend(inner),
            other => {
                out.insert(other);
            }
        }
    }
    collapse(out, Cond::And)
}

fn or(parts: Vec<Cond>) -> Cond {
    let mut out = BTreeSet::new();
    for p in parts {
        match p {
            Cond::All => return Cond::All,
            Cond::Or(inner) => out.extend(inner),
            other => {
                out.insert(other);
            }
        }
    }
    collapse(out, Cond::Or)
}

fn collapse(set: BTreeSet<Cond>, many: fn(Vec<Cond>) -> Cond) -> Cond {
    if set.len() > 1 {
        return many(set.into_iter().collect());
    }
    set.into_iter().next().unwrap_or(Cond::All)
}

/// An OR of the strings, or nothing required when one is shorter than `min`.
fn exact_cond(set: BTreeSet<Vec<u8>>, min: usize) -> Cond {
    if set.iter().any(|s| s.len() < min) {
        return Cond::All;
    }
    or(set.into_iter().map(Cond::Atom).collect())
}

/// The characters of a class of few, `None` for a wide one. With `folded`, the
/// ASCII ones alone and in lower case, as a rule that folds case is held to
/// its literals on an ASCII string alone.
fn class_set(
    ranges: impl Iterator<Item = (u32, u32)>,
    folded: bool,
    to: fn(u32) -> Option<Vec<u8>>,
) -> Option<BTreeSet<Vec<u8>>> {
    let mut set = BTreeSet::new();
    for (start, end) in ranges {
        let end = if folded { end.min(0x7f) } else { end };
        for mut c in (start..=end).filter_map(to) {
            if folded {
                c.make_ascii_lowercase();
            }
            set.insert(c);
            if set.len() > CLASS_CAP {
                return None;
            }
        }
    }
    Some(set)
}

fn info(h: &Hir, min: usize, folded: bool) -> Info {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => Info::exact(b""),
        HirKind::Literal(l) => Info::exact(&l.0),
        HirKind::Class(class) => {
            let exact = match class {
                Class::Unicode(c) => {
                    let ranges = c.iter().map(|r| (u32::from(r.start()), u32::from(r.end())));
                    class_set(ranges, folded, |c| {
                        char::from_u32(c).map(|c| c.to_string().into_bytes())
                    })
                }
                Class::Bytes(c) => {
                    let ranges = c.iter().map(|r| (u32::from(r.start()), u32::from(r.end())));
                    class_set(ranges, folded, |b| u8::try_from(b).ok().map(|b| vec![b]))
                }
            };
            Info {
                exact,
                cond: Cond::All,
            }
        }
        HirKind::Repetition(r) => {
            if r.min == 0 {
                return Info::unknown();
            }
            let sub = info(&r.sub, min, folded);
            if r.min == 1 && r.max == Some(1) {
                return sub;
            }
            Info {
                exact: None,
                cond: sub.into_cond(min),
            }
        }
        HirKind::Capture(c) => info(&c.sub, min, folded),
        HirKind::Concat(parts) => concat(parts, min, folded),
        HirKind::Alternation(parts) => {
            let infos: Vec<Info> = parts.iter().map(|p| info(p, min, folded)).collect();
            let total: Option<usize> = infos
                .iter()
                .map(|i| i.exact.as_ref().map(BTreeSet::len))
                .sum();
            if total.is_some_and(|n| n <= EXACT_CAP) {
                return Info {
                    exact: Some(
                        infos
                            .into_iter()
                            .filter_map(|i| i.exact)
                            .flatten()
                            .collect(),
                    ),
                    cond: Cond::All,
                };
            }
            Info {
                exact: None,
                cond: or(infos.into_iter().map(|i| i.into_cond(min)).collect()),
            }
        }
    }
}

/// Each of `left` with each of `right` added. The last of `right` goes onto the
/// one it's added to, so a long run of single literals is never copied.
fn cross<I, A, B>(left: impl IntoIterator<Item = A>, right: &[B]) -> Vec<A>
where
    A: Clone + Extend<I>,
    B: Clone + IntoIterator<Item = I>,
{
    let mut out = Vec::new();
    let Some((last, rest)) = right.split_last() else {
        return out;
    };
    for mut a in left {
        for b in rest {
            let mut both = a.clone();
            both.extend(b.clone());
            out.push(both);
        }
        a.extend(last.clone());
        out.push(a);
    }
    out
}

/// A concatenation: exact runs cross-multiplied while they stay small, each
/// run that grows too big or meets an inexact part closed into a condition.
fn concat(parts: &[Hir], min: usize, folded: bool) -> Info {
    let mut conds = Vec::new();
    let mut run: BTreeSet<Vec<u8>> = BTreeSet::from([Vec::new()]);
    for p in parts {
        let pi = info(p, min, folded);
        match pi.exact {
            Some(e) if run.len() * e.len() <= EXACT_CAP => {
                let e: Vec<Vec<u8>> = e.into_iter().collect();
                run = cross(run, &e).into_iter().collect();
            }
            Some(e) => conds.push(exact_cond(std::mem::replace(&mut run, e), min)),
            None => {
                conds.push(exact_cond(
                    std::mem::replace(&mut run, BTreeSet::from([Vec::new()])),
                    min,
                ));
                conds.push(pi.cond);
            }
        }
    }
    if conds.is_empty() {
        return Info {
            exact: Some(run),
            cond: Cond::All,
        };
    }
    conds.push(exact_cond(run, min));
    Info {
        exact: None,
        cond: and(conds),
    }
}

/// One AND of literals and one OR of literals implied by `c`, weaker than
/// `c` where it nests deeper.
fn flat(c: &Cond) -> (BTreeSet<Vec<u8>>, Option<BTreeSet<Vec<u8>>>) {
    match c {
        Cond::All => (BTreeSet::new(), None),
        Cond::Atom(a) => (BTreeSet::from([a.clone()]), None),
        Cond::And(parts) => {
            let mut all = BTreeSet::new();
            let mut best: Option<BTreeSet<Vec<u8>>> = None;
            let score = |s: &BTreeSet<Vec<u8>>| {
                (
                    s.iter().map(Vec::len).min().unwrap_or(0),
                    usize::MAX - s.len(),
                )
            };
            for p in parts {
                let (a, any) = flat(p);
                all.extend(a);
                if let Some(any) = any
                    && best.as_ref().is_none_or(|b| score(&any) > score(b))
                {
                    best = Some(any);
                }
            }
            (all, best)
        }
        Cond::Or(parts) => {
            let mut any = BTreeSet::new();
            for p in parts {
                let (a, sub) = flat(p);
                if let Some(longest) = a.iter().max_by_key(|l| l.len()) {
                    any.insert(longest.clone());
                } else if let Some(sub) = sub {
                    any.extend(sub);
                } else {
                    return (BTreeSet::new(), None);
                }
            }
            (BTreeSet::new(), Some(any))
        }
    }
}

/// `c` as an OR of AND clauses. An AND that would pass `cap` clauses drops
/// that conjunct, which only weakens the filter. `None` when an OR alone
/// passes `cap`.
fn dnf(c: &Cond, cap: usize) -> Option<Vec<BTreeSet<Vec<u8>>>> {
    match c {
        Cond::All => Some(vec![BTreeSet::new()]),
        Cond::Atom(a) => Some(vec![BTreeSet::from([a.clone()])]),
        Cond::Or(parts) => {
            let mut out = Vec::new();
            for p in parts {
                let d = dnf(p, cap)?;
                if d.iter().any(BTreeSet::is_empty) {
                    return Some(vec![BTreeSet::new()]);
                }
                out.extend(d);
                if out.len() > cap {
                    return None;
                }
            }
            Some(out)
        }
        Cond::And(parts) => {
            let mut out = vec![BTreeSet::new()];
            for p in parts {
                let Some(d) = dnf(p, cap) else { continue };
                if d.len() * out.len() > cap {
                    continue;
                }
                out = cross(out, &d);
            }
            Some(out)
        }
    }
}

/// What a rule's matches must contain.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Required {
    /// Nothing: the rule is tried on every string.
    Nothing,
    /// One `all_of` set per clause, any of which may hold.
    Clauses(Vec<Vec<Vec<u8>>>),
    /// One `all_of` set and one `any_of` set, past [`DNF_CAP`] clauses.
    Flat {
        all_of: Vec<Vec<u8>>,
        any_of: Vec<Vec<u8>>,
    },
}

/// The literals a match of `hir` must contain, as atoms of at least `min`
/// bytes. With `folded`, those a match of an ASCII string holds in some case.
pub(super) fn required(hir: &Hir, min: usize, folded: bool) -> Required {
    let cond = info(hir, min, folded).into_cond(min);
    if let Some(clauses) = dnf(&cond, DNF_CAP) {
        if clauses.iter().any(BTreeSet::is_empty) {
            return Required::Nothing;
        }
        return Required::Clauses(
            clauses
                .into_iter()
                .map(|c| c.into_iter().collect())
                .collect(),
        );
    }
    let (all, any) = flat(&cond);
    let (all_of, any_of): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (
        all.into_iter().collect(),
        any.unwrap_or_default().into_iter().collect(),
    );
    if all_of.is_empty() && any_of.is_empty() {
        return Required::Nothing;
    }
    Required::Flat { all_of, any_of }
}
