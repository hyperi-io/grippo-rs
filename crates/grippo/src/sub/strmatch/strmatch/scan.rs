// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/scan.rs
// Purpose:   The one place a literal set's scan is chosen
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! How a set of literals is searched, picked once when the set is built.
//!
//! strmatch's literal plans and merged sets, the signature automata and
//! scrub's stopwords and keywords build here. [`LiteralScan::with_kind`]
//! takes the first rule that holds, and each caller keeps the match kind and
//! automaton it asked for.

use aho_corasick::packed;
use aho_corasick::{
    AhoCorasick, AhoCorasickKind, Anchored, BuildError, FindOverlappingIter, Input, Match,
    MatchKind, Span, StartKind,
};

/// A set of literals, searched the way [`Rule`] picked for it.
#[derive(Debug, Clone)]
pub(crate) enum LiteralScan {
    /// One literal matched as written, on memmem.
    One(memchr::memmem::Finder<'static>),
    /// Teddy over the whole literals, leftmost-first: a hit is the match.
    /// Pattern ids are [`teddy_order`]'s, not the caller's.
    Whole(packed::Searcher),
    /// One folded literal: memchr for both cases of its rarest byte, then a
    /// compare.
    Rare(Box<Rare>),
    /// Teddy over every ASCII case of each literal's first bytes, a hit
    /// checked against the literals in order.
    Window(Box<Window>),
    /// aho-corasick with the prefilter it picks. Built by [`Self::new`],
    /// pattern ids are [`teddy_order`]'s, not the caller's.
    Automaton(AhoCorasick),
}

/// The folded literals behind a [`LiteralScan::Window`].
#[derive(Debug, Clone)]
pub(crate) struct Window {
    teddy: packed::Searcher,
    /// The literal each Teddy pattern is a case of.
    owner: Box<[usize]>,
    literals: Box<[Box<[u8]>]>,
    /// Each window is its whole literal, so a hit is the match.
    whole: bool,
}

/// The folded literal behind a [`LiteralScan::Rare`].
#[derive(Debug, Clone)]
pub(crate) struct Rare {
    needle: Box<[u8]>,
    /// Where the scanned byte sits in `needle`.
    at: usize,
    lower: u8,
    upper: u8,
}

/// Teddy's most patterns, where packed Teddy and regex-automata stop: rule 0's
/// most literals and rule 2's most window cases.
const TEDDY_PATTERNS: usize = 64;

/// Rule 1's rank line: a byte ranked under it is rare enough to scan for,
/// where regex-syntax draws its own (`hir/literal.rs`).
const RARE_RANK: u8 = 200;

/// Which pattern aho-corasick prefers at one start, which sets the order its
/// Teddy reads patterns in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Prefer {
    /// The earliest added: Teddy reads patterns by id.
    First,
    /// The longest: Teddy reads patterns longest first, ties by id.
    Longest,
}

/// The order to add `patterns` to aho-corasick in, so its Teddy shares a
/// bucket among patterns whose first bytes are alike. `order[id]` is the
/// caller's index of the pattern added `id`-th.
///
/// aho-corasick 1.1.5 (`packed/teddy/generic.rs` `Teddy::new`) puts a
/// pattern in the bucket of the first one read with the same low nybbles
/// over the mask bytes, else in bucket `(BUCKETS - 1) - (id % BUCKETS)`. So
/// the caller's order picks which patterns share a bucket, and a bucket of
/// unlike first bytes raises a candidate on most bytes of a haystack.
///
/// Patterns with the same low nybbles share a bucket. That covers every pair
/// where one starts the other, the only pairs that can match at one start.
/// Under [`Prefer::First`] they keep the caller's order, and under
/// [`Prefer::Longest`] equal ones do, so the match a search reports doesn't
/// change. The rest go in buckets by Hyperscan's Teddy score
/// (`src/fdr/teddy_compile.cpp` `pack`) over byte frequencies, each bucket
/// holding as many patterns' first ids as its ids allow. `None` keeps the
/// caller's order: Teddy can't take the set, or the plan scores no better.
pub(super) fn teddy_order<P: AsRef<[u8]>>(patterns: &[P], prefer: Prefer) -> Option<Vec<usize>> {
    if !(2..=TEDDY_PATTERNS).contains(&patterns.len()) {
        return None;
    }
    let mask = patterns.iter().map(|p| p.as_ref().len().min(4)).min()?;
    if mask == 0 {
        return None;
    }
    let pats: Vec<&[u8]> = patterns.iter().map(AsRef::as_ref).collect();
    let buckets = teddy_buckets(pats.len());
    let planned = TeddyPlan::new(&pats, mask, buckets, prefer).order()?;
    let given: Vec<usize> = (0..pats.len()).collect();
    let cost = |order: &[usize]| -> f64 {
        let ids = bucket_ids(&pats, order, mask, buckets, prefer);
        (0..buckets)
            .map(|b| {
                let members = ids.iter().zip(order).filter(|&(&id, _)| id == b);
                Nybbles::of(members.map(|(_, &i)| pats[i]), mask).cost()
            })
            .sum()
    };
    (cost(&planned) < cost(&given)).then_some(planned)
}

/// Puts `items` in `order`, `order[id]` naming the item that goes `id`-th.
pub(super) fn reorder<T: Default>(items: &mut Vec<T>, order: &[usize]) {
    let moved: Vec<T> = order
        .iter()
        .map(|&i| std::mem::take(&mut items[i]))
        .collect();
    *items = moved;
}

/// Whether packed Teddy can run 16 buckets here: fat Teddy needs AVX2.
#[cfg(target_arch = "x86_64")]
fn fat_teddy() -> bool {
    std::arch::is_x86_feature_detected!("avx2")
}

/// Whether packed Teddy can run 16 buckets here: fat Teddy needs AVX2.
#[cfg(not(target_arch = "x86_64"))]
const fn fat_teddy() -> bool {
    false
}

/// The buckets packed Teddy uses for `n` patterns: 16 with AVX2 past 32
/// patterns, else 8 (aho-corasick 1.1.5 `packed/teddy/builder.rs`).
fn teddy_buckets(n: usize) -> usize {
    if n > 32 && fat_teddy() { 16 } else { 8 }
}

/// The low nybbles of `p`'s first `mask` bytes, the key Teddy shares a
/// bucket by.
fn low_nybbles(p: &[u8], mask: usize) -> [u8; 4] {
    let mut key = [0; 4];
    for (k, b) in key.iter_mut().zip(&p[..mask]) {
        *k = b & 0xF;
    }
    key
}

/// The bucket aho-corasick gives each pattern of `pats` added in `order`,
/// by engine id.
fn bucket_ids(
    pats: &[&[u8]],
    order: &[usize],
    mask: usize,
    buckets: usize,
    prefer: Prefer,
) -> Vec<usize> {
    let mut read: Vec<usize> = (0..order.len()).collect();
    if prefer == Prefer::Longest {
        read.sort_by_key(|&id| std::cmp::Reverse(pats[order[id]].len()));
    }
    let mut seen: Vec<([u8; 4], usize)> = Vec::new();
    let mut out = vec![0; order.len()];
    for id in read {
        let key = low_nybbles(pats[order[id]], mask);
        out[id] = if let Some(&(_, b)) = seen.iter().find(|(k, _)| *k == key) {
            b
        } else {
            let b = (buckets - 1) - (id % buckets);
            seen.push((key, b));
            b
        };
    }
    out
}

/// The nybbles a bucket's masks pass at each mask byte, and its patterns.
#[derive(Debug, Clone, Copy, Default)]
struct Nybbles {
    low: [u16; 4],
    high: [u16; 4],
    mask: usize,
    patterns: usize,
}

impl Nybbles {
    fn of<'p>(pats: impl IntoIterator<Item = &'p [u8]>, mask: usize) -> Self {
        let mut n = Self {
            mask,
            ..Self::default()
        };
        for p in pats {
            n.add_pattern(p);
        }
        n
    }

    fn add_pattern(&mut self, p: &[u8]) {
        for (j, &b) in p[..self.mask].iter().enumerate() {
            self.low[j] |= 1 << (b & 0xF);
            self.high[j] |= 1 << (b >> 4);
        }
        self.patterns += 1;
    }

    fn union(mut self, other: Self) -> Self {
        for j in 0..4 {
            self.low[j] |= other.low[j];
            self.high[j] |= other.high[j];
        }
        self.patterns += other.patterns;
        self
    }

    /// Hyperscan's bucket cost, the share of a haystack's bytes the masks
    /// pass times two plus the patterns verified on each, with each byte
    /// weighed by how common it is in text.
    fn cost(&self) -> f64 {
        if self.patterns == 0 {
            return 0.0;
        }
        let rows = &*WEIGHT_ROWS;
        let pass: f64 = (0..self.mask)
            .map(|j| {
                let low = usize::from(self.low[j]);
                bits(self.high[j])
                    .map(|high| {
                        let row = &rows[high];
                        row[0][low & 0xF]
                            + row[1][(low >> 4) & 0xF]
                            + row[2][(low >> 8) & 0xF]
                            + row[3][low >> 12]
                    })
                    .sum::<f64>()
            })
            .product();
        #[allow(clippy::cast_precision_loss, reason = "at most 64 patterns")]
        let verify = 2.0 + self.patterns as f64;
        pass * verify
    }
}

/// The set bits of `set`, low first.
fn bits(mut set: u16) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let b = set.trailing_zeros() as usize;
        set &= set.wrapping_sub(1);
        (b < 16).then_some(b)
    })
}

/// How common each byte is in text, from regex-syntax's byte ranks: each 8
/// ranks down halves it. Summed by high nybble and by each quarter of a low
/// nybble set, so a mask byte takes 4 reads a high nybble.
static WEIGHT_ROWS: std::sync::LazyLock<[[[f64; 16]; 4]; 16]> = std::sync::LazyLock::new(|| {
    let weight = |b: usize| {
        let rank = u8::try_from(b).map_or(0, regex_syntax::hir::literal::rank);
        f64::exp2((f64::from(rank) - 255.0) / 8.0)
    };
    let mut rows = [[[0.0; 16]; 4]; 16];
    for (high, row) in rows.iter_mut().enumerate() {
        for (quarter, sums) in row.iter_mut().enumerate() {
            for (set, sum) in sums.iter_mut().enumerate() {
                *sum = bits(u16::try_from(set).unwrap_or(0))
                    .map(|bit| weight((high << 4) | (quarter * 4 + bit)))
                    .sum();
            }
        }
    }
    rows
});

/// Patterns that share low nybbles, which Teddy puts in one bucket.
#[derive(Debug)]
struct Class {
    /// Caller indices, the one Teddy reads first leading.
    members: Vec<usize>,
    nybbles: Nybbles,
}

/// Classes placed in groups, one a bucket. Group `g` holds at most as many
/// classes as there are ids under `n` that are `g` mod the bucket count, the
/// ids its classes' leading patterns can take.
struct TeddyPlan {
    n: usize,
    mask: usize,
    buckets: usize,
    classes: Vec<Class>,
    /// The group of each class.
    group: Vec<usize>,
    /// The classes of each group, a bit a class: a plan has 64 at most.
    members: Vec<u64>,
    /// Each group's cost.
    cost: Vec<f64>,
    /// Bumped each time a group changes.
    version: Vec<u32>,
    /// The versions of a class's group and of group `b` when moving the
    /// class to `b` last found nothing, at `class * buckets + b`. A pair
    /// that still matches would find nothing again.
    tried: Vec<(u32, u32)>,
}

impl TeddyPlan {
    fn new(pats: &[&[u8]], mask: usize, buckets: usize, prefer: Prefer) -> Self {
        let mut classes: Vec<Class> = Vec::new();
        let mut keys: Vec<[u8; 4]> = Vec::new();
        for (i, p) in pats.iter().enumerate() {
            let key = low_nybbles(p, mask);
            if let Some(c) = keys.iter().position(|k| *k == key) {
                classes[c].members.push(i);
                classes[c].nybbles.add_pattern(p);
            } else {
                keys.push(key);
                classes.push(Class {
                    members: vec![i],
                    nybbles: Nybbles::of([*p], mask),
                });
            }
        }
        // By key, so the plan for a set doesn't hang on the caller's order.
        let mut by_key: Vec<([u8; 4], Class)> = keys.into_iter().zip(classes).collect();
        by_key.sort_unstable_by_key(|(key, _)| *key);
        let mut classes: Vec<Class> = by_key.into_iter().map(|(_, c)| c).collect();
        if prefer == Prefer::Longest {
            for c in &mut classes {
                let lead = (0..c.members.len())
                    .min_by_key(|&k| std::cmp::Reverse(pats[c.members[k]].len()))
                    .unwrap_or(0);
                let lead = c.members.remove(lead);
                c.members.insert(0, lead);
            }
        }
        let mut plan = Self {
            n: pats.len(),
            mask,
            buckets,
            group: Vec::new(),
            members: vec![0; buckets],
            cost: vec![0.0; buckets],
            version: vec![0; buckets],
            tried: vec![(u32::MAX, u32::MAX); classes.len() * buckets],
            classes,
        };
        plan.assign();
        plan
    }

    fn slots(&self, g: usize) -> usize {
        self.n / self.buckets + usize::from(g < self.n % self.buckets)
    }

    /// Group `g`'s nybbles less class `without` and with class `with`.
    fn nybbles(&self, g: usize, without: Option<usize>, with: Option<usize>) -> Nybbles {
        let mut n = Nybbles {
            mask: self.mask,
            ..Nybbles::default()
        };
        let mut set = self.members[g];
        if let Some(c) = without {
            set &= !(1 << c);
        }
        while set != 0 {
            n = n.union(self.classes[set.trailing_zeros() as usize].nybbles);
            set &= set - 1;
        }
        if let Some(c) = with {
            n = n.union(self.classes[c].nybbles);
        }
        n
    }

    /// Biggest class first into the group its cost rises least in, then up
    /// to two passes of moves and swaps that lower the total. Eight passes
    /// build a 64-word set at 1.8 times the cost, for scans no cheaper
    /// overall (`docs/performance.md`).
    fn assign(&mut self) {
        let mut by_size: Vec<usize> = (0..self.classes.len()).collect();
        by_size.sort_by_key(|&c| std::cmp::Reverse(self.classes[c].members.len()));
        self.group = vec![usize::MAX; self.classes.len()];
        for c in by_size {
            let rise = |g: usize| self.nybbles(g, None, Some(c)).cost() - self.cost[g];
            let Some(g) = (0..self.buckets)
                .filter(|&g| self.has_room(g))
                .min_by(|&a, &b| rise(a).total_cmp(&rise(b)))
            else {
                return;
            };
            self.place(c, g);
        }
        for _ in 0..2 {
            if !self.improve() {
                break;
            }
        }
    }

    fn has_room(&self, g: usize) -> bool {
        (self.members[g].count_ones() as usize) < self.slots(g)
    }

    /// Puts class `c` in group `g`, out of the one it was in.
    fn place(&mut self, c: usize, g: usize) {
        let old = self.group[c];
        self.group[c] = g;
        self.members[g] |= 1 << c;
        self.cost[g] = self.nybbles(g, None, None).cost();
        self.version[g] += 1;
        if old < self.buckets {
            self.members[old] &= !(1 << c);
            self.cost[old] = self.nybbles(old, None, None).cost();
            self.version[old] += 1;
        }
    }

    /// One pass of moves and swaps, true when one lowered the total.
    fn improve(&mut self) -> bool {
        let mut better = false;
        for c in 0..self.classes.len() {
            let a = self.group[c];
            let rest = self.nybbles(a, Some(c), None);
            let mut left = None;
            for b in (0..self.buckets).filter(|&b| b != a) {
                let stamp = (self.version[a], self.version[b]);
                if self.tried[c * self.buckets + b] == stamp {
                    continue;
                }
                self.tried[c * self.buckets + b] = stamp;
                let before = self.cost[a] + self.cost[b];
                if self.has_room(b) {
                    let left = *left.get_or_insert_with(|| rest.cost());
                    let after = left + self.nybbles(b, None, Some(c)).cost();
                    if after < before - 1e-12 {
                        self.place(c, b);
                        better = true;
                        break;
                    }
                }
                let mut others = self.members[b];
                let mut swap = None;
                while others != 0 {
                    let d = others.trailing_zeros() as usize;
                    others &= others - 1;
                    let after = rest.union(self.classes[d].nybbles).cost()
                        + self.nybbles(b, Some(d), Some(c)).cost();
                    if after < before - 1e-12 {
                        swap = Some(d);
                        break;
                    }
                }
                if let Some(d) = swap {
                    self.place(c, b);
                    self.place(d, a);
                    better = true;
                    break;
                }
            }
        }
        better
    }

    /// The engine order that puts each group in one bucket, `None` when a
    /// class's other patterns can't follow its leading one. Groups with
    /// more classes take the lower residues, which have as many ids or more.
    fn order(&self) -> Option<Vec<usize>> {
        if self.group.contains(&usize::MAX) {
            return None;
        }
        let mut groups: Vec<Vec<&Class>> = (0..self.buckets)
            .map(|g| {
                let mut mine: Vec<&Class> = (0..self.classes.len())
                    .filter(|&c| self.members[g] >> c & 1 == 1)
                    .map(|c| &self.classes[c])
                    .collect();
                mine.sort_by_key(|c| std::cmp::Reverse(c.members.len()));
                mine
            })
            .collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.len()));
        let mut order: Vec<Option<usize>> = vec![None; self.n];
        let mut followers: Vec<(usize, usize)> = Vec::new();
        for (residue, classes) in groups.into_iter().enumerate() {
            for (row, class) in classes.into_iter().enumerate() {
                let id = residue + row * self.buckets;
                *order.get_mut(id)? = Some(class.members[0]);
                followers.extend(class.members[1..].iter().map(|&i| (id, i)));
            }
        }
        followers.sort_unstable();
        let free: Vec<usize> = (0..self.n).filter(|&id| order[id].is_none()).collect();
        for (&id, (lead, i)) in free.iter().zip(followers) {
            if id < lead {
                return None;
            }
            order[id] = Some(i);
        }
        order.into_iter().collect()
    }
}

/// The scan a set takes, by the first rule that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rule {
    /// One literal of 1 byte or more, matched as written, on memmem.
    One,
    /// Rule 0: 2 to 64 literals of 2 bytes or more, matched as written, on
    /// Teddy as the regex crate searches them. aho-corasick picks Teddy only
    /// for 3 or more start bytes, and a byte scan otherwise.
    Whole,
    /// Literals matched as written that rule 0 doesn't take, on aho-corasick.
    Exact,
    /// Rule 1: one folded literal whose rarest byte ranks under 200 in both
    /// cases, on memchr for that byte.
    Rare,
    /// Rule 2: 1 to 8 folded literals of 3 bytes or more, on Teddy over the
    /// cases of their first 4 bytes, or 3 when 4 give more than 64. Folded,
    /// aho-corasick scans for single bytes.
    Window,
    /// Rule 3: folded literals rule 2 doesn't take, on aho-corasick's fold.
    Folded,
}

/// The rule for `literals`, matched without ASCII case when `fold` holds.
/// [`Rule::Whole`] and [`Rule::Window`] fall to [`Rule::Exact`] and
/// [`Rule::Folded`] where Teddy can't run, as on wasm32.
pub(super) fn rule<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Rule {
    if fold {
        if let [needle] = literals
            && rarest(needle.as_ref()).is_some()
        {
            Rule::Rare
        } else if window_width(literals).is_some() {
            Rule::Window
        } else {
            Rule::Folded
        }
    } else if let [one] = literals
        && !one.as_ref().is_empty()
    {
        Rule::One
    } else if (2..=TEDDY_PATTERNS).contains(&literals.len())
        && literals.iter().all(|l| l.as_ref().len() >= 2)
    {
        Rule::Whole
    } else {
        Rule::Exact
    }
}

/// `literals` less each that starts with an earlier one, ASCII case aside
/// when `fold`. Leftmost-first takes the earlier at any start both match, so
/// the later never matches.
pub(super) fn undominated<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Vec<&[u8]> {
    let mut kept: Vec<&[u8]> = Vec::with_capacity(literals.len());
    for l in literals {
        let l = l.as_ref();
        let dominated = kept.iter().any(|k| {
            l.get(..k.len()).is_some_and(|head| {
                if fold {
                    head.eq_ignore_ascii_case(k)
                } else {
                    head == *k
                }
            })
        });
        if !dominated {
            kept.push(l);
        }
    }
    kept
}

/// The position of `needle`'s rarest byte, counting the commoner of its two
/// cases. `None` when that byte ranks [`RARE_RANK`] or more.
fn rarest(needle: &[u8]) -> Option<usize> {
    let rank = |b: u8| -> u8 {
        let rank = regex_syntax::hir::literal::rank;
        rank(b.to_ascii_lowercase()).max(rank(b.to_ascii_uppercase()))
    };
    let at = (0..needle.len()).min_by_key(|&i| rank(needle[i]))?;
    (rank(needle[at]) < RARE_RANK).then_some(at)
}

impl Rare {
    /// Rule 1's scan for `needle`, `None` when it doesn't hold.
    fn new(needle: &[u8]) -> Option<Self> {
        let at = rarest(needle)?;
        Some(Self {
            needle: needle.into(),
            at,
            lower: needle[at].to_ascii_lowercase(),
            upper: needle[at].to_ascii_uppercase(),
        })
    }

    /// The first match lying wholly inside `hay[from..to]`, with `from <= to`.
    /// Candidates come in start order, so the first that compares is it.
    /// Out of line, so [`LiteralScan::find_in`] stays small enough to inline.
    #[inline(never)]
    fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let mut scan = from + self.at;
        while scan < to {
            let window = &hay[scan..to];
            let found = if self.lower == self.upper {
                memchr::memchr(self.lower, window)
            } else {
                memchr::memchr2(self.lower, self.upper, window)
            }?;
            let start = scan + found - self.at;
            let end = start + self.needle.len();
            if end <= to && hay[start..end].eq_ignore_ascii_case(&self.needle) {
                return Some(Match::must(0, start..end));
            }
            scan += found + 1;
        }
        None
    }
}

/// Rule 2's window width for `literals`, 4 else 3, `None` when it doesn't hold.
fn window_width<P: AsRef<[u8]>>(literals: &[P]) -> Option<usize> {
    if !(1..=8).contains(&literals.len()) || literals.iter().any(|l| l.as_ref().len() < 3) {
        return None;
    }
    let cases = |width: usize| -> usize {
        literals
            .iter()
            .map(|l| {
                let l = l.as_ref();
                let letters = l[..width.min(l.len())]
                    .iter()
                    .filter(|b| b.is_ascii_alphabetic())
                    .count();
                1_usize << letters
            })
            .sum()
    };
    [4, 3].into_iter().find(|&w| cases(w) <= TEDDY_PATTERNS)
}

/// One literal's search, out of line so [`LiteralScan::find_in`] stays small
/// enough to inline.
#[inline(never)]
fn one_find(
    finder: &memchr::memmem::Finder<'static>,
    hay: &[u8],
    from: usize,
    to: usize,
) -> Option<Match> {
    finder.find(&hay[from..to]).map(|at| {
        let start = from + at;
        Match::must(0, start..start + finder.needle().len())
    })
}

/// Rule 0's search, out of line so [`LiteralScan::find_in`] stays small
/// enough to inline.
#[inline(never)]
fn whole_find(teddy: &packed::Searcher, hay: &[u8], from: usize, to: usize) -> Option<Match> {
    teddy.find_in(
        hay,
        Span {
            start: from,
            end: to,
        },
    )
}

/// Every ASCII case of `bytes`.
fn cases_of(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(bytes.len())];
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            let upper: Vec<Vec<u8>> = out
                .iter()
                .map(|v| {
                    let mut v = v.clone();
                    v.push(b.to_ascii_uppercase());
                    v
                })
                .collect();
            for v in &mut out {
                v.push(b.to_ascii_lowercase());
            }
            out.extend(upper);
        } else {
            for v in &mut out {
                v.push(b);
            }
        }
    }
    out
}

impl Window {
    /// Rule 2's scan for `literals`, `None` when it doesn't hold or Teddy
    /// can't run.
    fn new<P: AsRef<[u8]>>(literals: &[P]) -> Option<Self> {
        let width = window_width(literals)?;
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut owner: Vec<usize> = Vec::new();
        for (i, l) in literals.iter().enumerate() {
            let l = l.as_ref();
            for case in cases_of(&l[..width.min(l.len())]) {
                if !patterns.contains(&case) {
                    patterns.push(case);
                    owner.push(i);
                }
            }
        }
        if let Some(order) = teddy_order(&patterns, Prefer::First) {
            reorder(&mut patterns, &order);
            reorder(&mut owner, &order);
        }
        let teddy = packed::Config::new()
            .match_kind(packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(&patterns)
            .build()?;
        Some(Self {
            teddy,
            owner: owner.into(),
            literals: literals.iter().map(|l| l.as_ref().into()).collect(),
            whole: literals.iter().all(|l| l.as_ref().len() <= width),
        })
    }

    /// The leftmost-first match lying wholly inside `hay[from..to]`, with
    /// `from <= to`. Every match starts with a window case and Teddy reports
    /// them by start, so the first hit a literal verifies is the leftmost.
    /// Out of line, so [`LiteralScan::find_in`] stays small enough to inline.
    #[inline(never)]
    fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        let mut at = from;
        loop {
            let hit = self.teddy.find_in(hay, Span { start: at, end: to })?;
            let start = hit.start();
            if self.whole {
                return Some(Match::must(
                    self.owner[hit.pattern().as_usize()],
                    hit.span(),
                ));
            }
            for (i, l) in self.literals.iter().enumerate() {
                let end = start + l.len();
                if end <= to && hay[start..end].eq_ignore_ascii_case(l) {
                    return Some(Match::must(i, start..end));
                }
            }
            at = start + 1;
        }
    }

    fn memory_usage(&self) -> usize {
        self.teddy.memory_usage()
            + size_of_val::<[usize]>(&self.owner)
            + self
                .literals
                .iter()
                .map(|l| l.len() + size_of::<Box<[u8]>>())
                .sum::<usize>()
    }
}

impl LiteralScan {
    /// The leftmost-first scan for `literals`, matched without ASCII case when
    /// `fold`. `None` when the automaton refuses them.
    pub(crate) fn new<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        match rule(literals, fold) {
            Rule::One => {
                if let [one] = literals {
                    let finder = memchr::memmem::Finder::new(one.as_ref()).into_owned();
                    return Some(Self::One(finder));
                }
            }
            Rule::Whole => {
                let mut builder = packed::Config::new()
                    .match_kind(packed::MatchKind::LeftmostFirst)
                    .builder();
                match teddy_order(literals, Prefer::First) {
                    Some(order) => builder.extend(order.iter().map(|&i| &literals[i])),
                    None => builder.extend(literals),
                };
                if let Some(teddy) = builder.build() {
                    return Some(Self::Whole(teddy));
                }
            }
            Rule::Rare => {
                if let [needle] = literals
                    && let Some(rare) = Rare::new(needle.as_ref())
                {
                    return Some(Self::Rare(Box::new(rare)));
                }
            }
            Rule::Window => {
                if let Some(window) = Window::new(literals) {
                    return Some(Self::Window(Box::new(window)));
                }
            }
            Rule::Exact | Rule::Folded => {}
        }
        if fold {
            return Self::with_kind(literals, fold, MatchKind::LeftmostFirst, None).ok();
        }
        // aho-corasick may pick packed Teddy as its prefilter.
        if let Some(order) = teddy_order(literals, Prefer::First) {
            let planned: Vec<&[u8]> = order.iter().map(|&i| literals[i].as_ref()).collect();
            return Self::with_kind(&planned, fold, MatchKind::LeftmostFirst, None).ok();
        }
        Self::with_kind(literals, fold, MatchKind::LeftmostFirst, None).ok()
    }

    /// The leftmost-first scan for `literals` at the start of a haystack
    /// alone, searched by [`Self::find_at_start`]. `None` when the automaton
    /// refuses them.
    pub(crate) fn anchored<P: AsRef<[u8]>>(literals: &[P], fold: bool) -> Option<Self> {
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .ascii_case_insensitive(fold)
            .start_kind(StartKind::Anchored)
            .build(literals)
            .ok()
            .map(Self::Automaton)
    }

    /// The literal `hay` starts with that the scan prefers, in one anchored
    /// walk. The scan is one [`Self::anchored`] built.
    pub(crate) fn find_at_start(&self, hay: &[u8]) -> Option<Match> {
        match self {
            Self::Automaton(ac) => ac.find(Input::new(hay).anchored(Anchored::Yes)),
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => {
                unreachable!("invariant: anchored builds an automaton alone")
            }
        }
    }

    /// The scan for `literals` under `kind`, on the automaton `automaton`
    /// names, or the one aho-corasick picks when it is `None`.
    ///
    /// # Errors
    ///
    /// The automaton refuses the literals.
    pub(crate) fn with_kind<P: AsRef<[u8]>>(
        literals: &[P],
        fold: bool,
        kind: MatchKind,
        automaton: Option<AhoCorasickKind>,
    ) -> Result<Self, BuildError> {
        let build = |folded: bool| {
            AhoCorasick::builder()
                .match_kind(kind)
                .kind(automaton)
                .ascii_case_insensitive(folded)
                .build(literals)
        };
        Ok(Self::Automaton(build(fold)?))
    }

    /// The first match lying wholly inside `hay[from..to]`, by the kind the
    /// scan was built with. `None` when `from > to`.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "left to the compiler it stays a call, 38 instructions a search on find-set-17"
    )]
    pub(crate) fn find_in(&self, hay: &[u8], from: usize, to: usize) -> Option<Match> {
        if from > to {
            return None;
        }
        match self {
            Self::One(finder) => one_find(finder, hay, from, to),
            Self::Whole(teddy) => whole_find(teddy, hay, from, to),
            Self::Rare(rare) => rare.find_in(hay, from, to),
            Self::Window(window) => window.find_in(hay, from, to),
            Self::Automaton(ac) => ac.find(Input::new(hay).span(from..to)),
        }
    }

    /// Every non-overlapping match in `hay` in order, as [`Self::find_in`]
    /// finds each.
    pub(crate) const fn find_iter<'m, 'h>(&'m self, hay: &'h [u8]) -> ScanIter<'m, 'h> {
        ScanIter {
            scan: self,
            hay,
            at: 0,
            last: None,
        }
    }

    /// Whether `hay` holds a match.
    pub(crate) fn is_match(&self, hay: &[u8]) -> bool {
        match self {
            Self::One(finder) => finder.find(hay).is_some(),
            Self::Whole(teddy) => teddy.find(hay).is_some(),
            Self::Rare(rare) => rare.find_in(hay, 0, hay.len()).is_some(),
            Self::Window(window) => window.find_in(hay, 0, hay.len()).is_some(),
            Self::Automaton(ac) => ac.is_match(hay),
        }
    }

    /// Every match in `hay`, overlapping ones included, by end. The scan has
    /// to be built with [`MatchKind::Standard`].
    pub(crate) fn find_overlapping_iter<'a, 'h>(
        &'a self,
        hay: &'h [u8],
    ) -> FindOverlappingIter<'a, 'h> {
        match self {
            Self::Automaton(ac) => ac.find_overlapping_iter(hay),
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => {
                unreachable!("invariant: with_kind builds an automaton alone")
            }
        }
    }

    /// The heap the scan holds, in bytes.
    pub(crate) fn memory_usage(&self) -> usize {
        match self {
            Self::One(finder) => finder.needle().len(),
            Self::Whole(teddy) => teddy.memory_usage(),
            Self::Rare(rare) => size_of::<Rare>() + rare.needle.len(),
            Self::Window(window) => window.memory_usage(),
            Self::Automaton(ac) => ac.memory_usage(),
        }
    }

    /// The automaton aho-corasick built, `None` for Teddy.
    #[cfg(test)]
    pub(crate) fn automaton_kind(&self) -> Option<AhoCorasickKind> {
        match self {
            Self::One(_) | Self::Whole(_) | Self::Rare(_) | Self::Window(_) => None,
            Self::Automaton(ac) => Some(ac.kind()),
        }
    }
}

/// Every non-overlapping match of a [`LiteralScan`], each search run from the
/// last match's end. An empty match where the last one ended doesn't count,
/// and the search runs again a byte on, as aho-corasick's own iterator does.
pub(crate) struct ScanIter<'m, 'h> {
    scan: &'m LiteralScan,
    hay: &'h [u8],
    at: usize,
    last: Option<usize>,
}

impl Iterator for ScanIter<'_, '_> {
    type Item = Match;

    #[inline]
    fn next(&mut self) -> Option<Match> {
        let len = self.hay.len();
        let mut m = self.scan.find_in(self.hay, self.at, len)?;
        if m.is_empty() && self.last == Some(m.end()) {
            self.at = m.end() + 1;
            m = self.scan.find_in(self.hay, self.at, len)?;
        }
        self.at = m.end();
        self.last = Some(m.end());
        Some(m)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::strmatch::{StrMatcher, StrMatcherSet};
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, words};

    /// `n` words of a real web firewall log, as the strmatch bench takes them.
    fn firewall_words(n: usize) -> Vec<String> {
        let log = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        let got = words(&log, n);
        assert_eq!(got.len(), n);
        got
    }

    /// The buckets packed Teddy built, read from its `Debug`, by engine id.
    /// `None` where it built no Teddy.
    fn teddy_buckets_of(searcher: &packed::Searcher, n: usize) -> Option<Vec<usize>> {
        let dbg = format!("{searcher:?}");
        let mut rest = dbg.as_str();
        while let Some(at) = rest.find("buckets: [[") {
            let tail = &rest[at + "buckets: [".len()..];
            let end = tail.find("]]").map_or(tail.len(), |e| e + 1);
            let body = &tail[..end];
            rest = &tail[end..];
            if body.contains("[(") {
                continue;
            }
            let mut out = vec![usize::MAX; n];
            for (b, bucket) in body.split("], [").enumerate() {
                for id in bucket.split("PatternID(").skip(1) {
                    let id: usize = id.split(')').next()?.parse().ok()?;
                    out[id] = b;
                }
            }
            return Some(out);
        }
        None
    }

    /// aho-corasick buckets patterns as [`bucket_ids`] predicts, in the
    /// caller's order and in the planned one, so a crate bump that changes
    /// its rule fails here and not only in a bench.
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn packed_teddy_buckets_as_the_plan_predicts() {
        for (n, prefer) in [
            (17, Prefer::First),
            (32, Prefer::First),
            (64, Prefer::First),
            (32, Prefer::Longest),
            (64, Prefer::Longest),
        ] {
            let words = firewall_words(n);
            let pats: Vec<&[u8]> = words.iter().map(String::as_bytes).collect();
            let mask = pats.iter().map(|p| p.len().min(4)).min().unwrap();
            let kind = match prefer {
                Prefer::First => packed::MatchKind::LeftmostFirst,
                Prefer::Longest => packed::MatchKind::LeftmostLongest,
            };
            let planned = teddy_order(&pats, prefer).expect("a plan");
            for order in [(0..n).collect::<Vec<usize>>(), planned] {
                let searcher = packed::Config::new()
                    .match_kind(kind)
                    .builder()
                    .extend(order.iter().map(|&i| pats[i]))
                    .build()
                    .unwrap();
                let built = teddy_buckets_of(&searcher, n).unwrap();
                let want = bucket_ids(&pats, &order, mask, teddy_buckets(n), prefer);
                assert_eq!(built, want, "{n} words, {prefer:?}");
            }
        }
    }

    /// Words from a small alphabet, so many start one another and many share
    /// low nybbles (`a` and `q`, `1` and `A`).
    fn word() -> impl Strategy<Value = String> {
        "[aqbr1A]{1,6}"
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// A literal set finds what the regex crate finds, matched as written
        /// and with ASCII case folded, whatever order its Teddy is fed in.
        #[test]
        fn planned_literal_sets_agree_with_the_regex_crate(
            words in prop::collection::vec(word(), 2..48),
            picks in prop::collection::vec((0..48usize, prop::sample::select(vec!["", " ", "q", "A1"])), 0..40),
            fold in any::<bool>(),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            let set = words.join("|");
            for pattern in [set.clone(), format!("({set})=1")] {
                let re = regex::bytes::RegexBuilder::new(&pattern)
                    .case_insensitive(fold)
                    .unicode(false)
                    .build()
                    .unwrap();
                let want: Vec<(usize, usize)> =
                    re.find_iter(&hay).map(|g| (g.start(), g.end())).collect();
                let m = StrMatcher::builder()
                    .ascii_case_insensitive(fold)
                    .build(&pattern)
                    .unwrap();
                let got: Vec<(usize, usize)> = m.find_iter(&hay).map(|g| (g.start, g.end)).collect();
                prop_assert_eq!(&got, &want, "{}", pattern);
            }
        }

        /// A merged set reports each match's own pattern, as an automaton
        /// built in the caller's order does.
        #[test]
        fn planned_merged_sets_keep_their_pattern_indices(
            words in prop::collection::vec(word(), 2..48),
            picks in prop::collection::vec((0..48usize, prop::sample::select(vec!["", " ", "q"])), 0..40),
        ) {
            let mut hay: Vec<u8> = Vec::new();
            for (i, filler) in picks {
                hay.extend_from_slice(words[i % words.len()].as_bytes());
                hay.extend_from_slice(filler.as_bytes());
            }
            let reference = AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&words)
                .unwrap();
            let want: Vec<(usize, usize, usize)> = reference
                .find_iter(&hay)
                .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
                .collect();
            let set = StrMatcherSet::new(&words).unwrap();
            let got: Vec<(usize, usize, usize)> =
                set.find_iter(&hay).map(|m| (m.start, m.end, m.pattern_idx)).collect();
            prop_assert_eq!(got, want);
        }
    }

    /// A set past Teddy's 64 patterns keeps the caller's order, and a merged
    /// set of it still reports each match's own pattern.
    #[test]
    fn sets_past_teddy_keep_their_order() {
        let words = firewall_words(80);
        assert_eq!(teddy_order(&words, Prefer::First), None);
        assert_eq!(teddy_order(&words, Prefer::Longest), None);
        let hay = file_bytes("logtriage", "samples/f5-asm/malicious/f5_asm_attacks.log");
        let reference = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&words)
            .unwrap();
        let want: Vec<(usize, usize, usize)> = reference
            .find_iter(&hay)
            .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
            .collect();
        let set = StrMatcherSet::new(&words).unwrap();
        let got: Vec<(usize, usize, usize)> = set
            .find_iter(&hay)
            .map(|m| (m.start, m.end, m.pattern_idx))
            .collect();
        assert_ne!(want, []);
        assert_eq!(got, want);
    }
}
