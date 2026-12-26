// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/ends.rs
// Purpose:   Every place a field's regex can end, read from its lazy DFA
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::util::primitives::StateID;
use regex_automata::util::start;
use regex_automata::{Anchored, Input, MatchKind};

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use super::budget::Budget;
use crate::sub::grok::field::{Edge, Edges, Field, Scan, every, field as named};
use crate::sub::kernel::kernel::payback::{Payback, State, Terms};
use crate::sub::kernel::kernel::pool::Pool;

/// A field regex as a DFA that reports every end, not only the one the
/// regex prefers. The DFA can't make the field's [`crate::sub::grok::field::Edge`]
/// checks, so they are made on the start and on the ends it reports.
pub(super) struct Ends {
    regex: &'static str,
    edges: Edges,
    /// The ASCII a match can hold before its first `%`, which opens an IPv6
    /// zone that takes any character.
    pub(super) plain: u128,
    /// A branch of the regex that, where it matches, has one end and leaves no
    /// other branch able to match.
    sole: Option<&'static Field>,
    /// Built by the first walk that needs it.
    dfa: Payback<DFA>,
    pool: Pool<Cache>,
    /// Every state built ahead, for a field regex small enough: a table lookup
    /// a byte, with no cache to borrow. Bought once walks have repaid it.
    table: Payback<dense::DFA<Vec<u32>>>,
    /// [`Ends::unique`] answers, by the follow set it was asked for.
    unique: Mutex<HashMap<(u128, bool, bool), bool>>,
    /// The work every proof of [`Ends::unique`] has spent, in transition
    /// checks and edges walked.
    proof_work: AtomicUsize,
    /// The most the proofs of this field may spend together.
    proof_cap: usize,
}

/// The most memory a field's ahead-built DFA may take.
const TABLE_LIMIT: usize = 1 << 20;

/// What a table costs to build a byte of the field's regex, and saves a walk:
/// the 1,300 bytes of `IP` cost 17M.
const TABLE_COST_PER_BYTE: u64 = 14_000;
const TABLE_SAVING: u32 = 400;

/// The longest regex, and the most NFA states, of a field whose table is
/// built with the pattern: it costs less than the walks of a few thousand
/// lines.
const CHEAP_REGEX: usize = 256;
const CHEAP_STATES: usize = 150;

impl std::fmt::Debug for Ends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ends").finish_non_exhaustive()
    }
}

/// Where a field ends, given where the next step can start.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum End {
    /// Only here.
    At(usize),
    /// Nowhere the next step can start.
    Nowhere,
    /// At two or more such places, or the DFA gave up.
    Unsure,
    /// The budget ran out.
    Spent,
}

/// A field's `regex` as a DFA that builds its states as it reads.
fn lazy(regex: &str) -> Option<DFA> {
    let config = DFA::config()
        .match_kind(MatchKind::All)
        .unicode_word_boundary(true);
    let regex = Edge::relaxed(regex);
    DFA::builder().configure(config).build(&regex).ok()
}

/// Every state of `dfa` built ahead, or `None` past [`TABLE_LIMIT`].
fn table(dfa: &DFA) -> Option<dense::DFA<Vec<u32>>> {
    let config = dense::Config::new()
        .match_kind(MatchKind::All)
        .start_kind(StartKind::Anchored)
        .unicode_word_boundary(true)
        .dfa_size_limit(Some(TABLE_LIMIT))
        .determinize_size_limit(Some(TABLE_LIMIT));
    let mut builder = dense::DFA::builder();
    builder.configure(config).build_from_nfa(dfa.get_nfa()).ok()
}

/// The ends of `field`, one per process and shared by every pattern that
/// holds it. `None` for a field that isn't grippo's.
pub(super) fn of(field: &'static Field) -> Option<&'static Ends> {
    at(every().position(|f| std::ptr::eq(f, field))?)
}

/// [`of`] for the field at `index` of [`every`], which starts with `FIELDS`.
pub(super) fn at(index: usize) -> Option<&'static Ends> {
    static ENDS: LazyLock<Vec<(&'static Field, OnceLock<Ends>)>> =
        LazyLock::new(|| every().map(|f| (f, OnceLock::new())).collect());
    let (field, ends) = ENDS.get(index)?;
    Some(ends.get_or_init(|| Ends::new(field)))
}

impl Ends {
    fn new(field: &'static Field) -> Self {
        Self {
            regex: field.regex,
            edges: Edges::of(field.regex),
            plain: super::plan::plain_ascii(field),
            // An IPv4 address stops at a byte that isn't a digit, and no IPv6 one
            // starts with a number and a dot.
            sole: (field.name == "IP").then(|| named("IPV4")).flatten(),
            dfa: Payback::default(),
            pool: Pool::new(),
            table: Payback::default(),
            unique: Mutex::new(HashMap::new()),
            proof_work: AtomicUsize::new(0),
            proof_cap: FIELD_PROOF_WORK,
        }
    }

    /// The lazy DFA, built by the first line to ask. `None` while another line
    /// builds it, so none waits.
    fn dfa(&self) -> Option<&DFA> {
        let now = Terms { cost: 0, saving: 0 };
        match self.dfa.settle(now, 1, || 0, || lazy(self.regex)) {
            State::Built(dfa) => Some(dfa),
            State::Wait | State::Never => None,
        }
    }

    /// The end from `at` where the match has no other, whatever follows it, or
    /// nowhere if it isn't `viable`. `None` leaves the field to the other rules.
    #[inline]
    pub(super) fn sole(
        &self,
        h: &[u8],
        at: usize,
        budget: &mut usize,
        viable: impl Fn(usize) -> bool,
    ) -> Option<End> {
        let Scan::Match(end) = (self.sole?.scan)(h, at) else {
            return None;
        };
        let Some(left) = budget.checked_sub(end - at) else {
            return Some(End::Spent);
        };
        *budget = left;
        Some(if viable(end) {
            End::At(end)
        } else {
            End::Nowhere
        })
    }

    /// Count a walk without the table towards it, and build it once they have
    /// repaid it.
    fn count(&self) {
        let bytes = u64::try_from(self.regex.len()).unwrap_or(u64::MAX);
        let terms = Terms {
            cost: bytes.saturating_mul(TABLE_COST_PER_BYTE),
            saving: TABLE_SAVING,
        };
        let build = || table(self.dfa.get()?);
        let _ = self.table.settle(terms, 1, || 0, build);
    }

    /// Build the table now, for code generated ahead.
    pub(super) fn force_table(&self) {
        let dfa = || self.dfa.force(|| lazy(self.regex));
        let _ = self.table.force(|| table(dfa()?));
    }

    /// Build the table with the pattern where it is cheap.
    pub(super) fn force_if_cheap(&self) {
        if self.regex.len() <= CHEAP_REGEX
            && let Some(dfa) = self.dfa.force(|| lazy(self.regex))
            && dfa.get_nfa().states().len() <= CHEAP_STATES
        {
            self.force_table();
        }
    }

    /// Where a match from `at` can end and what follows can start, read from
    /// the characters alone: the one place, which is the field's end if it
    /// ends there, or nowhere. [`End::Unsure`] for two, or where a `%` or a
    /// character past ASCII leaves it open. `follow` is the ASCII what follows
    /// can start with, `eoi` that it matches at the end of the input, and `gap`
    /// counts the leading bytes of its input in [`Ends::plain`] and not in
    /// `follow`. What it reads comes off `budget`, and it reads no further.
    pub(super) fn lone_place(
        &self,
        h: &[u8],
        at: usize,
        (follow, eoi): (u128, bool),
        gap: impl Fn(&[u8]) -> usize,
        budget: &mut usize,
    ) -> End {
        let holds = |set: u128, b: u8| set >> b & 1 == 1;
        // Whether what follows can start at `p`, and `None` where it's open.
        let viable = |p: usize| match h.get(p) {
            None => Some(eoi),
            Some(&b) => (b < 0x80 && b != b'%').then(|| holds(follow, b)),
        };
        let paid = h.get(..at.saturating_add(*budget)).unwrap_or(h);
        let stop = |from: usize| {
            let p = from + gap(&paid[from..]);
            (p < paid.len() || paid.len() == h.len()).then_some(p)
        };
        let Some(end) = stop(at) else {
            return End::Spent;
        };
        let mut read = end;
        let place = match viable(end) {
            Some(false) => End::Nowhere,
            Some(true) if h.get(end).is_some_and(|&b| holds(self.plain, b)) => {
                let Some(past) = stop(end + 1) else {
                    return End::Spent;
                };
                read = past;
                if viable(read) == Some(false) {
                    End::At(end)
                } else {
                    End::Unsure
                }
            }
            Some(true) => End::At(end),
            None => End::Unsure,
        };
        *budget -= read - at;
        place
    }

    /// Whether [`Ends::unique`] has a table to read, for a test.
    #[cfg(test)]
    pub(super) fn bought(&self) -> bool {
        self.table.get().is_some()
    }

    /// Whether no input gives the field two ends where what follows can
    /// start: `ascii` and `other` are the bytes it can start with, `eoi` that
    /// it can match at the end of the input. When it holds, an end the field's
    /// scanner finds and what follows admits is the only one.
    ///
    /// The proof reads every state of the field's table, and is no until the
    /// table is bought. It runs on a grant of the least of what `plan` and the
    /// field have left and [`MAX_PROOF_WORK`], spends each transition checked
    /// and edge walked, and gives up when that runs out. Both are charged what
    /// it spent, so a stream of distinct follow sets can't keep the field
    /// proving. Once it has kept [`MAX_PROOFS`] answers, or spent that budget, a
    /// follow set not kept answers no with no work, and the field walks its DFA
    /// per line.
    pub(super) fn unique(&self, ascii: u128, other: bool, eoi: bool, plan: &mut Budget) -> bool {
        let Some(table) = self.table.get() else {
            return false;
        };
        let key = (ascii, other, eoi);
        let lock = || {
            self.unique
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        {
            let known = lock();
            if let Some(&holds) = known.get(&key) {
                return holds;
            }
            if known.len() >= MAX_PROOFS {
                return false;
            }
        }
        // Reserve the work before the proof runs, so proofs on other threads
        // can't each read the same remainder and overshoot the field's cap.
        let mut reserved = 0;
        let granted = self
            .proof_work
            .try_update(Ordering::AcqRel, Ordering::Acquire, |spent| {
                let left = self.proof_cap.checked_sub(spent)?;
                reserved = left.min(MAX_PROOF_WORK).min(plan.left());
                (reserved > 0).then_some(spent + reserved)
            });
        if granted.is_err() {
            return false;
        }
        let mut grant = plan.grant(reserved);
        let proof = one_end(table, ascii, other, eoi, MAX_PROOF_STATES, &mut grant);
        // Give back what the proof didn't use.
        self.proof_work.fetch_sub(grant.left(), Ordering::AcqRel);
        plan.refund(&grant);
        let Some((holds, _)) = proof else {
            return false;
        };
        let mut known = lock();
        if known.len() < MAX_PROOFS {
            known.insert(key, holds);
        }
        holds
    }

    /// The work the proofs have spent so far, for a test.
    #[cfg(test)]
    pub(super) fn proof_work(&self) -> usize {
        self.proof_work.load(Ordering::Relaxed)
    }

    /// How many answers [`Ends::unique`] keeps, for a test.
    #[cfg(test)]
    pub(super) fn proofs(&self) -> usize {
        self.unique
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// The one end from `at`, the field's start, where `viable` holds. Each
    /// byte read comes off `budget`. `known` is an end the field's scanner
    /// found, which stands in for the walk when it is viable. The caller gives
    /// it only where [`Ends::unique`] holds or it is the [`Ends::lone_place`].
    ///
    /// A check every match makes is exact here. A check only one branch
    /// makes, which sits where the field starts or ends, leaves the answer to
    /// the regex where it fails: another branch may still match.
    pub(super) fn only(
        &self,
        h: &[u8],
        at: usize,
        budget: &mut usize,
        known: Option<usize>,
        viable: impl Fn(usize) -> bool,
    ) -> End {
        let fails = |edges: &[crate::sub::grok::field::Edge], back: bool, p: usize| {
            edges
                .iter()
                .any(|e| e.looks_back() == back && !e.holds(h, p))
        };
        if fails(&self.edges.start, true, at) {
            return End::Nowhere;
        }
        if fails(&self.edges.inner, true, at) {
            return End::Unsure;
        }
        let viable = |p: usize| viable(p) && !fails(&self.edges.end, false, p);
        // The caller has the one end this field can have where `viable` holds.
        let end = match known {
            Some(e) if viable(e) => budget.checked_sub(e - at).map_or(End::Spent, |left| {
                *budget = left;
                End::At(e)
            }),
            _ => self.walk(h, at, budget, viable),
        };
        match end {
            End::At(p) if fails(&self.edges.inner, false, p) => End::Unsure,
            end => end,
        }
    }

    /// [`Ends::only`] without the checks.
    fn walk(&self, h: &[u8], at: usize, budget: &mut usize, viable: impl Fn(usize) -> bool) -> End {
        let Some(table) = self.table.get() else {
            return self.walk_lazily(h, at, budget, viable);
        };
        let input = Input::new(h).range(at..).anchored(Anchored::Yes);
        let Ok(mut sid) = table.start_state_forward(&input) else {
            return End::Unsure;
        };
        one_place(h, at, budget, viable, |byte| {
            let end = || table.next_eoi_state(sid);
            sid = byte.map_or_else(end, |b| table.next_state(sid, b));
            (!table.is_quit_state(sid))
                .then(|| (table.is_match_state(sid), table.is_dead_state(sid)))
        })
    }

    /// [`Ends::walk`] before the table is bought.
    #[cold]
    #[inline(never)]
    fn walk_lazily(
        &self,
        h: &[u8],
        at: usize,
        budget: &mut usize,
        viable: impl Fn(usize) -> bool,
    ) -> End {
        let Some(dfa) = self.dfa() else {
            return End::Unsure;
        };
        self.count();
        let mut cache = self.pool.get(|| dfa.create_cache());
        let input = Input::new(h).range(at..).anchored(Anchored::Yes);
        let Ok(mut sid) = dfa.start_state_forward(&mut cache, &input) else {
            return End::Unsure;
        };
        one_place(h, at, budget, viable, |byte| {
            let next = match byte {
                Some(b) => dfa.next_state(&mut cache, sid, b),
                None => dfa.next_eoi_state(&mut cache, sid),
            };
            sid = next.ok().filter(|sid| !sid.is_quit())?;
            Some((sid.is_match(), sid.is_dead()))
        })
    }
}

/// The one end from `at` that a DFA reports and `viable` holds for. `step`
/// takes the next byte, or none at the end of the input, and says whether the
/// state it leads to matches and whether it is dead, or nothing where the DFA
/// gives up.
#[inline]
fn one_place(
    h: &[u8],
    at: usize,
    budget: &mut usize,
    viable: impl Fn(usize) -> bool,
    mut step: impl FnMut(Option<u8>) -> Option<(bool, bool)>,
) -> End {
    let mut found = None;
    // A match state is reached one byte past the end it reports.
    for p in at..=h.len() {
        let Some(left) = budget.checked_sub(1) else {
            return End::Spent;
        };
        *budget = left;
        let Some((matches, dead)) = step(h.get(p).copied()) else {
            return End::Unsure;
        };
        if matches && viable(p) {
            if found.is_some() {
                return End::Unsure;
            }
            found = Some(p);
        }
        if dead {
            break;
        }
    }
    found.map_or(End::Nowhere, End::At)
}

#[cfg(test)]
thread_local! {
    /// The transitions checked and edges walked by proofs on this thread,
    /// counted where the work happens and apart from any [`Budget`].
    static DONE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn counted(n: usize) {
    DONE.with(|d| d.set(d.get() + n));
}

/// The most states one proof of [`Ends::unique`] reads.
const MAX_PROOF_STATES: usize = 4096;

/// The most transition checks and edges one proof may spend.
const MAX_PROOF_WORK: usize = 1 << 18;

/// The most work all the proofs of one field may spend.
const FIELD_PROOF_WORK: usize = 1 << 22;

/// The most proofs a field keeps.
const MAX_PROOFS: usize = 64;

/// Whether no input takes `table` past two ends where what follows can start,
/// and the states read to say so. `None` when it reads more than `limit`
/// states or spends more than `budget`, which each check and edge comes off.
///
/// A match state is reached one byte past the end it reports, so a viable
/// move is a byte what follows can start with that leads to a match state,
/// or the end of the input where it can match. Every state reachable from
/// the start states is read, and a quit state anywhere makes the answer no.
fn one_end(
    table: &dense::DFA<Vec<u32>>,
    ascii: u128,
    other: bool,
    eoi: bool,
    limit: usize,
    budget: &mut Budget,
) -> Option<(bool, usize)> {
    let starts = [None, Some(b'a'), Some(b' '), Some(b'\n'), Some(b'\r')].map(|look| {
        let config = start::Config::new()
            .anchored(Anchored::Yes)
            .look_behind(look);
        table.start_state(&config).ok()
    });
    let follows = |b: u8| if b < 0x80 { ascii >> b & 1 == 1 } else { other };
    // Bytes of a class move alike, so one stands for all, and the class is
    // followed if any of its bytes is.
    let mut classes: Vec<(u8, bool)> = Vec::new();
    for b in 0..=u8::MAX {
        let class = usize::from(table.byte_classes().get(b));
        if class == classes.len() {
            classes.push((b, false));
        }
        classes[class].1 |= follows(b);
    }
    let mut edges: HashMap<StateID, Vec<StateID>> = HashMap::new();
    let mut viable: Vec<(StateID, Option<StateID>)> = Vec::new();
    let mut seen: HashSet<StateID> = HashSet::new();
    let mut stack: Vec<StateID> = Vec::new();
    for start in starts {
        let Some(start) = start else {
            return Some((false, seen.len()));
        };
        if seen.insert(start) {
            stack.push(start);
        }
    }
    while let Some(q) = stack.pop() {
        if table.is_quit_state(q) {
            return Some((false, seen.len()));
        }
        // Every class is a transition checked, and the end of the input.
        if !budget.spend(classes.len() + 1) {
            return None;
        }
        let mut out = Vec::new();
        for &(b, followed) in &classes {
            #[cfg(test)]
            counted(1);
            let t = table.next_state(q, b);
            if followed && table.is_match_state(t) {
                viable.push((q, Some(t)));
            }
            out.push(t);
        }
        // Equal destinations are one edge.
        out.sort_unstable();
        out.dedup();
        for &t in &out {
            if seen.insert(t) {
                if seen.len() > limit {
                    return None;
                }
                stack.push(t);
            }
        }
        if eoi && table.is_match_state(table.next_eoi_state(q)) {
            viable.push((q, None));
        }
        edges.insert(q, out);
    }
    viable.sort_unstable();
    viable.dedup();
    // Everything a first viable move can lead on to.
    let mut after: HashSet<StateID> = HashSet::new();
    let mut stack: Vec<StateID> = viable.iter().filter_map(|&(_, t)| t).collect();
    while let Some(q) = stack.pop() {
        if after.insert(q) {
            let next = edges.get(&q).map_or(&[][..], Vec::as_slice);
            if !budget.spend(next.len().max(1)) {
                return None;
            }
            #[cfg(test)]
            counted(next.len().max(1));
            stack.extend(next.iter().copied());
        }
    }
    Some((viable.iter().all(|(q, _)| !after.contains(q)), seen.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// More than any proof needs.
    fn work() -> Budget {
        Budget::new(1 << 20)
    }

    /// The ends of `INT`, on a table, with `cap` units for its proofs.
    fn int(cap: usize) -> Ends {
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let mut ends = Ends::new(field);
        ends.proof_cap = cap;
        ends.force_table();
        ends
    }

    /// The proofs a field keeps stay bounded however many follow sets ask,
    /// and a proof that outruns the field's cap answers no and keeps nothing.
    #[test]
    fn the_unique_end_proofs_are_bounded() {
        let none = int(3);
        assert!(!none.unique(1 << b'!', false, true, &mut work()));
        assert_eq!(none.proofs(), 0, "a refused proof isn't kept");
        assert_eq!(none.proof_work(), 0, "and the field is charged none");
        let ends = int(FIELD_PROOF_WORK);
        for mask in 0..1000_u32 {
            let ascii = u128::from(mask) << 40 | 1 << b' ';
            std::hint::black_box(ends.unique(ascii, false, true, &mut work()));
        }
        assert!(ends.proofs() <= MAX_PROOFS, "{} proofs", ends.proofs());
    }

    /// Once a field has kept its proofs, new follow sets cost it nothing, and
    /// all its proofs together stay under the field's budget.
    #[test]
    fn a_field_with_its_proofs_kept_starts_no_more() {
        let ends = int(FIELD_PROOF_WORK);
        let ask = |from: u32, to: u32| {
            for mask in from..to {
                let ascii = u128::from(mask) << 40 | 1 << b' ';
                std::hint::black_box(ends.unique(ascii, false, true, &mut work()));
            }
        };
        ask(0, 1000);
        let spent = ends.proof_work();
        assert!(spent <= FIELD_PROOF_WORK, "{spent} units");
        ask(1000, 3000);
        assert_eq!(
            ends.proof_work(),
            spent,
            "no proof started after the cache filled"
        );
    }

    /// The field pays for the transitions checked and edges walked, not only
    /// for the states, and proofs started on many threads at once stay under
    /// the field's cap together.
    #[test]
    fn proofs_are_charged_by_their_work_on_every_thread() {
        let ends = int(FIELD_PROOF_WORK);
        let mut plan = work();
        assert!(ends.unique(1 << b' ', false, true, &mut plan));
        let paid = ends.proof_work();
        assert!(paid > 1, "a proof read a state and paid {paid}");
        assert_eq!(work().left() - plan.left(), paid, "the plan paid the same");
        // A field that has room for three proofs, and eight threads that
        // each start one on a follow set of its own at the same moment.
        let cap = paid * 3;
        let small = int(cap);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for t in 0..8_u32 {
                let (small, barrier) = (&small, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    let ascii = u128::from(t + 1) << 40 | 1 << b'!';
                    std::hint::black_box(small.unique(ascii, false, true, &mut work()));
                });
            }
        });
        assert!(
            small.proof_work() <= cap,
            "{} units spent, cap {cap}",
            small.proof_work()
        );
    }

    /// The proofs' work, counted where it happens.
    fn counting<T>(f: impl FnOnce() -> T) -> (T, usize) {
        DONE.with(|d| d.set(0));
        let out = f();
        (out, DONE.with(std::cell::Cell::get))
    }

    /// A proof started with less than it needs, by the field or by the plan,
    /// gives up inside what it has.
    #[test]
    fn a_proof_started_with_little_budget_left_stops_at_it() {
        let full = int(FIELD_PROOF_WORK);
        let (holds, needed) = counting(|| full.unique(1 << b' ', false, true, &mut work()));
        assert!(holds && needed > 0, "{needed} units for the whole proof");
        let paid = full.proof_work();
        for short in [1, paid / 2, paid - 1] {
            for (cap, plan) in [(short, 1 << 20), (FIELD_PROOF_WORK, short)] {
                let (ends, mut plan) = (int(cap), Budget::new(plan));
                let (holds, done) = counting(|| ends.unique(1 << b' ', false, true, &mut plan));
                assert!(!holds, "a proof short of budget answers no ({short})");
                assert!(done <= short, "{done} units done on {short}");
                assert_eq!(ends.proofs(), 0, "and keeps nothing");
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]

        /// Whatever the plan and the field have left, the proofs' work counted
        /// at the transitions never passes either.
        #[test]
        fn proofs_never_do_more_work_than_the_plan_or_the_field_has(
            pick in 0_usize..10_000,
            follows in proptest::collection::vec(proptest::prelude::any::<(u64, bool, bool)>(), 1..6),
            plan in 0_usize..(1 << 19),
            cap in 0_usize..(1 << 19),
        ) {
            let fields: Vec<_> = every().collect();
            let field = fields[pick % fields.len()];
            let mut ends = Ends::new(field);
            ends.proof_cap = cap;
            ends.force_table();
            let mut left = Budget::new(plan);
            let ((), done) = counting(|| {
                for (mask, other, eoi) in follows {
                    let ascii = u128::from(mask) << 40 | u128::from(mask);
                    std::hint::black_box(ends.unique(ascii, other, eoi, &mut left));
                }
            });
            proptest::prop_assert!(done <= cap, "{} did {done} on a cap of {cap}", field.name);
            proptest::prop_assert!(done <= ends.proof_work(), "{} paid for less", field.name);
            proptest::prop_assert_eq!(plan - left.left(), ends.proof_work(), "both paid the same");
        }
    }

    /// An integer ends once after the last digit when a space follows, and at
    /// every digit when a digit may.
    #[test]
    fn a_field_has_one_end_only_where_its_follow_leaves_one() {
        let ends = int(FIELD_PROOF_WORK);
        let digits = (b'0'..=b'9').fold(0_u128, |set, b| set | 1 << b);
        assert!(
            ends.unique(1 << b' ', false, true, &mut work()),
            "a space follows"
        );
        assert!(
            !ends.unique(digits, false, true, &mut work()),
            "a digit may follow"
        );
        assert!(!ends.unique(digits | 1 << b' ', false, false, &mut work()));
    }

    /// Every field has both DFAs, which end it in the same place, and where a
    /// pair is unique that is the end the scanner found.
    #[test]
    fn a_walk_ends_where_the_table_and_the_scanner_say() {
        use crate::sub::grok::field::Scan;
        use proptest::strategy::{Strategy, ValueTree};
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[29; 32]),
        );
        let digits = (b'0'..=b'9').fold(0_u128, |set, b| set | 1 << b);
        let follows = [
            (1_u128 << b' ', true),
            (1 << b'/' | 1 << b':', false),
            (1 << b']', false),
            (digits | 1 << b' ', true),
        ];
        let (mut unique, mut checked, mut placed) = (0, 0, 0);
        for field in every() {
            let ends = Ends::new(field);
            ends.force_table();
            assert!(ends.bought(), "{} has no table", field.name);
            let Ok(tokens) = proptest::string::string_regex(&Edge::relaxed(field.regex)) else {
                continue;
            };
            for &(ascii, eoi) in &follows {
                let lazy = Ends::new(field);
                let one = ends.unique(ascii, false, eoi, &mut work());
                unique += usize::from(one);
                for _ in 0..8 {
                    let token = tokens.new_tree(&mut runner).unwrap().current();
                    for tail in ["", " x", "/y", ":z", "]", "9 ", "\u{e9}"] {
                        let line = format!("{token}{tail}");
                        let h = line.as_bytes();
                        let viable = |p: usize| match h.get(p) {
                            None => eoi,
                            Some(&b) if b < 0x80 => ascii >> b & 1 == 1,
                            Some(_) => false,
                        };
                        let only = |ends: &Ends, known| {
                            let mut budget = usize::MAX / 2;
                            ends.only(h, 0, &mut budget, known, viable)
                        };
                        let end = only(&ends, None);
                        assert_eq!(only(&lazy, None), end, "{} on {line:?}", field.name);
                        let gap = |h: &[u8]| {
                            let held = |&&b: &&u8| b < 0x80 && (ends.plain & !ascii) >> b & 1 == 1;
                            h.iter().take_while(held).count()
                        };
                        let place = ends.lone_place(h, 0, (ascii, eoi), gap, &mut 1000);
                        if place != End::Unsure && end != End::Unsure {
                            let held = end == place || end == End::Nowhere;
                            assert!(held, "{} on {line:?}: {place:?}, {end:?}", field.name);
                            placed += 1;
                        }
                        if let Scan::Match(e) = (field.scan)(h, 0)
                            && (one || place == End::At(e))
                            && viable(e)
                        {
                            assert_eq!(only(&ends, Some(e)), end, "{} on {line:?}", field.name);
                            checked += 1;
                        }
                    }
                }
                assert!(
                    !lazy.bought(),
                    "{} compared a table with itself",
                    field.name
                );
            }
        }
        assert!(
            unique > 10 && checked > 100 && placed > 100,
            "{unique} pairs, {checked} lines, {placed} placed"
        );
    }

    /// At every place of real lines, a sole end is the only one the table finds
    /// with anything but a digit allowed to follow.
    #[test]
    fn a_sole_end_is_the_only_one_the_table_finds() {
        use crate::sub::grok::shared_tests::corpus::for_each_record_of;
        let all: Vec<Ends> = every()
            .map(Ends::new)
            .filter(|e| e.sole.is_some())
            .collect();
        all.iter().for_each(Ends::force_table);
        let mut found = 0;
        let mut check = |h: &[u8]| {
            // The table leaves out the address's own `(?![0-9])`.
            let closed = |p: usize| !h.get(p).is_some_and(u8::is_ascii_digit);
            let mut budget = usize::MAX;
            for at in 0..h.len() {
                for ends in &all {
                    if let Some(end) = ends.sole(h, at, &mut budget, closed) {
                        let walk = ends.walk(h, at, &mut budget, closed);
                        assert_eq!(walk, end, "{at} of {}", h.escape_ascii());
                        found += 1;
                    }
                }
            }
        };
        for line in [
            "1.2.3.4.5",
            "010.0.0.1:1",
            "1.2.3.4a::1",
            "1.2.3.4%eth0",
            "1::2.3.4.5",
        ] {
            check(line.as_bytes());
        }
        let mut read = HashMap::new();
        for_each_record_of(&["syslog", "access", "mixed", "text", "cef", "kv"], |r| {
            let n: &mut usize = read.entry(r.file.to_owned()).or_default();
            *n += 1;
            if *n <= 200 && r.bytes.len() <= 2000 {
                check(r.bytes);
            }
        });
        assert!(
            all.len() == 4 && found > 1000,
            "{found} ends of {}",
            all.len()
        );
    }

    /// A line that finds another thread building the lazy DFA leaves the field
    /// to the regex at once.
    #[test]
    fn no_line_waits_for_the_lazy_dfa() {
        let field = crate::sub::grok::field::field("IPV6").unwrap_or_else(|| unreachable!());
        let ends = &Ends::new(field);
        let walk = || ends.only(b"::1 x", 0, &mut 100, None, |p| p == 3);
        let (started, building) = std::sync::mpsc::channel();
        let (answered, answer) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            s.spawn(move || {
                let now = Terms { cost: 0, saving: 0 };
                let build = || {
                    started.send(()).unwrap();
                    // A line that waited answers only once this gives up.
                    let _ = answer.recv_timeout(std::time::Duration::from_secs(10));
                    lazy(ends.regex)
                };
                ends.dfa.settle(now, 1, || 0, build);
            });
            building.recv().unwrap();
            assert_eq!(walk(), End::Unsure);
            answered.send(()).unwrap();
        });
        assert_eq!(walk(), End::At(3));
    }

    /// A pattern builds a cheap field's table with it, and a dear one waits for
    /// lines.
    #[test]
    fn a_pattern_builds_a_cheap_table_alone() {
        for (pattern, name, built) in [("%{INT:n}7", "INT", true), (r"%{IP}:", "IP", false)] {
            let grok = crate::sub::grok::grok::Grok::builder("grok:table").pattern(pattern);
            grok.build().unwrap();
            let ends = named(name).and_then(of).unwrap();
            assert_eq!(ends.bought(), built, "{name}");
        }
    }

    /// The place rule reads no further than the budget covers.
    #[test]
    fn a_place_past_the_budget_is_never_read() {
        use super::super::spec;
        let field = crate::sub::grok::field::field("YEAR").unwrap_or_else(|| unreachable!());
        let ends = Ends::new(field);
        let line = [&b"1".repeat(100)[..], b"9", &b"1".repeat(100), b"-"].concat();
        let read = std::cell::Cell::new(0);
        let gap = |h: &[u8]| {
            let n = h.iter().take_while(|&&b| b == b'1').count();
            read.set(read.get() + n);
            n
        };
        let follow = (1 << b'9', false);
        for (budget, want, left) in [
            (0, End::Spent, 0),
            (50, End::Spent, 50),
            (100, End::Spent, 100),
            (150, End::Spent, 150),
            (202, End::At(100), 1),
        ] {
            read.set(0);
            let mut fuel = budget;
            let place = ends.lone_place(&line, 0, follow, gap, &mut fuel);
            assert_eq!((place, fuel), (want, left), "{budget}");
            assert!(read.get() <= budget, "{} read on {budget}", read.get());
        }
        // Generated code gives the line up as well.
        let index = crate::sub::grok::field::FIELDS
            .iter()
            .position(|f| f.name == "YEAR")
            .unwrap();
        let class = |ascii| spec::Class {
            ascii,
            other: false,
            line: false,
        };
        let digits = class((b'0'..=b'9').fold(0, |set, b| set | 1 << b));
        let (nine, mut fuel) = (class(1 << b'9'), 50);
        let end = spec::settle(
            index, &line, 0, digits, nine, false, false, false, &mut fuel,
        );
        assert_eq!((end, fuel), (None, 0));
    }

    /// A field walks its lazy DFA, and proves nothing, until walks have repaid
    /// its table.
    #[test]
    fn a_table_waits_for_the_walks_that_repay_it() {
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let ends = Ends::new(field);
        let walk = || ends.only(b"17 x", 0, &mut 100, None, |p| p == 2);
        assert!(!ends.unique(1 << b' ', false, true, &mut work()));
        let mut walks = 0;
        while !ends.bought() && walks < 100_000 {
            assert_eq!(walk(), End::At(2));
            walks += 1;
        }
        assert!(
            ends.bought() && (100..100_000).contains(&walks),
            "{walks} walks"
        );
        assert_eq!(walk(), End::At(2));
        assert!(ends.unique(1 << b' ', false, true, &mut work()));
    }
}
