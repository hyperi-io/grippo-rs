// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/ends.rs
// Purpose:   Every place a field's regex can end, read from its lazy DFA
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::util::pool::Pool;
use regex_automata::util::primitives::StateID;
use regex_automata::util::start;
use regex_automata::{Anchored, Input, MatchKind};

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

use super::budget::Budget;
use crate::sub::grok::field::{Edge, Edges, Field, every};

type CachePool = Pool<Cache, Box<dyn Fn() -> Cache + Send + Sync>>;

/// A field regex as a DFA that reports every end, not only the one the
/// regex prefers. The DFA can't make the field's [`crate::sub::grok::field::Edge`]
/// checks, so they are made on the start and on the ends it reports.
pub(super) struct Ends {
    edges: Edges,
    /// Fully built ahead, for a field regex small enough: a table lookup a
    /// byte, with no cache to borrow.
    table: Option<dense::DFA<Vec<u32>>>,
    dfa: DFA,
    pool: CachePool,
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

/// The ends of `field`, built once per process and shared by every pattern
/// that holds it. `None` when the DFA doesn't build.
pub(super) fn of(field: &'static Field) -> Option<&'static Ends> {
    static ENDS: LazyLock<Vec<OnceLock<Option<Ends>>>> =
        LazyLock::new(|| every().map(|_| OnceLock::new()).collect());
    let i = every().position(|f| std::ptr::eq(f, field))?;
    ENDS[i].get_or_init(|| Ends::new(field.regex)).as_ref()
}

impl Ends {
    fn new(regex: &str) -> Option<Self> {
        let edges = Edges::of(regex);
        let regex = &*Edge::relaxed(regex);
        let dfa = DFA::builder()
            .configure(
                DFA::config()
                    .match_kind(MatchKind::All)
                    .unicode_word_boundary(true),
            )
            .build(regex)
            .ok()?;
        let make = dfa.clone();
        let pool = Pool::new(
            Box::new(move || make.create_cache()) as Box<dyn Fn() -> Cache + Send + Sync>
        );
        let table = dense::DFA::builder()
            .configure(
                dense::Config::new()
                    .match_kind(MatchKind::All)
                    .start_kind(StartKind::Anchored)
                    .unicode_word_boundary(true)
                    .dfa_size_limit(Some(TABLE_LIMIT))
                    .determinize_size_limit(Some(TABLE_LIMIT)),
            )
            .build(regex)
            .ok();
        Some(Self {
            edges,
            table,
            dfa,
            pool,
            unique: Mutex::new(HashMap::new()),
            proof_work: AtomicUsize::new(0),
            proof_cap: FIELD_PROOF_WORK,
        })
    }

    /// Whether no input gives the field two ends where what follows can
    /// start: `ascii` and `other` are the bytes it can start with, `eoi` that
    /// it can match at the end of the input. When it holds, an end the field's
    /// scanner finds and what follows admits is the only one.
    ///
    /// The proof reads every state of the field's table. It runs on a grant
    /// of the least of what the plan and the field have left and
    /// [`MAX_PROOF_WORK`], spends each transition checked and edge walked
    /// from the grant, and gives up when the grant runs out. The plan and the
    /// field are charged what it spent, so a stream of distinct follow sets
    /// can't keep the field proving. Once it has kept [`MAX_PROOFS`] answers,
    /// or spent that budget, a follow set not kept answers no with no work,
    /// and the field walks its DFA per line.
    pub(super) fn unique(&self, ascii: u128, other: bool, eoi: bool, plan: &mut Budget) -> bool {
        let Some(table) = &self.table else {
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
    /// found, which stands in for the walk when [`Ends::unique`] holds for
    /// `viable` and the end is viable.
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
        if let Some(table) = &self.table {
            return only_in(table, h, at, budget, viable);
        }
        let mut cache = self.pool.get();
        let input = Input::new(h).range(at..).anchored(Anchored::Yes);
        let Ok(mut sid) = self.dfa.start_state_forward(&mut cache, &input) else {
            return End::Unsure;
        };
        let mut found = None;
        // A match state is reached one byte past the end it reports.
        for p in at..=h.len() {
            let Some(left) = budget.checked_sub(1) else {
                return End::Spent;
            };
            *budget = left;
            let next = if p == h.len() {
                self.dfa.next_eoi_state(&mut cache, sid)
            } else {
                self.dfa.next_state(&mut cache, sid, h[p])
            };
            let Ok(next) = next else { return End::Unsure };
            sid = next;
            if sid.is_quit() {
                return End::Unsure;
            }
            if sid.is_match() && viable(p) {
                if found.is_some() {
                    return End::Unsure;
                }
                found = Some(p);
            }
            if sid.is_dead() {
                break;
            }
        }
        found.map_or(End::Nowhere, End::At)
    }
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
        // Every byte is a transition checked.
        if !budget.spend(257) {
            return None;
        }
        let mut out = Vec::new();
        for b in 0..=u8::MAX {
            #[cfg(test)]
            counted(1);
            let t = table.next_state(q, b);
            if follows(b) && table.is_match_state(t) {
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

/// [`Ends::only`] on the ahead-built DFA.
fn only_in(
    table: &dense::DFA<Vec<u32>>,
    h: &[u8],
    at: usize,
    budget: &mut usize,
    viable: impl Fn(usize) -> bool,
) -> End {
    let input = Input::new(h).range(at..).anchored(Anchored::Yes);
    let Ok(mut sid) = table.start_state_forward(&input) else {
        return End::Unsure;
    };
    let mut found = None;
    // A match state is reached one byte past the end it reports.
    for p in at..=h.len() {
        let Some(left) = budget.checked_sub(1) else {
            return End::Spent;
        };
        *budget = left;
        sid = if p == h.len() {
            table.next_eoi_state(sid)
        } else {
            table.next_state(sid, h[p])
        };
        if table.is_quit_state(sid) {
            return End::Unsure;
        }
        if table.is_match_state(sid) && viable(p) {
            if found.is_some() {
                return End::Unsure;
            }
            found = Some(p);
        }
        if table.is_dead_state(sid) {
            break;
        }
    }
    found.map_or(End::Nowhere, End::At)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An integer ends once after the last digit when a space follows, and at
    /// every digit when a digit may.
    fn work() -> Budget {
        Budget::new(1 << 20)
    }

    /// The proofs a field keeps stay bounded however many follow sets ask,
    /// and a proof that outruns its budget answers no and keeps nothing.
    #[test]
    fn the_unique_end_proofs_are_bounded() {
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let ends = of(field).unwrap_or_else(|| panic!("no ends DFA"));
        let mut none = Budget::new(3);
        assert!(!ends.unique(1 << b'!', false, true, &mut none));
        assert_eq!(ends.proofs(), 0, "a refused proof isn't kept");
        assert_eq!(
            none.left(),
            3,
            "a proof that can't pay for a state spends none"
        );
        assert_eq!(ends.proof_work(), 0, "and the field is charged none");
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
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let ends = of(field).unwrap_or_else(|| panic!("no ends DFA"));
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

    /// The plan pays for the transitions checked and edges walked, not only
    /// for the states, and proofs started on many threads at once stay under
    /// the field's cap together.
    #[test]
    fn proofs_are_charged_by_their_work_on_every_thread() {
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let ends = of(field).unwrap_or_else(|| panic!("no ends DFA"));
        let mut plan = work();
        assert!(ends.unique(1 << b' ', false, true, &mut plan));
        let paid = work().left() - plan.left();
        assert!(paid >= 257, "a proof read a state and paid {paid}");
        assert_eq!(
            paid,
            ends.proof_work(),
            "the plan paid what the field spent"
        );
        // A field that has room for three proofs, and eight threads that
        // each start one on a follow set of its own at the same moment.
        let mut small = Ends::new(field.regex).unwrap_or_else(|| panic!("no ends DFA"));
        small.proof_cap = paid * 3;
        let cap = small.proof_cap;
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

    /// A proof started with less plan budget than it needs gives up inside
    /// that budget, and the plan has nothing left to hide an overspend.
    #[test]
    fn a_proof_started_with_little_plan_budget_left_stops_at_it() {
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let full = Ends::new(field.regex).unwrap_or_else(|| panic!("no ends DFA"));
        let mut plan = work();
        let (holds, needed) = counting(|| full.unique(1 << b' ', false, true, &mut plan));
        assert!(holds && needed > 0, "{needed} units for the whole proof");
        let paid = work().left() - plan.left();
        for short in [1, 257, paid / 2, paid - 1] {
            let ends = Ends::new(field.regex).unwrap_or_else(|| panic!("no ends DFA"));
            let mut plan = Budget::new(short);
            let (holds, done) = counting(|| ends.unique(1 << b' ', false, true, &mut plan));
            assert!(!holds, "a proof short of budget answers no ({short})");
            assert!(done <= short, "{done} units done on a plan of {short}");
            assert_eq!(ends.proofs(), 0, "and keeps nothing");
            assert_eq!(
                ends.proof_work(),
                short - plan.left(),
                "the plan and the field paid the same"
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]

        /// Whatever the plan and the field have left, the proofs' work
        /// counted at the transitions never passes either.
        #[test]
        fn proofs_never_do_more_work_than_the_plan_or_the_field_has(
            pick in 0_usize..10_000,
            follows in proptest::collection::vec(proptest::prelude::any::<(u64, bool, bool)>(), 1..6),
            plan in 0_usize..(1 << 19),
            cap in 0_usize..(1 << 19),
        ) {
            let fields: Vec<_> = every().collect();
            let field = fields[pick % fields.len()];
            let Some(mut ends) = Ends::new(field.regex) else { return Ok(()) };
            ends.proof_cap = cap;
            let mut left = Budget::new(plan);
            let ((), done) = counting(|| {
                for (mask, other, eoi) in follows {
                    let ascii = u128::from(mask) << 40 | u128::from(mask);
                    std::hint::black_box(ends.unique(ascii, other, eoi, &mut left));
                }
            });
            proptest::prop_assert!(done <= plan, "{} did {done} on a plan of {plan}", field.name);
            proptest::prop_assert!(done <= cap, "{} did {done} on a cap of {cap}", field.name);
            proptest::prop_assert_eq!(
                plan - left.left(),
                ends.proof_work(),
                "the plan and the field paid the same"
            );
        }
    }

    #[test]
    fn a_field_has_one_end_only_where_its_follow_leaves_one() {
        let field = crate::sub::grok::field::field("INT").unwrap_or_else(|| unreachable!());
        let ends = of(field).unwrap_or_else(|| panic!("no ends DFA"));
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

    /// Where a pair is unique, the walk finds the end the scanner found.
    #[test]
    fn a_unique_pair_walks_to_the_scanners_end() {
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
        let (mut unique, mut checked) = (0, 0);
        for field in every() {
            let Some(ends) = of(field) else { continue };
            let Ok(tokens) = proptest::string::string_regex(&Edge::relaxed(field.regex)) else {
                continue;
            };
            for &(ascii, eoi) in &follows {
                if !ends.unique(ascii, false, eoi, &mut work()) {
                    continue;
                }
                unique += 1;
                for _ in 0..8 {
                    let token = tokens.new_tree(&mut runner).unwrap().current();
                    for tail in ["", " x", "/y", ":z", "]", "9 "] {
                        let line = format!("{token}{tail}");
                        let h = line.as_bytes();
                        let Scan::Match(e) = (field.scan)(h, 0) else {
                            continue;
                        };
                        let viable = |p: usize| match h.get(p) {
                            None => eoi,
                            Some(&b) if b < 0x80 => ascii >> b & 1 == 1,
                            Some(_) => false,
                        };
                        if !viable(e) {
                            continue;
                        }
                        let (mut a, mut b) = (usize::MAX / 2, usize::MAX / 2);
                        assert_eq!(
                            ends.only(h, 0, &mut a, None, viable),
                            ends.only(h, 0, &mut b, Some(e), viable),
                            "{} on {line:?}",
                            field.name
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(
            unique > 10 && checked > 100,
            "{unique} pairs, {checked} lines"
        );
    }

    #[test]
    fn a_common_overlapping_field_walks_a_table_built_ahead() {
        let field =
            crate::sub::grok::field::field("TIMESTAMP_ISO8601").unwrap_or_else(|| unreachable!());
        let ends = of(field).unwrap_or_else(|| panic!("no ends DFA"));
        let built = dense::DFA::builder()
            .configure(
                dense::Config::new()
                    .match_kind(MatchKind::All)
                    .start_kind(StartKind::Anchored)
                    .unicode_word_boundary(true),
            )
            .build(&Edge::relaxed(field.regex))
            .map(|d| d.memory_usage());
        assert!(ends.table.is_some(), "no table: {built:?}");
    }
}
