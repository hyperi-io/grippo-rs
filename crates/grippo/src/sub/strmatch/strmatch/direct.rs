// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/direct.rs
// Purpose:   A regex's lazy DFA pair searched directly, on a pooled cache
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A regex's forward and reverse lazy DFAs, built as `meta::Regex` builds its
//! own and searched on a cache from the kernel module's [`Pool`], for a regex meta
//! runs on its core engine.
//!
//! Around the lazy DFA's pass, `meta::Regex::search` spends about 110
//! instructions on a length and anchor test, its pool, the strategy call and
//! the hybrid wrapper. A grok parse that searches through [`Direct::find`]
//! spends about 90 in all. A miss runs the forward pass alone.
//!
//! [`Direct::meta`] builds the regex and keeps the patterns and settings the
//! pair is built from, so the two can't match differently. The pair costs
//! what meta's own costs beside it: a build of about 1.3 ms and 100 KB of NFA
//! for `%{SYSLOGLINE}`, and a DFA cache a pool slot. Build one only once a
//! caller needs it.

use super::dense::{self, Deferred};
use crate::sub::kernel::kernel::pool::Pool;
use regex_automata::nfa::thompson::{self, State, WhichCaptures};
use regex_automata::util::look::LookMatcher;
use regex_automata::util::prefilter::Prefilter;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input, MatchError, MatchKind, hybrid, meta};
use regex_syntax::hir::literal::{ExtractKind, Extractor, Seq};
use regex_syntax::hir::{Hir, HirKind, Look, Properties};
use std::borrow::Borrow;
use std::sync::Arc;

/// The most slots a `PikeVM` may hold for a list's combined regex, 16 bytes each: past it the
/// regex is searched on its pair alone.
const MOST_SLOTS: usize = 2 << 20;

/// How many of the smallest cache each half of a wide pair builds with it may fill.
const ROOM: usize = 2;

/// A regex's lazy DFA pair, with a cache a pool slot.
#[derive(Debug)]
pub struct Direct {
    pair: hybrid::regex::Regex,
    pool: Pool<hybrid::regex::Cache>,
    /// The shortest haystack meta searches, and how many bytes longer one
    /// may be: as regex-automata 0.4.19 src/meta/regex.rs `is_impossible`
    /// rules a haystack out by length before it takes a cache.
    min: usize,
    span: usize,
}

#[cfg(test)]
thread_local! {
    /// Every list built on this thread is wide.
    pub(crate) static WIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The patterns and settings a `meta::Regex` was built from, to build its
/// lazy DFA pair from.
#[derive(Debug, Clone)]
pub struct DirectPlan {
    regexes: Box<[Box<str>]>,
    syntax: syntax::Config,
    config: meta::Config,
    wide: bool,
}

/// The most slots a `PikeVM` on `regex` may hold, with all of its heap but the group names read as
/// NFA states.
fn most_slots(regex: &meta::Regex) -> usize {
    let groups = regex.group_info();
    let states = regex.memory_usage().saturating_sub(groups.memory_usage()) / size_of::<State>();
    states.saturating_mul(groups.slot_len())
}

impl Direct {
    /// `regexes` built as one `meta::Regex` with `syntax` and `config` on
    /// `floor`, the DFAs above it deferred, and the plan for
    /// its pair. No plan where meta's own search is the better call: meta is
    /// accelerated, matches other than leftmost-first, or runs with captures
    /// off, where its search finds nothing, and none on the NFA floor, which
    /// has no lazy DFA to read the strategy from. A [wide](DirectPlan::is_wide)
    /// regex has a plan whatever its floor and prefilter.
    ///
    /// # Errors
    ///
    /// The regex's build error.
    pub(crate) fn meta(
        regexes: &[&str],
        syntax: syntax::Config,
        config: meta::Config,
        floor: dense::Floor,
    ) -> Result<(Deferred, Option<DirectPlan>), Box<meta::BuildError>> {
        match syntax::parse_many_with(regexes, &syntax) {
            Ok(hirs) => Self::meta_parsed(regexes, &hirs, syntax, config, floor),
            // meta's own build names the pattern and the error.
            Err(_) => Err(meta::Builder::new()
                .configure(config)
                .syntax(syntax)
                .build_many(regexes)
                .err()
                .map_or_else(
                    || unreachable!("invariant: meta parses as parse_many_with"),
                    Box::new,
                )),
        }
    }

    /// [`Direct::meta`] for `regexes` already parsed with `syntax` as `hirs`,
    /// so the build parses them no more. The dense rebuild and the pair, both
    /// deferred, parse the text when they're built.
    ///
    /// # Errors
    ///
    /// The regex's build error.
    pub(crate) fn meta_parsed<H: Borrow<Hir>>(
        regexes: &[&str],
        hirs: &[H],
        syntax: syntax::Config,
        config: meta::Config,
        floor: dense::Floor,
    ) -> Result<(Deferred, Option<DirectPlan>), Box<meta::BuildError>> {
        assert_eq!(regexes.len(), hirs.len(), "one parsed pattern a regex");
        let states = hirs
            .iter()
            .map(|hir| dense::fewest_states(hir.borrow()))
            .fold(0, usize::saturating_add);
        let regex = dense::lazy_first(
            &config,
            floor,
            states,
            |config| {
                meta::Builder::new()
                    .configure(config)
                    .build_many_from_hir(hirs)
                    .map_err(Box::new)
            },
            || {
                let parsed: Arc<[Hir]> = hirs.iter().map(|hir| hir.borrow().clone()).collect();
                let nfa = Arc::clone(&parsed);
                (
                    move |config| {
                        meta::Builder::new()
                            .configure(config)
                            .build_many_from_hir(&parsed)
                            .map_err(Box::new)
                    },
                    move |compiler: &mut thompson::Compiler| {
                        compiler.build_many_from_hir(&nfa).ok()
                    },
                )
            },
            Deferred::new,
        )?;
        let wide = regexes.len() > 1 && most_slots(regex.lazy()) > MOST_SLOTS;
        #[cfg(test)]
        let wide = wide || regexes.len() > 1 && WIDE.get();
        let better = floor == dense::Floor::Lazy && !regex.lazy().is_accelerated();
        let plan = ((better || wide)
            && config.get_match_kind() == MatchKind::LeftmostFirst
            && !matches!(config.get_which_captures(), WhichCaptures::None)
            && config.get_hybrid())
        .then(|| DirectPlan {
            regexes: regexes.iter().map(|&r| r.into()).collect(),
            syntax,
            config,
            wide,
        });
        Ok((regex, plan))
    }

    /// The leftmost match in `h` as (pattern, start, end), the one
    /// `meta::Regex::search` finds.
    ///
    /// # Errors
    ///
    /// Where the text holds what a pass can't read, or its states outgrow the
    /// cache. The regex's own search has the answer.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] it stayed a call beside its caller's frame"
    )]
    pub fn find(&self, h: &[u8]) -> Result<Option<(usize, usize, usize)>, MatchError> {
        if h.len().wrapping_sub(self.min) > self.span {
            // Unmarked, this exit pushes the forward pass's calls out of line.
            std::hint::cold_path();
            return Ok(None);
        }
        #[cfg(test)]
        tests::PASSES.with(|n| n.set(n.get() + 1));
        // A guard: `Pool::with_inline` calls its closure from two places, and
        // LLVM keeps that closure out of line.
        let mut cache = self.pool.get(|| self.pair.create_cache());
        let (fwd, rev) = cache.as_parts_mut();
        let Some(end) = self.pair.forward().try_search_fwd(fwd, &Input::new(h))? else {
            return Ok(None);
        };
        let pid = end.pattern().as_usize();
        // The reverse half of regex-automata 0.4.19 src/hybrid/regex.rs:442-505
        // (MIT OR Apache-2.0).
        if end.offset() == 0 {
            return Ok(Some((pid, 0, 0)));
        }
        let back = Input::new(h).range(..end.offset()).anchored(Anchored::Yes);
        let start = self.pair.reverse().try_search_rev(rev, &back)?;
        let start = start.ok_or_else(|| MatchError::quit(0, end.offset()))?;
        Ok(Some((pid, start.offset(), end.offset())))
    }

    /// Whether `h` holds a match.
    ///
    /// # Errors
    ///
    /// As [`Self::find`].
    pub(crate) fn is_match(&self, h: &[u8]) -> Result<bool, MatchError> {
        if h.len().wrapping_sub(self.min) > self.span {
            return Ok(false);
        }
        let mut cache = self.pool.get(|| self.pair.create_cache());
        let (fwd, _) = cache.as_parts_mut();
        let input = Input::new(h).earliest(true);
        Ok(self.pair.forward().try_search_fwd(fwd, &input)?.is_some())
    }

    /// The first listed pattern that matches from the start of `h`.
    ///
    /// # Errors
    ///
    /// As [`Self::find`].
    pub(crate) fn at_start(&self, h: &[u8]) -> Result<Option<usize>, MatchError> {
        let mut cache = self.pool.get(|| self.pair.create_cache());
        let (fwd, _) = cache.as_parts_mut();
        let input = Input::new(h).anchored(Anchored::Yes);
        let end = self.pair.forward().try_search_fwd(fwd, &input)?;
        Ok(end.map(|end| end.pattern().as_usize()))
    }

    /// Empties the cache this thread's next search takes.
    pub(super) fn clear(&self) {
        let mut cache = self.pool.get(|| self.pair.create_cache());
        cache.reset(&self.pair);
    }

    /// The pair, to search on a cache the caller holds.
    pub(crate) const fn pair(&self) -> &hybrid::regex::Regex {
        &self.pair
    }
}

impl DirectPlan {
    /// Whether a `PikeVM` on the regex would hold more slots than a search may take.
    pub(crate) const fn is_wide(&self) -> bool {
        self.wide
    }

    /// The pair, built from the regex's own patterns and settings. `None`
    /// where meta may search literals alone or build a dense DFA, or a build
    /// step fails.
    #[must_use]
    pub fn build(&self) -> Option<Direct> {
        let hirs = syntax::parse_many_with(&self.regexes, &self.syntax).ok()?;
        Self::build_parsed(&hirs, &self.config, if self.wide { ROOM } else { 0 })
    }

    /// [`Self::build`] for `hirs` with `config`, each half's cache raised to
    /// `room` of the smallest it builds with.
    pub(super) fn build_parsed(hirs: &[Hir], config: &meta::Config, room: usize) -> Option<Direct> {
        // As regex-automata 0.4.19 src/meta/strategy.rs picks meta's prefilter.
        let anchored = hirs
            .iter()
            .all(|h| h.properties().look_set_prefix().contains(Look::Start));
        let pre = if anchored {
            None
        } else if let Some(pre) = config.get_prefilter() {
            Some(pre.clone())
        } else if config.get_auto_prefilter() {
            let prefixes = prefixes(hirs);
            if literals_alone(hirs, &prefixes) {
                return None;
            }
            prefixes
                .literals()
                .and_then(|lits| Prefilter::new(MatchKind::LeftmostFirst, lits))
        } else {
            None
        };
        // As src/meta/regex.rs `Config::to_thompson_config` builds meta's NFAs.
        let mut look = LookMatcher::new();
        look.set_line_terminator(config.get_line_terminator());
        let thompson = thompson::Config::new()
            .utf8(config.get_utf8_empty())
            .nfa_size_limit(config.get_nfa_size_limit())
            .shrink(false)
            .which_captures(config.get_which_captures())
            .look_matcher(look);
        let forward = thompson::Compiler::new()
            .configure(thompson.clone())
            .build_many_from_hir(hirs)
            .ok()?;
        // As src/meta/wrappers.rs `DFAEngine::new`: no limit tries a dense DFA.
        let dense = config.get_dfa()
            && config
                .get_dfa_state_limit()
                .is_none_or(|limit| forward.states().len() <= limit);
        if dense {
            return None;
        }
        let reverse = thompson::Compiler::new()
            .configure(thompson.which_captures(WhichCaptures::None).reverse(true))
            .build_many_from_hir(hirs)
            .ok()?;
        // As src/meta/wrappers.rs builds meta's pair.
        let dfa = hybrid::dfa::Config::new()
            .match_kind(MatchKind::LeftmostFirst)
            .prefilter(pre.clone())
            .starts_for_each_pattern(true)
            .byte_classes(config.get_byte_classes())
            .unicode_word_boundary(true)
            .specialize_start_states(pre.is_some())
            .cache_capacity(config.get_hybrid_cache_capacity())
            .skip_cache_capacity_check(false)
            .minimum_cache_clear_count(Some(3))
            .minimum_bytes_per_state(Some(10));
        let sized = |dfa: hybrid::dfa::Config, nfa: &thompson::NFA| {
            let least = dfa.get_minimum_cache_capacity(nfa).ok()?;
            let most = dfa.get_cache_capacity().max(room * least);
            Some(dfa.cache_capacity(most))
        };
        let fwd = hybrid::dfa::Builder::new()
            .configure(sized(dfa.clone(), &forward)?)
            .build_from_nfa(forward)
            .ok()?;
        let rev = hybrid::dfa::Builder::new()
            .configure(sized(
                dfa.match_kind(MatchKind::All)
                    .prefilter(None)
                    .specialize_start_states(false),
                &reverse,
            )?)
            .build_from_nfa(reverse)
            .ok()?;
        let props = Properties::union(hirs.iter().map(Hir::properties));
        let (min, max) = props.minimum_len().map_or((0, usize::MAX), |min| {
            let ends = props.look_set_prefix().contains(Look::Start)
                && props.look_set_suffix().contains(Look::End);
            let max = props.maximum_len().filter(|_| ends);
            (min, max.unwrap_or(usize::MAX))
        });
        Some(Direct {
            pair: hybrid::regex::Builder::new().build_from_dfas(fwd, rev),
            pool: Pool::new(),
            min,
            span: max - min,
        })
    }
}

/// The prefix literals meta's prefilter is built from, as regex-automata
/// 0.4.19 src/util/prefilter/mod.rs extracts them for leftmost-first.
fn prefixes(hirs: &[Hir]) -> Seq {
    let mut extractor = Extractor::new();
    extractor.kind(ExtractKind::Prefix);
    let mut seq = Seq::empty();
    for hir in hirs {
        seq.union(&mut extractor.extract(hir));
    }
    seq.optimize_for_prefix_by_preference();
    seq
}

/// Whether meta may search `hirs` with literal searches alone: one pattern
/// with no capture or look-around whose prefixes are exact, or that is an
/// alternation of literals.
fn literals_alone(hirs: &[Hir], prefixes: &Seq) -> bool {
    let [hir] = hirs else {
        return false;
    };
    let props = hir.properties();
    if props.explicit_captures_len() != 0 || !props.look_set().is_empty() {
        return false;
    }
    prefixes.is_exact()
        || matches!(hir.kind(), HirKind::Alternation(alts)
            if alts.iter().all(|a| matches!(a.kind(), HirKind::Literal(_))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::strmatch::shared_tests::corpus::{file_bytes, lines};

    fn built(
        regexes: &[&str],
        syntax: syntax::Config,
        config: meta::Config,
    ) -> (meta::Regex, Option<Direct>) {
        let (meta, plan) = Direct::meta(regexes, syntax, config, dense::Floor::Lazy).unwrap();
        (meta.lazy().clone(), plan.and_then(|p| p.build()))
    }

    fn direct(regexes: &[&str]) -> Option<Direct> {
        built(regexes, syntax::Config::new(), meta::Config::new()).1
    }

    /// The pair's answer on every haystack is meta's, or a give-up: the
    /// haystacks meta found a match in, and the give-ups.
    fn agrees(name: &str, meta: &meta::Regex, direct: &Direct, hays: &[Vec<u8>]) -> (usize, usize) {
        let (mut found, mut gave_up) = (0, 0);
        for h in hays {
            let want = meta
                .search(&Input::new(h))
                .map(|m| (m.pattern().as_usize(), m.start(), m.end()));
            match direct.find(h) {
                Ok(got) => assert_eq!(got, want, "{name} on {:?}", String::from_utf8_lossy(h)),
                Err(_) => gave_up += 1,
            }
            found += usize::from(want.is_some());
        }
        (found, gave_up)
    }

    /// Real sshd lines, each also with invalid UTF-8 at both ends, and an
    /// empty record.
    fn real_lines() -> Vec<Vec<u8>> {
        let bytes = file_bytes("own-syslog", "3164/sshd.log");
        let mut hays = vec![Vec::new()];
        for (_, line) in lines(&bytes).take(200) {
            hays.push(line.to_vec());
            hays.push([b"\xff".as_slice(), line, b"\xe2\x98"].concat());
        }
        hays
    }

    thread_local! {
        /// Searches [`Direct::find`] took a cache for.
        pub(super) static PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Meta's own search is kept for an accelerated regex, a literal search,
    /// an alternation of literals, a dense DFA or one with no state limit,
    /// and a regex meta builds with no lazy DFA or captures, or matches other
    /// than leftmost-first.
    #[test]
    fn build_gives_none_where_meta_searches_better() {
        for regexes in [
            &[r"\w+ ERROR \d+"][..],
            &["[abc]"],
            &["foo|bar|quux"],
            &["[0-9]+x"],
        ] {
            assert!(direct(regexes).is_none(), "{regexes:?}");
        }
        assert!(direct(SYSLOG).is_some());
        for config in [
            meta::Config::new().match_kind(MatchKind::All),
            meta::Config::new().hybrid(false),
            meta::Config::new().which_captures(WhichCaptures::None),
            meta::Config::new().dfa_state_limit(None),
        ] {
            let (_, pair) = built(SYSLOG, syntax::Config::new(), config.clone());
            assert!(pair.is_none(), "{config:?}");
        }
    }

    /// The NFA floor builds no lazy DFA and gives no plan, and finds what the
    /// lazy floor finds on real lines, before and after it buys its DFAs.
    #[test]
    fn the_nfa_floor_finds_what_the_lazy_floor_finds() {
        let on = |floor| {
            Direct::meta(SYSLOG, syntax::Config::new(), meta::Config::new(), floor).unwrap()
        };
        let (lazy, lazy_plan) = on(dense::Floor::Lazy);
        let (nfa, nfa_plan) = on(dense::Floor::Nfa);
        assert!(lazy_plan.is_some() && lazy.lazy().get_config().get_hybrid());
        assert!(nfa_plan.is_none() && !nfa.lazy().get_config().get_hybrid());
        let hays = real_lines();
        let find = |regex: &Deferred, hay: &[u8]| {
            regex
                .engine(hay.len())
                .search(&Input::new(hay))
                .map(|m| (m.pattern().as_usize(), m.start(), m.end()))
        };
        let want: Vec<_> = hays.iter().map(|h| find(&lazy, h)).collect();
        let mut passes = 0;
        while std::ptr::eq(nfa.engine(0), nfa.lazy()) {
            for (hay, want) in hays.iter().zip(&want) {
                assert_eq!(&find(&nfa, hay), want, "{:?}", String::from_utf8_lossy(hay));
            }
            passes += 1;
            assert!(passes < 50, "no rung bought in {passes} passes");
        }
        assert!(
            nfa.engine(0).get_config().get_hybrid(),
            "the rung has its lazy DFA"
        );
        for (hay, want) in hays.iter().zip(&want) {
            assert_eq!(&find(&nfa, hay), want, "{:?}", String::from_utf8_lossy(hay));
        }
    }

    /// A haystack shorter than the regex's shortest match, or longer than
    /// the longest of a regex anchored at both ends, is a miss with no pass,
    /// as meta's search rules it out before it takes a cache.
    #[test]
    fn find_skips_what_meta_rules_out_by_length() {
        let regexes = [r"^\S{1,12}$"];
        let props = syntax::parse(regexes[0]).unwrap().properties().clone();
        let (min, max) = (props.minimum_len().unwrap(), props.maximum_len().unwrap());
        let (meta, direct) = built(&regexes, syntax::Config::new(), meta::Config::new());
        let direct = direct.unwrap();
        let real: Vec<Vec<u8>> = real_lines()
            .into_iter()
            .filter(|l| l.is_ascii() && l.len() > max + 1)
            .collect();
        let mut found = 0;
        for (len, passes) in [(min - 1, 0), (min, 1), (max, 1), (max + 1, 0)] {
            let hays: Vec<Vec<u8>> = real.iter().map(|l| l[..len].to_vec()).collect();
            let before = PASSES.with(std::cell::Cell::get);
            found += agrees("length bounds", &meta, &direct, &hays).0;
            let ran = PASSES.with(std::cell::Cell::get) - before;
            assert_eq!(ran, passes * hays.len(), "{len} bytes, from {min} to {max}");
        }
        assert!(found > 0, "no real prefix matched");
    }

    /// The pair matches as its regex does under the settings that change a
    /// match: a NUL line terminator, empty matches that may split a UTF-8
    /// character, nullable patterns, implicit captures, invalid UTF-8 and
    /// empty records, on real sshd lines.
    #[test]
    fn find_is_metas_search_under_every_setting() {
        let real = real_lines();
        // Each word of a line its own NUL-terminated line, and a newline that
        // ends none.
        let nul: Vec<Vec<u8>> = real
            .iter()
            .map(|l| {
                [l.as_slice(), b"\nx"]
                    .concat()
                    .iter()
                    .map(|&b| if b == b' ' { 0 } else { b })
                    .collect()
            })
            .collect();
        let raw = syntax::Config::new().utf8(false);
        let cases: [(&str, &[&str], syntax::Config, meta::Config, &[Vec<u8>]); 6] = [
            (
                "nul line terminator",
                &[r"(?m)^\w+$", r"(?m)^\d+:\d+:\d+$"],
                syntax::Config::new(),
                meta::Config::new().line_terminator(0),
                &nul,
            ),
            (
                "empty splits",
                &[r"\w*", r"(?:\d+\.)*\pL*"],
                raw,
                meta::Config::new().utf8_empty(false),
                &real,
            ),
            (
                "raw bytes",
                &[r"(?-u:[\x80-\xff])+\w+", r"\pL+(?-u:[\x80-\xff])"],
                raw,
                meta::Config::new().utf8_empty(false),
                &real,
            ),
            (
                "nullable",
                &[r"\w*", r"(?:\d+\.)*\pL*"],
                syntax::Config::new(),
                meta::Config::new(),
                &real,
            ),
            (
                "default",
                SYSLOG,
                syntax::Config::new(),
                meta::Config::new(),
                &real,
            ),
            (
                "implicit captures",
                SYSLOG,
                syntax::Config::new(),
                meta::Config::new().which_captures(WhichCaptures::Implicit),
                &real,
            ),
        ];
        for (name, regexes, syntax, config, hays) in cases {
            let (meta, direct) = built(regexes, syntax, config);
            let direct = direct.unwrap_or_else(|| panic!("{name}: no pair"));
            let (found, gave_up) = agrees(name, &meta, &direct, hays);
            assert!(found > 0, "{name}: no line matched");
            assert_eq!(gave_up, 0, "{name}");
        }
        let (meta, direct) = built(
            &[r"(?m)^\w+$"],
            syntax::Config::new(),
            meta::Config::new().line_terminator(0),
        );
        assert_eq!(
            meta.search(&Input::new(b"foo bar\x00baz"))
                .map(|m| m.range()),
            Some(8..11)
        );
        assert_eq!(
            direct.unwrap().find(b"foo bar\x00baz"),
            Ok(Some((0, 8, 11)))
        );
    }

    /// A pair whose cache is too small for the search gives up, and never
    /// answers a miss meta would match.
    #[test]
    fn a_pair_out_of_cache_gives_up() {
        let bytes = file_bytes("own-httpd", "access.log");
        let hays: Vec<Vec<u8>> = bytes.chunks(16 << 10).take(4).map(<[u8]>::to_vec).collect();
        // No literal, so meta runs its lazy DFA, and a DFA state for each
        // set of digits in the last 16 characters.
        let regexes = [r"\S*\d\S{16}\s"];
        // The smallest cache, within 5%, the pair builds with.
        let (meta, direct) = std::iter::successors(Some(1024_usize), |c| Some(c + c / 20))
            .take(200)
            .map(|capacity| {
                let config = meta::Config::new().hybrid_cache_capacity(capacity);
                built(&regexes, syntax::Config::new(), config)
            })
            .find(|(_, direct)| direct.is_some())
            .unwrap();
        let (_, gave_up) = agrees("tiny cache", &meta, &direct.unwrap(), &hays);
        assert!(gave_up > 0, "the pair never ran out of cache");
    }

    /// Syslog's head, and a firewall line's, as one list: meta accelerates
    /// no list of patterns with no common prefix or suffix literal.
    const SYSLOG: &[&str] = &[
        r"(?P<g0>[A-Za-z]+)\s+(?P<g1>\d+)\s+(?P<g2>\d+[:.]\d+[:.]\d+)\s+(?P<g3>[\w.-]+)\s+(?P<g4>\w+)",
        r"(?P<g0>\w+)[%](?P<g1>[A-Z]+)[-]\d[-](?P<g2>\d+)[:]\s(?P<g3>\w+)",
    ];

    /// The pair finds meta's pattern, start and end on every line of
    /// syslog, firewall and access logs, for one pattern and a list, or gives
    /// up and meta has the answer.
    #[test]
    fn find_is_metas_search_on_log_lines() {
        let lists: [&[&str]; 2] = [
            SYSLOG,
            &[
                r"(?P<g0>\d+[.]\d+[.]\d+[.]\d+)\s\S+\s\S+\s[\[](?P<g1>[^\]]+)[\]]",
                r"[%](?P<g0>[A-Z]+)[-]\d[-](?P<g1>\d+)[:]\s(?P<g2>\w+)",
                r"(?P<g0>[a-z]+)[=](?P<g1>\S+)\s(?P<g2>[a-z]+)[=](?P<g3>\d+)",
            ],
        ];
        let files = [
            ("own-syslog", "3164/sshd.log"),
            ("logtriage", "samples/cisco-asa/benign/cisco_asa_normal.log"),
            ("logtriage", "samples/fortigate/benign/fortigate_normal.log"),
            ("own-httpd", "access.log"),
            ("own-nginx", "access.json"),
        ];
        let hays: Vec<Vec<u8>> = files
            .iter()
            .flat_map(|(source, path)| {
                let bytes = file_bytes(source, path);
                lines(&bytes).map(|(_, l)| l.to_vec()).collect::<Vec<_>>()
            })
            .collect();
        for regexes in lists {
            let (meta, direct) = built(regexes, syntax::Config::new(), meta::Config::new());
            let direct = direct.unwrap_or_else(|| panic!("{regexes:?} builds"));
            let (found, _) = agrees("log lines", &meta, &direct, &hays);
            assert!(
                found > 0 && found < hays.len(),
                "{regexes:?}: {found} of {}",
                hays.len()
            );
        }
    }
}
