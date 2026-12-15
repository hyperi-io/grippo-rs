// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/dense.rs
// Purpose:   A meta regex built without its dense DFA, the dense build bought once it pays
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A meta regex built without its dense DFA, and the regex with it bought
//! through [`Payback`] once the bytes searched would have repaid the build.
//!
//! meta builds a dense DFA up front for a small NFA, which is most of a
//! short-lived job's build. The lazy DFA answers the same searches a little
//! slower, so a matcher starts on it and rebuilds with the dense one when the
//! work pays for it. The lazy regex stays for every search holding it.

use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::Arc;

use regex_automata::meta;
use regex_automata::nfa::thompson::{self, NFA};

use crate::sub::kernel::kernel::payback::{Payback, State, Terms};

/// What the dense rebuild costs an NFA state, and the meta build around it:
/// the PCRE kv regex's 33 states cost 1,984,281.
const COST_PER_STATE: u64 = 55_000;
const COST_BASE: u64 = 100_000;

/// What the dense DFA saves a byte searched, fitted to the kv regex: 3,322
/// on a 355-byte line.
const SAVING: u32 = 9;

/// Bytes of NFA a state at most, past which counting stops.
const NFA_BYTES_A_STATE: usize = 256;

/// The dense build of a regex, bought once it pays.
pub(crate) struct Upgrade<R> {
    terms: Terms,
    build: Box<dyn Fn() -> Option<R> + Send + Sync + RefUnwindSafe + UnwindSafe>,
    built: Payback<R>,
}

impl<R> fmt::Debug for Upgrade<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upgrade")
            .field("terms", &self.terms)
            .field("settled", &self.built.settled())
            .finish_non_exhaustive()
    }
}

impl<R> Upgrade<R> {
    /// The dense regex once bought, counting `bytes` searched until then.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "one read of the state on every search"
    )]
    pub(crate) fn engine(&self, bytes: usize) -> Option<&R> {
        match self.built.state() {
            State::Built(dense) => Some(dense),
            State::Never => None,
            State::Wait => self.settle(bytes),
        }
    }

    #[cold]
    #[inline(never)]
    fn settle(&self, bytes: usize) -> Option<&R> {
        let done = u64::try_from(bytes).unwrap_or(u64::MAX);
        match self.built.settle(self.terms, done, || 0, || (self.build)()) {
            State::Built(r) => Some(r),
            State::Wait | State::Never => None,
        }
    }

    /// The dense regex if it is built.
    pub(crate) fn get(&self) -> Option<&R> {
        self.built.get()
    }

    /// Whether the purchase is decided against, which never changes once true.
    pub(crate) fn declined(&self) -> bool {
        matches!(self.built.state(), State::Never)
    }

    /// What the dense regex costs and saves.
    #[cfg(test)]
    pub(crate) const fn terms(&self) -> Terms {
        self.terms
    }

    /// The dense regex, built now if it isn't.
    #[cfg(test)]
    pub(crate) fn force(&self) -> Option<&R> {
        self.built.force(|| (self.build)())
    }
}

/// `build` with `config` less its dense DFA, wrapped by `wrap`, and the
/// upgrade to the build with it, which `own` makes from owned patterns. `nfa`
/// compiles the patterns as meta would, to count the NFA's states: past
/// `config`'s dense state limit meta builds no dense DFA, so `build` runs with
/// `config` as given, and `own` never runs.
///
/// # Errors
///
/// The first build's error. A dense build that fails, or holds no DFA, gives
/// no upgrade.
pub(crate) fn lazy_first<R, E, B>(
    config: &meta::Config,
    nfa: impl FnOnce(&mut thompson::Compiler) -> Option<NFA>,
    build: impl FnOnce(meta::Config) -> Result<meta::Regex, E>,
    own: impl FnOnce() -> B,
    wrap: impl Fn(meta::Regex) -> R + Clone + Send + Sync + RefUnwindSafe + UnwindSafe + 'static,
) -> Result<(R, Option<Box<Upgrade<R>>>), E>
where
    B: Fn(meta::Config) -> Result<meta::Regex, E>
        + Send
        + Sync
        + RefUnwindSafe
        + UnwindSafe
        + 'static,
{
    let Some(states) = small_nfa(config, nfa) else {
        return build(config.clone()).map(|r| (wrap(r), None));
    };
    let lazy = build(config.clone().dfa(false))?;
    let build = own();
    let heap = lazy.memory_usage();
    let states = u64::try_from(states).unwrap_or(u64::MAX);
    let terms = Terms {
        cost: states
            .saturating_mul(COST_PER_STATE)
            .saturating_add(COST_BASE),
        saving: SAVING,
    };
    let config = config.clone();
    let dense_wrap = wrap.clone();
    let upgrade = Upgrade {
        terms,
        build: Box::new(move || {
            let dense = build(config.clone()).ok()?;
            (dense.memory_usage() > heap).then(|| dense_wrap(dense))
        }),
        built: Payback::default(),
    };
    Ok((wrap(lazy), Some(Box::new(upgrade))))
}

/// The NFA's state count where `config` asks for a dense DFA and the NFA is
/// within its state limit.
fn small_nfa(
    config: &meta::Config,
    nfa: impl FnOnce(&mut thompson::Compiler) -> Option<NFA>,
) -> Option<usize> {
    if !config.get_dfa() {
        return None;
    }
    let limit = config.get_dfa_state_limit()?;
    let mut compiler = thompson::Compiler::new();
    compiler.configure(
        thompson::Config::new()
            .utf8(config.get_utf8_empty())
            .which_captures(config.get_which_captures())
            .nfa_size_limit(Some(limit.saturating_mul(NFA_BYTES_A_STATE))),
    );
    let states = nfa(&mut compiler)?.states().len();
    (states <= limit).then_some(states)
}

/// A meta regex and its dense upgrade, for a caller that searches meta
/// directly. A clone shares both.
#[derive(Debug, Clone)]
pub(crate) struct Deferred {
    lazy: meta::Regex,
    dense: Option<Arc<Upgrade<meta::Regex>>>,
}

impl Deferred {
    /// `lazy`, searching with `dense` once it is bought.
    pub(crate) fn new(lazy: meta::Regex, dense: Option<Box<Upgrade<meta::Regex>>>) -> Self {
        Self {
            lazy,
            dense: dense.map(Arc::from),
        }
    }

    /// The regex a search of `bytes` runs on: the dense one once bought.
    #[inline]
    pub(crate) fn engine(&self, bytes: usize) -> &meta::Regex {
        self.dense.as_ref().map_or(&self.lazy, |dense| {
            dense.engine(bytes).unwrap_or(&self.lazy)
        })
    }

    /// The regex built first, for what doesn't search: its groups and
    /// captures.
    pub(crate) const fn lazy(&self) -> &meta::Regex {
        &self.lazy
    }

    /// The heap both regexes hold.
    pub(crate) fn memory_usage(&self) -> usize {
        self.lazy.memory_usage()
            + self
                .dense
                .as_ref()
                .and_then(|dense| dense.get())
                .map_or(0, meta::Regex::memory_usage)
    }

    /// The dense upgrade, where there is one.
    #[cfg(test)]
    pub(crate) fn upgrade(&self) -> Option<&Upgrade<meta::Regex>> {
        self.dense.as_deref()
    }
}
