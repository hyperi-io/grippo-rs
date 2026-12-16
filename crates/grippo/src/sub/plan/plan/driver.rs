// Project:   grippo
// File:      crates/grippo/src/sub/plan/plan/driver.rs
// Purpose:   The chain driver: a source's compiled parse plan and its run
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A [`ParsePlan`] is compiled once per source from its [`ParseConfig`]. A
//! record enters at the first hop. Every parser that takes its input runs the
//! rest of the chain on what it produced: its body, one of its values, or
//! each of them. What a record parses to depends on that record and the plan
//! alone, never on the records before it.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use thiserror::Error;

use super::capture::{Budget, Capture, Captured, Glob, GotPool, Promote, Want};
use super::chain::ChainError;
use super::config::{FallbackConfig, FormatChoice, HopConfig, ParseConfig, Settings};
use super::trace::{Trace, TraceEvent, TraceFailure, TraceInput, TraceStep};
use crate::sub::core::path::canonical;
use crate::sub::framing::frame::{Frame, FrameError, FrameState, FramingConfigError, FramingPlan};
use crate::sub::kernel::kernel::pool::{Guard, Pool};
use crate::sub::parser::parse::{
    Counter, FieldSink, ParseError, Parsed, Parser, ParserCounts, Resolve, ResolveError, SinkMark,
    counter, detects, valid_parser_name,
};
use crate::sub::signature::signature::{SignatureError, SignatureScratch, SignatureSet};

/// The least the byte budget is, so a short record isn't cut for its size.
const BUDGET_FLOOR: usize = 64 * 1024;

/// What a branch may spend per level, in record lengths: a scan and a parse
/// of its body, a scan and a parse of its values, a copy of the values its
/// parser rewrote, and the keeping of two-byte values end to end.
const PASSES_PER_LEVEL: usize = 8;

/// Why a config did not compile into a plan.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PlanError {
    /// The chain string isn't a chain.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// A named parser could not be resolved.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    /// The candidates' signatures did not build into a set.
    #[error(transparent)]
    Signature(#[from] SignatureError),
    /// Settings keyed by a parser the chain never runs: no hop names it, and
    /// `auto` doesn't detect it.
    #[error("settings under {key:?} belong to no parser the chain runs")]
    StraySettings {
        /// The settings key.
        key: String,
    },
    /// A name in `candidates` whose parser `auto` can't detect, or settings
    /// that build a candidate `auto` detects into one it can't.
    #[error("candidate {name:?} can't be detected: it has no signature to scan for")]
    Undetectable {
        /// The name.
        name: String,
    },
    /// A `candidates` list in a chain with no `auto` or `auto*` hop.
    #[error("candidates are listed but no hop is auto or auto*")]
    StrayCandidates,
    /// A chain with no hop.
    #[error("the chain is empty: name a format, or write auto")]
    EmptyChain,
    /// A format list with no names.
    #[error("hop {hop}: the format list is empty")]
    EmptyList {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// `max_depth` or `max_invocations` set to 0.
    #[error("{key} must be at least 1")]
    ZeroLimit {
        /// The config key.
        key: &'static str,
    },
    /// `max_depth` over what a plan allocates a counter for, or
    /// `max_invocations` over the most a record is allowed.
    #[error("{key} is over {max}")]
    OverLimit {
        /// The config key.
        key: &'static str,
        /// The most it may be.
        max: usize,
    },
    /// A hop that reads the body the hop before hands on, after parsers that
    /// never hand one on.
    #[error("hop {hop} reads a body, and the hop before it never hands one on")]
    NoBody {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// A hop that reads a value the hop before wrote, after decoders, which
    /// write no field.
    #[error("hop {hop} reads a field, and the hop before it is a decoder that writes none")]
    NoFields {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// The first hop reads the record, so it takes no selector.
    #[error("the first hop reads the record: it takes neither field nor each")]
    FirstSelector,
    /// A hop with both selectors.
    #[error("hop {hop}: field and each are set together")]
    FieldAndEach {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// A hop with a list of fields and another selector.
    #[error("hop {hop}: a list of fields is set with field or each")]
    FieldsAndSelector {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// An `each` hop with a fallback, which only a hop that has to parse uses.
    #[error("hop {hop}: each leaves alone a value nothing takes, so it has no fallback")]
    EachFallback {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// A hop written after `auto*`, which already reads every level.
    #[error("hop {hop} follows auto*, which is the last hop of a chain")]
    AfterAutoStar {
        /// The hop, counted from 0.
        hop: usize,
    },
    /// The framing didn't build: a multi-line `start` regex that doesn't
    /// build, or a bound set to 0.
    #[error(transparent)]
    Framing(#[from] FramingConfigError),
    /// More hops than `max_depth` allows.
    #[error("the chain has {hops} hops but max_depth is {max}")]
    TooManyHops {
        /// Hops written.
        hops: usize,
        /// The depth bound.
        max: usize,
    },
}

/// How a record's parse ended. When branches end differently, the record
/// takes the later of these.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStatus {
    /// Everything the chain asked for was parsed.
    Parsed,
    /// A hop that had to parse its input didn't, and its fallback kept the
    /// record: left raw, or taken by the fallback parser.
    Fallback,
    /// `auto*` stopped at `max_depth` with a candidate's signature still firing.
    DepthLimit,
    /// A bound stopped the work: `max_invocations` or the byte budget. What
    /// was parsed before it is kept.
    Truncated,
    /// A hop that had to parse its input didn't, and its fallback rejects the
    /// record. Nothing is kept.
    Rejected,
}

impl ParseStatus {
    const fn rank(self) -> u8 {
        match self {
            Self::Parsed => 0,
            Self::Fallback => 1,
            Self::DepthLimit => 2,
            Self::Truncated => 3,
            Self::Rejected => 4,
        }
    }
}

/// The result of one record.
#[derive(Debug)]
#[non_exhaustive]
pub struct ParseOutcome {
    status: ParseStatus,
    layers: usize,
    rest: Option<Range<usize>>,
    error: Option<ParseError>,
    /// The parser that took the record's first hop, its index in the plan's
    /// names plus one, kept small because every record returns this.
    first: Option<NonZeroU32>,
    /// The plan that parsed the record, so [`ParseOutcome::instance`] reads
    /// `first` only against it.
    plan: u32,
    /// That parser's stock name.
    family: Option<&'static &'static str>,
}

impl ParseOutcome {
    /// How the record's parse ended.
    #[must_use]
    #[inline]
    pub const fn status(&self) -> ParseStatus {
        self.status
    }

    /// The parser error behind the status, when there was one. Errors from
    /// a choice a later one made good, or on a value nothing had to parse,
    /// are in the [`Trace`] alone.
    #[must_use]
    #[inline]
    pub const fn error(&self) -> Option<&ParseError> {
        self.error.as_ref()
    }

    /// Parsers that took an input and kept their fields. 0 after a reject.
    #[must_use]
    #[inline]
    pub const fn layers(&self) -> usize {
        self.layers
    }

    /// The input left unparsed where the status was set, when it is a range
    /// of the record.
    #[must_use]
    #[inline]
    pub fn rest(&self) -> Option<Range<usize>> {
        self.rest.clone()
    }

    /// Whether no parser took the record and `fallback: raw` left it as written.
    #[must_use]
    pub fn missed(&self) -> bool {
        self.status == ParseStatus::Fallback && self.layers == 0
    }

    /// The format of the parser that took the record's first hop, by its
    /// stock name: `cef` for a CEF parser however it was configured. `None`
    /// when none did. A process that registers more than 64 distinct formats
    /// gets `other` for each past the 64th.
    #[must_use]
    pub const fn format(&self) -> Option<&'static str> {
        match self.family {
            Some(family) => Some(*family),
            None => None,
        }
    }

    /// The name that parser was configured under in `plan`: `arcsight` for a
    /// CEF parser configured under that name, else the same as
    /// [`Self::format`].
    ///
    /// `None` when `plan` isn't the plan that parsed the record, since the
    /// outcome holds an index into that plan's parsers alone.
    #[must_use]
    pub fn instance<'p>(&self, plan: &'p ParsePlan) -> Option<&'p str> {
        if plan.id != self.plan {
            return None;
        }
        plan.names.get(slot(self.first?)).map(String::as_str)
    }
}

#[derive(Debug, Clone)]
enum Selector {
    Body,
    Field(String),
    /// Every value written under a name one of these matches.
    Names(Vec<Glob>),
    Each,
}

#[derive(Debug, Clone)]
enum Choice {
    Named(Vec<usize>),
    Auto,
    AutoStar,
}

#[derive(Debug, Clone, Copy)]
enum Fallback {
    Raw,
    Reject,
    Parser(usize),
}

#[derive(Debug, Clone)]
struct Hop {
    selector: Selector,
    choice: Choice,
    prefix: Option<String>,
    fallback: Fallback,
    /// Added by the plan for the body the last parser hands on, not written
    /// in the chain: a miss leaves the body alone.
    implicit: bool,
}

/// Parsers chosen by signature: set index `i` is parser `ids[i]`.
#[derive(Debug, Clone)]
struct Candidates {
    ids: Vec<usize>,
    set: SignatureSet,
}

/// Counter handles, registered at compile so a record pays no label lookup.
#[derive(Debug, Clone)]
struct Counters {
    /// `[depth - 1][parser]`.
    layer: Vec<Vec<Counter>>,
    detected: Vec<Counter>,
    error: Vec<Counter>,
    fallback: Counter,
    truncated: Counter,
    detection_dropped: Counter,
}

/// The distinct plan names a process keeps a `plan` label for.
const MAX_PLAN_LABELS: usize = 64;

/// The label every plan past [`MAX_PLAN_LABELS`] counts under.
const OTHER_PLANS: &str = "other";

/// The plan names this process has labelled, first come first kept.
static PLAN_LABELS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// `name` as a label: itself while the process has fewer than `cap` names or
/// has seen it, and `other` after, so a plan name that comes from data can't
/// multiply the series without bound.
pub(super) fn admit(seen: &mut BTreeSet<String>, cap: usize, name: &str) -> String {
    if seen.contains(name) || (seen.len() < cap && seen.insert(name.to_owned())) {
        name.to_owned()
    } else {
        OTHER_PLANS.to_owned()
    }
}

impl Counters {
    /// Labelled by the plan's name and the name each parser was asked for, so
    /// plans and instances count apart. A plan name is kept as a label for
    /// the first [`MAX_PLAN_LABELS`] distinct names a process uses.
    fn new(plan: &str, names: &[String], max_depth: usize) -> Self {
        let label = admit(
            &mut PLAN_LABELS.lock().unwrap_or_else(PoisonError::into_inner),
            MAX_PLAN_LABELS,
            plan,
        );
        let plan = || ("plan", label.clone());
        let per = |name: &'static str| -> Vec<Counter> {
            names
                .iter()
                .map(|n| counter(name, &[plan(), ("format", n.clone())]))
                .collect()
        };
        let layer = (0..max_depth)
            .map(|depth| {
                names
                    .iter()
                    .map(|n| {
                        counter(
                            "grippo_parse_layer_total",
                            &[plan(), ("depth", depth.to_string()), ("format", n.clone())],
                        )
                    })
                    .collect()
            })
            .collect();
        Self {
            layer,
            detected: per("grippo_parse_detected_total"),
            error: per("grippo_parse_error_total"),
            fallback: counter("grippo_parse_fallback_total", &[plan()]),
            truncated: counter("grippo_parse_truncated_total", &[plan()]),
            detection_dropped: counter("grippo_parse_detection_dropped_total", &[plan()]),
        }
    }
}

/// Counts a [`Batch`] holds back from the shared counters, laid out as
/// [`Counters`] is.
#[derive(Debug)]
struct Counts {
    /// Each parser's own counts, by its place in the plan.
    parsers: Vec<ParserCounts>,
    layer: Vec<Vec<u64>>,
    detected: Vec<u64>,
    error: Vec<u64>,
    fallback: u64,
    truncated: u64,
    detection_dropped: u64,
}

/// One thing the driver counts.
#[derive(Debug, Clone, Copy)]
enum Count {
    /// A parser took a record or a value, at this depth from 1.
    Layer {
        depth: usize,
        id: usize,
    },
    Detected(usize),
    Error(usize),
    Fallback,
    Truncated,
    /// A body detection that ran out of its calls or bytes.
    DetectionDropped,
}

/// The buffers a plan's `auto` hops scan a record's signatures with.
///
/// [`ParsePlan::scratch`] makes one and [`ParsePlan::parse_with`] reuses it
/// record to record. Keep one per thread or task that parses with the plan.
/// [`ParsePlan::parse`] takes one from a pool the plan holds. It holds
/// nothing that changes how a record parses.
#[derive(Debug, Clone)]
pub struct ScanScratch {
    scratch: SignatureScratch,
    /// The scan of a body no hop names, over the marker candidates.
    body: SignatureScratch,
    ranked: Vec<(
        Reverse<crate::sub::signature::signature::Specificity>,
        Reverse<u8>,
        usize,
    )>,
    /// Buffers for the values a hop keeps for the next.
    got: GotPool,
}

/// The most entries a scan buffer that grows with the input keeps when it goes
/// back to the pool: about 48 KiB each.
pub(super) const RETAINED_ENTRIES: usize = 2048;

impl ScanScratch {
    /// Empty buffers, which the first scan sizes for its set.
    fn empty() -> Self {
        Self {
            scratch: SignatureScratch::default(),
            body: SignatureScratch::default(),
            ranked: Vec::new(),
            got: GotPool::default(),
        }
    }

    /// Give back what a long record grew beyond [`RETAINED_ENTRIES`].
    fn trim(&mut self) {
        self.scratch.trim(RETAINED_ENTRIES);
        self.body.trim(RETAINED_ENTRIES);
        self.ranked.clear();
        self.ranked.shrink_to(RETAINED_ENTRIES);
    }

    /// The entries the buffers have room for that grow with the input.
    #[cfg(test)]
    pub(super) const fn retained(&self) -> usize {
        self.scratch.hit_capacity() + self.body.hit_capacity() + self.ranked.capacity()
    }
}

/// A scan scratch on loan from the plan's pool. It is trimmed as it goes back,
/// when the parse unwinds as well.
struct Borrowed<'p>(Guard<'p, ScanScratch>);

impl std::ops::Deref for Borrowed<'_> {
    type Target = ScanScratch;

    fn deref(&self) -> &ScanScratch {
        &self.0
    }
}

impl std::ops::DerefMut for Borrowed<'_> {
    fn deref_mut(&mut self) -> &mut ScanScratch {
        &mut self.0
    }
}

impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        self.0.trim();
    }
}

/// The distinct formats [`family`] holds for the life of the process.
const MAX_FAMILIES: usize = 64;

/// The format part of a parser name, held for the life of the process, for
/// the first [`MAX_FAMILIES`] distinct formats. Every later one is `other`, so
/// a format name that comes from data can't grow the held set without bound.
fn family(name: &str) -> &'static &'static str {
    static HELD: Mutex<Vec<&'static &'static str>> = Mutex::new(Vec::new());
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    hold_family(&mut held, MAX_FAMILIES, name)
}

/// `name`'s format from `held`, added while `held` has fewer than `max`.
pub(super) fn hold_family(
    held: &mut Vec<&'static &'static str>,
    max: usize,
    name: &str,
) -> &'static &'static str {
    static OTHER: &str = OTHER_PLANS;
    let format = name.split_once(':').map_or(name, |(format, _)| format);
    if let Some(&known) = held.iter().find(|&&known| *known == format) {
        return known;
    }
    if held.len() >= max {
        return &OTHER;
    }
    let text: &'static str = Box::leak(format.into());
    let known: &'static &'static str = Box::leak(Box::new(text));
    held.push(known);
    known
}

/// The next [`ParsePlan::id`]: one a compile, for the life of the process.
static NEXT_PLAN: AtomicU32 = AtomicU32::new(0);

/// A plan index from its `ParseOutcome::first` form.
fn slot(first: NonZeroU32) -> usize {
    usize::try_from(first.get() - 1).unwrap_or(usize::MAX)
}

/// A source's parse config, compiled.
pub struct ParsePlan {
    /// Which compile made this plan, so a [`ParseOutcome`] can tell its plan.
    id: u32,
    parsers: Vec<Arc<dyn Parser>>,
    /// Per parser, the name the config gave it, such as `kv:fw`.
    names: Vec<String>,
    /// Per parser, its format: `kv` for `kv:fw`, `cef` for a CEF parser
    /// configured as `arcsight`.
    families: Vec<&'static &'static str>,
    /// Per parser, whether its signature rejects a span more cheaply than
    /// the parser does.
    gated: Vec<bool>,
    dotted: Vec<String>,
    hops: Vec<Hop>,
    detect: Candidates,
    /// The candidates that open with a marker of their own, which detect a
    /// body no hop names. A body that opens with none of them is ruled out
    /// before the scan that ranks them.
    bodies: Candidates,
    counters: Counters,
    max_depth: usize,
    max_invocations: usize,
    framing: FramingPlan,
    /// The scan buffers [`ParsePlan::parse`] borrows, one a thread that runs it.
    pool: Pool<ScanScratch>,
}

impl std::fmt::Debug for ParsePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsePlan")
            .field("parsers", &self.names)
            .field("hops", &self.hops)
            .finish_non_exhaustive()
    }
}

/// Builds the plan's parser table, one entry per distinct parser.
struct Builder<'r> {
    resolve: &'r dyn Resolve,
    plan_settings: &'r Settings,
    parsers: Vec<Arc<dyn Parser>>,
    names: Vec<String>,
    /// Per parser, the settings it was built with.
    built_with: Vec<Option<serde_json::Value>>,
    /// Plan-level settings keys some hop used.
    used: Vec<&'r str>,
}

impl<'r> Builder<'r> {
    /// The id of a parser named `name`, one built with settings first.
    fn find(&self, name: &str) -> Option<usize> {
        let named = |id: &usize| self.names[*id] == name;
        let ids = 0..self.names.len();
        ids.clone()
            .filter(named)
            .find(|&id| self.built_with[id].is_some())
            .or_else(|| ids.clone().find(named))
    }

    fn hands_on(&self, id: usize) -> bool {
        self.parsers[id].hands_on_body()
    }

    fn push(
        &mut self,
        name: &str,
        parser: Arc<dyn Parser>,
        settings: Option<&serde_json::Value>,
    ) -> usize {
        self.parsers.push(parser);
        self.names.push(name.to_owned());
        self.built_with.push(settings.cloned());
        self.parsers.len() - 1
    }

    /// The parser named `name` built with `settings`, built once. A hop's
    /// own settings replace the plan's for that hop, so one name can have
    /// two parsers.
    fn build(
        &mut self,
        name: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<usize, PlanError> {
        let same = (0..self.names.len())
            .find(|&id| self.names[id] == name && self.built_with[id].as_ref() == settings);
        if let Some(id) = same {
            return Ok(id);
        }
        let parser = self.resolve_valid(name, settings)?;
        Ok(self.push(name, parser, settings))
    }

    /// Resolve `name` with the hop's settings for it, else the plan's.
    fn named(&mut self, name: &str, hop: &HopConfig) -> Result<usize, PlanError> {
        let settings = hop.settings.get(name).or_else(|| self.plan(name));
        self.build(name, settings)
    }

    /// The plan's settings for `name`, marked used.
    fn plan(&mut self, name: &str) -> Option<&'r serde_json::Value> {
        let settings: &'r Settings = self.plan_settings;
        let (key, value) = settings.get_key_value(name)?;
        self.used.push(key);
        Some(value)
    }

    fn resolve_valid(
        &self,
        name: &str,
        settings: Option<&serde_json::Value>,
    ) -> Result<Arc<dyn Parser>, PlanError> {
        if !valid_parser_name(name) {
            return Err(ResolveError::bad_name(name).into());
        }
        Ok(self.resolve.resolve(name, settings)?)
    }

    /// The parsers `auto` detects, by id, in order: the config's list, else
    /// each detectable parser under the plan's settings or a hop's, then the
    /// registry's candidates. A configured parser comes first, so it wins a
    /// tie with a stock one, and a candidate already built under its name is
    /// that one.
    fn candidates(&mut self, list: Option<&[String]>) -> Result<Vec<usize>, PlanError> {
        let mut ids = Vec::new();
        if let Some(list) = list {
            for name in list {
                let first = self.configured(name)?;
                let found = if detects(self.parsers[first].as_ref()) {
                    Some(first)
                } else {
                    self.detectable_variant(name)
                };
                let Some(id) = found else {
                    return Err(PlanError::Undetectable { name: name.clone() });
                };
                if !self.listed(&ids, id) {
                    ids.push(id);
                }
            }
            return Ok(ids);
        }
        // A key that isn't detectable and no hop names stays unused, so
        // compile calls it stray.
        let settings: &'r Settings = self.plan_settings;
        for name in settings.keys() {
            let id = self.configured(name)?;
            if detects(self.parsers[id].as_ref()) && !self.listed(&ids, id) {
                ids.push(id);
            }
        }
        // A hop that only names a stock parser leaves the registry's order.
        for id in 0..self.parsers.len() {
            let configured = self.built_with[id].is_some();
            if configured && detects(self.parsers[id].as_ref()) && !self.listed(&ids, id) {
                ids.push(id);
            }
        }
        // A configured parser of the candidate's name stands in for it, and so
        // does the same object under any name. Any other candidate stays as
        // the resolver gave it.
        for p in self.resolve.candidates() {
            let name = p.name().to_owned();
            let kept = self
                .find(&name)
                .filter(|&id| self.built_with[id].is_some())
                .or_else(|| (0..self.parsers.len()).find(|&id| Arc::ptr_eq(&self.parsers[id], &p)));
            let id = if let Some(id) = kept {
                if detects(p.as_ref())
                    && !detects(self.parsers[id].as_ref())
                    && self.detectable_variant(&name).is_none()
                {
                    return Err(PlanError::Undetectable { name });
                }
                id
            } else if detects(p.as_ref()) {
                self.push(&name, p, None)
            } else {
                continue;
            };
            if detects(self.parsers[id].as_ref()) && !self.listed(&ids, id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    /// Whether `ids` holds `id`, or the same parser object under another name.
    fn listed(&self, ids: &[usize], id: usize) -> bool {
        ids.iter()
            .any(|&j| j == id || Arc::ptr_eq(&self.parsers[j], &self.parsers[id]))
    }

    /// The first parser configured as `name`, under the plan's settings or
    /// any hop's, that `auto` detects.
    fn detectable_variant(&self, name: &str) -> Option<usize> {
        (0..self.parsers.len()).find(|&id| {
            self.names[id] == name
                && self.built_with[id].is_some()
                && detects(self.parsers[id].as_ref())
        })
    }

    /// The parser named `name` with the plan's settings for it, or the one a
    /// hop built when the plan has none. A detectable one marks its settings
    /// used.
    fn configured(&mut self, name: &str) -> Result<usize, PlanError> {
        let settings: &'r Settings = self.plan_settings;
        let id = match (settings.get(name), self.find(name)) {
            (None, Some(id)) => id,
            (settings, _) => self.build(name, settings)?,
        };
        if detects(self.parsers[id].as_ref()) {
            self.plan(name);
        }
        Ok(id)
    }

    fn hop(
        &mut self,
        at: usize,
        hop: &HopConfig,
        plan_fallback: &FallbackConfig,
    ) -> Result<Hop, PlanError> {
        let one = |written: &str| canonical(&Glob::unescape(written)).into_owned();
        let glob = |written: &str| {
            if Glob::is_wild(written) {
                Glob::new(written)
            } else {
                Glob::literal(one(written))
            }
        };
        let selector = match (&hop.field, hop.each, hop.fields.is_empty()) {
            (Some(_), true, _) => return Err(PlanError::FieldAndEach { hop: at }),
            (Some(_), _, false) | (None, true, false) => {
                return Err(PlanError::FieldsAndSelector { hop: at });
            }
            (None, false, true) => Selector::Body,
            _ if at == 0 => return Err(PlanError::FirstSelector),
            (Some(written), false, true) if !Glob::is_wild(written) => {
                Selector::Field(one(written))
            }
            (Some(written), false, true) => Selector::Names(vec![glob(written)]),
            (None, false, false) => Selector::Names(hop.fields.iter().map(|f| glob(f)).collect()),
            (None, true, true) => Selector::Each,
        };
        let reads_many = matches!(selector, Selector::Each | Selector::Names(_));
        if reads_many && hop.fallback.is_some() {
            return Err(PlanError::EachFallback { hop: at });
        }
        let mut listed: Vec<&str> = Vec::new();
        let choice = match &hop.format {
            FormatChoice::Auto => Choice::Auto,
            FormatChoice::AutoStar => Choice::AutoStar,
            FormatChoice::Named(names) if names.is_empty() => {
                return Err(PlanError::EmptyList { hop: at });
            }
            FormatChoice::Named(names) => {
                listed.extend(names.iter().map(String::as_str));
                let ids: Result<Vec<usize>, PlanError> =
                    names.iter().map(|n| self.named(n, hop)).collect();
                Choice::Named(ids?)
            }
        };
        let fallback = match hop.fallback.as_ref().unwrap_or(plan_fallback) {
            FallbackConfig::Raw => Fallback::Raw,
            FallbackConfig::Reject => Fallback::Reject,
            FallbackConfig::Format(name) => {
                listed.push(name);
                Fallback::Parser(self.named(name, hop)?)
            }
        };
        if let Some(key) = hop.settings.keys().find(|k| !listed.contains(&k.as_str())) {
            return Err(PlanError::StraySettings { key: key.clone() });
        }
        Ok(Hop {
            selector,
            choice,
            prefix: hop.prefix.clone(),
            fallback,
            implicit: false,
        })
    }
}

/// The most `max_depth` a plan takes: a counter is made for each level of
/// each parser.
const MAX_DEPTH: usize = 64;

/// The most `max_invocations` a plan takes: 256 times the default, so a
/// config can't turn the call bound off.
const MAX_INVOCATIONS: usize = 65_536;

/// The parsers a hop may run: the ones it names or detects, and its fallback.
fn runs(hop: &Hop, detected: &[usize]) -> Vec<usize> {
    let mut ids = match &hop.choice {
        Choice::Named(ids) => ids.clone(),
        Choice::Auto | Choice::AutoStar => detected.to_vec(),
    };
    if let Fallback::Parser(id) = hop.fallback {
        ids.push(id);
    }
    ids
}

/// Refuse a chain whose hop reads what the hop before can't give it: a body
/// after parsers that hand none on, or a field after decoders, which write
/// none. A hop that detects its parser is held to the parsers it detects.
fn check_flow(
    hops: &[Hop],
    parsers: &[Arc<dyn Parser>],
    detected: &[usize],
) -> Result<(), PlanError> {
    for (at, pair) in hops.windows(2).enumerate() {
        let before = runs(&pair[0], detected);
        if before.is_empty() {
            continue;
        }
        let hop = at + 1;
        match pair[1].selector {
            Selector::Body => {
                let hands = before
                    .iter()
                    .any(|&id| parsers[id].hands_on_body() || parsers[id].decodes());
                if !hands {
                    return Err(PlanError::NoBody { hop });
                }
            }
            Selector::Field(_) | Selector::Names(_) | Selector::Each => {
                if before.iter().all(|&id| parsers[id].decodes()) {
                    return Err(PlanError::NoFields { hop });
                }
            }
        }
    }
    Ok(())
}

/// Where a hop's input came from, for the trace.
#[derive(Debug, Clone, Copy)]
enum Origin<'n> {
    Record,
    Body { parent: usize },
    Value { parent: usize, name: &'n str },
}

/// Whether the hop has to parse its input or may leave it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Required,
    Optional,
}

/// A scope from [`ParsePlan::batch`]: it parses with the plan and its own
/// [`ScanScratch`], and holds the counts until it ends.
#[derive(Debug)]
pub struct Batch<'p> {
    plan: &'p ParsePlan,
    counts: Counts,
    scratch: ScanScratch,
}

impl Batch<'_> {
    /// [`ParsePlan::parse_with`] on the batch's scratch, with the counts
    /// held by this batch.
    pub fn parse<'a>(&mut self, input: &'a [u8], out: &mut dyn FieldSink<'a>) -> ParseOutcome {
        let counts = Some(&mut self.counts);
        self.plan.run(input, &mut self.scratch, out, None, counts)
    }

    /// Add the counts held so far to the plan's counters, and start again
    /// from zero. Dropping the batch does the same.
    pub fn publish(&mut self) {
        let shared = &self.plan.counters;
        let add = |counter: &Counter, held: &mut u64| {
            if *held > 0 {
                counter.increment(std::mem::take(held));
            }
        };
        for (counters, held) in shared.layer.iter().zip(&mut self.counts.layer) {
            for (counter, held) in counters.iter().zip(held) {
                add(counter, held);
            }
        }
        for (counter, held) in shared.detected.iter().zip(&mut self.counts.detected) {
            add(counter, held);
        }
        for (counter, held) in shared.error.iter().zip(&mut self.counts.error) {
            add(counter, held);
        }
        add(&shared.fallback, &mut self.counts.fallback);
        add(&shared.truncated, &mut self.counts.truncated);
        add(
            &shared.detection_dropped,
            &mut self.counts.detection_dropped,
        );
        for own in &mut self.counts.parsers {
            own.publish();
        }
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        self.publish();
    }
}

/// One arrival at a hop.
#[derive(Debug, Clone, Copy)]
struct At<'n> {
    hop: usize,
    /// Parsers on this branch, this one included.
    depth: usize,
    origin: Origin<'n>,
    need: Need,
}

/// Whether a detection no hop asked for is running, and whether a bound ran
/// out under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Speculation {
    Off,
    Running,
    Spent,
}

/// One record's run.
struct Run<'r> {
    scan: &'r mut ScanScratch,
    trace: Option<&'r mut Trace>,
    budget: &'r Budget,
    /// Whether a promote is already copying what the hop below writes.
    promoting: bool,
    /// The record, to turn a slice of it into offsets.
    record: &'r [u8],
    /// The sink's position when the record started.
    mark: SinkMark,
    /// Parser calls left.
    calls: usize,
    status: ParseStatus,
    layers: usize,
    /// The parser that took the first hop, as `ParseOutcome::first` holds it.
    first: Option<NonZeroU32>,
    rest: Option<Range<usize>>,
    error: Option<ParseError>,
    /// Set by a reject or a spent bound: nothing more is scheduled.
    stop: bool,
    /// Whether the hop running detects a body no hop names, so a spent bound
    /// skips it and doesn't end the record.
    speculation: Speculation,
    /// Parser calls left to body detection, which `calls` holds while one runs.
    detection_calls: usize,
    /// Where counts go for the length of a batch. `None` adds at once.
    counts: Option<&'r mut Counts>,
}

impl Run<'_> {
    /// `input`'s range in the record, when it is a slice of it.
    fn span(&self, input: &[u8]) -> Option<Range<usize>> {
        self.record.subslice_range(input).map(Range::from)
    }

    /// Take `status` if it outranks the record's, with the failure behind it.
    fn raise(
        &mut self,
        status: ParseStatus,
        rest: Option<Range<usize>>,
        error: Option<ParseError>,
    ) {
        if status.rank() > self.status.rank() {
            self.status = status;
            self.rest = rest;
            self.error = error;
        }
    }

    fn step(&mut self, at: At<'_>, parser: Option<&str>, event: TraceEvent) -> usize {
        let Some(trace) = self.trace.as_deref_mut() else {
            return 0;
        };
        let (parent, input) = match at.origin {
            Origin::Record => (None, TraceInput::Record),
            Origin::Body { parent } => (Some(parent), TraceInput::Body),
            Origin::Value { parent, name } => (Some(parent), TraceInput::Field(name.to_owned())),
        };
        trace.steps.push(TraceStep {
            hop: at.hop,
            parent,
            input,
            parser: parser.map(str::to_owned),
            event,
            kept: matches!(event, TraceEvent::Parsed | TraceEvent::FallbackParsed),
        });
        trace.steps.len() - 1
    }

    /// A bound ran out on `input`: end the record there.
    fn truncate(&mut self, at: At<'_>, input: &[u8]) {
        if self.speculation != Speculation::Off {
            self.speculation = Speculation::Spent;
            return;
        }
        let rest = self.span(input);
        self.raise(ParseStatus::Truncated, rest, None);
        self.step(at, None, TraceEvent::Truncated);
        self.stop = true;
    }
}

/// What a parser handed on to the next hop.
enum Body<'i> {
    /// A span of its input.
    Span(&'i [u8]),
    /// Bytes it decoded.
    Owned(Vec<u8>),
}

impl Body<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Span(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

/// A parser that took its input.
struct Won<'i> {
    body: Option<Body<'i>>,
    got: Vec<Captured<'i>>,
    /// Its step in the trace.
    step: usize,
}

enum Attempt<'i> {
    Won(Won<'i>),
    NoMatch,
    Error(ParseError),
    /// A bound ran out. The run is stopped.
    Stopped,
}

enum Tried<'i> {
    Won(Won<'i>),
    /// Nothing took the input. The first error, when a parser returned one.
    Missed(Option<ParseError>),
    Stopped,
}

impl ParsePlan {
    /// Compile `config`, resolving every parser it names through `resolve`.
    ///
    /// # Errors
    ///
    /// [`PlanError`] for a chain that can't run as written, a parser that
    /// won't resolve, or settings no parser takes.
    pub fn compile(config: &ParseConfig, resolve: &dyn Resolve) -> Result<Self, PlanError> {
        let limits = [
            ("max_depth", config.max_depth),
            ("max_invocations", config.max_invocations),
        ];
        if let Some(&(key, _)) = limits.iter().find(|(_, value)| *value == 0) {
            return Err(PlanError::ZeroLimit { key });
        }
        if config.max_depth > MAX_DEPTH {
            return Err(PlanError::OverLimit {
                key: "max_depth",
                max: MAX_DEPTH,
            });
        }
        if config.max_invocations > MAX_INVOCATIONS {
            return Err(PlanError::OverLimit {
                key: "max_invocations",
                max: MAX_INVOCATIONS,
            });
        }
        let framing = FramingPlan::new(config.framing.clone())?
            .with_max_records(config.framing_max_records)
            .with_max_groups(config.framing_max_groups);
        let written: &[HopConfig] = &config.chain;
        if written.is_empty() {
            return Err(PlanError::EmptyChain);
        }
        if written.len() > config.max_depth {
            return Err(PlanError::TooManyHops {
                hops: written.len(),
                max: config.max_depth,
            });
        }
        let mut b = Builder {
            resolve,
            plan_settings: &config.settings,
            parsers: Vec::new(),
            names: Vec::new(),
            built_with: Vec::new(),
            used: Vec::new(),
        };
        let mut hops: Vec<Hop> = Vec::with_capacity(written.len());
        for (at, hop) in written.iter().enumerate() {
            if matches!(hops.last().map(|h| &h.choice), Some(Choice::AutoStar)) {
                return Err(PlanError::AfterAutoStar { hop: at });
            }
            hops.push(b.hop(at, hop, &config.fallback)?);
        }
        // The body the last parser or its fallback hands on is detected, one
        // level, unless the chain has no room for another. After `auto` any
        // candidate may be the parser that took the record.
        let room = config.detect_bodies && hops.len() < config.max_depth;
        let named_body = hops.last().is_some_and(|h| {
            let fallback = matches!(h.fallback, Fallback::Parser(id) if b.hands_on(id));
            match &h.choice {
                Choice::Named(ids) => fallback || ids.iter().any(|&id| b.hands_on(id)),
                Choice::Auto => fallback,
                Choice::AutoStar => false,
            }
        });
        let auto = hops
            .iter()
            .any(|h| matches!(h.choice, Choice::Auto | Choice::AutoStar));
        let detect_ids = if auto || (room && named_body) {
            b.candidates(config.candidates.as_deref())?
        } else if config.candidates.is_some() {
            return Err(PlanError::StrayCandidates);
        } else {
            Vec::new()
        };
        let auto_body = matches!(hops.last().map(|h| &h.choice), Some(Choice::Auto))
            && detect_ids.iter().any(|&id| b.hands_on(id));
        if room && (named_body || auto_body) {
            hops.push(Hop {
                selector: Selector::Body,
                choice: Choice::Auto,
                prefix: None,
                fallback: Fallback::Raw,
                implicit: true,
            });
        }
        if let Some(key) = config
            .settings
            .keys()
            .find(|k| !b.used.contains(&k.as_str()))
        {
            return Err(PlanError::StraySettings { key: key.clone() });
        }
        let Builder { parsers, names, .. } = b;
        check_flow(&hops, &parsers, &detect_ids)?;
        let set = SignatureSet::new(detect_ids.iter().map(|&id| parsers[id].signature()))?;
        let body_ids: Vec<usize> = detect_ids
            .iter()
            .copied()
            .filter(|&id| parsers[id].body_signature().is_anchored())
            .collect();
        let bodies = Candidates {
            set: SignatureSet::new(body_ids.iter().map(|&id| parsers[id].body_signature()))?,
            ids: body_ids,
        };
        let dotted = names.iter().map(|n| format!("{n}.")).collect();
        let counters = Counters::new(
            config.name.as_deref().unwrap_or("default"),
            &names,
            config.max_depth,
        );
        let gated = parsers.iter().map(|p| gate_pays(p.as_ref())).collect();
        let families = parsers.iter().map(|p| family(p.name())).collect();
        Ok(Self {
            id: NEXT_PLAN.fetch_add(1, Ordering::Relaxed),
            parsers,
            names,
            families,
            gated,
            dotted,
            hops,
            detect: Candidates {
                ids: detect_ids,
                set,
            },
            bodies,
            counters,
            max_depth: config.max_depth,
            max_invocations: config.max_invocations,
            framing,
            pool: Pool::new(),
        })
    }

    /// Compile a chain written as a string, such as `syslog > auto`, with
    /// every other key on its default.
    ///
    /// # Errors
    ///
    /// [`PlanError`], as [`Self::compile`].
    pub fn from_chain(text: &str, resolve: &dyn Resolve) -> Result<Self, PlanError> {
        Self::compile(&ParseConfig::from_chain(text)?, resolve)
    }

    /// Fresh scan buffers for [`Self::parse_with`]. A chain with no `auto`
    /// hop scans nothing, so its scratch holds no buffer.
    #[must_use]
    pub fn scratch(&self) -> ScanScratch {
        ScanScratch {
            scratch: self.detect.set.scratch(),
            body: self.bodies.set.scratch(),
            ranked: Vec::new(),
            got: GotPool::default(),
        }
    }

    /// The plan's framing, built from the config's `framing`.
    #[must_use]
    pub const fn framing(&self) -> &FramingPlan {
        &self.framing
    }

    /// [`FramingPlan::frame`] with the plan's framing: split or join `input`
    /// into records, appending each finished one to `out` for
    /// [`Self::parse`].
    ///
    /// # Errors
    ///
    /// [`FrameError`], as [`FramingPlan::frame`].
    pub fn frame<'a>(
        &self,
        input: &'a [u8],
        state: &mut FrameState,
        now: Instant,
        out: &mut Vec<Frame<'a>>,
    ) -> Result<(), FrameError> {
        self.framing.frame(input, state, now, out)
    }

    /// [`FramingPlan::flush`] with the plan's framing: release a record that
    /// has waited its timeout for a next line at `now`. Call it on a timer.
    pub fn flush(&self, state: &mut FrameState, now: Instant, out: &mut Vec<Frame<'static>>) {
        self.framing.flush(state, now, out);
    }

    /// [`FramingPlan::finish`] with the plan's framing: release any record it
    /// holds, at the end of a stream.
    ///
    /// # Errors
    ///
    /// [`FrameError`], as [`FramingPlan::finish`].
    pub fn finish(
        &self,
        state: &mut FrameState,
        out: &mut Vec<Frame<'static>>,
    ) -> Result<(), FrameError> {
        self.framing.finish(state, out)
    }

    /// Whether a hop detects its parser, so a parse scans with the buffers a
    /// [`ScanScratch`] keeps.
    #[must_use]
    pub fn detects(&self) -> bool {
        self.hops
            .iter()
            .any(|hop| !matches!(hop.choice, Choice::Named(_)))
    }

    /// Parse one record into `out`, scanning with `scratch`.
    pub fn parse_with<'a>(
        &self,
        input: &'a [u8],
        scratch: &mut ScanScratch,
        out: &mut dyn FieldSink<'a>,
    ) -> ParseOutcome {
        self.run(input, scratch, out, None, None)
    }

    /// A scope that parses with this plan and adds to its counters once, at
    /// the scope's end, in place of once a record.
    ///
    /// Every thread that shares a plan adds to the same counters, so with a
    /// metrics recorder installed a record's adds move one cache line
    /// between cores. A batch keeps its counts to itself until it is dropped
    /// or [published](Batch::publish), so the counters are late by at most
    /// the batch.
    #[must_use]
    pub fn batch(&self) -> Batch<'_> {
        let per_parser = || vec![0_u64; self.parsers.len()];
        Batch {
            plan: self,
            scratch: self.scratch(),
            counts: Counts {
                // With no recorder to add to there is nothing to hold.
                parsers: if crate::sub::parser::parse::METRICS {
                    let empty = ParserCounts::new;
                    self.parsers.iter().map(|_| empty()).collect()
                } else {
                    Vec::new()
                },
                layer: (0..self.max_depth).map(|_| per_parser()).collect(),
                detected: per_parser(),
                error: per_parser(),
                fallback: 0,
                truncated: 0,
                detection_dropped: 0,
            },
        }
    }

    /// Add one to a counter: to the batch's count when there is one, else
    /// to the shared counter.
    fn count(&self, counts: Option<&mut Counts>, what: Count) {
        let Some(counts) = counts else {
            match what {
                Count::Layer { depth, id } => self.counters.layer[depth - 1][id].increment(1),
                Count::Detected(id) => self.counters.detected[id].increment(1),
                Count::Error(id) => self.counters.error[id].increment(1),
                Count::Fallback => self.counters.fallback.increment(1),
                Count::Truncated => self.counters.truncated.increment(1),
                Count::DetectionDropped => self.counters.detection_dropped.increment(1),
            }
            return;
        };
        match what {
            Count::Layer { depth, id } => counts.layer[depth - 1][id] += 1,
            Count::Detected(id) => counts.detected[id] += 1,
            Count::Error(id) => counts.error[id] += 1,
            Count::Fallback => counts.fallback += 1,
            Count::Truncated => counts.truncated += 1,
            Count::DetectionDropped => counts.detection_dropped += 1,
        }
    }

    /// A scan scratch from the pool.
    fn borrow(&self) -> Borrowed<'_> {
        Borrowed(self.pool.get(ScanScratch::empty))
    }

    /// The entries the pool's scratch on this thread has room for that grow
    /// with the input.
    #[cfg(test)]
    pub(super) fn retained(&self) -> usize {
        self.pool.get(ScanScratch::empty).retained()
    }

    /// Parse one record into `out`, for a caller with no one place to keep a
    /// [`ScanScratch`], such as a thread pool's closure.
    ///
    /// The scan buffers come from a pool the plan holds, so a chain that
    /// [detects](Self::detects) allocates them once a thread that parses and
    /// not once a record. [`Self::parse_with`] on a scratch the caller keeps
    /// skips the pool's lookup.
    pub fn parse<'a>(&self, input: &'a [u8], out: &mut dyn FieldSink<'a>) -> ParseOutcome {
        self.run(input, &mut self.borrow(), out, None, None)
    }

    /// Parse one record into `out` and write what each hop did to `trace`,
    /// replacing what it held. A diagnostic call.
    pub fn parse_traced<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        trace: &mut Trace,
    ) -> ParseOutcome {
        trace.steps.clear();
        self.run(input, &mut self.borrow(), out, Some(trace), None)
    }

    fn run<'a>(
        &self,
        input: &'a [u8],
        scan: &mut ScanScratch,
        out: &mut dyn FieldSink<'a>,
        trace: Option<&mut Trace>,
        counts: Option<&mut Counts>,
    ) -> ParseOutcome {
        let passes = PASSES_PER_LEVEL.saturating_mul(self.max_depth);
        let budget = Budget::new(input.len().saturating_mul(passes).max(BUDGET_FLOOR));
        let mut cx = Run {
            scan,
            trace,
            budget: &budget,
            promoting: false,
            record: input,
            mark: out.mark(),
            calls: self.max_invocations,
            status: ParseStatus::Parsed,
            layers: 0,
            first: None,
            rest: None,
            error: None,
            stop: false,
            speculation: Speculation::Off,
            detection_calls: self.max_invocations,
            counts,
        };
        let at = At {
            hop: 0,
            depth: 1,
            origin: Origin::Record,
            need: Need::Required,
        };
        self.hop(at, input, out, &mut cx);
        match cx.status {
            ParseStatus::Parsed | ParseStatus::DepthLimit => {}
            ParseStatus::Truncated => self.count(cx.counts.as_deref_mut(), Count::Truncated),
            ParseStatus::Fallback | ParseStatus::Rejected => {
                self.count(cx.counts.as_deref_mut(), Count::Fallback);
            }
        }
        ParseOutcome {
            status: cx.status,
            layers: cx.layers,
            rest: cx.rest,
            error: cx.error,
            first: cx.first,
            plan: self.id,
            family: cx.first.map(|first| self.families[slot(first)]),
        }
    }

    /// Run hop `at.hop` on `input`, then the rest of the chain on what its
    /// parser produced.
    fn hop<'i>(&self, at: At<'_>, input: &'i [u8], out: &mut dyn FieldSink<'i>, cx: &mut Run<'_>) {
        if cx.stop {
            return;
        }
        let won = match self.choose(at, input, out, cx) {
            Tried::Won(won) => won,
            Tried::Stopped => return,
            Tried::Missed(_) if at.need == Need::Optional => return,
            Tried::Missed(error) => {
                let Some(won) = self.fall_back(at, Some(input), error, out, cx) else {
                    return;
                };
                won
            }
        };
        self.below(at, won, out, cx);
    }

    /// Try the hop's parsers on `input`: its names in order, or the
    /// candidates whose signature fires, best first.
    fn choose<'i>(
        &self,
        at: At<'_>,
        input: &'i [u8],
        out: &mut dyn FieldSink<'i>,
        cx: &mut Run<'_>,
    ) -> Tried<'i> {
        let mut first_error = None;
        let mut next = 0;
        let hop = &self.hops[at.hop];
        // A body no hop names is detected by the marker candidates alone.
        let candidates = if hop.implicit {
            &self.bodies
        } else {
            &self.detect
        };
        let named = match &hop.choice {
            Choice::Named(ids) => Some(ids),
            Choice::Auto | Choice::AutoStar => {
                if !cx.budget.charge(input.len()) {
                    cx.truncate(at, input);
                    return Tried::Stopped;
                }
                self.rank(input, cx.scan, candidates, hop.implicit);
                None
            }
        };
        loop {
            let id = if let Some(ids) = named {
                let Some(&id) = ids.get(next) else { break };
                // A skipped parser is charged the bytes its miss would be, so the budget ignores the cost table.
                if self.gated[id] && !self.parsers[id].signature().may_match(input) {
                    if !cx.budget.charge(input.len()) {
                        cx.truncate(at, input);
                        return Tried::Stopped;
                    }
                    next += 1;
                    continue;
                }
                id
            } else {
                let Some(&(_, _, i)) = cx.scan.ranked.get(next) else {
                    break;
                };
                candidates.ids[i]
            };
            next += 1;
            match self.attempt(id, at, TraceEvent::Parsed, input, out, cx) {
                Attempt::Won(won) => {
                    if named.is_none() {
                        self.count(cx.counts.as_deref_mut(), Count::Detected(id));
                    }
                    return Tried::Won(won);
                }
                // A detected candidate that takes nothing gives its call back, so
                // a false offer doesn't cost the next candidate its turn. Its
                // bytes stay charged, which keeps the work proportional to the record.
                Attempt::NoMatch => cx.calls += usize::from(named.is_none()),
                Attempt::Error(e) => {
                    first_error.get_or_insert(e);
                }
                Attempt::Stopped => return Tried::Stopped,
            }
        }
        Tried::Missed(first_error)
    }

    /// Rank `candidates`' signatures on `bytes` into `scan.ranked`, on the
    /// scratch for the body set when `body` is set.
    fn rank(&self, bytes: &[u8], scan: &mut ScanScratch, candidates: &Candidates, body: bool) {
        scan.ranked.clear();
        let ScanScratch {
            scratch,
            body: body_scratch,
            ranked,
            ..
        } = scan;
        let scratch = if body { body_scratch } else { scratch };
        candidates.set.for_each_match(bytes, scratch, |m| {
            let parser = &self.parsers[candidates.ids[m.index]];
            // Rank by the signature the set was built from.
            let sig = if body {
                parser.body_signature()
            } else {
                parser.signature()
            };
            ranked.push((Reverse(sig.specificity()), Reverse(sig.priority()), m.index));
        });
        ranked.sort_unstable();
    }

    /// What the hop after `hop` reads of this hop's output.
    fn want(&self, hop: usize) -> Want<'_> {
        let detect = Some(&self.detect.set);
        if matches!(self.hops[hop].choice, Choice::AutoStar) {
            return Want::Values {
                body_too: false,
                detect,
            };
        }
        let Some(next) = self.hops.get(hop + 1) else {
            return Want::Nothing;
        };
        match &next.selector {
            Selector::Body => Want::Nothing,
            Selector::Field(name) => Want::Field(name),
            Selector::Names(globs) => Want::Names(globs),
            // A named parser may have no signature, so it sees every value.
            Selector::Each => Want::Values {
                body_too: true,
                detect: detect.filter(|_| !matches!(next.choice, Choice::Named(_))),
            },
        }
    }

    /// Run parser `id` on `input`. Anything but a win leaves the sink as it was.
    fn attempt<'i>(
        &self,
        id: usize,
        at: At<'_>,
        win: TraceEvent,
        input: &'i [u8],
        out: &mut dyn FieldSink<'i>,
        cx: &mut Run<'_>,
    ) -> Attempt<'i> {
        if cx.calls == 0 || !cx.budget.charge(input.len()) {
            cx.truncate(at, input);
            return Attempt::Stopped;
        }
        cx.calls -= 1;
        let parser = &self.parsers[id];
        let hop = &self.hops[at.hop];
        let prefix = match &hop.prefix {
            Some(p) => p.as_str(),
            None if at.depth == 1 => "",
            None => self.dotted[id].as_str(),
        };
        let mark = out.mark();
        out.push_prefix(prefix);
        let (budget, traced) = (cx.budget, cx.trace.is_some());
        let copied = budget.copied();
        // In a batch the parser's own counts are held with the driver's.
        let own = cx
            .counts
            .as_deref_mut()
            .and_then(|held| held.parsers.get_mut(id));
        let (result, got) = match self.want(at.hop) {
            Want::Nothing => (call(parser.as_ref(), input, out, own), Vec::new()),
            want => {
                let got = cx.scan.got.take();
                let mut capture = Capture::new(&mut *out, want, got, budget, traced);
                let result = call(parser.as_ref(), input, &mut capture, own);
                let kept = match &result {
                    Ok(Parsed::Done | Parsed::Decoded(_)) => true,
                    Ok(Parsed::Body { span, .. }) => input.get(span.clone()).is_some(),
                    _ => false,
                };
                if !kept {
                    // A parser that missed, or named a body outside its input,
                    // keeps nothing, so what it captured is given back.
                    capture.rollback(mark);
                }
                (result, capture.into_values())
            }
        };
        out.pop_prefix();
        if cx.budget.is_spent() {
            out.rollback(mark);
            budget.refund_copies(copied);
            cx.scan.got.give(got);
            cx.truncate(at, input);
            return Attempt::Stopped;
        }
        let body = match result {
            Ok(Parsed::Done) => None,
            Ok(Parsed::Body { span, .. }) => {
                let Some(body) = input.get(span) else {
                    out.rollback(mark);
                    budget.refund_copies(copied);
                    cx.scan.got.give(got);
                    let error = ParseError::Malformed {
                        offset: 0,
                        reason: "a parser returned a body outside its input",
                    };
                    cx.step(
                        at,
                        Some(self.names[id].as_str()),
                        TraceEvent::Error(TraceFailure::of(&error)),
                    );
                    return Attempt::Error(error);
                };
                Some(Body::Span(body))
            }
            Ok(Parsed::Decoded(decoded)) => {
                let bytes = decoded.into_vec();
                // What runs below reads the decoded bytes as a record of its own.
                let levels_left = self.max_depth.saturating_sub(at.depth).max(1);
                cx.budget.credit(
                    bytes
                        .len()
                        .saturating_mul(PASSES_PER_LEVEL)
                        .saturating_mul(levels_left),
                    cx.speculation == Speculation::Off,
                );
                Some(Body::Owned(bytes))
            }
            // NoMatch, and a result the parser crate adds later.
            Ok(_) => {
                out.rollback(mark);
                budget.refund_copies(copied);
                cx.scan.got.give(got);
                return Attempt::NoMatch;
            }
            Err(error) => {
                out.rollback(mark);
                budget.refund_copies(copied);
                cx.scan.got.give(got);
                self.count(cx.counts.as_deref_mut(), Count::Error(id));
                cx.step(
                    at,
                    Some(self.names[id].as_str()),
                    TraceEvent::Error(TraceFailure::of(&error)),
                );
                return Attempt::Error(error);
            }
        };
        cx.layers += 1;
        if at.depth == 1 {
            cx.first = u32::try_from(id + 1).ok().and_then(NonZeroU32::new);
        }
        let depth = at.depth;
        self.count(cx.counts.as_deref_mut(), Count::Layer { depth, id });
        let step = cx.step(at, Some(self.names[id].as_str()), win);
        Attempt::Won(Won { body, got, step })
    }

    /// A hop that had to parse didn't: apply its fallback. `Some` when the
    /// fallback parser took `input`.
    fn fall_back<'i>(
        &self,
        at: At<'_>,
        input: Option<&'i [u8]>,
        error: Option<ParseError>,
        out: &mut dyn FieldSink<'i>,
        cx: &mut Run<'_>,
    ) -> Option<Won<'i>> {
        let rest = input.and_then(|i| cx.span(i));
        match (self.hops[at.hop].fallback, input) {
            (Fallback::Reject, _) => {
                out.rollback(cx.mark);
                cx.raise(ParseStatus::Rejected, rest, error);
                cx.layers = 0;
                cx.first = None;
                cx.stop = true;
                if let Some(trace) = cx.trace.as_deref_mut() {
                    trace.steps.iter_mut().for_each(|step| step.kept = false);
                }
                cx.step(at, None, TraceEvent::Rejected);
                None
            }
            (Fallback::Parser(id), Some(input)) => {
                match self.attempt(id, at, TraceEvent::FallbackParsed, input, out, cx) {
                    Attempt::Won(won) => {
                        cx.raise(ParseStatus::Fallback, None, error);
                        Some(won)
                    }
                    Attempt::Stopped => None,
                    Attempt::NoMatch | Attempt::Error(_) => {
                        cx.raise(ParseStatus::Fallback, rest, error);
                        cx.step(at, None, TraceEvent::Unparsed);
                        None
                    }
                }
            }
            (Fallback::Raw | Fallback::Parser(_), _) => {
                cx.raise(ParseStatus::Fallback, rest, error);
                cx.step(at, None, TraceEvent::Unparsed);
                None
            }
        }
    }

    /// Run what follows hop `at.hop` on what its parser produced.
    fn below<'i>(
        &self,
        at: At<'_>,
        mut won: Won<'i>,
        out: &mut dyn FieldSink<'i>,
        cx: &mut Run<'_>,
    ) {
        let parent = won.step;
        let depth = at.depth + 1;
        let body = Origin::Body { parent };
        if matches!(self.hops[at.hop].choice, Choice::AutoStar) {
            let down = At {
                hop: at.hop,
                depth,
                origin: body,
                need: Need::Optional,
            };
            if at.depth == self.max_depth {
                self.at_the_limit(down, parent, &won, cx);
            } else {
                if let Some(body) = won.body.take() {
                    self.body(down, body, out, cx);
                }
                for value in won.got.drain(..) {
                    self.value(down, parent, value, out, cx);
                }
            }
        } else if let Some(next) = self.hops.get(at.hop + 1) {
            let mut down = At {
                hop: at.hop + 1,
                depth,
                origin: body,
                need: Need::Required,
            };
            match &next.selector {
                Selector::Body if next.implicit => {
                    down.need = Need::Optional;
                    if let Some(body) = won
                        .body
                        .take()
                        .filter(|b| self.bodies.set.could_fire(b.bytes()))
                    {
                        self.detect_body(down, body, out, cx);
                    }
                }
                Selector::Body => match won.body.take() {
                    Some(body) => self.body(down, body, out, cx),
                    None => self.missing(down, TraceEvent::NoBody, out, cx),
                },
                Selector::Field(name) => {
                    if let Some(value) = won.got.pop() {
                        self.value(down, parent, value, out, cx);
                    } else {
                        down.origin = Origin::Value { parent, name };
                        self.missing(down, TraceEvent::NoField, out, cx);
                    }
                }
                Selector::Each | Selector::Names(_) => {
                    down.need = Need::Optional;
                    for value in won.got.drain(..) {
                        self.value(down, parent, value, out, cx);
                    }
                }
            }
        }
        cx.scan.got.give(won.got);
    }

    /// Detect a body no hop names, on detection's own calls and bytes, so the
    /// chain's hops parse as they would with detection off. A bound that runs
    /// out here drops the detection: the sink and the record's outcome stay
    /// as the hop before left them, and the drop is counted and traced.
    fn detect_body<'i>(
        &self,
        at: At<'_>,
        body: Body<'i>,
        out: &mut dyn FieldSink<'i>,
        cx: &mut Run<'_>,
    ) {
        let (mark, layers) = (out.mark(), cx.layers);
        let steps = cx.trace.as_deref().map_or(0, |t| t.steps.len());
        let outer = std::mem::replace(&mut cx.speculation, Speculation::Running);
        let first = outer == Speculation::Off;
        if first {
            cx.budget.swap();
            std::mem::swap(&mut cx.calls, &mut cx.detection_calls);
        }
        self.body(at, body, out, cx);
        if first {
            cx.budget.swap();
            std::mem::swap(&mut cx.calls, &mut cx.detection_calls);
        }
        let spent = cx.speculation == Speculation::Spent;
        cx.speculation = outer;
        if spent {
            out.rollback(mark);
            cx.layers = layers;
            if let Some(trace) = cx.trace.as_deref_mut() {
                trace
                    .steps
                    .iter_mut()
                    .skip(steps)
                    .for_each(|s| s.kept = false);
            }
            self.count(cx.counts.as_deref_mut(), Count::DetectionDropped);
            cx.step(at, None, TraceEvent::DetectionDropped);
        }
    }

    /// Run a hop on the body its parent handed on. Decoded bytes are parsed
    /// inside their own lifetime, and what their subtree writes is copied out.
    fn body<'i>(&self, at: At<'_>, body: Body<'i>, out: &mut dyn FieldSink<'i>, cx: &mut Run<'_>) {
        match body {
            Body::Span(input) => self.hop(at, input, out, cx),
            Body::Owned(bytes) => self.promoted(at, &bytes, out, cx),
        }
    }

    /// Run a hop on a value its parent wrote. A value borrowed from the
    /// record goes on as it is. One the parent had to rewrite is parsed inside
    /// its own lifetime, and what its subtree writes is copied out.
    fn value<'i>(
        &self,
        at: At<'_>,
        parent: usize,
        value: Captured<'i>,
        out: &mut dyn FieldSink<'i>,
        cx: &mut Run<'_>,
    ) {
        let at = At {
            origin: Origin::Value {
                parent,
                name: value.name.as_deref().unwrap_or_default(),
            },
            ..at
        };
        match value.value.bytes {
            Cow::Borrowed(bytes) => self.hop(at, bytes, out, cx),
            Cow::Owned(bytes) => self.promoted(at, &bytes, out, cx),
        }
    }

    /// Run a hop on bytes the parent owns, copying what its subtree writes
    /// out through the budget once, however deep the promotes nest.
    fn promoted(&self, at: At<'_>, bytes: &[u8], out: &mut dyn FieldSink<'_>, cx: &mut Run<'_>) {
        let nested = std::mem::replace(&mut cx.promoting, true);
        self.hop(at, bytes, &mut Promote::new(out, cx.budget, nested), cx);
        cx.promoting = nested;
    }

    /// A hop that had to run has no input: its parent handed on no body, or
    /// wrote no such field.
    fn missing(
        &self,
        at: At<'_>,
        event: TraceEvent,
        out: &mut dyn FieldSink<'_>,
        cx: &mut Run<'_>,
    ) {
        if cx.stop {
            return;
        }
        cx.step(at, None, event);
        self.fall_back(at, None, None, out, cx);
    }

    /// `auto*` reached `max_depth`: say so when the body or a value would
    /// still be detected.
    fn at_the_limit(&self, at: At<'_>, parent: usize, won: &Won<'_>, cx: &mut Run<'_>) {
        let body = won.body.as_ref().map(|b| (at.origin, b.bytes()));
        let values = won.got.iter().map(|c| {
            let name = c.name.as_deref().unwrap_or_default();
            (Origin::Value { parent, name }, &*c.value.bytes)
        });
        for (origin, input) in body.into_iter().chain(values) {
            let at = At { origin, ..at };
            if cx.stop {
                return;
            }
            if !cx.budget.charge(input.len()) {
                cx.truncate(at, input);
                return;
            }
            self.rank(input, cx.scan, &self.detect, false);
            if !cx.scan.ranked.is_empty() {
                let rest = cx.span(input);
                cx.raise(ParseStatus::DepthLimit, rest, None);
                cx.step(at, None, TraceEvent::DepthLimit);
                return;
            }
        }
    }
}

/// One parse, with the parser's own counts held where a batch gave a place.
fn call<'a>(
    parser: &dyn Parser,
    input: &'a [u8],
    out: &mut dyn FieldSink<'a>,
    own: Option<&mut ParserCounts>,
) -> Result<Parsed, ParseError> {
    match own {
        Some(counts) => parser.parse_counted(input, out, counts),
        None => parser.parse(input, out),
    }
}

/// Whether the signature runs ahead of `parser`.
///
/// It does unless both are priced and the parser's own miss is cheaper, as a
/// grok parser's DFA is. Prices come from the `x86_64` cost table, so off
/// `x86_64` every gate runs. A parser that isn't
/// [`Parser::gated_by_signature`] is never gated.
pub fn gate_pays(parser: &dyn Parser) -> bool {
    if !parser.gated_by_signature() {
        return false;
    }
    match (parser.cost(), parser.signature().cost()) {
        (Some(p), Some(s)) => {
            s.miss.ns(crate::sub::core::cost::REFERENCE_BYTES)
                < p.miss.ns(crate::sub::core::cost::REFERENCE_BYTES)
        }
        _ => true,
    }
}
