// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/parser.rs
// Purpose:   A grok list as a Parser, on the linear regex engine
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::sub::core::{CustomPart, ErrorClass};
use regex_automata::meta::Regex;
use regex_automata::util::primitives::NonMaxUsize;
use regex_automata::{Anchored, Input, PatternID};
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{Hir, Look};

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::ops::Range;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};

use super::Expanded;
use super::backtrack::{Backtracking, Hit, Pattern};
use super::ends::Ends;
use super::needs::Needs;
use super::ondemand::{AT_ONCE, OnDemand};
use super::plan::{First, Outcome, Plan, Tail, Terms};
use super::shadow::{Clock, Shadow};
use super::spec::{Steps, Undecided, run_steps};
use super::{
    Capture, Classes, Dialect, Exact, GrokError, Library, Possessive, Reads, Render, Span,
    define_unknown, expand_as, inline_definitions, layer_aliases, unmark,
};
use crate::sub::grok::cost::{Cost, Linear, REFERENCE_BYTES};
use crate::sub::grok::field::Edge;
use crate::sub::grok::number::Number;
use crate::sub::grok::parse::{Counter, counter};
use crate::sub::grok::parse::{
    FieldBuffers, FieldSink, FieldValue, Fields, Hint, ParseError, Parsed, Parser, SinkMark,
};
use crate::sub::grok::strmatch::dense::{Deferred, Floor};
use crate::sub::grok::strmatch::{Direct, DirectPlan, Signature};
use crate::sub::grok::tier::Tier;

mod list;

use list::List;

/// Past this many prefix literals a signature isn't worth building.
const MAX_PREFIXES: usize = 64;

/// A list of grok patterns run as one: the match that starts earliest wins,
/// and a tie goes to the pattern listed first.
///
/// Over [`Span::Whole`] every match starts at the line's start, so the first
/// pattern that matches wins.
pub struct Grok {
    name: String,
    /// Write no field for a capture that matched nothing.
    drop_empty: bool,
    /// Read each invalid UTF-8 byte of a line as U+FFFD.
    lossy_utf8: bool,
    /// The list's regex, its dense DFA bought once the bytes searched repay
    /// it.
    regex: Deferred,
    /// Per pattern on `regex`, the capture behind each group index, `None`
    /// for a group that names no field.
    groups: Vec<Vec<Option<Capture>>>,
    /// Per pattern on `regex`, its place in the list and its lookarounds.
    checks: Vec<Checks>,
    /// The patterns that opted into backtracking and needed it.
    backtracking: Option<Backtracking>,
    signature: Signature,
    /// What every match of a lone pattern holds, tested before an engine runs.
    needs: Option<Needs>,
    /// The regexes a record needs only once the combined regex's own answer
    /// won't do, built by the first such record.
    fallback: Fallback,
    /// Native steps per pattern, when every pattern lowers, or any in a list.
    native: Option<Native>,
    /// How a list of two or more patterns looks for its match.
    list: Option<List>,
    /// The regex's lazy DFA pair, which finds a match with the first try off,
    /// built on the first such line. `None` where the list starts with `^` or
    /// meta searches better on its own, unless the list is wide.
    direct: Option<Pair>,
    /// Per pattern, what kept it on the regex.
    blocked: Vec<Option<&'static str>>,
    /// Per pattern, its expansion, for `explain`. The tables of `needs` are
    /// built from the same text.
    regexes: Arc<[String]>,
    /// Generated code for a stock format, run before anything else.
    stock: Option<StepsFn>,
    /// `grok!` could compile the pattern, and nothing compiled runs it.
    compilable: bool,
    /// The opt-in check of the steps against the regex on live lines.
    shadow: Option<Shadow>,
    /// The developer's fields the patterns use.
    custom: Box<[CustomPart]>,
    /// `grippo_parse_tier_total{parser, tier}`: records the steps decided, and
    /// records the regex did.
    on_field: Counter,
    on_regex: Counter,
}

/// A record's bytes, with what its text is, read once, on the first plan
/// that asks.
struct Line<'i> {
    bytes: &'i [u8],
    text: Cell<Text>,
}

/// What a line's bytes are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Text {
    Unread,
    Ascii,
    Utf8,
    Bytes,
}

impl<'i> Line<'i> {
    const fn new(bytes: &'i [u8]) -> Self {
        Self {
            bytes,
            text: Cell::new(Text::Unread),
        }
    }

    /// Whether `plan`'s steps read the line as the regex does: it is valid
    /// UTF-8, and ASCII where a class in the steps has a Unicode reading the
    /// pattern's dialect doesn't share.
    fn reads_as_regex(&self, plan: &Plan) -> bool {
        match self.text() {
            Text::Ascii => true,
            Text::Utf8 => !plan.ascii_lines(),
            Text::Unread | Text::Bytes => false,
        }
    }

    fn text(&self) -> Text {
        let text = self.text.get();
        if text != Text::Unread {
            return text;
        }
        let text = if self.bytes.is_ascii() {
            Text::Ascii
        } else if std::str::from_utf8(self.bytes).is_ok() {
            Text::Utf8
        } else {
            Text::Bytes
        };
        self.text.set(text);
        text
    }
}

struct Native {
    plans: Vec<Plan>,
    /// Every pattern can only match from the input's start.
    at_start: bool,
    /// Every pattern lowered, kept so a missed line scans none for its tier.
    every: bool,
    captures: Vec<Vec<Capture>>,
    /// How recent lines went for a first try, from `-SCORE_MAX` to
    /// `SCORE_MAX`: up when a first try settled the line, down otherwise.
    score: AtomicI32,
}

/// The bound of [`Native::score`], and where a parser starts: trying first.
pub(super) const SCORE_MAX: i32 = 32;

/// What a settled line adds to the score, against 1 off for any other line.
/// A first try saves a settled line the DFA's pass, and on an anchored list
/// costs any other line a try of each pattern, so it pays from about one in five.
pub(super) const SCORE_HIT: i32 = 4;

/// What a first try that ran out of budget takes off the score: it cost the
/// most a first try can and decided nothing, so two in a row turn it off.
const SCORE_SPENT: i32 = 16;

/// How a line went, for the score.
#[derive(Clone, Copy)]
enum Went {
    /// A first try settled it: a match from the start, or no match where
    /// every pattern can only start there.
    First,
    /// Any other line.
    Other,
    /// A first try ran out of budget on it, or left it to a search.
    Spent,
    /// The first try is off, and it might have settled it.
    Maybe,
}

impl Native {
    /// The steps of the patterns `lowered`, where every one lowered, or any in
    /// a list.
    fn of(
        lowered: Vec<Result<Plan, &'static str>>,
        captures: Vec<Vec<Capture>>,
        hirs: &[Option<&Hir>],
    ) -> Option<Self> {
        let any = lowered.len() > 1 && lowered.iter().any(Result::is_ok);
        if !any && lowered.iter().any(Result::is_err) {
            return None;
        }
        let every = lowered.iter().all(Result::is_ok);
        let plans: Vec<Plan> = lowered
            .into_iter()
            .zip(hirs)
            .map(|(l, hir)| l.unwrap_or_else(|_| Plan::on_regex(*hir)))
            .collect();
        Some(Self {
            at_start: plans.iter().all(Plan::starts_at_zero),
            every,
            plans,
            captures,
            score: AtomicI32::new(SCORE_MAX),
        })
    }

    /// Whether to run the steps before the regex: recent lines mostly
    /// matched from the start.
    fn tries_first(&self) -> bool {
        self.score.load(Ordering::Relaxed) > 0
    }

    /// Count a miss on a line that read the score as `seen`. One read at the
    /// bound writes nothing.
    #[inline]
    fn miss(&self, seen: i32) {
        if seen > -SCORE_MAX {
            self.score(Went::Other);
        }
    }

    /// Count a line. Lines that leave the score at its bound write nothing,
    /// so threads sharing a parser on a steady source don't contend. A lost
    /// update between threads only delays a switch.
    fn score(&self, went: Went) {
        count(&self.score, went);
    }

    /// Write each field the steps captured for pattern `pid`.
    fn write<'a>(
        &self,
        pid: usize,
        steps: &[(usize, Range<usize>)],
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) {
        let captures = &self.captures[pid];
        for (i, span) in steps {
            captures[*i].write(&input[span.clone()], out);
        }
    }
}

/// Count a line against `score`, applied to the value as it stands and
/// retried until it lands.
fn count(score: &AtomicI32, went: Went) {
    let _ = score.try_update(Ordering::Relaxed, Ordering::Relaxed, |now| {
        let next = match went {
            Went::First => (now + SCORE_HIT).min(SCORE_MAX),
            Went::Other => (now - 1).max(-SCORE_MAX),
            Went::Spent => (now - SCORE_SPENT).max(-SCORE_MAX),
            Went::Maybe => (now + 1).min(SCORE_MAX),
        };
        (next != now).then_some(next)
    });
}

/// Where a list's match lies, as its linear pattern and start.
#[derive(Clone, Copy)]
enum Place {
    /// Not looked for yet.
    Unasked,
    /// The leftmost match, or that there is none.
    At(Option<(usize, usize)>),
    /// A match on a line whose backtracks are spent.
    Spent(usize, usize),
}

/// The code generated for one pattern, as `grok!` writes it.
type StepsFn = fn(&[u8], &mut [(usize, usize)]) -> Steps;

impl std::fmt::Debug for Grok {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grok")
            .field("name", &self.name)
            .field("patterns", &self.groups.len())
            .finish_non_exhaustive()
    }
}

/// Builds a [`Grok`].
#[derive(Debug, Clone)]
pub struct GrokBuilder {
    name: String,
    patterns: Vec<String>,
    library: Option<Library>,
    /// Definitions for these patterns alone, looked up before the library.
    aliases: Library,
    /// What a name neither defines expands to, in place of a build error.
    unknown: Option<String>,
    dialect: Dialect,
    span: Span,
    drop_empty: bool,
    lossy_utf8: bool,
    strict: bool,
    /// The definitions the options read in place of the stock ones.
    readings: Readings,
    /// Every this many lines also runs the regex, to compare and time.
    shadow: Option<NonZeroU32>,
    /// The patterns that may run on the backtracking engine.
    backtrack: Vec<usize>,
}

/// Why a grok parser didn't build.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GrokBuildError {
    /// A pattern didn't expand.
    #[error("pattern {index}: {source}")]
    Expand {
        /// The pattern's place in the list.
        index: usize,
        /// Why.
        source: GrokError,
    },
    /// The expanded regex doesn't compile on the linear engine. Lookaround
    /// and backreferences end here, unless the pattern opted into
    /// backtracking.
    #[error("the expanded patterns don't compile: {0}")]
    Regex(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// A pattern that opted into backtracking doesn't compile there either.
    #[error("a backtracking pattern doesn't compile: {}", crate::sub::core::brief_message(.0))]
    Backtracking(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// `atomic_number` was set and a pattern holds a `NUMBER` that the steps
    /// can't show gives back no digit: read as the greedy number it would
    /// match lines the atomic group doesn't.
    #[error(
        "pattern {index}: {reason}. Leave atomic_number off, or opt the pattern into backtracking"
    )]
    Atomic {
        /// The pattern's place in the list.
        index: usize,
        /// What kept the number from being the greedy one.
        reason: &'static str,
    },
    /// No pattern was given.
    #[error("a grok parser needs at least one pattern")]
    Empty,
    /// `strict` was set and a pattern runs on the regex.
    #[error("pattern {index} runs on the regex: {reason}. {hint}")]
    NotNative {
        /// The pattern's place in the list.
        index: usize,
        /// What kept it on the regex.
        reason: &'static str,
        /// A rewrite that would lower it.
        hint: &'static str,
    },
    /// A PCRE or Oniguruma pattern's possessive repeat that the linear engine
    /// can't keep: as a greedy repeat it would match lines that engine doesn't.
    #[error(
        "pattern {index}: {reason}. Write the greedy repeat if that's meant, or opt the pattern into backtracking"
    )]
    Possessive {
        /// The pattern's place in the list.
        index: usize,
        /// What kept the repeat from being the greedy one.
        reason: &'static str,
    },
}

impl Grok {
    /// Start a builder for the parser registered as `name`, such as
    /// `grok:firewall`.
    #[must_use]
    pub fn builder(name: impl Into<String>) -> GrokBuilder {
        GrokBuilder {
            name: name.into(),
            patterns: Vec::new(),
            library: None,
            aliases: Library::empty(),
            unknown: None,
            dialect: Dialect::Rust,
            span: Span::Part,
            drop_empty: false,
            lossy_utf8: false,
            strict: false,
            readings: Readings::default(),
            shadow: None,
            backtrack: Vec::new(),
        }
    }
}

impl GrokBuilder {
    /// Add a pattern to the list.
    #[must_use]
    pub fn pattern(mut self, pattern: impl Into<String>) -> Self {
        self.patterns.push(pattern.into());
        self
    }

    /// Add a pattern that runs on fancy-regex when the linear engine refuses
    /// it, for lookaround or a backreference. A backtracking search has no
    /// worst-case bound, so each such pattern opts in on its own.
    #[cfg(feature = "backtracking")]
    #[must_use]
    pub fn backtracking_pattern(self, pattern: impl Into<String>) -> Self {
        self.may_backtrack(pattern)
    }

    /// [`GrokBuilder::backtracking_pattern`] in a build without the feature.
    pub(in crate::sub::grok) fn may_backtrack(mut self, pattern: impl Into<String>) -> Self {
        self.backtrack.push(self.patterns.len());
        self.patterns.push(pattern.into());
        self
    }

    /// Use `library` in place of the default one.
    #[must_use]
    pub fn library(mut self, library: Library) -> Self {
        self.library = Some(library);
        self
    }

    /// Refuse to build when a pattern can't run on native steps, rather than
    /// run it on the regex.
    #[must_use]
    pub const fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Read the patterns as `reads` says, and write each capture as a field named by its
    /// number, for a caller that maps the names and keeps the last value written for one.
    pub(in crate::sub::grok) const fn exact(mut self, reads: Reads) -> Self {
        self.readings.atomic_number = reads.atomic;
        self.readings.classes = reads.classes;
        self.readings.exact = reads.exact;
        self
    }

    /// Read `IPV6`, and the IPv6 half of `IP` and `IPORHOST`, as a whole
    /// address: the longest form of each shape, with no word character beside
    /// it and nothing beside it that would extend it. Off by default, where
    /// the upstream alternation can stop inside an address. `IPV4` range-checks
    /// its octets either way.
    #[must_use]
    pub const fn validate(mut self, validate: bool) -> Self {
        self.readings.validate = validate;
        self
    }

    /// Read the zone id of `IPV6`, of the IPv6 half of `IP`, and of `IPORHOST`
    /// as a `%` and every character to the end of the line, as the upstream
    /// grok library does. Off by default, where a zone is a `%` and the
    /// characters RFC 6874 leaves unreserved, so `fe80::1%eth0 up` ends before
    /// the space. The zone is part of the pattern, so what follows it can still
    /// take back the end of the line to start where it needs to.
    #[must_use]
    pub const fn wide_ipv6_zone(mut self, wide: bool) -> Self {
        self.readings.wide_zone = wide;
        self
    }

    /// Read `NUMBER` and `BASE10NUM` as atomic groups, as the upstream grok
    /// library does: a number that has taken its longest match gives no digit
    /// back to what follows, so `%{NUMBER:a}%{INT:b}` can't split `12` and still
    /// reads `12-3`. Off by default, where a number gives digits back. A pattern
    /// builds when its steps show that what follows can't start with a character
    /// the number holds. Any other fails with [`GrokBuildError::Atomic`], unless
    /// it opts into backtracking, which keeps the atomic group.
    #[must_use]
    pub const fn atomic_number(mut self, atomic: bool) -> Self {
        self.readings.atomic_number = atomic;
        self
    }

    /// Read Oniguruma's `\d`, `\w` and `\s` as ASCII sets, or as the Unicode ones.
    /// [`Dialect::Oniguruma`] reads them ASCII, as Oniguruma's Ruby syntax does
    /// in Elasticsearch, Logstash and Fluent Bit. `ascii_classes(false)` reads
    /// them as Oniguruma's default syntax does, which VRL's `parse_groks` and
    /// the `grok` crate run: `\w` takes U+00E9 and `\d` takes U+0663. `\b` and the
    /// POSIX brackets are Unicode either way.
    ///
    /// The later of this and [`GrokBuilder::dialect`] wins: `dialect` sets
    /// Oniguruma's reading back to ASCII. Under any other dialect this changes
    /// nothing. The native steps answer a line of ASCII alone under either
    /// reading, and the regex answers the rest.
    #[must_use]
    pub const fn ascii_classes(mut self, ascii: bool) -> Self {
        self.readings.classes = if ascii {
            Classes::Ascii
        } else {
            Classes::Unicode
        };
        self
    }

    /// Every `every`th line also runs on the regex. A disagreement counts in
    /// `grippo_parse_shadow_disagree_total`, and while the steps take more than twice
    /// the regex's time the parser runs the regex first. Off by default.
    #[must_use]
    pub const fn shadow(mut self, every: NonZeroU32) -> Self {
        self.shadow = Some(every);
        self
    }

    /// Read the patterns in `dialect`.
    #[must_use]
    pub const fn dialect(mut self, dialect: Dialect) -> Self {
        self.dialect = dialect;
        if matches!(dialect, Dialect::Oniguruma) {
            self.readings.classes = Classes::Ascii;
        }
        self
    }

    /// Match `span` of the line: any part of it by default, or all of it.
    #[must_use]
    pub const fn span(mut self, span: Span) -> Self {
        self.span = span;
        self
    }

    /// Definitions for this parser's patterns alone. A name in the patterns,
    /// or in another alias, finds its alias before the library. A library
    /// definition's own references still find the library.
    #[must_use]
    pub fn aliases(mut self, aliases: Library) -> Self {
        self.aliases = aliases;
        self
    }

    /// Expand a name nothing defines to `definition`, such as `.+?`, rather
    /// than fail the build.
    #[must_use]
    pub fn unknown(mut self, definition: impl Into<String>) -> Self {
        self.unknown = Some(definition.into());
        self
    }

    /// Write no field for a capture that matched nothing. A group that took
    /// no part writes none either way.
    #[must_use]
    pub const fn drop_empty(mut self, drop: bool) -> Self {
        self.drop_empty = drop;
        self
    }

    /// Read each invalid UTF-8 byte sequence of a line as one U+FFFD, as
    /// VRL's lossy decode does, so `.` and `GREEDYDATA` match it and a
    /// capture that holds it holds the U+FFFD. Off by default, where no `.`
    /// takes an invalid byte. A valid line is read as it is and costs one
    /// UTF-8 check.
    #[must_use]
    pub const fn lossy_utf8(mut self, lossy: bool) -> Self {
        self.lossy_utf8 = lossy;
        self
    }

    /// Build the parser.
    ///
    /// # Errors
    ///
    /// [`GrokBuildError`] for no pattern, one that doesn't expand, or an
    /// expansion its engine can't run. Also for an atomic number or a possessive
    /// repeat that could give characters back, where the pattern didn't opt into
    /// backtracking, and under [`GrokBuilder::strict`] for a pattern the native
    /// steps can't run.
    pub fn build(self) -> Result<Grok, GrokBuildError> {
        if self.patterns.is_empty() {
            return Err(GrokBuildError::Empty);
        }
        // A lone stock format on the stock library has code generated for it.
        let lone_on_stock = self.library.is_none()
            && !self.readings.any()
            && self.aliases.is_empty()
            && self.dialect == Dialect::Rust
            && self.span == Span::Part
            && self.patterns.len() == 1;
        let stock = super::stock::STOCK
            .iter()
            .find(|(p, _)| lone_on_stock && *p == self.patterns[0])
            .map(|&(_, steps)| steps);
        let mut library = self.library.unwrap_or_default();
        option_fields(&mut library, self.readings);
        let layered = layer_aliases(&self.patterns, &self.aliases, &mut library, self.dialect);
        let patterns: Vec<(String, Cow<'_, Library>)> = layered
            .iter()
            .map(|p| {
                let (pattern, mut library) = inline_definitions(p, &library, self.dialect);
                if let Some(definition) = &self.unknown {
                    define_unknown(&pattern, &mut library, definition, self.dialect);
                }
                (pattern, library)
            })
            .collect();
        let (span, reads) = (self.span, self.readings.reads(self.readings.atomic_number));
        let lowered: Vec<Result<Plan, &'static str>> = patterns
            .iter()
            .map(|(p, l)| Plan::lower_with(p, l, self.dialect, span, reads, Ends::force_if_cheap))
            .collect();
        let (atomic, possessive) =
            not_greedy(&patterns, &lowered, self.dialect, span, self.readings)?;
        // A possessive repeat or an atomic number is the greedy one only
        // where the steps proved it. Elsewhere the backtracking engine alone
        // reads it as the original does.
        let unproven =
            |index: usize| lowered[index].is_err() && (atomic[index] || possessive[index]);
        let expansion = Expansion {
            patterns: &patterns,
            dialect: self.dialect,
            span,
            atomic: &atomic,
            unproven: &unproven,
            readings: self.readings,
        };
        let opted = |i: usize| self.backtrack.contains(&i);
        let (expanded, rendered) = expansion.all(&opted)?;
        let (linear, slow) = split(&expanded, &opted, &unproven);
        if let Some(&index) = linear.iter().find(|&&i| unproven(i)) {
            let reason = lowered[index].as_ref().err().copied().unwrap_or_default();
            return Err(if possessive[index] {
                GrokBuildError::Possessive { index, reason }
            } else {
                GrokBuildError::Atomic { index, reason }
            });
        }
        // Each expansion parsed once, with the combined regex's syntax, for every reader below.
        let syntax = regex_automata::util::syntax::Config::new();
        let hirs: Vec<Option<Hir>> = expanded
            .iter()
            .map(|e| regex_automata::util::syntax::parse_with(&e.regex, &syntax).ok())
            .collect();
        let hir_refs: Vec<Option<&Hir>> = hirs.iter().map(Option::as_ref).collect();
        let floor = list_floor(&slow, &lowered);
        let (regex, plan) = list_regex(&linear, &expanded, &hir_refs, syntax, floor)?;
        let groups = capture_groups(regex.lazy(), &linear, &expanded);
        let limit = share(self.readings.exact, &linear, &expanded, slow.len());
        #[cfg(test)]
        let limit = BACKTRACKS.get().unwrap_or(limit);
        let backtracking = Backtracking::new(&slow, &rendered, limit)
            .map_err(|e| GrokBuildError::Backtracking(e))?;
        let checks = Checks::each(regex.lazy(), &linear, &expanded, &hir_refs, rendered, limit)?;
        let all: Vec<&str> = expanded.iter().map(|e| e.regex.as_str()).collect();
        let signature = signature(&hir_refs, self.lossy_utf8);
        let regexes_owned: Arc<[String]> = expanded.iter().map(|e| e.regex.clone()).collect();
        let needs = Needs::of(&all, &hir_refs, slow.is_empty().then_some(&regexes_owned));
        let fallback = Fallback::new(linear.len(), syntax);
        let blocked: Vec<Option<&'static str>> =
            lowered.iter().map(|l| l.as_ref().err().copied()).collect();
        report_blocked(&self.name, self.strict, &blocked)?;
        if self.strict {
            strict_slow(slow.first().copied())?;
        }
        let labels = |tier: &str| [("parser", self.name.clone()), ("tier", tier.to_owned())];
        let on_field = counter("grippo_parse_tier_total", &labels("field"));
        let slow = backtracking.is_some();
        let on_regex = counter(
            "grippo_parse_tier_total",
            &labels(if slow { "backtracking" } else { "regex" }),
        );
        // What `grok!` accepts: the plan's ops, and few enough fields, with
        // no option it has no form for.
        let compilable = lone_on_stock
            && !self.drop_empty
            && !self.lossy_utf8
            && self.unknown.is_none()
            && stock.is_none()
            && expanded[0].captures.len() <= super::spec::MAX_CAPTURES
            && lowered[0].as_ref().is_ok_and(|p| p.ops().is_ok());
        let custom = library.custom_parts(&expanded);
        let captures = expanded.into_iter().map(|e| e.captures).collect();
        let native = (!slow)
            .then(|| Native::of(lowered, captures, &hir_refs))
            .flatten();
        let wide = plan.as_ref().is_some_and(DirectPlan::is_wide);
        let direct = plan
            .filter(|_| wide || native.as_ref().map_or(linear.len() > 1, |n| !n.at_start))
            .map(Pair::new);
        let list = (linear.len() > 1).then(|| {
            let hirs: Vec<Option<&Hir>> = linear.iter().map(|&i| hir_refs[i]).collect();
            // One pass over every line would only slow a list that looks for literals or at the
            // line's start alone.
            let sifts =
                !regex.lazy().is_accelerated() && native.as_ref().is_none_or(|n| !n.at_start);
            List::new(&hirs, wide, sifts, native.as_ref())
        });
        let compilable = compilable && native.is_some();
        if compilable {
            suggest_compiling(&self.name);
        }
        let shadow = self.shadow.filter(|_| native.is_some()).map(|every| {
            Shadow::new(
                every,
                counter(
                    "grippo_parse_shadow_disagree_total",
                    &[("parser", self.name.clone())],
                ),
            )
        });
        Ok(Grok {
            name: self.name,
            drop_empty: self.drop_empty,
            lossy_utf8: self.lossy_utf8,
            regex,
            groups,
            checks,
            backtracking,
            signature,
            needs,
            fallback,
            stock: stock.filter(|_| native.is_some()),
            native,
            list,
            direct,
            blocked,
            regexes: regexes_owned,
            compilable,
            shadow,
            custom,
            on_field,
            on_regex,
        })
    }
}

/// A strict parser refuses a pattern on the backtracking engine, `slow`.
fn strict_slow(slow: Option<usize>) -> Result<(), GrokBuildError> {
    const BACKTRACKING: &str = "a pattern that runs on the backtracking engine";
    slow.map_or(Ok(()), |index| {
        Err(GrokBuildError::NotNative {
            index,
            reason: BACKTRACKING,
            hint: hint(BACKTRACKING),
        })
    })
}

/// The builder options that read a definition in place of the stock one.
#[derive(Debug, Clone, Copy, Default)]
struct Readings {
    /// Read an IPv6 address whole.
    validate: bool,
    /// Read an `IPV6` zone as `%` and the rest of the line.
    wide_zone: bool,
    /// Read `NUMBER` as an atomic group.
    atomic_number: bool,
    /// How Oniguruma reads `\d`, `\w` and `\s`.
    classes: Classes,
    exact: Exact,
}

impl Readings {
    /// Whether any option that changes a definition is on. `classes` reads
    /// under Oniguruma only, where no stock steps are generated.
    const fn any(self) -> bool {
        self.validate || self.wide_zone || self.atomic_number
    }

    /// What `expand_as` reads for these options, `atomic` for a pattern that
    /// holds an atomic number.
    const fn reads(self, atomic: bool) -> Reads {
        Reads {
            atomic,
            classes: self.classes,
            exact: self.exact,
        }
    }
}

/// Put the fields `readings` asks for in `library`, in place of the definitions
/// nobody has replaced.
fn option_fields(library: &mut Library, readings: Readings) {
    use crate::sub::grok::field::{CHECKED, WIDE_ZONE, WIDE_ZONE_CHECKED};
    let table = match (readings.validate, readings.wide_zone) {
        (false, false) => return,
        (true, false) => &CHECKED,
        (false, true) => &WIDE_ZONE,
        (true, true) => &WIDE_ZONE_CHECKED,
    };
    for f in table {
        if library.is_stock(f.name) {
            library.add(f.name, f.regex);
        }
    }
}

/// What expands a list's patterns.
struct Expansion<'e> {
    /// Each pattern, with the library its names are read from.
    patterns: &'e [(String, Cow<'e, Library>)],
    dialect: Dialect,
    span: Span,
    /// Per pattern, whether it holds a number read as an atomic group.
    atomic: &'e [bool],
    /// Whether the steps didn't prove pattern `i`'s possessive repeat or
    /// atomic number the greedy one.
    unproven: &'e dyn Fn(usize) -> bool,
    readings: Readings,
}

impl Expansion<'_> {
    /// Every pattern's expansion for the linear engine, and with its
    /// lookarounds as written for fancy-regex where it holds one or `opted`
    /// says it may run on the backtracking engine.
    fn all(
        &self,
        opted: &dyn Fn(usize) -> bool,
    ) -> Result<(Vec<Expanded>, Vec<Option<Expanded>>), GrokBuildError> {
        let expanded = (0..self.patterns.len())
            .map(|i| self.of(i, Render::Groups))
            .collect::<Result<Vec<Expanded>, GrokBuildError>>()?;
        let rendered = (0..self.patterns.len())
            .map(|i| {
                (!expanded[i].edges.is_empty() || opted(i))
                    .then(|| self.of(i, Render::Lookarounds))
                    .transpose()
            })
            .collect::<Result<Vec<Option<Expanded>>, GrokBuildError>>()?;
        Ok((expanded, rendered))
    }

    /// Pattern `index`'s expansion written as `render` says, with a
    /// possessive repeat or an atomic number the steps didn't prove kept as
    /// written, for the backtracking engine.
    fn of(&self, index: usize, render: Render) -> Result<Expanded, GrokBuildError> {
        let unproven = (self.unproven)(index);
        let possessive = if unproven {
            Possessive::Kept
        } else {
            Possessive::Greedy
        };
        let kept = self.atomic[index] && unproven;
        let (pattern, library) = &self.patterns[index];
        let mut expanded = expand_as(
            pattern,
            library,
            self.dialect,
            self.span,
            possessive,
            self.readings.reads(kept),
            render,
        )
        .map_err(|source| GrokBuildError::Expand {
            index,
            source: unmark(source),
        })?;
        if self.readings.exact != Exact::No {
            for (i, capture) in expanded.captures.iter_mut().enumerate() {
                capture.field = i.to_string();
            }
        }
        Ok(expanded)
    }
}

/// Whether each pattern holds a number [`GrokBuilder::atomic_number`] reads as
/// an atomic group, and whether one that didn't lower holds a possessive repeat.
fn not_greedy(
    patterns: &[(String, Cow<'_, Library>)],
    lowered: &[Result<Plan, &'static str>],
    dialect: Dialect,
    span: Span,
    readings: Readings,
) -> Result<(Vec<bool>, Vec<bool>), GrokBuildError> {
    let each = patterns.iter().zip(lowered).enumerate();
    each.map(|(index, ((p, library), lowered))| {
        let atomic = readings.atomic_number;
        let possessive = dialect != Dialect::Rust && lowered.is_err();
        if !atomic && !possessive {
            return Ok((false, false));
        }
        let expand = |possessive, atomic| {
            let reads = readings.reads(atomic);
            expand_as(p, library, dialect, span, possessive, reads, Render::Groups)
                .map(|e| e.regex)
                .map_err(|source| GrokBuildError::Expand {
                    index,
                    source: unmark(source),
                })
        };
        let greedy = expand(Possessive::Greedy, false)?;
        Ok((
            atomic && expand(Possessive::Greedy, true)? != greedy,
            possessive && expand(Possessive::Kept, false)? != greedy,
        ))
    })
    .collect()
}

/// The engine the list's regex starts on. Native steps that all start at the
/// line's start run every line they can, so the regex is their fallback and
/// no lazy DFA pair searches for it: it starts on the NFA and buys its DFAs
/// once they pay. Any other list starts on the lazy DFA its pair's plan reads.
fn list_floor(slow: &[usize], lowered: &[Result<Plan, &'static str>]) -> Floor {
    let fallback_only = slow.is_empty()
        && lowered.iter().all(Result::is_ok)
        && lowered.iter().flatten().all(Plan::starts_at_zero);
    if fallback_only {
        Floor::Nfa
    } else {
        Floor::Lazy
    }
}

/// The combined regex of the `linear` patterns, sized to the list, and the
/// plan for its lazy DFA pair, built on `floor`. `hirs` is each pattern in the
/// list parsed with `syntax`, `None` where one doesn't parse, which the build
/// then names.
fn list_regex(
    linear: &[usize],
    expanded: &[Expanded],
    hirs: &[Option<&Hir>],
    syntax: regex_automata::util::syntax::Config,
    floor: Floor,
) -> Result<(Deferred, Option<DirectPlan>), GrokBuildError> {
    let regexes: Vec<&str> = linear.iter().map(|&i| expanded[i].regex.as_str()).collect();
    // Left on, a pattern that can match empty loses each match that ends at a stray `\x80`.
    let config = regex_automata::meta::Config::new()
        .utf8_empty(false)
        .hybrid_cache_capacity(cache_limit(regexes.len()))
        .nfa_size_limit(Some(nfa_limit(regexes.len())));
    let parsed: Option<Vec<&Hir>> = linear.iter().map(|&i| hirs[i]).collect();
    match parsed {
        Some(parsed) => Direct::meta_parsed(&regexes, &parsed, syntax, config, floor),
        None => Direct::meta(&regexes, syntax, config, floor),
    }
    .map_err(|e| GrokBuildError::Regex(e))
}

/// The lazy DFA cache of a list of `patterns`: a long list outgrows the
/// default 2 MiB and falls to the far slower `PikeVM`. The cache grows only as a
/// thread needs it, up to this bound.
fn cache_limit(patterns: usize) -> usize {
    (2 << 20_usize).max(patterns * (64 << 10))
}

/// The NFA bound of a list of `patterns`: it grows with them, and past
/// 256 MiB the build fails instead.
fn nfa_limit(patterns: usize) -> usize {
    (10 << 20_usize).max(patterns * (128 << 10)).min(256 << 20)
}

/// With more than one pattern on the regex, each pattern's own regex, which
/// takes the captures once the combined one has found the match. A `PikeVM`
/// on the combined regex sizes slots for every pattern's groups, so a long
/// list's cache grows with patterns times groups. The first record that
/// needs one builds it, and any record that needs it meanwhile waits.
struct Fallback {
    /// For a list, the combined regex's NFA bound.
    each: Option<usize>,
    /// The combined regex's syntax.
    syntax: regex_automata::util::syntax::Config,
    /// Each pattern's regex, or why it didn't build.
    built: Box<[OnceLock<Result<Regex, (ErrorClass, String)>>]>,
}

impl Fallback {
    /// The regexes of `linear` patterns on the combined regex, read with `syntax`.
    fn new(linear: usize, syntax: regex_automata::util::syntax::Config) -> Self {
        Self {
            // A pattern's NFA is no bigger than the combined one, which built under this bound.
            each: (linear > 1).then(|| nfa_limit(linear)),
            syntax,
            built: (0..linear).map(|_| OnceLock::new()).collect(),
        }
    }
}

/// A lazy DFA pair's plan, and the pair once built.
struct Pair {
    plan: DirectPlan,
    built: OnDemand<Direct>,
}

impl Pair {
    const fn new(plan: DirectPlan) -> Self {
        Self {
            plan,
            built: OnDemand::new(),
        }
    }
}

/// Each fancy-regex search's share of the backtracks a record may take: it
/// runs at most one search a pattern that holds a lookaround on the linear
/// engine, and one a pattern on the backtracking engine, `slow` of them.
fn share(exact: Exact, linear: &[usize], expanded: &[Expanded], slow: usize) -> usize {
    let edged = linear
        .iter()
        .filter(|&&i| !expanded[i].edges.is_empty())
        .count();
    let most = match exact {
        Exact::No => RECORD_BACKTRACKS,
        Exact::Yes | Exact::LineStarts => EXACT_BACKTRACKS,
    };
    most / (edged + slow).max(1)
}

/// The patterns that stay on the linear engine, by place in the list, and
/// the ones that opted into backtracking and need it.
fn split(
    expanded: &[Expanded],
    opted: &dyn Fn(usize) -> bool,
    unproven: &dyn Fn(usize) -> bool,
) -> (Vec<usize>, Vec<usize>) {
    let (slow, linear): (Vec<usize>, Vec<usize>) = (0..expanded.len())
        .partition(|&i| opted(i) && (unproven(i) || Regex::new(&expanded[i].regex).is_err()));
    (linear, slow)
}

/// Per linear pattern on `regex`, the capture behind each group index.
fn capture_groups(
    regex: &Regex,
    linear: &[usize],
    expanded: &[Expanded],
) -> Vec<Vec<Option<Capture>>> {
    linear
        .iter()
        .map(|&i| &expanded[i])
        .enumerate()
        .map(|(pid, e)| {
            regex
                .group_info()
                .pattern_names(PatternID::new_unchecked(pid))
                .map(|name| e.capture(name))
                .collect()
        })
        .collect()
}

/// Literals one of which starts every match, when the patterns have a small
/// finite set, else a signature that rules nothing out. When every pattern
/// can only match from the start of the input, the literals are anchored
/// there, so a set tests them without searching the line. `hirs` is each
/// pattern parsed, `None` where one doesn't parse.
///
/// Under `lossy` an invalid byte is read as U+FFFD, so a literal that may hold
/// one, whose first byte is 0xEF, rules nothing out.
fn signature(hirs: &[Option<&Hir>], lossy: bool) -> Signature {
    let usable = |l: &[u8]| !l.is_empty() && (!lossy || !l.contains(&0xEF));
    let mut literals: Vec<Vec<u8>> = Vec::new();
    let mut from_start = true;
    let mut extractor = Extractor::new();
    extractor.kind(ExtractKind::Prefix);
    for hir in hirs {
        let Some(hir) = hir else {
            return Signature::builder()
                .build()
                .unwrap_or_else(|_| unreachable!("invariant: no literal"));
        };
        from_start &= hir.properties().look_set_prefix().contains(Look::Start);
        let seq = extractor.extract(hir);
        match seq.literals() {
            Some(lits) if !lits.is_empty() && lits.iter().all(|l| usable(l.as_bytes())) => {
                literals.extend(lits.iter().map(|l| l.as_bytes().to_vec()));
            }
            _ => literals.clear(),
        }
        if literals.is_empty() || literals.len() > MAX_PREFIXES {
            literals.clear();
            break;
        }
    }
    let builder = Signature::builder();
    let builder = if literals.is_empty() {
        builder
    } else if from_start {
        builder.anchored(literals)
    } else {
        builder.any_of(literals)
    };
    builder
        .build()
        .unwrap_or_else(|_| unreachable!("invariant: literals are non-empty"))
}

impl Parser for Grok {
    fn name(&self) -> &str {
        &self.name
    }

    fn tier(&self) -> Tier {
        if self.backtracking.is_some() {
            return Tier::Backtracking;
        }
        if self.native.as_ref().is_some_and(|n| n.every) {
            Tier::Field
        } else {
            Tier::Regex
        }
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn hands_on_body(&self) -> bool {
        false
    }

    /// One pattern's price: from its plan's steps, or from its capture groups
    /// on the regex. `None` for a list or the backtracking engine.
    fn cost(&self) -> Option<Cost> {
        let Some(native) = self.native.as_ref() else {
            if self.backtracking.is_some() {
                return None;
            }
            let [groups] = self.groups.as_slice() else {
                return None;
            };
            return regex_priced(groups.len());
        };
        let [plan] = native.plans.as_slice() else {
            return None;
        };
        priced(&plan.terms(), native.at_start)
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        self.run(input, out, &mut Tally::Now).map(parsed)
    }

    fn parse_counted<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        counts: &mut crate::sub::grok::parse::ParserCounts,
    ) -> Result<Parsed, ParseError> {
        self.run(input, out, &mut Tally::Held(counts)).map(parsed)
    }
}

/// The pattern that matched, by place in the list, as a parser's answer.
const fn parsed(won: Option<usize>) -> Parsed {
    match won {
        Some(_) => Parsed::Done,
        None => Parsed::NoMatch,
    }
}

/// A sink that skips an empty value, for [`GrokBuilder::drop_empty`].
struct NonEmpty<'s, 'a>(&'s mut dyn FieldSink<'a>);

impl<'a> FieldSink<'a> for NonEmpty<'_, 'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        if !value.bytes.is_empty() {
            self.0.field(name, value);
        }
    }

    fn body_field(&mut self, name: &str, value: FieldValue<'a>) {
        if !value.bytes.is_empty() {
            self.0.body_field(name, value);
        }
    }

    /// A number has text, so it is never empty.
    fn number(&mut self, name: &str, number: Number) {
        self.0.number(name, number);
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        if !bytes.is_empty() {
            self.0.field_copy(name, bytes, hint);
        }
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.0.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.0.pop_prefix();
    }

    fn repeat(&mut self) {
        self.0.repeat();
    }

    fn input_text(&mut self, text: &'a str) {
        self.0.input_text(text);
    }

    fn mark(&self) -> SinkMark {
        self.0.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.0.rollback(mark);
    }
}

/// A sink for a record read from a repaired copy of its line: every value lies
/// in the copy, so each is copied out to `out`, which holds the original.
struct Repaired<'s, 'a>(&'s mut dyn FieldSink<'a>);

impl<'r> FieldSink<'r> for Repaired<'_, '_> {
    fn field(&mut self, name: &str, value: FieldValue<'r>) {
        self.0.field_copy(name, &value.bytes, value.hint);
    }

    fn number(&mut self, name: &str, number: Number) {
        self.0.number(name, number);
    }

    fn field_copy(&mut self, name: &str, bytes: &[u8], hint: Hint) {
        self.0.field_copy(name, bytes, hint);
    }

    fn field_with(
        &mut self,
        name: &str,
        hint: Hint,
        len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) {
        self.0.field_with(name, hint, len_hint, fill);
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.0.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.0.pop_prefix();
    }

    fn repeat(&mut self) {
        self.0.repeat();
    }

    fn mark(&self) -> SinkMark {
        self.0.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.0.rollback(mark);
    }
}

/// Which of a parser's two tier counters a record adds to.
#[derive(Clone, Copy)]
enum Engine {
    /// The steps decided it.
    Field,
    /// The regex did.
    Regex,
}

/// Where a record's tier count goes.
enum Tally<'c> {
    /// To the shared counter, at once.
    Now,
    /// To a batch, which adds it when it publishes.
    Held(&'c mut crate::sub::grok::parse::ParserCounts),
}

impl Grok {
    /// Count one record against a tier.
    fn tier(&self, tally: &mut Tally<'_>, tier: Engine) {
        let counter = match tier {
            Engine::Field => &self.on_field,
            Engine::Regex => &self.on_regex,
        };
        match tally {
            Tally::Now => counter.increment(1),
            Tally::Held(counts) => counts.add(tier as usize, counter, 1),
        }
    }

    /// One record, by the shadow check when it is this record's turn: the
    /// pattern that matched, by place in the list.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] a miss paid run_into's call and frame, 70 instructions"
    )]
    fn run<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        if self.lossy_utf8 && std::str::from_utf8(input).is_err() {
            return self.run_repaired(input, out, tally);
        }
        self.run_valid(input, out, tally)
    }

    /// [`Grok::run`] over `input` with each invalid UTF-8 byte read as U+FFFD,
    /// out of line so a valid line holds none of its frame. The fields are
    /// copied out, since they lie in the repaired copy.
    #[cold]
    #[inline(never)]
    fn run_repaired(
        &self,
        input: &[u8],
        out: &mut dyn FieldSink<'_>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        let repaired = String::from_utf8_lossy(input);
        self.run_valid(repaired.as_bytes(), &mut Repaired(out), tally)
    }

    /// One record whose bytes are as the parser reads them.
    #[inline(always)]
    #[allow(clippy::inline_always, reason = "inlined into `run`, as `run` is")]
    fn run_valid<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        if self.drop_empty {
            return self.run_non_empty(input, out, tally);
        }
        self.run_into(input, out, tally)
    }

    /// [`Grok::run`] for a parser that drops empty values, out of line so the
    /// common call holds one copy of the record's path.
    #[inline(never)]
    fn run_non_empty<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        self.run_into(input, &mut NonEmpty(out), tally)
    }

    #[inline(always)]
    #[allow(clippy::inline_always, reason = "inlined into `run`, as `run` is")]
    fn run_into<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        if self.shadow.is_some() || self.list.is_some() {
            // Unmarked, this exit pushes a lone pattern's DFA pass out of line.
            std::hint::cold_path();
            return self.run_checked(input, out, tally);
        }
        if let Some(native) = &self.native {
            let score = native.score.load(Ordering::Relaxed);
            if score <= 0 {
                return self.run_off(native, score, input, out, tally);
            }
        }
        self.parse_fast(input, out, tally, None)
    }

    /// [`Grok::parse_fast`] with the first try off, at score `score`, in the
    /// caller's frame, so a miss pays no frame of `parse_fast`'s.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "with #[inline] it stayed a call, 30 instructions a miss"
    )]
    fn run_off<'a>(
        &self,
        native: &Native,
        score: i32,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        let found = if self
            .needs
            .as_ref()
            .is_some_and(|n| n.refuses(input) || n.rejects(input))
        {
            None
        } else {
            self.locate(native, input)
        };
        let Some(found) = found else {
            native.miss(score);
            self.tier(tally, Engine::Field);
            return Ok(None);
        };
        self.run_located(native, found, input, out, tally)
    }

    /// [`Grok::parse_located`] for a line found with the first try off, out of
    /// line so a miss holds none of its frame.
    #[inline(never)]
    fn run_located<'a>(
        &self,
        native: &Native,
        found: (usize, usize),
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        self.parse_located(
            native,
            found,
            (false, false, Went::Other),
            &Line::new(input),
            out,
            tally,
            None,
        )
    }

    /// The leftmost match's pattern and start, on the lazy DFA pair where the
    /// parser has one, else on the regex. Every parse, sampled or not, finds
    /// its match here.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "inlined into `run_off`, as `run_off` is"
    )]
    fn locate(&self, native: &Native, input: &[u8]) -> Option<(usize, usize)> {
        if let Some(direct) = self.direct()
            && let Ok(found) = direct.find(input)
        {
            #[cfg(test)]
            if DIRECT_LIES.with(std::cell::Cell::get) {
                return None;
            }
            return found.map(|(pid, start, _)| (pid, start));
        }
        self.regex_locate(native, input)
    }

    /// The lazy DFA pair, built by the first line that asks.
    #[inline]
    fn direct(&self) -> Option<&Direct> {
        let pair = self.direct.as_ref()?;
        pair.built.get_or_build(AT_ONCE, || pair.plan.build())
    }

    /// The leftmost match's pattern and start on the regex. The DFA rejects a
    /// miss in one pass, faster than the signature's literal scans. A pattern
    /// that starts with `^` needs no scan back for its start.
    #[inline]
    fn regex_locate(&self, native: &Native, input: &[u8]) -> Option<(usize, usize)> {
        if native.at_start {
            return self.at_zero(input);
        }
        let m = self.regex.engine(input.len()).search(&Input::new(input));
        m.map(|m| (m.pattern().as_usize(), m.start()))
    }

    /// The list, where a search on the combined regex could take a `PikeVM` too big to hold.
    #[inline]
    fn wide_list(&self) -> Option<&List> {
        self.list.as_ref().filter(|list| list.wide)
    }

    /// The first listed pattern that matches from the line's start, on the
    /// regex, and that start.
    #[inline]
    fn at_zero(&self, input: &[u8]) -> Option<(usize, usize)> {
        if let Some(list) = self.wide_list()
            && let Ok(found) = self.first_at_start(list, input)
        {
            return found;
        }
        let anchored = Input::new(input).anchored(Anchored::Yes);
        let half = self.regex.engine(input.len()).search_half(&anchored);
        half.map(|h| (h.pattern().as_usize(), 0))
    }

    /// [`Grok::run_into`] on a list or a parser with the shadow check on, out of
    /// line so a lone pattern's call holds none of its frame.
    #[inline(never)]
    fn run_checked<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        if let Some(shadow) = &self.shadow {
            if shadow.sample() {
                return self.parse_shadowed(shadow, input, out, tally);
            }
            if shadow.regex_first() {
                #[cfg(test)]
                REGEX_FIRST.with(|n| n.set(n.get() + 1));
                let won = self.regex_won(input, out);
                return self.or_steps(won, input, out, tally);
            }
        }
        self.parse_fast(input, out, tally, None)
    }

    /// The steps, or the regex where they can't say: the pattern that
    /// matched. Where the regex ran, `regex_ns` is set to how long it took, and
    /// whether it answered.
    fn parse_fast<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
        regex_ns: Option<&mut Option<(f32, bool)>>,
    ) -> Result<Option<usize>, ParseError> {
        if let Some(native) = &self.native {
            if let Some(list) = &self.list {
                // A missed line is turned down once for the whole list, ahead
                // of `run_list`'s frame.
                if list.turns_down(self, input) {
                    self.tier_missed(tally);
                    return Ok(None);
                }
                return self.run_list((list, native), input, out, tally, regex_ns);
            }
            let line = Line::new(input);
            // Compiled code is a first try too, under the same score: a miss
            // it settles counts for it where every match starts at 0. One it
            // can't settle is counted once, below.
            let mut tried = false;
            let mut spent = false;
            let on = native.tries_first();
            // With the first try off, a line that lacks what every match holds
            // is a miss before the DFA spends a walk.
            let needs_ran = !on;
            if needs_ran
                && self
                    .needs
                    .as_ref()
                    .is_some_and(|n| n.refuses(input) || n.rejects(input))
            {
                native.score(Went::Other);
                self.tier(tally, Engine::Field);
                return Ok(None);
            }
            if let Some(code) = self.stock
                && on
            {
                match run_steps(code, &native.captures[0], input, out) {
                    // A miss walks the line where the DFA off the first try
                    // rejects it for less, so every miss counts against it.
                    Ok(Parsed::NoMatch) => {
                        native.score(Went::Other);
                        self.tier(tally, Engine::Field);
                        return Ok(None);
                    }
                    Ok(_) => {
                        native.score(Went::First);
                        self.tier(tally, Engine::Field);
                        return Ok(Some(0));
                    }
                    Err(why) => {
                        tried = true;
                        spent = why == Undecided::Spent;
                    }
                }
            }
            // A match at the start is the leftmost, and where the pattern can
            // only match there a no is the regex's no. The steps run only on
            // input they read as the regex does.
            let plan = &native.plans[0];
            if !tried && native.tries_first() && line.reads_as_regex(plan) {
                let mut steps = super::scratch::steps();
                match plan.first_try(input, &mut steps) {
                    First::Matched => {
                        native.score(Went::First);
                        self.tier(tally, Engine::Field);
                        native.write(0, &steps, input, out);
                        return Ok(Some(0));
                    }
                    First::Missed if native.at_start => {
                        native.score(Went::Other);
                        self.tier(tally, Engine::Field);
                        return Ok(None);
                    }
                    First::Spent => spent = true,
                    First::Missed | First::Open => {}
                }
                tried = true;
            }
            let missed = if spent { Went::Spent } else { Went::Other };
            if !needs_ran && self.needs.as_ref().is_some_and(|n| n.rejects(input)) {
                native.score(missed);
                self.tier(tally, Engine::Field);
                return Ok(None);
            }
            if !spent && line.reads_as_regex(plan) {
                let mut steps = super::scratch::steps();
                let found = plan.search(input, &mut steps);
                if matches!(found, First::Matched | First::Missed) {
                    native.score(Went::First);
                    self.tier(tally, Engine::Field);
                    let won = found == First::Matched;
                    if won {
                        native.write(0, &steps, input, out);
                    }
                    return Ok(won.then_some(0));
                }
            }
            let Some((pid, start)) = self.locate(native, input) else {
                native.score(missed);
                self.tier(tally, Engine::Field);
                return Ok(None);
            };
            return self.parse_located(
                native,
                (pid, start),
                (tried, spent, missed),
                &line,
                out,
                tally,
                regex_ns,
            );
        }
        // Every match holds the signature's literals. Its scans cost more
        // than the linear regex's own reject, less than a backtracking search.
        if self.backtracking.is_some() && !self.signature.may_match(input) {
            self.tier(tally, Engine::Regex);
            if let Some(slot) = regex_ns {
                *slot = Some((0.0, true));
            }
            return Ok(None);
        }
        self.tier(tally, Engine::Regex);
        if self.needs.as_ref().is_some_and(|n| n.rejects(input)) {
            return Ok(None);
        }
        let place = self
            .list
            .as_ref()
            .map_or(Place::Unasked, |l| Place::At(self.leftmost(l, input)));
        self.regex_timed(input, out, regex_ns, place)
    }

    /// A line the DFA found a match in, at `(pattern, start)`: the steps from
    /// there, else the regex. `(tried, spent, missed)` is how the first try and
    /// the compiled code went.
    #[allow(clippy::too_many_arguments, reason = "one record's state, read once")]
    fn parse_located<'a>(
        &self,
        native: &Native,
        (pid, start): (usize, usize),
        (tried, spent, missed): (bool, bool, Went),
        line: &Line<'a>,
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
        regex_ns: Option<&mut Option<(f32, bool)>>,
    ) -> Result<Option<usize>, ParseError> {
        let input = line.bytes;
        // The steps run once at a place: after a first try that ran out there,
        // the regex reads the captures.
        if !(spent && start == 0) && line.reads_as_regex(&native.plans[pid]) {
            let mut steps = super::scratch::steps();
            let located = native.plans[pid].run_at(input, start, &mut steps);
            if located.outcome == Outcome::Matched {
                self.tier(tally, Engine::Field);
                native.write(pid, &steps, input, out);
                // Whether a first try would have won this line. Where compiled
                // code or a first try ran and couldn't settle it, one would not have.
                native.score(if located.first_fits && !tried {
                    Went::First
                } else {
                    Went::Other
                });
                return Ok(Some(pid));
            }
        }
        native.score(missed);
        let won = self.regex_timed(input, out, regex_ns, Place::Unasked);
        self.or_steps(won, input, out, tally)
    }

    /// `won`, the regex's answer, or the steps' where it ran out of backtracks,
    /// counted for the one that decided. How a parser's lines have gone decides
    /// whether the steps or the regex reads this one, and it may not decide
    /// whether the line is an error.
    #[inline]
    fn or_steps<'a>(
        &self,
        won: Result<Option<usize>, ParseError>,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        let won = match (won, &self.native) {
            (Err(ParseError::Limit { .. }), Some(native)) => {
                match self.by_steps(native, input, out) {
                    Ok(won) => {
                        self.tier(tally, Engine::Field);
                        return Ok(won);
                    }
                    Err(place) => self.regex_from(input, out, place),
                }
            }
            (won, _) => won,
        };
        self.tier(tally, Engine::Regex);
        won
    }

    /// The regex's answer, with how long it took and whether it had one in
    /// `regex_ns` when asked, and a list's match at `place`.
    fn regex_timed<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        regex_ns: Option<&mut Option<(f32, bool)>>,
        place: Place,
    ) -> Result<Option<usize>, ParseError> {
        let Some(slot) = regex_ns else {
            return self.regex_from(input, out, place);
        };
        let clock = Clock::now();
        let won = self.regex_from(input, out, place);
        *slot = Some((clock.ns(), won.is_ok()));
        won
    }

    /// A sampled line on both paths, timed and compared, with the steps'
    /// answer written to `out`.
    fn parse_shadowed<'a>(
        &self,
        shadow: &Shadow,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        tally: &mut Tally<'_>,
    ) -> Result<Option<usize>, ParseError> {
        let mut by_steps = FieldBuffers::new().open(input);
        let clock = Clock::now();
        let mut by_regex = None;
        let won = self.parse_fast(input, &mut by_steps, tally, Some(&mut by_regex))?;
        let steps_ns = clock.ns();
        // A regex that ran out of backtracks disagrees, whichever engine read
        // the record first. A second run would spend the budget again.
        let (regex_ns, agreed) = if let Some(ran) = by_regex {
            ran
        } else {
            let mut by_regex = Fields::new();
            let clock = Clock::now();
            let regex = match self.regex_won(input, &mut by_regex) {
                Ok(regex) => Some(regex),
                Err(ParseError::Limit { .. }) => None,
                Err(e) => return Err(e),
            };
            let regex_ns = clock.ns();
            let agreed = super::shadow::agreed(regex, won, &by_steps, &by_regex);
            (regex_ns, agreed)
        };
        shadow.record(steps_ns, regex_ns, agreed);
        by_steps.write_to(out);
        Ok(won)
    }

    /// Parse `input` as [`Parser::parse`] does, and say which pattern
    /// matched: its place in the list, `None` for no match.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] when a backtracking search passes its budget.
    pub fn parse_indexed<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Option<usize>, ParseError> {
        self.run(input, out, &mut Tally::Now)
    }
}

impl Grok {
    /// Each pattern's plan, one line apiece: lowered, or what kept it on the
    /// regex with a rewrite that would lower it, then its expanded regex.
    #[must_use]
    pub fn explain(&self) -> String {
        let mut out = String::new();
        for (i, (blocked, regex)) in self.blocked.iter().zip(self.regexes.iter()).enumerate() {
            if self.backtracking.as_ref().is_some_and(|b| b.holds(i)) {
                let _ = writeln!(
                    out,
                    "{i}: backtracking: the linear engine refuses it\n   {regex}"
                );
                continue;
            }
            let plan = match blocked {
                None if self.native.is_some() => {
                    let first = if self.stock.is_some() {
                        "compiled code, then "
                    } else {
                        ""
                    };
                    let steps = self.cost().map_or_else(
                    || "native steps".to_owned(),
                    |c| {
                        format!(
                            "native steps, tier Field, about {:.0} ns a hit and {:.0} ns a miss at {REFERENCE_BYTES} B",
                            c.label(),
                            c.miss.ns(REFERENCE_BYTES)
                        )
                    },
                );
                    let up = if self.compilable {
                        "; grok! compiles it to code"
                    } else {
                        ""
                    };
                    format!("{first}{steps}{up}")
                }
                None => {
                    "lowers, but the list runs on the regex: another of its patterns backtracks"
                        .to_owned()
                }
                Some(reason) => {
                    let price = self.cost().map_or_else(String::new, |c| {
                        format!(". About {:.0} ns a hit at {REFERENCE_BYTES} B", c.label())
                    });
                    format!("regex: {reason}. {}{price}", hint(reason))
                }
            };
            // Writing to a String can't fail.
            let _ = writeln!(out, "{i}: {plan}\n   {regex}");
        }
        out
    }

    /// The fields of your own that the patterns use, in the order the library
    /// took them.
    #[must_use]
    pub fn custom_parts(&self) -> &[CustomPart] {
        &self.custom
    }

    /// What kept each pattern on the regex, `None` for one that lowered. A
    /// pattern that lowered still runs on the regex when another in its list
    /// backtracks: [`Grok::explain`] says so.
    #[must_use]
    pub fn blocked(&self) -> &[Option<&'static str>] {
        &self.blocked
    }

    /// Count one record that generated code decided against the steps' tier,
    /// into `counts` when a batch holds them.
    pub(super) fn count_field(&self, counts: Option<&mut crate::sub::grok::parse::ParserCounts>) {
        let mut tally = counts.map_or(Tally::Now, Tally::Held);
        self.tier(&mut tally, Engine::Field);
    }

    /// The first pattern's captures by capture index, when the list runs on
    /// native steps.
    pub(super) fn native_captures(&self) -> Option<&[Capture]> {
        self.native.as_ref()?.captures.first().map(Vec::as_slice)
    }

    /// Lines the shadow sampled and whether it runs the regex first, `None`
    /// with no shadow.
    #[cfg(test)]
    pub(super) fn shadow_state(&self) -> Option<(u32, bool)> {
        self.shadow.as_ref().map(|s| (s.samples(), s.regex_first()))
    }

    /// Sampled lines the shadow found the two paths disagree on, `None` with
    /// no shadow.
    #[cfg(test)]
    pub(super) fn shadow_disagreements(&self) -> Option<u32> {
        self.shadow
            .as_ref()
            .map(super::shadow::Shadow::disagreements)
    }

    /// Whether the next line tries the steps before the regex.
    #[cfg(test)]
    pub(super) fn tries_first(&self) -> bool {
        self.native.as_ref().is_some_and(Native::tries_first)
    }

    /// Whether the regex path would score `input` as a line a first try
    /// wins, `None` with no native steps.
    #[cfg(test)]
    pub(super) fn scores_as_first(&self, input: &[u8]) -> Option<bool> {
        let plan = &self.native.as_ref()?.plans[0];
        if !Line::new(input).reads_as_regex(plan) {
            return Some(false);
        }
        let located = plan.run_at(input, 0, &mut Vec::new());
        Some(located.outcome == Outcome::Matched && located.first_fits)
    }

    /// Whether the steps match `input` with no regex.
    #[cfg(test)]
    pub(in crate::sub::grok) fn settles(&self, input: &[u8]) -> bool {
        self.native_outcome(input)
            .is_some_and(|(outcome, _)| outcome == Outcome::Matched)
    }

    /// The native steps' own answer for the first pattern, without the
    /// regex to fall back on: the outcome and the fields it would write.
    #[cfg(test)]
    pub(super) fn native_outcome(&self, input: &[u8]) -> Option<(Outcome, Vec<(String, Vec<u8>)>)> {
        let native = self.native.as_ref()?;
        let mut steps = Vec::new();
        if !Line::new(input).reads_as_regex(&native.plans[0]) {
            return Some((Outcome::Unsure, Vec::new()));
        }
        let outcome = native.plans[0].run(input, &mut steps);
        let fields = steps
            .iter()
            .map(|(i, span)| {
                (
                    native.captures[0][*i].field.clone(),
                    input[span.clone()].to_vec(),
                )
            })
            .collect();
        Some((outcome, fields))
    }

    /// What the compiled stock code makes of `input`: `None` with no such
    /// code, `Some(None)` where the code can't say.
    #[cfg(test)]
    #[allow(
        clippy::option_option,
        reason = "no stock code and code that can't say are both answers"
    )]
    pub(super) fn stock_says(&self, input: &[u8]) -> Option<Option<Parsed>> {
        let native = self.native.as_ref()?;
        let code = self.stock?;
        Some(
            run_steps(
                code,
                &native.captures[0],
                input,
                &mut crate::sub::grok::parse::Fields::new(),
            )
            .ok(),
        )
    }

    /// What the first pattern's native steps spend on `input` from every
    /// start: the outcome, the units spent, and the located budget.
    #[cfg(test)]
    pub(super) fn native_units(&self, input: &[u8]) -> Option<(Outcome, usize, usize)> {
        Some(self.native.as_ref()?.plans[0].run_units(input))
    }

    /// What a first try makes of `input`, and a run from its start on the
    /// located budget, for the first pattern.
    #[cfg(test)]
    pub(super) fn first_and_located(&self, input: &[u8]) -> Option<(First, super::plan::Located)> {
        let plan = &self.native.as_ref()?.plans[0];
        let mut caps = Vec::new();
        Some((
            plan.first_try(input, &mut caps),
            plan.run_at(input, 0, &mut caps),
        ))
    }

    /// The lazy DFA pair's leftmost match in `input` as (pattern, start,
    /// end), `Err` where it gave up, beside the regex's. `None` for a parser
    /// with no pair. Builds the pair.
    #[cfg(test)]
    #[allow(clippy::type_complexity, reason = "two answers to compare")]
    pub(super) fn direct_and_regex(
        &self,
        input: &[u8],
    ) -> Option<(
        Result<Option<(usize, usize, usize)>, regex_automata::MatchError>,
        Option<(usize, usize, usize)>,
    )> {
        let direct = self.direct()?;
        let regex = self
            .regex
            .engine(input.len())
            .search(&Input::new(input))
            .map(|m| (m.pattern().as_usize(), m.start(), m.end()));
        Some((direct.find(input), regex))
    }

    /// Whether the parser may hold a lazy DFA pair.
    #[cfg(test)]
    pub(super) const fn may_hold_direct(&self) -> bool {
        self.direct.is_some()
    }

    /// Whether the list's regex starts with no lazy DFA, to buy it once it pays.
    #[cfg(test)]
    pub(super) fn starts_on_nfa(&self) -> bool {
        !self.regex.lazy().get_config().get_hybrid()
    }

    /// What every match of a lone pattern holds.
    #[cfg(test)]
    pub(super) const fn needs(&self) -> Option<&Needs> {
        self.needs.as_ref()
    }

    /// What the first pattern's steps spend on `input` from its start with
    /// no budget to stop them: the outcome, the units, and a first try's budget.
    #[cfg(test)]
    pub(super) fn first_try_units(&self, input: &[u8]) -> Option<(Outcome, usize, usize)> {
        Some(self.native.as_ref()?.plans[0].first_try_units(input))
    }

    /// Each pattern's expanded regex, by place in the list.
    #[cfg(test)]
    pub(super) fn regexes(&self) -> &[String] {
        &self.regexes
    }

    /// The regex's answer, the one the native steps are held to.
    #[cfg(test)]
    pub(in crate::sub::grok) fn parse_regex<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        self.regex_won(input, out).map(parsed)
    }

    /// The combined regex's own answer, with the pattern that matched.
    #[cfg(test)]
    pub(super) fn regex_indexed<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Option<usize>, ParseError> {
        self.regex_won(input, out)
    }

    /// The regex's answer, with the pattern that matched by place in the list.
    fn regex_won<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Option<usize>, ParseError> {
        self.regex_from(input, out, Place::Unasked)
    }

    /// [`Grok::regex_won`] with a list's match at `place`.
    fn regex_from<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
        place: Place,
    ) -> Result<Option<usize>, ParseError> {
        let answer = self.linear_answer(input, place)?;
        if let Some(hit) = self
            .backtracking
            .as_ref()
            .map(|b| b.search(input, answer.as_ref().map(|a| a.place(self))))
            .transpose()?
            .flatten()
        {
            let linear = answer.as_ref().map(|a| a.place(self));
            if linear.is_none_or(|first| (hit.start, hit.index) < first) {
                hit.write(input, out);
                return Ok(Some(hit.index));
            }
        }
        match answer {
            None => Ok(None),
            Some(Answer::Fancy(hit)) => {
                hit.write(input, out);
                Ok(Some(hit.index))
            }
            Some(Answer::Slots { pid, shape, slots }) => {
                for (i, capture) in self.groups[pid.as_usize()].iter().enumerate() {
                    if let (Some(c), Some(span)) = (capture, group_span(Some(shape), &slots, i)) {
                        c.write(&input[span], out);
                    }
                }
                Ok(Some(self.checks[pid.as_usize()].index))
            }
        }
    }

    /// The linear patterns' answer. A match that fails an edge check hands
    /// the record, from that match's start, to fancy-regex.
    fn linear_answer(&self, input: &[u8], place: Place) -> Result<Option<Answer<'_>>, ParseError> {
        let search = Input::new(input);
        let found = || match place {
            Place::At(found) => found,
            Place::Spent(pid, start) => Some((pid, start)),
            Place::Unasked => self.wide_list().map_or_else(
                || {
                    let m = self.regex.engine(input.len()).search(&search);
                    m.map(|m| (m.pattern().as_usize(), m.start()))
                },
                |list| self.leftmost(list, input),
            ),
        };
        // `shape` is the regex whose slots were filled and the pattern's id
        // on it, which is 0 on a pattern's own regex whatever its place in
        // the list.
        let (pid, shape, slots) = if self.fallback.each.is_none() {
            let regex = self.regex.engine(input.len());
            let mut slots = super::scratch::slots(regex.group_info().slot_len());
            let pid = regex.search_slots(&search, &mut slots);
            (pid, pid.map(|pid| (regex, pid)), slots)
        } else if let Some((pid, start)) = found() {
            let one = self.own_regex(pid)?;
            let mut slots = super::scratch::slots(one.group_info().slot_len());
            let at = Input::new(input).range(start..).anchored(Anchored::Yes);
            let own = one.search_slots(&at, &mut slots);
            let pid = PatternID::new_unchecked(pid);
            (Some(pid), own.map(|own| (one, own)), slots)
        } else {
            (None, None, super::scratch::slots(0))
        };
        let (Some(pid), Some(shape)) = (pid, shape) else {
            return Ok(None);
        };
        if self.keeps(pid.as_usize(), Some(shape), &slots, input) {
            return Ok(Some(Answer::Slots { pid, shape, slots }));
        }
        if matches!(place, Place::Spent(..)) {
            return Err(super::backtrack::spent());
        }
        let start = group_span(Some(shape), &slots, 0).map_or(0, |m| m.start);
        self.refused(input, start)
    }

    /// Whether the regex's answer for pattern `pid`, in `slots`, keeps every
    /// edge check its path made.
    fn keeps(
        &self,
        pid: usize,
        shape: Option<(&Regex, PatternID)>,
        slots: &[Option<NonMaxUsize>],
        input: &[u8],
    ) -> bool {
        let c = &self.checks[pid];
        c.groups.is_empty()
            || (!c.repeated
                && c.groups.iter().all(|&(g, edge)| {
                    group_span(shape, slots, g).is_none_or(|s| edge.holds(input, s.start))
                }))
    }

    /// The leftmost match from `start` on, a tie going to the pattern listed
    /// first: fancy-regex's for a pattern with a lookaround, the linear
    /// engine's for one without. Each pattern searches once, so the record's
    /// backtracks stay within [`RECORD_BACKTRACKS`].
    fn refused(&self, input: &[u8], start: usize) -> Result<Option<Answer<'_>>, ParseError> {
        let mut best: Option<Answer<'_>> = None;
        for (q, c) in self.checks.iter().enumerate() {
            // In a list the pattern's own regex says where it can match first,
            // in one pass, which most patterns can't anywhere.
            let from = match &self.list {
                None => start,
                Some(list) if list.rejects(q, input) => continue,
                Some(_) => {
                    let rest = Input::new(input).range(start..);
                    let Some(m) = self.own_regex(q)?.search(&rest) else {
                        continue;
                    };
                    m.start()
                }
            };
            if best.as_ref().is_some_and(|b| b.start() <= from) {
                continue;
            }
            let found = if c.groups.is_empty() {
                let one = match self.fallback.each {
                    Some(_) => self.own_regex(q)?,
                    None => self.regex.engine(input.len()),
                };
                let mut slots = super::scratch::slots(one.group_info().slot_len());
                let at = Input::new(input).range(from..);
                one.search_slots(&at, &mut slots).map(|own| Answer::Slots {
                    pid: PatternID::new_unchecked(q),
                    shape: (one, own),
                    slots,
                })
            } else {
                let fancy = c.fancy.as_ref().ok_or_else(|| ParseError::Other {
                    class: ErrorClass::Malformed,
                    source: "a pattern with no lookaround reading".into(),
                })?;
                fancy.search_from(input, from)?.map(Answer::Fancy)
            };
            let Some(found) = found else { continue };
            if best.as_ref().is_none_or(|b| found.start() < b.start()) {
                let first = found.start() == start;
                best = Some(found);
                // No later pattern can start sooner, and a tie is this one's.
                if first {
                    break;
                }
            }
        }
        Ok(best)
    }

    /// Linear pattern `pid`'s own regex, for a list, built now by the first
    /// record that needs it.
    fn own_regex(&self, pid: usize) -> Result<&Regex, ParseError> {
        self.fallback.built[pid]
            .get_or_init(|| self.build_own_regex(pid))
            .as_ref()
            .map_err(|(class, why)| ParseError::Other {
                class: *class,
                source: why.clone().into(),
            })
    }

    /// Linear pattern `pid`'s own regex, under the combined regex's NFA bound
    /// and syntax.
    #[cold]
    #[inline(never)]
    fn build_own_regex(&self, pid: usize) -> Result<Regex, (ErrorClass, String)> {
        #[cfg(test)]
        OWN_BUILDS.with(|n| n.set(n.get() + 1));
        Regex::builder()
            .configure(
                regex_automata::meta::Config::new()
                    .utf8_empty(false)
                    .nfa_size_limit(self.fallback.each)
                    .dfa(false),
            )
            .syntax(self.fallback.syntax)
            .build(&self.regexes[self.checks[pid].index])
            .map_err(|e| (crate::sub::strmatch::regex_error_class(&e), e.to_string()))
    }
}

/// The backtracks one record's fancy-regex searches share, on both tiers:
/// fancy-regex's default for one search. It counts backtracks, not every
/// step a search takes, so a search's time is bounded by its length too.
const RECORD_BACKTRACKS: usize = 1_000_000;

/// [`RECORD_BACKTRACKS`] for the grok crate's stand-in, as many as Oniguruma
/// takes from one start.
const EXACT_BACKTRACKS: usize = 10_000_000;

#[cfg(test)]
thread_local! {
    /// Records this thread ran regex-first because the shadow switched.
    pub(super) static REGEX_FIRST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The lazy DFA pair reports a miss on every line it finds a match in.
    pub(super) static DIRECT_LIES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Lists take their combined DFA as worn out.
    pub(super) static WORN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The backtracks each search gets, in place of the record's share.
    pub(super) static BACKTRACKS: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    /// Patterns' own regexes this thread built.
    pub(super) static OWN_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A linear pattern's answer.
enum Answer<'g> {
    /// The linear engine's: pattern `pid` on the combined regex, its slots
    /// laid out as `shape`'s.
    Slots {
        pid: PatternID,
        shape: (&'g Regex, PatternID),
        slots: crate::sub::core::lease::Lease<Vec<Option<NonMaxUsize>>>,
    },
    /// Fancy-regex's, for a pattern with a lookaround.
    Fancy(Hit<'g>),
}

impl Answer<'_> {
    fn start(&self) -> usize {
        match self {
            Self::Slots { shape, slots, .. } => {
                group_span(Some(*shape), slots, 0).map_or(0, |m| m.start)
            }
            Self::Fancy(hit) => hit.start,
        }
    }

    /// Its start and its pattern's place in the list.
    fn place(&self, grok: &Grok) -> (usize, usize) {
        match self {
            Self::Slots { pid, .. } => (self.start(), grok.checks[pid.as_usize()].index),
            Self::Fancy(hit) => (hit.start, hit.index),
        }
    }
}

/// One linear pattern's lookarounds, which the linear engine reads as empty
/// groups.
struct Checks {
    /// Its place in the list.
    index: usize,
    /// Each lookaround's group, by index, with the check it stands for.
    groups: Vec<(usize, Edge)>,
    /// A group sits inside a repeat, where the slots keep only the last pass,
    /// so no answer of the regex's can be shown to keep the checks.
    repeated: bool,
    /// The pattern on fancy-regex, with its lookarounds as written, for an
    /// answer that fails a check. Built with the parser, so a pattern
    /// fancy-regex refuses fails the build and not a record.
    fancy: Option<Pattern>,
}

impl Checks {
    /// Each linear pattern's, `linear` their places in the list, `hirs` each
    /// pattern in the list parsed, a search taking `limit` backtracks.
    ///
    /// # Errors
    ///
    /// [`GrokBuildError::Regex`] for a pattern fancy-regex doesn't compile.
    fn each(
        regex: &Regex,
        linear: &[usize],
        expanded: &[Expanded],
        hirs: &[Option<&Hir>],
        mut rendered: Vec<Option<Expanded>>,
        limit: usize,
    ) -> Result<Vec<Self>, GrokBuildError> {
        linear
            .iter()
            .enumerate()
            .map(|(pid, &i)| {
                Self::new(
                    regex,
                    pid,
                    i,
                    &expanded[i],
                    hirs[i],
                    rendered[i].take(),
                    limit,
                )
            })
            .collect()
    }

    /// Linear pattern `pid` on `regex`, pattern `index` in the list, `hir`
    /// its expansion parsed.
    fn new(
        regex: &Regex,
        pid: usize,
        index: usize,
        expanded: &Expanded,
        hir: Option<&Hir>,
        rendered: Option<Expanded>,
        limit: usize,
    ) -> Result<Self, GrokBuildError> {
        let groups: Vec<(usize, Edge)> = regex
            .group_info()
            .pattern_names(PatternID::new_unchecked(pid))
            .enumerate()
            .filter_map(|(g, name)| {
                let k: usize = name?.strip_prefix('e')?.parse().ok()?;
                Some((g, *expanded.edges.get(k)?))
            })
            .collect();
        let repeated = !groups.is_empty()
            && hir.is_some_and(|hir| {
                let at: Vec<usize> = groups.iter().map(|&(g, _)| g).collect();
                repeats_an_edge(hir, &at, false)
            });
        let fancy = rendered
            .filter(|_| !groups.is_empty())
            .map(|e| Pattern::new(index, &e, limit))
            .transpose()
            .map_err(|e| GrokBuildError::Regex(e))?;
        Ok(Self {
            index,
            groups,
            repeated,
            fancy,
        })
    }
}

/// Whether an edge group, a capture whose index is in `edges`, in order, sits
/// inside a repeat of more than one pass in `hir`.
fn repeats_an_edge(hir: &regex_syntax::hir::Hir, edges: &[usize], inside: bool) -> bool {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Capture(c) => {
            (inside && usize::try_from(c.index).is_ok_and(|i| edges.binary_search(&i).is_ok()))
                || repeats_an_edge(&c.sub, edges, inside)
        }
        HirKind::Repetition(r) => repeats_an_edge(&r.sub, edges, inside || r.max != Some(1)),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => {
            subs.iter().any(|h| repeats_an_edge(h, edges, inside))
        }
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => false,
    }
}

/// Group `i`'s span, where the search that filled `slots` matched it.
fn group_span(
    shape: Option<(&Regex, PatternID)>,
    slots: &[Option<regex_automata::util::primitives::NonMaxUsize>],
    i: usize,
) -> Option<Range<usize>> {
    let (regex, pid) = shape?;
    let (start, end) = regex.group_info().slots(pid, i)?;
    Some(slots.get(start).copied()??.get()..slots.get(end).copied()??.get())
}

/// Fail on a pattern kept off native steps when `strict`, else log it.
fn report_blocked(
    name: &str,
    strict: bool,
    blocked: &[Option<&'static str>],
) -> Result<(), GrokBuildError> {
    for (index, reason) in blocked.iter().enumerate() {
        if let Some(reason) = *reason {
            if strict {
                return Err(GrokBuildError::NotNative {
                    index,
                    reason,
                    hint: hint(reason),
                });
            }
            summarise(name, index, reason);
        }
    }
    Ok(())
}

/// A rewrite that would lower a pattern blocked for `reason`.
fn hint(reason: &str) -> &'static str {
    match reason {
        "a field that can end where the next step starts" => {
            "Put a literal between them that the first field can't hold, or use a field that stops there"
        }
        "regex syntax outside a reference" | "an escape that isn't a literal" => {
            "Write the class or repetition as a grok field such as %{NOTSPACE} or %{DATA}"
        }
        "a number the next step could make give back digits" => {
            "Put a literal between them that a number can't hold, or opt the pattern into backtracking"
        }
        "a character written as its code" => "Write the character itself",
        "a repeated group" => "Repeat a field instead of a group, or keep it on the regex",
        "a pattern that runs on the backtracking engine" => {
            "Drop the backtracking opt-in, or rewrite the pattern without lookaround or a backreference"
        }
        "an unanchored pattern that starts with a run" => {
            "Anchor it with ^, or start it with a literal or a field"
        }
        _ => "Keep it on the regex, or split the pattern",
    }
}

/// Say once per process, for the first ten patterns, that one runs on the
/// regex. Past ten it's a debug line.
#[cfg_attr(
    not(feature = "tracing"),
    allow(
        unused_variables,
        clippy::missing_const_for_fn,
        reason = "the body is the tracing call"
    )
)]
fn summarise(parser: &str, index: usize, reason: &'static str) {
    #[cfg(feature = "tracing")]
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static TOLD: AtomicUsize = AtomicUsize::new(0);
        if TOLD.fetch_add(1, Ordering::Relaxed) < 10 {
            tracing::warn!(
                parser,
                pattern = index,
                blocked = reason,
                hint = hint(reason),
                "grok pattern runs on the regex"
            );
        } else {
            tracing::debug!(
                parser,
                pattern = index,
                blocked = reason,
                "grok pattern runs on the regex"
            );
        }
    }
}

/// Once per process, that a pattern built at run time could be compiled in.
#[cfg_attr(
    not(feature = "tracing"),
    allow(
        unused_variables,
        clippy::missing_const_for_fn,
        reason = "the body is the tracing call"
    )
)]
fn suggest_compiling(parser: &str) {
    #[cfg(feature = "tracing")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static TOLD: AtomicBool = AtomicBool::new(false);
        if TOLD.swap(true, Ordering::Relaxed) {
            tracing::debug!(parser, "grok pattern could be compiled with grok!");
        } else {
            tracing::warn!(
                parser,
                "grok pattern could be compiled with grok!, which skips the step interpreter"
            );
        }
    }
}

/// Per capture group plus one, the share of the `meta_captures` row's byte rate
/// a grok regex pays, fitted over the corpus patterns.
const REGEX_RATE_PER_GROUP: f32 = 0.8;

/// A pattern on the regex with `groups` capture groups, group 0 included:
/// the `meta_captures` row's fixed cost, its byte rate scaled by the groups,
/// and the DFA's reject for a miss.
fn regex_priced(groups: usize) -> Option<Cost> {
    use crate::sub::grok::cost::of;
    let (meta, dfa) = (of("meta_captures")?, of("lazy_dfa_find")?);
    #[allow(clippy::cast_precision_loss, reason = "a group count far below 2^24")]
    let scale = REGEX_RATE_PER_GROUP * (groups as f32 + 1.0);
    Some(Cost::new(
        Linear::new(meta.hit.fixed_ns, meta.hit.ns_per_byte * scale),
        dfa.miss,
    ))
}

/// Steps `grok.base`'s pattern runs, and how many more `grok.steps`'s does.
const BASE_STEPS: usize = 1;
const STEPS_ROW_EXTRA: f32 = 31.0;

/// A plan's cost from the table's `grok.*` and `field.*` rows: the base, each
/// step past it, each field and each settled end, and per byte the last
/// open-ended step's rate. A miss on a plan that starts at zero fails at its
/// first step. Any other runs the DFA over the line.
fn priced(t: &Terms, at_start: bool) -> Option<Cost> {
    use crate::sub::grok::cost::of;
    let (base, steps) = (of("grok.base")?, of("grok.steps")?);
    let (settled, unsettled, run) = (of("grok.settled")?, of("grok.unsettled")?, of("grok.run")?);
    let per_step = ((steps.hit.fixed_ns - base.hit.fixed_ns) / STEPS_ROW_EXTRA).max(0.0);
    let settle = (settled.hit.fixed_ns - unsettled.hit.fixed_ns).max(0.0);
    #[allow(
        clippy::cast_precision_loss,
        reason = "step and field counts are far below 2^24"
    )]
    let mut fixed = (t.steps.saturating_sub(BASE_STEPS) as f32).mul_add(
        per_step,
        (t.settled as f32).mul_add(settle, base.hit.fixed_ns),
    );
    for c in t.fields.iter().filter_map(|f| of(&format!("field.{f}"))) {
        fixed += c.hit.fixed_ns;
    }
    let tail = match t.tail {
        None => 0.0,
        Some(Tail::Line) => of("memchr")?.hit.ns_per_byte,
        Some(Tail::Class) => run.hit.ns_per_byte,
        Some(Tail::Field(f)) => of(&format!("field.{f}")).map_or(0.0, |c| c.hit.ns_per_byte),
    };
    let per_byte = base.hit.ns_per_byte + tail;
    let miss = if at_start {
        base.miss
    } else {
        let dfa = of("lazy_dfa_find")?.miss;
        Linear::new(base.miss.fixed_ns + dfa.fixed_ns, dfa.ns_per_byte)
    };
    Some(Cost::new(Linear::new(fixed, per_byte), miss))
}

#[cfg(test)]
mod score_tests {
    use super::*;

    /// Updates from 16 threads to one score all land: each hit adds its
    /// bonus to the value as it stands, so none is lost to another thread's
    /// write.
    #[test]
    fn updates_from_competing_threads_all_land() {
        const THREADS: i32 = 16;
        for _ in 0..200 {
            let native = Native {
                plans: Vec::new(),
                at_start: true,
                every: true,
                captures: Vec::new(),
                score: AtomicI32::new(-SCORE_MAX),
            };
            let start = std::sync::Barrier::new(THREADS as usize);
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| {
                        start.wait();
                        native.score(Went::First);
                    });
                }
            });
            assert_eq!(
                native.score.load(Ordering::Relaxed),
                (-SCORE_MAX + THREADS * SCORE_HIT).min(SCORE_MAX)
            );
        }
    }
}
