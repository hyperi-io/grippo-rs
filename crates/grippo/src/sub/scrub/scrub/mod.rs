// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/mod.rs
// Purpose:   Find and redact secrets with gitleaks rules and answers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Secret detection and redaction with gitleaks' rules and gitleaks' answers.
//!
//! Each rule's keywords go into one overlapping signature set over the
//! lower-cased text, so text that names no keyword runs no regex. A table of
//! the keywords' first three bytes rules most clean text out before the set
//! runs. A rule's
//! regex runs ASCII-only, as RE2 does. Its secret is the configured capture
//! group, else the first non-empty one, else the whole match. A secret at or
//! under the rule's entropy is dropped, and so is one an allowlist matches.

mod classes;
mod closed;
mod command;
mod config;
pub mod field;
mod held;
#[cfg(feature = "scrub-json")]
mod json;
mod logfp;
mod pii;
mod policy;
mod prefix;
mod record;
mod redact;
mod report;
mod rule;
mod rules;
mod scope;
mod target;
mod walk;
mod written;

use std::borrow::{Borrow, Cow};
use std::ops::{ControlFlow, Range};

use crate::sub::core::ErrorClass;
use crate::sub::core::lease;
use crate::sub::kernel::kernel::pool::Guard;
use regex_automata::util::captures::Captures;
use thiserror::Error;

pub use config::{
    AllowlistConfig, BUNDLED, CommandSpec, GITLEAKS, PiiConfig, RuleConfig, RuleSpec,
};
pub use logfp::{LogFp, UnknownLogFp};
pub use policy::PolicyBuilder;
pub use record::JsonBytes;
#[cfg(feature = "parse")]
pub use record::LayeredBytes;
#[cfg(feature = "xml")]
pub use record::XmlBytes;
pub use redact::{HASH_ALGORITHM, HashKey, MIN_HASH_KEY, Redaction};
pub use report::{Entry, FindKind, Layer, Report, RuleId};
pub use rules::{ScrubRules, ScrubRulesBuilder};
pub use target::{Scrub, TextBytes};

use crate::sub::scrub::path::keys;
#[cfg(feature = "parse")]
use crate::sub::scrub::record::FieldsAt;
use crate::sub::scrub::record::{KeyPath, Name, NameKeys};
use crate::sub::scrub::strmatch::{SignatureError, SignatureScratch};
use field::CredentialMatcher;
use logfp::{Unit, UnitOf};
use prefix::Fold;
use redact::Redactor;
use report::RuleMeta;
use rule::{Allow, Allows, Outcome};
use rules::Compiled;
use scope::ScopeLevels;
use written::{Held, Written};

/// Why a scrubber didn't build.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ScrubError {
    /// The rule config isn't valid TOML for a gitleaks config.
    #[error("scrub: the rule config doesn't parse: {0}")]
    Config(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// An allowlist doesn't build: the config's global one, or one the
    /// caller gave for every rule or for some.
    #[error("scrub: an allowlist doesn't build: {reason}")]
    Allowlist {
        /// What failed.
        reason: String,
        /// [`ErrorClass::Limit`] for a regex over the engine's size or
        /// nesting limit, else [`ErrorClass::Malformed`].
        class: ErrorClass,
    },
    /// [`Strictness::Strict`] and a rule or field path would be skipped.
    #[error("scrub: {target} can't run: {reason}")]
    Skipped {
        /// What would be left out.
        target: SkipTarget,
        /// Why.
        reason: SkipReason,
    },
    /// A rule id in a builder list that no rule has.
    #[error("scrub: unknown rule ids: {}", unknown_names(.unknown))]
    UnknownRules {
        /// Each id and the list it was in, in the order the lists are read.
        unknown: Vec<UnknownRule>,
    },
    /// A PII region no row names.
    #[error("scrub: unknown PII region {region:?}, known: {known}")]
    UnknownRegion {
        /// The region as given.
        region: String,
        /// The regions there are, comma-separated.
        known: String,
    },
    /// A credential term with no letter or digit, which no name could spell.
    #[error("scrub: the credential term {term:?} has no letter or digit to match")]
    CredentialTerm {
        /// The term as given.
        term: String,
    },
    /// `allow_rules` names the credential-field rule, which takes no
    /// allowlist.
    #[error("scrub: allow_rules names \"credential-field\", which takes no allowlist")]
    FieldRuleAllowlist,
    /// A policy asks for a layer its [`ScrubRules`] didn't compile.
    #[error("scrub: the policy runs layers the rules weren't compiled with")]
    LayersNotCompiled {
        /// The layers the policy asked for.
        asked: Layers,
        /// The layers the rules hold.
        compiled: Layers,
    },
    /// More PII checks than a build tells apart, as a region set can add.
    #[error("scrub: {checks} PII checks, more than the {most} a build runs")]
    TooManyPiiChecks {
        /// The checks the build would run.
        checks: usize,
        /// The most it runs.
        most: usize,
    },
    /// A built-in PII pattern didn't compile.
    #[error("scrub: a built-in PII pattern doesn't compile: {source}")]
    Builtin {
        /// The engine's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The keyword set didn't build.
    #[error(transparent)]
    Keywords(#[from] SignatureError),
}

/// Why a rule was left out of a build.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SkipReason {
    /// It matches on a file path, which text has none of.
    #[error("it matches on a file path")]
    PathGated,
    /// It has no regex.
    #[error("it has no regex")]
    NoRegex,
    /// Its regex or one of its allowlist regexes doesn't compile.
    #[error("a regex doesn't compile: {0}")]
    BadRegex(String),
    /// Its regex or one of its allowlists is over the engine's size or
    /// nesting limit.
    #[error("a regex is too large to compile: {0}")]
    TooLarge(String),
    /// A field exception path is empty, has an empty segment, or has a `*`
    /// other than a whole last segment.
    #[error("the field path is malformed")]
    BadFieldPath,
    /// Its command rule names no program, mixes its two places, or sits
    /// beside a regex.
    #[error("the command rule is malformed: {0}")]
    BadCommand(String),
    /// Its secret group is past the last group its regex has.
    #[error("secret group {group} is past the regex's {groups} groups")]
    NoSecretGroup {
        /// The configured group.
        group: usize,
        /// The groups the regex has, not counting the whole match.
        groups: usize,
    },
}

impl SkipReason {
    /// The reason for a regex that didn't compile, by the failure's class.
    pub(crate) fn of(class: ErrorClass, reason: String) -> Self {
        if class == ErrorClass::Limit {
            Self::TooLarge(reason)
        } else {
            Self::BadRegex(reason)
        }
    }
}

/// What a build left out: a config rule or a field path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipTarget {
    /// A config rule, by id.
    Rule(String),
    /// A path given to [`PolicyBuilder::except_fields`] or
    /// [`PolicyBuilder::only_fields`].
    FieldPath(String),
}

impl SkipTarget {
    /// The rule id or the field path.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Rule(id) | Self::FieldPath(id) => id,
        }
    }

    /// `rule` or `field_path`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rule(_) => "rule",
            Self::FieldPath(_) => "field_path",
        }
    }
}

impl std::fmt::Display for SkipTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rule(id) => write!(f, "rule {id:?}"),
            Self::FieldPath(path) => write!(f, "field path {path:?}"),
        }
    }
}

/// A rule or field path left out of a build, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Skipped {
    /// What was left out.
    pub target: SkipTarget,
    /// Why.
    pub reason: SkipReason,
}

/// The builder list a rule id came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleList {
    /// [`ScrubRulesBuilder::only_rules`].
    Only,
    /// [`ScrubRulesBuilder::without_rules`].
    Without,
    /// [`PolicyBuilder::allow_rules`].
    Allow,
    /// [`PolicyBuilder::observe_rules`].
    Observe,
}

impl RuleList {
    /// The builder method's name: `only_rules`, `without_rules`,
    /// `allow_rules` or `observe_rules`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Only => "only_rules",
            Self::Without => "without_rules",
            Self::Allow => "allow_rules",
            Self::Observe => "observe_rules",
        }
    }
}

/// A rule id that no rule has, and the list it was in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownRule {
    /// The list.
    pub list: RuleList,
    /// The id as given.
    pub id: String,
}

fn unknown_names(unknown: &[UnknownRule]) -> String {
    let named: Vec<String> = unknown
        .iter()
        .map(|u| format!("{} names {:?}", u.list.as_str(), u.id))
        .collect();
    named.join(", ")
}

/// What a `gitleaks:allow` on a line does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllowMarker {
    /// Nothing: in log text, whoever writes part of a line controls it.
    #[default]
    Ignore,
    /// The secret layer skips the line, as gitleaks does for source code.
    Honour,
}

/// What a build does with a rule it can't run. A rule gated on a file path,
/// which text never has, is listed in [`Scrubber::skipped`] either way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Strictness {
    /// Leave it out and list it in [`Scrubber::skipped`].
    Lenient,
    /// Fail the build with [`ScrubError::Skipped`].
    #[default]
    Strict,
}

/// One secret found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding<'s> {
    /// The rule's id.
    pub rule: &'s str,
    /// The whole regex match.
    pub matched: Range<usize>,
    /// The secret within the text.
    pub secret: Range<usize>,
}

/// The report row and token stem of a value redacted for its field name.
pub const FIELD_RULE: &str = "credential-field";

/// The stem of the token a redaction by rule `id` writes: `credit-card`
/// gives `CREDIT_CARD`, written as `[CREDIT_CARD_REDACTED]` or, hashed, as
/// `[CREDIT_CARD_<32 hex>]`.
#[must_use]
pub fn rule_token(id: &str) -> String {
    RuleMeta::new(id, Layer::Secret).token.into()
}

/// The id of every default PII check, in the order they run. `phone` is
/// there only with `scrub-phone`. A region's checks run only once
/// [`ScrubRulesBuilder::regions`] names it.
pub const PII_RULES: &[&str] = &[
    "credit-card",
    "iban",
    "email",
    #[cfg(feature = "scrub-phone")]
    "phone",
];

/// Every region [`ScrubRulesBuilder::regions`] and the config's
/// `pii.regions` take, each adding its own PII checks.
pub const PII_REGIONS: &[&str] = &["au"];

/// Every rule id a build from `config` accepts, with its layer.
///
/// The config's rules come first, then every PII check, a region's too, then [`FIELD_RULE`]
/// under the field and text layers. It reads no regex, so a caller checks its
/// ids against it without a build.
pub fn known_rules(config: &RuleConfig) -> impl Iterator<Item = RuleId<'_>> {
    let secret = config.rules.iter().map(|r| RuleId {
        id: &r.id,
        layer: Layer::Secret,
    });
    let pii = pii::ROWS.iter().map(|row| RuleId {
        id: row.id,
        layer: Layer::Pii,
    });
    let field = [Layer::Field, Layer::Text].into_iter().map(|layer| RuleId {
        id: FIELD_RULE,
        layer,
    });
    secret.chain(pii).chain(field)
}

/// The layers a scrubber runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layers(u8);

impl Layers {
    /// gitleaks' rules over the value.
    pub const SECRET: Self = Self(1);
    /// A credential field name redacts its whole value.
    pub const FIELD: Self = Self(2);
    /// Card numbers, IBANs, emails, phone numbers and a region's national
    /// ids, each confirmed by its own check.
    pub const PII: Self = Self(4);
    /// Credential pairs in free text: the value after `password=`,
    /// `Authorization:` and the like, URL passwords, bearer tokens, signed
    /// URL parameters and a header value an error quotes as refused. Counted
    /// as [`FIELD_RULE`] on its own row.
    pub const TEXT: Self = Self(8);
    /// Every layer.
    pub const ALL: Self = Self(15);

    /// Both sets of layers.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// These layers less `other`'s.
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// `true` when every layer here is also in `other`.
    #[must_use]
    pub const fn within(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// `true` when `layer` runs.
    #[must_use]
    pub const fn runs(self, layer: Layer) -> bool {
        let bit = match layer {
            Layer::Secret => Self::SECRET.0,
            Layer::Field => Self::FIELD.0,
            Layer::Pii => Self::PII.0,
            Layer::Text => Self::TEXT.0,
        };
        self.0 & bit != 0
    }
}

/// A field path a scrub leaves alone: its keys as [`crate::sub::scrub::path`] writes a
/// name, exact, or ending `.*` for every field below.
#[derive(Debug, Clone)]
struct FieldException {
    segments: Vec<String>,
    /// Each segment as a credential name is compared, for a scope.
    compared: Vec<String>,
    below: bool,
}

impl FieldException {
    /// `None` for an empty path, an empty segment, a bare `*`, a `*`
    /// anywhere but a whole last segment, or text [`crate::sub::scrub::path::Path::parse`]
    /// rejects, such as an unclosed `["`.
    fn new(path: &str) -> Option<Self> {
        let (path, below) = path.strip_suffix(".*").map_or((path, false), |p| (p, true));
        crate::sub::scrub::path::Path::parse(path).ok()?;
        let segments: Vec<String> = keys(path).map(Cow::into_owned).collect();
        let bad = segments.iter().any(|s| s.is_empty() || s.contains('*'));
        let compared = segments
            .iter()
            .map(|s| field::key_skeleton(s).into_owned())
            .collect();
        (!bad).then_some(Self {
            segments,
            compared,
            below,
        })
    }

    fn covers(&self, path: &[&str]) -> bool {
        self.covers_in(path, &[])
    }

    /// [`FieldException::covers`] for the path `head` then `tail`.
    fn covers_in(&self, head: &[&str], tail: &[&str]) -> bool {
        let (n, len) = (self.segments.len(), head.len() + tail.len());
        let len_fits = if self.below { len > n } else { len == n };
        len_fits && self.starts(head, tail)
    }

    /// Whether this path names a field strictly below the path `head` then
    /// `tail`.
    fn lies_below_in(&self, head: &[&str], tail: &[&str]) -> bool {
        let (n, len) = (self.segments.len(), head.len() + tail.len());
        (n > len || (self.below && n == len)) && self.starts(head, tail)
    }

    /// Whether this path and the path `head` then `tail` agree as far as the
    /// shorter runs.
    fn starts(&self, head: &[&str], tail: &[&str]) -> bool {
        let path = head.iter().chain(tail);
        self.segments.iter().zip(path).all(|(a, b)| a == b)
    }

    /// Where `path` sits against this path taken as a scope. `a.*` holds the
    /// fields below `a`, not `a` itself, as it does for an exception. Where
    /// either is past ASCII, a key matches a segment whose skeleton it shares,
    /// so a scope reaches a key in any Unicode normal form.
    fn scope(&self, path: &[&str]) -> Scope {
        let shared = self
            .segments
            .iter()
            .zip(&self.compared)
            .zip(path)
            .all(|((a, skeleton), b)| a == b || same_skeleton(a, skeleton, b));
        let n = self.segments.len();
        match path.len().cmp(&n) {
            _ if !shared => Scope::Out,
            std::cmp::Ordering::Less => Scope::Above,
            std::cmp::Ordering::Equal if self.below => Scope::Above,
            std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => Scope::In,
        }
    }
}

/// Whether `key` matches the scope segment `segment`, whose skeleton is
/// `skeleton`, by skeleton: only where either is past ASCII.
#[inline]
fn same_skeleton(segment: &str, skeleton: &str, key: &str) -> bool {
    !(segment.is_ascii() && key.is_ascii()) && skeleton_of(key) == skeleton
}

/// `key`'s skeleton, which allocates for a key past ASCII.
#[inline(never)]
fn skeleton_of(key: &str) -> Cow<'_, str> {
    field::key_skeleton(key)
}

/// Where a value's path sits against a scrubber's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// At or below a scoped path: scrubbed.
    In,
    /// Above a scoped path: left alone, its members walked.
    Above,
    /// Neither: left alone with all its members.
    Out,
}

/// A policy over [`ScrubRules`]: what a scrub does with a find, and where it
/// looks.
///
/// It holds the layers it runs, the credential terms, the exceptions and
/// scope, the redaction, the caller's allowlists and the observe list. The
/// compiled rules sit behind [`ScrubRules`], so a scrubber is cheap to build
/// and to drop, and every policy over the same rules shares one
/// [`ScrubScratch`] and [`Report`]. Build it with [`ScrubRules::policy`], or
/// with [`Scrubber::new`] for the default policy over a config's rules.
#[derive(Debug)]
pub struct Scrubber {
    rules: ScrubRules,
    layers: Layers,
    redactor: Redactor,
    credentials: CredentialMatcher,
    exceptions: Vec<FieldException>,
    /// The paths scrubbed, with everything below them: every path when empty.
    scope: Vec<FieldException>,
    /// The caller's global allowlists, beside the config's.
    global: Vec<Allow>,
    /// Per compiled rule, the caller's allowlists for it.
    rule_allow: Vec<Vec<Allow>>,
    /// Per PII check, the caller's allowlists for it.
    pii_allow: Vec<Vec<Allow>>,
    /// Per report row, `true` when its finds are counted and left alone.
    observe: Box<[bool]>,
    allow_marker: AllowMarker,
    /// The [`LogFp`] members checked as any other value.
    log_fp: logfp::LogFps,
    /// What the text layer writes in place of a value.
    pair_token: String,
    /// Under hash redaction, one token the text layer writes, as long as
    /// every other, so a later pass knows them.
    pair_keyed: Option<String>,
    /// Every token a scrub writes is plain ASCII, so text that is plain stays so.
    tokens_plain: bool,
    /// The rules' skips, then the field paths this policy couldn't read.
    skipped: Vec<Skipped>,
    /// This policy's id, so levels another placed are read again.
    policy: u64,
}

/// A secret found during a scrub: rule index and where.
#[derive(Debug, Clone)]
struct Hit {
    rule: usize,
    secret: Range<usize>,
}

/// Per-thread buffers, reused across calls.
///
/// A scratch belongs to the [`ScrubRules`] that made it, so it serves every
/// [`Scrubber`] over them. One from other rules is replaced on first use.
pub struct ScrubScratch {
    owner: u64,
    lower: Vec<u8>,
    /// The text the rules read, its white space past ASCII written as ASCII spaces.
    spaced: Vec<u8>,
    hits: SignatureScratch,
    /// The rules a scan runs, in rule order.
    run: Vec<usize>,
    /// The rules a value's name is read before it for, in rule order.
    named: Vec<usize>,
    /// A nested value's key path joined with `_`, lent out while its name is read.
    joined: String,
    /// Where a rule's keywords start in the text it runs over.
    keyword_hits: Vec<usize>,
    /// Each keyword hit of a rule that reads them, as the rule and the start.
    gate_hits: Vec<(usize, usize)>,
    caps: Vec<Captures>,
    found: Vec<Hit>,
    number: String,
    spellings: field::Spellings,
    /// Whether the text [`Scrubber::plainly`] hands on may hold a terminal
    /// code or an escaped line break, so its layers read it through a shadow.
    coded: bool,
    /// How many held JSON documents the text being read sits in.
    held_depth: u8,
    pii_seen: regex_automata::PatternSet,
    keys: KeyMemo,
    /// A record walk's index stack.
    stack: Vec<usize>,
    /// A record walk's key path, empty between calls.
    path: Vec<&'static str>,
    /// A record walk's PII context words, empty between calls.
    context: Vec<walk::InForce<'static>>,
    /// A record walk's credential lists and objects opened for an exception,
    /// empty between calls.
    opened: Vec<walk::Opened<'static>>,
    /// A raw JSON record's values, empty between calls.
    events: Vec<walk::Event<'static, &'static str>>,
    /// A `serde_json::Value`'s values, empty between calls.
    #[cfg(feature = "scrub-json")]
    value_events: Vec<walk::Event<'static, (usize, &'static serde_json::Value)>>,
    /// The values of a `serde_json::Value` still to read, empty between calls.
    #[cfg(feature = "scrub-json")]
    value_todo: Vec<json::Todo<'static>>,
    /// A parser record's values, empty between calls.
    #[cfg(feature = "parse")]
    fields_events: Vec<walk::Event<'static, FieldsAt<'static>>>,
    /// The events a record's edits leave, empty between calls.
    left: Vec<usize>,
    json: crate::sub::scrub::record::WalkBufs,
    /// A record rewritten in place is spliced here, then copied back.
    spliced: Vec<u8>,
    /// The names a record holds outside its values.
    names: Names,
    /// The names and other text a record walk holds outside its nodes, for
    /// the unit a [`LogFp`] exemption reads. Empty between calls.
    unit_names: walk::UnitNames,
    /// The counts of each record being scrubbed, one report a call in
    /// progress, added to the caller's report only when its call succeeds.
    pending: Vec<Report>,
    /// A text call's shadow blanks, lent to its [`Written`] so their buffers outlive the call.
    blanks: field::BlankCache,
}

impl std::fmt::Debug for ScrubScratch {
    /// Buffer sizes only: the buffers hold the last record's text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrubScratch")
            .field("lower_capacity", &self.lower.capacity())
            .field("rules", &self.caps.len())
            .finish_non_exhaustive()
    }
}

impl ScrubScratch {
    /// Keep a name [`Scrubber::secret_name`] joined, so the next join reuses its buffer.
    fn give_back(&mut self, name: Cow<'_, str>) {
        if let Cow::Owned(name) = name
            && name.capacity() > self.joined.capacity()
        {
            self.joined = name;
        }
    }

    fn new(c: &Compiled) -> Self {
        Self {
            owner: c.id,
            lower: Vec::new(),
            spaced: Vec::new(),
            hits: c.keywords.scratch(),
            run: Vec::with_capacity(c.rules.len()),
            named: Vec::new(),
            joined: String::new(),
            keyword_hits: Vec::new(),
            gate_hits: Vec::new(),
            caps: c
                .rules
                .iter()
                .map(|r| r.matcher.create_captures())
                .collect(),
            found: Vec::new(),
            number: String::new(),
            spellings: field::Spellings::default(),
            coded: false,
            held_depth: 0,
            pii_seen: c.pii_gate.scratch(),
            keys: KeyMemo::default(),
            stack: Vec::new(),
            path: Vec::new(),
            context: Vec::new(),
            opened: Vec::new(),
            events: Vec::new(),
            #[cfg(feature = "scrub-json")]
            value_events: Vec::new(),
            #[cfg(feature = "scrub-json")]
            value_todo: Vec::new(),
            #[cfg(feature = "parse")]
            fields_events: Vec::new(),
            left: Vec::new(),
            json: crate::sub::scrub::record::WalkBufs::default(),
            spliced: Vec::new(),
            names: Names::default(),
            unit_names: walk::UnitNames::default(),
            pending: Vec::new(),
            blanks: field::BlankCache::default(),
        }
    }

    /// Drops each buffer a record grew past [`lease::KEEP_BYTES`], before the
    /// scratch goes back to a pool.
    fn trim(&mut self) {
        lease::trim(&mut self.lower);
        lease::trim(&mut self.spaced);
        self.hits.trim(HITS_KEPT);
        lease::trim(&mut self.joined);
        lease::trim(&mut self.keyword_hits);
        lease::trim(&mut self.gate_hits);
        lease::trim(&mut self.spliced);
        lease::trim(&mut self.found);
        lease::trim(&mut self.named);
        lease::trim(&mut self.stack);
        lease::trim(&mut self.path);
        lease::trim(&mut self.context);
        lease::trim(&mut self.opened);
        lease::trim(&mut self.events);
        #[cfg(feature = "scrub-json")]
        lease::trim(&mut self.value_events);
        #[cfg(feature = "scrub-json")]
        lease::trim(&mut self.value_todo);
        #[cfg(feature = "parse")]
        lease::trim(&mut self.fields_events);
        lease::trim(&mut self.left);
        lease::trim(&mut self.json);
        lease::trim(&mut self.names.lines);
        lease::trim(&mut self.names.fixed);
        lease::trim(&mut self.unit_names);
        lease::trim(&mut self.number);
        lease::trim(&mut self.pending);
        lease::trim(&mut self.keys.words);
        lease::trim(&mut self.keys.joined);
        lease::trim(&mut self.keys.levels);
        self.spellings.trim();
        self.blanks.trim();
    }
}

/// The keyword-gate hits a pooled scratch keeps room for, 48 KiB of them.
const HITS_KEPT: usize = 2048;

/// A pair on loan from the rules' pool. Its scratch is trimmed as it goes
/// back, when the call unwinds as well.
struct Lent<'p>(Guard<'p, (ScrubScratch, Report)>);

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        self.0.0.trim();
    }
}

/// The names a record holds outside its values, each at least as long as
/// the shortest match a rule takes, for the secret layer, and apart the
/// names no write-back can replace that the text or PII layers may change.
#[derive(Debug, Default)]
pub(super) struct Names {
    lines: Lines,
    shortest: usize,
    fixed: Lines,
}

/// Names a line each, and where each ends, as a name can hold a line break.
#[derive(Debug, Default)]
struct Lines {
    lines: Vec<u8>,
    ends: Vec<usize>,
}

impl lease::Scratch for Lines {
    fn clear(&mut self) {
        self.lines.clear();
        self.ends.clear();
    }

    fn room(&self) -> usize {
        lease::Scratch::room(&self.lines) + lease::Scratch::room(&self.ends)
    }
}

impl Lines {
    fn clear(&mut self) {
        lease::Scratch::clear(self);
    }

    fn push(&mut self, name: &[u8]) {
        self.lines.extend_from_slice(name);
        self.ends.push(self.lines.len());
        self.lines.push(b'\n');
    }

    fn each(&self) -> impl Iterator<Item = &[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().map(|&end| end + 1));
        starts
            .zip(&self.ends)
            .filter_map(|(start, &end)| self.lines.get(start..end))
    }
}

impl Names {
    /// Empties the names, to keep those at least `shortest` bytes long.
    fn reset(&mut self, shortest: usize) {
        self.lines.clear();
        self.fixed.clear();
        self.shortest = shortest;
    }

    /// Keeps `name` when it's long enough to hold a match.
    pub(super) fn push(&mut self, name: &[u8]) {
        if name.len() >= self.shortest {
            self.lines.push(name);
        }
    }

    /// Each name kept.
    fn each(&self) -> impl Iterator<Item = &[u8]> {
        self.lines.each()
    }
}

/// The name a value sits under, as the secret layer reads it before the
/// value, the empty name for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct SecretName<'n> {
    read: &'n str,
    /// `read` is a word of a longer name, so a key in it names no digest.
    cut: bool,
    /// The rules that read `read` before the value, in rule order.
    rules: &'n [usize],
}

/// The rules a read of the secret layer runs on a text.
#[derive(Debug, Clone, Copy)]
enum Pick<'r> {
    /// Those whose keyword the text holds.
    Keyed,
    /// Those whose keyword the text holds, a text read as ASCII that a
    /// keyword starts in, with the secret layer on and a scratch for the
    /// rules.
    Started,
    /// These, in rule order, whatever keywords the text holds.
    Only(&'r [usize]),
}

/// Whether a text scrub runs the secret layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Secrets<'n> {
    /// With the name a value sits under read before it as well as without.
    Read(SecretName<'n>),
    /// A name's: the secret layer read it with the record's other names.
    Skip,
}

/// What the FIELD layer did with one value.
enum FieldLayer {
    /// The name isn't a credential, so the other layers run.
    NotCredential,
    /// A credential counted and left, and the other layers run.
    Observed,
    /// A credential left as it is: excepted, or the token already.
    Kept,
    /// A credential and the token written in its place.
    Replaced(Vec<u8>),
}

impl FieldLayer {
    /// The token written, if any.
    fn replaced(self) -> Option<Vec<u8>> {
        match self {
            Self::Replaced(out) => Some(out),
            Self::NotCredential | Self::Observed | Self::Kept => None,
        }
    }
}

/// The runs of the PII checks a token they wrote can anchor, after the
/// first. A second run is the most real text needs.
const PII_ROUNDS: usize = 3;

/// What a read of the secret layer made of a rule's find, the one that masks
/// most first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Masked,
    Digest,
    Low,
    Allowed,
}

/// A PII check's finds that are counted as its last run leaves them.
#[derive(Debug, Clone, Copy, Default)]
struct Tally {
    allowlisted: usize,
    observed: usize,
}

/// The path a value sits under, each part read once, the first time a PII
/// check asks, for every check, and a key `memo` holds not read again.
struct KeyContext<'k, 'm> {
    path: &'k [&'k str],
    c: &'k Compiled,
    memo: &'m mut KeyMemo,
    /// Whether a key may anchor a check, and the last may name a count.
    may: Option<pii::KeyMay>,
    /// A bit for each check a key anchors.
    keyed: Option<u32>,
    /// Whether the last key names a count, read with `may`.
    counted: bool,
}

impl<'k, 'm> KeyContext<'k, 'm> {
    /// The context of `path` for `c`'s PII checks, read as none where its
    /// gate says no key of it holds a word they read.
    const fn new(path: &'k [&'k str], c: &'k Compiled, memo: &'m mut KeyMemo) -> Self {
        Self {
            path,
            c,
            memo,
            may: None,
            keyed: None,
            counted: false,
        }
    }

    fn may(&mut self) -> pii::KeyMay {
        if let Some(may) = self.may {
            return may;
        }
        let (path, gate) = (self.path, &self.c.pii_gate);
        let mut may = pii::KeyMay::default();
        let mut words = std::mem::take(&mut self.memo.words);
        for (i, key) in path.iter().enumerate() {
            if key.is_empty() {
                continue;
            }
            let last = i + 1 == path.len();
            let bits = KeyMemo::MAY | if last { KeyMemo::COUNTED } else { 0 };
            let m = self.memo.answer(self.c.id, key.as_bytes(), bits, || {
                let m = gate.key_may(key);
                let counted = last && m.count && {
                    field::joined_words_into(key, &mut words);
                    logfp::counts(&words)
                };
                (u8::from(m.anchor) * KeyMemo::ANCHOR)
                    | (u8::from(m.count) * KeyMemo::COUNT)
                    | (u8::from(counted) * KeyMemo::COUNTED)
            });
            may.anchor |= m & KeyMemo::ANCHOR != 0;
            if last {
                may.count = m & KeyMemo::COUNT != 0;
                self.counted = m & KeyMemo::COUNTED != 0;
            }
        }
        self.memo.words = words;
        self.may = Some(may);
        may
    }

    /// A bit for each check a key of the path anchors, as `card` does for
    /// `card.number`.
    fn keyed(&mut self) -> u32 {
        if let Some(keyed) = self.keyed {
            return keyed;
        }
        let keyed = if self.may().anchor {
            let checks = &self.c.pii;
            let by = |words: &str| {
                (0..checks.len())
                    .filter(|&k| checks[k].keyed_by(words))
                    .fold(0, |bits, k| bits | 1 << k)
            };
            let mut words = std::mem::take(&mut self.memo.words);
            let keyed = match self.path {
                [one] => self.memo.keyed(self.c.id, one.as_bytes(), || {
                    field::joined_words_into(one, &mut words);
                    by(&words)
                }),
                path => {
                    let mut joined = std::mem::take(&mut self.memo.joined);
                    join_keys(path, &mut joined);
                    field::joined_words_into(&joined, &mut words);
                    self.memo.joined = joined;
                    by(&words)
                }
            };
            self.memo.words = words;
            keyed
        } else {
            0
        };
        self.keyed = Some(keyed);
        keyed
    }

    /// Whether the last key names a count, a size or an id.
    fn counted(&mut self) -> bool {
        self.may();
        self.counted
    }

    /// Check `k`'s context from the path.
    fn of(&mut self, k: usize) -> pii::Context<'static> {
        pii::Context {
            keyed: self.keyed() & 1 << k != 0,
            counted: self.counted(),
            tokens: pii::Tokens::default(),
        }
    }
}

/// The longest key a [`KeyMemo`] holds.
const MEMO_KEY: usize = 24;

/// What the reads of a key found, for each of the last keys read, by its
/// bytes, so a key every record repeats is read once.
#[derive(Debug, Default)]
struct KeyMemo {
    /// The rules the answers are for.
    owner: u64,
    slots: Option<Box<[KeyFacts; Self::SLOTS]>>,
    /// Where the last name's path sits against the scope.
    levels: ScopeLevels,
    /// A key's joined words, reused for a key too long for a slot.
    words: String,
    /// A nested path's keys joined by `_`, reused for its words.
    joined: String,
}

/// `path`'s keys joined by `_`, into `out`.
fn join_keys(path: &[&str], out: &mut String) {
    out.clear();
    for (i, key) in path.iter().enumerate() {
        if i > 0 {
            out.push('_');
        }
        out.push_str(key);
    }
}

/// `key`, of up to [`MEMO_KEY`] bytes, as three words that with its length
/// tell it from any other key: its first, middle and last bytes, or
/// overlapping words of them, as the length allows.
fn key_words(key: &[u8]) -> [u64; 3] {
    let word = |c: Option<&[u8; 8]>| c.map_or(0, |c| u64::from_le_bytes(*c));
    let half = |c: Option<&[u8; 4]>| c.map_or(0, |c| u64::from(u32::from_le_bytes(*c)));
    match key.len() {
        0..=3 => {
            let at = |i: usize| key.get(i).map_or(0, |&b| u64::from(b));
            let (mid, last) = (key.len() / 2, key.len().saturating_sub(1));
            [at(0) | (at(mid) << 8) | (at(last) << 16), 0, 0]
        }
        4..=8 => [
            half(key.first_chunk()) | (half(key.last_chunk()) << 32),
            0,
            0,
        ],
        9..=16 => [word(key.first_chunk()), word(key.last_chunk()), 0],
        _ => [
            word(key.first_chunk()),
            word(key.get(8..).and_then(<[u8]>::first_chunk)),
            word(key.last_chunk()),
        ],
    }
}

/// A key a [`KeyMemo`] holds and the answers known for it.
#[derive(Debug, Clone, Copy, Default)]
struct KeyFacts {
    /// The key as [`key_words`] writes it.
    key: [u64; 3],
    /// The key's length and one, zero for an empty slot.
    len: u8,
    /// A bit for each answer known, and for each one that is yes.
    known: u8,
    yes: u8,
    /// [`KeyContext::keyed`] for the key as a path of its own.
    keyed: u32,
}

impl KeyMemo {
    /// Slots held, in pairs that [`KeyMemo::slot`]'s hash's top bits index.
    const SLOTS: usize = 64;
    /// Whether [`Scrubber::secret_name`] rules the key out as a name.
    const RULED_OUT: u8 = 1;
    /// [`pii::KeyMay::anchor`].
    const ANCHOR: u8 = 2;
    /// [`pii::KeyMay::count`].
    const COUNT: u8 = 4;
    const MAY: u8 = Self::ANCHOR | Self::COUNT;
    /// Whether the key names a count, as [`logfp::counts`] reads it.
    const COUNTED: u8 = 8;
    /// Whether [`KeyFacts::keyed`] holds the key's answer.
    const KEYED: u8 = 16;
    /// Whether the text layer may change the key as a name, as
    /// [`field::may_mask`] reads it.
    const TEXT_MAY: u8 = 32;
    /// Whether a PII check may find something in the key as a name, as
    /// [`pii::Gate::may_find`] reads it.
    const PII_MAY: u8 = 64;

    /// `key`'s slot for the rules `owner` names. Two keys share a pair of
    /// slots, the last read first, and a third empties the older one. `None`
    /// for a key past [`MEMO_KEY`] bytes.
    #[inline]
    fn slot(&mut self, owner: u64, key: &[u8]) -> Option<&mut KeyFacts> {
        if key.len() > MEMO_KEY {
            return None;
        }
        let len = u8::try_from(key.len() + 1).ok()?;
        if self.owner != owner {
            self.owner = owner;
            if let Some(slots) = self.slots.as_deref_mut() {
                slots.fill(KeyFacts::default());
            }
        }
        let slots = self
            .slots
            .get_or_insert_with(|| Box::new([KeyFacts::default(); Self::SLOTS]));
        let words = key_words(key);
        let mixed = words[0] ^ words[1].rotate_left(21) ^ words[2].rotate_left(42);
        let hash = (mixed ^ u64::from(len)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let pair = usize::from(hash.to_be_bytes()[0] >> 3) << 1;
        let holds = |f: &KeyFacts| f.len == len && f.key == words;
        if !holds(&slots[pair]) {
            if holds(&slots[pair + 1]) {
                slots.swap(pair, pair + 1);
            } else {
                slots[pair + 1] = slots[pair];
                slots[pair] = KeyFacts {
                    key: words,
                    len,
                    ..KeyFacts::default()
                };
            }
        }
        Some(&mut slots[pair])
    }

    /// The answers `bits` name for `key` under the rules `owner` names, from
    /// `ask` the first time they're asked.
    #[inline]
    fn answer(&mut self, owner: u64, key: &[u8], bits: u8, ask: impl FnOnce() -> u8) -> u8 {
        let Some(facts) = self.slot(owner, key) else {
            return ask() & bits;
        };
        if facts.known & bits != bits {
            facts.yes = (facts.yes & !bits) | (ask() & bits);
            facts.known |= bits;
        }
        facts.yes & bits
    }

    /// [`KeyFacts::keyed`] for `key` under the rules `owner` names, from
    /// `ask` the first time it's asked.
    #[inline]
    fn keyed(&mut self, owner: u64, key: &[u8], ask: impl FnOnce() -> u32) -> u32 {
        let Some(facts) = self.slot(owner, key) else {
            return ask();
        };
        if facts.known & Self::KEYED == 0 {
            facts.keyed = ask();
            facts.known |= Self::KEYED;
        }
        facts.keyed
    }
}

impl Scrubber {
    /// The compiled rules this policy runs over.
    fn compiled(&self) -> &Compiled {
        &self.rules.0
    }

    /// `report`, replaced with a fresh one when other rules made it.
    fn own(&self, report: &mut Report) {
        if report.owner() != self.compiled().id {
            *report = self.report();
        }
    }

    /// Where `path` sits against the scope: [`Scope::In`] when there's none.
    fn scope_of(&self, path: &[&str]) -> Scope {
        if self.scope.is_empty() {
            return Scope::In;
        }
        self.scoped(path)
    }

    /// Whether a scope or an exception can leave a name unread.
    #[inline]
    const fn names_scoped(&self) -> bool {
        !self.scope.is_empty() || !self.exceptions.is_empty()
    }

    /// Whether a name whose value sits at `path`, its own key last, is read:
    /// the scope holds `path` and no exception names it, as for its value.
    fn reads_name(&self, path: &[&str]) -> bool {
        self.scope_of(path) == Scope::In && !self.exceptions.iter().any(|x| x.covers(path))
    }

    /// Whether each of the last `n` keys of the path `at` visits is read as
    /// a name, as [`Scrubber::reads_name`] reads the path to it. `None` when
    /// every name is read: no scope or exception, or a name the walk can't
    /// place.
    #[cold]
    #[inline(never)]
    fn names_read(
        &self,
        at: NameKeys<'_>,
        n: usize,
        levels: &mut ScopeLevels,
    ) -> Option<Vec<bool>> {
        let keys = at.filter(|_| self.names_scoped())?;
        let len = self.place(keys, levels, false);
        let first = len.checked_sub(n)?;
        Some((first..len).map(|i| levels.reads(i)).collect())
    }

    /// [`Scrubber::names_read`] for the one key of a name that holds none
    /// below it, with no list to allocate.
    #[inline(never)]
    fn name_read(&self, at: NameKeys<'_>, levels: &mut ScopeLevels) -> bool {
        let Some(keys) = at.filter(|_| self.names_scoped()) else {
            return true;
        };
        // The path is read only to its first key below a settled level.
        let len = self.place(keys, levels, true);
        len == 0 || levels.reads(len - 1)
    }

    /// [`Scrubber::names_read`] for each key of `name`, a field's.
    #[cfg(feature = "parse")]
    fn keys_read(&self, name: &str) -> Option<Vec<bool>> {
        if !self.names_scoped() {
            return None;
        }
        let path = |visit: crate::sub::scrub::record::KeyVisit<'_>| {
            keys(name).try_for_each(|key| visit(&key))
        };
        self.names_read(Some(&path), keys(name).count(), &mut ScopeLevels::default())
    }
}

/// Which keys of a field's name are read as names, so the unscoped path
/// compiles with no check at all.
#[cfg(feature = "parse")]
trait KeyReads {
    /// Whether key `i` is read.
    fn reads(&self, i: usize) -> bool;
    /// Whether the name is read whole: every key is.
    fn whole(&self) -> bool;
}

/// Every key read, as with no scope or exception.
#[cfg(feature = "parse")]
struct AllKeys;

#[cfg(feature = "parse")]
impl KeyReads for AllKeys {
    #[inline]
    fn reads(&self, _: usize) -> bool {
        true
    }
    #[inline]
    fn whole(&self) -> bool {
        true
    }
}

/// [`Scrubber::keys_read`]'s answer: `None` reads every key.
#[cfg(feature = "parse")]
impl KeyReads for Option<Vec<bool>> {
    fn reads(&self, i: usize) -> bool {
        self.as_ref().is_none_or(|read| read.get(i) != Some(&false))
    }
    fn whole(&self) -> bool {
        self.as_ref().is_none_or(|read| !read.contains(&false))
    }
}

impl Scrubber {
    /// As [`Scrubber::scope_of`], for a scrubber with a scope.
    #[inline(never)]
    fn scoped(&self, path: &[&str]) -> Scope {
        let mut at = Scope::Out;
        for s in &self.scope {
            match s.scope(path) {
                Scope::In => return Scope::In,
                Scope::Above => at = Scope::Above,
                Scope::Out => {}
            }
        }
        at
    }

    /// The FIELD layer for one value.
    fn field_layer(
        &self,
        path: &[&str],
        value: &[u8],
        excepted: bool,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> FieldLayer {
        if !self.layers.runs(Layer::Field)
            || value.is_empty()
            || !self.field_credential(path, Some(value), scratch)
        {
            return FieldLayer::NotCredential;
        }
        self.field_token(value, excepted, report)
    }

    /// Whether the FIELD layer reads `value` at `path` as a credential: the
    /// last key of `path` names one, or the value is a scheme and a
    /// credential, as `Basic dXNl...` is under any name or none.
    #[inline]
    fn field_credential(
        &self,
        path: &[&str],
        value: Option<&[u8]>,
        scratch: &mut ScrubScratch,
    ) -> bool {
        self.credential_at(path, value, scratch) || value.is_some_and(field::is_scheme_credential)
    }

    /// Whether the last key of `path`, under its parent, names a credential,
    /// for `value` where it is known. Under a parent holding the word
    /// `headers`, any name but a pair's name reads as `headers_value`.
    #[inline]
    fn credential_at(
        &self,
        path: &[&str],
        value: Option<&[u8]>,
        scratch: &mut ScrubScratch,
    ) -> bool {
        let name = path.last().copied().unwrap_or_default();
        let parent = path.len().checked_sub(2).map_or("", |i| path[i]);
        let buf = &mut scratch.spellings;
        !name.is_empty()
            && (match value {
                Some(value) => self.credentials.matches_value(name, parent, value, buf),
                None => self.credentials.matches_with(name, parent, buf),
            } || holds_headers(parent)
                && !names_header(name)
                && self.credentials.matches_with("value", "headers", buf))
    }

    /// The FIELD layer for a credential's `value`.
    fn field_token(&self, value: &[u8], excepted: bool, report: &mut Report) -> FieldLayer {
        let field = self.compiled().rules.len();
        if excepted {
            report.add(field, FindKind::ExceptedField);
            return FieldLayer::Kept;
        }
        if self.observes(field) {
            report.add(field, FindKind::Observed);
            return FieldLayer::Observed;
        }
        // A token an earlier hashing scrub wrote is kept, not hashed again.
        if self.redactor.hashes() && redact::is_token(value) {
            return FieldLayer::Kept;
        }
        let mut out = Vec::with_capacity(FIELD_RULE.len() + 20);
        let secret = if self.redactor.hashes() {
            field::scheme_secret_bytes(value)
        } else {
            value
        };
        self.redactor
            .write(&mut out, &self.compiled().meta[field].token, secret);
        // A value that is already the token was redacted by an earlier scrub.
        if out == value {
            return FieldLayer::Kept;
        }
        report.add(field, FindKind::Redacted);
        report.set_changed();
        FieldLayer::Replaced(out)
    }

    /// As [`Scrubber::scrub_field_with`] for a number or bool: only a credential
    /// field name, or a key that anchors a PII check such as `card` or `pan`,
    /// redacts it, so a timestamp or an id keeps its type. `read` is the path
    /// the value is read under, `path` with a sibling's name in it, `keys`
    /// the path its PII checks read, and `path` itself answers exceptions.
    fn scrub_number(
        &self,
        path: &[&str],
        (read, keys): (&[&str], &[&str]),
        value: &[u8],
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        self.own(report);
        let excepted = self.exceptions.iter().any(|e| e.covers(path));
        match self.field_layer(read, value, excepted, scratch, report) {
            FieldLayer::Replaced(out) => Some(out),
            FieldLayer::Kept => None,
            FieldLayer::NotCredential | FieldLayer::Observed => {
                self.number_past_field(keys, value, excepted, unit, scratch, report)
            }
        }
    }

    /// The PII layer for a number or bool the FIELD layer has read: only a
    /// key in `keys` that anchors a PII check redacts it.
    fn number_past_field(
        &self,
        keys: &[&str],
        value: &[u8],
        excepted: bool,
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let c = self.compiled();
        if excepted || keys.is_empty() || !self.layers.runs(Layer::Pii) || c.pii.is_empty() {
            return None;
        }
        if KeyContext::new(keys, c, &mut scratch.keys).keyed() == 0 {
            return None;
        }
        self.plainly(value, scratch, |scratch| {
            self.scrub_text_read(value, Secrets::Skip, keys, unit, scratch, report)
        })
    }

    /// Scrub one field's value, `path` naming it from the record's root.
    ///
    /// A path outside [`PolicyBuilder::only_fields`] is left alone and not
    /// counted. An excepted path is left alone, its findings counted as
    /// [`FindKind::ExceptedField`]. A credential field name, the last key of
    /// `path` or any key above it, redacts the whole value as [`FIELD_RULE`].
    /// Anything else goes to [`Scrubber::scrub_text_with`].
    /// The field's path and value are the unit a [`LogFp`] exemption reads.
    pub fn scrub_field_with(
        &self,
        path: &[&str],
        value: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let fill = |out: &mut String| {
            for key in path {
                out.push_str(key);
                out.push('\n');
            }
            out.push_str(&String::from_utf8_lossy(value));
        };
        let unit = logfp::RecordUnit::new(&fill);
        self.scrub_field_in(path, value, UnitOf::Record(&unit), scratch, report)
    }

    /// [`Scrubber::scrub_field_with`], with `unit` the unit a [`LogFp`]
    /// exemption reads.
    fn scrub_field_in(
        &self,
        path: &[&str],
        value: &[u8],
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let read = self.credential_above(path, scratch).unwrap_or(path);
        self.scrub_field_as(path, (read, path), value, unit, scratch, report)
    }

    /// The path of the first key above `path`'s last that names a credential,
    /// as a list or object the walk masks below: a value below it is read
    /// under it. `None` when no key above does.
    fn credential_above<'p>(
        &self,
        path: &'p [&'p str],
        scratch: &mut ScrubScratch,
    ) -> Option<&'p [&'p str]> {
        if !self.layers.runs(Layer::Field) {
            return None;
        }
        (1..path.len())
            .map(|n| &path[..n])
            .find(|above| self.credential_at(above, None, scratch))
    }

    /// [`Scrubber::scrub_field_in`] for a value read under `read`, `path`
    /// with a sibling's name in it, its PII checks reading `keys`. `path`
    /// answers scope and exceptions.
    fn scrub_field_as(
        &self,
        path: &[&str],
        (read, keys): (&[&str], &[&str]),
        value: &[u8],
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        self.own(report);
        if self.scope_of(path) != Scope::In {
            return None;
        }
        let excepted = self.exceptions.iter().any(|e| e.covers(path));
        match self.field_layer(read, value, excepted, scratch, report) {
            FieldLayer::NotCredential | FieldLayer::Observed => {
                self.past_field((read, keys), value, excepted, unit, scratch, report)
            }
            FieldLayer::Kept => None,
            FieldLayer::Replaced(out) => Some(out),
        }
    }

    /// The secret, text and PII layers for a value the FIELD layer has read
    /// under `read`, its PII checks reading `keys`. An excepted value is only
    /// counted.
    fn past_field(
        &self,
        (read, keys): (&[&str], &[&str]),
        value: &[u8],
        excepted: bool,
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        if excepted {
            self.count_excepted(value, keys, scratch, report);
            return None;
        }
        let (read_name, cut) = self.secret_name(read, scratch);
        let rules = std::mem::take(&mut scratch.named);
        let name = SecretName {
            read: &read_name,
            cut,
            rules: &rules,
        };
        let out = self.plainly(value, scratch, |scratch| {
            self.scrub_text_read(value, Secrets::Read(name), keys, unit, scratch, report)
        });
        scratch.named = rules;
        scratch.give_back(read_name);
        out
    }

    /// Counts what the secret, text and PII layers find in an excepted
    /// `value`, its PII checks reading `keys`, as [`FindKind::ExceptedField`].
    fn count_excepted(
        &self,
        value: &[u8],
        keys: &[&str],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) {
        self.scan(value, scratch, |rule, outcome| {
            if let Outcome::Found { .. } = outcome {
                report.add(rule, FindKind::ExceptedField);
            }
            false
        });
        for chunk in value.utf8_chunks() {
            if self.layers.runs(Layer::Text) {
                self.scrub_pairs_str(
                    chunk.valid(),
                    &mut scratch.spellings,
                    FindKind::ExceptedField,
                    report,
                    &mut Written::default(),
                );
            }
            let c = self.compiled();
            if !self.layers.runs(Layer::Pii) {
                continue;
            }
            let candidates = c.pii_gate.candidates(chunk.valid(), &mut scratch.pii_seen);
            let mut keyed = KeyContext::new(keys, c, &mut scratch.keys);
            for (k, validator) in c.pii.iter().enumerate() {
                if candidates & (1 << k) == 0 {
                    continue;
                }
                let rule = self.pii_base() + k;
                validator.confirmed(chunk.valid(), keyed.of(k), |_| {
                    report.add(rule, FindKind::ExceptedField);
                });
            }
        }
    }

    /// The name the secret layer reads before a value under `path`: its keys
    /// joined by `_`, so a rule anchored on a keyword in the name finds the
    /// value as it does in `api_hash=...`. Only a rule whose match can run
    /// past the name's `=`, or one with no keyword starts, counts. Where more
    /// than 24 bytes run from the keyword of one that can, past a rule's reach
    /// after one, the word holding it stands for the name, and `true` says
    /// so, as it does for a keyword more than 40 bytes in. Empty when no such
    /// rule's keyword sits in the name. The rules that read the name are left
    /// in `scratch.named`, as [`Scrubber::keyword_at`] leaves them for the
    /// whole name, so a rule keyed outside the word still reads it.
    fn secret_name<'p>(
        &self,
        path: &[&'p str],
        scratch: &mut ScrubScratch,
    ) -> (Cow<'p, str>, bool) {
        let c = self.compiled();
        scratch.named.clear();
        let none = (Cow::Borrowed(""), false);
        // ASCII `name` holding no keyword of a rule that reads it, read
        // without case.
        let ruled_out = |name: &str, memo: &mut KeyMemo| {
            let out = || {
                name.is_ascii()
                    && c.name_words.as_ref().map_or_else(
                        || !keywords_may_hold(c, name.as_bytes()),
                        |words| !words.any_in(name.as_bytes()),
                    )
            };
            memo.answer(c.id, name.as_bytes(), KeyMemo::RULED_OUT, || {
                u8::from(out()) * KeyMemo::RULED_OUT
            }) != 0
        };
        let name = match path {
            [one] if !c.unkeyed_crosses && ruled_out(one, &mut scratch.keys) => return none,
            [one] => Cow::Borrowed(*one),
            _ if !c.unkeyed_crosses
                && !c.keyword_joins
                && path
                    .iter()
                    .all(|k| k.is_ascii() && !keywords_may_hold(c, k.as_bytes())) =>
            {
                return none;
            }
            _ => {
                let mut joined = std::mem::take(&mut scratch.joined);
                join_keys(path, &mut joined);
                Cow::Owned(joined)
            }
        };
        if path.len() > 1 && !c.unkeyed_crosses && ruled_out(&name, &mut scratch.keys) {
            scratch.give_back(name);
            return none;
        }
        let Some(at) = self.keyword_at(&name, scratch) else {
            if scratch.named.is_empty() {
                scratch.give_back(name);
                return none;
            }
            return (name, false);
        };
        if !name.is_ascii() || name.len() - at <= 24 {
            return (name, at > 40);
        }
        let word = |b: &u8| b.is_ascii_alphanumeric();
        let start = name.as_bytes()[..at]
            .iter()
            .rposition(|b| !word(b))
            .map_or(0, |i| i + 1);
        let end = name.as_bytes()[at..]
            .iter()
            .position(|b| !word(b))
            .map_or(name.len(), |i| at + i);
        let held = match name {
            Cow::Borrowed(name) => Cow::Borrowed(&name[start..end]),
            Cow::Owned(mut name) => {
                name.truncate(end);
                name.drain(..start);
                Cow::Owned(name)
            }
        };
        (held, true)
    }

    /// Where the keyword of a rule whose match can run past a name sits in
    /// `name`, as the keyword pass reads one, `None` when none does. Those
    /// rules, and the ones with no keyword starts whose keyword is in `name`,
    /// go in `scratch.named`, with the ones with no keyword that can run past
    /// it when any do.
    fn keyword_at(&self, name: &str, scratch: &mut ScrubScratch) -> Option<usize> {
        let c = self.compiled();
        if scratch.owner != c.id {
            *scratch = self.scratch();
        }
        rule::fold_into(name.as_bytes(), name.is_ascii(), &mut scratch.lower);
        let mut at = None;
        let named = &mut scratch.named;
        named.clear();
        c.keywords
            .for_each_first_match(&scratch.lower, &mut scratch.hits, |m| {
                let rule = c.keyed[m.index];
                if c.crosses[rule] {
                    at = at.max(Some(m.at));
                    named.push(rule);
                } else if c.rules[rule].starts.is_none() {
                    // With no keyword starts, its match may lie in the value
                    // with no keyword there.
                    named.push(rule);
                }
            });
        if !named.is_empty() || c.unkeyed_crosses {
            named.extend(c.unkeyed.iter().filter(|&&i| c.crosses[i]));
            named.sort_unstable();
            named.dedup();
        }
        at.map(|at| at.min(name.len()))
    }

    /// `value` with its password masked as a credential where it is
    /// `user:password` after one of [`USER_FLAGS`], or one of [`USER_PAIRS`]
    /// and that pair.
    fn user_flag(
        &self,
        flag: Option<&str>,
        value: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let named = flag.is_some_and(|f| USER_FLAGS.contains(&f));
        if !named && !USER_PAIRS.iter().any(|pair| value.starts_with(pair)) {
            return None;
        }
        user_password(value, |password| {
            self.scrub_credential_argument(password, scratch, report)
        })
    }

    /// The FIELD layer for `value`, a credential whatever names it.
    fn field_known(&self, value: &[u8], excepted: bool, report: &mut Report) -> FieldLayer {
        if !self.layers.runs(Layer::Field) || value.is_empty() {
            return FieldLayer::NotCredential;
        }
        self.field_token(value, excepted, report)
    }

    /// Scrub `value`, an argument that is a credential whatever names it.
    fn scrub_credential_argument(
        &self,
        value: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        self.own(report);
        match self.field_known(value, false, report) {
            FieldLayer::Replaced(out) => Some(out),
            FieldLayer::Kept => None,
            FieldLayer::NotCredential | FieldLayer::Observed => {
                self.scrub_text_with(value, scratch, report)
            }
        }
    }

    /// The FIELD layer for `value` at `path`, a credential whatever names it:
    /// its output, or whether an exception on `path` covers it when the
    /// layer leaves it to the others.
    fn credential_field(
        &self,
        path: &[&str],
        value: &[u8],
        report: &mut Report,
    ) -> ControlFlow<Option<Vec<u8>>, bool> {
        self.own(report);
        let excepted = self.exceptions.iter().any(|e| e.covers(path));
        match self.field_known(value, excepted, report) {
            FieldLayer::Replaced(out) => ControlFlow::Break(Some(out)),
            FieldLayer::Kept => ControlFlow::Break(None),
            FieldLayer::NotCredential | FieldLayer::Observed => ControlFlow::Continue(excepted),
        }
    }

    /// Scrub `value` at `path`, a credential whatever names it, its PII
    /// checks reading `keys`. Only an exception on `path` keeps it.
    fn scrub_credential(
        &self,
        path: &[&str],
        keys: &[&str],
        value: &[u8],
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        match self.credential_field(path, value, report) {
            ControlFlow::Break(out) => out,
            ControlFlow::Continue(excepted) => {
                self.past_field((path, keys), value, excepted, unit, scratch, report)
            }
        }
    }

    /// Scrub one argument of a command line, `flag` the argument before it.
    ///
    /// The flag is read as a record's lists read the item before one. A
    /// switch, its dashes or `/`, a name, then an optional `=` or `:`, gives
    /// its name, and so does a credential name with a dash before it or as
    /// one word, as `--db password` and `password` are. The name is a field
    /// name, so a credential flag redacts the whole value, and so does a
    /// switch that is the first 4 letters or more of a credential term, as
    /// PowerShell reads `-Passw` as `-Password`. An argument that is itself
    /// `--key=value` or `-key:value` is read as that pair, its whole value one
    /// value, and names nothing after it. A credential name ending in `=` or
    /// `:`, as sc.exe's `password=` is, holds no value: it names the next
    /// argument, and only the text rules read it. An argument closing a
    /// typographic quote the flag opens and leaves open, as `2”` after
    /// `“hunter`, is masked whole whatever named the flag. Anything else goes
    /// to [`Scrubber::scrub_text_with`]. The flag and the argument are the
    /// unit a [`LogFp`] exemption reads.
    ///
    /// After `-u`, `--user`, `-U` or `--proxy-user`, as curl takes them, a
    /// `user:password` has its password masked alone, and so has an argument
    /// `--user=user:password`. Any program's flag of those names reads so, so
    /// `docker --user 1000:1000` masks the group. `-uuser:password` reads as
    /// `-Name:value`, as PowerShell's `-Uri:https://...` does. Neither the
    /// credential terms nor an exception change either mask.
    pub fn scrub_argument_with(
        &self,
        flag: Option<&str>,
        value: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        if let Some(out) = self.user_flag(flag, value, scratch, report) {
            return Some(out);
        }
        let named = flag.and_then(|f| flag_name(&self.credentials, f, true));
        if let Some(FlagName {
            name,
            credential: true,
        }) = &named
        {
            return self.scrub_field_with(&[name], value, scratch, report);
        }
        if flag.is_some_and(|f| closes_split_quote(f, value)) {
            return self.scrub_credential_argument(value, scratch, report);
        }
        if let Some(&sep) = value.last().filter(|&&b| b == b'=' || b == b':')
            && std::str::from_utf8(value).is_ok_and(|v| {
                flag_name(&self.credentials, v, true).is_some_and(|found| found.credential)
            })
        {
            // The name still goes to the text rules, so a token in it masks.
            let name = &value[..value.len() - 1];
            let mut out = self.scrub_text_with(name, scratch, report)?;
            out.push(sep);
            return Some(out);
        }
        let pair = std::str::from_utf8(value).ok().and_then(|v| {
            let (key, rest) = v.split_once(['=', ':'])?;
            let found = switch_name(&self.credentials, key)?;
            Some((key, found, rest))
        });
        if let Some((key, found, rest)) = &pair
            && found.credential
            && let Some(masked) =
                self.scrub_field_with(&[found.name.as_ref()], rest.as_bytes(), scratch, report)
        {
            let mut out = value[..=key.len()].to_vec();
            out.extend_from_slice(&masked);
            return Some(out);
        }
        let context = flag.map(|f| f.trim_start_matches(FLAG_DASHES));
        let fill = |out: &mut String| {
            out.push_str(flag.unwrap_or_default());
            out.push('\n');
            out.push_str(&String::from_utf8_lossy(value));
        };
        let unit = logfp::RecordUnit::new(&fill);
        // The flag names the argument as a key names its value, and a pair's
        // own key names the whole pair.
        let key = [pair.as_ref().map_or_else(
            || context.unwrap_or_default(),
            |(_, found, _)| found.name.as_ref(),
        )];
        let (name, cut) = context.map_or_else(
            || (Cow::Borrowed(""), false),
            |f| self.secret_name(&[f], scratch),
        );
        let rules = std::mem::take(&mut scratch.named);
        let name = SecretName {
            read: &name,
            cut,
            rules: &rules,
        };
        self.own(report);
        let out = self.plainly(value, scratch, |scratch| {
            self.scrub_text_read(
                value,
                Secrets::Read(name),
                &key,
                UnitOf::Record(&unit),
                scratch,
                report,
            )
        });
        scratch.named = rules;
        out
    }

    /// The default policy over a rule config's rules, as
    /// `ScrubRules::new(config)?.policy().build()` builds it.
    ///
    /// # Errors
    ///
    /// As [`ScrubRulesBuilder::build`] and [`PolicyBuilder::build`].
    pub fn new(config: &RuleConfig) -> Result<Self, ScrubError> {
        ScrubRules::new(config)?.policy().build()
    }

    /// The default policy over the [`BUNDLED`] rules: gitleaks v8.30.1's
    /// default rules, then grippo's own.
    ///
    /// # Errors
    ///
    /// As [`Scrubber::new`].
    pub fn bundled() -> Result<Self, ScrubError> {
        Self::new(&RuleConfig::bundled()?)
    }

    /// The compiled rules behind this policy, to build a sibling policy over
    /// with [`ScrubRules::policy`].
    #[must_use]
    pub const fn scrub_rules(&self) -> &ScrubRules {
        &self.rules
    }

    /// The layers this policy runs.
    #[must_use]
    pub const fn layers(&self) -> Layers {
        self.layers
    }

    /// Number of checks this scrubber runs, a row each in [`Self::rules`].
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules().count()
    }

    /// `true` when this scrubber runs no check.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules().next().is_none()
    }

    /// Rules and field paths left out of the build, rules first in config
    /// order.
    #[must_use]
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }

    /// The rules this scrubber runs, by id and layer: each config rule built,
    /// each PII check, and [`FIELD_RULE`] under the field and text layers. A
    /// rule left out by id, by a skip or by the layers isn't listed.
    pub fn rules(&self) -> impl Iterator<Item = RuleId<'_>> {
        self.compiled()
            .meta
            .iter()
            .filter(|m| self.layers.runs(m.layer))
            .map(|m| RuleId {
                id: &m.id,
                layer: m.layer,
            })
    }

    /// Heap bytes held by the compiled regexes and this policy's allowlists.
    /// The regexes are shared with every policy over the same rules. Lazy DFA
    /// caches live in the regexes' own pools and grow per thread as text
    /// arrives.
    #[must_use]
    pub fn memory_usage(&self) -> usize {
        let own = |lists: &[Vec<Allow>]| -> usize {
            lists.iter().flatten().map(Allow::memory_usage).sum()
        };
        self.rules.memory_usage()
            + self.global.iter().map(Allow::memory_usage).sum::<usize>()
            + own(&self.rule_allow)
            + own(&self.pii_allow)
    }

    /// Buffers for one thread, good for every scrubber over the same
    /// [`ScrubRules`].
    #[must_use]
    pub fn scratch(&self) -> ScrubScratch {
        self.rules.scratch()
    }

    /// A report sized for these rules, to reuse across records and across
    /// every scrubber over them.
    #[must_use]
    pub fn report(&self) -> Report {
        self.rules.report()
    }

    /// `f` on a scratch and an empty report from the rules' pool, which every
    /// scrubber over the same [`ScrubRules`] shares, for a caller that reads
    /// the counts. A call inside `f` gets a pair of its own.
    ///
    /// The thread that first took a pair takes it again with no lock, and any
    /// other thread takes a slot's lock. A loop that owns its buffers calls
    /// the `_with` forms.
    pub fn with_buffers<R>(&self, f: impl FnOnce(&mut ScrubScratch, &mut Report) -> R) -> R {
        let mut lent = Lent(self.compiled().pool.get(|| (self.scratch(), self.report())));
        let (scratch, report) = &mut *lent.0;
        report.clear();
        f(scratch, report)
    }

    /// Every secret in `text`, rule by rule. Counts nothing and changes
    /// nothing.
    pub fn find_with(&self, text: &[u8], scratch: &mut ScrubScratch) -> Vec<Finding<'_>> {
        let mut found = Vec::new();
        self.scan(text, scratch, |i, outcome| {
            if let Outcome::Found {
                matched, secret, ..
            } = outcome
            {
                found.push(Finding {
                    rule: &self.compiled().meta[i].id,
                    matched,
                    secret,
                });
            }
            false
        });
        found
    }

    /// [`Scrubber::scrub_text_with`] on buffers from [`Scrubber::with_buffers`].
    pub fn scrub_text(&self, text: &[u8]) -> Option<Vec<u8>> {
        self.with_buffers(|scratch, report| self.scrub_text_with(text, scratch, report))
    }

    /// Scrub `text`, counting into `report`: the secret layer, then credential
    /// pairs in the text, then each PII validator, each over what the last
    /// wrote. `None` when the bytes stay as they are: nothing found, or
    /// [`Redaction::Observe`].
    ///
    /// The credential pair and PII layers read each invalid UTF-8 sequence
    /// as one character, so a value runs on through it and a keyword before
    /// it still anchors a number after it. Bytes outside the replaced values
    /// come out as they went in, invalid ones included, except as U+FFFD in a
    /// text holding a plane 15 private-use character or over 65,534 invalid
    /// sequences. The whole text is the unit a [`LogFp`] exemption reads.
    pub fn scrub_text_with(
        &self,
        text: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        self.scrub_text_in(text, UnitOf::Text, scratch, report)
    }

    /// [`Scrubber::scrub_text_with`], with `unit` the unit a [`LogFp`]
    /// exemption reads.
    fn scrub_text_in(
        &self,
        text: &[u8],
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        self.own(report);
        self.plainly(text, scratch, |scratch| {
            let name = SecretName::default();
            self.scrub_text_read(text, Secrets::Read(name), &[], unit, scratch, report)
        })
    }

    /// `read` with `scratch` saying whether `text` is plain and whether it
    /// reads through a shadow. A record walk says its texts are plain. Any
    /// other text is read once here, and what the passes write into it keeps
    /// it so while every token is.
    fn plainly<T>(
        &self,
        text: &[u8],
        scratch: &mut ScrubScratch,
        read: impl FnOnce(&mut ScrubScratch) -> T,
    ) -> T {
        let walked = scratch.spellings.plain();
        let (plain, escape) = if walked {
            (true, None)
        } else {
            field::plain_and_escape(text)
        };
        let plain = walked || (self.tokens_plain && plain);
        scratch.spellings.set_plain(plain);
        // Plain text has no ESC and no `\`, so its shadow is itself.
        scratch.coded = !plain && escape.is_some_and(|first| field::shadows(text, first));
        let out = read(scratch);
        scratch.spellings.set_plain(walked);
        out
    }

    /// [`Scrubber::scrub_text_with`] once `scratch` says whether `text` is
    /// plain, with the secret layer or without it, `text` a value under
    /// `key`, the empty key for none, and `unit` the unit a [`LogFp`]
    /// exemption reads.
    fn scrub_text_read(
        &self,
        text: &[u8],
        secrets: Secrets<'_>,
        key: &[&str],
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        // A JSON document held in one of the text's strings reads as JSON, out of the text's sight.
        // A record's value or a held string that is a JSON document whole reads as JSON.
        if !key.is_empty() || scratch.held_depth > 0 {
            match self.whole_document(text, scratch, report) {
                held::Whole::NotDocument => {}
                held::Whole::Kept => return None,
                held::Whole::Scrubbed(out) => {
                    report.set_changed();
                    return Some(out);
                }
            }
        }
        if let Some(held) = self.held_documents(text, scratch, report) {
            let layered = self.scrub_text_read(held.text(), secrets, key, unit, scratch, report);
            let out = held.restore(layered.as_deref());
            if out.is_some() {
                report.set_changed();
            }
            return out;
        }
        let mut unit = Unit::new(unit, text);
        // The tokens each layer writes, which the PII layer reads as one
        // character each.
        let mut written = Written::default();
        written.coded = scratch.coded;
        if written.coded {
            written.blanks = std::mem::take(&mut scratch.blanks);
        }
        let secret = match secrets {
            Secrets::Read(name) => {
                through_shadow(text, &mut written, report, |read, written, report| {
                    self.scrub_secrets(read, name, scratch, report, written, &mut unit)
                })
            }
            Secrets::Skip => None,
        };
        let current = secret.as_deref().unwrap_or(text);
        let layers = match std::str::from_utf8(current) {
            Ok(valid) => self
                .scrub_str(valid, key, scratch, report, &mut written, &mut unit)
                .map(String::into_bytes),
            Err(_) => self.scrub_unread(current, key, scratch, report, &mut written, &mut unit),
        };
        let mut out = layers.or(secret);
        if !written.held.is_empty() || !written.spent.is_empty() {
            let current = out.as_deref().unwrap_or(text);
            let settled = self.resolve_held(current, &mut written, Some(&unit), report);
            out = settled.or(out);
        }
        if written.coded {
            scratch.blanks = std::mem::take(&mut written.blanks);
        }
        if out.is_some() {
            report.set_changed();
        }
        out
    }

    /// Counts each value a [`LogFp`] exemption left in `text`, `written`
    /// naming the call's tokens, once [`Scrubber::mask_vetoed`] has masked
    /// those the tokens make sensitive. A record walk's `unit` takes the
    /// values left instead, to settle once every field's tokens are known.
    /// `None` when it masks nothing.
    fn resolve_held(
        &self,
        text: &[u8],
        written: &mut Written,
        unit: Option<&Unit<'_>>,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let out = self.mask_vetoed(text, written, report);
        Self::defer_held(written, unit, report);
        out
    }

    /// Hands what `written` still holds to a record `unit`, which settles it
    /// against every field's tokens, and counts the rest and the spent as
    /// `LogFp`.
    fn defer_held(written: &mut Written, unit: Option<&Unit<'_>>, report: &mut Report) {
        if let Some(unit) = unit {
            unit.defer(&mut written.held);
        }
        let held = std::mem::take(&mut written.held).into_iter().map(|h| h.row);
        for row in held.chain(std::mem::take(&mut written.spent)) {
            report.add(row, FindKind::LogFp);
        }
    }

    /// `text` with each value held in `written` masked that a token the
    /// call wrote makes sensitive: a credential's name in any token, or a
    /// word that anchors the value's PII check. A second scrub reads those
    /// tokens in its unit, so the first masks what the second would. `None`
    /// when it masks nothing.
    fn mask_vetoed(
        &self,
        text: &[u8],
        written: &mut Written,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        if written.held.is_empty() {
            return None;
        }
        written.tidy();
        // With no token written, no token makes a value sensitive.
        if written.spans.is_empty() {
            return None;
        }
        let mut out: Option<Vec<u8>> = None;
        // Each pass masks every value of a check a token makes sensitive, so
        // there are at most as many passes as checks, and one more.
        loop {
            let current = out.as_deref().unwrap_or(text);
            let tokens: Vec<Cow<'_, str>> = written
                .spans
                .iter()
                .map(|s| String::from_utf8_lossy(&current[s.clone()]))
                .collect();
            let (masked, kept) = self.vetoed(&tokens, std::mem::take(&mut written.held));
            written.held = kept;
            if masked.is_empty() {
                break;
            }
            out = Some(self.write_held(current, masked, written, report));
        }
        out
    }

    /// `held` split into the values `tokens` make sensitive, to mask, and
    /// the rest: every value when a token names a credential, else each
    /// whose PII check a token anchors. An observed row's values stay.
    fn vetoed(&self, tokens: &[Cow<'_, str>], held: Vec<Held>) -> (Vec<Held>, Vec<Held>) {
        let c = self.compiled();
        let credential = tokens
            .iter()
            .any(|t| logfp::names_credential(t, &self.credentials));
        // Whether a token anchors each PII check, asked once a check.
        let mut anchored: Vec<Option<bool>> = vec![None; c.pii.len()];
        let mut anchors = |row: usize| {
            row.checked_sub(self.pii_base()).is_some_and(|k| {
                *anchored[k].get_or_insert_with(|| tokens.iter().any(|t| c.pii[k].sensitive_in(t)))
            })
        };
        held.into_iter()
            .partition(|h| !self.observes(h.row) && (credential || anchors(h.row)))
    }

    /// `current` with each of `masked`, sorted by place, written as its row's
    /// token and counted, overlapping values under one token named for the
    /// first. `written` moves its spans and held values to the text returned.
    fn write_held(
        &self,
        current: &[u8],
        masked: Vec<Held>,
        written: &mut Written,
        report: &mut Report,
    ) -> Vec<u8> {
        let c = self.compiled();
        let mut runs: Vec<Held> = Vec::new();
        for h in masked {
            report.add(h.row, FindKind::Redacted);
            match runs.last_mut() {
                Some(run) if h.span.start < run.span.end => {
                    run.span.end = run.span.end.max(h.span.end);
                }
                _ => runs.push(h),
            }
        }
        let mut o = Vec::with_capacity(current.len() + 32 * runs.len());
        let mut copied = 0;
        for run in &runs {
            o.extend_from_slice(&current[copied..run.span.start]);
            let to = o.len();
            self.redactor
                .write(&mut o, &c.meta[run.row].token, &current[run.span.clone()]);
            written.wrote(run.span.clone(), to..o.len());
            copied = run.span.end;
        }
        o.extend_from_slice(&current[copied..]);
        written.settle();
        o
    }

    /// [`Scrubber::scrub_str`] over `bytes`, which aren't UTF-8, read once
    /// whole with `written` moved to where its tokens sit, so a keyword
    /// before an invalid sequence still counts.
    fn scrub_unread(
        &self,
        bytes: &[u8],
        key: &[&str],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        written: &mut Written,
        unit: &mut Unit<'_>,
    ) -> Option<Vec<u8>> {
        let c = self.compiled();
        let pairs = self.layers.runs(Layer::Text) && field::may_mask(bytes, false);
        let pii = self.layers.runs(Layer::Pii) && !c.pii.is_empty() && c.pii_gate.may_find(bytes);
        if !pairs && !pii {
            return None;
        }
        let (read, invalid) = match tag_invalid(bytes) {
            Some((read, invalid)) => (read, Some(invalid)),
            None => (String::from_utf8_lossy(bytes).into_owned(), None),
        };
        let width = if invalid.is_some() { 4 } else { 3 };
        let held = written.held.iter_mut().map(|h| &mut h.span);
        decoded_spans(bytes, written.spans.iter_mut().chain(held), width);
        let mut masked = self.scrub_str(&read, key, scratch, report, written, unit);
        if !written.held.is_empty() || !written.spent.is_empty() {
            let current = masked.as_deref().unwrap_or(&read);
            let settled = self.mask_vetoed(current.as_bytes(), written, report);
            masked = settled
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .or(masked);
            // The record settles held values in the bytes this returns.
            let held = written.held.iter_mut().map(|h| &mut h.span);
            match (&invalid, &masked) {
                (Some(invalid), m) => untagged_spans(m.as_deref().unwrap_or(&read), invalid, held),
                (None, None) => encoded_spans(bytes, held, width),
                (None, Some(_)) => {}
            }
            Self::defer_held(written, Some(&*unit), report);
        }
        let masked = masked?;
        Some(match invalid {
            Some(invalid) => untag(&masked, &invalid),
            None => masked.into_bytes(),
        })
    }

    /// The text and PII layers over `text`, a value under `key`. `written`
    /// names the tokens in `text`, and those each layer writes.
    fn scrub_str(
        &self,
        text: &str,
        key: &[&str],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        written: &mut Written,
        unit: &mut Unit<'_>,
    ) -> Option<String> {
        let pairs = if self.layers.runs(Layer::Text)
            && field::may_mask(text.as_bytes(), scratch.spellings.plain())
        {
            let kind = self.found_kind(self.compiled().rules.len() + 1);
            self.scrub_pairs_str(text, &mut scratch.spellings, kind, report, written)
        } else {
            None
        };
        let current = pairs.as_deref().unwrap_or(text);
        let c = self.compiled();
        if !self.layers.runs(Layer::Pii) || c.pii.is_empty() {
            return pairs;
        }
        let (seen, memo) = (&mut scratch.pii_seen, &mut scratch.keys);
        // Most text holds no code, and its gate is read here rather than in a closure.
        if !written.coded {
            return c
                .pii_gate
                .may_find(current.as_bytes())
                .then(|| self.scrub_pii_str(current, (seen, memo), key, report, written, unit))
                .flatten()
                .or(pairs);
        }
        through_coded(current, written, report, &mut |read, written, report| {
            c.pii_gate
                .may_find(read.as_bytes())
                .then(|| {
                    let keys = (&mut *seen, &mut *memo);
                    self.scrub_pii_str(read, keys, key, report, written, unit)
                })
                .flatten()
        })
        .or(pairs)
    }

    /// The text layer: values after credential keys, URL passwords, bearer
    /// tokens, signed URL parameters and refused header values, each counted
    /// on the text row. `written` names the tokens in `text` and, once the
    /// text comes back masked, those in the text returned.
    fn scrub_pairs_str(
        &self,
        text: &str,
        spellings: &mut field::Spellings,
        kind: FindKind,
        report: &mut Report,
        written: &mut Written,
    ) -> Option<String> {
        let field = self.compiled().rules.len();
        let stem = &self.compiled().meta[field].token;
        // Each value hashes as the field layer hashes one, so the two agree.
        let keyed =
            |value: &str, out: &mut String| self.redactor.write_str(out, stem, value.as_bytes());
        let mask = self.pair_keyed.as_ref().map_or_else(
            || field::Mask::plain(&self.pair_token),
            |sample| field::Mask::keyed(sample, &keyed),
        );
        let mut pass = written.clone();
        let masked = field::mask_text_written(text, &self.credentials, mask, spellings, &mut pass);
        let Cow::Owned(masked) = masked else {
            return None;
        };
        if kind == FindKind::Redacted {
            *written = pass;
        }
        // Tokens a later pass wrote over an earlier one count once. A change
        // that left the count level, such as two tokens merged, still counts.
        let found = mask
            .count_in(&masked)
            .saturating_sub(mask.count_in(text))
            .max(1);
        report.add_n(field + 1, kind, found);
        (kind == FindKind::Redacted).then_some(masked)
    }

    /// `true` when report row `row` counts its finds and leaves the bytes.
    fn observes(&self, row: usize) -> bool {
        self.redactor.observes() || self.observe[row]
    }

    /// What a find on report row `row` counts as.
    fn found_kind(&self, row: usize) -> FindKind {
        if self.observes(row) {
            FindKind::Observed
        } else {
            FindKind::Redacted
        }
    }

    /// The PII layer over `text`, a value under `key`, the empty key for none.
    /// `written` names the tokens earlier layers wrote in `text`, and each
    /// check's are added for the next.
    ///
    /// A token a check writes holds words, `[CREDIT_CARD_REDACTED]` a card
    /// word, that anchor a check as any text does, and is shorter or longer
    /// than what it replaced, so each check that read the text before a write
    /// runs again over it, as a second scrub would read it. Past
    /// [`PII_ROUNDS`] a check still woken masks every candidate its check
    /// confirms. Each check's allowlisted and observed finds count as its
    /// last run left them. `memo` holds what keys read before found.
    fn scrub_pii_str(
        &self,
        text: &str,
        (seen, memo): (&mut regex_automata::PatternSet, &mut KeyMemo),
        key: &[&str],
        report: &mut Report,
        written: &mut Written,
        unit: &mut Unit<'_>,
    ) -> Option<String> {
        let c = self.compiled();
        let mut current: Cow<'_, str> = Cow::Borrowed(text);
        let mut candidates = c.pii_gate.candidates(text, seen);
        let mut keyed = KeyContext::new(key, c, memo);
        // Each check's last tally, kept only once one counts something.
        let mut tallies: Vec<(usize, Tally)> = Vec::new();
        // The checks that haven't read the text since its last write.
        let mut stale = 0_u32;
        let mut todo = u32::MAX;
        for round in 0..=PII_ROUNDS {
            let closed = round == PII_ROUNDS;
            if closed {
                todo = u32::MAX;
            }
            for k in 0..c.pii.len() {
                if candidates & todo & (1 << k) == 0 {
                    continue;
                }
                stale &= !(1 << k);
                let rule = self.pii_base() + k;
                let base = keyed.of(k);
                let cx = pii::Context {
                    tokens: pii::Tokens::written(&written.spans),
                    keyed: base.keyed || closed,
                    ..base
                };
                let (spans, tally, held) = self.pii_spans(k, &current, cx, unit);
                match tallies.iter_mut().find(|(i, _)| *i == k) {
                    Some((_, last)) => *last = tally,
                    None if tally.allowlisted + tally.observed > 0 => tallies.push((k, tally)),
                    None => {}
                }
                for run in held {
                    written.hold(run, rule);
                }
                if spans.is_empty() {
                    continue;
                }
                // A value this check left before and masks now is no exemption.
                // `spans` are sorted and apart, so one search finds the overlap.
                written.held.retain(|h| {
                    let at = spans.partition_point(|m| m.end <= h.span.start);
                    h.row != rule || spans.get(at).is_none_or(|m| m.start >= h.span.end)
                });
                let mut o = String::with_capacity(current.len() + 32 * spans.len());
                let mut copied = 0;
                for m in spans {
                    report.add(rule, FindKind::Redacted);
                    o.push_str(&current[copied..m.start]);
                    let to = o.len();
                    self.redactor.write_str(
                        &mut o,
                        &c.meta[rule].token,
                        current[m.clone()].as_bytes(),
                    );
                    written.wrote(m.clone(), to..o.len());
                    copied = m.end;
                }
                o.push_str(&current[copied..]);
                current = Cow::Owned(o);
                written.settle();
                stale = u32::MAX;
                // A token just written can hold what a later pattern matches.
                candidates = c.pii_gate.candidates(&current, seen);
            }
            // A value left that a token now makes sensitive is masked, and
            // its token read as any other.
            if let Some(o) = self.mask_vetoed(current.as_bytes(), written, report) {
                current = Cow::Owned(match String::from_utf8(o) {
                    Ok(o) => o,
                    Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
                });
                stale = u32::MAX;
                candidates = c.pii_gate.candidates(&current, seen);
            }
            // A check that read the text before a write reads it again: a
            // token can bring a word into its window or be the word.
            if candidates & stale == 0 {
                break;
            }
            todo = stale;
        }
        for (k, tally) in tallies {
            let rule = self.pii_base() + k;
            report.add_n(rule, FindKind::AllowlistedValue, tally.allowlisted);
            report.add_n(rule, FindKind::Observed, tally.observed);
        }
        match current {
            Cow::Owned(s) => Some(s),
            Cow::Borrowed(_) => None,
        }
    }

    /// The spans of `text` that PII check `k` masks, what it counts of the
    /// rest, and the runs of [`LogFp`] members it leaves, to hold.
    ///
    /// Each candidate is judged on its own: one an allowlist exempts is counted
    /// and left, and the ones kept merge into the spans written, so an exemption
    /// for one card never reaches another that overlaps it.
    fn pii_spans(
        &self,
        k: usize,
        text: &str,
        cx: pii::Context<'_>,
        unit: &mut Unit<'_>,
    ) -> (Vec<Range<usize>>, Tally, Vec<Range<usize>>) {
        let c = self.compiled();
        let rule = self.pii_base() + k;
        let bytes = text.as_bytes();
        let mut tally = Tally::default();
        let found = c.pii[k].confirmed_each(text, cx);
        let (found, held) = self.log_fp_kept(k, text, cx, found, unit);
        if found.is_empty() {
            return (found, tally, held);
        }
        // Candidates come in order, so the line of one usually holds the next, and
        // what each allowlist's line regexes said of it still stands. A config's
        // global allowlist is written for secrets in source, so PII never reads it.
        let lists = [&self.global[..], &self.pii_allow[k][..]];
        let mut line = 0..0;
        let mut line_hits: Vec<Option<bool>> = vec![None; lists.iter().map(|l| l.len()).sum()];
        let (exempt, kept): (Vec<_>, Vec<_>) = found.into_iter().partition(|m| {
            if !(line.start <= m.start && m.end <= line.end) {
                line = rule::line_bounds(bytes, m);
                line_hits.fill(None);
            }
            let mut from = 0;
            lists.iter().any(|allows| {
                let hits = &mut line_hits[from..from + allows.len()];
                from += allows.len();
                rule::allowlisted_in(allows, bytes, m.clone(), line.clone(), hits)
            })
        });
        let spans = pii::merge_spans(kept);
        let observe = self.observes(rule);
        // Exempt cards come in order of start, so one sweep of the spans serves them all.
        let mut first = 0;
        for m in &exempt {
            // An exempt card inside a span that is masked anyway is no exemption.
            while spans.get(first).is_some_and(|s| s.end <= m.start) {
                first += 1;
            }
            let masked = spans
                .get(first)
                .is_some_and(|s| s.start <= m.start && m.end <= s.end);
            if observe || !masked {
                tally.allowlisted += 1;
            }
        }
        if observe {
            tally.observed += spans.len();
            return (Vec::new(), tally, held);
        }
        (spans, tally, held)
    }

    /// `found`, PII check `k`'s candidates in `text`, less each [`LogFp`] member
    /// the policy didn't opt into, and those members as runs of overlapping
    /// ones, each counted as [`FindKind::LogFp`] once held. A word anywhere in
    /// `unit` that anchors the check, or a credential's name there, leaves no
    /// member exempt.
    fn log_fp_kept(
        &self,
        k: usize,
        text: &str,
        cx: pii::Context<'_>,
        found: Vec<Range<usize>>,
        unit: &mut Unit<'_>,
    ) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
        let check = &self.compiled().pii[k];
        let mut rows = logfp::Rows::default();
        let (skipped, kept): (Vec<_>, Vec<_>) = found.into_iter().partition(|m| {
            check
                .log_fp(text, m, cx, &mut rows)
                .is_some_and(|member| !self.log_fp.has(member))
                && !unit.anchors(k, check)
                && !unit.names_credential(&self.credentials)
        });
        (kept, pii::merge_spans(skipped))
    }

    /// Where the PII validators' report rows start: after the rules, the
    /// field row and the text row.
    fn pii_base(&self) -> usize {
        self.compiled().rules.len() + 2
    }

    /// The secret layer alone. `text` is read alone and, when `name`, the
    /// name it sits under, holds a rule's keyword, by `name.rules` as
    /// `name=text` and, where `text` holds a separator, `name text`, so a rule
    /// anchored on the name finds the value. Each read is scanned on its own
    /// and what one masks is masked whatever another left. A find wholly in
    /// the name is the name's, and left. A digest left is held until the
    /// call's tokens are known. A credential's name anywhere in `unit` leaves
    /// no digest exempt.
    fn scrub_secrets(
        &self,
        text: &[u8],
        name: SecretName<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        written: &mut Written,
        unit: &mut Unit<'_>,
    ) -> Option<Vec<u8>> {
        let c = self.compiled();
        if scratch.owner != c.id {
            *scratch = self.scratch();
        }
        let named = !name.read.is_empty() && !name.rules.is_empty();
        let pick = self.first_pick(text, scratch);
        if pick.is_none() && !named {
            return None;
        }
        let mut reads = Vec::new();
        if let Some(pick) = pick {
            self.read_secrets(text, pick, None, scratch, unit, &mut reads);
        }
        if named {
            for gap in [&b"="[..], b" "] {
                if gap == b" " && !opens_with_pair(text) {
                    continue;
                }
                let read = [name.read.as_bytes(), gap, text].concat();
                let pick = Pick::Only(name.rules);
                self.read_secrets(&read, pick, Some(name), scratch, unit, &mut reads);
            }
        }
        if reads.is_empty() {
            return None;
        }
        self.mask_reads(text, &mut reads, scratch, report, written)
    }

    /// `text` with what `reads` masks redacted, each read counted or, for a
    /// digest, held in `written`. `None` when nothing is masked.
    fn mask_reads(
        &self,
        text: &[u8],
        reads: &mut Vec<(usize, Range<usize>, Verdict)>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        written: &mut Written,
    ) -> Option<Vec<u8>> {
        // One verdict a rule and span, the one that masks most.
        reads.sort_unstable_by_key(|(rule, span, verdict)| (*rule, span.start, span.end, *verdict));
        reads.dedup_by(|b, a| a.0 == b.0 && a.1 == b.1);
        // Only a read that doesn't mask can be dropped.
        let left;
        let reads = if reads.iter().all(|r| r.2 == Verdict::Masked) {
            reads.as_slice()
        } else {
            left = without_masked_overlaps(reads);
            left.as_slice()
        };
        let mut found = std::mem::take(&mut scratch.found);
        found.clear();
        for (rule, span, verdict) in reads.iter().cloned() {
            match verdict {
                Verdict::Masked => {
                    let kind = self.found_kind(rule);
                    report.add(rule, kind);
                    if kind == FindKind::Redacted && !span.is_empty() {
                        found.push(Hit {
                            rule,
                            secret: char_bounds(text, span),
                        });
                    }
                }
                Verdict::Digest => written.hold(span, rule),
                Verdict::Low => report.add(rule, FindKind::LowEntropy),
                Verdict::Allowed => report.add(rule, FindKind::AllowlistedValue),
            }
        }
        let out = (!found.is_empty()).then(|| self.redact(text, &mut found, written));
        scratch.found = found;
        out
    }

    /// One read of the secret layer over `read`, running the rules `pick`
    /// names, each outcome put in `reads` at its place in the value. With
    /// `name`, `read` opens with it and a one-byte gap. A name cut from a
    /// longer one names no digest. Only a rule whose config marks it generic
    /// finds a digest.
    fn read_secrets(
        &self,
        read: &[u8],
        pick: Pick<'_>,
        name: Option<SecretName<'_>>,
        scratch: &mut ScrubScratch,
        unit: &mut Unit<'_>,
        reads: &mut Vec<(usize, Range<usize>, Verdict)>,
    ) {
        self.read_once(read, read, &[], pick, name, scratch, unit, reads);
        // A digest's `MD5:` or `SHA256:` ends a rule's value, so the read
        // without it finds the value after a key, and the digest test still
        // reads the prefix where it stands.
        if let Some((stripped, cuts)) = without_digest_prefixes(read) {
            // `Started` holds for `read`, not for what's left of it.
            let pick = match pick {
                Pick::Started => Pick::Keyed,
                other => other,
            };
            self.read_once(&stripped, read, &cuts, pick, name, scratch, unit, reads);
        }
    }

    /// The rules the read of `text` alone runs, `None` when no rule runs on
    /// it or on it less its digest prefixes.
    #[inline]
    fn first_pick(&self, text: &[u8], scratch: &ScrubScratch) -> Option<Pick<'static>> {
        let c = self.compiled();
        if !self.layers.runs(Layer::Secret) {
            return None;
        }
        if !c.unkeyed.is_empty() || !(scratch.spellings.plain() || text.is_ascii()) {
            return Some(Pick::Keyed);
        }
        if keywords_may_hold(c, text) {
            Some(Pick::Started)
        } else {
            (!c.cuts_keep_starts).then_some(Pick::Keyed)
        }
    }

    /// One scan of `scanned`, which is `read` less the bytes `cuts` name, each
    /// find put back in `read`'s places, as [`Scrubber::read_secrets`] reads.
    #[allow(
        clippy::too_many_arguments,
        reason = "one read's places and its outcomes"
    )]
    fn read_once(
        &self,
        scanned: &[u8],
        read: &[u8],
        cuts: &[(usize, usize)],
        pick: Pick<'_>,
        name: Option<SecretName<'_>>,
        scratch: &mut ScrubScratch,
        unit: &mut Unit<'_>,
        reads: &mut Vec<(usize, Range<usize>, Verdict)>,
    ) {
        let (at, cut) = name.map_or((0, false), |n| (n.read.len() + 1, n.cut));
        // A place in `scanned` as one in `read`: a start lands after the bytes
        // cut there, an end before them. Each cut holds the bytes cut so far.
        let back = |p: usize, end: bool| {
            let n = cuts.partition_point(|&(c, _)| c < p || (!end && c == p));
            p + n.checked_sub(1).map_or(0, |i| cuts[i].1)
        };
        let placed =
            |r: &Range<usize>| back(r.start, false)..back(r.end, true).max(back(r.start, false));
        // A find's place in the value, `None` when it lies wholly in the name.
        let in_text = |r: &Range<usize>| (r.end > at).then(|| r.start.max(at) - at..r.end - at);
        self.scan_rules(scanned, pick, scratch, |rule, outcome| {
            let (secret, verdict) = match outcome {
                Outcome::Found {
                    matched,
                    secret,
                    leave,
                } => {
                    let (matched, secret) = (placed(&matched), placed(&secret));
                    let digest = leave
                        && !self.log_fp.has(LogFp::Digest)
                        && self.compiled().rules[rule].log_fp_digest
                        && !(cut && matched.start < at)
                        && logfp::digest(read, &matched, &secret)
                        && !unit.names_credential(&self.credentials);
                    (
                        secret,
                        if digest {
                            Verdict::Digest
                        } else {
                            Verdict::Masked
                        },
                    )
                }
                Outcome::LowEntropy { secret } => (placed(&secret), Verdict::Low),
                Outcome::Allowlisted { secret } => (placed(&secret), Verdict::Allowed),
                Outcome::Dropped => return false,
            };
            let Some(span) = in_text(&secret) else {
                return true;
            };
            reads.push((rule, span, verdict));
            verdict != Verdict::Masked
        });
    }

    /// The scratch's names, emptied to keep those that can hold a match.
    pub(super) fn take_names(&self, scratch: &mut ScrubScratch) -> Names {
        let mut names = std::mem::take(&mut scratch.names);
        names.reset(self.compiled().shortest);
        names
    }

    /// Whether the secret layer finds a secret it would mask in a name of
    /// `names`, counting nothing, the names handed back to the scratch.
    ///
    /// The names are read joined first, a line each, for any match of a
    /// rule's regex at all, whatever its allowlists, entropy, secret group or
    /// marker make of it. To a rule with no `^` or `$`, a line break reads as
    /// a text's start or end does, so any match a name holds alone is a match
    /// joined. Where a rule matches joined, or a rule with `^` or `$` can run,
    /// each name is read on its own, so no match runs across two.
    /// The mask is no secret, even when a rule matches it, so a scrubbed
    /// record scrubs again unchanged. Each name is read, so each secret an
    /// observed rule finds goes in `observed` with its rule.
    pub(super) fn names_hold_secret(
        &self,
        names: Names,
        scratch: &mut ScrubScratch,
        observed: &mut Vec<(usize, Vec<u8>)>,
    ) -> bool {
        let joined = &names.lines.lines;
        let held = !joined.is_empty() && {
            scratch.run.clear();
            let mut matched = false;
            self.scan(joined, scratch, |_, _| {
                matched = true;
                false
            });
            let anchored = scratch.run.iter().any(|&i| self.compiled().anchored[i]);
            let mut held = false;
            if matched || anchored {
                for n in names.each() {
                    held |= n != self.pair_token.as_bytes()
                        && self.name_holds_secret(n, scratch, observed);
                }
            }
            held
        };
        scratch.names = names;
        held
    }

    /// [`Scrubber::names_hold_secret`], each observed secret counted.
    pub(super) fn names_hold_secret_counted(
        &self,
        names: Names,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        let mut observed = Vec::new();
        let held = self.names_hold_secret(names, scratch, &mut observed);
        self.count_observed(observed, report);
        held
    }

    /// Counts each secret of `observed` once under its rule, however many
    /// names held it.
    pub(super) fn count_observed(&self, mut observed: Vec<(usize, Vec<u8>)>, report: &mut Report) {
        if observed.is_empty() {
            return;
        }
        self.own(report);
        observed.sort_unstable();
        observed.dedup();
        for (rule, _) in observed {
            report.add(rule, FindKind::Observed);
        }
    }

    /// Whether the secret layer finds a secret it would mask in `name`, each
    /// secret an observed rule finds put in `observed` with its rule.
    fn name_holds_secret(
        &self,
        name: &[u8],
        scratch: &mut ScrubScratch,
        observed: &mut Vec<(usize, Vec<u8>)>,
    ) -> bool {
        let mut held = false;
        self.scan(name, scratch, |rule, outcome| {
            if let Outcome::Found { secret, .. } = outcome
                && !secret.is_empty()
            {
                if self.observes(rule) {
                    observed.push((rule, name[secret].to_vec()));
                } else {
                    held = true;
                }
            }
            false
        });
        held
    }

    /// Hands `names` a name no write-back can replace, for the secret layer
    /// and, where the text or PII layers may change it, for them: a literal
    /// name or other text the record holds whole, such as a namespace URI,
    /// and a field's name whole and each key decoded for the
    /// secret layer and each key for the others. A field's name is a path
    /// its parser wrote, read a key at a time as the record reads it, so an
    /// RFC 5424 name such as `structured_data.origin@32473.ip` holds no
    /// address. Each name, and each key of a field's, is read only where its
    /// value at `at` is, and a field's name whole only where every key is.
    /// `memo` holds each name's answer, so a name every record repeats is
    /// read once.
    fn keep_fixed(&self, names: &mut Names, name: Name<'_>, at: NameKeys<'_>, memo: &mut KeyMemo) {
        if self.names_scoped() {
            return self.keep_scoped(names, name, at, memo);
        }
        // Other text the record holds, such as a namespace URI, can't be
        // rewritten either, so it is read as a literal name is.
        let (path, name) = match name {
            Name::Literal(name) | Name::Context(name) => (false, name),
            Name::Path(name) => (true, name),
        };
        names.push(name);
        let text = match std::str::from_utf8(name) {
            Ok(text) if path => text,
            _ => {
                if self.key_may_mask(name, memo) {
                    names.fixed.push(name);
                }
                return;
            }
        };
        for key in keys(text) {
            if key.len() != name.len() {
                names.push(key.as_bytes());
            }
            if self.key_may_mask(key.as_bytes(), memo) {
                names.fixed.push(key.as_bytes());
            }
        }
    }

    /// [`Scrubber::keep_fixed`] under a scope or an exception. Its key loop
    /// is its own, as sharing one grew `keep_fixed` and cost the unscoped walk.
    #[cold]
    #[inline(never)]
    fn keep_scoped(&self, names: &mut Names, name: Name<'_>, at: NameKeys<'_>, memo: &mut KeyMemo) {
        let (path, name) = match name {
            Name::Literal(name) | Name::Context(name) => (false, name),
            Name::Path(name) => (true, name),
        };
        let text = std::str::from_utf8(name).ok().filter(|_| path);
        let Some(text) = text else {
            if self.name_read(at, &mut memo.levels) {
                names.push(name);
                if self.key_may_mask(name, memo) {
                    names.fixed.push(name);
                }
            }
            return;
        };
        let n = keys(text).count();
        let read = self
            .names_read(at, n, &mut memo.levels)
            .filter(|read| read.len() == n);
        let read_at = |i: usize| read.as_ref().is_none_or(|read| read[i]);
        let whole = read.as_ref().is_none_or(|read| !read.contains(&false));
        if whole {
            names.push(name);
        }
        for (i, key) in keys(text).enumerate() {
            if !read_at(i) {
                continue;
            }
            if key.len() != name.len() || !whole {
                names.push(key.as_bytes());
            }
            if self.key_may_mask(key.as_bytes(), memo) {
                names.fixed.push(key.as_bytes());
            }
        }
    }

    /// Whether the secret layer finds a secret it would mask in `name`, a
    /// field's, read whole and a key at a time where [`Scrubber::keep_fixed`]
    /// reads them, counting nothing.
    #[cfg(feature = "parse")]
    pub(super) fn path_holds_secret(&self, name: &str, scratch: &mut ScrubScratch) -> bool {
        if self.names_scoped() {
            return self.path_holds_secret_scoped(name, scratch);
        }
        self.path_holds_secret_in(name, scratch, &AllKeys)
    }

    /// [`Scrubber::path_holds_secret`] under a scope or an exception.
    #[cfg(feature = "parse")]
    #[cold]
    #[inline(never)]
    fn path_holds_secret_scoped(&self, name: &str, scratch: &mut ScrubScratch) -> bool {
        self.path_holds_secret_in(name, scratch, &self.keys_read(name))
    }

    /// [`Scrubber::path_holds_secret`], reading the keys `read` marks.
    #[cfg(feature = "parse")]
    #[inline]
    fn path_holds_secret_in<R: KeyReads>(
        &self,
        name: &str,
        scratch: &mut ScrubScratch,
        read: &R,
    ) -> bool {
        let token = self.pair_token.as_str();
        let holds = |text: &str, scratch: &mut ScrubScratch| {
            text != token && self.holds_secret(text.as_bytes(), scratch)
        };
        (read.whole() && holds(name, scratch))
            || keys(name)
                .enumerate()
                .any(|(i, key)| read.reads(i) && holds(&key, scratch))
    }

    /// `name`, a field's, with each key the text and PII layers change
    /// written as they write it, its finds counted as a value's. A key the
    /// scope or an exception leaves unread stays. `None` when they change no
    /// key.
    #[cfg(feature = "parse")]
    pub(super) fn masked_path(
        &self,
        name: &str,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<String> {
        if self.names_scoped() {
            return self.masked_path_scoped(name, scratch, report);
        }
        self.masked_path_in(name, scratch, report, &AllKeys)
    }

    /// [`Scrubber::masked_path`] under a scope or an exception.
    #[cfg(feature = "parse")]
    #[cold]
    #[inline(never)]
    fn masked_path_scoped(
        &self,
        name: &str,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<String> {
        self.masked_path_in(name, scratch, report, &self.keys_read(name))
    }

    /// [`Scrubber::masked_path`], writing the keys `read` marks.
    #[cfg(feature = "parse")]
    #[inline]
    fn masked_path_in<R: KeyReads>(
        &self,
        name: &str,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        read: &R,
    ) -> Option<String> {
        let mut out: Option<String> = None;
        for (n, key) in keys(name).enumerate() {
            let masked = if read.reads(n) {
                self.mask_name(key.as_bytes(), scratch, report)
            } else {
                None
            };
            if masked.is_some() && out.is_none() {
                let mut before = String::with_capacity(name.len() + 16);
                keys(name)
                    .take(n)
                    .for_each(|k| crate::sub::scrub::path::push_key(&mut before, &k));
                out = Some(before);
            }
            if let Some(out) = out.as_mut() {
                let key = masked.map_or(key, |m| Cow::Owned(String::from_utf8_lossy(&m).into()));
                crate::sub::scrub::path::push_key(out, &key);
            }
        }
        out
    }

    /// Whether the text or PII layers change a name the scratch's names
    /// flagged with [`Scrubber::keep_fixed`], counting as a value's finds
    /// count.
    pub(super) fn fixed_names_mask(&self, scratch: &mut ScrubScratch, report: &mut Report) -> bool {
        let names = std::mem::take(&mut scratch.names);
        let masks = names
            .fixed
            .each()
            .any(|n| self.mask_name(n, scratch, report).is_some());
        scratch.names = names;
        masks
    }

    /// What the text and PII layers write over `name`, a name a record holds
    /// outside its values, its finds counted as a value's are. `None` when
    /// they leave it, and for the mask. The secret layer reads every name
    /// before this, and a find there fails the record closed. No [`LogFp`]
    /// member in a name is exempt.
    pub(super) fn mask_name(
        &self,
        name: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        if !self.key_may_mask(name, &mut scratch.keys) || name == self.pair_token.as_bytes() {
            return None;
        }
        self.own(report);
        let mut rereads = report.take_rereads();
        let [counted, _] = &mut *rereads;
        let out = self.plainly(name, scratch, |scratch| {
            self.scrub_text_read(
                name,
                Secrets::Skip,
                &[],
                UnitOf::Sensitive,
                scratch,
                counted,
            )
        });
        // A name ending in its separator, as `password= ` does, has no value after it, so the
        // credential find there isn't counted, written or observed, and every other find is.
        // An edit that only adds to the name leaves it as it was.
        let bare = std::str::from_utf8(name)
            .ok()
            .and_then(field::bare_separator_end);
        if bare.is_some() {
            let field = self.compiled().rules.len();
            counted.take_one(field, self.found_kind(field));
        }
        report.absorb(counted);
        let appended = out
            .as_ref()
            .is_some_and(|out| out.starts_with(&name[..bare.unwrap_or(name.len())]));
        report.put_rereads(rereads);
        out.filter(|_| !appended)
    }

    /// `false` only when neither the text layer nor a PII check can change
    /// `name`, each layer's answer read once while `memo` holds it.
    fn key_may_mask(&self, name: &[u8], memo: &mut KeyMemo) -> bool {
        let c = self.compiled();
        let text = self.layers.runs(Layer::Text);
        let pii = self.layers.runs(Layer::Pii) && !c.pii.is_empty();
        if !text && !pii {
            return false;
        }
        let may = memo.answer(c.id, name, KeyMemo::TEXT_MAY | KeyMemo::PII_MAY, || {
            (u8::from(field::may_mask(name, false)) * KeyMemo::TEXT_MAY)
                | (u8::from(c.pii_gate.may_find(name)) * KeyMemo::PII_MAY)
        });
        (text && may & KeyMemo::TEXT_MAY != 0) || (pii && may & KeyMemo::PII_MAY != 0)
    }

    /// Whether the secret layer finds a secret in `text` that it would mask,
    /// counting nothing.
    pub(super) fn holds_secret(&self, text: &[u8], scratch: &mut ScrubScratch) -> bool {
        let mut held = false;
        self.scan(text, scratch, |rule, outcome| {
            held |= matches!(outcome, Outcome::Found { secret, .. } if !secret.is_empty())
                && !self.observes(rule);
            false
        });
        held
    }

    /// `text` with each run of overlapping or touching secrets replaced by one
    /// token, named for the rule whose secret starts first, the longest on a tie.
    fn redact(&self, text: &[u8], found: &mut [Hit], written: &mut Written) -> Vec<u8> {
        found.sort_unstable_by(|a, b| {
            (a.secret.start, b.secret.end, a.rule).cmp(&(b.secret.start, a.secret.end, b.rule))
        });
        let mut out = Vec::with_capacity(text.len() + 32 * found.len());
        let mut at = 0;
        let mut i = 0;
        while i < found.len() {
            let first = &found[i];
            let mut end = first.secret.end;
            let mut j = i + 1;
            while j < found.len() && found[j].secret.start <= end {
                end = end.max(found[j].secret.end);
                j += 1;
            }
            out.extend_from_slice(&text[at..first.secret.start]);
            let to = out.len();
            self.redactor.write(
                &mut out,
                &self.compiled().meta[first.rule].token,
                &text[first.secret.start..end],
            );
            written.wrote(first.secret.start..end, to..out.len());
            at = end;
            i = j;
        }
        out.extend_from_slice(&text[at..]);
        written.settle();
        out
    }

    /// Run every rule whose keywords appear, calling `on` with each outcome.
    /// `on` answers `true` for a find it leaves in place, which the rule then
    /// reads inside, as [`rule::Rule::run`] does.
    fn scan(
        &self,
        text: &[u8],
        scratch: &mut ScrubScratch,
        on: impl FnMut(usize, Outcome) -> bool,
    ) {
        self.scan_rules(text, Pick::Keyed, scratch, on);
    }

    /// [`Scrubber::scan`] with the rules `pick` names.
    fn scan_rules(
        &self,
        text: &[u8],
        pick: Pick<'_>,
        scratch: &mut ScrubScratch,
        mut on: impl FnMut(usize, Outcome) -> bool,
    ) {
        let c = self.compiled();
        // `Started` follows both checks.
        let started = matches!(pick, Pick::Started);
        if !started && scratch.owner != c.id {
            *scratch = self.scratch();
        }
        if !started && !self.layers.runs(Layer::Secret) {
            return;
        }
        // Clean ASCII text is ruled out before it is copied.
        let ascii = started || scratch.spellings.plain() || text.is_ascii();
        scratch.run.clear();
        if let Pick::Only(only) = pick {
            scratch.run.extend_from_slice(only);
        } else {
            if !started && ascii && c.unkeyed.is_empty() && !keywords_may_hold(c, text) {
                return;
            }
            rule::fold_into(text, ascii, &mut scratch.lower);
            if !ascii
                && c.unkeyed.is_empty()
                && !c.keyword_starts.may_hold(scratch.lower.iter().copied())
            {
                return;
            }
            scratch.run.extend_from_slice(&c.unkeyed);
            let (keyed, run, gate) = (&c.keyed, &mut scratch.run, &mut scratch.gate_hits);
            gate.clear();
            c.keywords
                .for_each_match(&scratch.lower, &mut scratch.hits, |m| {
                    let rule = keyed[m.index];
                    run.push(rule);
                    if c.rules[rule].reads_hits() {
                        gate.push((rule, m.at));
                    }
                });
            scratch.run.sort_unstable();
            scratch.run.dedup();
        }
        if scratch.run.is_empty() {
            return;
        }
        // gitleaks' rules read `\s` as ASCII white space only.
        let read = if ascii {
            text
        } else {
            ascii_spaces(text, &mut scratch.spaced)
        };
        // A keyword starts in ASCII text where it starts in the fold.
        let located = ascii && !matches!(pick, Pick::Only(_));
        for &i in &scratch.run {
            let hits = (located && c.rules[i].reads_hits()).then(|| {
                let gate = &scratch.gate_hits;
                let from = gate.partition_point(|h| h.0 < i);
                &gate[from..from + gate[from..].partition_point(|h| h.0 == i)]
            });
            c.rules[i].run(
                if c.rules[i].reads_commands() {
                    text
                } else {
                    read
                },
                Allows {
                    config: &c.global,
                    policy: &self.global,
                    own: &self.rule_allow[i],
                },
                self.allow_marker == AllowMarker::Honour,
                &mut scratch.caps[i],
                (&mut scratch.keyword_hits, hits),
                |o| on(i, o),
            );
        }
    }
}

/// The flags curl takes `user:password` after, as in `curl -u bob:pw`.
const USER_FLAGS: [&str; 4] = ["-u", "--user", "-U", "--proxy-user"];

/// The flags curl takes `user:password` glued to, as in `--user=bob:pw`.
const USER_PAIRS: [&[u8]; 2] = [b"--user=", b"--proxy-user="];

/// What the value of a PowerShell web parameter looks like.
#[derive(Clone, Copy)]
enum WebValue {
    /// A `scheme://` start.
    Uri,
    /// `$true` or `$false`.
    Switch,
}

impl WebValue {
    /// Whether `value` looks like this kind of value.
    fn fits(self, value: &[u8]) -> bool {
        match self {
            Self::Uri => {
                let scheme = value
                    .iter()
                    .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                    .count();
                value.first().is_some_and(u8::is_ascii_alphabetic)
                    && value[scheme..].starts_with(b"://")
            }
            Self::Switch => {
                value.eq_ignore_ascii_case(b"$true") || value.eq_ignore_ascii_case(b"$false")
            }
        }
    }
}

/// The PowerShell web parameters curl's `-u` also spells, lower-cased, each
/// with the one value form that is not a password. A parameter that takes a
/// free-text value (`-UserAgent:`, `-UnixSocket:`) is not here: its value
/// can be a password, so it masks.
const WEB_PARAMETERS: [(&[u8], WebValue); 2] = [
    (b"uri", WebValue::Uri),
    (b"usebasicparsing", WebValue::Switch),
];

/// Whether `arg`, an item after curl, is one of [`USER_PAIRS`] or `-u` or
/// `-U` with a value glued on. A [`WEB_PARAMETERS`] name is `-u` and a
/// password in curl, so it stays only with a value in that parameter's form.
fn holds_userinfo(arg: &[u8]) -> bool {
    if USER_PAIRS.iter().any(|pair| arg.starts_with(pair)) {
        return true;
    }
    let [b'-', b'u' | b'U', _, ..] = arg else {
        return false;
    };
    let mut parts = arg[1..].splitn(2, |&b| b == b':');
    let name = parts.next().unwrap_or_default();
    let Some((_, form)) = WEB_PARAMETERS
        .iter()
        .find(|(p, _)| name.eq_ignore_ascii_case(p))
    else {
        return true;
    };
    parts.next().is_some_and(|value| !form.fits(value))
}

/// `user:password`, or a flag [`holds_userinfo`] and that pair, with `mask`
/// over the password after the first `:`. `None` with no `:` or nothing
/// masked.
fn user_password(value: &[u8], mask: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    let colon = memchr::memchr(b':', value)?;
    let masked = mask(&value[colon + 1..])?;
    let mut out = value[..=colon].to_vec();
    out.extend(masked);
    Some(out)
}

/// What opens a command-line flag: `-` and `/`, PowerShell's dashes, and the
/// full-width ones Windows maps to `-` and `/` for a program that reads its
/// line as ANSI.
const FLAG_DASHES: [char; 9] = [
    '-', '/', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '\u{fe63}', '\u{ff0d}', '\u{ff0f}',
];

/// Whether `value` holds a closer of the typographic quote `flag` opens and
/// leaves open, by PowerShell's quote sets, as the C runtime splits
/// `“hunter 2”` into `“hunter` and `2”`.
fn closes_split_quote(flag: &str, value: &[u8]) -> bool {
    field::unclosed_quote(flag).is_some_and(|closers| {
        std::str::from_utf8(value).is_ok_and(|v| field::closer_end(v, closers).is_some())
    })
}

/// The name the item before an argument gives it, in
/// [`Scrubber::scrub_argument_with`] and in a record's lists. A switch gives
/// its name, as [`switch_name`] reads it. Other text gives itself less its
/// [`FLAG_DASHES`] where that is a credential name and the text opens with a
/// dash, as `--db password` does, or, with `words`, is one word, as
/// `password` is, or, with or without `words`, one word and an `=` or `:`, as
/// sc.exe's `password= x` is. A word gives the `pass` or `pw` it ends with,
/// as `dbpass` and `rootpw` do, as [`pass_suffix`] reads it. A command line
/// takes `words`, and so does a record's list holding a flag, so a list of
/// field names such as `["password", "username"]` names nothing. `None` for
/// anything else, as `-1`, `--`, `bad password for bob` and a pair holding
/// its own value, as `/password:x` is.
pub(super) fn flag_name<'f>(
    credentials: &CredentialMatcher,
    item: &'f str,
    words: bool,
) -> Option<FlagName<'f>> {
    if let Some(found) = switch_name(credentials, item) {
        if !found.credential
            && let Cow::Borrowed(word) = found.name
            && let Some(end) = pass_suffix(word)
        {
            return Some(FlagName::checked(credentials, end));
        }
        return Some(found);
    }
    let bare = item.trim_start_matches(FLAG_DASHES);
    if bare
        .split_once(['=', ':'])
        .is_some_and(|(_, value)| !value.is_empty())
    {
        return None;
    }
    let first = bare.chars().next()?;
    let letter = |c: char| c.is_ascii_alphabetic() || !c.is_ascii();
    let dashed = || bare.len() < item.len() && bare.chars().any(letter);
    let name = bare.strip_suffix(['=', ':']).unwrap_or(bare);
    let open = words || name.len() < bare.len();
    let word = || open && letter(first) && name.chars().all(pii::is_name_char);
    if dashed() && credentials.matches(bare, "") {
        return Some(FlagName::credential(Cow::Borrowed(bare)));
    }
    if !word() {
        return None;
    }
    if credentials.matches(name, "") {
        return Some(FlagName::credential(Cow::Borrowed(name)));
    }
    pass_suffix(name).map(|end| FlagName::checked(credentials, end))
}

/// The `pass` or `pw` that `word` ends with after a letter, as `dbpass` and
/// `rootpw` do, unless `word` is an English word or a tool's name ending in
/// one, as `bypass` and `multipass` are.
fn pass_suffix(word: &str) -> Option<&str> {
    const ENGLISH: [&str; 7] = [
        "bypass",
        "compass",
        "encompass",
        "overpass",
        "surpass",
        "trespass",
        "underpass",
    ];
    const TOOLS: [&str; 3] = ["keepass", "multipass", "sshpass"];
    let suffix = ["pass", "pw"].into_iter().find_map(|end| {
        let cut = word.len().checked_sub(end.len())?;
        let tail = word.get(cut..)?;
        let head = &word[..cut];
        let lettered = head.chars().any(char::is_alphabetic);
        (lettered && tail.eq_ignore_ascii_case(end)).then_some(tail)
    })?;
    let named = ENGLISH
        .iter()
        .chain(&TOOLS)
        .any(|e| e.eq_ignore_ascii_case(word));
    (!named).then_some(suffix)
}

/// Whether `item` is a switch holding its own value, as `--token=abc` and
/// `/password:x` are: a record's list holding one reads as a command line,
/// though [`flag_name`] gives it no name. A `/` switch holds one only under a
/// credential name, so `/user:bob` stays an item of its own.
pub(super) fn holds_value(credentials: &CredentialMatcher, item: &str) -> bool {
    let bare = item.trim_start_matches(FLAG_DASHES);
    let Some((key, value)) = bare.split_once(['=', ':']) else {
        return false;
    };
    let slash = item.starts_with(['/', '\u{ff0f}']);
    bare.len() < item.len()
        && !value.is_empty()
        && key.chars().next().is_some_and(char::is_alphabetic)
        && key.chars().all(pii::is_name_char)
        && (!slash || credentials.matches(key, ""))
}

/// The name a command-line switch gives the argument after it: `flag` less
/// its [`FLAG_DASHES`], a letter then name characters only, then an optional
/// `=` or `:`. A name of 4 letters or more that starts a credential term is
/// that term, as PowerShell reads `-Passw` as `-Password`, unless it holds a
/// card word, so `--card` keeps the card checks. `None` for any other
/// text, as `- reset password`, `-1` and `--` are, and for a switch holding
/// its value after `=`.
fn switch_name<'f>(credentials: &CredentialMatcher, flag: &'f str) -> Option<FlagName<'f>> {
    let bare = flag.trim_start_matches(FLAG_DASHES);
    let name = bare.strip_suffix(['=', ':']).unwrap_or(bare);
    let first = name.chars().next()?;
    if bare.len() == flag.len()
        || (first.is_ascii() && !first.is_ascii_alphabetic())
        || !name.chars().all(pii::is_name_char)
    {
        return None;
    }
    if credentials.matches(name, "") {
        return Some(FlagName::credential(Cow::Borrowed(name)));
    }
    let term = credentials
        .prefix_term(name)
        .filter(|_| !pii::names_card(name));
    Some(term.map_or(
        FlagName {
            name: Cow::Borrowed(name),
            credential: false,
        },
        |term| FlagName {
            name: Cow::Owned(term.to_owned()),
            credential: credentials.matches(term, ""),
        },
    ))
}

/// A name an item gives the argument after it, and whether the credential
/// rules read it as a credential name.
pub(super) struct FlagName<'f> {
    pub(super) name: Cow<'f, str>,
    pub(super) credential: bool,
}

impl<'f> FlagName<'f> {
    const fn credential(name: Cow<'f, str>) -> Self {
        Self {
            name,
            credential: true,
        }
    }

    /// `name`, with the credential rules' verdict on it.
    fn checked(credentials: &CredentialMatcher, name: &'f str) -> Self {
        Self {
            name: Cow::Borrowed(name),
            credential: credentials.matches(name, ""),
        }
    }
}

/// `text` with each white space character past ASCII written as ASCII spaces,
/// one for each of its bytes, so a rule's `\s` reads it and every offset
/// stays. `text` itself when it holds none, else the copy in `out`.
#[inline(never)]
fn ascii_spaces<'t>(text: &'t [u8], out: &'t mut Vec<u8>) -> &'t [u8] {
    let wide = |c: char| !c.is_ascii() && c.is_whitespace();
    if !text
        .utf8_chunks()
        .any(|chunk| chunk.valid().chars().any(wide))
    {
        return text;
    }
    out.clear();
    for chunk in text.utf8_chunks() {
        let mut copied = 0;
        let valid = chunk.valid();
        for (i, c) in valid.char_indices().filter(|&(_, c)| wide(c)) {
            out.extend_from_slice(&valid.as_bytes()[copied..i]);
            out.resize(out.len() + c.len_utf8(), b' ');
            copied = i + c.len_utf8();
        }
        out.extend_from_slice(&valid.as_bytes()[copied..]);
        out.extend_from_slice(chunk.invalid());
    }
    out
}

/// Whether ASCII `text` may hold a keyword of the rules in `c`, read in blocks.
fn keywords_may_hold(c: &Compiled, text: &[u8]) -> bool {
    #[cfg(test)]
    if field::plain_forced_off() {
        return c
            .keyword_starts
            .may_hold(text.iter().map(u8::to_ascii_lowercase));
    }
    c.keyword_starts.may_hold_folded(text, Fold::Lower)
}

#[cfg(test)]
thread_local! {
    /// The steps [`without_masked_overlaps`] has taken on this thread: one a
    /// read, and one each time its cursor passes a masked span.
    pub(super) static OVERLAP_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `reads`, sorted by rule then span, less each one a rule left that a read
/// of the same rule masks across: that rule masks it. Each rule's reads are
/// one run, its masked spans merged as they come, then one cursor moves
/// forward over them as the reads' starts do. This pass is linear in the
/// reads, after the caller's O(m log m) sort.
fn without_masked_overlaps(
    reads: &[(usize, Range<usize>, Verdict)],
) -> Vec<(usize, Range<usize>, Verdict)> {
    let mut kept = Vec::with_capacity(reads.len());
    let mut masked: Vec<Range<usize>> = Vec::new();
    for group in reads.chunk_by(|a, b| a.0 == b.0) {
        masked.clear();
        for (_, span, _) in group.iter().filter(|r| r.2 == Verdict::Masked) {
            match masked.last_mut() {
                Some(last) if span.start < last.end => last.end = last.end.max(span.end),
                _ => masked.push(span.clone()),
            }
        }
        // The first merged span that ends past the read's start.
        let mut at = 0;
        for read in group {
            let (_, span, verdict) = read;
            #[cfg(test)]
            OVERLAP_STEPS.with(|n| n.set(n.get() + 1));
            while masked.get(at).is_some_and(|m| m.end <= span.start) {
                #[cfg(test)]
                OVERLAP_STEPS.with(|n| n.set(n.get() + 1));
                at += 1;
            }
            if *verdict == Verdict::Masked || masked.get(at).is_none_or(|m| m.start >= span.end) {
                kept.push(read.clone());
            }
        }
    }
    kept
}

/// `text` less each digest prefix, `MD5:`, `SHA1:`, `SHA256:`, `SHA384:` or
/// `SHA512:` in any case, that a value follows after a blank or a separator,
/// with where each cut sits in the result and the bytes cut up to it. `None`
/// when there is none.
fn without_digest_prefixes(text: &[u8]) -> Option<(Vec<u8>, Vec<(usize, usize)>)> {
    let mut cuts: Vec<Range<usize>> = Vec::new();
    for colon in memchr::memchr_iter(b':', text) {
        let Some(&next) = text.get(colon + 1) else {
            continue;
        };
        // Each prefix ends in a digit of its own.
        let p: &[u8] = match colon.checked_sub(1).map(|i| text[i]) {
            Some(b'5') => b"md5",
            Some(b'1') => b"sha1",
            Some(b'6') => b"sha256",
            Some(b'4') => b"sha384",
            Some(b'2') => b"sha512",
            _ => continue,
        };
        if !(next.is_ascii_alphanumeric() || next == b'+' || next == b'/') {
            continue;
        }
        let Some(start) = colon.checked_sub(p.len()) else {
            continue;
        };
        let before = start.checked_sub(1).map(|i| text[i]);
        if text[start..colon].eq_ignore_ascii_case(p) && before.is_none_or(opens_digest) {
            cuts.push(start..colon + 1);
        }
    }
    if cuts.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut places = Vec::with_capacity(cuts.len());
    let (mut copied, mut removed) = (0, 0);
    for cut in cuts {
        out.extend_from_slice(&text[copied..cut.start]);
        removed += cut.len();
        places.push((out.len(), removed));
        copied = cut.end;
    }
    out.extend_from_slice(&text[copied..]);
    Some((out, places))
}

/// Whether a digest prefix after `b` is cut by [`without_digest_prefixes`].
fn opens_digest(b: u8) -> bool {
    b.is_ascii_whitespace() || b"=:\"'>,".contains(&b)
}

/// Whether `value` opens with a key and its separator within a rule's reach
/// of its start, with room for a secret after, as `hash: ...` does, so a
/// name read before it with a blank, `api hash: ...`, can be one key.
fn opens_with_pair(value: &[u8]) -> bool {
    let key = value
        .iter()
        .take(24)
        .take_while(|b| b.is_ascii_alphanumeric() || b"_.- \t'\"".contains(b))
        .count();
    let rest = &value[key..];
    rest.len() > 9 && matches!(rest[0], b'=' | b':' | b'|' | b'>' | b',' | b'?')
}

/// What a member's key says it is in its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// It names a pair's value, as `name`, `key` and `ParameterKey` do.
    Name,
    /// It holds a pair's value, as `value`, `val` and `parameterValue` do.
    Value,
    /// It names what kind of thing its object is, as `type`, `object` and
    /// `payment_method` do.
    Kind,
    /// It names the sibling its key starts with, as `cs1Label` names `cs1`.
    Label,
    /// None of them.
    Other,
}

/// The role `key`'s last word gives it, either case: the whole key, or a tail
/// after a separator or a capital, as cloud tags, container env lists, header
/// lists and `ParameterKey` write them.
fn role_of(key: &str) -> Role {
    use Role::{Kind, Label, Name, Other, Value};
    let b = key.as_bytes();
    let words: &[(&str, Role)] = match b.last().map(u8::to_ascii_lowercase) {
        Some(b'e') => &[
            ("name", Name),
            ("value", Value),
            ("type", Kind),
            ("scheme", Kind),
        ],
        Some(b'y') => &[("key", Name), ("category", Kind)],
        Some(b'd') => &[
            ("field", Name),
            ("kind", Kind),
            ("method", Kind),
            ("brand", Kind),
        ],
        Some(b'r') => &[("header", Name)],
        Some(b'l') => &[("val", Value), ("label", Label)],
        Some(b't') => &[("object", Kind)],
        Some(b's') => &[("values", Value), ("class", Kind)],
        _ => return Other,
    };
    let ends_in = |w: &str| {
        let at = b.len().wrapping_sub(w.len());
        b.len() >= w.len()
            && b[at..].eq_ignore_ascii_case(w.as_bytes())
            && (at == 0 || !b[at - 1].is_ascii_alphanumeric() || b[at].is_ascii_uppercase())
    };
    words
        .iter()
        .find(|&&(w, _)| ends_in(w))
        .map_or(Other, |&(_, role)| role)
}

/// Whether `key` is a pair's role word alone, either case: `name`, `key`,
/// `field`, `header`, `value` or `val`, and not `displayName`.
fn is_role_word(key: &str) -> bool {
    ["name", "key", "field", "header", "value", "val"]
        .iter()
        .any(|w| key.eq_ignore_ascii_case(w))
}

/// Whether `key` holds a header's name in a header list's item: a role word
/// for a pair's name, alone or after `header`, as `name`, `headerName` and
/// `header_key` are. A header map's key, as `X-Client-Name`, isn't.
fn names_header(key: &str) -> bool {
    let b = key.as_bytes();
    let rest = match b.split_at_checked(6) {
        Some((head, rest)) if head.eq_ignore_ascii_case(b"header") => {
            rest.strip_prefix(b"_").unwrap_or(rest)
        }
        _ => b,
    };
    let rest = if rest.is_empty() { b } else { rest };
    ["name", "key", "field", "header"]
        .iter()
        .any(|w| rest.eq_ignore_ascii_case(w.as_bytes()))
}

/// Whether `key` holds `headers`, either case, as a whole word, as
/// `headers_in`, `request_headers` and `requestHeaders` do.
fn holds_headers(key: &str) -> bool {
    const WORD: &[u8] = b"headers";
    let b = key.as_bytes();
    b.len() >= WORD.len()
        && b.windows(WORD.len()).enumerate().any(|(at, w)| {
            w[0] | 0x20 == b'h'
                && w.eq_ignore_ascii_case(WORD)
                && (at == 0
                    || !b[at - 1].is_ascii_alphanumeric()
                    || b[at].is_ascii_uppercase() && b[at - 1].is_ascii_lowercase())
                && b.get(at + WORD.len())
                    .is_none_or(|c| !c.is_ascii_alphanumeric() || c.is_ascii_uppercase())
        })
}

/// `r` widened so it neither starts nor ends inside a UTF-8 character, and
/// past the combining marks after it, so none is left to sit on the token.
fn char_bounds(text: &[u8], r: Range<usize>) -> Range<usize> {
    let inside = |i: usize| text.get(i).is_some_and(|b| b & 0xC0 == 0x80);
    let mut start = r.start;
    while start > 0 && inside(start) {
        start -= 1;
    }
    let mut end = r.end;
    while inside(end) {
        end += 1;
    }
    while let Some(mark) = text
        .get(end..text.len().min(end + 4))
        .and_then(|head| head.utf8_chunks().next()?.valid().chars().next())
        .filter(|&c| field::is_mark(c))
    {
        end += mark.len_utf8();
    }
    start..end
}

/// Plane 15's private-use characters, which stand for the invalid sequences
/// of a text read as a string.
const TAGS: std::ops::RangeInclusive<u32> = 0xF_0000..=0xF_FFFD;

/// `bytes` as text with each invalid UTF-8 sequence written as its own tag
/// character, and the sequences in order. A tag is no letter, digit or space,
/// so the credential rules read it as they read U+FFFD, and [`untag`] puts
/// the bytes back wherever a tag survives. `None` when the text already holds
/// a tag character or holds more sequences than there are tags.
fn tag_invalid(bytes: &[u8]) -> Option<(String, Vec<&[u8]>)> {
    let mut read = String::with_capacity(bytes.len());
    let mut invalid = Vec::new();
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        if valid.chars().any(|c| TAGS.contains(&u32::from(c))) {
            return None;
        }
        read.push_str(valid);
        if !chunk.invalid().is_empty() {
            let tag = char::from_u32(TAGS.start() + u32::try_from(invalid.len()).ok()?)
                .filter(|c| TAGS.contains(&u32::from(*c)))?;
            read.push(tag);
            invalid.push(chunk.invalid());
        }
    }
    Some((read, invalid))
}

/// The sequence of `invalid` the tag character `c` stands for, `None` when
/// `c` is no tag.
fn tagged<'b>(c: char, invalid: &[&'b [u8]]) -> Option<&'b [u8]> {
    u32::from(c)
        .checked_sub(*TAGS.start())
        .filter(|_| TAGS.contains(&u32::from(c)))
        .and_then(|i| invalid.get(usize::try_from(i).ok()?))
        .copied()
}

/// `text` as bytes, each tag character from [`tag_invalid`] written back as
/// the sequence it stood for.
fn untag(text: &str, invalid: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut utf8 = [0; 4];
    for c in text.chars() {
        match tagged(c, invalid) {
            Some(bytes) => out.extend_from_slice(bytes),
            None => out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes()),
        }
    }
    out
}

/// Moves `spans`, ranges of `bytes`, to where they sit once `bytes` is read
/// as text with each invalid UTF-8 sequence written as one `width`-byte
/// character, as [`tag_invalid`] and a lossy read write them. A span never
/// starts or ends inside a sequence, as every token is UTF-8.
fn decoded_spans<'s>(
    bytes: &[u8],
    spans: impl IntoIterator<Item = &'s mut Range<usize>>,
    width: usize,
) {
    // Where each invalid sequence ends, and how far the text after it moves.
    let mut shifts: Vec<(usize, usize)> = Vec::new();
    let (mut at, mut by) = (0, 0);
    for chunk in bytes.utf8_chunks() {
        at += chunk.valid().len() + chunk.invalid().len();
        if !chunk.invalid().is_empty() {
            by += width - chunk.invalid().len();
            shifts.push((at, by));
        }
    }
    let moved = |p: usize| {
        let i = shifts.partition_point(|&(end, _)| end <= p);
        p + i.checked_sub(1).map_or(0, |i| shifts[i].1)
    };
    for span in spans {
        *span = moved(span.start)..moved(span.end);
    }
}

/// Moves `spans`, ranges of `bytes` read as [`decoded_spans`] reads them,
/// back to ranges of `bytes`.
fn encoded_spans<'s>(
    bytes: &[u8],
    spans: impl IntoIterator<Item = &'s mut Range<usize>>,
    width: usize,
) {
    // Where each written sequence ends in the text, and how far back the
    // bytes after it sit.
    let mut shifts: Vec<(usize, usize)> = Vec::new();
    let (mut at, mut by) = (0, 0);
    for chunk in bytes.utf8_chunks() {
        at += chunk.valid().len();
        if !chunk.invalid().is_empty() {
            at += width;
            by += width - chunk.invalid().len();
            shifts.push((at, by));
        }
    }
    shift_back(&shifts, spans);
}

/// Moves `spans`, ranges of `text`, to where they sit in [`untag`]'s bytes.
fn untagged_spans<'s>(
    text: &str,
    invalid: &[&[u8]],
    spans: impl IntoIterator<Item = &'s mut Range<usize>>,
) {
    let mut shifts: Vec<(usize, usize)> = Vec::new();
    let mut by = 0;
    for (at, c) in text.char_indices() {
        if let Some(bytes) = tagged(c, invalid) {
            by += c.len_utf8() - bytes.len();
            shifts.push((at + c.len_utf8(), by));
        }
    }
    shift_back(&shifts, spans);
}

/// Moves each of `spans` back by the shift of the last sequence ending at or
/// before it, `shifts` holding each end and the total shift past it.
fn shift_back<'s>(
    shifts: &[(usize, usize)],
    spans: impl IntoIterator<Item = &'s mut Range<usize>>,
) {
    let moved = |p: usize| {
        let i = shifts.partition_point(|&(end, _)| end <= p);
        p - i.checked_sub(1).map_or(0, |i| shifts[i].1)
    };
    for span in spans {
        *span = moved(span.start)..moved(span.end);
    }
}

/// `layer` over `text`, or over its shadow when `written` says the text may
/// hold a terminal code, each code put back where the layer's edits leave it.
/// A code inside a value the layer masks goes with the value. A text holding a
/// code is read twice: with each code dropped, so a value it splits reads as a
/// terminal shows it, then what that left with each blanked, so a code that
/// alone sets a value apart still bounds it. Each read masks what it finds.
#[inline]
fn through_shadow<T: field::Shadowed + ?Sized>(
    text: &T,
    written: &mut Written,
    report: &mut Report,
    mut layer: impl FnMut(&T, &mut Written, &mut Report) -> Option<T::Owned>,
) -> Option<T::Owned> {
    if !written.coded {
        return layer(text, written, report);
    }
    through_coded(text, written, report, &mut layer)
}

/// [`through_shadow`] for a text that may hold a code. Out of line, so a text
/// with none calls its layer in place.
#[inline(never)]
fn through_coded<T: field::Shadowed + ?Sized>(
    text: &T,
    written: &mut Written,
    report: &mut Report,
    layer: &mut dyn FnMut(&T, &mut Written, &mut Report) -> Option<T::Owned>,
) -> Option<T::Owned> {
    let Some((read, codes)) = text.shadow(field::Form::Dropped, &mut written.blanks) else {
        return layer(text, written, report);
    };
    if !codes.iter().any(|(place, _)| place.is_empty()) {
        return read_shadow(text, &read, codes, written, |r, w| layer(r, w, report));
    }
    let mut rereads = report.take_rereads();
    let [first, second] = &mut *rereads;
    let joined = read_shadow(text, &read, codes, written, |r, w| layer(r, w, first));
    let current = joined.as_ref().map_or(text, Borrow::borrow);
    let bounded = current
        .shadow(field::Form::Blanked, &mut written.blanks)
        .and_then(|(read, codes)| {
            read_shadow(current, &read, codes, written, |r, w| layer(r, w, second))
        });
    report.absorb_reread(first, second);
    report.put_rereads(rereads);
    bounded.or(joined)
}

/// `layer` over `read`, the shadow of `text` that `codes` says it stands in
/// for, with `written`'s places moved into the shadow and back.
fn read_shadow<T: field::Shadowed + ?Sized>(
    text: &T,
    read: &T::Owned,
    codes: field::Codes,
    written: &mut Written,
    layer: impl FnOnce(&T, &mut Written) -> Option<T::Owned>,
) -> Option<T::Owned> {
    field::into_shadow(&codes, written.places());
    written.codes = codes;
    let out = layer(read.borrow(), written);
    let codes = std::mem::take(&mut written.codes);
    field::out_of_shadow(&codes, written.places());
    out.map(|mut out| {
        text.restore(&mut out, &codes);
        out
    })
}

#[cfg(test)]
mod tests;
