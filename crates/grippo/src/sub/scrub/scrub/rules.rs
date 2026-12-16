// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/rules.rs
// Purpose:   The compiled rule set a Scrubber's policies share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`ScrubRules`]: the regexes, keyword set and PII checks, compiled once.
//! A [`super::Scrubber`] is a policy over them, so a change of policy never
//! compiles a regex.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use regex_automata::PatternID;

use super::config::{RuleConfig, RuleSpec};
use super::pii::{self, Pii};
use super::policy::PolicyBuilder;
use super::prefix::Prefixes;
use super::report::RuleMeta;
use super::rule::{self, Allow, Matcher, Rule};
use super::{
    FIELD_RULE, Layer, Layers, Report, RuleId, RuleList, ScrubError, ScrubScratch, SkipReason,
    SkipTarget, Skipped, Strictness, UnknownRule, known_rules,
};
use crate::sub::kernel::kernel::pool::Pool;
use crate::sub::scrub::strmatch::{Signature, SignatureSet};
use crate::sub::strmatch::strmatch::scan::Walker;

/// Each rule set's and policy's id, so a scratch or report from another one
/// is caught.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A rule set or policy id no other has.
pub(super) fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// What a build compiled. Shared by every policy over the rules.
#[derive(Debug)]
pub(super) struct Compiled {
    pub rules: Vec<Rule>,
    /// Report rows: the rules, then the field row, the text row and the PII
    /// checks.
    pub meta: Arc<[RuleMeta]>,
    /// Signature `i` is rule `keyed[i]`.
    pub keyed: Vec<usize>,
    pub keywords: SignatureSet,
    /// What every keyword starts with, to rule a text out before the set runs.
    pub keyword_starts: Prefixes,
    /// No keyword's first three bytes run past a byte a digest prefix's cut
    /// can follow, so a text `keyword_starts` rules out is ruled out less its
    /// digest prefixes too.
    pub cuts_keep_starts: bool,
    /// Per rule, whether a match can run from a name into the value after
    /// its `=` or blank.
    pub crosses: Vec<bool>,
    /// The keywords of the rules a value is read after its name for, those
    /// that cross or have no keyword starts, without ASCII case, to rule a
    /// name out before [`Compiled::keywords`] runs. `None` when one isn't
    /// ASCII.
    pub name_words: Option<Walker>,
    pub unkeyed: Vec<usize>,
    /// A rule with no keyword can run from a name into its value, so no name
    /// is ruled out by its keywords.
    pub unkeyed_crosses: bool,
    /// A keyword holds `_` in its first three bytes, so it can start in one
    /// key of a path and end in the next, as `co_api_key` does in `co` then
    /// `api_key`.
    pub keyword_joins: bool,
    /// The fewest bytes any rule's match takes, `usize::MAX` with no rules.
    pub shortest: usize,
    /// Per rule, whether it anchors at the start or end of a text.
    pub anchored: Vec<bool>,
    /// The config's own global allowlist.
    pub global: Vec<Allow>,
    pub skipped: Vec<Skipped>,
    pub pii: Vec<Pii>,
    /// Which of `pii` have a candidate in a text, found in one pass.
    pub pii_gate: pii::Gate,
    /// The layers compiled: a policy runs these or fewer.
    pub layers: Layers,
    /// What the build did with a rule that can't run, and where a policy
    /// over the rules starts.
    pub strictness: Strictness,
    /// Every rule id of the config, built or not.
    pub config_ids: Box<[Box<str>]>,
    /// Ties a scratch and a report to the rules that made them.
    pub id: u64,
    /// Buffers for the plain calls of every policy over the rules.
    pub pool: Pool<(ScrubScratch, Report)>,
}

/// A compiled rule set, shared across policies and threads.
///
/// Building one is the expensive step: it compiles every regex. It is cheap
/// to clone, as it holds an `Arc`, and the last clone frees it. A
/// [`ScrubRules::policy`] over it builds a [`super::Scrubber`] with no regex
/// compile, and its [`ScrubScratch`] and [`Report`] serve every policy over
/// the same rules. grippo keeps no cache of its own: the caller holds the
/// rules for as long as it wants them.
#[derive(Debug, Clone)]
pub struct ScrubRules(pub(super) Arc<Compiled>);

impl ScrubRules {
    /// A builder: every rule and layer, strict.
    pub fn builder() -> ScrubRulesBuilder {
        ScrubRulesBuilder {
            strictness: Strictness::Strict,
            keep: None,
            layers: Layers::ALL,
            only_rules: None,
            without: Vec::new(),
            regions: Vec::new(),
        }
    }

    /// Compile a rule config with the builder's defaults.
    ///
    /// # Errors
    ///
    /// As [`ScrubRulesBuilder::build`].
    pub fn new(config: &RuleConfig) -> Result<Self, ScrubError> {
        Self::builder().build(config)
    }

    /// The [`super::BUNDLED`] rules, gitleaks v8.30.1's default rules then
    /// grippo's own, with the builder's defaults.
    ///
    /// # Errors
    ///
    /// As [`ScrubRulesBuilder::build`].
    pub fn bundled() -> Result<Self, ScrubError> {
        Self::new(&RuleConfig::bundled()?)
    }

    /// A policy over these rules: mask redaction, the rules' strictness, the
    /// layers compiled, the default credential terms, no exceptions and no
    /// scope. [`PolicyBuilder::build`] makes the [`super::Scrubber`] and
    /// compiles no regex.
    pub fn policy(&self) -> PolicyBuilder {
        PolicyBuilder::over(self.clone())
    }

    /// Number of checks compiled, a row each in [`Self::rules`].
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules().count()
    }

    /// `true` when no check was compiled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules().next().is_none()
    }

    /// The layers compiled. A policy runs these or fewer.
    #[must_use]
    pub fn layers(&self) -> Layers {
        self.0.layers
    }

    /// Rules left out of the build, in config order.
    #[must_use]
    pub fn skipped(&self) -> &[Skipped] {
        &self.0.skipped
    }

    /// The rules compiled, by id and layer: each config rule built, each PII
    /// check, and [`FIELD_RULE`] under the field and text layers when they're
    /// compiled. A rule left out by id, by a skip or by the layers isn't
    /// listed.
    pub fn rules(&self) -> impl Iterator<Item = RuleId<'_>> {
        let layers = self.0.layers;
        self.0
            .meta
            .iter()
            .filter(move |m| layers.runs(m.layer))
            .map(|m| RuleId {
                id: &m.id,
                layer: m.layer,
            })
    }

    /// Heap bytes held by the compiled regexes. Lazy DFA caches live in the
    /// regexes' own pools and grow per thread as text arrives.
    #[must_use]
    pub fn memory_usage(&self) -> usize {
        let c = &*self.0;
        let rules: usize = c
            .rules
            .iter()
            .map(|r| {
                r.matcher.memory_usage() + r.allow.iter().map(Allow::memory_usage).sum::<usize>()
            })
            .sum();
        rules
            + c.global.iter().map(Allow::memory_usage).sum::<usize>()
            + c.pii.iter().map(Pii::memory_usage).sum::<usize>()
            + c.pii_gate.memory_usage()
            + c.name_words.as_ref().map_or(0, Walker::memory_usage)
    }

    /// Buffers for one thread, good for every policy over these rules.
    #[must_use]
    pub fn scratch(&self) -> ScrubScratch {
        ScrubScratch::new(&self.0)
    }

    /// A report sized for these rules, to reuse across records and policies.
    #[must_use]
    pub fn report(&self) -> Report {
        Report::new(Arc::clone(&self.0.meta), self.0.id)
    }

    /// `true` when `id` is a config rule, a PII check, a region's too, or
    /// [`FIELD_RULE`], built or not.
    pub(super) fn knows(&self, id: &str) -> bool {
        self.0.config_ids.iter().any(|c| &**c == id)
            || pii::ROWS.iter().any(|row| row.id == id)
            || id == FIELD_RULE
    }
}

/// Builds [`ScrubRules`]. Everything here changes what is compiled: the
/// rules, the keyword set and the layers. What a scrub does with a find is a
/// [`PolicyBuilder`] setting.
#[must_use]
pub struct ScrubRulesBuilder {
    strictness: Strictness,
    keep: Option<Box<dyn Fn(&RuleSpec) -> bool + Send + Sync>>,
    layers: Layers,
    only_rules: Option<Vec<String>>,
    without: Vec<String>,
    regions: Vec<String>,
}

impl ScrubRulesBuilder {
    /// The layers to compile. [`Layers::ALL`] when not set. A policy can run
    /// fewer, never more.
    pub const fn layers(mut self, layers: Layers) -> Self {
        self.layers = layers;
        self
    }

    /// What to do with a rule that can't run, and where a
    /// [`ScrubRules::policy`] over the rules starts. [`Strictness::Strict`]
    /// when not set.
    pub const fn strictness(mut self, strictness: Strictness) -> Self {
        self.strictness = strictness;
        self
    }

    /// Build only the rules `keep` accepts. The rest are never evaluated and
    /// never counted.
    pub fn keep(mut self, keep: impl Fn(&RuleSpec) -> bool + Send + Sync + 'static) -> Self {
        self.keep = Some(Box::new(keep));
        self
    }

    /// Build only these config rules, by id. The PII and field layers are
    /// untouched, so an id of theirs is unknown here. An empty list builds no
    /// config rule. Every config rule when not set.
    pub fn only_rules<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.only_rules
            .get_or_insert_default()
            .extend(ids.into_iter().map(Into::into));
        self
    }

    /// Leave these rules out by id: a config rule, a PII check, or
    /// [`FIELD_RULE`], which drops the field and text layers. A rule left out
    /// is never evaluated and never counted.
    pub fn without_rules<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.without.extend(ids.into_iter().map(Into::into));
        self
    }

    /// Add the PII checks of these regions, such as `au` for the ABN, ACN,
    /// Medicare and TFN checks, beside those of the config's `pii.regions`.
    /// Only the default checks run when neither names one.
    pub fn regions<I, S>(mut self, regions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.regions.extend(regions.into_iter().map(Into::into));
        self
    }

    /// Each id in `only_rules` or `without_rules` that no rule has.
    /// `only_rules` takes config rules only, `without_rules` any id
    /// [`known_rules`] gives.
    fn unknown_rules(&self, config: &RuleConfig) -> Vec<UnknownRule> {
        let named = (self.only_rules.iter().flatten())
            .map(|id| (RuleList::Only, id))
            .chain(self.without.iter().map(|id| (RuleList::Without, id)));
        let mut unknown: Vec<UnknownRule> = Vec::new();
        for (list, id) in named {
            let known = if list == RuleList::Only {
                config.rules.iter().any(|r| r.id == *id)
            } else {
                known_rules(config).any(|r| r.id == id.as_str())
            };
            let entry = UnknownRule {
                list,
                id: id.clone(),
            };
            if !known && !unknown.contains(&entry) {
                unknown.push(entry);
            }
        }
        unknown
    }

    /// Compile a rule config.
    ///
    /// # Errors
    ///
    /// [`ScrubError::UnknownRegion`] for a region no PII check names, here or
    /// in the config's `pii.regions`, and [`ScrubError::UnknownRules`] naming each id in `only_rules` or
    /// `without_rules` that no rule has. A rule the layers or [`Self::keep`]
    /// leave out is still known. [`ScrubError`] too when the global allowlist
    /// or the keyword set doesn't build, or under [`Strictness::Strict`] when
    /// a rule can't run.
    pub fn build(mut self, config: &RuleConfig) -> Result<ScrubRules, ScrubError> {
        self.regions.extend(config.pii.regions.iter().cloned());
        if let Some(region) = self
            .regions
            .iter()
            .find(|r| !pii::regions().any(|k| k == *r))
        {
            return Err(ScrubError::UnknownRegion {
                region: region.clone(),
                known: pii::regions().collect::<Vec<&str>>().join(", "),
            });
        }
        let unknown = self.unknown_rules(config);
        if !unknown.is_empty() {
            return Err(ScrubError::UnknownRules { unknown });
        }
        self.compile(config)
    }

    /// Compile `config`, its ids already checked.
    fn compile(self, config: &RuleConfig) -> Result<ScrubRules, ScrubError> {
        let mut rules = Vec::new();
        let mut meta = Vec::new();
        let mut sigs = Vec::new();
        let mut words_all: Vec<String> = Vec::new();
        let mut keyed = Vec::new();
        let mut unkeyed = Vec::new();
        let mut shortest = usize::MAX;
        let mut anchored = Vec::new();
        let mut crosses = Vec::new();
        let mut name_words: Vec<String> = Vec::new();
        let mut skipped = Vec::new();
        let out = |id: &str| self.without.iter().any(|w| w == id);
        let layers = if out(FIELD_RULE) {
            self.layers.without(Layers::FIELD.with(Layers::TEXT))
        } else {
            self.layers
        };
        let secret = layers.runs(Layer::Secret);
        let kept = config.rules.iter().filter(|r| {
            secret
                && !out(&r.id)
                && self
                    .only_rules
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&r.id))
                && self.keep.as_ref().is_none_or(|k| k(r))
        });
        for spec in kept {
            let rule = match compile_rule(spec) {
                Ok(rule) => rule,
                Err(reason)
                    if self.strictness == Strictness::Strict && reason != SkipReason::PathGated =>
                {
                    return Err(ScrubError::Skipped {
                        target: SkipTarget::Rule(spec.id.clone()),
                        reason,
                    });
                }
                Err(reason) => {
                    skipped.push(Skipped {
                        target: SkipTarget::Rule(spec.id.clone()),
                        reason,
                    });
                    continue;
                }
            };
            let i = rules.len();
            let re = spec.regex.as_deref().unwrap_or_default();
            let (least, anchors, cross) = match &rule.matcher {
                Matcher::Regex(_) => (
                    rule::shortest_match(re),
                    rule::text_anchored(re),
                    rule::crosses_a_gap(re),
                ),
                // A command's match always holds a blank.
                Matcher::Command(c) => (c.shortest(), false, true),
            };
            rules.push(rule);
            shortest = shortest.min(least);
            anchored.push(anchors);
            crosses.push(cross);
            meta.push(RuleMeta::new(&spec.id, Layer::Secret));
            let words: Vec<String> = spec
                .keywords
                .iter()
                .map(|k| rule::fold_keyword(k))
                .filter(|k| !k.is_empty())
                .collect();
            if crosses[i] || rules[i].starts.is_none() {
                name_words.extend(words.iter().cloned());
            }
            if words.is_empty() {
                unkeyed.push(i);
            } else {
                let every = rules[i].reads_hits();
                sigs.push(
                    Signature::builder()
                        .any_of(&words)
                        .every_hit(every)
                        .build()?,
                );
                keyed.push(i);
                words_all.extend(words);
            }
        }
        let global: Vec<Allow> = config
            .allowlist
            .iter()
            .map(rule::allow)
            .collect::<Result<_, _>>()
            .map_err(|(class, reason)| ScrubError::Allowlist { reason, class })?;
        meta.push(RuleMeta::new(FIELD_RULE, Layer::Field));
        meta.push(RuleMeta::new(FIELD_RULE, Layer::Text));
        let mut pii = if layers.runs(Layer::Pii) {
            pii::defaults(&self.regions).map_err(|source| ScrubError::Builtin { source })?
        } else {
            Vec::new()
        };
        pii.retain(|p| !out(p.id()));
        let pii_gate = pii::Gate::new(&pii)?;
        meta.extend(pii.iter().map(|p| RuleMeta::new(p.id(), Layer::Pii)));
        let name_words = name_words
            .iter()
            .all(|w| w.is_ascii())
            .then(|| Walker::words(&name_words))
            .flatten();
        // A cut joins the byte before it to the bytes after, so a keyword
        // across a join holds that byte short of its end.
        let cuts_keep_starts = words_all.iter().all(|w| {
            let head = &w.as_bytes()[..w.len().saturating_sub(1).min(2)];
            !head.iter().copied().any(super::opens_digest)
        });
        let unkeyed_crosses = unkeyed.iter().any(|&i| crosses[i]);
        let keyword_joins = words_all
            .iter()
            .any(|w| w.bytes().take(3).any(|b| b == b'_'));
        Ok(ScrubRules(Arc::new(Compiled {
            keywords: SignatureSet::new(&sigs)?,
            keyword_starts: Prefixes::new(words_all.iter().map(String::as_bytes)),
            cuts_keep_starts,
            crosses,
            name_words,
            rules,
            meta: meta.into(),
            keyed,
            unkeyed,
            unkeyed_crosses,
            keyword_joins,
            shortest,
            anchored,
            global,
            skipped,
            pii,
            pii_gate,
            layers,
            strictness: self.strictness,
            config_ids: config.rules.iter().map(|r| r.id.as_str().into()).collect(),
            id: next_id(),
            pool: Pool::new(),
        })))
    }
}

fn compile_rule(spec: &RuleSpec) -> Result<Rule, SkipReason> {
    if spec.path.is_some() {
        return Err(SkipReason::PathGated);
    }
    let allow = || {
        spec.allowlists
            .iter()
            .map(rule::allow)
            .collect::<Result<Vec<Allow>, _>>()
            .map_err(|(class, reason)| SkipReason::of(class, reason))
    };
    if let Some(command) = &spec.command {
        let bad = SkipReason::BadCommand;
        if spec.regex.is_some() || spec.secret_group.is_some() {
            return Err(bad("regex or secretGroup beside command".to_owned()));
        }
        let keywords: Vec<String> = spec
            .keywords
            .iter()
            .map(|k| rule::fold_keyword(k))
            .filter(|k| !k.is_empty())
            .collect();
        let command = super::command::CommandRule::new(command, &keywords).map_err(bad)?;
        return Ok(Rule {
            matcher: Matcher::Command(command),
            starts: None,
            secret_group: None,
            entropy: spec.entropy.filter(|&e| e != 0.0),
            log_fp_digest: spec.log_fp_digest,
            allow: allow()?,
        });
    }
    let re = spec.regex.as_deref().ok_or(SkipReason::NoRegex)?;
    let bad = |e: Box<regex_automata::meta::BuildError>| {
        SkipReason::of(crate::sub::strmatch::regex_error_class(&*e), e.to_string())
    };
    let regex = rule::compile(re).map_err(bad)?;
    let secret_group = spec.secret_group.filter(|&g| g > 0);
    let groups = regex.lazy().group_info().group_len(PatternID::ZERO) - 1;
    if let Some(group) = secret_group.filter(|&g| g > groups) {
        return Err(SkipReason::NoSecretGroup { group, groups });
    }
    Ok(Rule {
        matcher: Matcher::Regex(regex),
        starts: rule::KeywordStarts::new(re, &spec.keywords),
        secret_group,
        entropy: spec.entropy.filter(|&e| e != 0.0),
        log_fp_digest: spec.log_fp_digest,
        allow: allow()?,
    })
}
