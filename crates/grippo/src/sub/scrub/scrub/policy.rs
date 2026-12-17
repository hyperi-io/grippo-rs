// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/policy.rs
// Purpose:   Build a Scrubber: a policy over compiled rules
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`PolicyBuilder`] makes a [`Scrubber`] over [`ScrubRules`] without
//! compiling a regex.

use std::borrow::Borrow;

use super::config::AllowlistConfig;
use super::field::{CredentialMatcher, is_plain};
use super::logfp::{LogFp, LogFps};
use super::redact::Redactor;
use super::report::RuleMeta;
use super::rule::{self, Allow};
use super::rules::ScrubRules;
use super::{
    AllowMarker, FIELD_RULE, FieldException, Layer, Layers, Redaction, RuleList, ScrubError,
    Scrubber, SkipReason, SkipTarget, Skipped, Strictness, UnknownRule,
};

/// The settings of a policy.
struct Spec {
    strictness: Strictness,
    layers: Option<Layers>,
    redaction: Redaction,
    credentials: CredentialMatcher,
    exceptions: Vec<String>,
    only: Vec<String>,
    allow_marker: AllowMarker,
    allow: Vec<AllowlistConfig>,
    scoped: Vec<(Vec<String>, AllowlistConfig)>,
    observe: Vec<String>,
    log_fp: LogFps,
}

impl Spec {
    fn new() -> Self {
        Self {
            strictness: Strictness::Strict,
            layers: None,
            redaction: Redaction::Mask,
            credentials: CredentialMatcher::default_terms().clone(),
            exceptions: Vec::new(),
            only: Vec::new(),
            allow_marker: AllowMarker::Ignore,
            allow: Vec::new(),
            scoped: Vec::new(),
            observe: Vec::new(),
            log_fp: LogFps::default(),
        }
    }

    /// Each id in `allow_rules` or `observe_rules` that `known` rejects.
    fn unknown(&self, known: &dyn Fn(&str) -> bool) -> Vec<UnknownRule> {
        let scoped = self.scoped.iter().flat_map(|(ids, _)| ids);
        let named = (scoped.map(|id| (RuleList::Allow, id)))
            .chain(self.observe.iter().map(|id| (RuleList::Observe, id)));
        let mut unknown: Vec<UnknownRule> = Vec::new();
        for (list, id) in named {
            let entry = UnknownRule {
                list,
                id: id.clone(),
            };
            if !known(id) && !unknown.contains(&entry) {
                unknown.push(entry);
            }
        }
        unknown
    }

    /// The scrubber for this policy over `rules`, its ids already checked. No
    /// rule's regex compiles here: the cost is this policy's own allowlists,
    /// each compiled once however many rules it names, and the report rows.
    fn assemble(self, rules: &ScrubRules) -> Result<Scrubber, ScrubError> {
        let c = &*rules.0;
        if self
            .scoped
            .iter()
            .any(|(ids, _)| ids.iter().any(|i| i == FIELD_RULE))
        {
            return Err(ScrubError::FieldRuleAllowlist);
        }
        let layers = match self.layers {
            Some(asked) if !asked.within(c.layers) => {
                return Err(ScrubError::LayersNotCompiled {
                    asked,
                    compiled: c.layers,
                });
            }
            Some(asked) => asked,
            None => c.layers,
        };
        let scoped: Vec<(&Vec<String>, Allow)> = self
            .scoped
            .iter()
            .map(|(ids, cfg)| rule::allow(cfg).map(|allow| (ids, allow)))
            .collect::<Result<_, _>>()
            .map_err(|(class, reason)| ScrubError::Allowlist { reason, class })?;
        let own = |id: &str| -> Vec<Allow> {
            scoped
                .iter()
                .filter(|(ids, _)| ids.iter().any(|i| i == id))
                .map(|(_, allow)| allow.clone())
                .collect()
        };
        let rule_allow = c.meta[..c.rules.len()].iter().map(|m| own(&m.id)).collect();
        let pii_allow = c.pii.iter().map(|p| own(p.id())).collect();
        let global: Vec<Allow> = self
            .allow
            .iter()
            .map(rule::allow)
            .collect::<Result<_, _>>()
            .map_err(|(class, reason)| ScrubError::Allowlist { reason, class })?;
        let mut skipped = c.skipped.clone();
        let mut exceptions = Vec::new();
        let mut scope = Vec::new();
        let paths =
            (self.exceptions.iter().map(|p| (p, false))).chain(self.only.iter().map(|p| (p, true)));
        for (path, scoped) in paths {
            match FieldException::new(path) {
                Some(e) if scoped => scope.push(e),
                Some(e) => exceptions.push(e),
                None if self.strictness == Strictness::Strict => {
                    return Err(ScrubError::Skipped {
                        target: SkipTarget::FieldPath(path.clone()),
                        reason: SkipReason::BadFieldPath,
                    });
                }
                None => skipped.push(Skipped {
                    target: SkipTarget::FieldPath(path.clone()),
                    reason: SkipReason::BadFieldPath,
                }),
            }
        }
        let observe = c
            .meta
            .iter()
            .map(|m| self.observe.iter().any(|o| **o == *m.id))
            .collect();
        let stem = RuleMeta::new(FIELD_RULE, Layer::Field).token;
        let pair_token = format!("[{stem}_REDACTED]");
        let pair_keyed = matches!(self.redaction, Redaction::Hash(_))
            .then(|| format!("[{stem}_{}]", "0".repeat(32)));
        let tokens_plain =
            is_plain(pair_token.as_bytes()) && c.meta.iter().all(|m| is_plain(m.token.as_bytes()));
        Ok(Scrubber {
            rules: rules.clone(),
            layers,
            redactor: Redactor::from(&self.redaction),
            credentials: self.credentials,
            exceptions,
            scope,
            global,
            rule_allow,
            pii_allow,
            observe,
            allow_marker: self.allow_marker,
            log_fp: self.log_fp,
            pair_token,
            pair_keyed,
            tokens_plain,
            skipped,
            policy: super::rules::next_id(),
        })
    }
}

/// Builds a [`Scrubber`] over [`ScrubRules`], from [`ScrubRules::policy`].
///
/// A policy is what a scrub does with a find and where it looks. Nothing
/// here compiles a regex, so a policy is cheap to build and the rules are
/// shared.
#[must_use]
pub struct PolicyBuilder {
    rules: ScrubRules,
    spec: Spec,
}

impl PolicyBuilder {
    pub(super) fn over(rules: ScrubRules) -> Self {
        let mut spec = Spec::new();
        spec.strictness = rules.0.strictness;
        Self { rules, spec }
    }

    /// What `gitleaks:allow` does. [`AllowMarker::Ignore`] when not set.
    pub const fn allow_marker(mut self, marker: AllowMarker) -> Self {
        self.spec.allow_marker = marker;
        self
    }

    /// The layers to run, a subset of those the rules compiled. The rules'
    /// layers when not set. A layer the rules didn't compile fails the build
    /// with [`ScrubError::LayersNotCompiled`].
    pub const fn layers(mut self, layers: Layers) -> Self {
        self.spec.layers = Some(layers);
        self
    }

    /// The terms that make a field name a credential.
    /// [`super::field::SENSITIVE_FIELDS`] when not set.
    pub fn credential_terms(mut self, credentials: CredentialMatcher) -> Self {
        self.spec.credentials = credentials;
        self
    }

    /// Field paths left alone, such as `event_data.TokenElevationType` or
    /// `event_data.*`. A key holding a dot is written quoted, as in
    /// `labels["app.kind"]`. An exception beats a credential field name. Each
    /// finding it hides is counted as [`super::FindKind::ExceptedField`].
    pub fn except_fields<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.spec
            .exceptions
            .extend(paths.into_iter().map(|p| p.as_ref().to_owned()));
        self
    }

    /// Scrub only these field paths and everything below them, written as in
    /// [`Self::except_fields`]. A layer's mount, such as `cef` after
    /// `syslog > cef` or `doc` after `ndjson > field("doc"):xml`, scopes the
    /// scrub to that layer. Values outside are left alone and never counted,
    /// and an exception still beats the scope. Every field when not set.
    /// [`Scrubber::scrub_text_with`] reads no path, so a scope doesn't reach it.
    /// Where a key or the scoped key is past ASCII, they match when they read
    /// the same as credential names do, so a key in one Unicode normal form is
    /// in a scope written in another. An exception's key matches only as
    /// written.
    pub fn only_fields<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.spec
            .only
            .extend(paths.into_iter().map(|p| p.as_ref().to_owned()));
        self
    }

    /// What a found secret becomes. [`Redaction::Mask`] when not set.
    pub fn redaction(mut self, redaction: Redaction) -> Self {
        self.spec.redaction = redaction;
        self
    }

    /// Count every find and leave the bytes alone: [`Redaction::Observe`].
    pub fn observe_all(self) -> Self {
        self.redaction(Redaction::Observe)
    }

    /// What to do with a field path that can't be read. The rules'
    /// strictness when not set.
    pub const fn strictness(mut self, strictness: Strictness) -> Self {
        self.spec.strictness = strictness;
        self
    }

    /// Count these rules' finds as [`super::FindKind::Observed`] and leave their
    /// bytes alone, by id: a config rule, a PII check, or
    /// [`FIELD_RULE`], while the other rules redact. A rule the rules didn't
    /// compile is a known id that counts nothing.
    pub fn observe_rules<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.spec.observe.extend(ids.into_iter().map(Into::into));
        self
    }

    /// Check these [`LogFp`] members as any other value. Every member but
    /// [`LogFp::DigitColumns`] is left alone when not set, counted as
    /// [`super::FindKind::LogFp`]: [`LogFp::ALL`] checks them all.
    ///
    /// A key or word that anchors a check beats every member, so
    /// `card=1748503543012` masks though it reads as [`LogFp::EpochMs`]. A
    /// number written with spaces, dashes or dots is checked either way.
    pub fn log_fp<I>(mut self, members: I) -> Self
    where
        I: IntoIterator,
        I::Item: Borrow<LogFp>,
    {
        self.spec.log_fp = self.spec.log_fp.with(members);
        self
    }

    /// Leave these [`LogFp`] members alone, counted as
    /// [`super::FindKind::LogFp`]. [`LogFp::DigitColumns`] is the one member
    /// checked by default, so a fan-speed row of card-like numbers masks
    /// unless this names it. Of two calls naming a member, the later wins.
    pub fn skip_log_fp<I>(mut self, members: I) -> Self
    where
        I: IntoIterator,
        I::Item: Borrow<LogFp>,
    {
        self.spec.log_fp = self.spec.log_fp.without(members);
        self
    }

    /// A global allowlist of the caller's. A config's global allowlist is
    /// for its own rules, and this one is for every check.
    pub fn allow(mut self, allowlist: AllowlistConfig) -> Self {
        self.spec.allow.push(allowlist);
        self
    }

    /// An allowlist of the caller's for these rules only, by id: a config
    /// rule or a PII check. [`FIELD_RULE`] takes none, so
    /// naming it fails the build with [`ScrubError::FieldRuleAllowlist`].
    pub fn allow_rules<I, S>(mut self, ids: I, allowlist: AllowlistConfig) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let ids = ids.into_iter().map(Into::into).collect();
        self.spec.scoped.push((ids, allowlist));
        self
    }

    /// Build the scrubber.
    ///
    /// # Errors
    ///
    /// [`ScrubError::UnknownRules`] naming each id in `observe_rules` or
    /// `allow_rules` that no rule of the config has, and the list it was in.
    /// [`ScrubError::FieldRuleAllowlist`] when `allow_rules` names
    /// [`FIELD_RULE`]. [`ScrubError::LayersNotCompiled`] for a layer the
    /// rules lack. [`ScrubError::Allowlist`] for an allowlist that
    /// doesn't compile, and under [`Strictness::Strict`]
    /// [`ScrubError::Skipped`] for a field path that can't be read.
    pub fn build(self) -> Result<Scrubber, ScrubError> {
        let unknown = self.spec.unknown(&|id| self.rules.knows(id));
        if !unknown.is_empty() {
            return Err(ScrubError::UnknownRules { unknown });
        }
        self.spec.assemble(&self.rules)
    }
}
