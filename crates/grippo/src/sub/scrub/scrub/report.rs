// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/report.rs
// Purpose:   Per-record counts by rule and kind
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What a scrub did to one record, counted by rule and kind. Never the
//! matched bytes or where they were.

use std::sync::Arc;

/// What happened to one match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindKind {
    /// Replaced in the output.
    Redacted,
    /// Found under [`super::Redaction::Observe`], bytes left as they were.
    Observed,
    /// Dropped by a global or rule allowlist.
    AllowlistedValue,
    /// Dropped by the rule's entropy gate.
    LowEntropy,
    /// Left alone because its field path is excepted.
    ExceptedField,
    /// A value of a record that didn't parse, masked whole, or counted and left
    /// alone under [`super::Redaction::Observe`].
    Malformed,
    /// Left alone as a log false positive the policy didn't opt into:
    /// [`super::LogFp`].
    LogFp,
}

impl FindKind {
    /// Every kind, in slot order.
    pub const ALL: &'static [Self] = &[
        Self::Redacted,
        Self::Observed,
        Self::AllowlistedValue,
        Self::LowEntropy,
        Self::ExceptedField,
        Self::Malformed,
        Self::LogFp,
    ];

    /// The metric label: `redacted`, `observed`, `allowlisted_value`,
    /// `low_entropy`, `excepted_field`, `malformed`, `log_fp`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Redacted => "redacted",
            Self::Observed => "observed",
            Self::AllowlistedValue => "allowlisted_value",
            Self::LowEntropy => "low_entropy",
            Self::ExceptedField => "excepted_field",
            Self::Malformed => "malformed",
            Self::LogFp => "log_fp",
        }
    }

    const fn slot(self) -> usize {
        match self {
            Self::Redacted => 0,
            Self::Observed => 1,
            Self::AllowlistedValue => 2,
            Self::LowEntropy => 3,
            Self::ExceptedField => 4,
            Self::Malformed => 5,
            Self::LogFp => 6,
        }
    }
}

/// The layer a rule belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Layer {
    /// Credentials found by their own pattern: gitleaks' rules.
    Secret,
    /// Values whose field name says they are credentials.
    Field,
    /// Personal data confirmed by its own check: cards, IBANs, emails,
    /// phone numbers.
    Pii,
    /// Credential pairs found in free text.
    Text,
}

impl Layer {
    /// The metric label: `secret`, `field`, `pii` or `text`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Field => "field",
            Self::Pii => "pii",
            Self::Text => "text",
        }
    }
}

/// A rule id and the layer that runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuleId<'a> {
    /// The id, as a builder list and a [`Report`] spell it.
    pub id: &'a str,
    /// The layer.
    pub layer: Layer,
}

/// A rule as reports name it.
#[derive(Debug)]
pub(super) struct RuleMeta {
    pub id: Box<str>,
    /// `id` upper-cased with `-` as `_`, the stem of a redaction token.
    pub token: Box<str>,
    pub layer: Layer,
}

impl RuleMeta {
    pub fn new(id: &str, layer: Layer) -> Self {
        let token: String = id
            .chars()
            .map(|c| {
                if c == '-' {
                    '_'
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
        Self {
            id: id.into(),
            token: token.into(),
            layer,
        }
    }
}

/// One line of a [`Report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry<'r> {
    /// The rule id.
    pub rule: &'r str,
    /// The rule's layer.
    pub layer: Layer,
    /// What happened.
    pub kind: FindKind,
    /// How many times, in this record.
    pub count: u32,
}

/// Counts for one record. Build it once with [`super::Scrubber::report`]
/// and [`Report::clear`] it between records: counting allocates nothing.
#[derive(Debug, Clone)]
pub struct Report {
    owner: u64,
    rules: Arc<[RuleMeta]>,
    counts: Vec<[u32; FindKind::ALL.len()]>,
    touched: Vec<usize>,
    changed: bool,
    /// The two cleared reports a text read twice counts into, kept for the next.
    rereads: Option<Box<[Self; 2]>>,
}

impl Report {
    pub(super) fn new(rules: Arc<[RuleMeta]>, owner: u64) -> Self {
        let n = rules.len();
        Self {
            owner,
            rules,
            counts: vec![[0; FindKind::ALL.len()]; n],
            touched: Vec::with_capacity(n),
            changed: false,
            rereads: None,
        }
    }

    /// Two cleared reports for the two reads of one text, those
    /// [`Report::put_rereads`] gave back when there are any.
    pub(super) fn take_rereads(&mut self) -> Box<[Self; 2]> {
        self.rereads.take().unwrap_or_else(|| {
            Box::new([0, 1].map(|_| Self::new(Arc::clone(&self.rules), self.owner)))
        })
    }

    /// Keeps `pair`, cleared, for the next [`Report::take_rereads`].
    pub(super) fn put_rereads(&mut self, mut pair: Box<[Self; 2]>) {
        pair.iter_mut().for_each(Self::clear);
        self.rereads = Some(pair);
    }

    /// Zero every count.
    pub fn clear(&mut self) {
        for &i in &self.touched {
            self.counts[i] = [0; FindKind::ALL.len()];
        }
        self.touched.clear();
        self.changed = false;
    }

    /// `true` when a scrub changed the record's bytes.
    #[must_use]
    pub const fn changed(&self) -> bool {
        self.changed
    }

    /// `true` when nothing was counted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.touched.is_empty()
    }

    /// The non-zero counts, rules in the order first counted, then by kind.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'_>> {
        self.touched.iter().flat_map(move |&i| {
            let meta = &self.rules[i];
            FindKind::ALL.iter().copied().filter_map(move |kind| {
                let count = self.counts[i][kind.slot()];
                (count > 0).then_some(Entry {
                    rule: &meta.id,
                    layer: meta.layer,
                    kind,
                    count,
                })
            })
        })
    }

    /// The count for one rule id and kind, over every layer that reports it.
    #[must_use]
    pub fn count(&self, rule: &str, kind: FindKind) -> u32 {
        self.rules
            .iter()
            .enumerate()
            .filter(|(_, m)| &*m.id == rule)
            .map(|(i, _)| self.counts[i][kind.slot()])
            .sum()
    }

    pub(super) const fn owner(&self) -> u64 {
        self.owner
    }

    /// Takes one find of `kind` off `rule`'s count, where it has one.
    pub(super) fn take_one(&mut self, rule: usize, kind: FindKind) {
        let count = &mut self.counts[rule][kind.slot()];
        *count = count.saturating_sub(1);
    }

    pub(super) fn add(&mut self, rule: usize, kind: FindKind) {
        self.add_n(rule, kind, 1);
    }

    pub(super) fn add_n(&mut self, rule: usize, kind: FindKind, n: usize) {
        if n == 0 {
            return;
        }
        let row = &mut self.counts[rule];
        if row.iter().all(|&c| c == 0) {
            self.touched.push(rule);
        }
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        row[kind.slot()] = row[kind.slot()].saturating_add(n);
    }

    pub(super) const fn set_changed(&mut self) {
        self.changed = true;
    }

    /// Add the counts of two reads of one text, `second` reading what `first`
    /// left. A value `first` masked is gone from `second`, and one it left in
    /// place `second` counts again, so only `second`'s masks and what it counts
    /// past `first` add to these.
    pub(super) fn absorb_reread(&mut self, first: &Self, second: &Self) {
        self.absorb(first);
        for &i in &second.touched {
            for &kind in FindKind::ALL {
                let (was, now) = (first.counts[i][kind.slot()], second.counts[i][kind.slot()]);
                let past = if kind == FindKind::Redacted {
                    now
                } else {
                    now.saturating_sub(was)
                };
                self.add_n(i, kind, usize::try_from(past).unwrap_or(usize::MAX));
            }
        }
        self.changed |= second.changed;
    }

    /// Add `other`'s counts to these. Both come from the same scrubber.
    pub(super) fn absorb(&mut self, other: &Self) {
        for &i in &other.touched {
            let row = &mut self.counts[i];
            if row.iter().all(|&c| c == 0) {
                self.touched.push(i);
            }
            for (mine, theirs) in row.iter_mut().zip(other.counts[i]) {
                *mine = mine.saturating_add(theirs);
            }
        }
        self.changed |= other.changed;
    }
}
