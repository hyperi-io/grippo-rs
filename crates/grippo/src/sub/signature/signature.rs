// Project:   grippo
// File:      crates/grippo/src/sub/signature/signature.rs
// Purpose:   Declarative signatures, matched alone or as one overlapping set
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A [`Signature`] is the cheapest test that says "definitely not this".
//!
//! A [`SignatureSet`] runs many of them in one overlapping aho-corasick pass and
//! calls each signature's verify function only at its own literal hits.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use aho_corasick::MatchKind;
use memchr::memmem::Finder;
use thiserror::Error;

use crate::sub::core::terminal::{ESC, after_codes, after_codes_capped};
use crate::sub::strmatch::strmatch::scan::{DFA_BYTES, LiteralScan};

/// Checks the bytes around a literal hit: the span and the start of the hit.
/// It should cost no more than one read of the span.
///
/// With [`SignatureBuilder::every_hit`] it is asked at every hit it accepts, so
/// it should read a few bytes at the hit alone.
pub type Verify = fn(&[u8], usize) -> bool;

/// Most hits a [`Verify`] refuses on one span for one signature, unless
/// [`SignatureBuilder::verify_cap`] says otherwise.
///
/// The next `any_of` hit after these fires without asking, so a span full of
/// its literal costs a bounded number of calls and at worst one parser attempt.
pub const MAX_VERIFY: u8 = 8;

/// Most `all_of` literals one signature can hold.
pub const MAX_ALL_OF: usize = 64;

/// Which of two firing signatures wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum Specificity {
    /// A catch-all, such as plain syslog. Loses to any `Specific` match.
    Generic,
    /// Names one source, such as one firewall product.
    #[default]
    Specific,
}

/// Why a signature or set did not build.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SignatureError {
    /// A literal is empty, so it would match everywhere.
    #[error("signature: an empty literal matches every position")]
    EmptyLiteral,
    /// More `all_of` literals than [`MAX_ALL_OF`].
    #[error("signature: {got} all_of literals, at most {max}")]
    TooManyAllOf {
        /// Literals given.
        got: usize,
        /// The limit.
        max: usize,
    },
    /// A `verify` function and no literal: `verify` runs at literal hits, and a
    /// signature with none can't say where.
    #[error("signature: verify needs at least one literal to run at")]
    VerifyWithoutLiteral,
    /// A `checked` function and a literal: the check is for a signature with
    /// none, and a set would never give it its limit.
    #[error("signature: checked is for a signature with no literal, use verify")]
    CheckedWithLiteral,
    /// More signatures than a set can index.
    #[error("signature: a set holds at most {max} signatures")]
    TooMany {
        /// The limit.
        max: usize,
    },
    /// The automaton refused the literal set.
    #[error("signature: the literal automaton does not build: {source}")]
    Automaton {
        /// The automaton's error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

fn automaton_error(e: aho_corasick::BuildError) -> SignatureError {
    SignatureError::Automaton {
        source: Box::new(e),
    }
}

#[cfg(test)]
thread_local! {
    /// The span this thread's literal searches have covered: to the hit's
    /// end, or the whole haystack on a miss.
    static SEARCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One searched literal. memmem can't fold case, so a folded literal with a
/// letter in it, held in lower case, is found by its first byte in either
/// case and a folded compare there.
#[derive(Debug, Clone)]
enum Needle {
    Exact(Box<Finder<'static>>),
    Folded(Box<[u8]>),
}

impl Needle {
    fn new(literal: &[u8], folded: bool) -> Self {
        if folded && literal.iter().any(u8::is_ascii_alphabetic) {
            Self::Folded(literal.into())
        } else {
            Self::Exact(Box::new(Finder::new(literal).into_owned()))
        }
    }

    fn find(&self, hay: &[u8]) -> Option<usize> {
        let found = self.search(hay);
        #[cfg(test)]
        SEARCHED.with(|span| {
            span.set(span.get() + found.map_or(hay.len(), |at| at + self.bytes().len()));
        });
        found
    }

    fn search(&self, hay: &[u8]) -> Option<usize> {
        match self {
            Self::Exact(f) => f.find(hay),
            Self::Folded(literal) => {
                let first = *literal.first()?;
                let starts = hay.get(..=hay.len().checked_sub(literal.len())?)?;
                memchr::memchr2_iter(first, first.to_ascii_uppercase(), starts).find(|&at| {
                    hay.get(at..at + literal.len())
                        .is_some_and(|here| here.eq_ignore_ascii_case(literal))
                })
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Exact(f) => f.needle(),
            Self::Folded(literal) => literal,
        }
    }

    fn memory_usage(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Exact(f) => size_of::<Finder<'_>>() + f.needle().len(),
                Self::Folded(literal) => literal.len(),
            }
    }
}

/// The [`Escapes`] bit for a backslash of any kind.
const ANY_ESCAPE: u16 = 1 << 15;

/// What the escapes in a span can spell: bit n for a `\u00` escape of an ASCII
/// character whose high hex digit is n, and [`ANY_ESCAPE`] for any backslash.
type Escapes = u16;

/// The literals an automaton searches for the bits of [`Escapes`]: `\u00` and
/// the high hex digit of an ASCII character, for each of 0 to 7, then a backslash.
static ESCAPE_LITERALS: [&[u8]; 9] = [
    b"\\u000", b"\\u001", b"\\u002", b"\\u003", b"\\u004", b"\\u005", b"\\u006", b"\\u007", b"\\",
];

/// The [`ESCAPE_LITERALS`] an automaton searches for `escapes`.
fn escape_literals(escapes: Escapes) -> impl Iterator<Item = &'static [u8]> {
    ESCAPE_LITERALS
        .iter()
        .enumerate()
        .filter(move |&(n, _)| escapes & if n == 8 { ANY_ESCAPE } else { 1 << n } != 0)
        .map(|(_, &literal)| literal)
}

/// The [`Escapes`] a span holds, read once however many signatures ask.
#[derive(Debug, Clone, Copy, Default)]
struct KeyEscape(Option<Escapes>);

impl KeyEscape {
    /// `span` has an escape that spells a character of `wanted`.
    fn spells(&mut self, span: &[u8], wanted: Escapes) -> bool {
        if wanted & ANY_ESCAPE != 0 && memchr::memchr(b'\\', span).is_some() {
            return true;
        }
        *self.0.get_or_insert_with(|| ascii_escapes(span)) & wanted != 0
    }
}

/// The `\u00` escapes of ASCII characters in `span`, by high hex digit. One
/// byte search shows a span with no backslash, which most hold.
fn ascii_escapes(span: &[u8]) -> Escapes {
    static PREFIX: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(b"\\u00"));
    let Some(first) = memchr::memchr(b'\\', span) else {
        return 0;
    };
    let (mut found, tail) = (0, &span[first..]);
    for at in PREFIX.find_iter(tail) {
        // The high digit of an ASCII character is 0 to 7.
        if let Some(digit) = tail.get(at + 4).and_then(|&d| char::from(d).to_digit(8)) {
            found |= 1 << digit;
        }
    }
    found
}

/// `span` starts with `literal`, with ASCII case folded when `folded`.
fn starts_with(span: &[u8], literal: &[u8], folded: bool) -> bool {
    if folded {
        span.get(..literal.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(literal))
    } else {
        span.starts_with(literal)
    }
}

/// What settles whether a span may match.
#[derive(Debug, Clone, Copy)]
enum Settle {
    /// No literal to search for and every anchor one byte: the first byte and
    /// `verify`.
    FirstByte,
    /// A literal to search for, or an anchor longer than one byte.
    Literals,
    /// As `Literals`, and an anchor may follow terminal control sequences.
    Coded(CodeRun),
}

/// How many of the terminal control sequences that open a span an anchored
/// literal may follow. The two kinds are indexes into a set's coded anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeRun {
    /// Every one, for a reader that skips them all.
    Any,
    /// Those in the first [`HEADER_MAX`](crate::sub::core::terminal::HEADER_MAX)
    /// bytes, for a reader that reads no more of them.
    Capped,
}

impl CodeRun {
    const ALL: [Self; 2] = [Self::Any, Self::Capped];

    /// `span` less the control sequences that open it, as far as this run goes.
    fn skip(self, span: &[u8]) -> &[u8] {
        match self {
            Self::Any => after_codes(span),
            Self::Capped => after_codes_capped(span),
        }
    }
}

/// Where a signature's anchored literals may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AnchorAt {
    /// The span's first byte.
    #[default]
    Start,
    /// The first byte after the terminal control sequences that open the span.
    AfterCodes(CodeRun),
}

/// One declarative signature. It fires on a span when every rule holds:
///
/// - the span starts with one of the `anchored` literals, when there are any,
///   after any terminal control sequences when built with `after_codes`, or
///   after those in its first 16 KiB when built with `after_codes_capped`
/// - every `all_of` literal appears somewhere
/// - one `any_of` literal appears where `verify` accepts it, or more than
///   its verify cap, [`MAX_VERIFY`] by default, of them appear, when there
///   are `any_of` literals, else `verify` accepts the span, when it is set
/// - with `within` set, "appears" means inside that many leading bytes
///
/// With [`json_keys`](SignatureBuilder::json_keys), a span with an escaped
/// object key also satisfies the `all_of` rule.
///
/// With `ascii_case_insensitive` set, every literal matches with ASCII case
/// folded. A signature with no literal at all can't rule a span out for a
/// set, so it always fires alone and never fires in a [`SignatureSet`]. Its
/// [`may_match`](Signature::may_match) is true for every span, unless it was
/// built with [`checked`](SignatureBuilder::checked), which rules out a span
/// its function refuses. A `verify` on it fails the build with
/// [`SignatureError::VerifyWithoutLiteral`].
#[derive(Debug, Clone)]
pub struct Signature {
    anchored: Vec<Box<[u8]>>,
    /// The bytes an anchored literal opens with, and those that are a whole
    /// literal, one bit each, so a span that opens with neither needs no
    /// compare against the literals.
    opens: [u64; 4],
    lone: [u64; 4],
    settle: Settle,
    all_of: Vec<Needle>,
    any_of: Vec<Needle>,
    verify: Option<Verify>,
    /// The bound `verify` is given as the check of a signature with no literal.
    checked: Option<usize>,
    within: Option<usize>,
    folded: bool,
    verify_cap: Option<u8>,
    every_hit: bool,
    /// The [`Escapes`] a span can hold to satisfy `all_of` with an escaped
    /// object key, 0 for none.
    escapes: Escapes,
    specificity: Specificity,
    priority: u8,
}

/// Builds a [`Signature`].
#[derive(Debug, Clone)]
pub struct SignatureBuilder {
    anchored: Vec<Box<[u8]>>,
    anchor_at: AnchorAt,
    all_of: Vec<Box<[u8]>>,
    any_of: Vec<Box<[u8]>>,
    verify: Option<Verify>,
    /// The bound `verify` is given as the check of a signature with no literal.
    checked: Option<usize>,
    within: Option<usize>,
    folded: bool,
    verify_cap: Option<u8>,
    every_hit: bool,
    escapes: Escapes,
    specificity: Specificity,
    priority: u8,
}

impl Default for SignatureBuilder {
    fn default() -> Self {
        Self {
            anchored: Vec::new(),
            anchor_at: AnchorAt::Start,
            all_of: Vec::new(),
            any_of: Vec::new(),
            verify: None,
            checked: None,
            within: None,
            folded: false,
            verify_cap: Some(MAX_VERIFY),
            every_hit: false,
            escapes: 0,
            specificity: Specificity::default(),
            priority: 0,
        }
    }
}

impl SignatureBuilder {
    /// Literals one of which must start the span: `CEF:`, `LEEF:`.
    #[must_use]
    pub fn anchored<I, L>(mut self, literals: I) -> Self
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        self.anchored
            .extend(literals.into_iter().map(|l| l.as_ref().into()));
        self
    }

    /// An anchored literal may follow terminal control sequences, as a colour
    /// does, so a span that opens `ESC [ 32 m` and then a literal is anchored,
    /// however many sequences come first. `verify` still reads the whole span,
    /// codes included, and skips them with
    /// [`after_codes`]. Needs an
    /// anchored literal.
    #[must_use]
    pub(crate) const fn after_codes(mut self, enabled: bool) -> Self {
        self.anchor_at = if enabled {
            AnchorAt::AfterCodes(CodeRun::Any)
        } else {
            AnchorAt::Start
        };
        self
    }

    /// As [`after_codes`](Self::after_codes), for a reader that skips only the
    /// sequences in the first
    /// [`HEADER_MAX`](crate::sub::core::terminal::HEADER_MAX) bytes, so a span
    /// with more before its literal isn't anchored. `verify` skips them with
    /// [`after_codes_capped`].
    #[must_use]
    pub(crate) const fn after_codes_capped(mut self) -> Self {
        self.anchor_at = AnchorAt::AfterCodes(CodeRun::Capped);
        self
    }

    /// Literals that must all appear somewhere in the span.
    #[must_use]
    pub fn all_of<I, L>(mut self, literals: I) -> Self
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        self.all_of
            .extend(literals.into_iter().map(|l| l.as_ref().into()));
        self
    }

    /// JSON object keys that must all appear, each as its quoted spelling in
    /// `all_of`. An escape can spell a key another way, so a span with
    /// `\u00` and the first hex digit of a key's ASCII character matches
    /// whatever the keys, as `\u006` does for an `e`. So does any backslash
    /// when a key holds a `"`, `\`, `/` or a byte outside printable ASCII.
    /// `within` doesn't bound that check, and a signature with `any_of`
    /// literals keeps the literal rule alone.
    #[must_use]
    pub fn json_keys<I, L>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        for key in keys {
            let key = key.as_ref();
            for &b in key {
                self.escapes |= if (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b'\\' | b'/') {
                    1 << (b >> 4)
                } else {
                    ANY_ESCAPE
                };
            }
            self.all_of.push([b"\"", key, b"\""].concat().into());
        }
        self
    }

    /// Literals at least one of which must appear, at a position `verify` accepts.
    #[must_use]
    pub fn any_of<I, L>(mut self, literals: I) -> Self
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        self.any_of
            .extend(literals.into_iter().map(|l| l.as_ref().into()));
        self
    }

    /// Checked at each `any_of` hit, or at position 0 when there are none.
    ///
    /// The check is not made at every hit. The default cap is [`MAX_VERIFY`]
    /// (8): [`SignatureBuilder::verify_cap`] with `Some(n)` is the number of
    /// refusals in a span before the next `any_of` hit fires unverified, so
    /// `Some(0)` fires the first hit unverified. `None` verifies every hit.
    #[must_use]
    pub const fn verify(mut self, verify: Verify) -> Self {
        self.verify = Some(verify);
        self.checked = None;
        self
    }

    /// For a signature with no literal, whose format has no marker to scan
    /// for, such as a raw compressed block: `may_match` asks `verify` with the
    /// span and `limit`, a bound the check may use, such as the largest size
    /// the format's decoder takes. A span that fails the format's own header
    /// check is ruled out. A set still never fires it, which needs a literal
    /// to search for. The check must do a bounded amount of work however long
    /// the span, and answer `true` for a span it can't rule out within it.
    /// It replaces a [`verify`](Self::verify), as one replaces it.
    #[must_use]
    pub const fn checked(mut self, verify: Verify, limit: usize) -> Self {
        self.verify = Some(verify);
        self.checked = Some(limit);
        self
    }

    /// The `all_of` and `any_of` literals must lie in the first `bytes` of the
    /// span, for a marker that only ever sits in a header. A set then reads no
    /// further into a span no other signature needs.
    #[must_use]
    pub const fn within(mut self, bytes: usize) -> Self {
        self.within = Some(bytes);
        self
    }

    /// Every literal, anchored ones included, matches with ASCII case folded,
    /// so `build` finds `Build` and `BUILD`. Other bytes match as given, as
    /// `StrMatcherBuilder::ascii_case_insensitive` reads them.
    #[must_use]
    pub const fn ascii_case_insensitive(mut self, enabled: bool) -> Self {
        self.folded = enabled;
        self
    }

    /// Most hits `verify` refuses on a span before an `any_of` hit fires the
    /// signature unasked, or `None` to ask at every hit, so it fires only where
    /// `verify` accepts. Default `Some(MAX_VERIFY)`.
    #[must_use]
    pub const fn verify_cap(mut self, cap: Option<u8>) -> Self {
        self.verify_cap = cap;
        self
    }

    /// In a [`SignatureSet`], report every `any_of` hit that fires the
    /// signature, each with its span and offset, rather than the first, for a
    /// caller that reads on from each hit, such as a header after every
    /// `CEF:`. The hits come in span and offset order, one a position. Off by
    /// default. It changes nothing for a signature with no `any_of` literal,
    /// or for [`Signature::may_match`].
    #[must_use]
    pub const fn every_hit(mut self, enabled: bool) -> Self {
        self.every_hit = enabled;
        self
    }

    /// Specific (the default) or Generic.
    #[must_use]
    pub const fn specificity(mut self, specificity: Specificity) -> Self {
        self.specificity = specificity;
        self
    }

    /// Higher wins among signatures of the same specificity. Default 0.
    #[must_use]
    pub const fn priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    /// Build the signature.
    ///
    /// # Errors
    ///
    /// [`SignatureError::EmptyLiteral`] for an empty literal,
    /// [`SignatureError::TooManyAllOf`] past [`MAX_ALL_OF`],
    /// [`SignatureError::VerifyWithoutLiteral`] for a `verify` and no literal,
    /// and [`SignatureError::CheckedWithLiteral`] for a `checked` and one.
    pub fn build(self) -> Result<Signature, SignatureError> {
        let all = [&self.anchored, &self.all_of, &self.any_of];
        if all.iter().any(|lits| lits.iter().any(|l| l.is_empty())) {
            return Err(SignatureError::EmptyLiteral);
        }
        if self.all_of.len() > MAX_ALL_OF {
            return Err(SignatureError::TooManyAllOf {
                got: self.all_of.len(),
                max: MAX_ALL_OF,
            });
        }
        let literal_free = all.iter().all(|lits| lits.is_empty());
        match self.checked {
            Some(_) if !literal_free => return Err(SignatureError::CheckedWithLiteral),
            None if literal_free && self.verify.is_some() => {
                return Err(SignatureError::VerifyWithoutLiteral);
            }
            _ => {}
        }
        let folded = self.folded;
        // One case for every folded literal, so a set finds each spelling once.
        let lower = |lits: Vec<Box<[u8]>>| -> Vec<Box<[u8]>> {
            if folded {
                lits.iter().map(|l| l.to_ascii_lowercase().into()).collect()
            } else {
                lits
            }
        };
        let needles = |lits: Vec<Box<[u8]>>| -> Vec<Needle> {
            lower(lits).iter().map(|l| Needle::new(l, folded)).collect()
        };
        // A literal listed twice is one hit, so a set and a search count its
        // `verify` calls alike.
        let mut listed = std::collections::HashSet::new();
        let any_of: Vec<Box<[u8]>> = lower(self.any_of)
            .into_iter()
            .filter(|l| listed.insert(l.clone()))
            .collect();
        // A folded letter is spelt in either case, whose high digits differ by 2.
        let case = (self.escapes & 0x30) << 2 | (self.escapes & 0xc0) >> 2;
        let escapes = match (any_of.is_empty(), folded) {
            (false, _) => 0,
            (true, false) => self.escapes,
            (true, true) => self.escapes | case,
        };
        let anchored = lower(self.anchored);
        let (mut opens, mut lone) = ([0_u64; 4], [0_u64; 4]);
        for literal in &anchored {
            let Some(&first) = literal.first() else {
                continue;
            };
            // A folded literal is held in lower case and opens a span in either.
            let upper = first.to_ascii_uppercase();
            let other = (folded && upper != first).then_some(upper);
            for b in std::iter::once(first).chain(other) {
                let bit = 1 << (b & 63);
                opens[usize::from(b >> 6)] |= bit;
                if literal.len() == 1 {
                    lone[usize::from(b >> 6)] |= bit;
                }
            }
        }
        let bare =
            self.all_of.is_empty() && any_of.is_empty() && anchored.iter().all(|a| a.len() == 1);
        let settle = match (bare, self.anchor_at) {
            (_, AnchorAt::AfterCodes(run)) if !anchored.is_empty() => Settle::Coded(run),
            (true, _) => Settle::FirstByte,
            (false, _) => Settle::Literals,
        };
        // With no anchor every first byte opens, so `may_match` asks only the span's length.
        if bare && anchored.is_empty() {
            lone = [u64::MAX; 4];
        }
        Ok(Signature {
            anchored,
            opens,
            lone,
            settle,
            all_of: needles(self.all_of),
            escapes,
            any_of: needles(any_of),
            verify: self.verify,
            checked: self.checked,
            within: self.within,
            folded,
            verify_cap: self.verify_cap,
            every_hit: self.every_hit,
            specificity: self.specificity,
            priority: self.priority,
        })
    }
}

impl Signature {
    /// Start a builder.
    #[must_use]
    pub fn builder() -> SignatureBuilder {
        SignatureBuilder::default()
    }

    /// `true` when no literal can rule a span out, so the signature has no
    /// fast exit and is never identified in a set.
    #[must_use]
    pub const fn is_literal_free(&self) -> bool {
        self.anchored.is_empty() && self.all_of.is_empty() && self.any_of.is_empty()
    }

    /// `true` when the signature opens with a marker of its own, so a span
    /// that starts with none of them is ruled out by its first bytes.
    #[must_use]
    pub const fn is_anchored(&self) -> bool {
        !self.anchored.is_empty()
    }

    /// Specific or Generic.
    #[must_use]
    pub const fn specificity(&self) -> Specificity {
        self.specificity
    }

    /// Tie-break priority within a specificity.
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.priority
    }

    /// What [`Self::may_match`] costs, from the table's `literal` and `memmem`
    /// rows: a compare for the anchored literals and a search for each other
    /// literal, every one counted, as on a line that holds them all. `None`
    /// when the table lacks a row, and for a [`checked`](SignatureBuilder::checked)
    /// signature, whose check the table doesn't price, so a plan keeps its gate.
    #[must_use]
    pub fn cost(&self) -> Option<crate::sub::signature::cost::Cost> {
        use crate::sub::signature::cost::{Cost, Linear, of};
        if self.checked.is_some() {
            return None;
        }
        let (literal, memmem) = (of("literal")?, of("memmem")?);
        #[allow(
            clippy::cast_precision_loss,
            reason = "a signature holds far fewer than 2^24 literals"
        )]
        let searches = (self.all_of.len() + self.any_of.len()) as f32;
        let compares: f32 = if self.anchored.is_empty() { 0.0 } else { 1.0 };
        let line = |l: Linear, s: Linear| {
            Linear::new(
                compares.mul_add(l.fixed_ns, searches * s.fixed_ns),
                searches * s.ns_per_byte,
            )
        };
        Some(Cost::new(
            line(literal.hit, memmem.hit),
            line(literal.miss, memmem.miss),
        ))
    }

    /// `true` when `span` starts with one of the anchored literals, the
    /// marker a format such as CEF opens with, whatever follows it.
    #[must_use]
    pub fn marks(&self, span: &[u8]) -> bool {
        let Some(&first) = span.first() else {
            return false;
        };
        let has = |bits: &[u64; 4]| bits[usize::from(first >> 6)] >> (first & 63) & 1 == 1;
        (has(&self.opens)
            && (has(&self.lone)
                || self
                    .anchored
                    .iter()
                    .any(|a| starts_with(span, a, self.folded))))
            || (first == ESC
                && self
                    .coded_run()
                    .is_some_and(|run| self.marks_after_codes(span, run)))
    }

    /// How far the signature's anchors may follow terminal control sequences,
    /// when they may.
    const fn coded_run(&self) -> Option<CodeRun> {
        match self.settle {
            Settle::Coded(run) => Some(run),
            Settle::FirstByte | Settle::Literals => None,
        }
    }

    /// [`Self::marks`] for a span whose control sequences, which a coded
    /// signature skips, come first.
    #[cold]
    #[inline(never)]
    fn marks_after_codes(&self, span: &[u8], run: CodeRun) -> bool {
        let rest = run.skip(span);
        self.anchored
            .iter()
            .any(|a| starts_with(rest, a, self.folded))
    }

    /// `false` only when `span` can't be this signature's.
    #[must_use]
    #[inline]
    pub fn may_match(&self, span: &[u8]) -> bool {
        match self.settle {
            Settle::FirstByte => {
                let opens = match span.first() {
                    Some(&b) => self.lone[usize::from(b >> 6)] >> (b & 63) & 1 == 1,
                    None => self.anchored.is_empty(),
                };
                opens
                    && self
                        .verify
                        .is_none_or(|v| v(span, self.checked.unwrap_or(0)))
            }
            Settle::Literals | Settle::Coded(_) => self.may_match_literals(span),
        }
    }

    /// [`Self::may_match`] for [`Settle::Literals`].
    fn may_match_literals(&self, span: &[u8]) -> bool {
        if !(self.anchored.is_empty() || self.marks(span)) {
            return false;
        }
        // With no literal to look for, `verify` alone is what `searched` asks.
        if self.all_of.is_empty() && self.any_of.is_empty() {
            return self.verify.is_none_or(|v| v(span, 0));
        }
        self.searched(span, &mut KeyEscape::default()).is_some()
    }

    /// Every rule but the anchor: the start of the `any_of` hit that fires
    /// the signature, 0 when it has none, or `None` when a rule fails.
    fn searched(&self, span: &[u8], escape: &mut KeyEscape) -> Option<usize> {
        let head = self.within.map_or(span, |n| &span[..span.len().min(n)]);
        let literals = self.all_of.iter().all(|f| f.find(head).is_some());
        if !(literals || (self.escapes != 0 && escape.spells(span, self.escapes))) {
            return None;
        }
        if self.any_of.is_empty() {
            return self.verify.is_none_or(|v| v(span, 0)).then_some(0);
        }
        let Some(verify) = self.verify else {
            return self.first_any_of(head).map(|(_, at)| at);
        };
        let mut calls = 0_u8;
        // One cursor a literal, so a miss is searched once and a hit resumes after itself. A
        // set searches directly only up to DIRECT_LITERALS, and `may_match` may take more.
        let (mut stack, mut spilled) = ([None; DIRECT_LITERALS], Vec::new());
        let next: &mut [Option<(usize, usize)>] = if self.any_of.len() <= DIRECT_LITERALS {
            &mut stack[..self.any_of.len()]
        } else {
            spilled.resize(self.any_of.len(), None);
            &mut spilled
        };
        for (cursor, f) in next.iter_mut().zip(&self.any_of) {
            *cursor = f.find(head).map(|at| (at + f.bytes().len(), at));
        }
        // Hits come in the order a set reports them, overlapping ones included.
        while let Some((i, (_, at))) = next
            .iter()
            .enumerate()
            .filter_map(|(i, hit)| hit.map(|h| (i, h)))
            .min_by_key(|&(_, hit)| hit)
        {
            if Some(calls) == self.verify_cap || verify(span, at) {
                return Some(at);
            }
            calls = calls.saturating_add(1);
            let f = &self.any_of[i];
            next[i] = head.get(at + 1..).and_then(|rest| f.find(rest)).map(|n| {
                let start = at + 1 + n;
                (start + f.bytes().len(), start)
            });
        }
        None
    }

    /// The first `any_of` hit in `head`, as its end and start. A set reports
    /// hits by end, the longer of two with one end first.
    fn first_any_of(&self, head: &[u8]) -> Option<(usize, usize)> {
        self.any_of
            .iter()
            .filter_map(|f| f.find(head).map(|at| (at + f.bytes().len(), at)))
            .min()
    }

    /// The bytes the signature takes, its literals included.
    fn memory_usage(&self) -> usize {
        let needles = self.all_of.iter().chain(&self.any_of);
        let anchored = self.anchored.iter().map(|a| size_of_val(a) + a.len());
        size_of_val(self)
            + needles.map(Needle::memory_usage).sum::<usize>()
            + anchored.sum::<usize>()
    }

    /// Literals a search for this signature looks for.
    const fn searched_len(&self) -> usize {
        self.all_of.len() + self.any_of.len()
    }
}

/// The most signatures a scratch tracks as a bitset, whose words one `u64`
/// indexes. A larger set sorts the signatures that fired instead.
const BITSET_MAX: usize = 64 * 64;

/// With this many searched literals or fewer still possible on a span, a set
/// searches for each one itself: a few SIMD searches cost less than one pass
/// of the automaton over the span.
const DIRECT_LITERALS: usize = 8;

/// How one literal counts toward one signature, with what the scan needs of
/// the signature packed beside it so a hit reads one array.
#[derive(Debug, Clone, Copy)]
struct Use {
    sig: u32,
    /// The signature's `all_of` literals, plus one for an `any_of` hit when
    /// it has `any_of` literals.
    need: u8,
    /// [`ANY_OF`], or which of the signature's `all_of` literals this is.
    slot: u8,
    /// The signature has `within`.
    bounded: bool,
    /// The signature has anchored literals.
    anchored: bool,
}

/// [`Use::slot`] for an `any_of` literal: past every `all_of` index.
const ANY_OF: u8 = u8::MAX;

/// [`Use::slot`] for an escape literal, which stands in for every `all_of` one.
const ESCAPE: u8 = u8::MAX - 1;

/// The uses of one literal: those in `start..every` count at its first hit
/// on a span, and those in `every..end`, escapes and `any_of` uses with a
/// `verify`, at each hit.
#[derive(Debug, Clone, Copy)]
struct Uses {
    start: usize,
    every: usize,
    end: usize,
}

#[derive(Debug, Clone)]
struct Meta {
    verify: Option<Verify>,
    specificity: Specificity,
    priority: u8,
    has_any_of: bool,
    verify_cap: Option<u8>,
    /// Report each `any_of` hit, from [`SignatureScratch::hits`].
    every_hit: bool,
    /// [`Use::need`].
    need: u8,
    /// Where this signature's searched literals must end by.
    within: usize,
    /// How far a scan must read for this signature once it is live: 0 with
    /// no searched literal.
    reach: usize,
    /// Which of [`SignatureSet::automata`] holds its searched literals.
    scan: usize,
}

/// One signature's progress through the span a scan is on. Any other
/// `epoch` means it is untouched there, and for a signature with an anchor,
/// that the span doesn't start with one.
#[derive(Debug, Clone, Copy, Default)]
struct Live {
    epoch: u32,
    /// Conditions met, toward [`Use::need`].
    met: u8,
    /// Verify calls that said no.
    refused: u8,
    triggered: bool,
}

/// One signature's marks on the span a several-span scan is on, each holding
/// the span epoch it was set on.
#[derive(Debug, Clone, Copy, Default)]
struct SpanMarks {
    /// The span starts with one of the signature's anchors.
    anchored: u32,
    /// `refused` counts this span's refusals.
    verified: u32,
    refused: u8,
}

/// Scratch for [`SignatureSet`] scans, reused across spans.
///
/// A scan allocates only while its list of
/// [`every_hit`](SignatureBuilder::every_hit) hits grows. Build one with
/// [`SignatureSet::scratch`]. A default one is empty, and the first scan sizes
/// it for the set it scans with.
#[derive(Debug, Clone, Default)]
pub struct SignatureScratch {
    /// Per signature, for the whole call.
    live: Vec<Live>,
    /// Where each fired signature's triggering hit starts.
    trigger: Vec<usize>,
    /// Which span that hit lies in, for a several-span scan.
    trigger_span: Vec<usize>,
    /// The `all_of` literals counted so far, for a several-span scan.
    all: Vec<u64>,
    /// Per signature, for the span a several-span scan is on.
    marks: Vec<SpanMarks>,
    /// The epoch of the last span each literal was seen on.
    seen: Vec<u32>,
    /// Signatures every searched rule holds for.
    ready: Ready,
    /// Signatures the span starts with an anchor of.
    anchored: Vec<u32>,
    /// Each firing `any_of` hit of a signature that reports every hit: the
    /// signature, the span and the offset.
    hits: Vec<(u32, usize, usize)>,
    /// Marks a call: `live`.
    epoch: u32,
    /// Marks a span: `seen` and `marks`.
    span_epoch: u32,
}

impl SignatureScratch {
    /// Give back the memory a scan that reported many hits grew, keeping room
    /// for `hits` of them. A signature that reports every hit makes the
    /// memory grow with the input, and a scratch kept for reuse holds it.
    pub fn trim(&mut self, hits: usize) {
        self.hits.clear();
        self.hits.shrink_to(hits);
    }

    /// How many hits the scratch has room for.
    #[doc(hidden)]
    #[must_use]
    pub const fn hit_capacity(&self) -> usize {
        self.hits.capacity()
    }

    /// A mark no earlier call left on `live`.
    fn next_epoch(&mut self) -> u32 {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.live.fill(Live::default());
            self.epoch = 1;
        }
        self.epoch
    }

    /// A mark no earlier span left on `seen` or `marks`.
    fn next_span_epoch(&mut self) -> u32 {
        self.span_epoch = self.span_epoch.wrapping_add(1);
        if self.span_epoch == 0 {
            self.seen.fill(0);
            self.marks.fill(SpanMarks::default());
            self.span_epoch = 1;
        }
        self.span_epoch
    }
}

/// The signatures a scan found ready, reported in input order with no sort in
/// a set of at most [`BITSET_MAX`].
#[derive(Debug, Clone, Default)]
struct Ready {
    /// A bit a signature, in a set of at most [`BITSET_MAX`], else empty.
    bits: Vec<u64>,
    /// The words of `bits` with a bit set, a bit each.
    words: u64,
    /// In the order they got there, in a set past [`BITSET_MAX`].
    listed: Vec<u32>,
    /// How many of `listed` [`Self::pop`] has given.
    read: usize,
}

impl Ready {
    /// Room for a set of `n` signatures.
    fn new(n: usize) -> Self {
        if n > BITSET_MAX {
            Self {
                listed: Vec::with_capacity(n),
                ..Self::default()
            }
        } else {
            Self {
                bits: vec![0; n.div_ceil(64)],
                ..Self::default()
            }
        }
    }

    #[inline]
    fn push(&mut self, sig: u32) {
        let word = (sig >> 6) as usize;
        match self.bits.get_mut(word) {
            Some(bits) => {
                *bits |= 1 << (sig & 63);
                self.words |= 1 << word;
            }
            None => self.listed.push(sig),
        }
    }

    fn clear(&mut self) {
        self.listed.clear();
        self.read = 0;
        while self.words != 0 {
            self.bits[self.words.trailing_zeros() as usize] = 0;
            self.words &= self.words - 1;
        }
    }

    /// The next signature in input order, each taken out as it is given so
    /// a scan that stops part way leaves [`Self::clear`] only the rest. A set
    /// past [`BITSET_MAX`] sorts its list on the first call.
    #[inline]
    fn pop(&mut self) -> Option<u32> {
        if self.words != 0 {
            let word = self.words.trailing_zeros();
            let bits = &mut self.bits[word as usize];
            let sig = word << 6 | bits.trailing_zeros();
            *bits &= *bits - 1;
            if *bits == 0 {
                self.words &= self.words - 1;
            }
            return Some(sig);
        }
        if self.listed.is_empty() {
            return None;
        }
        self.pop_listed()
    }

    /// [`Self::pop`] for a set past [`BITSET_MAX`].
    #[cold]
    #[inline(never)]
    fn pop_listed(&mut self) -> Option<u32> {
        if self.read == 0 {
            self.listed.sort_unstable();
        }
        let sig = self.listed.get(self.read).copied();
        self.read += usize::from(sig.is_some());
        sig
    }
}

/// A signature that fired: its index in the set's input order, and where its
/// triggering `any_of` literal starts (0 when it has none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignatureMatch {
    /// Position in the set's input order.
    pub index: usize,
    /// Start of an `any_of` hit that fired it: one `verify` accepted, or the
    /// one past [`MAX_VERIFY`] refusals. 0 with no `any_of` literal.
    pub at: usize,
    /// The span `at` is in, from [`SignatureSet::for_each_match_spans`]. With
    /// no `any_of` literal, the first span the signature reads where `verify`,
    /// when set, accepts position 0. Always 0 from a one-span call.
    pub span: usize,
}

/// Many signatures matched in one overlapping pass.
///
/// A span's start is tested against the anchored literals first. Every other
/// distinct literal goes into one `MatchKind::Standard` automaton, so a
/// literal shared by many signatures is found once and nested literals are
/// all reported. Each literal's signatures are visited at its first hit on a
/// span, and again only for an `any_of` literal with a `verify`. Folded
/// signatures' literals go into a second automaton that folds ASCII case. An
/// automaton runs only for the signatures still possible, and no further than
/// they need. When those hold only a few literals between them, each is
/// searched for on its own instead.
///
/// An automaton is a full DFA of up to 4 MiB. Literals that need more go into
/// one that takes several steps a byte, with the same matches.
#[derive(Debug, Clone)]
pub struct SignatureSet {
    /// The searched literals of exact signatures, then of folded ones, or of
    /// every one in a [`Self::prefilter`] set. Anchored ones are tested by `anchors`.
    automata: [Option<LiteralScan>; 2],
    /// The folded automaton's literal 0 is this one in `spans`.
    folded_base: usize,
    uses: Vec<Use>,
    /// Each literal's run of `uses`.
    spans: Vec<Uses>,
    metas: Vec<Meta>,
    /// Anchored literals, their signature and whether it folds, by the
    /// literal's first byte in either case.
    anchors: Vec<Vec<(Box<[u8]>, u32, bool)>>,
    /// The anchored literals of signatures that may follow terminal control
    /// sequences, tested on a span that opens with one, by how far they follow
    /// them.
    coded: [Vec<(Box<[u8]>, u32, bool)>; 2],
    /// The bytes `anchors` files a literal under, one bit each.
    opens: [u64; 4],
    /// How far each automaton must read for the signatures that need no anchor.
    free_reach: [usize; 2],
    /// The signatures, for searching one on its own.
    sigs: Vec<Signature>,
    /// Signatures with searched literals and no anchor: possible on any span.
    free: Vec<u32>,
    /// Searched literals across `free`.
    free_literals: usize,
    /// The shortest span a signature in `free` can fire on.
    free_min: usize,
    /// Signatures with an anchor.
    anchored: usize,
    /// A signature reports every hit, which only the automaton walk gives.
    every_hit: bool,
    /// The longest searched literal, in bytes.
    longest: usize,
}

/// Where a set's searched literals go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fold {
    /// An exact signature's into the exact automaton, a folded one's into the
    /// folded automaton.
    AsBuilt,
    /// Every one into the folded automaton, a DFA when its table takes at
    /// most `dfa_bytes`.
    All { dfa_bytes: usize },
}

/// Each literal's uses as the build collects them, per automaton.
#[derive(Default)]
struct Literals<'a> {
    ids: HashMap<Cow<'a, [u8]>, usize>,
    bytes: Vec<Cow<'a, [u8]>>,
    once: Vec<Vec<Use>>,
    every: Vec<Vec<Use>>,
}

impl<'a> Literals<'a> {
    fn add(&mut self, literal: Cow<'a, [u8]>, each_hit: bool, u: Use) {
        let id = if let Some(&id) = self.ids.get(literal.as_ref()) {
            id
        } else {
            let id = self.bytes.len();
            self.ids.insert(literal.clone(), id);
            self.bytes.push(literal);
            self.once.push(Vec::new());
            self.every.push(Vec::new());
            id
        };
        let uses = if each_hit {
            &mut self.every[id]
        } else {
            &mut self.once[id]
        };
        // Two `any_of` literals of one signature that fold to one are one
        // literal, as the builder makes them, so a hit asks `verify` once.
        // A signature's uses go in together, so a repeat is the last one.
        let repeat = |last: &Use| last.sig == u.sig && last.slot == ANY_OF && u.slot == ANY_OF;
        if !uses.last().is_some_and(repeat) {
            uses.push(u);
        }
    }

    fn automaton(
        &self,
        folded: bool,
        dfa_bytes: usize,
    ) -> Result<Option<LiteralScan>, SignatureError> {
        (!self.bytes.is_empty())
            .then(|| LiteralScan::limited(&self.bytes, folded, MatchKind::Standard, dfa_bytes))
            .transpose()
            .map_err(automaton_error)
    }
}

impl SignatureSet {
    /// Build a set. Indices in [`SignatureMatch`] follow `signatures`' order.
    ///
    /// # Errors
    ///
    /// [`SignatureError::Automaton`] when the automaton refuses the literals.
    pub fn new<'a, I>(signatures: I) -> Result<Self, SignatureError>
    where
        I: IntoIterator<Item = &'a Signature>,
    {
        Self::build(signatures, Fold::AsBuilt)
    }

    /// A set that searches every signature's `all_of` and `any_of` literals
    /// with ASCII case folded, in one automaton pass where a mix of exact and
    /// folded signatures takes two. It may fire an exact signature on a span
    /// whose literals match only in another case, and never misses one that
    /// fires in [`Self::new`]'s set, so only a caller that re-checks every
    /// signature it fires may use it. Anchors keep their own case. The
    /// automaton is a DFA when its table takes at most `dfa_bytes`.
    pub(crate) fn prefilter<'a, I>(signatures: I, dfa_bytes: usize) -> Result<Self, SignatureError>
    where
        I: IntoIterator<Item = &'a Signature>,
    {
        Self::build(signatures, Fold::All { dfa_bytes })
    }

    /// The heap the set holds, in bytes.
    pub(crate) fn memory_usage(&self) -> usize {
        let automata = self.automata.iter().flatten();
        let lists = self.anchors.iter().chain(&self.coded);
        let anchors = lists.map(|l| size_of_val(&**l) + l.iter().map(|a| a.0.len()).sum::<usize>());
        automata.map(LiteralScan::memory_usage).sum::<usize>()
            + anchors.sum::<usize>()
            + self.sigs.iter().map(Signature::memory_usage).sum::<usize>()
            + size_of_val(&*self.anchors)
            + size_of_val(&*self.uses)
            + size_of_val(&*self.spans)
            + size_of_val(&*self.metas)
            + size_of_val(&*self.free)
    }

    fn build<'a, I>(signatures: I, fold: Fold) -> Result<Self, SignatureError>
    where
        I: IntoIterator<Item = &'a Signature>,
    {
        let mut literals: [Literals<'a>; 2] = [Literals::default(), Literals::default()];
        let mut metas = Vec::new();
        let mut anchors: Vec<Vec<(Box<[u8]>, u32, bool)>> = vec![Vec::new(); 256];
        let mut coded: [Vec<(Box<[u8]>, u32, bool)>; 2] = [Vec::new(), Vec::new()];
        let mut opens = [0_u64; 4];
        let mut free_reach = [0_usize; 2];
        let mut sigs = Vec::new();
        let mut free = Vec::new();
        let mut free_literals = 0_usize;
        let mut free_min = usize::MAX;
        let mut anchored = 0_usize;
        let mut every_hit = false;
        for (i, sig) in signatures.into_iter().enumerate() {
            let index = u32::try_from(i).map_err(|_| SignatureError::TooMany {
                max: u32::MAX as usize,
            })?;
            for a in &sig.anchored {
                let Some(&first) = a.first() else { continue };
                if let Some(run) = sig.coded_run() {
                    coded[run as usize].push((a.clone(), index, sig.folded));
                }
                // A folded literal is held in lower case and filed under both.
                let upper = first.to_ascii_uppercase();
                let other = (sig.folded && upper != first).then_some(upper);
                for b in std::iter::once(first).chain(other) {
                    anchors[usize::from(b)].push((a.clone(), index, sig.folded));
                    opens[usize::from(b >> 6)] |= 1 << (b & 63);
                }
            }
            let has_any_of = !sig.any_of.is_empty();
            let need = u8::try_from(sig.all_of.len() + usize::from(has_any_of)).map_err(|_| {
                SignatureError::TooManyAllOf {
                    got: sig.all_of.len(),
                    max: MAX_ALL_OF,
                }
            })?;
            let use_ = |slot| Use {
                sig: index,
                need,
                slot,
                bounded: sig.within.is_some(),
                anchored: !sig.anchored.is_empty(),
            };
            let scan = usize::from(sig.folded || fold != Fold::AsBuilt);
            // A folded literal is held in lower case, so an exact one joins it there.
            let key = |l: &'a [u8]| -> Cow<'a, [u8]> {
                if scan == 1 && !sig.folded && l.iter().any(u8::is_ascii_uppercase) {
                    Cow::Owned(l.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(l)
                }
            };
            let lits = &mut literals[scan];
            // `build` holds all_of to MAX_ALL_OF, so each index fits a u64 bit.
            for (slot, f) in (0_u8..).zip(&sig.all_of) {
                lits.add(key(f.bytes()), false, use_(slot));
            }
            for literal in escape_literals(sig.escapes) {
                // Folding also finds `\U00`, no escape, which mustn't use up the one visit.
                lits.add(key(literal), scan == 1, use_(ESCAPE));
            }
            let every = sig.every_hit && !sig.any_of.is_empty();
            every_hit |= every;
            for f in &sig.any_of {
                lits.add(key(f.bytes()), sig.verify.is_some() || every, use_(ANY_OF));
            }
            let within = sig.within.unwrap_or(usize::MAX);
            let searched = sig.searched_len() > 0;
            // An escape fires wherever it lies, so its scan reads the whole span.
            let reach = match (searched, sig.escapes) {
                (false, _) => 0,
                (true, 0) => within,
                (true, _) => usize::MAX,
            };
            if sig.anchored.is_empty() {
                free_reach[scan] = free_reach[scan].max(reach);
                if searched {
                    free.push(index);
                    free_literals += sig.searched_len();
                    let longest_needed = sig.all_of.iter().map(|f| f.bytes().len()).max();
                    let shortest_any = sig.any_of.iter().map(|f| f.bytes().len()).min();
                    let least = longest_needed.unwrap_or(0).max(shortest_any.unwrap_or(0));
                    // An escape stands in for the keys, so a span as short as it can fire.
                    let escape = escape_literals(sig.escapes).map(<[u8]>::len).min();
                    free_min = free_min.min(escape.map_or(least, |e| least.min(e)));
                }
            } else {
                anchored += 1;
            }
            sigs.push(sig.clone());
            metas.push(Meta {
                verify: sig.verify,
                specificity: sig.specificity,
                priority: sig.priority,
                has_any_of,
                verify_cap: sig.verify_cap,
                every_hit: every,
                need,
                within,
                reach,
                scan,
            });
        }
        let folded_dfa = match fold {
            Fold::AsBuilt => DFA_BYTES,
            Fold::All { dfa_bytes } => dfa_bytes,
        };
        let automata = [
            literals[0].automaton(false, DFA_BYTES)?,
            literals[1].automaton(true, folded_dfa)?,
        ];
        let folded_base = literals[0].bytes.len();
        let searched = literals.iter().flat_map(|l| &l.bytes);
        let longest = searched.map(|l| l.len()).max().unwrap_or(0);
        let mut uses = Vec::new();
        let mut spans = Vec::new();
        for lits in literals {
            for (once, every) in lits.once.into_iter().zip(lits.every) {
                let start = uses.len();
                uses.extend(once);
                let split = uses.len();
                uses.extend(every);
                spans.push(Uses {
                    start,
                    every: split,
                    end: uses.len(),
                });
            }
        }
        Ok(Self {
            automata,
            folded_base,
            uses,
            spans,
            metas,
            anchors,
            coded,
            opens,
            free_reach,
            sigs,
            free,
            free_literals,
            free_min,
            anchored,
            every_hit,
            longest,
        })
    }

    /// `false` only when no signature in the set can fire on `span`: it
    /// starts with no anchored literal, and it is shorter than every
    /// unanchored signature's literals. A table lookup and the few literals
    /// under its first byte, for ruling a short value out before a scan.
    #[must_use]
    #[inline]
    pub fn could_fire(&self, span: &[u8]) -> bool {
        span.len() >= self.free_min
            || span.first().is_some_and(|&first| {
                (self.opens[usize::from(first >> 6)] >> (first & 63) & 1 == 1
                    && self.anchors[usize::from(first)]
                        .iter()
                        .any(|(literal, _, folded)| starts_with(span, literal, *folded)))
                    || (first == ESC && self.coded_fires(span))
            })
    }

    /// Whether `span`, which opens with a control sequence, holds a coded
    /// signature's anchored literal after the codes.
    #[cold]
    #[inline(never)]
    fn coded_fires(&self, span: &[u8]) -> bool {
        self.coded_hits(span).next().is_some()
    }

    /// The signature of each coded anchor that `span`, which opens with a
    /// control sequence, holds after the codes its signature skips. A run of
    /// anchors is skipped past once, and not at all when the set has none.
    fn coded_hits<'s>(&'s self, span: &'s [u8]) -> impl Iterator<Item = u32> + 's {
        CodeRun::ALL
            .into_iter()
            .zip(&self.coded)
            .filter(|(_, anchors)| !anchors.is_empty())
            .flat_map(move |(run, anchors)| {
                let rest = run.skip(span);
                anchors
                    .iter()
                    .filter(move |(literal, _, folded)| starts_with(rest, literal, *folded))
                    .map(|&(_, sig, _)| sig)
            })
    }

    /// A place in `span` no searched literal starts before, near the first
    /// one, or `None` when it holds none.
    pub(crate) fn first_literal(&self, span: &[u8]) -> Option<usize> {
        let ends = self.automata.iter().flatten().filter_map(|ac| {
            let first = ac.find_in(span, 0, span.len())?;
            // A longer literal can start before the one that ends first.
            Some(first.end().saturating_sub(self.longest))
        });
        ends.min()
    }

    /// Number of signatures in the set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.metas.len()
    }

    /// `true` when the set holds no signature.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.metas.is_empty()
    }

    /// Scratch sized for this set.
    #[must_use]
    pub fn scratch(&self) -> SignatureScratch {
        let n = self.metas.len();
        SignatureScratch {
            live: vec![Live::default(); n],
            trigger: vec![0; n],
            trigger_span: vec![0; n],
            all: vec![0; n],
            marks: vec![SpanMarks::default(); n],
            seen: vec![0; self.spans.len()],
            ready: Ready::new(n),
            anchored: Vec::with_capacity(self.anchored),
            hits: Vec::new(),
            epoch: 0,
            span_epoch: 0,
        }
    }

    /// `scratch` was sized for a set with this many signatures and literals.
    const fn fits(&self, scratch: &SignatureScratch) -> bool {
        scratch.live.len() == self.metas.len()
            && scratch.marks.len() == self.metas.len()
            && scratch.seen.len() == self.spans.len()
    }

    /// Call `f` for every signature that fires on `span`, in input order.
    ///
    /// Each signature fires here exactly when [`Signature::may_match`] says so,
    /// except a literal-free one, which never fires in a set.
    pub fn for_each_match(
        &self,
        span: &[u8],
        scratch: &mut SignatureScratch,
        f: impl FnMut(SignatureMatch),
    ) {
        self.matches::<true>(span, scratch, f);
    }

    /// Call `f` once for every signature that fires on `span`, in input order,
    /// at the hit [`Self::for_each_match`] gives one that doesn't report every hit.
    pub(crate) fn for_each_first_match(
        &self,
        span: &[u8],
        scratch: &mut SignatureScratch,
        f: impl FnMut(SignatureMatch),
    ) {
        self.matches::<false>(span, scratch, f);
    }

    /// [`Self::for_each_match`], with every hit of a signature that asks for
    /// them reported when `EVERY` holds.
    fn matches<const EVERY: bool>(
        &self,
        span: &[u8],
        scratch: &mut SignatureScratch,
        mut f: impl FnMut(SignatureMatch),
    ) {
        if !self.fits(scratch) {
            *scratch = self.scratch();
        }
        // Emptied here as well as at the end, for a scan `f` panicked out of.
        scratch.ready.clear();
        scratch.anchored.clear();
        scratch.hits.clear();
        let epoch = scratch.next_epoch();
        let span_epoch = scratch.next_span_epoch();
        let mut reach = self.free_reach;
        let mut literals = self.free_literals;
        if let Some(&first) = span.first() {
            for (literal, sig, folded) in &self.anchors[usize::from(first)] {
                // A second anchor of one signature adds nothing.
                if scratch.live[*sig as usize].epoch == epoch
                    || !starts_with(span, literal, *folded)
                {
                    continue;
                }
                self.anchor(*sig, scratch, epoch, &mut literals, &mut reach);
            }
            if first == ESC {
                for sig in self.coded_hits(span) {
                    if scratch.live[sig as usize].epoch != epoch {
                        self.anchor(sig, scratch, epoch, &mut literals, &mut reach);
                    }
                }
            }
        }
        let direct = literals <= DIRECT_LITERALS && !(EVERY && self.every_hit);
        let mut escape = KeyEscape::default();
        if direct {
            // The anchored ones touched above, then the ones that need none.
            for &sig in scratch.anchored.iter().chain(&self.free) {
                let i = sig as usize;
                if let Some(at) = self.sigs[i].searched(span, &mut escape) {
                    scratch.trigger[i] = at;
                    scratch.ready.push(sig);
                }
            }
        } else {
            for &sig in &scratch.anchored {
                if self.metas[sig as usize].need == 0 {
                    scratch.ready.push(sig);
                }
            }
            let bases = [0, self.folded_base];
            for (k, ac) in self.automata.iter().enumerate() {
                let Some(ac) = ac else { continue };
                if reach[k] == 0 {
                    continue;
                }
                let head = &span[..span.len().min(reach[k])];
                for hit in ac.find_overlapping_iter(head) {
                    let id = bases[k] + hit.pattern().as_usize();
                    let hit = (id, hit.start(), hit.end());
                    self.visit::<false, EVERY>(span, 0, hit, (epoch, span_epoch), scratch);
                }
            }
        }
        self.report(scratch, &mut f, EVERY, |scratch, i| {
            let m = &self.metas[i];
            if direct || m.has_any_of {
                Some((0, scratch.trigger[i]))
            } else {
                m.verify.is_none_or(|v| v(span, 0)).then_some((0, 0))
            }
        });
    }

    /// Signature `sig` starts the span a scan is on and wasn't live in it: it
    /// is now, and the scan reads as far as it needs.
    #[inline]
    fn anchor(
        &self,
        sig: u32,
        scratch: &mut SignatureScratch,
        epoch: u32,
        literals: &mut usize,
        reach: &mut [usize; 2],
    ) {
        let i = sig as usize;
        scratch.live[i] = Live {
            epoch,
            ..Live::default()
        };
        scratch.anchored.push(sig);
        *literals += self.sigs[i].searched_len();
        let m = &self.metas[i];
        let k = m.scan;
        reach[k] = reach[k].max(m.reach);
    }

    /// Signature `sig` starts the span a several-span scan is on and wasn't
    /// marked in it: it is now, and the scan reads as far as it needs.
    #[inline]
    fn anchor_span(
        &self,
        sig: u32,
        scratch: &mut SignatureScratch,
        (epoch, span_epoch): (u32, u32),
        reach: &mut [usize; 2],
    ) {
        let i = sig as usize;
        scratch.marks[i].anchored = span_epoch;
        let m = &self.metas[i];
        let k = m.scan;
        reach[k] = reach[k].max(m.reach);
        let live = &mut scratch.live[i];
        if live.epoch != epoch {
            *live = Live {
                epoch,
                ..Live::default()
            };
            scratch.all[i] = 0;
            if m.need == 0 {
                scratch.ready.push(sig);
            }
        }
    }

    /// Call `f` for each ready signature in input order: with `every`, every
    /// hit of one that reports them, else where `fired` says it fired, as a
    /// span and offset.
    fn report(
        &self,
        scratch: &mut SignatureScratch,
        f: &mut impl FnMut(SignatureMatch),
        every: bool,
        fired: impl Fn(&SignatureScratch, usize) -> Option<(usize, usize)>,
    ) {
        if every {
            prepare_hits(&mut scratch.hits);
        }
        let mut hits = 0;
        while let Some(sig) = scratch.ready.pop() {
            let i = sig as usize;
            if every && self.metas[i].every_hit {
                report_hits(&scratch.hits, &mut hits, sig, f);
            } else if let Some((span, at)) = fired(scratch, i) {
                f(SignatureMatch { index: i, at, span });
            }
        }
        scratch.ready.clear();
        scratch.anchored.clear();
        scratch.hits.clear();
    }

    /// Call `f` for every signature that fires over `spans` taken together, in
    /// input order: the parts of one record, such as a message body and its
    /// header fields.
    ///
    /// A signature reads every span, or with anchors, the spans that start
    /// with one. Across the spans it reads, each `all_of` literal may lie in a
    /// different span, an `any_of` hit is verified in its own span, and
    /// `within` and [`MAX_VERIFY`] hold per span. With no `any_of` literal,
    /// `verify` is called at position 0 of each span it reads until one
    /// accepts. A signature that reports every hit gives each in span order.
    /// One span gives exactly [`Self::for_each_match`]. Two or more are each
    /// read by the automaton, without the direct search a set of few literals
    /// makes on one span.
    pub fn for_each_match_spans(
        &self,
        spans: &[&[u8]],
        scratch: &mut SignatureScratch,
        mut f: impl FnMut(SignatureMatch),
    ) {
        if let [span] = spans {
            return self.for_each_match(span, scratch, f);
        }
        if !self.fits(scratch) {
            *scratch = self.scratch();
        }
        scratch.ready.clear();
        scratch.hits.clear();
        let epoch = scratch.next_epoch();
        let bases = [0, self.folded_base];
        for (s, span) in spans.iter().enumerate() {
            let span_epoch = scratch.next_span_epoch();
            let mut reach = self.free_reach;
            if let Some(&first) = span.first() {
                for (literal, sig, folded) in &self.anchors[usize::from(first)] {
                    if scratch.marks[*sig as usize].anchored == span_epoch
                        || !starts_with(span, literal, *folded)
                    {
                        continue;
                    }
                    self.anchor_span(*sig, scratch, (epoch, span_epoch), &mut reach);
                }
                if first == ESC {
                    for sig in self.coded_hits(span) {
                        if scratch.marks[sig as usize].anchored != span_epoch {
                            self.anchor_span(sig, scratch, (epoch, span_epoch), &mut reach);
                        }
                    }
                }
            }
            for (k, ac) in self.automata.iter().enumerate() {
                let Some(ac) = ac else { continue };
                if reach[k] == 0 {
                    continue;
                }
                let head = &span[..span.len().min(reach[k])];
                for hit in ac.find_overlapping_iter(head) {
                    let id = bases[k] + hit.pattern().as_usize();
                    let hit = (id, hit.start(), hit.end());
                    self.visit::<true, true>(span, s, hit, (epoch, span_epoch), scratch);
                }
            }
        }
        self.report(scratch, &mut f, true, |scratch, i| {
            let m = &self.metas[i];
            if m.has_any_of {
                return Some((scratch.trigger_span[i], scratch.trigger[i]));
            }
            let sig = &self.sigs[i];
            spans
                .iter()
                .position(|span| {
                    (sig.anchored.is_empty() || sig.marks(span))
                        && m.verify.is_none_or(|v| v(span, 0))
                })
                .map(|s| (s, 0))
        });
    }

    /// Count one hit of literal `id`, from `start` to `end`, toward each
    /// signature that uses it: all of them on its first hit in the span, then
    /// only the verified `any_of` ones. Overlapping search reports hits in
    /// order of their end, so a later hit of a counted literal ends further in
    /// and changes nothing else, `within` included.
    ///
    /// `POOLED` is a scan of span `s` of several: a signature's `live` lasts
    /// the call, so its `all_of` bitmask stops a literal counting twice and
    /// its anchor and verify cap are read from this span's marks.
    fn visit<const POOLED: bool, const EVERY: bool>(
        &self,
        span: &[u8],
        s: usize,
        (id, start, end): (usize, usize, usize),
        (epoch, span_epoch): (u32, u32),
        scratch: &mut SignatureScratch,
    ) {
        let run = self.spans[id];
        let from = if scratch.seen[id] == span_epoch {
            run.every
        } else {
            scratch.seen[id] = span_epoch;
            run.start
        };
        for (k, u) in self.uses[from..run.end].iter().enumerate() {
            let i = u.sig as usize;
            if u.bounded && u.slot != ESCAPE && end > self.metas[i].within {
                continue;
            }
            if POOLED && u.anchored && scratch.marks[i].anchored != span_epoch {
                continue;
            }
            let live = &mut scratch.live[i];
            if live.epoch != epoch {
                if u.anchored {
                    continue;
                }
                *live = Live {
                    epoch,
                    ..Live::default()
                };
                if POOLED {
                    scratch.all[i] = 0;
                }
            }
            if u.slot == ESCAPE {
                // A folded automaton finds `\U00` too, which JSON gives no meaning.
                if live.met < u.need && !span[start..end].contains(&b'U') {
                    live.met = u.need;
                    scratch.ready.push(u.sig);
                }
                continue;
            }
            if u.slot == ANY_OF {
                let m = &self.metas[i];
                let every = EVERY && m.every_hit;
                if live.triggered && !every {
                    continue;
                }
                if from + k >= run.every {
                    let refused = if POOLED {
                        let marks = &mut scratch.marks[i];
                        if marks.verified != span_epoch {
                            marks.verified = span_epoch;
                            marks.refused = 0;
                        }
                        &mut marks.refused
                    } else {
                        &mut live.refused
                    };
                    let asks = m.verify_cap.is_none_or(|cap| *refused < cap);
                    if asks && m.verify.is_some_and(|v| !v(span, start)) {
                        *refused = refused.saturating_add(1);
                        continue;
                    }
                }
                if every {
                    scratch.hits.push((u.sig, s, start));
                    if live.triggered {
                        continue;
                    }
                }
                live.triggered = true;
                scratch.trigger[i] = start;
                if POOLED {
                    scratch.trigger_span[i] = s;
                }
            } else if POOLED {
                let bit = 1_u64 << u.slot;
                if scratch.all[i] & bit != 0 {
                    continue;
                }
                scratch.all[i] |= bit;
            }
            live.met += 1;
            if live.met == u.need {
                scratch.ready.push(u.sig);
            }
        }
    }

    /// Keep `m` in `best` when it beats it: Specific over Generic, then the
    /// higher priority. A later index never wins a tie.
    fn keep_best(&self, best: &mut Option<SignatureMatch>, m: SignatureMatch) {
        let key = |m: SignatureMatch| {
            (
                self.metas[m.index].specificity,
                self.metas[m.index].priority,
            )
        };
        if best.is_none_or(|b| key(m) > key(b)) {
            *best = Some(m);
        }
    }

    /// The winning signature on `span`: Specific beats Generic, then the higher
    /// priority, then the earlier index.
    #[must_use]
    pub fn best(&self, span: &[u8], scratch: &mut SignatureScratch) -> Option<SignatureMatch> {
        let mut best: Option<SignatureMatch> = None;
        self.for_each_match(span, scratch, |m| self.keep_best(&mut best, m));
        best
    }

    /// The winning signature over `spans` taken together, as
    /// [`Self::for_each_match_spans`] fires them and [`Self::best`] ranks them.
    #[must_use]
    pub fn best_spans(
        &self,
        spans: &[&[u8]],
        scratch: &mut SignatureScratch,
    ) -> Option<SignatureMatch> {
        let mut best: Option<SignatureMatch> = None;
        self.for_each_match_spans(spans, scratch, |m| self.keep_best(&mut best, m));
        best
    }
}

/// Sort recorded hits by signature, span and offset, one a position.
fn prepare_hits(hits: &mut Vec<(u32, usize, usize)>) {
    hits.sort_unstable();
    hits.dedup();
}

/// Call `f` on each of `sig`'s hits, reading `hits` from `next`, where the
/// hits of the signatures before it in input order end.
fn report_hits(
    hits: &[(u32, usize, usize)],
    next: &mut usize,
    sig: u32,
    f: &mut impl FnMut(SignatureMatch),
) {
    *next += hits[*next..].partition_point(|h| h.0 < sig);
    for &(_, span, at) in hits[*next..].iter().take_while(|h| h.0 == sig) {
        *next += 1;
        f(SignatureMatch {
            index: sig as usize,
            at,
            span,
        });
    }
}

#[cfg(test)]
mod tests;
