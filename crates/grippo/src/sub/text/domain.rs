// Project:   grippo
// File:      crates/grippo/src/sub/text/domain.rs
// Purpose:   A host name split at its public suffix, as borrowed spans
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A host name split at its public suffix from the list psl compiles in:
//! the suffix, the registrable domain one label above it, and the
//! subdomain below that, each a span of the name as written.

/// Whether letters are folded to lower case before the lookup. The list is
/// lower case, so `AsGiven` reads `WWW.EXAMPLE.CO.UK`'s suffix as an unlisted
/// `UK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Case {
    /// ASCII letters folded before the lookup. The spans keep the case written.
    Fold,
    /// The bytes looked up as written.
    AsGiven,
}

/// Which part of the list a suffix comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuffixKind {
    /// The ICANN section: `com`, `co.uk`, `in-addr.arpa`.
    Icann,
    /// The private section: `amazonaws.com`, `akamaized.net`.
    Private,
    /// Not on the list: the last label stands as the suffix.
    Unlisted,
}

/// A host name split at its public suffix. Each span borrows the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DomainSplit<'a> {
    /// The public suffix: `co.uk` in `a.example.co.uk`.
    pub suffix: &'a str,
    /// The suffix and one label: `example.co.uk`. `None` when the name is
    /// the suffix alone.
    pub registrable: Option<&'a str>,
    /// What's left of the registrable domain, without its dot: `a`.
    pub subdomain: Option<&'a str>,
    /// Which part of the list the suffix comes from.
    pub kind: SuffixKind,
}

impl DomainSplit<'_> {
    /// Whether the suffix is on the list.
    #[must_use]
    pub const fn known(&self) -> bool {
        !matches!(self.kind, SuffixKind::Unlisted)
    }
}

/// The longest name a lookup folds, 253 bytes and a trailing dot.
const MAX_NAME: usize = 254;

/// `name` split at its public suffix, or `None` for an empty name, a name
/// longer than 253 bytes, or one that starts with a dot.
///
/// One trailing dot is dropped first and is left out of every span, so `.`
/// alone is an empty name.
#[must_use]
pub fn split(name: &str, case: Case) -> Option<DomainSplit<'_>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() >= MAX_NAME || name.starts_with('.') {
        return None;
    }
    lookup(name, case, NameIsSuffix::SuffixOnly)
}

/// What [`split_with`] gives a name that is itself a public suffix, such as
/// `co.uk`, or a single label such as `localhost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameIsSuffix {
    /// The suffix alone, with no registrable domain, as [`split`] gives.
    SuffixOnly,
    /// The name as both the suffix and the registrable domain.
    Whole,
    /// No split.
    Error,
}

/// What [`split_with`] does with one trailing dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrailingDot {
    /// Dropped before the lookup and left out of every span, as [`split`]
    /// drops it.
    Strip,
    /// Looked up with the name and kept on the suffix and the registrable
    /// domain, never on the subdomain: `ntp.ubuntu.com.` gives `com.`,
    /// `ubuntu.com.` and `ntp`.
    Keep,
    /// No split.
    Error,
}

/// How [`split_with`] reads a name. [`DomainRules::DEFAULT`] reads as
/// [`split`] with [`Case::Fold`] does. The tested pairs are `DEFAULT` and
/// `DEFAULT` with [`NameIsSuffix::Whole`] and [`TrailingDot::Keep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DomainRules {
    /// What a name that is itself a suffix gives.
    pub name_is_suffix: NameIsSuffix,
    /// What one trailing dot does.
    pub trailing_dot: TrailingDot,
}

impl DomainRules {
    /// [`split`]'s reading.
    pub const DEFAULT: Self = Self {
        name_is_suffix: NameIsSuffix::SuffixOnly,
        trailing_dot: TrailingDot::Strip,
    };

    /// These rules with `rule` for a name that is itself a suffix.
    #[must_use]
    pub const fn with_name_is_suffix(self, rule: NameIsSuffix) -> Self {
        Self {
            name_is_suffix: rule,
            ..self
        }
    }

    /// These rules with `rule` for a trailing dot.
    #[must_use]
    pub const fn with_trailing_dot(self, rule: TrailingDot) -> Self {
        Self {
            trailing_dot: rule,
            ..self
        }
    }
}

/// `name` split at its public suffix under `rules`, ASCII letters folded for
/// the lookup, or `None` for an empty name, a name longer than 253 bytes and
/// a dot, one that starts with a dot, or one `rules` refuses.
#[must_use]
pub fn split_with(name: &str, rules: DomainRules) -> Option<DomainSplit<'_>> {
    let bare = name.strip_suffix('.');
    let name = match (rules.trailing_dot, bare) {
        (TrailingDot::Error, Some(_)) => return None,
        (TrailingDot::Strip, Some(bare)) => bare,
        _ => name,
    };
    let bare = bare.unwrap_or(name);
    if bare.is_empty() || bare.len() >= MAX_NAME || name.starts_with('.') {
        return None;
    }
    lookup(name, Case::Fold, rules.name_is_suffix)
}

/// `name` split at its public suffix. The caller has checked its length.
fn lookup(name: &str, case: Case, name_is_suffix: NameIsSuffix) -> Option<DomainSplit<'_>> {
    let mut folded = [0_u8; MAX_NAME];
    let bytes = match case {
        Case::AsGiven => name.as_bytes(),
        Case::Fold => {
            let out = folded.get_mut(..name.len())?;
            out.copy_from_slice(name.as_bytes());
            out.make_ascii_lowercase();
            out
        }
    };
    let suffix = psl::suffix(bytes)?;
    let kind = match suffix.typ() {
        Some(psl::Type::Icann) => SuffixKind::Icann,
        Some(psl::Type::Private) => SuffixKind::Private,
        None => SuffixKind::Unlisted,
    };
    let tail = |len: usize| name.get(name.len().checked_sub(len)?..);
    let suffix_span = tail(suffix.as_bytes().len())?;
    let registrable = match (psl::domain(bytes), name_is_suffix) {
        (Some(domain), _) => tail(domain.as_bytes().len()),
        (None, NameIsSuffix::SuffixOnly) => None,
        (None, NameIsSuffix::Whole) => Some(name),
        (None, NameIsSuffix::Error) => return None,
    };
    let subdomain = registrable.and_then(|r| {
        let rest = name.len().checked_sub(r.len() + 1)?;
        name.get(..rest).filter(|s| !s.is_empty())
    });
    Some(DomainSplit {
        suffix: suffix_span,
        registrable,
        subdomain,
        kind,
    })
}

#[cfg(test)]
mod tests;
