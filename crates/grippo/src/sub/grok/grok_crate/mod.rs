// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok_crate/mod.rs
// Purpose:   The grok crate's API on grippo's grok
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The [`grok`](https://docs.rs/grok) crate's API, on grippo's engines.
//!
//! ```
//! // use grok::Grok;
//! use grippo::grok_crate::Grok;
//!
//! let mut grok = Grok::default();
//! grok.add_pattern("USERNAME", r"[a-zA-Z0-9._-]+");
//! let pattern = grok.compile("%{USERNAME}", false)?;
//! let matches = pattern.match_against("root").unwrap();
//! assert_eq!(matches.get("USERNAME"), Some("root"));
//! # Ok::<(), grippo::grok_crate::Error>(())
//! ```
//!
//! The types, the default patterns and the error text follow grok 2.4.1 on its default engine,
//! Oniguruma. See [moving from the grok crate][page] for the limits.
//!
//! [page]: https://github.com/hyperi-io/grippo-rs/blob/main/docs/grok-crate.md

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::LazyLock;

use super::grok::{
    self as native, Classes, Exact, Possessive, Reads, Render, Span, exactly, expand_as,
};
use crate::sub::core::{Dialect, Tier};
use crate::sub::grok::parse::{FieldSink, FieldValue, ParseError, Parsed, Parser, SinkMark};

mod expand;
pub mod patterns;
mod split;
#[cfg(test)]
mod tests;

use expand::Expansion;

/// The default patterns, by name.
pub fn patterns<'a>() -> &'a [(&'a str, &'a str)] {
    static SORTED: LazyLock<Vec<(&str, &str)>> = LazyLock::new(|| {
        let mut all = patterns::ALL.to_vec();
        all.sort_unstable();
        all
    });
    &SORTED
}

/// The definitions a pattern is compiled against.
#[derive(Clone)]
pub struct Grok {
    patterns: BTreeMap<Cow<'static, str>, Cow<'static, str>>,
}

impl fmt::Debug for Grok {
    /// The grok crate's text, which names its engine.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grok")
            .field("engine", &format_args!("Onig"))
            .field("patterns", &self.patterns)
            .finish()
    }
}

impl Grok {
    /// No definitions.
    pub const fn empty() -> Self {
        Self {
            patterns: BTreeMap::new(),
        }
    }

    /// The default patterns.
    pub fn with_default_patterns() -> Self {
        let owned = |&(name, text)| (Cow::Borrowed(name), Cow::Borrowed(text));
        Self {
            patterns: patterns().iter().map(owned).collect(),
        }
    }

    /// Define `name`, in place of any definition it has.
    pub fn add_pattern<S: Into<String>>(&mut self, name: S, pattern: S) {
        self.patterns
            .insert(Cow::Owned(name.into()), Cow::Owned(pattern.into()));
    }

    /// Compile `pattern`, with `with_alias_only` leaving out each `%{NAME}` that has no alias.
    ///
    /// # Errors
    ///
    /// [`Error`] for an empty pattern, a name with no definition, a broken `%{...}`, definitions
    /// nested past about 60, or a regex that doesn't compile or that grippo can't show to read as
    /// Oniguruma reads it.
    pub fn compile(&self, pattern: &str, with_alias_only: bool) -> Result<Pattern, Error> {
        Pattern::new(self.expand(pattern, with_alias_only)?)
    }
}

impl Default for Grok {
    /// The default patterns.
    fn default() -> Self {
        Self::with_default_patterns()
    }
}

impl<S: Into<String>> FromIterator<(S, S)> for Grok {
    fn from_iter<I: IntoIterator<Item = (S, S)>>(iter: I) -> Self {
        let mut grok = Self::empty();
        for (name, pattern) in iter {
            grok.add_pattern(name, pattern);
        }
        grok
    }
}

impl<S: Into<String>, const N: usize> From<[(S, S); N]> for Grok {
    fn from(patterns: [(S, S); N]) -> Self {
        Self::from_iter(patterns)
    }
}

/// A compiled pattern.
#[derive(Debug)]
pub struct Pattern {
    /// A panic in a match leaves it as it was, and with the `metrics` feature its counters
    /// can't say so.
    grok: AssertUnwindSafe<native::Grok>,
    /// Each name a match can have a value for, in order.
    names: Box<[String]>,
    /// Per capture of the regex, the place in `names` it fills, or `None` for one another
    /// capture of the same name hides.
    places: Box<[Option<usize>]>,
    extracts: HashMap<String, String>,
}

impl Pattern {
    fn new(expansion: Expansion) -> Result<Self, Error> {
        let library = native::Library::default();
        let mut reads = Reads {
            atomic: true,
            classes: Classes::Unicode,
            exact: Exact::Yes,
        };
        let (text, dialect) = (&*expansion.text, Dialect::Oniguruma);
        let (part, kept, render) = (Span::Part, Possessive::Kept, Render::Lookarounds);
        let whole = expand_as(text, &library, dialect, part, kept, reads, render)
            .map_err(|why| expansion.failed(&why))?;
        reads.exact = exactly(&whole.regex).map_err(|why| expansion.failed(&*why))?;
        let grok = native::Grok::builder("grok_crate")
            .may_backtrack(text)
            .library(library)
            .dialect(dialect)
            .wide_ipv6_zone(true)
            .exact(reads)
            .build()
            .map_err(|why| expansion.failed(&why))?;
        // Of the groups with one name the first has the value, and of names with one key the
        // last.
        let mut first: HashMap<&str, usize> = HashMap::new();
        for (n, group) in whole.captures.iter().enumerate() {
            first.entry(&group.field).or_insert(n);
        }
        let mut last: BTreeMap<&str, usize> = BTreeMap::new();
        for (group, n) in first {
            let key = expansion.keys.get(group).map_or(group, String::as_str);
            let held = last.entry(key).or_insert(n);
            *held = n.max(*held);
        }
        let mut places = vec![None; whole.captures.len()].into_boxed_slice();
        for (place, n) in last.values().enumerate() {
            places[*n] = Some(place);
        }
        Ok(Self {
            names: last.into_keys().map(str::to_owned).collect(),
            grok: AssertUnwindSafe(grok),
            places,
            extracts: expansion.extracts,
        })
    }

    /// The engine the pattern runs on. The grok crate has no such method.
    pub fn tier(&self) -> Tier {
        self.grok.tier()
    }

    /// The first match in `text`.
    pub fn match_against<'a>(&'a self, text: &'a str) -> Option<Matches<'a>> {
        // A search past its limit is no match here and in the grok crate.
        self.try_match_against(text).unwrap_or(None)
    }

    /// [`Pattern::match_against`], with an error for a search past its limit.
    #[doc(hidden)]
    pub fn try_match_against<'a>(
        &'a self,
        text: &'a str,
    ) -> Result<Option<Matches<'a>>, ParseError> {
        let mut found = Found {
            text,
            places: &self.places,
            names: self.names.len(),
            values: Vec::new(),
        };
        let parsed = self.grok.parse(text.as_bytes(), &mut found)?;
        Ok(matches!(parsed, Parsed::Done).then_some(Matches {
            values: found.values,
            pattern: self,
        }))
    }

    /// The names a match can have a value for, in order.
    pub fn capture_names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }

    /// The `extract` part of the `%{...}` that captures `name`.
    pub fn get_extract(&self, name: &str) -> Option<&str> {
        self.extracts.get(name).map(String::as_str)
    }
}

/// Files each capture's text at its name's place. A field's name is its capture's number.
struct Found<'a> {
    text: &'a str,
    places: &'a [Option<usize>],
    /// How many names the pattern has.
    names: usize,
    /// Empty until a field comes, so a miss allocates nothing.
    values: Vec<Option<&'a str>>,
}

impl<'a> FieldSink<'a> for Found<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        let capture = name
            .bytes()
            .fold(0, |n, digit| n * 10 + usize::from(digit - b'0'));
        if let Some(Some(place)) = self.places.get(capture) {
            if self.values.is_empty() {
                self.values.resize(self.names, None);
            }
            let start = value.bytes.as_ptr().addr() - self.text.as_ptr().addr();
            self.values[*place] = self.text.get(start..start + value.bytes.len());
        }
    }

    fn push_prefix(&mut self, _prefix: &str) {}

    fn pop_prefix(&mut self) {}

    fn mark(&self) -> SinkMark {
        SinkMark(0)
    }

    fn rollback(&mut self, _mark: SinkMark) {}
}

/// The values of one match.
pub struct Matches<'a> {
    /// By place in the pattern's names, or empty where no name has a value.
    values: Vec<Option<&'a str>>,
    pattern: &'a Pattern,
}

impl<'a> Matches<'a> {
    /// The value of `name`, `None` where nothing captures it or it took no part.
    pub fn get(&self, name: &str) -> Option<&str> {
        let names = &self.pattern.names;
        let place = names.binary_search_by(|held| held.as_str().cmp(name));
        *self.values.get(place.ok()?)?
    }

    /// Each name with its value, by name, without those that took no part.
    pub fn iter(&'a self) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.into_iter()
    }

    /// [`Matches::iter`] collected.
    pub fn collect<O: FromIterator<(&'a str, &'a str)>>(&'a self) -> O {
        self.iter().collect()
    }

    /// The pattern that matched.
    pub const fn pattern(&self) -> &Pattern {
        self.pattern
    }
}

impl fmt::Debug for Matches<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self).finish()
    }
}

impl<'a> IntoIterator for &'a Matches<'a> {
    type Item = (&'a str, &'a str);
    type IntoIter = MatchesIter<'a>;

    fn into_iter(self) -> MatchesIter<'a> {
        MatchesIter {
            inner: self.pattern.names.iter().zip(self.values.iter()),
        }
    }
}

/// The names and values of a [`Matches`], by name.
pub struct MatchesIter<'a> {
    inner: std::iter::Zip<std::slice::Iter<'a, String>, std::slice::Iter<'a, Option<&'a str>>>,
}

impl<'a> Iterator for MatchesIter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .find_map(|(name, value)| Some((name.as_str(), (*value)?)))
    }
}

/// Why a pattern didn't compile.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Definitions nested too deep, as one that refers to itself is.
    RecursionTooDeep,
    /// A pattern that expands to nothing.
    CompiledPatternIsEmpty(String),
    /// A name with no definition.
    DefinitionNotFound(String),
    /// A regex the engine refuses.
    RegexCompilationFailed(String),
    /// A broken `%{...}`, or an alias that clashes with a numbered one.
    GenericCompilationFailure(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecursionTooDeep => {
                write!(f, "Recursion while compiling reached the limit of 1024")
            }
            Self::CompiledPatternIsEmpty(p) => write!(
                f,
                "The given pattern \"{p}\" ended up compiling into an empty regex"
            ),
            Self::DefinitionNotFound(d) => write!(
                f,
                "The given pattern definition name \"{d}\" could not be found in the definition map"
            ),
            Self::RegexCompilationFailed(r) => write!(
                f,
                "The given regex \"{r}\" failed compilation in the underlying engine"
            ),
            Self::GenericCompilationFailure(d) => write!(
                f,
                "Something unexpected happened during the compilation phase: \"{d}\""
            ),
        }
    }
}

impl std::error::Error for Error {
    fn description(&self) -> &str {
        match self {
            Self::RecursionTooDeep => "compilation recursion reached the limit",
            Self::CompiledPatternIsEmpty(_) => "compiled pattern is empty",
            Self::DefinitionNotFound(_) => "pattern definition not found while compiling",
            Self::RegexCompilationFailed(_) => "regex compilation in the engine failed",
            Self::GenericCompilationFailure(_) => "something happened during the compilation phase",
        }
    }
}
