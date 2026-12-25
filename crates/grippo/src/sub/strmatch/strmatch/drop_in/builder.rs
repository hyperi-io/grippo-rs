// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/builder.rs
// Purpose:   The settings a drop-in Regex or RegexSet is compiled with
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::marker::PhantomData;
use std::sync::Arc;

use regex_automata::nfa::thompson::WhichCaptures;
use regex_automata::util::syntax;
use regex_automata::{MatchKind, meta};
use regex_syntax::hir::Look;

use super::generic::{Regex, RegexSet};
use super::haystack::{Buildable, Haystack};
use super::regex::{Planned, Search, Shared};
use super::{Error, classify, plan::Plan};

/// The regex crate's default size limit.
const SIZE_LIMIT: usize = 10 * (1 << 20);

/// The longest pattern a plan with no regex engine takes. Every such pattern
/// compiles well inside [`SIZE_LIMIT`], so none is accepted here and refused
/// there.
const PLAN_PATTERN_CAP: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub struct Settings {
    syntax: syntax::Config,
    engine: meta::Config,
    /// The size limit is under [`SIZE_LIMIT`], which only the engine's own build
    /// can check a pattern against.
    limited: bool,
}

impl Settings {
    pub fn new<H: Haystack + ?Sized>() -> Self {
        Self {
            syntax: syntax::Config::new().utf8(H::UTF8),
            // The regex crate's limits, and no full DFA: its default features leave that out.
            engine: meta::Config::new()
                .utf8_empty(H::UTF8)
                .nfa_size_limit(Some(SIZE_LIMIT))
                .hybrid_cache_capacity(2 * (1 << 20))
                .dfa(false),
            limited: false,
        }
    }

    /// `pattern` on the regex engine, whatever plan it could have.
    pub fn engine(&self, pattern: &str) -> Result<meta::Regex, Error> {
        meta::Regex::builder()
            .configure(self.engine.clone())
            .syntax(self.syntax)
            .build(pattern)
            .map_err(|e| Error::from_engine(&e))
    }

    pub fn one<H: Haystack + ?Sized>(&self, pattern: &str) -> Result<Regex<H>, Error> {
        let search = if self.limited || pattern.len() > PLAN_PATTERN_CAP {
            Search::Engine(self.engine(pattern)?)
        } else {
            self.search(pattern)?
        };
        Ok(Regex {
            search,
            pattern: Arc::from(pattern),
            haystack: PhantomData,
        })
    }

    /// The cheapest search that gives the regex crate's answers for `pattern`.
    fn search(&self, pattern: &str) -> Result<Search, Error> {
        let hir =
            syntax::parse_with(pattern, &self.syntax).map_err(|e| Error::Syntax(e.to_string()))?;
        let mut classified = classify::classify_hir(pattern, &hir, &self.engine)
            .map_err(|e| Error::from_build(&e))?;
        classified.plan = match classified.plan {
            Plan::Meta(regex) => return Ok(Search::Engine(regex.meta().clone())),
            plan => plan,
        };
        let props = hir.properties();
        let whole = props.look_set_prefix().contains(Look::Start)
            && props.look_set_suffix().contains(Look::End);
        let groups = classified.groups.anchored.take();
        let shared = Arc::new(Shared {
            plan: classified.plan,
            info: classified.groups.info,
            tier: classified.descriptor.tier,
            static_len: props
                .static_explicit_captures_len()
                .map(|len| len.saturating_add(1)),
            shortest: props.minimum_len().unwrap_or(0),
            longest: props.maximum_len().filter(|_| whole).unwrap_or(usize::MAX),
            settings: self.clone(),
            first: None,
        });
        Ok(Search::Plan(Planned {
            shared,
            groups: groups.map(|regex| regex.meta().clone()),
            engine: Box::default(),
        }))
    }

    pub fn many<H: Haystack + ?Sized>(&self, patterns: &[String]) -> Result<RegexSet<H>, Error> {
        // The one-pass engine panics on a set with an empty match, as `^a` and
        // `^\b` have on `\u{e9}`, where the lazy DFA has given up.
        let engine = self
            .engine
            .clone()
            .onepass(false)
            .match_kind(MatchKind::All)
            .which_captures(WhichCaptures::None);
        let engine = meta::Regex::builder()
            .configure(engine)
            .syntax(self.syntax)
            .build_many(patterns)
            .map_err(|e| Error::from_engine(&e))?;
        Ok(RegexSet {
            engine,
            patterns: Arc::from(patterns),
            haystack: PhantomData,
        })
    }
}

/// Builds an `R`, a [`Regex`] or a [`RegexSet`], with settings its `new`
/// leaves at their defaults.
#[derive(Clone, Debug)]
pub struct Builder<R: Buildable> {
    patterns: Vec<String>,
    settings: Settings,
    built: PhantomData<fn() -> R>,
}

impl<H: Haystack + ?Sized> Builder<Regex<H>> {
    /// A builder for `pattern` with the default settings.
    #[must_use]
    pub fn new(pattern: &str) -> Self {
        Self {
            patterns: vec![pattern.to_owned()],
            settings: Settings::new::<H>(),
            built: PhantomData,
        }
    }

    /// Compiles the pattern with these settings.
    ///
    /// # Errors
    ///
    /// [`Error::Syntax`] when the pattern isn't a valid regex, and
    /// [`Error::CompiledTooBig`] when it compiles past the size limit.
    pub fn build(&self) -> Result<Regex<H>, Error> {
        self.settings.one(&self.patterns[0])
    }
}

impl<H: Haystack + ?Sized> Builder<RegexSet<H>> {
    /// A builder for `patterns` with the default settings.
    #[must_use]
    pub fn new<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let patterns = patterns.into_iter().map(|p| p.as_ref().to_owned());
        Self {
            patterns: patterns.collect(),
            settings: Settings::new::<H>(),
            built: PhantomData,
        }
    }

    /// Compiles the patterns with these settings.
    ///
    /// # Errors
    ///
    /// [`Error::Syntax`] when a pattern isn't a valid regex, and
    /// [`Error::CompiledTooBig`] when they compile past the size limit.
    pub fn build(&self) -> Result<RegexSet<H>, Error> {
        self.settings.many(&self.patterns)
    }
}

impl<R: Buildable> Builder<R> {
    fn syntax(&mut self, set: impl FnOnce(syntax::Config) -> syntax::Config) -> &mut Self {
        self.settings.syntax = set(self.settings.syntax);
        self
    }

    fn engine(&mut self, set: impl FnOnce(meta::Config) -> meta::Config) -> &mut Self {
        self.settings.engine = set(self.settings.engine.clone());
        self
    }

    /// Match Unicode characters and classes, on by default. Off, `\w`, `\d`,
    /// `\s`, `\b` and case folding are ASCII, and `.` is any byte but a line
    /// end. A pattern that could then match part of a character compiles for bytes alone.
    pub fn unicode(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.unicode(yes))
    }

    /// Match without case, as the flag `i` does. Off by default.
    pub fn case_insensitive(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.case_insensitive(yes))
    }

    /// `^` and `$` hold at each line's start and end too, as the flag `m`
    /// makes them. Off by default.
    pub fn multi_line(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.multi_line(yes))
    }

    /// `.` matches a line terminator too, as the flag `s` makes it. Off by
    /// default.
    pub fn dot_matches_new_line(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.dot_matches_new_line(yes))
    }

    /// `\r` and `\n` are both line terminators, and `\r\n` is one, as the
    /// flag `R` makes them. Off by default.
    pub fn crlf(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.crlf(yes))
    }

    /// The byte `.` leaves out and multi-line `^` and `$` hold beside, `\n`
    /// by default. For `&str` a byte past ASCII fails the build where the
    /// pattern could then match part of a character. [`Self::crlf`] overrides
    /// it.
    pub fn line_terminator(&mut self, byte: u8) -> &mut Self {
        self.syntax(|c| c.line_terminator(byte))
            .engine(|c| c.line_terminator(byte))
    }

    /// `a+` takes as few as it can and `a+?` as many, as the flag `U` makes
    /// them. Off by default.
    pub fn swap_greed(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.swap_greed(yes))
    }

    /// Whitespace in the pattern is ignored and `#` starts a comment, as the
    /// flag `x` makes them. Off by default.
    pub fn ignore_whitespace(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.ignore_whitespace(yes))
    }

    /// Read `\141` as the character with that octal number. Off by default,
    /// when it is an error that names backreferences.
    pub fn octal(&mut self, yes: bool) -> &mut Self {
        self.syntax(|c| c.octal(yes))
    }

    /// The most bytes the compiled pattern may take, about 10 MB by default.
    /// Past it the build is [`Error::CompiledTooBig`]. A limit under the
    /// default leaves the pattern to the regex engine, whose size it is on.
    pub fn size_limit(&mut self, bytes: usize) -> &mut Self {
        self.settings.limited = bytes < SIZE_LIMIT;
        self.engine(|c| c.nfa_size_limit(Some(bytes)))
    }

    /// The bytes the lazy DFA's cache may take in one search, 2 MiB by
    /// default. A search that fills it too often moves to a slower engine.
    pub fn dfa_size_limit(&mut self, bytes: usize) -> &mut Self {
        self.engine(|c| c.hybrid_cache_capacity(bytes))
    }

    /// How deep the pattern's groups and repeats may nest, 250 by default.
    pub fn nest_limit(&mut self, limit: u32) -> &mut Self {
        self.syntax(|c| c.nest_limit(limit))
    }
}
