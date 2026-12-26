// Project:   grippo
// File:      crates/grippo/src/sub/strmatch/strmatch/drop_in/mod.rs
// Purpose:   The regex crate's API on strmatch's plans
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The [`regex`](https://docs.rs/regex) crate's API, on grippo's engines.
//!
//! ```
//! // use regex::Regex;
//! use grippo::regex::Regex;
//!
//! let re = Regex::new(r"'(?<title>[^']+)'\s+\((?<year>\d{4})\)")?;
//! let caps = re.captures("Not my favourite: 'Citizen Kane' (1941).").unwrap();
//! assert_eq!(&caps["title"], "Citizen Kane");
//! # Ok::<(), grippo::regex::Error>(())
//! ```
//!
//! [`Regex::new`] picks one plan for the pattern. A literal, a set of literals
//! or a chain of literals and class runs needs no regex engine. Every other pattern,
//! and every [`RegexSet`], runs on `regex-automata`'s meta engine, built and
//! called as the regex crate does on its default features. The parser is the
//! same too, so a pattern the regex crate rejects is rejected here with the
//! same [`Error`]. [`Regex::tier`] says which plan a pattern got.
//!
//! [`bytes`] is the same API for `&[u8]`. The two share the types that hold no
//! text, such as [`CaptureLocations`] and [`SetMatches`].
//!
//! The nightly `Pattern` trait isn't here.
//!
//! The types, their methods and the error text follow regex 1.13.2, which is
//! licensed MIT or Apache-2.0.

use std::fmt;

use regex_automata::meta;

use super::{BuildError, classify, plan};

/// The names of the regex crate's module for one kind of haystack.
macro_rules! names {
    ($hay:ty) => {
        /// Builds a [`Regex`] with settings [`Regex::new`] leaves at their defaults.
        pub type RegexBuilder = generic::Builder<Regex>;

        /// Builds a [`RegexSet`] with settings [`RegexSet::new`] leaves at their
        /// defaults.
        pub type RegexSetBuilder = generic::Builder<RegexSet>;

        #[doc = concat!("A compiled pattern that searches `", stringify!($hay), "`.")]
        pub type Regex = generic::Regex<$hay>;

        #[doc = concat!("Many patterns compiled into one search of `", stringify!($hay), "`.")]
        pub type RegexSet = generic::RegexSet<$hay>;

        /// One match: its offsets in the haystack, and the text there.
        pub type Match<'h> = generic::Match<&'h $hay>;

        /// The groups of one match.
        pub type Captures<'h> = generic::Captures<&'h $hay>;

        /// The groups [`Captures::iter`] gives.
        pub type SubCaptureMatches<'c, 'h> = generic::SubCaptureMatches<'c, &'h $hay>;

        /// The matches [`Regex::find_iter`] finds.
        pub type Matches<'r, 'h> = generic::Matches<'r, 'h, $hay>;

        /// The groups of the matches [`Regex::captures_iter`] finds.
        pub type CaptureMatches<'r, 'h> = generic::CaptureMatches<'r, 'h, $hay>;

        /// The text between matches, which [`Regex::split`] gives.
        pub type Split<'r, 'h> = generic::Split<'r, 'h, $hay>;

        /// The text between matches up to a limit, which [`Regex::splitn`] gives.
        pub type SplitN<'r, 'h> = generic::SplitN<'r, 'h, $hay>;
    };
}

mod builder;
pub mod bytes;
pub mod generic;
mod haystack;
mod iter;
mod matches;
mod regex;
mod replace;
mod set;

#[doc(inline)]
pub use crate::__regex as regex;
#[doc(hidden)]
pub use matches::Locations;
pub use matches::{CaptureLocations, CaptureNames};
pub use replace::string::{NoExpand, Replacer, ReplacerRef};
pub use set::{SetMatches, SetMatchesIntoIter, SetMatchesIter};

/// A [`Regex`] compiled at its first use and kept, as `&'static Regex`.
///
/// ```
/// use grippo::regex::regex;
///
/// assert!(regex!("[a-z]").is_match("a"));
/// ```
///
/// A pattern that isn't valid panics there.
#[macro_export]
#[doc(hidden)]
macro_rules! __regex {
    ($re:literal) => {{
        static REGEX: ::std::sync::LazyLock<$crate::regex::Regex> =
            ::std::sync::LazyLock::new(|| {
                $crate::regex::Regex::new($re).expect("invalid regex pattern")
            });
        let re: &$crate::regex::Regex = &REGEX;
        re
    }};
}

names!(str);

/// Why a pattern didn't compile.
#[non_exhaustive]
#[derive(Clone, PartialEq)]
pub enum Error {
    /// The pattern isn't a valid regex. Holds the parser's message.
    Syntax(String),
    /// The compiled pattern is over the size limit held here, in bytes, which
    /// the builder's `size_limit` sets.
    CompiledTooBig(usize),
}

impl Error {
    fn from_build(err: &BuildError) -> Self {
        match err {
            BuildError::Compile { source, .. } => source
                .downcast_ref()
                .map_or_else(|| Self::Syntax(err.to_string()), Self::from_engine),
            _ => Self::Syntax(err.to_string()),
        }
    }

    fn from_engine(err: &meta::BuildError) -> Self {
        if let Some(limit) = err.size_limit() {
            return Self::CompiledTooBig(limit);
        }
        let syntax = err.syntax_error().map(ToString::to_string);
        Self::Syntax(syntax.unwrap_or_else(|| err.to_string()))
    }
}

impl std::error::Error for Error {
    #[allow(deprecated, reason = "callers of the regex crate may still read it")]
    fn description(&self) -> &str {
        match self {
            Self::Syntax(err) => err,
            Self::CompiledTooBig(_) => "compiled program too big",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(err) => err.fmt(f),
            Self::CompiledTooBig(limit) => {
                write!(f, "Compiled regex exceeds size limit of {limit} bytes.")
            }
        }
    }
}

impl fmt::Debug for Error {
    /// A syntax message spans lines, so it prints between rules as written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(err) => {
                let rule = "~".repeat(79);
                write!(f, "Syntax(\n{rule}\n{err}\n{rule}\n)")
            }
            Self::CompiledTooBig(limit) => f.debug_tuple("CompiledTooBig").field(limit).finish(),
        }
    }
}

/// `pattern` with every character that means something in a regex escaped, so
/// it matches itself.
#[must_use]
pub fn escape(pattern: &str) -> String {
    regex_syntax::escape(pattern)
}
