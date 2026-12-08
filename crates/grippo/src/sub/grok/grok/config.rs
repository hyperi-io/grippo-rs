// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/config.rs
// Purpose:   A grok parser's settings as config
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Dialect, Grok, GrokBuildError, Library, Span};

/// A grok parser's settings, as a chain's `settings` holds them:
///
/// ```yaml
/// grok:web:
///   patterns: ['%{IPORHOST:client} %{WORD:verb} %{MYPATH:path}']
///   library: { MYPATH: '/[^ ]*' }
///   span: whole
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct GrokConfig {
    /// The patterns, tried as one list. At least one.
    pub patterns: Vec<String>,
    /// Definitions for these patterns alone, found before the stock library.
    pub library: BTreeMap<String, String>,
    /// The regex language the patterns are written in. Default `rust`.
    pub dialect: Dialect,
    /// Fail the build when a pattern can't run on native steps.
    pub strict: bool,
    /// Read IPv6 addresses whole, as [`super::GrokBuilder::validate`] does.
    pub validate: bool,
    /// How much of a line a pattern has to match: `part`, the default, or
    /// `whole`.
    pub span: Span,
    /// Write no field for a capture that matched nothing.
    pub drop_empty: bool,
}

impl GrokConfig {
    /// Settings for `patterns`, every other key on its default.
    #[must_use]
    pub fn new(patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            patterns: patterns.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Define `name` for these patterns alone.
    #[must_use]
    pub fn with_definition(
        mut self,
        name: impl Into<String>,
        definition: impl Into<String>,
    ) -> Self {
        self.library.insert(name.into(), definition.into());
        self
    }

    /// Read the patterns in `dialect`.
    #[must_use]
    pub const fn with_dialect(mut self, dialect: Dialect) -> Self {
        self.dialect = dialect;
        self
    }

    /// Set `strict`.
    #[must_use]
    pub const fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Set `validate`.
    #[must_use]
    pub const fn with_validate(mut self, validate: bool) -> Self {
        self.validate = validate;
        self
    }

    /// Set `span`.
    #[must_use]
    pub const fn with_span(mut self, span: Span) -> Self {
        self.span = span;
        self
    }

    /// Set `drop_empty`.
    #[must_use]
    pub const fn with_drop_empty(mut self, drop: bool) -> Self {
        self.drop_empty = drop;
        self
    }
}

impl Grok {
    /// The parser `config` describes, named `name`, such as `grok:web`.
    ///
    /// # Errors
    ///
    /// [`GrokBuildError`] as [`super::GrokBuilder::build`] gives it.
    pub fn from_config(
        name: impl Into<String>,
        config: &GrokConfig,
    ) -> Result<Self, GrokBuildError> {
        let mut aliases = Library::empty();
        for (name, definition) in &config.library {
            aliases.add(name, definition);
        }
        config
            .patterns
            .iter()
            .fold(Self::builder(name), super::GrokBuilder::pattern)
            .aliases(aliases)
            .dialect(config.dialect)
            .strict(config.strict)
            .validate(config.validate)
            .span(config.span)
            .drop_empty(config.drop_empty)
            .build()
    }
}
