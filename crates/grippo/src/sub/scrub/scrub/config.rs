// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/config.rs
// Purpose:   The gitleaks rule config, read as plain serde types
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The parts of a gitleaks config the scrubber runs. Path and commit
//! conditions are read so a rule gated on them can be left out, since log text
//! has no path.

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use super::ScrubError;

/// A whole config. A key it doesn't know fails the read, so a misspelt
/// `condition` can't quietly widen an allowlist. gitleaks' `title`,
/// `minVersion`, `description` and `tags` read and do nothing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct RuleConfig {
    /// The global allowlist.
    pub allowlist: Option<AllowlistConfig>,
    /// The rules, in file order.
    pub rules: Vec<RuleSpec>,
    /// grippo's `[pii]` table, which gitleaks doesn't read.
    #[serde(skip_serializing_if = "PiiConfig::is_empty")]
    pub pii: PiiConfig,
    #[serde(rename = "title", skip_serializing)]
    #[cfg_attr(feature = "schemars", schemars(with = "Option<String>"))]
    pub(crate) _title: IgnoredAny,
    #[serde(rename = "minVersion", skip_serializing)]
    #[cfg_attr(feature = "schemars", schemars(with = "Option<String>"))]
    pub(crate) _min_version: IgnoredAny,
}

/// The PII checks a config turns on beside the default ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct PiiConfig {
    /// Regions whose PII checks run, such as `au`, as
    /// [`super::ScrubRulesBuilder::regions`] takes them. An unknown one fails
    /// the build.
    pub regions: Vec<String>,
}

impl PiiConfig {
    const fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }
}

/// One rule.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct RuleSpec {
    /// The rule id, such as `aws-access-token`.
    pub id: String,
    /// The regex, in RE2 syntax.
    pub regex: Option<String>,
    /// Literals one of which must appear, compared without case.
    pub keywords: Vec<String>,
    /// Minimum Shannon entropy of the secret. A finding at or below it is dropped.
    pub entropy: Option<f64>,
    /// A file path condition. A rule with one is left out of log scrubbing.
    pub path: Option<String>,
    /// The capture group that holds the secret.
    #[serde(rename = "secretGroup")]
    pub secret_group: Option<usize>,
    /// A grippo key: the rule is generic, so a find that is a whole digest
    /// under a name for one is [`super::LogFp::Digest`]. A provider's rule
    /// leaves it unset.
    #[serde(rename = "logFpDigest", skip_serializing_if = "std::ops::Not::not")]
    pub log_fp_digest: bool,
    /// The rule's own allowlists. A single `[rules.allowlist]`, as older
    /// gitleaks configs write one, is read as the first.
    pub allowlists: Vec<AllowlistConfig>,
    #[serde(skip_serializing)]
    pub(crate) allowlist: Option<AllowlistConfig>,
    /// A rule that reads a command's arguments in place of a regex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandSpec>,
    #[serde(rename = "description", skip_serializing)]
    #[cfg_attr(feature = "schemars", schemars(with = "Option<String>"))]
    pub(crate) _description: IgnoredAny,
    #[serde(rename = "tags", skip_serializing)]
    #[cfg_attr(feature = "schemars", schemars(with = "Option<Vec<String>>"))]
    pub(crate) _tags: IgnoredAny,
}

/// A rule that reads a command's arguments, in place of a regex:
/// `[rules.command]` in TOML.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct CommandSpec {
    /// The commands, such as `net`, read with or without `.exe`, at any
    /// path, in any case.
    pub programs: Vec<String>,
    /// The word after the program. Empty for a rule reading `glued` or
    /// `next` flags anywhere after it.
    pub subcommand: String,
    /// The secret is this argument, counted from 1, switches not counted.
    pub argument: Option<usize>,
    /// The secret is the argument after the first `\\host\share`.
    pub after_unc: bool,
    /// With `after_unc`: the switches a password can follow with no share.
    pub after_switch: Vec<String>,
    /// Flags the secret is written straight after in one argument, dashes
    /// included and compared with case, as mysql's `-p` in `-phunter2`.
    pub glued: Vec<String>,
    /// Flags whose next argument is the secret, dashes included and compared
    /// with case, as sqlcmd's `-P`.
    pub next: Vec<String>,
}

/// An allowlist: a finding it matches is not reported.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct AllowlistConfig {
    /// Regexes tested against the target.
    pub regexes: Vec<String>,
    /// Substrings of the lower-cased secret.
    pub stopwords: Vec<String>,
    /// `secret` (default), `match` or `line`.
    #[serde(rename = "regexTarget")]
    pub regex_target: Option<String>,
    /// `OR` (default) or `AND`.
    pub condition: Option<String>,
    /// File path conditions. An allowlist with one never matches log text.
    pub paths: Vec<String>,
    /// Commit conditions. An allowlist with one never matches log text.
    pub commits: Vec<String>,
    #[serde(rename = "description", skip_serializing)]
    #[cfg_attr(feature = "schemars", schemars(with = "Option<String>"))]
    pub(crate) _description: IgnoredAny,
}

/// The gitleaks v8.30.1 default rule config, as shipped but for two changes.
///
/// Its global allowlist's `true`, `false` and `null` are grouped, so the
/// regex spares those words alone, not any value holding them (gitleaks
/// #2293). `generic-api-key` sets grippo's `logFpDigest`, so a whole digest
/// under a name for one is [`super::LogFp::Digest`].
pub const GITLEAKS: &str = include_str!("gitleaks.toml");

/// The bundled rule config: [`GITLEAKS`], then grippo's own rules.
///
/// Each of grippo's cites the issuer's description of its format, and its id
/// starts `grippo-`. They find a private key cut before its END line, GitHub's
/// 2026 installation token, Slack's rotated tokens, and the password mysql's
/// `-p` and sqlcmd's `-P` take.
pub const BUNDLED: &str = concat!(
    include_str!("gitleaks.toml"),
    "\n",
    include_str!("grippo.toml")
);

impl RuleSpec {
    /// The opt-in rule `id` names, `windows-net-use-password` or
    /// `windows-net-user-password`, to push onto a config's `rules`.
    ///
    /// ```
    /// use grippo::scrub::{RuleConfig, RuleSpec, Scrubber};
    ///
    /// let mut config = RuleConfig::bundled()?;
    /// config.rules.extend(RuleSpec::opt_in("windows-net-use-password"));
    /// let scrubber = Scrubber::new(&config)?;
    /// # Ok::<(), grippo::scrub::ScrubError>(())
    /// ```
    #[must_use]
    pub fn opt_in(id: &str) -> Option<Self> {
        let config = RuleConfig::from_toml(include_str!("opt_in.toml")).ok()?;
        config.rules.into_iter().find(|rule| rule.id == id)
    }
}

impl RuleConfig {
    /// Read a config.
    ///
    /// # Errors
    ///
    /// [`ScrubError::Config`] when the text isn't a gitleaks config.
    pub fn from_toml(text: &str) -> Result<Self, ScrubError> {
        let mut config: Self = toml::from_str(text).map_err(|e| ScrubError::Config(Box::new(e)))?;
        for rule in &mut config.rules {
            if let Some(single) = rule.allowlist.take() {
                rule.allowlists.insert(0, single);
            }
        }
        Ok(config)
    }

    /// The [`BUNDLED`] config, to build rules with options of your own.
    ///
    /// ```
    /// use grippo::scrub::{RuleConfig, ScrubRules};
    ///
    /// let rules = ScrubRules::builder().build(&RuleConfig::bundled()?)?;
    /// let scrubber = rules.policy().build()?;
    /// # Ok::<(), grippo::scrub::ScrubError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`RuleConfig::from_toml`].
    pub fn bundled() -> Result<Self, ScrubError> {
        Self::from_toml(BUNDLED)
    }
}
