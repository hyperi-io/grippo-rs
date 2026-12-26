// Project:   grippo
// File:      crates/grippo/src/sub/plan/plan/config.rs
// Purpose:   Plain serde config for a source's parse plan
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Config types only. The application's config cascade fills them, and
//! [`super::ParsePlan::compile`] checks them.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroUsize;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use super::capture::Glob;
use super::chain::{self, ChainError};

/// Settings per parser, keyed by the parser's exact name.
pub type Settings = BTreeMap<String, serde_json::Value>;

/// Which parser a hop runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(into = "FormatRepr")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(with = "FormatRepr"))]
#[non_exhaustive]
pub enum FormatChoice {
    /// `auto`: detect this hop's input by the candidates' signatures, one
    /// level. In the last hop the body that parser hands on is detected too,
    /// unless the config's `detect_bodies` is off.
    Auto,
    /// `auto*`: detect at this hop and at every level below it, bodies and
    /// values, until nothing matches or `max_depth`.
    AutoStar,
    /// Try these in order. The first that matches wins.
    Named(Vec<String>),
}

/// `auto`, `auto*`, one name, or a list of names.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
enum FormatRepr {
    One(String),
    List(Vec<String>),
}

impl From<String> for FormatChoice {
    fn from(name: String) -> Self {
        match name.as_str() {
            "auto" => Self::Auto,
            "auto*" => Self::AutoStar,
            _ => Self::Named(vec![name]),
        }
    }
}

impl From<FormatChoice> for FormatRepr {
    fn from(choice: FormatChoice) -> Self {
        match choice {
            FormatChoice::Auto => Self::One("auto".to_owned()),
            FormatChoice::AutoStar => Self::One("auto*".to_owned()),
            // `auto` in a list names no parser, and alone it would read back as detection.
            FormatChoice::Named(mut names)
                if names.len() == 1 && !matches!(names[0].as_str(), "auto" | "auto*") =>
            {
                Self::One(names.pop().unwrap_or_default())
            }
            FormatChoice::Named(names) => Self::List(names),
        }
    }
}

impl<'de> Deserialize<'de> for FormatChoice {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Choice;
        impl<'de> Visitor<'de> for Choice {
            type Value = FormatChoice;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("auto, auto*, a parser name or a list of parser names")
            }
            fn visit_str<E: de::Error>(self, name: &str) -> Result<FormatChoice, E> {
                Ok(name.to_owned().into())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<FormatChoice, A::Error> {
                let mut names = Vec::new();
                while let Some(name) = seq.next_element::<String>()? {
                    names.push(name);
                }
                Ok(FormatChoice::Named(names))
            }
        }
        de.deserialize_any(Choice)
    }
}

/// What a hop does when it has to parse its input and nothing does.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(with = "String"))]
#[non_exhaustive]
pub enum FallbackConfig {
    /// Keep what parsed above it. The caller keeps the raw bytes.
    #[default]
    Raw,
    /// Reject the record.
    Reject,
    /// Try this parser once on the hop's input.
    Format(String),
}

impl From<String> for FallbackConfig {
    fn from(s: String) -> Self {
        match s.as_str() {
            "raw" => Self::Raw,
            "reject" => Self::Reject,
            _ => Self::Format(s),
        }
    }
}

impl From<FallbackConfig> for String {
    fn from(f: FallbackConfig) -> Self {
        match f {
            FallbackConfig::Raw => "raw".to_owned(),
            FallbackConfig::Reject => "reject".to_owned(),
            FallbackConfig::Format(name) => name,
        }
    }
}

/// One hop of a chain: which input it reads and which parser runs on it.
///
/// With neither `field` nor `each` it reads the body the hop before handed
/// on, and the first hop reads the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct HopConfig {
    /// The hop's parser: a name, a list tried in order, `auto` or `auto*`.
    pub format: FormatChoice,
    /// Read this value of the hop before, by the name its parser wrote: `a.b`
    /// for the key `b` inside `a`, `["a.b"]` for the one key `a.b`. A name
    /// with `*` (any run of characters) or `?` (one character) is a glob,
    /// `*.payload`, and reads every value whose full name it matches. `\*`
    /// and `\?` are a literal star and question mark, written `"a\\*b"` in
    /// JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Read every value the hop before wrote under any of these names. A
    /// name with `*` (any run of characters) or `?` (one character) is a
    /// glob over the full name. Read as `field` with a list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Read every value the hop before wrote.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub each: bool,
    /// Field-name prefix. Default: empty for the first hop, else the parser's
    /// name and a dot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// This hop's fallback. Default: the plan's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<FallbackConfig>,
    /// Settings for this hop's parsers, in place of the plan's for that name.
    /// They apply to the parsers the hop names, its format list and its
    /// fallback. An `auto` or `auto*` hop names none, so a key here is stray:
    /// put the settings of a detected parser under the plan's `settings`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: Settings,
}

impl HopConfig {
    /// Whether the hop reads many values: `each`, a list of fields, or a
    /// field name with a `*` or `?` that no backslash escapes.
    #[must_use]
    pub fn reads_many(&self) -> bool {
        self.each || !self.fields.is_empty() || self.field.as_deref().is_some_and(Glob::is_wild)
    }

    /// The one field the hop reads, with `\*` and `\?` read as `*` and `?`.
    /// `None` for a hop that reads no field or many.
    #[must_use]
    pub fn field_name(&self) -> Option<Cow<'_, str>> {
        self.field
            .as_deref()
            .filter(|field| !Glob::is_wild(field))
            .map(Glob::unescape)
    }

    /// A hop that reads a body with `format` and takes every default.
    #[must_use]
    pub const fn new(format: FormatChoice) -> Self {
        Self {
            format,
            field: None,
            fields: Vec::new(),
            each: false,
            prefix: None,
            fallback: None,
            settings: BTreeMap::new(),
        }
    }
}

/// The table form of a hop. Unknown keys are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HopTable {
    format: FormatChoice,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    fields: Vec<String>,
    #[serde(default)]
    each: bool,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    fallback: Option<FallbackConfig>,
    #[serde(default)]
    settings: Settings,
}

impl<'de> Deserialize<'de> for HopConfig {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Hop;
        impl<'de> Visitor<'de> for Hop {
            type Value = HopConfig;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a hop such as `cef` or `field(\"msg\"):xml`, or a table with `format`")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<HopConfig, E> {
                chain::hop(text).map_err(E::custom)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<HopConfig, A::Error> {
                let t = HopTable::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(HopConfig {
                    format: t.format,
                    field: t.field,
                    fields: t.fields,
                    each: t.each,
                    prefix: t.prefix,
                    fallback: t.fallback,
                    settings: t.settings,
                })
            }
        }
        de.deserialize_any(Hop)
    }
}

/// A chain of hops, outermost first.
///
/// Written as a string or as the list the string is short for:
///
/// | Written | Means |
/// | --- | --- |
/// | `syslog` | The syslog parser, then its message where a marker opens it |
/// | `syslog > cef` | syslog, then its message as CEF. `->` reads the same |
/// | `syslog > (cef, leef)` | syslog, then the first of those that takes the message |
/// | `syslog > auto` | syslog, then detect the message's format, one level |
/// | `syslog > auto*` | syslog, then detect at every level below, bodies and values |
/// | `cef > field("msg"):xml` | CEF, then the value it wrote as `msg`, as XML |
/// | `ndjson > field("*.payload"):xml` | JSON, then every value whose name matches the glob, as XML |
/// | `ndjson > field("a", "b.c"):xml` | JSON, then every value written as `a` or `b.c`, as XML |
/// | `cef > each:xml` | CEF, then every value it wrote that XML takes |
///
/// A hop with no selector reads the body the hop before handed on. `auto*`
/// is the last hop of its chain. A chain whose last parser hands on a body,
/// as `syslog` does its message, also detects that body's format, unless
/// the config's `detect_bodies` is off. Only a body is detected that way:
/// values are read where a hop says `each`, `field` or `auto*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Chain(Vec<HopConfig>);

impl From<Vec<HopConfig>> for Chain {
    fn from(hops: Vec<HopConfig>) -> Self {
        Self(hops)
    }
}

impl From<Chain> for Vec<HopConfig> {
    fn from(chain: Chain) -> Self {
        chain.0
    }
}

/// The hops, outermost first. A hop is edited in place and none is added,
/// so a chain built from a list keeps the length it was given.
impl std::ops::Deref for Chain {
    type Target = [HopConfig];

    fn deref(&self) -> &[HopConfig] {
        &self.0
    }
}

impl std::ops::DerefMut for Chain {
    fn deref_mut(&mut self) -> &mut [HopConfig] {
        &mut self.0
    }
}

impl IntoIterator for Chain {
    type Item = HopConfig;
    type IntoIter = std::vec::IntoIter<HopConfig>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Chain {
    type Item = &'a HopConfig;
    type IntoIter = std::slice::Iter<'a, HopConfig>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a mut Chain {
    type Item = &'a mut HopConfig;
    type IntoIter = std::slice::IterMut<'a, HopConfig>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

impl std::str::FromStr for Chain {
    type Err = ChainError;

    fn from_str(text: &str) -> Result<Self, ChainError> {
        chain::chain(text).map(Self)
    }
}

impl<'de> Deserialize<'de> for Chain {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Hops;
        impl<'de> Visitor<'de> for Hops {
            type Value = Chain;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a chain such as `syslog > cef`, or a list of hops")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Chain, E> {
                text.parse().map_err(E::custom)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Chain, A::Error> {
                let mut hops = Vec::new();
                while let Some(hop) = seq.next_element::<HopConfig>()? {
                    hops.push(hop);
                }
                Ok(Chain(hops))
            }
        }
        de.deserialize_any(Hops)
    }
}

/// A source's parse config.
///
/// ```yaml
/// chain: syslog > auto
/// ```
///
/// ```yaml
/// chain:
///   - syslog
///   - { format: [cef, leef], prefix: "event." }
///   - { field: msg, format: "grok:fw", fallback: raw }
/// fallback: reject
/// max_depth: 4
/// settings:
///   "grok:fw": { patterns: ["..."] }
/// ```
///
/// `chain` is required: a config that names no parser doesn't load. Detection
/// runs where the chain says `auto` or `auto*`, and on the body the last hop
/// hands on unless `detect_bodies` is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct ParseConfig {
    /// What to parse, outermost first.
    pub chain: Chain,
    /// What a hop does when it has to parse its input and nothing does.
    #[serde(default)]
    pub fallback: FallbackConfig,
    /// Most parsers one record may nest through on one branch, from 1 to 64.
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    /// Most parser calls the chain's hops may take on one record, from 1 to
    /// 65,536. A parser that takes nothing gives its call back, and its input
    /// stays charged to the byte budget. Body detection gets as many again of
    /// its own, and the byte budget is split the same way, so a record does at
    /// most twice this work.
    #[serde(default = "default_max_invocations")]
    pub max_invocations: usize,
    /// How inputs become records before any hop runs.
    #[serde(default)]
    pub framing: crate::sub::framing::frame::FramingConfig,
    /// Most records one input makes under a whole-document framing:
    /// `json_array`, `json_pointer`, `otlp_json` or `otlp_protobuf`. An input
    /// with more is refused whole. Default: 1,000,000.
    #[serde(
        default = "default_framing_max_records",
        skip_serializing_if = "is_default_framing_max_records"
    )]
    pub framing_max_records: NonZeroUsize,
    /// Most OTLP resources and scopes, together, one export holds under
    /// `otlp_json` or `otlp_protobuf`. An export with more is refused whole.
    /// Default: 1,000,000.
    #[serde(
        default = "default_framing_max_groups",
        skip_serializing_if = "is_default_framing_max_groups"
    )]
    pub framing_max_groups: NonZeroUsize,
    /// Settings per parser, keyed by the parser's exact name.
    #[serde(default)]
    pub settings: Settings,
    /// Detect the format of the body a chain's last parser or its fallback
    /// hands on, as `syslog` does its message, so `syslog` alone also reads a
    /// CEF or JSON message. A body nothing takes is left as written and the
    /// message field stays. A detection that runs out of its calls or bytes
    /// is dropped and counted in `grippo_parse_detection_dropped_total{plan}`.
    /// Default: on.
    #[serde(default = "default_detect_bodies")]
    pub detect_bodies: bool,
    /// The `plan` label on every counter the plan keeps, so two plans in one
    /// process count apart. Default: `default`. Take it from a small, stable
    /// set, because each name is a series per counter: the first 64 distinct
    /// names a process uses keep a label of their own, and every later one
    /// counts under `other`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What `auto` and `auto*` detect, in order, each name resolved with its
    /// settings. Default: each detectable parser under `settings` or built by
    /// a hop, then every other detectable parser the registry holds, so a
    /// configured parser wins a tie with the stock one of its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<String>>,
}

const fn default_max_depth() -> usize {
    4
}

const fn default_max_invocations() -> usize {
    256
}

const fn default_framing_max_records() -> NonZeroUsize {
    crate::sub::framing::frame::FramingPlan::DEFAULT_MAX_RECORDS
}

/// `serde`'s `skip_serializing_if` takes a function of the field's reference.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde needs"
)]
fn is_default_framing_max_records(max: &NonZeroUsize) -> bool {
    *max == crate::sub::framing::frame::FramingPlan::DEFAULT_MAX_RECORDS
}

const fn default_framing_max_groups() -> NonZeroUsize {
    crate::sub::framing::frame::FramingPlan::DEFAULT_MAX_GROUPS
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde needs"
)]
fn is_default_framing_max_groups(max: &NonZeroUsize) -> bool {
    *max == crate::sub::framing::frame::FramingPlan::DEFAULT_MAX_GROUPS
}

const fn default_detect_bodies() -> bool {
    true
}

impl ParseConfig {
    /// A config for `chain` with every other key on its default.
    #[must_use]
    pub const fn new(chain: Chain) -> Self {
        Self {
            chain,
            fallback: FallbackConfig::Raw,
            max_depth: default_max_depth(),
            max_invocations: default_max_invocations(),
            framing: crate::sub::framing::frame::FramingConfig::None { trim_cr: false },
            framing_max_records: crate::sub::framing::frame::FramingPlan::DEFAULT_MAX_RECORDS,
            framing_max_groups: crate::sub::framing::frame::FramingPlan::DEFAULT_MAX_GROUPS,
            settings: BTreeMap::new(),
            detect_bodies: true,
            name: None,
            candidates: None,
        }
    }

    /// A config for a chain written as a string, such as `syslog > auto`.
    ///
    /// # Errors
    ///
    /// [`ChainError`] when the string isn't a chain.
    pub fn from_chain(text: &str) -> Result<Self, ChainError> {
        text.parse().map(Self::new)
    }
}
