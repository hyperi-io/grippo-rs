// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/mod.rs
// Purpose:   XML documents to JSON records, streaming, bounded by record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! XML to JSON records, mechanically: one input always gives the same output,
//! with no per-source branches.
//!
//! - Every attribute is `"@name": "value"`, every child element a key whose
//!   value is an array of that child's values, text `"#text"`. Values stay
//!   strings.
//! - A document splits into records on its own: the children of the first
//!   element down the spine that holds a repeated name. `record` overrides it.
//! - Every record carries `_xml`: its element, path and index.
//! - A `<!DOCTYPE>` is refused, so no entity is ever expanded. Depth, record
//!   size and attribute count are capped. `max_record_bytes` bounds what a
//!   reader holds: the record's span, its tape, a SOAP header or fault, and
//!   the context carried into each record, together.
//!
//! [`Paths`] reads many paths from a raw document instead, with no tree and no
//! JSON.

mod input;
#[doc(hidden)]
pub mod paths;
mod stream;
mod tape;

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sub::core::fold::ends_with_fold;
use crate::sub::core::{Brief, brief_message};
use crate::sub::xml::path::keys;

pub use paths::{Paths, Raw, Slot, Slots, Values, XmlKind, XmlPath, XmlPathError};
pub use stream::XmlRecords;
pub(crate) use stream::{Kept, qualified};

/// Which elements are records, written `auto` or a slash path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
#[non_exhaustive]
pub enum RecordSpec {
    /// The children of the first element down the spine with a repeated child
    /// name, else the whole document.
    #[default]
    Auto,
    /// Every element at this slash path of local names, such as
    /// `/feed/entry`.
    Path(Vec<String>),
}

impl TryFrom<String> for RecordSpec {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s == "auto" {
            return Ok(Self::Auto);
        }
        let path: Vec<String> = s
            .strip_prefix('/')
            .ok_or_else(|| {
                format!(
                    "record: {:?} is neither `auto` nor a path from `/`",
                    Brief(&s)
                )
            })?
            .split('/')
            .map(str::to_owned)
            .collect();
        if path.iter().any(String::is_empty) {
            return Err(format!("record: {:?} has an empty step", Brief(&s)));
        }
        Ok(Self::Path(path))
    }
}

/// Refuses a path that wouldn't read back: no steps, an empty step, or a step holding `/`.
impl Serialize for RecordSpec {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        check_record(self).map_err(serde::ser::Error::custom)?;
        match self {
            Self::Auto => s.serialize_str("auto"),
            Self::Path(path) => s.collect_str(&format_args!("/{}", path.join("/"))),
        }
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for RecordSpec {
    fn schema_name() -> Cow<'static, str> {
        "RecordSpec".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Which elements are records: `auto`, or a slash path of local names from `/`.",
            "type": "string",
            "pattern": "^(auto|(/[^/]+)+)$"
        })
    }
}

/// When a child element is written as an array.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Arrays {
    /// Always, so a key's JSON type never changes between one child and two.
    #[default]
    Always,
    /// Only when the name repeats. Readable, but a key's JSON type can change.
    Auto,
}

/// How a namespaced name is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Namespaces {
    /// The local name, with `xmlns` declarations dropped.
    #[default]
    Strip,
    /// The name as sent, prefix and all.
    Keep,
    /// `{uri}local`.
    Expand,
}

/// An element named by one of its attributes: `<Data Name="user">bob</Data>`
/// under `Event.EventData` is `Event.EventData.user`. The `xml` parser and
/// `grippo::record::Xml` both take these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct Keyed {
    /// The element's path of local names, root first, joined with `.`, a
    /// name holding `.` quoted: `Event["a.b"]`.
    pub path: String,
    /// The attribute whose value names the element. It isn't written itself.
    pub attribute: String,
}

impl Keyed {
    /// The rule naming each element at `path` by its `attribute`.
    #[must_use]
    pub fn new(path: impl Into<String>, attribute: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            attribute: attribute.into(),
        }
    }

    /// `Some` when the rule's path starts with the first `depth` names of
    /// `held`'s and then `local`: whether it ends there, so that it names the
    /// element.
    #[doc(hidden)]
    #[must_use]
    pub fn follows(&self, held: &Self, depth: usize, local: &[u8]) -> Option<bool> {
        let mut names = keys(&self.path);
        let same = names.by_ref().take(depth).eq(keys(&held.path).take(depth));
        let next = same && names.next().is_some_and(|name| name.as_bytes() == local);
        next.then(|| names.next().is_none())
    }
}

/// Caps that bound memory and refuse hostile input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct XmlLimits {
    /// The most bytes one record may span, and the most a reader may hold at
    /// once: the open record's tape, a SOAP header or fault being read, the
    /// context carried into each record, and text still waiting for its end.
    /// An element on a tape counts 128 bytes beyond its name, attributes and
    /// text.
    pub max_record_bytes: usize,
    /// The deepest element nesting.
    pub max_depth: usize,
    /// The bytes read ahead to find the record element.
    pub detect_bytes: usize,
    /// The most attributes on one element.
    pub max_attributes: usize,
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_record_bytes: 16 << 20,
            max_depth: 64,
            detect_bytes: 16 << 20,
            max_attributes: 256,
        }
    }
}

/// How a document becomes records. `XmlConfig::default()` needs nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct XmlConfig {
    /// Which elements are records.
    pub record: RecordSpec,
    /// When a child is an array.
    pub arrays: Arrays,
    /// Paths of local names written as a value, not an array, when the
    /// element occurs once: `/feed/entry`, or `feed.entry` with a name
    /// holding `.` quoted, `feed["a.b"]`.
    pub single: Vec<String>,
    /// How namespaced names are written.
    pub namespaces: Namespaces,
    /// Context copied into each record's `_xml.context`, in this order: an
    /// output key and the path of local names it is read from, as `single`
    /// takes one. An element path gives an array of that element's values,
    /// one ending `/@name`, or `.@name`, an attribute's string. Only what closed before the record
    /// starts is copied, and an entry clears when its parent element re-opens.
    /// One element is carried at a time, so no element entry may name the
    /// element of another or one inside it.
    #[serde(deserialize_with = "ordered_map", serialize_with = "pairs_as_map")]
    #[cfg_attr(
        feature = "schemars",
        schemars(with = "std::collections::HashMap<String, String>")
    )]
    pub carry: Vec<(String, String)>,
    /// What goes before an attribute name. Never empty, so an attribute and a
    /// child element of one name stay two keys.
    #[serde(deserialize_with = "prefix_in", serialize_with = "prefix_out")]
    pub attr_prefix: String,
    /// The key for an element's text.
    pub text_key: String,
    /// Whether an element's text loses the XML white space at each end.
    /// `false` keeps it as written, so `<Key> a </Key>` is ` a `, but white
    /// space alone beside child elements, a document's indentation, is still
    /// dropped. Default `true`.
    pub trim_text: bool,
    /// The key each record's element, path, index, context and SOAP header
    /// go under, `_xml` by default. `None` leaves them out.
    pub meta_key: Option<String>,
    /// The caps.
    pub limits: XmlLimits,
    /// Whether envelopes are unwrapped.
    pub dialects: Envelopes,
    /// The envelopes unwrapped, SOAP 1.1 and 1.2 by default: a list given
    /// replaces them. Of two for one root the first listed is used, and one
    /// with an empty path or path step never matches, so its document reads
    /// as plain XML. Serde rejects both, reading or writing, and
    /// [`XmlConfig::check`] finds them in a config built in code.
    #[serde(
        deserialize_with = "checked_envelopes",
        serialize_with = "envelopes_out"
    )]
    pub envelopes: Vec<EnvelopeSpec>,
}

impl Default for XmlConfig {
    fn default() -> Self {
        Self {
            record: RecordSpec::Auto,
            arrays: Arrays::Always,
            single: Vec::new(),
            namespaces: Namespaces::Strip,
            attr_prefix: "@".to_owned(),
            text_key: "#text".to_owned(),
            trim_text: true,
            meta_key: Some("_xml".to_owned()),
            carry: Vec::new(),
            limits: XmlLimits::default(),
            dialects: Envelopes::Auto,
            envelopes: soap_envelopes().into(),
        }
    }
}

impl XmlConfig {
    /// What serde would reject: an empty `attr_prefix`, a `record` or `carry`
    /// path that isn't one of local names, an element `carry` entry at or
    /// inside another's element, two envelopes for one root, or an envelope
    /// path that is empty or has an empty step.
    ///
    /// # Errors
    ///
    /// The first [`EnvelopeError`], in that order and then in list order.
    pub fn check(&self) -> Result<(), EnvelopeError> {
        if self.attr_prefix.is_empty() {
            return Err(EnvelopeError::EmptyAttrPrefix);
        }
        check_record(&self.record)?;
        check_carry(&self.carry)?;
        check_envelopes(&self.envelopes)
    }
}

/// A record path has a step, and none is empty or holds `/`.
fn check_record(record: &RecordSpec) -> Result<(), EnvelopeError> {
    match record {
        RecordSpec::Path(path)
            if path.is_empty() || path.iter().any(|p| p.is_empty() || p.contains('/')) =>
        {
            Err(EnvelopeError::NotAPath {
                setting: "record".to_owned(),
                path: format!("/{}", path.join("/")),
            })
        }
        _ => Ok(()),
    }
}

fn prefix_in<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let prefix = String::deserialize(d)?;
    if prefix.is_empty() {
        return Err(serde::de::Error::custom(EnvelopeError::EmptyAttrPrefix));
    }
    Ok(prefix)
}

fn prefix_out<S: serde::Serializer>(prefix: &str, s: S) -> Result<S::Ok, S::Error> {
    if prefix.is_empty() {
        return Err(serde::ser::Error::custom(EnvelopeError::EmptyAttrPrefix));
    }
    s.serialize_str(prefix)
}

/// Each entry's path, refused with an empty step, a step holding `/` or `@`
/// before its last step, and an element's at or inside an earlier one's
/// element. An attribute entry is read apart, so it may sit anywhere.
fn check_carry(pairs: &[(String, String)]) -> Result<(), EnvelopeError> {
    let mut elements: Vec<Vec<String>> = Vec::new();
    for (key, path) in pairs {
        let steps = local_steps(path);
        let attributes = steps.iter().position(|step| step.starts_with('@'));
        if steps.is_empty()
            || steps.iter().any(|s| s.is_empty() || s.contains('/'))
            || attributes.is_some_and(|at| at + 1 < steps.len())
        {
            return Err(EnvelopeError::NotAPath {
                setting: format!("carry {key}"),
                path: path.clone(),
            });
        }
        if attributes.is_some() {
            continue;
        }
        if elements
            .iter()
            .any(|e| e.starts_with(&steps) || steps.starts_with(e))
        {
            return Err(EnvelopeError::CarryOverlap {
                key: key.clone(),
                path: path.clone(),
            });
        }
        elements.push(steps);
    }
    Ok(())
}

/// The envelopes, rejected as [`XmlConfig::check`] rejects them.
fn checked_envelopes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<EnvelopeSpec>, D::Error> {
    let envelopes = Vec::<EnvelopeSpec>::deserialize(d)?;
    check_envelopes(&envelopes).map_err(serde::de::Error::custom)?;
    Ok(envelopes)
}

fn check_envelopes(envelopes: &[EnvelopeSpec]) -> Result<(), EnvelopeError> {
    for (i, spec) in envelopes.iter().enumerate() {
        if bad_path(spec) {
            return Err(EnvelopeError::BadPath(format!(
                "{{{}}}{}",
                spec.namespace, spec.element
            )));
        }
        if dialect(&envelopes[..i], &spec.namespace, &spec.element).is_some() {
            return Err(EnvelopeError::Duplicate {
                namespace: spec.namespace.clone(),
                element: spec.element.clone(),
            });
        }
    }
    Ok(())
}

/// Whether one of `spec`'s paths, fault fields included, is empty or has an
/// empty step.
fn bad_path(spec: &EnvelopeSpec) -> bool {
    let f = &spec.fault_fields;
    [
        Some(&spec.content),
        spec.header.as_ref(),
        spec.fault.as_ref(),
        f.code.as_ref(),
        f.subcode.as_ref(),
        f.reason.as_ref(),
        f.node.as_ref(),
        f.role.as_ref(),
        f.detail.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|p| p.is_empty() || p.split('/').any(str::is_empty))
}

/// `pairs` written as a map, in order, refusing a path [`ordered_map`] would.
fn pairs_as_map<S: serde::Serializer>(pairs: &[(String, String)], s: S) -> Result<S::Ok, S::Error> {
    check_carry(pairs).map_err(serde::ser::Error::custom)?;
    s.collect_map(pairs.iter().map(|(k, v)| (k, v)))
}

/// The envelopes written as a list, refusing what [`checked_envelopes`] would.
fn envelopes_out<S: serde::Serializer>(
    envelopes: &[EnvelopeSpec],
    s: S,
) -> Result<S::Ok, S::Error> {
    check_envelopes(envelopes).map_err(serde::ser::Error::custom)?;
    envelopes.serialize(s)
}

/// A map read in document order, its paths checked.
fn ordered_map<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<(String, String)>, D::Error> {
    struct Pairs;
    impl<'de> serde::de::Visitor<'de> for Pairs {
        type Value = Vec<(String, String)>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of output keys to paths")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut pairs = Vec::new();
            while let Some(pair) = map.next_entry()? {
                pairs.push(pair);
            }
            check_carry(&pairs).map_err(serde::de::Error::custom)?;
            Ok(pairs)
        }
    }
    d.deserialize_map(Pairs)
}

/// A path of local names as its steps: a slash path from `/` split at each
/// `/`, any other read as a field name, as [`crate::sub::xml::path`] writes one.
#[doc(hidden)]
pub fn local_steps(path: &str) -> Vec<String> {
    path.strip_prefix('/').map_or_else(
        || keys(path).map(Cow::into_owned).collect(),
        |rest| rest.split('/').map(str::to_owned).collect(),
    )
}

/// `path` as a slash path of local names.
#[doc(hidden)]
pub fn slash_path(path: &str) -> Cow<'_, str> {
    if path.starts_with('/') {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(
            local_steps(path)
                .iter()
                .fold(String::new(), |mut out, step| {
                    out.push('/');
                    out.push_str(step);
                    out
                }),
        )
    }
}

/// Why a document didn't convert.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum XmlError {
    /// Not well-formed XML.
    #[error("xml: malformed at byte {offset}: {}", brief_message(.reason))]
    Malformed {
        /// Where, from the start of the document.
        offset: u64,
        /// What.
        reason: String,
    },
    /// Elements nest deeper than the cap.
    #[error("xml: elements nest deeper than {max}")]
    TooDeep {
        /// The cap.
        max: usize,
    },
    /// One record spans more bytes than the cap, or the reader would hold
    /// more than it.
    #[error("xml: a record spans or holds more than {max} bytes")]
    RecordTooLarge {
        /// The cap.
        max: usize,
    },
    /// An element has more attributes than the cap.
    #[error("xml: an element has more than {max} attributes")]
    TooManyAttributes {
        /// The cap.
        max: usize,
    },
    /// The document has a `<!DOCTYPE>`, which is refused.
    #[error("xml: a <!DOCTYPE> is refused")]
    Doctype,
    /// The document declares an encoding other than UTF-8.
    #[error("xml: the declared encoding {:?} isn't UTF-8", Brief(.label))]
    Encoding {
        /// The declared label.
        label: String,
    },
    /// The document is a SOAP Fault.
    #[error("xml: a {} fault: {}", Brief(&.0.version), brief_message(&.0.reason))]
    SoapFault(Box<SoapFault>),
    /// A chunk fed after the document's end or after an error.
    #[error("xml: a chunk fed after the end or after an error")]
    Finished,
}

impl XmlError {
    /// A stable label for metrics and status mapping: `malformed`,
    /// `too_deep`, `record_too_large`, `too_many_attributes`, `doctype`,
    /// `encoding`, `soap_fault` or `finished`.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Malformed { .. } => "malformed",
            Self::TooDeep { .. } => "too_deep",
            Self::RecordTooLarge { .. } => "record_too_large",
            Self::TooManyAttributes { .. } => "too_many_attributes",
            Self::Doctype => "doctype",
            Self::Encoding { .. } => "encoding",
            Self::SoapFault(_) => "soap_fault",
            Self::Finished => "finished",
        }
    }
}

/// A SOAP Fault, its codes as local names whatever prefix the sender used.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SoapFault {
    /// The dialect's version label: `1.1` or `1.2` for SOAP.
    pub version: String,
    /// `faultcode`, or 1.2's `Code/Value`.
    pub code: String,
    /// 1.2's `Code/Subcode/Value`.
    pub subcode: Option<String>,
    /// `faultstring`, or 1.2's first `Reason/Text`.
    pub reason: String,
    /// 1.2's `Node`.
    pub node: Option<String>,
    /// `faultactor`, or 1.2's `Role`.
    pub role: Option<String>,
    /// `detail` or `Detail` as a JSON value, by the same rules as a record.
    pub detail: Option<String>,
}

impl SoapFault {
    /// The fault as one JSON object.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut out = b"{\"version\":".to_vec();
        tape::string(&mut out, self.version.as_bytes());
        let optional = [
            ("code", Some(&self.code)),
            ("subcode", self.subcode.as_ref()),
            ("reason", Some(&self.reason)),
            ("node", self.node.as_ref()),
            ("role", self.role.as_ref()),
        ];
        for (key, value) in optional {
            if let Some(v) = value {
                out.push(b',');
                tape::string(&mut out, key.as_bytes());
                out.push(b':');
                tape::string(&mut out, v.as_bytes());
            }
        }
        if let Some(detail) = &self.detail {
            out.extend_from_slice(b",\"detail\":");
            out.extend_from_slice(detail.as_bytes());
        }
        out.push(b'}');
        out
    }
}

/// Where a dialect keeps a fault's fields, as slash paths of local names
/// below the fault element.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct FaultPaths {
    /// The code. Its local name is kept.
    pub code: Option<String>,
    /// The subcode. Its local name is kept.
    pub subcode: Option<String>,
    /// The reason text, the first when there are several.
    pub reason: Option<String>,
    /// The node.
    pub node: Option<String>,
    /// The role or actor.
    pub role: Option<String>,
    /// The detail, written as a JSON value.
    pub detail: Option<String>,
}

/// An envelope family: a root element and namespace, where records start,
/// and where its header and fault sit, each a slash path below the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct EnvelopeSpec {
    /// The version label written to `_xml.soap.version`.
    pub version: String,
    /// The root element's namespace URI.
    pub namespace: String,
    /// The root element's local name.
    pub element: String,
    /// The element whose child is where the record split starts, such as `Body`.
    pub content: String,
    /// The header, copied to `_xml.soap.header`.
    #[serde(default)]
    pub header: Option<String>,
    /// The fault, below `content`, returned as [`XmlError::SoapFault`].
    #[serde(default)]
    pub fault: Option<String>,
    /// The fault's fields.
    #[serde(default)]
    pub fault_fields: FaultPaths,
}

/// Why an [`XmlConfig`] is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// Two envelopes for one namespace and element.
    #[error("xml: two envelopes for {{{}}}{}", Brief(.namespace), Brief(.element))]
    Duplicate {
        /// The namespace.
        namespace: String,
        /// The element.
        element: String,
    },
    /// A path in the envelope, named here by its root, is empty or has an
    /// empty step.
    #[error("xml: envelope {}: a path is empty or has an empty step", brief_message(.0))]
    BadPath(String),
    /// `attr_prefix` is empty.
    #[error("xml: attr_prefix is empty")]
    EmptyAttrPrefix,
    /// A `carry` element entry at or inside an earlier entry's element.
    #[error("xml: carry {}: {:?} is at or inside an earlier entry's element", Brief(.key), Brief(.path))]
    CarryOverlap {
        /// The entry's output key.
        key: String,
        /// The entry's path.
        path: String,
    },
    /// `record` or a `carry` entry isn't a path of local names.
    #[error("xml: {}: {:?} is not a path of local names", brief_message(.setting), Brief(.path))]
    NotAPath {
        /// `record`, or `carry` and the entry's output key.
        setting: String,
        /// The path.
        path: String,
    },
}

/// SOAP 1.1 and 1.2.
fn soap_envelopes() -> [EnvelopeSpec; 2] {
    let soap = |version: &str, namespace: &str, fields: FaultPaths| EnvelopeSpec {
        version: version.to_owned(),
        namespace: namespace.to_owned(),
        element: "Envelope".to_owned(),
        content: "Body".to_owned(),
        header: Some("Header".to_owned()),
        fault: Some("Body/Fault".to_owned()),
        fault_fields: fields,
    };
    let path = |s: &str| Some(s.to_owned());
    [
        soap(
            "1.1",
            "http://schemas.xmlsoap.org/soap/envelope/",
            FaultPaths {
                code: path("faultcode"),
                reason: path("faultstring"),
                role: path("faultactor"),
                detail: path("detail"),
                ..FaultPaths::default()
            },
        ),
        soap(
            "1.2",
            "http://www.w3.org/2003/05/soap-envelope",
            FaultPaths {
                code: path("Code/Value"),
                subcode: path("Code/Subcode/Value"),
                reason: path("Reason/Text"),
                node: path("Node"),
                role: path("Role"),
                detail: path("Detail"),
            },
        ),
    ]
}

/// The first envelope in `dialects` whose root is `{namespace}element`, one
/// with a bad path skipped.
fn dialect<'d>(
    dialects: &'d [EnvelopeSpec],
    namespace: &str,
    element: &str,
) -> Option<&'d EnvelopeSpec> {
    dialects
        .iter()
        .find(|d| d.namespace == namespace && d.element == element && !bad_path(d))
}

/// Whether an envelope is unwrapped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Envelopes {
    /// The config's [`XmlConfig::envelopes`] are unwrapped: for SOAP, records
    /// come from inside `Body`, `Header` lands in `_xml.soap.header`, and a
    /// `Fault` is [`XmlError::SoapFault`].
    #[default]
    Auto,
    /// An envelope is a document like any other.
    Off,
}

/// One whole document's records.
///
/// # Errors
///
/// [`XmlError`] when the document isn't well-formed or breaks a cap.
pub fn to_records(doc: &[u8], cfg: &XmlConfig) -> Result<Vec<Vec<u8>>, XmlError> {
    let mut out = Vec::new();
    stream::Records::borrowed(cfg).read_all(doc, &mut out)?;
    Ok(out)
}

/// One element or fragment as one JSON object, never split.
///
/// # Errors
///
/// [`XmlError`] when the fragment isn't one well-formed element or breaks a
/// cap.
pub fn to_json(fragment: &[u8], cfg: &XmlConfig) -> Result<Vec<u8>, XmlError> {
    let mut out = Vec::new();
    stream::Records::whole(cfg).read_all(fragment, &mut out)?;
    out.pop().ok_or_else(|| XmlError::Malformed {
        offset: 0,
        reason: "no element".to_owned(),
    })
}

/// `true` for `application/xml`, `text/xml` and any `+xml` type, parameters
/// ignored.
#[must_use]
pub fn is_xml_media_type(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case("application/xml")
        || essence.eq_ignore_ascii_case("text/xml")
        || ends_with_fold(essence.as_bytes(), b"+xml")
}

#[cfg(test)]
mod tests;
