// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/mod.rs
// Purpose:   Stock format parsers, one feature each
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Stock parsers for standard formats, each behind its own feature and each a
//! [`crate::sub::parser::parse::Parser`] to name in a chain. The ones with a literal in
//! their signature are what `auto` detects.

#[cfg(feature = "format-access")]
pub mod access;
#[cfg(feature = "format-beats")]
pub mod beats;
#[cfg(feature = "format-cef")]
pub mod cef;
#[cfg(feature = "format-cloud")]
pub mod cloud;
#[cfg(any(feature = "format-cef", feature = "format-leef"))]
mod coloured;
#[cfg(feature = "format-cri")]
pub mod cri;
#[cfg(feature = "format-csv")]
pub mod csv;
#[cfg(feature = "format-dissect")]
pub mod dissect;
#[cfg(feature = "format-gelf")]
pub mod gelf;
#[cfg(feature = "format-hec")]
pub mod hec;
#[cfg(feature = "format-http")]
pub mod http;
#[cfg(feature = "format-ini")]
pub mod ini;
#[cfg(feature = "format-kv")]
pub mod kv;
#[cfg(feature = "format-leef")]
pub mod leef;
#[cfg(feature = "format-msgpack")]
pub mod msgpack;
#[cfg(feature = "format-msgpack")]
pub(crate) mod msgpack_head;
#[cfg(feature = "format-ndjson")]
pub mod ndjson;
#[cfg(feature = "format-prometheus")]
pub mod prometheus;
#[cfg(feature = "format-protobuf")]
pub mod protobuf;
#[cfg(feature = "format-query")]
pub mod query;
mod sniff;
#[cfg(feature = "format-syslog")]
pub mod syslog;
#[cfg(feature = "format-toml")]
pub mod toml;
#[cfg(any(
    feature = "format-yaml",
    feature = "format-toml",
    feature = "format-msgpack",
    feature = "format-protobuf"
))]
mod tree;
#[cfg(feature = "format-uri")]
pub mod uri;
#[cfg(feature = "format-w3c")]
pub mod w3c;
#[cfg(feature = "format-xml")]
pub mod xml;
#[cfg(feature = "format-yaml")]
pub mod yaml;

use std::sync::Arc;

pub use sniff::msgpack_looks_like;

use crate::sub::parser::parse::Parser;
#[cfg(test)]
use crate::sub::parser::parse::{Parsers, ResolveError};
use crate::sub::signature::signature::Signature;

/// The signature of a parser `auto` never detects: it has no literal, so any
/// input may reach it.
#[allow(dead_code, reason = "a build with none of the parsers that take it")]
fn empty_signature() -> Signature {
    Signature::builder()
        .build()
        .unwrap_or_else(|_| unreachable!("invariant: an empty signature always builds"))
}

/// The name bytes a document may write: 16 times its own size and at least
/// 1 MiB. A sink that stores a full name per field would otherwise hold
/// fields x name length, which one long key over a long array turns into
/// gigabytes.
#[cfg(any(
    feature = "format-csv",
    feature = "format-ini",
    feature = "format-ndjson",
    feature = "format-syslog",
    feature = "format-xml",
    feature = "format-yaml",
    feature = "format-toml",
    feature = "format-msgpack",
    feature = "format-protobuf"
))]
#[derive(Debug, Clone, Copy)]
struct NameBudget {
    used: usize,
    max: usize,
}

#[cfg(any(
    feature = "format-csv",
    feature = "format-ini",
    feature = "format-ndjson",
    feature = "format-syslog",
    feature = "format-xml",
    feature = "format-yaml",
    feature = "format-toml",
    feature = "format-msgpack",
    feature = "format-protobuf"
))]
impl NameBudget {
    /// The budget of a document of `len` bytes.
    fn new(len: usize) -> Self {
        Self {
            used: 0,
            max: len.saturating_mul(16).max(1 << 20),
        }
    }

    /// Charge `bytes` of a name. `false` when they take the document past its
    /// budget.
    const fn charge(&mut self, bytes: usize) -> bool {
        self.used = self.used.saturating_add(bytes);
        self.used <= self.max
    }

    /// The bytes `name` adds under `prefix` bytes of prefix. A quoted name takes the `.` before it.
    #[cfg(any(
        feature = "format-ndjson",
        feature = "format-yaml",
        feature = "format-toml",
        feature = "format-msgpack",
        feature = "format-protobuf"
    ))]
    fn width(prefix: usize, name: &str) -> usize {
        name.len() - usize::from(prefix > 0 && name.starts_with("[\""))
    }
}

/// Every stock parser this build enables, the decoders of [`crate::sub::formats::decode`]
/// included, for a registry to hold under each one's `name()`.
#[must_use]
#[allow(
    unused_mut,
    clippy::vec_init_then_push,
    reason = "each push sits behind its own feature"
)]
pub fn stock() -> Vec<Arc<dyn Parser>> {
    let mut all: Vec<Arc<dyn Parser>> = Vec::new();
    #[cfg(feature = "format-beats")]
    all.push(Arc::new(beats::Beats::new()));
    #[cfg(feature = "format-cef")]
    all.push(Arc::new(cef::Cef::new()));
    #[cfg(feature = "format-cri")]
    all.push(Arc::new(cri::Cri::new()));
    #[cfg(feature = "format-gelf")]
    all.push(Arc::new(gelf::Gelf::new()));
    #[cfg(feature = "format-hec")]
    all.push(Arc::new(hec::Hec::new()));
    #[cfg(feature = "format-kv")]
    all.push(Arc::new(kv::Kv::default()));
    #[cfg(feature = "format-leef")]
    all.push(Arc::new(leef::Leef::new()));
    #[cfg(feature = "format-ndjson")]
    all.push(Arc::new(ndjson::Ndjson::new()));
    #[cfg(feature = "format-syslog")]
    all.push(Arc::new(syslog::Syslog::new()));
    #[cfg(feature = "format-syslog")]
    all.push(Arc::new(syslog::Syslog::pri_optional()));
    #[cfg(feature = "format-xml")]
    all.push(Arc::new(xml::Xml::new()));
    #[cfg(any(
        feature = "decode-base64",
        feature = "decode-hex",
        feature = "decode-gzip",
        feature = "decode-zlib",
        feature = "decode-zstd",
        feature = "decode-snappy",
        feature = "decode-text",
        feature = "decode-rsyslog"
    ))]
    all.extend(
        crate::sub::formats::decode::stock()
            .into_iter()
            .map(|d| Arc::new(d) as Arc<dyn Parser>),
    );
    all
}

/// Register every parser in [`stock`]. An opt-in one is named by a chain or a
/// plan's `candidates`, and is none of the `auto` default.
///
/// # Errors
///
/// [`ResolveError::BadName`] only if a stock parser's name broke the name
/// rule, which a test rules out.
#[cfg(test)]
pub fn register_stock(parsers: &mut Parsers) -> Result<(), ResolveError> {
    stock().into_iter().try_for_each(|p| {
        if crate::sub::parser::parse::opt_in(p.name()) {
            parsers.register_unlisted(p)
        } else {
            parsers.register(p)
        }
    })
}

#[cfg(test)]
mod chain_tests;
#[cfg(test)]
mod column_tests;
#[cfg(test)]
mod fp_tests;

#[cfg(all(
    test,
    any(
        feature = "format-http",
        feature = "format-msgpack",
        feature = "format-protobuf",
        feature = "format-toml",
        feature = "format-yaml"
    )
))]
mod native_sink;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Resolve;

    /// A registry of a caller's own, holding [`stock`] with no [`Parsers`].
    struct Mine(
        std::collections::BTreeMap<String, Arc<dyn Parser>>,
        Vec<Arc<dyn Parser>>,
    );

    impl Resolve for Mine {
        fn resolve(
            &self,
            name: &str,
            _: Option<&serde_json::Value>,
        ) -> Result<Arc<dyn Parser>, ResolveError> {
            self.0
                .get(name)
                .cloned()
                .ok_or_else(|| ResolveError::Unknown(name.to_owned()))
        }

        fn candidates(&self) -> Vec<Arc<dyn Parser>> {
            self.1.clone()
        }
    }

    #[test]
    fn any_registry_can_hold_the_stock_parsers() {
        use crate::sub::parser::parse::Fields;
        use crate::sub::plan::plan::{ParsePlan, ParseStatus, PlanError};

        let mut mine = Mine(std::collections::BTreeMap::new(), stock());
        for p in stock() {
            assert!(
                crate::sub::parser::parse::valid_parser_name(p.name()),
                "{}",
                p.name()
            );
            let name = p.name().to_owned();
            assert!(mine.0.insert(name, p).is_none(), "a name twice");
        }
        let line: &[u8] = b"<13>Nov  6 08:01:02 fw01 CEF:0|Acme|Wall|1|100|blocked|7|act=deny";
        // Chain, then the status and layers it parses `line` with, or the
        // name it can't resolve.
        let rows: &[(&str, Result<(ParseStatus, usize), &str>)] = &[
            #[cfg(all(feature = "format-cef", feature = "format-syslog"))]
            ("syslog > cef", Ok((ParseStatus::Parsed, 2))),
            #[cfg(all(feature = "format-cef", feature = "format-syslog"))]
            ("auto*", Ok((ParseStatus::Parsed, 2))),
            #[cfg(all(feature = "format-cef", feature = "format-syslog"))]
            ("syslog", Ok((ParseStatus::Parsed, 2))),
            #[cfg(all(feature = "format-syslog", not(feature = "format-cef")))]
            ("syslog", Ok((ParseStatus::Parsed, 1))),
            ("nope", Err("nope")),
        ];
        for (chain, want) in rows {
            let got = ParsePlan::from_chain(chain, &mine).map(|plan| {
                let outcome = plan.parse(line, &mut Fields::new());
                (outcome.status(), outcome.layers())
            });
            match (got, want) {
                (Ok(got), Ok(want)) => assert_eq!(got, *want, "{chain}"),
                (Err(PlanError::Resolve(ResolveError::Unknown(n))), Err(want)) => {
                    assert_eq!(n, *want, "{chain}");
                }
                (got, _) => panic!("{chain}: {got:?}"),
            }
        }
    }

    #[cfg(all(feature = "format-cef", feature = "format-syslog"))]
    #[test]
    fn auto_detects_syslog_and_follows_its_cef_body() {
        use crate::sub::parser::parse::Fields;
        use crate::sub::plan::plan::{ParsePlan, ParseStatus};

        let mut parsers = Parsers::new();
        register_stock(&mut parsers).unwrap();
        let plan = ParsePlan::from_chain("auto*", &parsers).unwrap();
        let line =
            b"<13>Nov  6 08:01:02 fw01 CEF:0|Acme|Wall|1|100|blocked|7|src=10.1.2.3 act=deny";
        let mut out = Fields::new();
        let outcome = plan.parse(line, &mut out);
        assert_eq!(
            (outcome.status(), outcome.layers()),
            (ParseStatus::Parsed, 2)
        );
        let get = |n: &str| {
            out.get(n)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
        };
        assert_eq!(get("hostname").as_deref(), Some("fw01"));
        assert_eq!(get("cef.device_vendor").as_deref(), Some("Acme"));
        assert_eq!(get("cef.act").as_deref(), Some("deny"));
    }

    /// `auto` reads a message with the literal keys `version` and
    /// `short_message` and a `host`, however JSON spells `host`, as GELF, and
    /// one without as plain JSON. A chain that names `gelf` rejects
    /// the second.
    #[cfg(feature = "format-gelf")]
    #[test]
    fn auto_takes_gelf_by_its_host_and_leaves_other_json_to_ndjson() {
        use crate::sub::parser::parse::Fields;
        use crate::sub::plan::plan::{ParsePlan, ParseStatus};

        let mut parsers = Parsers::new();
        register_stock(&mut parsers).unwrap();
        let auto = ParsePlan::from_chain("auto", &parsers).unwrap();
        let gelf = ParsePlan::from_chain("gelf", &parsers).unwrap();
        let rows = [
            (
                r#"{"version":"1.1","host":"a","short_message":"x","_f":1}"#,
                Some("f"),
            ),
            (
                r#"{"version":"1.1","ho\u0073t":"a","short_message":"x","_f":1}"#,
                Some("f"),
            ),
            (
                r#"{"vers\u0069on":"1.1","host":"a","short_\u006dessage":"x","_f":1}"#,
                Some("_f"),
            ),
            (
                r#"{"version":"1.1","short_message":"x","_f":1}"#,
                Some("_f"),
            ),
        ];
        for (record, name) in rows {
            let mut out = Fields::new();
            let outcome = auto.parse(record.as_bytes(), &mut out);
            assert_eq!(outcome.status(), ParseStatus::Parsed, "{record}");
            let taken = ["f", "_f"].into_iter().find(|n| out.get(n).is_some());
            assert_eq!(taken, name, "{record}");
        }
        let mut out = Fields::new();
        let none = r#"{"version":"1.1","short_message":"x","_f":1}"#;
        let outcome = gelf.parse(none.as_bytes(), &mut out);
        assert_ne!(outcome.status(), ParseStatus::Parsed, "{none}");
        assert!(out.is_empty(), "{none}");
    }

    /// Each config type's schema, whether it refuses an unknown key, and
    /// whether its default reads back as written.
    #[cfg(feature = "schemars")]
    #[test]
    fn every_config_type_has_a_schema_refuses_an_unknown_key_and_round_trips() {
        use serde_json::{Value, json};

        type Row = (Value, bool, bool);
        #[allow(dead_code, reason = "a build with no format reads none")]
        fn row<T>() -> Row
        where
            T: schemars::JsonSchema
                + serde::Serialize
                + serde::de::DeserializeOwned
                + Default
                + PartialEq,
        {
            let schema = serde_json::to_value(schemars::schema_for!(T)).unwrap_or_default();
            let refused = serde_json::from_value::<T>(json!({ "no_such_key": 1 })).is_err();
            let written = serde_json::to_value(T::default()).unwrap_or_default();
            let round = serde_json::from_value::<T>(written).is_ok_and(|t| t == T::default());
            (schema, refused, round)
        }
        let rows: &[(&str, fn() -> Row)] = &[
            #[cfg(feature = "format-syslog")]
            ("SyslogConfig", row::<syslog::SyslogConfig>),
            #[cfg(feature = "format-ndjson")]
            ("NdjsonConfig", row::<ndjson::NdjsonConfig>),
            #[cfg(feature = "format-gelf")]
            ("GelfConfig", row::<gelf::GelfConfig>),
            #[cfg(feature = "format-hec")]
            ("HecConfig", row::<hec::HecConfig>),
            #[cfg(feature = "format-ini")]
            ("IniConfig", row::<ini::IniConfig>),
            #[cfg(feature = "format-http")]
            ("HttpConfig", row::<http::HttpConfig>),
            #[cfg(feature = "format-protobuf")]
            ("ProtobufConfig", row::<protobuf::ProtobufConfig>),
            #[cfg(feature = "format-cloud")]
            ("CloudLogConfig", row::<cloud::CloudLogConfig>),
            #[cfg(feature = "format-w3c")]
            ("W3cConfig", row::<w3c::W3cConfig>),
            #[cfg(feature = "format-kv")]
            ("KvConfig", row::<kv::KvConfig>),
            #[cfg(feature = "format-csv")]
            ("CsvConfig", row::<csv::CsvConfig>),
            #[cfg(feature = "format-dissect")]
            ("DissectConfig", row::<dissect::DissectConfig>),
            #[cfg(feature = "format-xml")]
            ("XmlParserConfig", row::<xml::XmlParserConfig>),
            #[cfg(feature = "xml")]
            ("XmlConfig", row::<crate::sub::xml::xml::XmlConfig>),
            #[cfg(any(
                feature = "decode-base64",
                feature = "decode-hex",
                feature = "decode-gzip",
                feature = "decode-zlib",
                feature = "decode-zstd",
                feature = "decode-snappy",
                feature = "decode-text",
                feature = "decode-rsyslog"
            ))]
            (
                "DecoderConfig",
                row::<crate::sub::formats::decode::DecoderConfig>,
            ),
        ];
        for (name, row) in rows {
            let (schema, refused, round) = row();
            assert_eq!(schema["type"], json!("object"), "{name}: {schema}");
            assert_eq!(
                schema["additionalProperties"],
                json!(false),
                "{name}: {schema}"
            );
            assert!(refused, "{name} took an unknown key");
            assert!(round, "{name}'s default didn't read back");
        }
    }

    #[test]
    fn every_enabled_stock_parser_registers_under_a_valid_name() {
        let mut parsers = Parsers::new();
        register_stock(&mut parsers).unwrap();
        for p in parsers.candidates() {
            assert!(
                crate::sub::parser::parse::valid_parser_name(p.name()),
                "{}",
                p.name()
            );
        }
    }
}
