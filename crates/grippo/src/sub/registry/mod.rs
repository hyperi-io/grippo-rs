// Project:   grippo
// File:      crates/grippo/src/sub/registry/mod.rs
// Purpose:   Module root of the format registry
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Formats`], the registry that builds each grippo format from its
//! settings, and which formats a build has, so a name the registry
//! doesn't hold is told apart from a format this build left out.

#![forbid(unsafe_code)]

use crate::sub::parser::parse::{ResolveError, format_of};

mod formats;

pub use formats::{Factory, Formats};

/// Each grippo format and decoder name, the `grippo` feature that builds it,
/// and whether this build has it.
const FORMAT_FEATURES: &[(&str, &str, bool)] = &[
    ("cef", "format-cef", cfg!(feature = "format-cef")),
    ("syslog", "format-syslog", cfg!(feature = "format-syslog")),
    (
        "syslog_nopri",
        "format-syslog",
        cfg!(feature = "format-syslog"),
    ),
    ("leef", "format-leef", cfg!(feature = "format-leef")),
    ("ndjson", "format-ndjson", cfg!(feature = "format-ndjson")),
    ("gelf", "format-gelf", cfg!(feature = "format-gelf")),
    ("hec", "format-hec", cfg!(feature = "format-hec")),
    ("beats", "format-beats", cfg!(feature = "format-beats")),
    ("csv", "format-csv", cfg!(feature = "format-csv")),
    ("kv", "format-kv", cfg!(feature = "format-kv")),
    ("logfmt", "format-kv", cfg!(feature = "format-kv")),
    (
        "dissect",
        "format-dissect",
        cfg!(feature = "format-dissect"),
    ),
    ("cri", "format-cri", cfg!(feature = "format-cri")),
    ("grok", "grok", cfg!(feature = "grok")),
    ("xml", "format-xml", cfg!(feature = "format-xml")),
    ("uri", "format-uri", cfg!(feature = "format-uri")),
    ("query", "format-query", cfg!(feature = "format-query")),
    (
        "prometheus",
        "format-prometheus",
        cfg!(feature = "format-prometheus"),
    ),
    ("aws_alb", "format-cloud", cfg!(feature = "format-cloud")),
    ("aws_nlb", "format-cloud", cfg!(feature = "format-cloud")),
    ("aws_elb", "format-cloud", cfg!(feature = "format-cloud")),
    ("aws_s3", "format-cloud", cfg!(feature = "format-cloud")),
    (
        "aws_vpc_flow",
        "format-cloud",
        cfg!(feature = "format-cloud"),
    ),
    ("ini", "format-ini", cfg!(feature = "format-ini")),
    ("properties", "format-ini", cfg!(feature = "format-ini")),
    ("dotenv", "format-ini", cfg!(feature = "format-ini")),
    ("yaml", "format-yaml", cfg!(feature = "format-yaml")),
    ("toml", "format-toml", cfg!(feature = "format-toml")),
    ("http", "format-http", cfg!(feature = "format-http")),
    ("headers", "format-http", cfg!(feature = "format-http")),
    (
        "msgpack",
        "format-msgpack",
        cfg!(feature = "format-msgpack"),
    ),
    (
        "protobuf",
        "format-protobuf",
        cfg!(feature = "format-protobuf"),
    ),
    ("otlp", "format-otlp", cfg!(feature = "format-otlp")),
    ("base64", "decode-base64", cfg!(feature = "decode-base64")),
    (
        "base64url",
        "decode-base64",
        cfg!(feature = "decode-base64"),
    ),
    ("hex", "decode-hex", cfg!(feature = "decode-hex")),
    ("gzip", "decode-gzip", cfg!(feature = "decode-gzip")),
    ("zlib", "decode-zlib", cfg!(feature = "decode-zlib")),
    ("zstd", "decode-zstd", cfg!(feature = "decode-zstd")),
    ("snappy", "decode-snappy", cfg!(feature = "decode-snappy")),
    (
        "snappy_raw",
        "decode-snappy",
        cfg!(feature = "decode-snappy"),
    ),
    ("utf8", "decode-text", cfg!(feature = "decode-text")),
    ("utf16le", "decode-text", cfg!(feature = "decode-text")),
    ("utf16be", "decode-text", cfg!(feature = "decode-text")),
    ("charset", "decode-text", cfg!(feature = "decode-text")),
    (
        "rsyslog",
        "decode-rsyslog",
        cfg!(feature = "decode-rsyslog"),
    ),
];

/// The feature that builds the grippo format `name` names, when this build
/// left it out. A `format:instance` name is read by its format.
#[must_use]
pub fn missing_feature(name: &str) -> Option<&'static str> {
    let format = format_of(name);
    FORMAT_FEATURES
        .iter()
        .find(|(n, _, _)| *n == format)
        .and_then(|&(_, feature, on)| (!on).then_some(feature))
}

/// Every feature [`missing_feature`] can name.
#[cfg(test)]
pub fn feature_names() -> impl Iterator<Item = &'static str> {
    FORMAT_FEATURES.iter().map(|&(_, feature, _)| feature)
}

/// The error for a name a registry doesn't hold.
///
/// [`ResolveError::FeatureOff`] when it's a grippo format this build left out,
/// [`ResolveError::NotRegistered`] when this build has the format and the
/// registry doesn't, else [`ResolveError::Unknown`]. A registry of your own
/// returns this too.
#[must_use]
pub fn resolve_error(name: &str) -> ResolveError {
    let format = format_of(name);
    match FORMAT_FEATURES.iter().find(|(n, _, _)| *n == format) {
        Some(&(_, feature, false)) => ResolveError::FeatureOff {
            name: name.to_owned(),
            feature,
        },
        Some(&(_, _, true)) => ResolveError::NotRegistered(name.to_owned()),
        None => ResolveError::unknown(name),
    }
}

#[cfg(test)]
mod tests {
    use super::{FORMAT_FEATURES, Formats, missing_feature, resolve_error};

    /// Every format the stock registry holds is in the table with its feature
    /// on, so a format added to the registry and not the table fails here. The
    /// table also names formats the registry leaves to the caller (`yaml`).
    #[test]
    fn the_feature_table_names_what_the_stock_registry_holds() {
        for name in Formats::stock().formats() {
            let format = super::format_of(name);
            assert!(
                FORMAT_FEATURES.iter().any(|&(n, _, on)| n == format && on),
                "{name} is in the stock registry and not the feature table"
            );
        }
    }

    /// A plan that names a dialect or a field format reads a real record, so a
    /// name the table lists never resolves to nothing.
    #[test]
    fn a_plan_reads_a_record_of_each_named_dialect_and_field_format() {
        use crate::sub::parser::parse::Fields;
        use crate::sub::plan::plan::{ParsePlan, ParseStatus};

        let rows: &[(&str, &str, &str, &str)] = &[
            #[cfg(feature = "format-hec")]
            (
                "hec",
                r#"{"event":"login","host":"web-1"}"#,
                "host",
                "web-1",
            ),
            #[cfg(feature = "format-beats")]
            (
                "beats",
                r#"{"@metadata":{"beat":"filebeat"},"message":"up"}"#,
                "@metadata.beat",
                "filebeat",
            ),
            #[cfg(feature = "format-uri")]
            (
                "uri",
                "https://example.com:8080/a/b?q=1#top",
                "host",
                "example.com",
            ),
            #[cfg(feature = "format-query")]
            ("query", "a=1&b=two", "b", "two"),
        ];
        let formats = Formats::stock();
        for &(name, record, field, want) in rows {
            let plan =
                ParsePlan::from_chain(name, &formats).unwrap_or_else(|e| panic!("{name}: {e}"));
            let mut out = Fields::new();
            let outcome = plan.parse(record.as_bytes(), &mut out);
            assert_eq!(outcome.status(), ParseStatus::Parsed, "{name}");
            let got = out
                .get(field)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
            assert_eq!(got.as_deref(), Some(want), "{name}: {field}");
        }
    }

    #[test]
    fn a_format_left_out_names_its_feature() {
        assert_eq!(
            missing_feature("yaml"),
            (!cfg!(feature = "format-yaml")).then_some("format-yaml")
        );
        assert_eq!(
            missing_feature("zstd:big"),
            (!cfg!(feature = "decode-zstd")).then_some("decode-zstd")
        );
        assert_eq!(missing_feature("nope"), None);
        let want = if cfg!(feature = "format-yaml") {
            r#""yaml" is a grippo format this build has, which this registry doesn't hold"#
        } else {
            r#""yaml" needs grippo's `format-yaml` feature, which this build left out"#
        };
        assert_eq!(resolve_error("yaml").to_string(), want);
        assert_eq!(
            resolve_error("nope").to_string(),
            r#"no parser named "nope""#
        );
    }
}
