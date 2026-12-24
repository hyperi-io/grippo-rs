// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/beats.rs
// Purpose:   The beats parser: Elastic Beats JSON events
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Beats event is a JSON object with an `@metadata` object that holds
//! `beat`, the name of the shipper that wrote it. An object without one is
//! plain JSON, left to [`super::ndjson`].
//!
//! The record is written as [`super::ndjson`] writes it, names unchanged and
//! `@metadata` kept. A `message` that is a string is the body the parser hands
//! on, so a syslog or CEF line inside it is read next.
//!
//! The record is read as [`super::ndjson`] reads one, nested to 64 levels.

use super::ndjson::Ndjson;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// The beats parser, registered as `beats`.
#[derive(Debug, Clone)]
pub struct Beats {
    signature: Signature,
    reader: Ndjson,
}

impl Default for Beats {
    fn default() -> Self {
        Self::new()
    }
}

impl Beats {
    /// A beats parser. Its signature needs the key `@metadata`, spelt out or
    /// with an escape, and the reader enforces the `beat` inside it, so `auto`
    /// moves on to `ndjson` when it rejects a record.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        let signature = Signature::builder()
            .anchored(["{", "\u{feff}{"])
            .json_keys(["@metadata"])
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: the beats literals are non-empty"));
        Self {
            signature,
            reader: Ndjson::beats(),
        }
    }
}

impl Parser for Beats {
    fn name(&self) -> &'static str {
        "beats"
    }

    fn is_stock(&self) -> bool {
        true
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    /// The reader rejects a record that isn't beats output, so a chain that
    /// names it skips the signature.
    fn gated_by_signature(&self) -> bool {
        false
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        self.reader.read_dialect(input, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    /// What a read made of `record`, and each field it wrote as a name and
    /// its text.
    fn read(record: &str) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        let got = Beats::new().parse(record.as_bytes(), &mut out);
        let written = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (got, written)
    }

    /// The event is written as `ndjson` writes it, and a string `message` is
    /// the body the parser hands on.
    #[test]
    fn an_event_is_written_as_ndjson_writes_it() {
        let record = r#"{"@metadata":{"beat":"filebeat","version":"8.0.0"},"message":"<13>Nov  6 08:01:02 fw01 sshd: up","host":{"name":"web-01"}}"#;
        let (got, written) = read(record);
        let Ok(Parsed::Body { span, format: None }) = got else {
            panic!("{got:?}");
        };
        assert_eq!(&record[span], "<13>Nov  6 08:01:02 fw01 sshd: up");
        let names: Vec<&str> = written.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "@metadata.beat",
                "@metadata.version",
                "message",
                "host.name"
            ]
        );

        let (got, written) = read(r#"{"@metadata":{"beat":"b"},"message":5}"#);
        assert_eq!(got.unwrap(), Parsed::Done);
        assert_eq!(written[1], ("message".to_owned(), "5".to_owned()));

        // The first of two is the body, and the other a field like any other.
        let record = r#"{"@metadata":{"beat":"b"},"message":"one","message":"{\"a\":1}"}"#;
        let (got, written) = read(record);
        assert!(matches!(got, Ok(Parsed::Body { span, .. }) if &record[span.clone()] == "one"));
        assert_eq!(written[2], ("message".to_owned(), r#"{"a":1}"#.to_owned()));
    }

    /// The reader confirms an `@metadata` object holding `beat`, though the
    /// signature nominates every row that holds the key `@metadata`.
    #[test]
    fn an_event_is_beats_by_the_beat_in_its_metadata() {
        let rows: &[(&str, bool)] = &[
            (r#"{"@metadata":{"beat":"filebeat"}}"#, true),
            (r#"{"message":"x","@metadata":{"a":1,"beat":null}}"#, true),
            (r#"{"@metadata":{}}"#, false),
            (r#"{"@metadata":{"type":"_doc"}}"#, false),
            (r#"{"@metadata":"beat"}"#, false),
            (r#"{"@metadata":[{"beat":"x"}]}"#, false),
            (r#"{"@metadata":{"x":{"beat":"x"}}}"#, false),
            (r#"{"a":{"@metadata":{"beat":"x"}}}"#, false),
        ];
        for &(record, beats) in rows {
            let (got, written) = read(record);
            assert!(
                Beats::new().signature().may_match(record.as_bytes()),
                "{record}"
            );
            assert_eq!(got.unwrap() != Parsed::NoMatch, beats, "{record}");
            assert_eq!(written.is_empty(), !beats, "{record}");
        }
        let (got, _) = read(r#"{"beat":"x","message":"y"}"#);
        assert_eq!(got.unwrap(), Parsed::NoMatch, "no @metadata");
    }

    /// Not JSON, or not an object: no match, nothing written.
    #[test]
    fn broken_or_non_object_input_is_no_match() {
        for record in [
            r#"{"@metadata":{"beat":"x"},"a":"#,
            r#"{"@metadata":{"beat":"x"}} {"#,
            r#"[{"@metadata":{"beat":"x"}}]"#,
            "",
        ] {
            let (got, written) = read(record);
            assert_eq!(got.unwrap(), Parsed::NoMatch, "{record}");
            assert!(written.is_empty(), "{record}");
        }
    }
}
