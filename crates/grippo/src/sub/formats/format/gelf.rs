// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/gelf.rs
// Purpose:   The GELF parser: GELF JSON records
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A GELF record is a JSON object with `version`, `host` and `short_message`.
//!
//! GELF 1.1 makes those three mandatory, and `host` must be a string with
//! something in it. With two `host` keys the first counts, because it is the
//! one a lookup finds. A sender that leaves it out is read with
//! `allow_missing_host`.
//!
//! Additional fields carry a leading `_`, which this drops: `_user_id` is
//! written as `user_id`. An additional field named for one of GELF's own,
//! `_host` beside `host`, keeps its `_` so the two stay apart. Chunking and
//! compression are the transport's to undo.
//!
//! The record is read as [`super::ndjson`] reads one, nested to 64 levels
//! and written as the fields it reaches.

use std::ops::Range;

use serde::{Deserialize, Serialize};

use super::ndjson::Ndjson;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, ParseError, Parsed, Parser, quoted_span};
use crate::sub::signature::signature::Signature;

/// A GELF parser's settings, as a chain's `settings` holds them:
///
/// ```yaml
/// gelf:
///   allow_missing_host: true
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct GelfConfig {
    /// Take a message whose `host` is missing, empty or not a string, as a
    /// sender that leaves it out writes one. GELF 1.1 makes `host` mandatory,
    /// so such a message isn't GELF by default. Default false.
    pub allow_missing_host: bool,
}

/// The GELF parser, registered as `gelf`.
#[derive(Debug, Clone)]
pub struct Gelf {
    signature: Signature,
    reader: Ndjson,
    allow_missing_host: bool,
}

impl Default for Gelf {
    fn default() -> Self {
        Self::new()
    }
}

impl Gelf {
    /// A GELF parser that needs `version`, `host` and `short_message`.
    #[must_use]
    pub fn new() -> Self {
        Self::from_config(&GelfConfig::default())
    }

    /// The parser `config` describes. The signature needs the literal keys
    /// `version` and `short_message` and leaves `host` out: the reader decodes
    /// the keys and enforces it, and `auto` moves on to the next candidate when
    /// it rejects a message.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn from_config(config: &GelfConfig) -> Self {
        let signature = Signature::builder()
            .anchored(["{", "\u{feff}{"])
            .all_of([r#""short_message""#, r#""version""#])
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: the GELF literals are non-empty"));
        Self {
            signature,
            reader: Ndjson::gelf(!config.allow_missing_host),
            allow_missing_host: config.allow_missing_host,
        }
    }
}

impl Parser for Gelf {
    fn name(&self) -> &'static str {
        "gelf"
    }

    /// The stock parser needs a `host`.
    fn is_stock(&self) -> bool {
        !self.allow_missing_host
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    /// The signature needs the literal keys, which a JSON escape can spell
    /// another way, so only `auto` goes by it.
    fn gated_by_signature(&self) -> bool {
        false
    }

    fn hands_on_body(&self) -> bool {
        false
    }

    /// A JSON string, over the quotes of the string it replaces. Refused
    /// for a value that isn't UTF-8.
    fn escape_value(
        &self,
        input: &[u8],
        _field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let text = std::str::from_utf8(value).ok()?;
        let span = quoted_span(input, &at, |b| b == b'"').unwrap_or(at);
        serde_json::to_writer(&mut *out, text).ok()?;
        Some(span)
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let trail = input
            .iter()
            .rev()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .count();
        self.reader.read_dialect(&input[..input.len() - trail], out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    #[test]
    fn a_gelf_record_drops_the_additional_field_underscore() {
        let line = br#"{"version":"1.1","host":"web01","short_message":"login failed","level":4,"_user_id":42,"_ctx":{"ip":"10.0.0.1"}}"#;
        let mut out = Fields::new();
        assert_eq!(Gelf::new().parse(line, &mut out).unwrap(), Parsed::Done);
        assert_eq!(&*out.get("short_message").unwrap().bytes, b"login failed");
        assert_eq!(&*out.get("user_id").unwrap().bytes, b"42");
        assert_eq!(&*out.get("ctx.ip").unwrap().bytes, b"10.0.0.1");
        assert!(out.get("_user_id").is_none());
    }

    proptest::proptest! {
        /// A string or number replaced by an escaped value reads back as
        /// written, every other field unchanged.
        #[test]
        fn an_escaped_value_reads_back(
            value in r#"[a-z "\\/\n\t\u{1}\u{e9}]{0,10}"#,
            old in proptest::sample::select(vec![r#""x""#, r#""a\"b""#, "42"]),
        ) {
            let line = format!(
                r#"{{"version":"1.1","host":"h","short_message":"hi","_v":{old},"_n":1}}"#
            );
            let start = line.find(old).unwrap();
            let lent = old.strip_prefix('"').map_or(start..start + old.len(), |_| {
                start + 1..start + old.len() - 1
            });
            let mut text = Vec::new();
            let span = Gelf::new()
                .escape_value(line.as_bytes(), 5, lent, value.as_bytes(), &mut text)
                .unwrap();
            let after = [&line.as_bytes()[..span.start], &text, &line.as_bytes()[span.end..]].concat();
            let mut out = Fields::new();
            proptest::prop_assert_eq!(Gelf::new().parse(&after, &mut out).unwrap(), Parsed::Done);
            proptest::prop_assert_eq!(&*out.get("v").unwrap().bytes, value.as_bytes());
            proptest::prop_assert_eq!(&*out.get("n").unwrap().bytes, b"1");
            proptest::prop_assert_eq!(&*out.get("short_message").unwrap().bytes, b"hi");
        }
    }

    /// The GELF 1.1 specification's example message.
    const SPEC_EXAMPLE: &str = r#"{
  "version": "1.1",
  "host": "example.org",
  "short_message": "A short message that helps you identify what is going on",
  "full_message": "Backtrace here\n\nmore stuff",
  "timestamp": 1385053862.3072,
  "level": 1,
  "_user_id": 9001,
  "_some_info": "foo",
  "_some_env_var": "bar"
}"#;

    fn fields(record: &[u8]) -> (Result<Parsed, ParseError>, Fields<'_>) {
        let mut out = Fields::new();
        let got = Gelf::new().parse(record, &mut out);
        (got, out)
    }

    /// Only JSON's four whitespace bytes may trail a record.
    #[test]
    fn a_record_followed_by_a_form_feed_is_not_read() {
        let record = br#"{"version":"1.1","host":"h","short_message":"hi"}"#;
        for (tail, read) in [
            (&b" \t\r\n"[..], true),
            (b"\x0c", false),
            (b"\n\x0c", false),
        ] {
            let line = [&record[..], tail].concat();
            let (got, out) = fields(&line);
            assert_eq!(matches!(got, Ok(Parsed::Done)), read, "{tail:?}");
            if !read {
                assert_eq!(out.iter().count(), 0, "{tail:?}");
            }
        }
    }

    #[test]
    fn the_specification_example_reads_with_its_additional_fields_bare() {
        let (got, out) = fields(SPEC_EXAMPLE.as_bytes());
        assert_eq!(got.unwrap(), Parsed::Done);
        let names: Vec<&str> = out.iter().map(|(k, _)| k).collect();
        assert_eq!(
            names,
            [
                "version",
                "host",
                "short_message",
                "full_message",
                "timestamp",
                "level",
                "user_id",
                "some_info",
                "some_env_var"
            ]
        );
        assert_eq!(&*out.get("timestamp").unwrap().bytes, b"1385053862.3072");
    }

    /// An additional field named for one of GELF's own keeps its `_`, so
    /// `host` and `_host` are two fields, whatever order they come in.
    #[test]
    fn an_additional_field_named_for_a_gelf_field_keeps_its_underscore() {
        for record in [
            r#"{"version":"1.1","host":"a","short_message":"x","_host":"b","_other":"c"}"#,
            r#"{"_host":"b","_other":"c","version":"1.1","short_message":"x","host":"a"}"#,
        ] {
            let (got, out) = fields(record.as_bytes());
            assert_eq!(got.unwrap(), Parsed::Done);
            assert_eq!(&*out.get("host").unwrap().bytes, b"a", "{record}");
            assert_eq!(&*out.get("_host").unwrap().bytes, b"b", "{record}");
            assert_eq!(&*out.get("other").unwrap().bytes, b"c", "{record}");
        }
        let (_, out) =
            fields(br#"{"version":"1.1","host":"h","short_message":"x","_":1,"_a.b":2}"#);
        assert_eq!(&*out.get("_").unwrap().bytes, b"1");
        assert_eq!(&*out.get(r#"["a.b"]"#).unwrap().bytes, b"2");
    }

    /// Not GELF: no `version`, `host` or `short_message`, or no JSON. Nothing
    /// is written, and nothing a failed read wrote stays.
    #[test]
    fn a_record_that_is_not_a_gelf_message_writes_nothing() {
        for record in [
            &br#"{"version":"1.1","host":"h","_a":1}"#[..],
            br#"{"host":"h","short_message":"x","_a":1}"#,
            br#"{"version":"1.1","host":"h","short_message":"x","_a":"#,
            br#"{"version":"1.1","host":"h","short_message":"x"} {"#,
            br#"[{"version":"1.1","host":"h","short_message":"x"}]"#,
            b"",
        ] {
            let (got, out) = fields(record);
            assert_eq!(
                got.unwrap(),
                Parsed::NoMatch,
                "{}",
                String::from_utf8_lossy(record)
            );
            assert!(out.is_empty());
        }
    }

    /// A record nested past the bound is a limit error, never a stack overflow:
    /// on a worker's 2 MiB stack, where recursion per level would fall over.
    #[test]
    fn deep_nesting_is_a_limit_not_a_stack_overflow() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                for (open, close) in [("[", "]"), (r#"{"a":"#, "}")] {
                    let levels = 100_000;
                    let record = format!(
                        r#"{{"version":"1.1","host":"h","short_message":"x","_a":{}1{}}}"#,
                        open.repeat(levels),
                        close.repeat(levels)
                    );
                    let (got, out) = fields(record.as_bytes());
                    assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
                    assert!(out.is_empty());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// GELF 1.1 makes `host` mandatory: a string with something in it, at
    /// the root, however the key is spelled. A message without one isn't GELF
    /// until `allow_missing_host` takes it.
    #[test]
    fn a_message_needs_a_host_that_is_a_nonempty_string() {
        let lenient = Gelf::from_config(&GelfConfig {
            allow_missing_host: true,
        });
        let rows: [(&str, bool); 18] = [
            (
                r#"{"version":"1.1","host":"web01","short_message":"x"}"#,
                true,
            ),
            (r#"{"host":"h","version":"1.1","short_message":"x"}"#, true),
            (
                r#"{"version":"1.1","ho\u0073t":"web01","short_message":"x"}"#,
                true,
            ),
            (
                r#"{"version":"1.1","host":"","host":"h","short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","host":"h","host":"","short_message":"x"}"#,
                true,
            ),
            (
                r#"{"version":"1.1","host":5,"host":"h","short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","host":"h","host":5,"short_message":"x"}"#,
                true,
            ),
            (
                r#"{"version":"1.1","ho\u0073t":"","host":"h","short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","host":"h","ho\u0073t":"","short_message":"x"}"#,
                true,
            ),
            (r#"{"version":"1.1","short_message":"x"}"#, false),
            (r#"{"version":"1.1","host":"","short_message":"x"}"#, false),
            (r#"{"version":"1.1","host":5,"short_message":"x"}"#, false),
            (
                r#"{"version":"1.1","host":true,"short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","host":null,"short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","host":["web01"],"short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","host":{"name":"web01"},"short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","_host":"web01","short_message":"x"}"#,
                false,
            ),
            (
                r#"{"version":"1.1","a":{"host":"web01"},"short_message":"x"}"#,
                false,
            ),
        ];
        for (record, host) in rows {
            let (got, out) = fields(record.as_bytes());
            let want = if host { Parsed::Done } else { Parsed::NoMatch };
            assert_eq!(got.unwrap(), want, "{record}");
            assert_eq!(out.is_empty(), !host, "{record}");
            assert!(
                Gelf::new().signature().may_match(record.as_bytes()),
                "{record}"
            );
            // The lenient parser takes every one that has the other two.
            let mut kept = Fields::new();
            let lenient_got = lenient.parse(record.as_bytes(), &mut kept).unwrap();
            assert_eq!(lenient_got, Parsed::Done, "{record}");
            assert!(lenient.signature().may_match(record.as_bytes()), "{record}");
        }
        assert!(Gelf::new().is_stock());
        assert!(!lenient.is_stock());
    }

    /// `auto` finds a message by the literal keys `version` and
    /// `short_message`. The reader decodes an escaped spelling of either, so a
    /// chain that names `gelf` takes it.
    #[test]
    fn escaped_version_and_short_message_keys_read_through_a_named_chain() {
        let record = r#"{"vers\u0069on":"1.1","host":"web01","short_\u006dessage":"x","_f":1}"#;
        let (got, out) = fields(record.as_bytes());
        assert_eq!(got.unwrap(), Parsed::Done, "{record}");
        assert_eq!(&*out.get("short_message").unwrap().bytes, b"x");
        assert_eq!(&*out.get("f").unwrap().bytes, b"1");
        assert!(!Gelf::new().signature().may_match(record.as_bytes()));
    }

    #[test]
    fn plain_json_is_not_gelf() {
        let mut out = Fields::new();
        let line = br#"{"msg":"x","version":"1"}"#;
        assert_eq!(Gelf::new().parse(line, &mut out).unwrap(), Parsed::NoMatch);
        assert!(out.is_empty());
        assert!(!Gelf::new().signature().may_match(line));
    }
}
