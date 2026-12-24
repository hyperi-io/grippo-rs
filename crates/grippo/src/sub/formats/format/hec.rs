// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/hec.rs
// Purpose:   The HEC parser: Splunk HTTP Event Collector events
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Splunk HEC event is a JSON object with an `event` and one more key.
//!
//! Every key is one of the envelope's: `time`, `host`, `source`, `sourcetype`,
//! `index`, `fields` or `event`. A key outside it makes the object plain JSON,
//! so a log that happens to hold an `event` is left to [`super::ndjson`].
//! A source that knows it sends HEC names the parser with
//! [`HecConfig::lenient`], and any object with an `event` is HEC: a key
//! outside the envelope is read past and writes nothing.
//!
//! The record is written as the event it carries:
//!
//! - An `event` that is an object has its keys written at the root, with no
//!   `event.` in front.
//! - An `event` that is a string or number is written as `message`, and is the
//!   body the parser hands on, so a syslog or CEF line inside it is read next.
//! - `host`, `source`, `sourcetype`, `index` and `time` are written at the
//!   root, `time` under HEC's own name.
//! - `fields` is flattened to the root, with no `fields.` in front.
//!
//! A name the event wrote is never written again, and between the envelope's
//! own keys the first in the record wins. An `event` of any other kind is
//! written under `event` as [`super::ndjson`] writes it.
//!
//! The record is read as [`super::ndjson`] reads one, nested to 64 levels, in
//! one pass and in the order it holds its keys. A record whose names that
//! pass can't settle is read again with the event first.

use serde::{Deserialize, Serialize};

use super::ndjson::Ndjson;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// A HEC parser's settings, as a chain's `settings` holds them:
///
/// ```yaml
/// hec:
///   lenient: true
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct HecConfig {
    /// Take any object with an `event` as HEC, for a source known to send
    /// it. A key outside the envelope, such as a `channel`, is skipped and
    /// writes nothing, and an `event` with no other key is HEC. Default
    /// false: the envelope's keys alone, and `event` with one more.
    pub lenient: bool,
}

/// The HEC parser, registered as `hec`.
#[derive(Debug, Clone)]
pub struct Hec {
    signature: Signature,
    reader: Ndjson,
    lenient: bool,
}

impl Default for Hec {
    fn default() -> Self {
        Self::new()
    }
}

impl Hec {
    /// A HEC parser. Its signature needs the key `event`, spelt out or with an
    /// escape, and the reader enforces the rest of the envelope, so `auto`
    /// moves on to `ndjson` when it rejects a record.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn new() -> Self {
        Self::from_config(&HecConfig::default())
    }

    /// The parser `config` describes. Its signature needs the key `event`
    /// under every setting.
    ///
    /// # Panics
    ///
    /// Never: the signature's literals are fixed and non-empty.
    #[must_use]
    pub fn from_config(config: &HecConfig) -> Self {
        let signature = Signature::builder()
            .anchored(["{", "\u{feff}{"])
            .json_keys(["event"])
            .build()
            .unwrap_or_else(|_| unreachable!("invariant: the HEC literals are non-empty"));
        Self {
            signature,
            reader: Ndjson::hec(config.lenient),
            lenient: config.lenient,
        }
    }
}

impl Parser for Hec {
    fn name(&self) -> &'static str {
        "hec"
    }

    /// The stock settings: the envelope's keys alone.
    fn is_stock(&self) -> bool {
        !self.lenient
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    /// A lenient parser reads past keys that aren't HEC's, so it is only named.
    fn detectable(&self) -> bool {
        !self.lenient
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    /// The reader rejects a record that isn't HEC, so a chain that names it
    /// skips the signature.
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
    use proptest::strategy::Strategy as _;

    use super::*;
    use crate::sub::parser::parse::Fields;

    /// What a read made of `record`, and each field it wrote as a name and
    /// its text.
    fn read(record: &str) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        read_with(&Hec::new(), record)
    }

    fn lenient() -> Hec {
        Hec::from_config(&HecConfig { lenient: true })
    }

    fn read_with(
        parser: &Hec,
        record: &str,
    ) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        let got = parser.parse(record.as_bytes(), &mut out);
        let written = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (got, written)
    }

    /// Each row is a record and the fields it writes, in order: the keys as the
    /// record holds them, none under a name the event or an earlier key took.
    /// A record the one pass can't settle writes the event first.
    #[test]
    fn an_event_is_written_as_the_record_it_carries() {
        let rows: &[(&str, &[(&str, &str)])] = &[
            // An object event at the root, the envelope's keys after it,
            // `fields` flattened.
            (
                r#"{"host":"h","time":1700000000.5,"event":{"a":1,"b":{"c":"x"}},"fields":{"f":"v","g":{"h":2}}}"#,
                &[
                    ("a", "1"),
                    ("b.c", "x"),
                    ("host", "h"),
                    ("time", "1700000000.5"),
                    ("f", "v"),
                    ("g.h", "2"),
                ],
            ),
            // A string and a number event are `message`.
            (
                r#"{"event":"disk full","host":"h"}"#,
                &[("message", "disk full"), ("host", "h")],
            ),
            (
                r#"{"event":42,"index":"i"}"#,
                &[("message", "42"), ("index", "i")],
            ),
            // `fields` that name the event's keys lose them, a subtree too,
            // whichever comes first in the record.
            (
                r#"{"fields":{"a":9,"c":3,"b":{"x":1}},"event":{"a":1,"b":2}}"#,
                &[("a", "1"), ("b", "2"), ("c", "3")],
            ),
            (
                r#"{"event":"x","fields":{"message":"m","k":1}}"#,
                &[("message", "x"), ("k", "1")],
            ),
            // Metadata that names an event key loses it.
            (
                r#"{"host":"h","source":"s","event":{"host":"e"}}"#,
                &[("host", "e"), ("source", "s")],
            ),
            // `fields` alone beside the event.
            (
                r#"{"event":"x","fields":{"a":1,"b":"y"}}"#,
                &[("message", "x"), ("a", "1"), ("b", "y")],
            ),
            // Between the envelope's own keys the first in the record wins.
            (
                r#"{"host":"h","fields":{"host":"f","k":1},"event":"x"}"#,
                &[("host", "h"), ("k", "1"), ("message", "x")],
            ),
            (
                r#"{"host":"a","host":"b","event":"x"}"#,
                &[("host", "a"), ("message", "x")],
            ),
            // An `event` in the event stays `event`.
            (
                r#"{"event":{"event":"inner"},"host":"h"}"#,
                &[("event", "inner"), ("host", "h")],
            ),
            // Any other kind of event is written as `ndjson` writes it.
            (
                r#"{"event":[1,2],"host":"h"}"#,
                &[("event", "1"), ("event", "2"), ("host", "h")],
            ),
            (r#"{"event":null,"host":"h"}"#, &[("host", "h")]),
            // An event written under `event` keeps the name from `fields`.
            (
                r#"{"fields":{"event":"shadow","k":1},"event":true}"#,
                &[("event", "true"), ("k", "1")],
            ),
            (
                r#"{"event":[1,2],"fields":{"event":"shadow"}}"#,
                &[("event", "1"), ("event", "2")],
            ),
            (
                r#"{"event":{},"fields":{"event":"shadow"}}"#,
                &[("event", "{}")],
            ),
            // A name `fields` repeats is a list, as `ndjson` has it.
            (
                r#"{"event":"ok","fields":{"x":1,"x":2}}"#,
                &[("message", "ok"), ("x", "1"), ("x", "2")],
            ),
            (
                r#"{"event":"x","fields":"y"}"#,
                &[("message", "x"), ("fields", "y")],
            ),
            // A key with a dot is quoted, as `ndjson` quotes it.
            (
                r#"{"event":"x","fields":{"otel.log.name":"0_0_0"}}"#,
                &[("message", "x"), (r#"["otel.log.name"]"#, "0_0_0")],
            ),
        ];
        for (record, want) in rows {
            let (got, written) = read(record);
            assert!(got.is_ok_and(|p| p != Parsed::NoMatch), "{record}");
            let want: Vec<(String, String)> = want
                .iter()
                .map(|&(n, v)| (n.to_owned(), v.to_owned()))
                .collect();
            assert_eq!(written, want, "{record}");
        }
    }

    /// A string or number event is the body the parser hands on: a range of
    /// the record when it has no escape, and its bytes unescaped when it has.
    #[test]
    fn a_string_or_number_event_is_the_body() {
        let record = r#"{"host":"h","event":"<13>Nov  6 08:01:02 fw01 sshd: up","index":"i"}"#;
        let (got, _) = read(record);
        let Ok(Parsed::Body { span, format: None }) = got else {
            panic!("{got:?}");
        };
        assert_eq!(&record[span], "<13>Nov  6 08:01:02 fw01 sshd: up");

        let record = r#"{"event":42,"host":"h"}"#;
        let (got, _) = read(record);
        let Ok(Parsed::Body { span, .. }) = got else {
            panic!("{got:?}");
        };
        assert_eq!(&record[span], "42");

        let (got, written) = read(r#"{"event":"say \"hi\"\n","host":"h"}"#);
        let Ok(Parsed::Decoded(body)) = got else {
            panic!("{got:?}");
        };
        assert_eq!(body.bytes(), b"say \"hi\"\n");
        assert_eq!(
            written[0],
            ("message".to_owned(), "say \"hi\"\n".to_owned())
        );

        for record in [
            r#"{"event":{"a":1},"host":"h"}"#,
            r#"{"event":[1],"host":"h"}"#,
            r#"{"event":null,"host":"h"}"#,
        ] {
            assert_eq!(read(record).0.unwrap(), Parsed::Done, "{record}");
        }
    }

    /// The reader confirms after the root's last key: `event` and one more
    /// key, all of them the envelope's. Anything else is no match with nothing
    /// written, though the signature nominates every row.
    #[test]
    fn a_record_is_hec_by_the_keys_of_its_root() {
        let rows: &[(&str, bool)] = &[
            (r#"{"event":"x"}"#, false),
            (r#"{"event":"x","event":"y"}"#, false),
            (r#"{"event":"x","foo":1}"#, false),
            (r#"{"event":"x","host":"h","foo":1}"#, false),
            (r#"{"foo":1,"event":"x","host":"h"}"#, false),
            (r#"{"event":{"host":"h"},"foo":{"host":"h"}}"#, false),
            (r#"{"event":"x","host":"h"}"#, true),
            (r#"{"host":"h","event":"x"}"#, true),
            (r#"{"event":{"foo":1},"host":"h"}"#, true),
            (r#"{"event":"x","fields":{"foo":1}}"#, true),
            (r#"{ "event" : "x" , "host" : "h" } "#, true),
        ];
        for &(record, hec) in rows {
            let (got, written) = read(record);
            assert!(
                Hec::new().signature().may_match(record.as_bytes()),
                "{record}"
            );
            assert_eq!(got.unwrap() != Parsed::NoMatch, hec, "{record}");
            assert_eq!(written.is_empty(), !hec, "{record}");
        }
        let (got, _) = read(r#"{"host":"h","fields":{"a":1}}"#);
        assert_eq!(got.unwrap(), Parsed::NoMatch, "no event");
    }

    /// Not JSON, or not an object: no match, nothing written.
    #[test]
    fn broken_or_non_object_input_is_no_match() {
        for record in [
            r#"{"event":"x","host":"#,
            r#"{"event":"x","host":"h"} {"#,
            r#"["event","host"]"#,
            r#"{"event":"x","host":}"#,
            "",
        ] {
            let (got, written) = read(record);
            assert_eq!(got.unwrap(), Parsed::NoMatch, "{record}");
            assert!(written.is_empty(), "{record}");
        }
    }

    /// A lenient parser takes any object with an `event`: a key outside the
    /// envelope is read past, `event` alone is enough, and the envelope's own
    /// keys write as they do for the default. Each row is a record, what the
    /// default parser makes of it, and what the lenient one writes.
    #[test]
    fn a_lenient_parser_takes_any_object_with_an_event() {
        // The default's fields, or `None` for no match.
        type Want = Option<&'static [(&'static str, &'static str)]>;
        assert!(Hec::new().detectable() && !lenient().detectable());
        let rows: &[(&str, Want, Want)] = &[
            (
                r#"{"event":"x","channel":"c"}"#,
                None,
                Some(&[("message", "x")]),
            ),
            (r#"{"event":"x"}"#, None, Some(&[("message", "x")])),
            (
                r#"{"channel":{"a":1},"event":{"b":2},"host":"h"}"#,
                None,
                Some(&[("b", "2"), ("host", "h")]),
            ),
            (
                r#"{"event":"x","host":"h","foo":[1,{"event":"y"}],"fields":{"k":1}}"#,
                None,
                Some(&[("message", "x"), ("host", "h"), ("k", "1")]),
            ),
            // Rows the default takes read the same.
            (
                r#"{"host":"h","event":{"a":1},"fields":{"f":"v"}}"#,
                Some(&[("a", "1"), ("host", "h"), ("f", "v")]),
                Some(&[("a", "1"), ("host", "h"), ("f", "v")]),
            ),
            // No `event` at the root is no match under either.
            (r#"{"host":"h","foo":1}"#, None, None),
            (r#"{"foo":{"event":"x"},"host":"h"}"#, None, None),
            (r"{}", None, None),
        ];
        let owned = |rows: Want| {
            rows.map(|r| {
                r.iter()
                    .map(|&(n, v)| (n.to_owned(), v.to_owned()))
                    .collect::<Vec<_>>()
            })
        };
        for &(record, strict, loose) in rows {
            for (parser, want) in [(Hec::new(), strict), (lenient(), loose)] {
                let (got, written) = read_with(&parser, record);
                if let Some(want) = owned(want) {
                    assert!(got.is_ok_and(|p| p != Parsed::NoMatch), "{record}");
                    assert_eq!(written, want, "{record}");
                } else {
                    assert_eq!(got.unwrap(), Parsed::NoMatch, "{record}");
                    assert!(written.is_empty(), "{record}");
                }
            }
        }
    }

    /// The lenient parser still refuses what isn't a JSON object, and still
    /// stops at the nesting bound.
    #[test]
    fn a_lenient_parser_keeps_the_limits() {
        for record in [r#"{"event":"x","host":"#, r#"["event"]"#, "", "event"] {
            let (got, written) = read_with(&lenient(), record);
            assert_eq!(got.unwrap(), Parsed::NoMatch, "{record}");
            assert!(written.is_empty(), "{record}");
        }
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let deep = "[".repeat(100_000);
                let record = format!(r#"{{"event":"x","channel":{{"a":{deep}1}}}}"#);
                let (got, written) = read_with(&lenient(), &record);
                assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
                assert!(written.is_empty(), "{written:?}");
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Real events, from the exporter's own test data, read the same under
    /// either parser, and with a key outside the envelope added the lenient
    /// one writes what it wrote before.
    #[test]
    fn real_events_read_the_same_with_a_foreign_key_added() {
        let bytes = grippo_testkit::corpus::file_bytes(
            "otel-hec-events",
            "exporter/splunkhecexporter/testdata/hec_log_event.json",
        );
        let event = std::str::from_utf8(&bytes).unwrap();
        let (got, strict) = read(event);
        assert!(got.is_ok_and(|p| p != Parsed::NoMatch));
        assert_eq!(
            format!("{:?}", read_with(&lenient(), event)),
            format!("{:?}", read(event))
        );
        let (_, with_channel) = read(&event.replacen('{', r#"{"channel":"c","#, 1));
        assert!(with_channel.is_empty(), "the default refuses the key");
        let added = event.replacen('{', r#"{"channel":"c","#, 1);
        let (got, loose) = read_with(&lenient(), &added);
        assert!(got.is_ok_and(|p| p != Parsed::NoMatch));
        assert_eq!(loose, strict);

        // Every event of two real captures reads the same under both.
        let mut events = 0;
        for file in ["hec-a-bare-single.ndjson", "hec-b-fields-single.ndjson"] {
            let bytes = grippo_testkit::corpus::file_bytes("lab-hec", file);
            for (at, line) in grippo_testkit::corpus::lines(&bytes) {
                let line = std::str::from_utf8(line).unwrap();
                let (got, written) = read(line);
                assert!(got.is_ok_and(|p| p != Parsed::NoMatch), "{file}:{at}");
                assert_eq!(
                    format!("{:?}", read_with(&lenient(), line)),
                    format!("{:?}", read(line)),
                    "{file}:{at}"
                );
                assert!(!written.is_empty(), "{file}:{at}");
                events += 1;
            }
        }
        assert_eq!(events, 770);
    }

    /// The reader decodes an escaped `event` key, and the signature matches it.
    #[test]
    fn an_escaped_event_key_is_read_and_matched() {
        let record = r#"{"ev\u0065nt":"x","host":"h"}"#;
        let (got, written) = read(record);
        assert!(matches!(got, Ok(Parsed::Body { .. })), "{got:?}");
        assert_eq!(written[0].0, "message");
        assert!(Hec::new().signature().may_match(record.as_bytes()));
    }

    /// A record nested past the bound is a limit error, never a stack
    /// overflow, in the event and in `fields`.
    #[test]
    fn deep_nesting_is_a_limit_not_a_stack_overflow() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let deep = "[".repeat(100_000);
                for record in [
                    format!(r#"{{"event":{{"a":{deep}1}},"host":"h"}}"#),
                    format!(r#"{{"event":"x","fields":{{"a":{deep}1}}}}"#),
                ] {
                    let (got, written) = read(&record);
                    assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
                    assert!(written.is_empty(), "{written:?}");
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// What the two-walk read makes of `record`.
    fn read_exact(
        record: &str,
        lenient: bool,
    ) -> (Result<Parsed, ParseError>, Vec<(String, String)>) {
        let mut out = Fields::new();
        let got = Ndjson::hec(lenient).read_hec_exact(record.as_bytes(), &mut out);
        let written = out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (got, written)
    }

    /// The one pass and the two-walk read write the same fields, the one pass
    /// in the record's order, and hand on the same body.
    fn agree(record: &str, lenient: bool) -> Result<(), String> {
        let parser = Hec::from_config(&HecConfig { lenient });
        let (one, mut one_fields) = read_with(&parser, record);
        let (two, mut two_fields) = read_exact(record, lenient);
        one_fields.sort();
        two_fields.sort();
        if format!("{one:?}") != format!("{two:?}") || one_fields != two_fields {
            return Err(format!(
                "{record}\n one pass {one:?} {one_fields:?}\n two walks {two:?} {two_fields:?}"
            ));
        }
        Ok(())
    }

    /// Records whose names the one pass settles, and ones it hands to the
    /// two-walk read: an earlier key the event's names collide with, `fields`
    /// beside an event that is an object, a second event.
    const SETTLED_AND_HANDED_ON: &[&str] = &[
        r#"{"event":"x","host":"h","fields":{"a":1,"message":"m"}}"#,
        r#"{"host":"h","source":"s","event":"x","index":"i","fields":{"k":1}}"#,
        r#"{"fields":{"host":"f"},"host":"h","event":"x"}"#,
        r#"{"host":"h","fields":{"host":"f"},"event":"x"}"#,
        r#"{"fields":{"message":"m"},"event":"x"}"#,
        r#"{"fields":{"a":1},"event":{"b":2},"host":"h"}"#,
        r#"{"fields":{"a":1},"event":{"a":2},"host":"h"}"#,
        r#"{"fields":{"host":"f"},"event":{"a":2},"host":"h"}"#,
        r#"{"host":"h","event":{"a":2,"b":{"c":3}}}"#,
        r#"{"host":"h","event":{"host":"e"}}"#,
        r#"{"event":{"host":"e"},"host":"h","fields":{"host":"f"}}"#,
        r#"{"event":{"a":1},"fields":{"a":2,"b":3}}"#,
        r#"{"event":{"a":1},"fields":{"host":"f","b":3}}"#,
        r#"{"event":{"a":1,"a":2},"host":"h"}"#,
        r#"{"event":"x","event":"y","host":"h"}"#,
        r#"{"event":{"message":"m"},"host":"h","fields":{"message":"f"}}"#,
        r#"{"event":{},"fields":{"a":1}}"#,
        r#"{"event":"x","time":1,"time":2,"fields":{"time":3}}"#,
        r#"{"event":"x","fields":{"fields":1,"event":2},"host":"h"}"#,
        r#"{"event":{"event":1},"fields":{"event":2}}"#,
        r#"{"event":true,"fields":{"event":2,"x":1}}"#,
        r#"{"fields":{"event":2},"event":[1]}"#,
        r#"{"fields":{"event":2},"event":{}}"#,
        r#"{"fields":{"event":2},"event":null}"#,
        r#"{"event":"ok","fields":{"x":1,"x":2,"host":1,"host":2}}"#,
        r#"{"event":{"a":1},"fields":{"x":1,"x":2,"a":3},"fields":{"x":4}}"#,
        r#"{"host":"h","foo":1,"event":"x"}"#,
        r#"{"event":42,"fields":{"message":1},"index":"i"}"#,
    ];

    #[test]
    fn the_one_pass_and_the_two_walk_reads_agree() {
        let wrong: Vec<String> = SETTLED_AND_HANDED_ON
            .iter()
            .flat_map(|record| [false, true].map(|lenient| agree(record, lenient)))
            .filter_map(Result::err)
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    proptest::proptest! {
        /// Any envelope of distinct root keys in any order, over events of
        /// every kind and `fields` that share names with them.
        #[test]
        fn the_one_pass_and_the_two_walk_reads_agree_on_any_envelope(
            keys in proptest::sample::subsequence(
                vec!["event", "host", "time", "source", "sourcetype", "index", "fields", "message", "foo"],
                1..=9,
            ).prop_shuffle(),
            values in proptest::collection::vec(value(), 9),
            lenient in proptest::bool::ANY,
        ) {
            let members: Vec<String> = keys
                .iter()
                .zip(&values)
                .map(|(key, value)| format!(r#""{key}":{value}"#))
                .collect();
            let record = format!("{{{}}}", members.join(","));
            proptest::prop_assert!(
                agree(&record, lenient).is_ok(),
                "{:?}",
                agree(&record, lenient)
            );
        }
    }

    /// A JSON value: a scalar, an array, or an object whose distinct keys
    /// include the names the envelope writes.
    fn value() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let scalar = prop_oneof![
            Just(r#""s""#.to_owned()),
            Just(r#""say \"hi\"""#.to_owned()),
            Just("7".to_owned()),
            Just("true".to_owned()),
            Just("null".to_owned()),
            Just("[1,2]".to_owned()),
        ];
        let object = proptest::sample::subsequence(
            vec![
                "a", "b", "host", "time", "message", "index", "event", "fields",
            ],
            0..=5,
        )
        .prop_shuffle()
        .prop_flat_map({
            let scalar = scalar.clone();
            move |keys| {
                proptest::collection::vec(scalar.clone(), keys.len()).prop_map(move |values| {
                    let members: Vec<String> = keys
                        .iter()
                        .zip(values)
                        .map(|(key, value)| format!(r#""{key}":{value}"#))
                        .collect();
                    format!("{{{}}}", members.join(","))
                })
            }
        });
        prop_oneof![3 => scalar, 2 => object]
    }
}
