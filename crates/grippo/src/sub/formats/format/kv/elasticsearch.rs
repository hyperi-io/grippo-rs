// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/kv/elasticsearch.rs
// Purpose:   The Elasticsearch kv processor's reading of a line
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`KvReading::Elasticsearch`]: a line split on `field_split`, each part
//! split once on `value_split`, as the Elasticsearch `kv` processor splits it.

#[cfg(feature = "format-kv-patterns")]
use std::sync::Arc;

use memchr::memmem;

use super::{Delimiters, Kv, KvConfig, KvConfigError, KvEscapes, KvReading, KvWhitespace};
#[cfg(feature = "format-kv-patterns")]
use super::{Record, SEARCH_BUDGET, esregex};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed};

const NO_SEPARATOR: &str = "a part with no separator";

/// What a regex delimiter's search is charged to, for one line.
#[cfg(feature = "format-kv-patterns")]
type Reach<'r, 'i> = Option<&'r Record<'i>>;
/// A line has no regex delimiter to charge without the feature.
#[cfg(not(feature = "format-kv-patterns"))]
type Reach<'r, 'i> = Option<&'r std::marker::PhantomData<&'i ()>>;

/// `field_split` or `value_split`: literal text, or a Java regex.
#[derive(Debug, Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "the literal finder stays inline, as it was before regex delimiters, and Es is boxed whole"
)]
enum Delim {
    Literal(memmem::Finder<'static>),
    #[cfg(feature = "format-kv-patterns")]
    Regex(Arc<esregex::Delimiter>),
}

impl Delim {
    fn literal(text: &str) -> Self {
        Self::Literal(memmem::Finder::new(text.as_bytes()).into_owned())
    }

    /// `pattern`, the Java regex of `which`.
    #[cfg(feature = "format-kv-patterns")]
    fn regex(which: &'static str, pattern: &str) -> Result<Self, KvConfigError> {
        Ok(Self::Regex(Arc::new(esregex::Delimiter::new(
            which, pattern,
        )?)))
    }

    #[cfg(not(feature = "format-kv-patterns"))]
    const fn regex(_: &'static str, _: &str) -> Result<Self, KvConfigError> {
        Err(KvConfigError::PatternsOff)
    }

    const fn is_regex(&self) -> bool {
        !matches!(self, Self::Literal(_))
    }

    /// The first match in `h[from..hi]` as start and end, with a lookbehind
    /// reading back to `lo`.
    #[inline]
    #[cfg_attr(
        not(feature = "format-kv-patterns"),
        allow(
            unused_variables,
            clippy::unnecessary_wraps,
            reason = "only a regex delimiter reads the arguments and fails"
        )
    )]
    fn find(
        &self,
        reach: Reach<'_, '_>,
        h: &[u8],
        lo: usize,
        from: usize,
        hi: usize,
    ) -> Result<Option<(usize, usize)>, ParseError> {
        match self {
            Self::Literal(f) => Ok(f
                .find(&h[from..hi])
                .map(|n| (from + n, from + n + f.needle().len()))),
            #[cfg(feature = "format-kv-patterns")]
            Self::Regex(d) => {
                let rec = reach.unwrap_or_else(|| {
                    unreachable!("invariant: a line with a regex delimiter has a record")
                });
                d.find(rec, lo, from, hi)
            }
        }
    }
}

/// The `field_split` and `value_split`.
#[derive(Debug, Clone)]
pub(super) struct Es {
    pair: Delim,
    separator: Delim,
    /// A delimiter is a regex, so a line is searched under a budget.
    regex: bool,
    strip_brackets: bool,
}

impl Es {
    /// The delimiters of `config`, or why the reading can't take it.
    fn new(config: &KvConfig) -> Result<Self, KvConfigError> {
        if config.pair.is_none() && config.pair_pattern.is_none() {
            return Err(KvConfigError::ElasticsearchReading {
                why: "needs a pair delimiter, as field_split is required",
            });
        }
        if config.pair.as_deref() == Some("") || config.separator.is_empty() {
            return Err(KvConfigError::Separators);
        }
        if config.whitespace != KvWhitespace::Lenient {
            return Err(KvConfigError::WhitespaceReading);
        }
        if config.escapes != KvEscapes::Basic {
            return Err(KvConfigError::EscapesReading);
        }
        if config.next_key || config.escape.is_some() {
            return Err(KvConfigError::PatternReading);
        }
        if config.standalone {
            return Err(KvConfigError::ElasticsearchReading {
                why: "takes no standalone key: a part with no separator fails the line",
            });
        }
        if config.quote != '"' || !config.extra_quotes.is_empty() {
            return Err(KvConfigError::ElasticsearchReading {
                why: "has no quotes",
            });
        }
        let pair = match config.pair_pattern.as_deref() {
            Some(pattern) => Delim::regex("pair_pattern", pattern)?,
            None => Delim::literal(config.pair.as_deref().unwrap_or_default()),
        };
        let separator = match config.separator_pattern.as_deref() {
            Some(pattern) => Delim::regex("separator_pattern", pattern)?,
            None => Delim::literal(&config.separator),
        };
        Ok(Self {
            regex: pair.is_regex() || separator.is_regex(),
            pair,
            separator,
            strip_brackets: config.strip_brackets,
        })
    }

    /// The budget of a search of `input`, where a delimiter is a regex.
    #[cfg(feature = "format-kv-patterns")]
    fn record<'i>(&self, input: &'i [u8]) -> Option<Record<'i>> {
        self.regex.then(|| Record {
            input,
            quotes: Vec::new(),
            escape: None,
            budget: std::cell::Cell::new(input.len().saturating_mul(SEARCH_BUDGET)),
        })
    }

    #[cfg(not(feature = "format-kv-patterns"))]
    #[allow(
        clippy::unused_self,
        reason = "the regex build's method has a use for it"
    )]
    const fn record<'i>(&self, _: &'i [u8]) -> Option<std::marker::PhantomData<&'i ()>> {
        None
    }

    /// One line under [`KvReading::Elasticsearch`]. A failure rolls back what
    /// it wrote. Out of line, so `parse_record` stays small enough to inline
    /// the pairs readings.
    #[inline(never)]
    pub(super) fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let mark = out.mark();
        let mut wrote = false;
        let read = if let Ok(text) = std::str::from_utf8(input) {
            out.input_text(text);
            let rec = self.record(input);
            self.read(text, rec.as_ref(), &mut |name, head, tail| {
                wrote = true;
                if tail.is_empty() {
                    out.field(name, FieldValue::borrowed(head.as_bytes(), Hint::Text));
                } else {
                    join(out, name, head, tail);
                }
            })
        } else {
            let text = String::from_utf8_lossy(input);
            let rec = self.record(text.as_bytes());
            self.read(&text, rec.as_ref(), &mut |name, head, tail| {
                wrote = true;
                if tail.is_empty() {
                    out.field_copy(name, head.as_bytes(), Hint::Text);
                } else {
                    join(out, name, head, tail);
                }
            })
        };
        match read {
            Ok(()) if wrote => Ok(Parsed::Done),
            Ok(()) => Ok(Parsed::NoMatch),
            Err(failure) => {
                out.rollback(mark);
                Err(match failure {
                    ParseError::Malformed { offset, reason } => ParseError::Malformed {
                        offset: offset.min(input.len()),
                        reason,
                    },
                    other => other,
                })
            }
        }
    }

    /// Each pair of `text` through `emit` as a key and a value in two parts,
    /// the second empty unless `strip_brackets` left a line terminator after
    /// the value's end, or where the line stopped reading.
    ///
    /// Java's `String.split` gives the parts: a match at the start leaves an
    /// empty first part, none at all leaves the text whole, and the empty
    /// parts at the end are dropped.
    fn read<'s>(
        &self,
        text: &'s str,
        reach: Reach<'_, '_>,
        emit: &mut impl FnMut(&str, &'s str, &'s str),
    ) -> Result<(), ParseError> {
        let h = text.as_bytes();
        let failed = |offset, reason| ParseError::Malformed { offset, reason };
        let mut start = 0;
        let mut split = false;
        // The first empty part, which fails the line when a part follows it.
        let mut empty = None;
        loop {
            let found = self.pair.find(reach, h, 0, start, h.len())?;
            let end = found.map_or(h.len(), |(at, _)| at);
            if start == end {
                if !split && found.is_none() {
                    return Err(failed(0, NO_SEPARATOR));
                }
                empty.get_or_insert(start);
            } else {
                if let Some(at) = empty {
                    return Err(failed(at, "an empty part before another"));
                }
                self.pair_of(text, reach, start, end, emit)?;
            }
            let Some((_, next)) = found else {
                return Ok(());
            };
            start = next;
            split = true;
        }
    }

    /// The part `text[a..b]` split at its first separator.
    fn pair_of<'s>(
        &self,
        text: &'s str,
        reach: Reach<'_, '_>,
        a: usize,
        b: usize,
        emit: &mut impl FnMut(&str, &'s str, &'s str),
    ) -> Result<(), ParseError> {
        let Some((at, next)) = self.separator.find(reach, text.as_bytes(), a, a, b)? else {
            return Err(ParseError::Malformed {
                offset: a,
                reason: NO_SEPARATOR,
            });
        };
        if at > a {
            let value = &text[next..b];
            let (head, tail) = if self.strip_brackets {
                strip_brackets(value)
            } else {
                (value, "")
            };
            emit(&text[a..at], head, tail);
        }
        Ok(())
    }
}

/// `value` as the processor's `(^[\(\[<"'])|([\]\)>"']$)` leaves it, in two
/// parts: a leading `(`, `[`, `<`, `"` or `'` and a trailing `]`, `)`, `>`, `"`
/// or `'` come off, each alone. Java's `$` also matches before a final line
/// terminator, which stays as the second part.
fn strip_brackets(value: &str) -> (&str, &str) {
    let body = value
        .strip_prefix(['(', '[', '<', '"', '\''])
        .unwrap_or(value);
    let end = body.len() - terminator_len(body);
    body[..end]
        .strip_suffix([']', ')', '>', '"', '\''])
        .map_or((body, ""), |head| (head, &body[end..]))
}

/// The bytes of the line terminator `text` ends in, as Java reads one: `\r\n`
/// as a unit, or one of `\n`, `\r`, U+0085, U+2028 and U+2029.
fn terminator_len(text: &str) -> usize {
    if text.ends_with("\r\n") {
        return 2;
    }
    text.chars()
        .next_back()
        .filter(|c| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'))
        .map_or(0, char::len_utf8)
}

/// Writes `head` then `tail` as one value.
fn join(out: &mut dyn FieldSink<'_>, name: &str, head: &str, tail: &str) {
    out.field_with(name, Hint::Text, head.len() + tail.len(), &mut |buf| {
        buf.extend_from_slice(head.as_bytes());
        buf.extend_from_slice(tail.as_bytes());
    });
}

impl Kv {
    /// The parser for a config under [`KvReading::Elasticsearch`].
    pub(super) fn from_elasticsearch(config: &KvConfig) -> Result<Self, KvConfigError> {
        debug_assert_eq!(config.reading, KvReading::Elasticsearch);
        let es = Es::new(config)?;
        Ok(Self {
            name: "kv",
            pair: config.pair.as_deref().unwrap_or(" ").as_bytes().into(),
            separator: config.separator.as_bytes().into(),
            delimiters: Delimiters::Elasticsearch(Box::new(es)),
            quote: b'"',
            extra_quotes: Box::default(),
            standalone: false,
            trim_cr: config.trim_cr,
            signature: super::super::empty_signature(),
            config: config.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::ops::Range;

    use super::super::KvWriteError;
    use super::*;
    use crate::sub::parser::parse::{EditSink, FieldEdits, Fields, Parser};

    fn config(pair: &str, separator: &str) -> KvConfig {
        KvConfig {
            reading: KvReading::Elasticsearch,
            pair: Some(pair.to_owned()),
            separator: separator.to_owned(),
            ..KvConfig::default()
        }
    }

    fn kv(pair: &str, separator: &str) -> Kv {
        Kv::from_config(&config(pair, separator)).expect("the settings build")
    }

    /// What `line` reads as through `edits`, or where it failed and why. A
    /// failed line has written nothing.
    fn read(
        kv: &Kv,
        edits: &FieldEdits,
        line: &str,
    ) -> Result<Vec<(String, String)>, (usize, String)> {
        let mut fields = Fields::new();
        match kv.parse(line.as_bytes(), &mut EditSink::new(edits, &mut fields)) {
            Ok(_) => Ok(texts(&fields)),
            Err(ParseError::Malformed { offset, reason }) => {
                assert_eq!(fields.len(), 0, "{line:?} wrote fields and failed");
                Err((offset, reason.to_owned()))
            }
            Err(other) => panic!("{line:?}: {other}"),
        }
    }

    fn texts(fields: &Fields) -> Vec<(String, String)> {
        fields
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect()
    }

    fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    fn edits(trim_key: &str, trim_value: &str) -> FieldEdits {
        let mut edits = FieldEdits::new();
        edits.trim_key = trim_key.to_owned();
        edits.trim_value = trim_value.to_owned();
        edits
    }

    type Pairs = &'static [(&'static str, &'static str)];

    /// A line and the pairs the processor's loop gives it, `None` where the
    /// processor fails the document. Each answer comes from running that loop
    /// under the JDK.
    type Rows = &'static [(&'static str, Option<Pairs>)];

    fn assert_rows(parser: &Kv, edits: &FieldEdits, rows: Rows) {
        for &(line, want) in rows {
            let got = read(parser, edits, line);
            assert_eq!(got.is_ok(), want.is_some(), "{line:?}: {got:?}");
            if let (Ok(got), Some(want)) = (got, want) {
                assert_eq!(got, owned(want), "{line:?}");
            }
        }
    }

    /// A processor's settings and the lines it reads. Each answer comes from
    /// running the processor's loop under the JDK.
    struct Processor {
        field_split: &'static str,
        value_split: &'static str,
        trim_key: &'static str,
        trim_value: &'static str,
        strip_brackets: bool,
        rows: Rows,
    }

    const PROCESSORS: [Processor; 4] = [
        // A flow log: a space and `=`, nothing trimmed.
        Processor {
            field_split: " ",
            value_split: "=",
            trim_key: "",
            trim_value: "",
            strip_brackets: false,
            rows: &[
                (
                    "src=192.0.2.10 dst=198.51.100.7 protocol=tcp sport=40122 dport=443 nat_src=203.0.113.5 nat_port=40122",
                    Some(&[
                        ("src", "192.0.2.10"),
                        ("dst", "198.51.100.7"),
                        ("protocol", "tcp"),
                        ("sport", "40122"),
                        ("dport", "443"),
                        ("nat_src", "203.0.113.5"),
                        ("nat_port", "40122"),
                    ]),
                ),
                (
                    "src=192.0.2.44 dst=192.0.2.1 protocol=udp sport=5353 dport=53 nat_dst=198.51.100.20 nat_port=53",
                    Some(&[
                        ("src", "192.0.2.44"),
                        ("dst", "192.0.2.1"),
                        ("protocol", "udp"),
                        ("sport", "5353"),
                        ("dport", "53"),
                        ("nat_dst", "198.51.100.20"),
                        ("nat_port", "53"),
                    ]),
                ),
            ],
        },
        // A firewall's event line: values hold `:` and `/`, `trim_value` takes
        // spaces and quotes off the ends, and a quoted space still splits.
        Processor {
            field_split: " ",
            value_split: "=",
            trim_key: "",
            trim_value: " '\"",
            strip_brackets: false,
            rows: &[
                (
                    "rule=7:1042:2 level=2 ts=1700000000.123456 host=00:00:5E:00:53:01 dir=ingress proto=tcp/ip from=203.0.113.9:8080 to=192.0.2.31:50210 verdict=pass",
                    Some(&[
                        ("rule", "7:1042:2"),
                        ("level", "2"),
                        ("ts", "1700000000.123456"),
                        ("host", "00:00:5E:00:53:01"),
                        ("dir", "ingress"),
                        ("proto", "tcp/ip"),
                        ("from", "203.0.113.9:8080"),
                        ("to", "192.0.2.31:50210"),
                        ("verdict", "pass"),
                    ]),
                ),
                (
                    "uri=http://files.example.test/pub/sample.bin from=192.0.2.77:41000 to=203.0.113.9:80 mac=00:00:5E:00:53:02 name='TEST:Sample_flagged-x' digest=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff result=blocked act=drop",
                    Some(&[
                        ("uri", "http://files.example.test/pub/sample.bin"),
                        ("from", "192.0.2.77:41000"),
                        ("to", "203.0.113.9:80"),
                        ("mac", "00:00:5E:00:53:02"),
                        ("name", "TEST:Sample_flagged-x"),
                        (
                            "digest",
                            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                        ),
                        ("result", "blocked"),
                        ("act", "drop"),
                    ]),
                ),
                (
                    "name=TEST:Sample_flagged-x digest=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff result=blocked act=pass",
                    Some(&[
                        ("name", "TEST:Sample_flagged-x"),
                        (
                            "digest",
                            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                        ),
                        ("result", "blocked"),
                        ("act", "pass"),
                    ]),
                ),
                (
                    "name=\"TEST:quoted\" tag='single' act=pass",
                    Some(&[("name", "TEST:quoted"), ("tag", "single"), ("act", "pass")]),
                ),
                ("name='two words' act=drop", None),
            ],
        },
        // A wireless controller's line, every value in single quotes.
        Processor {
            field_split: " ",
            value_split: "=",
            trim_key: "",
            trim_value: "",
            strip_brackets: true,
            rows: &[
                (
                    "bssid='00:00:5E:00:53:11' src='00:00:5E:00:53:11' dst='00:00:5E:00:53:99' vlan='0' chan='6' rssi='23' type='0' subtype='5'",
                    Some(&[
                        ("bssid", "00:00:5E:00:53:11"),
                        ("src", "00:00:5E:00:53:11"),
                        ("dst", "00:00:5E:00:53:99"),
                        ("vlan", "0"),
                        ("chan", "6"),
                        ("rssi", "23"),
                        ("type", "0"),
                        ("subtype", "5"),
                    ]),
                ),
                (
                    "vap='1' bssid='00:00:5E:00:53:12' src='00:00:5E:00:53:12' dst='00:00:5E:00:53:98' chan='1' rssi='15' type='0' subtype='5'",
                    Some(&[
                        ("vap", "1"),
                        ("bssid", "00:00:5E:00:53:12"),
                        ("src", "00:00:5E:00:53:12"),
                        ("dst", "00:00:5E:00:53:98"),
                        ("chan", "1"),
                        ("rssi", "15"),
                        ("type", "0"),
                        ("subtype", "5"),
                    ]),
                ),
                (
                    "a=(1) b=[2] c=<3> d=\"4\" e='5' f={6}",
                    Some(&[
                        ("a", "1"),
                        ("b", "2"),
                        ("c", "3"),
                        ("d", "4"),
                        ("e", "5"),
                        ("f", "{6}"),
                    ]),
                ),
            ],
        },
        // An authentication server's alarm: `; ` splits, and a space after `=`
        // or before it is trimmed.
        Processor {
            field_split: "; ",
            value_split: "=",
            trim_key: " ",
            trim_value: " ",
            strip_brackets: false,
            rows: &[
                (
                    "Note=From host-a.lab.test To host-b.lab.test; Reason={step;\"retry\"}",
                    Some(&[
                        ("Note", "From host-a.lab.test To host-b.lab.test"),
                        ("Reason", "{step;\"retry\"}"),
                    ]),
                ),
                (
                    "Node= alpha01; Peer Address=192.0.2.15; Error Message=No answer in time.",
                    Some(&[
                        ("Node", "alpha01"),
                        ("Peer Address", "192.0.2.15"),
                        ("Error Message", "No answer in time."),
                    ]),
                ),
                (
                    "Node=alpha02; Calling Id=00:00:5E:00:53:0A; Device IP=198.51.100.3; Device Name=LAB-1-2; Failure Reason=1001 No answer from the device after the request",
                    Some(&[
                        ("Node", "alpha02"),
                        ("Calling Id", "00:00:5E:00:53:0A"),
                        ("Device IP", "198.51.100.3"),
                        ("Device Name", "LAB-1-2"),
                        (
                            "Failure Reason",
                            "1001 No answer from the device after the request",
                        ),
                    ]),
                ),
                (
                    "Node=alpha03;  Peer Address =192.0.2.16",
                    Some(&[("Node", "alpha03"), ("Peer Address", "192.0.2.16")]),
                ),
            ],
        },
    ];

    #[test]
    fn processors_read_a_line_as_their_settings_say() {
        for p in &PROCESSORS {
            let mut settings = config(p.field_split, p.value_split);
            settings.strip_brackets = p.strip_brackets;
            let parser = Kv::from_config(&settings).expect("the settings build");
            assert_rows(&parser, &edits(p.trim_key, p.trim_value), p.rows);
        }
    }

    #[test]
    fn a_line_splits_as_java_splits_it() {
        let rows: Rows = &[
            ("a=1,b=2", Some(&[("a", "1"), ("b", "2")])),
            // Empty parts at the end are dropped.
            ("a=1,b=2,", Some(&[("a", "1"), ("b", "2")])),
            ("a=1,b=2,,", Some(&[("a", "1"), ("b", "2")])),
            (",", Some(&[])),
            (",,", Some(&[])),
            // An empty part before another, and an empty line, fail.
            ("a=1,,b=2", None),
            (",a=1", None),
            ("", None),
            // A part with no separator fails, wherever it is.
            ("a", None),
            ("a=1,b", None),
            ("a=1,b=2,c", None),
            // No quotes: a quoted comma splits.
            ("a=\"x,y\"", None),
            // A part splits at its first separator only.
            ("a=b=c", Some(&[("a", "b=c")])),
            ("a==b", Some(&[("a", "=b")])),
            ("a=1;b=2", Some(&[("a", "1;b=2")])),
            // An empty value is kept, and nothing is trimmed.
            ("a=", Some(&[("a", "")])),
            ("a=,b=", Some(&[("a", ""), ("b", "")])),
            ("a=1, b=2", Some(&[("a", "1"), (" b", "2")])),
            (" a=1,b=2", Some(&[(" a", "1"), ("b", "2")])),
            ("a=1,b=2 ", Some(&[("a", "1"), ("b", "2 ")])),
            // An empty key writes nothing: the processor fails the line, or a filter drops it.
            ("=b", Some(&[])),
            ("=b,c=d", Some(&[("c", "d")])),
        ];
        assert_rows(&kv(",", "="), &FieldEdits::new(), rows);
    }

    #[test]
    fn delimiters_of_several_bytes_split_as_written() {
        let rows: Rows = &[
            (
                "user = bob; ip = 10.0.0.1",
                Some(&[("user", "bob"), ("ip", "10.0.0.1")]),
            ),
            // The pair delimiter needs its space, and the last part keeps what follows.
            (
                "user = bob; ip = 10.0.0.1;",
                Some(&[("user", "bob"), ("ip", "10.0.0.1;")]),
            ),
            (
                "user = bob;ip = 10.0.0.1",
                Some(&[("user", "bob;ip = 10.0.0.1")]),
            ),
            (
                "user = a = b; x = y",
                Some(&[("user", "a = b"), ("x", "y")]),
            ),
            (
                "caf\u{e9} = latt\u{e9}; k = v",
                Some(&[("caf\u{e9}", "latt\u{e9}"), ("k", "v")]),
            ),
        ];
        assert_rows(&kv("; ", " = "), &FieldEdits::new(), rows);
    }

    /// A failure names the byte where the failing part starts.
    #[test]
    fn a_failure_names_where_the_part_starts() {
        let rows = [
            ("a=1,,b=2", 4, "an empty part before another"),
            (",a=1", 0, "an empty part before another"),
            ("a=1,b", 4, "a part with no separator"),
            ("", 0, "a part with no separator"),
            ("a=1,b=2,c", 8, "a part with no separator"),
        ];
        let parser = kv(",", "=");
        for (line, offset, reason) in rows {
            let got = read(&parser, &FieldEdits::new(), line);
            assert_eq!(got, Err((offset, reason.to_owned())), "{line:?}");
        }
    }

    /// A key is written as it stands, a repeated key is written again, and a
    /// line that writes no field is no match.
    #[test]
    fn keys_are_written_as_they_stand() {
        let parser = kv(",", "=");
        let none = FieldEdits::new();
        assert_eq!(
            read(&parser, &none, "a.b=1,c=2"),
            Ok(owned(&[("a.b", "1"), ("c", "2")]))
        );
        assert_eq!(
            read(&parser, &none, "a=1,a=2"),
            Ok(owned(&[("a", "1"), ("a", "2")]))
        );
        let mut out = Fields::new();
        assert!(matches!(parser.parse(b",", &mut out), Ok(Parsed::NoMatch)));
        assert!(matches!(parser.parse(b"=b", &mut out), Ok(Parsed::NoMatch)));
        assert!(matches!(parser.parse(b"a=1", &mut out), Ok(Parsed::Done)));
        let pairs: Vec<_> = parser.pairs("a.b=1,c=2").expect("it reads").collect();
        assert_eq!(pairs[0].0, "a.b");
    }

    /// `trim_key`, `trim_value`, `include_keys`, `exclude_keys` and `prefix`
    /// go through the sink in the processor's order: a key is trimmed, kept or
    /// dropped, then prefixed.
    #[test]
    fn the_edit_sink_takes_the_processors_key_options() {
        let rows: Rows = &[
            ("a=1,b= 2 ,c=3,d=4", Some(&[("kv_a", "1"), ("kv_b", "2")])),
            (" a =1, b=2", Some(&[("kv_a", "1"), ("kv_b", "2")])),
            ("=1,a=2", Some(&[("kv_a", "2")])),
            ("a=1,b=2,c", None),
        ];
        let mut edits = edits(" ", " ");
        edits.include = HashSet::from(["a", "b", "c"].map(str::to_owned));
        edits.exclude = HashSet::from(["c".to_owned()]);
        edits.prefix = "kv_".to_owned();
        assert_rows(&kv(",", "="), &edits, rows);
    }

    /// `strip_brackets` in `KvConfig` takes a leading `(`, `[`, `<`, `"` or `'`
    /// and a trailing `]`, `)`, `>`, `"` or `'`, each alone, before the sink
    /// trims. Each answer comes from the processor's regex under the JDK,
    /// with `trim_value: " "` after it.
    #[test]
    fn strip_brackets_strips_as_the_processor_does() {
        let rows: Rows = &[
            ("a=(x)", Some(&[("a", "x")])),
            ("a=[x]", Some(&[("a", "x")])),
            ("a=<x>", Some(&[("a", "x")])),
            ("a={x}", Some(&[("a", "{x}")])),
            ("a=\"x\"", Some(&[("a", "x")])),
            ("a='x'", Some(&[("a", "x")])),
            ("a=(x", Some(&[("a", "x")])),
            ("a=x)", Some(&[("a", "x")])),
            ("a=(x]", Some(&[("a", "x")])),
            ("a=\"x\"\"", Some(&[("a", "x\"")])),
            ("a=\"", Some(&[("a", "")])),
            ("a=(", Some(&[("a", "")])),
            ("a=)", Some(&[("a", "")])),
            ("a=()", Some(&[("a", "")])),
            ("a=\"\"", Some(&[("a", "")])),
            ("a=[a b]", Some(&[("a", "a b")])),
            ("a= [a] ,b=[ c ]", Some(&[("a", "[a]"), ("b", "c")])),
            ("a=x]\n", Some(&[("a", "x\n")])),
            ("a=x]\r\n", Some(&[("a", "x\r\n")])),
            ("a=x]\r", Some(&[("a", "x\r")])),
            ("a=\"\n", Some(&[("a", "\n")])),
            ("a=(x)\n", Some(&[("a", "x\n")])),
            ("a=x)\n\n", Some(&[("a", "x)\n\n")])),
            ("a=x]\u{2028}", Some(&[("a", "x\u{2028}")])),
            ("a=\n", Some(&[("a", "\n")])),
            ("a=]\r\n", Some(&[("a", "\r\n")])),
            ("a=x] ", Some(&[("a", "x]")])),
            ("a=\"x\" ,b=2", Some(&[("a", "x\""), ("b", "2")])),
        ];
        let mut settings = config(",", "=");
        settings.strip_brackets = true;
        let parser = Kv::from_config(&settings).expect("the settings build");
        assert_rows(&parser, &edits("", " "), rows);
    }

    /// The sink's `strip_brackets` takes one matching pair of `()`, `[]`, `{}`
    /// or `<>` after `trim_value`, so it is not the processor's. The reading's
    /// own `strip_brackets` is, and the two compose by stripping first.
    #[test]
    fn the_sinks_strip_brackets_is_not_the_processors() {
        let line = "ssid='lobby-guest' ch=(6 mode=[x] raw={y}";
        let mut sink = FieldEdits::new();
        sink.strip_brackets = true;
        let got = read(&kv(" ", "="), &sink, line).expect("it reads");
        let by_the_sink = [
            ("ssid", "'lobby-guest'"),
            ("ch", "(6"),
            ("mode", "x"),
            ("raw", "y"),
        ];
        assert_eq!(got, owned(&by_the_sink));
        let mut settings = config(" ", "=");
        settings.strip_brackets = true;
        let parser = Kv::from_config(&settings).expect("the settings build");
        let got = read(&parser, &FieldEdits::new(), line).expect("it reads");
        let by_the_processor = [
            ("ssid", "lobby-guest"),
            ("ch", "6"),
            ("mode", "x"),
            ("raw", "{y}"),
        ];
        assert_eq!(got, owned(&by_the_processor));
    }

    #[test]
    fn settings_it_cannot_honour_are_refused() {
        let refused = |f: &dyn Fn(&mut KvConfig)| {
            let mut c = config(",", "=");
            f(&mut c);
            Kv::from_config(&c).expect_err("it refuses")
        };
        let es = |e: KvConfigError| matches!(e, KvConfigError::ElasticsearchReading { .. });
        assert!(es(refused(&|c| c.pair = None)));
        assert!(es(refused(&|c| c.standalone = true)));
        assert!(es(refused(&|c| c.quote = '\'')));
        assert!(es(refused(&|c| c.extra_quotes = "'".to_owned())));
        let separators = |e: KvConfigError| matches!(e, KvConfigError::Separators);
        assert!(separators(refused(&|c| c.pair = Some(String::new()))));
        assert!(separators(refused(&|c| c.separator = String::new())));
        let whitespace = refused(&|c| c.whitespace = KvWhitespace::Strict);
        assert!(matches!(whitespace, KvConfigError::WhitespaceReading));
        let escapes = refused(&|c| c.escapes = KvEscapes::Go);
        assert!(matches!(escapes, KvConfigError::EscapesReading));
        let patterns = |e: KvConfigError| matches!(e, KvConfigError::PatternReading);
        assert!(patterns(refused(&|c| c.next_key = true)));
        assert!(patterns(refused(&|c| c.escape = Some('\\'))));
        for reading in [KvReading::Pairs, KvReading::Line] {
            let c = KvConfig {
                reading,
                strip_brackets: true,
                ..KvConfig::default()
            };
            let refused = Kv::from_config(&c).expect_err("it refuses");
            assert!(matches!(refused, KvConfigError::StripBracketsReading));
        }
        // The pair is split off first, so the delimiters may start one another.
        assert!(Kv::from_config(&config("=", "=")).is_ok());
    }

    /// Input that isn't UTF-8 reads with U+FFFD for each broken sequence, and
    /// `trim_cr` takes the `\r` off the last value.
    #[test]
    fn broken_text_and_a_trailing_cr_read_as_text_does() {
        let parser = kv(",", "=");
        let mut out = Fields::new();
        parser.parse(b"a=\xff,b=2", &mut out).expect("it reads");
        assert_eq!(texts(&out), owned(&[("a", "\u{fffd}"), ("b", "2")]));
        let none = FieldEdits::new();
        assert_eq!(
            read(&parser, &none, "a=1,b=2\r"),
            Ok(owned(&[("a", "1"), ("b", "2\r")]))
        );
        let mut trimmed = config(",", "=");
        trimmed.trim_cr = true;
        let parser = Kv::from_config(&trimmed).expect("it builds");
        assert_eq!(
            read(&parser, &none, "a=1,b=2\r"),
            Ok(owned(&[("a", "1"), ("b", "2")]))
        );
    }

    /// A record is written as the reading reads it back, and a value that
    /// holds the pair delimiter is refused, since nothing can quote it.
    #[test]
    fn a_record_writes_and_edits_as_it_reads_back() {
        let parser = kv(",", "=");
        let mut out = Vec::new();
        let fields = [("a.b", &b"1 \"2\""[..]), ("c", b""), ("d", b"x=y")];
        parser.write_into(fields, &mut out).expect("it reads back");
        assert_eq!(out, b"a.b=1 \"2\",c=,d=x=y");
        let mut out = b"keep".to_vec();
        for fields in [
            vec![("a", &b"1,2"[..])],
            vec![("a=b", b"1")],
            vec![("", b"1")],
        ] {
            let refused = parser.write_into(fields, &mut out);
            assert!(matches!(refused, Err(KvWriteError::Unreadable { .. })));
            assert_eq!(out, b"keep");
        }
        // Editing a value in place.
        let input = b"a=1,b=2";
        let at: Range<usize> = 2..3;
        let mut edited = Vec::new();
        let span = parser.escape_value(input, 0, at.clone(), b"x \"y\"", &mut edited);
        assert_eq!(span, Some(at.clone()));
        assert_eq!(edited, b"x \"y\"");
        assert_eq!(
            parser.escape_value(input, 0, at, b"x,y", &mut Vec::new()),
            None
        );
    }

    /// Without `format-kv-patterns` a delimiter regex is refused by name.
    #[test]
    #[cfg(not(feature = "format-kv-patterns"))]
    fn a_delimiter_regex_needs_the_patterns_feature() {
        let mut settings = config(",", "=");
        settings.pair_pattern = Some(",".to_owned());
        assert!(matches!(
            Kv::from_config(&settings),
            Err(KvConfigError::PatternsOff)
        ));
    }

    #[cfg(feature = "format-kv-patterns")]
    mod delimiters;
}
