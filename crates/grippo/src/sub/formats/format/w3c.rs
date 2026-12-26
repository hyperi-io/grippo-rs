// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/w3c.rs
// Purpose:   The W3C extended log format, read a line at a time
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! W3C extended log files, as web and proxy servers write them.
//!
//! A `#Fields:` directive names the columns of the lines after it, other `#`
//! lines are directives that write nothing, and a record's values are split
//! on ASCII whitespace, with `-` written as an empty field. A value in `"`
//! may hold whitespace, and `""` inside one is a quote. Under a `#Software:`
//! line naming IIS, which quotes nothing, a quote is part of the value. The
//! W3C framer reads its lines the same way, with the same reader.
//!
//! The names carry from one line to the next, so a reader is kept per file.
//! [`W3c::names`] and [`W3c::with_names`] save and restore them, for a reader
//! that picks a file up where it stopped. They don't say IIS wrote it, so a
//! new reader of an IIS file takes its `#Software:` and `#Fields:` lines first.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sub::core::path::needs_quotes;
use crate::sub::parser::parse::columns::parts;
use crate::sub::parser::parse::w3c::{Header, Row};
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint};

/// A W3C reader's settings: the names to start from, as a `#Fields:` line
/// gives them.
///
/// ```yaml
/// names: [date, time, cs-method, cs-uri-stem]
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct W3cConfig {
    /// The names a record reads by until a `#Fields:` line replaces them.
    /// Default none: a record before one is [`W3cError::NoFields`].
    pub names: Option<Vec<String>>,
}

/// Why a record line can't be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum W3cError {
    /// A record came before any `#Fields:` line.
    #[error("no #Fields line was found for this file")]
    NoFields,
    /// A record has a different number of values from the names.
    #[error("expected {expected} fields, got {got}")]
    Columns {
        /// The number of names.
        expected: usize,
        /// The number of values the line holds.
        got: usize,
    },
}

/// What one line was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum W3cLine {
    /// A `#` directive. A `#Fields:` line sets the names.
    Directive,
    /// A record, and the number of fields it wrote.
    Record(usize),
}

/// One file's reader: the names its last `#Fields:` line gave.
#[derive(Debug, Clone, Default)]
pub struct W3c {
    header: Header,
    /// Its names as field-name parts, made at the first record, and empty when no name needs
    /// quoting.
    parts: Option<Vec<String>>,
}

impl PartialEq for W3c {
    fn eq(&self, other: &Self) -> bool {
        self.header == other.header
    }
}

impl Eq for W3c {}

impl W3c {
    /// A reader with no names yet.
    #[must_use]
    pub const fn new() -> Self {
        Self::named(None)
    }

    const fn named(names: Option<Vec<String>>) -> Self {
        Self {
            header: Header {
                names,
                iis: false,
                opened_by_iis: false,
            },
            parts: None,
        }
    }

    /// A reader that goes on with names saved from an earlier one. It takes
    /// quotes as the W3C draft writes them until a header says IIS wrote the
    /// file, so give a new reader of an IIS file its header lines instead.
    #[must_use]
    pub const fn with_names(names: Vec<String>) -> Self {
        Self::named(Some(names))
    }

    /// The reader `config` describes.
    #[must_use]
    pub fn from_config(config: &W3cConfig) -> Self {
        Self::named(config.names.clone())
    }

    /// The names the last `#Fields:` line gave, if one has been read.
    #[must_use]
    pub fn names(&self) -> Option<&[String]> {
        self.header.names.as_deref()
    }

    /// Reads one line, without its line end. A directive writes nothing, and
    /// a record writes one field per name, in order.
    ///
    /// # Errors
    ///
    /// [`W3cError::NoFields`] for a record before any `#Fields:` line, and
    /// [`W3cError::Columns`] when its value count differs from the names'.
    /// Either way nothing is written.
    pub fn line<'a>(
        &mut self,
        line: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<W3cLine, W3cError> {
        if let Some(directive) = line.strip_prefix(b"#") {
            if self.header.directive(directive) {
                self.parts = None;
            }
            return Ok(W3cLine::Directive);
        }
        let names = self.header.names.as_deref().ok_or(W3cError::NoFields)?;
        let quoted = self.parts.get_or_insert_with(|| {
            if names.iter().any(|name| needs_quotes(name)) {
                parts(names.iter().map(Cow::from))
            } else {
                Vec::new()
            }
        });
        let parts = if quoted.is_empty() { names } else { quoted };
        let mark = out.mark();
        let mut got = 0;
        let row = Row {
            rest: line,
            quotes: !self.header.iis,
        };
        for bytes in row {
            if let Some(part) = parts.get(got) {
                let value = FieldValue {
                    bytes,
                    hint: Hint::Text,
                };
                out.field(part, value);
            }
            got += 1;
        }
        if got != names.len() {
            out.rollback(mark);
            return Err(W3cError::Columns {
                expected: names.len(),
                got,
            });
        }
        Ok(W3cLine::Record(got))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub::parser::parse::Fields;

    type Row = (String, String);

    fn read(w3c: &mut W3c, line: &str) -> (Result<W3cLine, W3cError>, Vec<Row>) {
        let mut out = Fields::new();
        let got = w3c.line(line.as_bytes(), &mut out);
        let rows = out
            .iter()
            .map(|(k, v)| (k.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        (got, rows)
    }

    #[cfg(feature = "record")]
    #[test]
    fn a_dotted_column_name_is_written_quoted_and_reads_back_whole() {
        for (name, value, next) in [(r#"["a.b"]"#, "1", "3"), ("c", "2", "4")] {
            let mut w3c = W3c::new();
            let mut out = Fields::new();
            w3c.line(b"#Fields: a.b c", &mut out).unwrap();
            w3c.line(b"1 2", &mut out).unwrap();
            let got = out
                .get(name)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
            assert_eq!(got.as_deref(), Some(value), "{name}");
            let mut second = Fields::new();
            w3c.line(b"3 4", &mut second).unwrap();
            let got = second
                .get(name)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
            assert_eq!(got.as_deref(), Some(next), "{name}, second record");
            {
                use crate::sub::record::record::Record;
                let keys: Vec<_> = crate::sub::core::path::keys(name).collect();
                let at = (&out).find(&keys[..]).unwrap();
                assert_eq!((&out).text(at).unwrap(), value, "{name}");
            }
        }
    }

    #[test]
    fn directives_set_names_and_records_read_by_them() {
        use W3cError::{Columns, NoFields};
        let mut w3c = W3c::new();
        let lines: &[(&str, Result<W3cLine, W3cError>, &[(&str, &str)])] = &[
            ("a b c", Err(NoFields), &[]),
            ("#Software: IIS", Ok(W3cLine::Directive), &[]),
            ("#Version: 1.0", Ok(W3cLine::Directive), &[]),
            ("#Date: 2024-01-01 00:00:00", Ok(W3cLine::Directive), &[]),
            (
                "#Fields: date time cs-method cs(User-Agent)",
                Ok(W3cLine::Directive),
                &[],
            ),
            (
                "2024-01-01 00:00:01 GET Mozilla/5.0+(X11)",
                Ok(W3cLine::Record(4)),
                &[
                    ("date", "2024-01-01"),
                    ("time", "00:00:01"),
                    ("cs-method", "GET"),
                    ("cs(User-Agent)", "Mozilla/5.0+(X11)"),
                ],
            ),
            (
                "2024-01-01\t00:00:02  -  -",
                Ok(W3cLine::Record(4)),
                &[
                    ("date", "2024-01-01"),
                    ("time", "00:00:02"),
                    ("cs-method", ""),
                    ("cs(User-Agent)", ""),
                ],
            ),
            (
                "2024-01-01 00:00:01",
                Err(Columns {
                    expected: 4,
                    got: 2,
                }),
                &[],
            ),
            (
                "a b c d e",
                Err(Columns {
                    expected: 4,
                    got: 5,
                }),
                &[],
            ),
            ("# Fields: x", Ok(W3cLine::Directive), &[]),
            ("#Fields: x y", Ok(W3cLine::Directive), &[]),
            ("1 --", Ok(W3cLine::Record(2)), &[("x", "1"), ("y", "--")]),
            (
                r#"1 "a (b; c)""#,
                Ok(W3cLine::Record(2)),
                &[("x", "1"), ("y", "a (b; c)")],
            ),
            ("#Fields:", Ok(W3cLine::Directive), &[]),
            ("", Ok(W3cLine::Record(0)), &[]),
            (
                "1",
                Err(Columns {
                    expected: 0,
                    got: 1,
                }),
                &[],
            ),
        ];
        for (line, want, fields) in lines {
            let (got, rows) = read(&mut w3c, line);
            assert_eq!(&got, want, "{line:?}");
            let want_rows: Vec<Row> = fields
                .iter()
                .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            assert_eq!(rows, want_rows, "{line:?}");
        }
    }

    #[test]
    fn names_carry_over_to_a_reader_that_goes_on() {
        let mut first = W3c::new();
        assert_eq!(
            read(&mut first, "#Fields: date time").0,
            Ok(W3cLine::Directive)
        );
        assert_eq!(
            first.names(),
            Some(&["date".to_owned(), "time".to_owned()][..])
        );
        let mut next = W3c::with_names(first.names().unwrap_or_default().to_vec());
        assert_eq!(read(&mut next, "2024-01-01 -").0, Ok(W3cLine::Record(2)));
        // An IIS file's header lines say its quotes are the client's, and its names alone don't.
        let mut iis = W3c::new();
        for line in ["#Software: Microsoft HTTP Server API 2.0", "#Fields: a b"] {
            read(&mut iis, line).0.unwrap();
        }
        let mut named = W3c::with_names(iis.names().unwrap_or_default().to_vec());
        for (reader, value) in [(&mut iis, "\"x\""), (&mut named, "x")] {
            assert_eq!(read(reader, "\"x\" y").1[0].1, value);
        }
        let config = W3cConfig {
            names: first.names().map(<[String]>::to_vec),
        };
        assert_eq!(W3c::from_config(&config), first);
        assert_eq!(W3c::from_config(&W3cConfig::default()), W3c::new());
        assert_eq!(
            W3cError::Columns {
                expected: 3,
                got: 2
            }
            .to_string(),
            "expected 3 fields, got 2"
        );
        assert_eq!(
            W3cError::NoFields.to_string(),
            "no #Fields line was found for this file"
        );
    }

    /// A reader given a file's names in config, as a pickup after a restart
    /// would be, reads each record as the reader that read the file's
    /// `#Fields:` line.
    #[test]
    fn a_reader_from_config_reads_a_real_file_as_one_that_saw_its_header() {
        use grippo_testkit::corpus;
        let mut records = 0;
        for (_, file, bytes) in corpus::files("w3c") {
            let mut whole = W3c::new();
            let mut configured: Option<W3c> = None;
            for (n, line) in corpus::lines(&bytes) {
                let text = String::from_utf8_lossy(line);
                let want = read(&mut whole, &text);
                if let Some(reader) = configured.as_mut() {
                    assert_eq!(read(reader, &text), want, "{}:{n}", file.path);
                    records += usize::from(matches!(want.0, Ok(W3cLine::Record(_))));
                } else if whole.names().is_some() {
                    let names = whole.names().map(<[String]>::to_vec);
                    configured = Some(W3c::from_config(&W3cConfig { names }));
                }
            }
        }
        assert!(records > 0, "no w3c record read");
    }
}
