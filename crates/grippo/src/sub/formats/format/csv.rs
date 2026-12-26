// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/csv.rs
// Purpose:   The CSV parser: one record per input, the first record of an input, and a reader for CSV fed in chunks
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One delimited record per input, its fields named by the configured header.
//!
//! A quoted field may hold the delimiter and newlines, and a doubled quote
//! inside it is one quote. A field past the header is named by
//! [`CsvConfig::columns`]: `column_<n>` counting from 1, or `col_<n>` counting
//! from 0. CSV can't be told from one line without false positives, so it is
//! never detected: a source names it.
//!
//! [`CsvConfig::quoting`] reads a broken quoted field as an error, or as
//! csv-core reads it. A quote in a field that didn't open with one is text.
//! [`CsvConfig::ragged`] holds a record to the header's field count, and a byte
//! order mark or NUL bytes can be dropped first. [`Csv::record`] says why a
//! record fails as a [`CsvError`], and [`Csv::first_record`] reads the first
//! record of a longer input.
//!
//! [`CsvReader`] reads CSV fed in chunks, where a record can run across them,
//! and can take its header from the first record.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};

use crate::sub::core::UTF8_BOM as BOM;
use crate::sub::core::tier::Tier;
use crate::sub::framing::Frame;
use crate::sub::kernel::kernel::marks::Marks;
use crate::sub::parser::parse::columns::parts;
use crate::sub::parser::parse::{
    FieldBuffers, FieldSink, FieldValue, Fields, Hint, ParseError, Parsed, Parser, quoted_span,
};
use crate::sub::signature::signature::Signature;

/// How a source's CSV is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches, each its own config key"
)]
pub struct CsvConfig {
    /// The field separator. Default `,`.
    pub delimiter: char,
    /// The quote. Default `"`.
    pub quote: char,
    /// Field names, in column order.
    pub header: Vec<String>,
    /// Read the first record of a stream as the field names, in place of
    /// `header`. Only [`CsvReader`] takes it: one input can't say whether
    /// it's the first.
    pub header_row: bool,
    /// What a column past the header is named.
    pub columns: ColumnNames,
    /// Most bytes one record holds in a [`CsvReader`], line end left out.
    /// Default 1 MiB.
    pub max_bytes: usize,
    /// What a broken quote does. Default [`Quoting::Strict`].
    pub quoting: Quoting,
    /// What a record with more or fewer fields than the header does.
    /// Default [`Ragged::Kept`].
    pub ragged: Ragged,
    /// Drop a UTF-8 byte order mark at the start of an input, or of a
    /// [`CsvReader`]'s stream. Default true.
    pub strip_bom: bool,
    /// Drop every NUL byte before a record splits. A [`CsvReader`] rejects
    /// it, as it frames records before they split. Default false.
    pub strip_nul: bool,
    /// Which values lose their surrounding whitespace. Default [`Trim::None`].
    pub trim: Trim,
    /// Drop the spaces that start each field, so a quote after them opens
    /// it: `a, "b,c"` is `a` and `b,c`, as Python's `skipinitialspace` reads
    /// it. RFC 4180 counts the spaces as the field's text, so by default it
    /// is `a`, ` "b` and `c"`. Python's `csv` module is the reference for
    /// every delimiter, so under a space one a run of spaces is one
    /// delimiter. Default false.
    pub skip_initial_space: bool,
    /// Whose rules the padding and the trim follow. Default
    /// [`Dialect::Standard`].
    pub dialect: Dialect,
}

impl Default for CsvConfig {
    fn default() -> Self {
        Self {
            delimiter: ',',
            quote: '"',
            header: Vec::new(),
            header_row: false,
            columns: ColumnNames::default(),
            max_bytes: 1 << 20,
            quoting: Quoting::default(),
            ragged: Ragged::default(),
            strip_bom: true,
            strip_nul: false,
            trim: Trim::None,
            skip_initial_space: false,
            dialect: Dialect::Standard,
        }
    }
}

/// Whose rules a record's padding and trim follow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Dialect {
    /// As RFC 4180 has it, with `skip_initial_space` and [`Trim`] as set.
    #[default]
    Standard,
    /// As Elasticsearch's `csv` processor reads a line. A space or tab
    /// before an opening quote, and one between a closing quote and the
    /// delimiter, is padding and not text. [`Trim`] drops the spaces and tabs
    /// around an unquoted value only, so a quoted value keeps its whitespace.
    /// Without [`Trim`] an unquoted value keeps the whitespace around it. A
    /// quote inside an unquoted value is text, where the processor refuses
    /// it. Not with `skip_initial_space`.
    Elasticsearch,
}

/// Which values lose their surrounding whitespace once unquoted, as
/// `str::trim` drops it. A header row's names are headers, every other
/// record's values are fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Trim {
    /// None do.
    #[default]
    None,
    /// A header row's names.
    Headers,
    /// Every other record's values.
    Fields,
    /// Both.
    All,
}

impl Trim {
    const fn applies(self, header: bool) -> bool {
        match self {
            Self::None => false,
            Self::Headers => header,
            Self::Fields => !header,
            Self::All => true,
        }
    }
}

/// What a record's values lose from their ends.
#[derive(Debug, Clone, Copy)]
enum Trims {
    Nothing,
    /// `str::trim`'s whitespace on UTF-8, and ASCII whitespace on other bytes.
    Space,
    /// Under [`Dialect::Elasticsearch`], spaces and tabs, from an unquoted value alone.
    Blanks,
}

impl Trims {
    #[inline]
    fn of(self, text: &[u8], quoted: bool) -> &[u8] {
        if matches!(self, Self::Nothing) {
            return text;
        }
        self.cut(text, quoted)
    }

    #[inline(never)]
    fn cut(self, text: &[u8], quoted: bool) -> &[u8] {
        match self {
            Self::Nothing => text,
            Self::Space => std::str::from_utf8(text)
                .map_or_else(|_| text.trim_ascii(), |text| text.trim().as_bytes()),
            Self::Blanks if quoted => text,
            Self::Blanks => {
                let blank = |&b: &u8| matches!(b, b' ' | b'\t');
                let text = &text[text.iter().take_while(|b| blank(b)).count()..];
                &text[..text.iter().rposition(|b| !blank(b)).map_or(0, |at| at + 1)]
            }
        }
    }
}

/// A field's value as text, borrowed when it can be.
fn text_of(value: Cow<'_, [u8]>) -> Cow<'_, str> {
    match value {
        Cow::Borrowed(bytes) => String::from_utf8_lossy(bytes),
        Cow::Owned(bytes) => Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()),
    }
}

/// The names a column past the header gets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum ColumnNames {
    /// `column_1`, `column_2` and on, counting from 1.
    #[default]
    #[serde(rename = "column_1")]
    Column1,
    /// `col_0`, `col_1` and on, counting from 0.
    #[serde(rename = "col_0")]
    Col0,
}

/// How many generated names each [`ColumnNames`] holds ready. A column past
/// them is named by [`Namer`].
const GENERATED: usize = 256;

/// `column_1` to `column_256`, built when the first record needs one.
static COLUMN_1: LazyLock<Vec<String>> =
    LazyLock::new(|| (1..=GENERATED).map(|n| format!("column_{n}")).collect());

/// `col_0` to `col_255`, built when the first record needs one.
static COL_0: LazyLock<Vec<String>> =
    LazyLock::new(|| (0..GENERATED).map(|n| format!("col_{n}")).collect());

impl ColumnNames {
    /// The generated names of this scheme, in column order.
    fn generated(self) -> &'static [String] {
        match self {
            Self::Column1 => &COLUMN_1,
            Self::Col0 => &COL_0,
        }
    }
}

/// What a quote out of place does to a record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Quoting {
    /// Text after a closing quote, and a quote still open at the record's
    /// end, are [`CsvError`]s. A quote in a field that didn't open with one is
    /// text, where RFC 4180 allows none.
    #[default]
    Strict,
    /// As csv-core reads them: text after a closing quote joins the field,
    /// quotes in it included, and a quote still open runs the field to the
    /// record's end.
    Lenient,
}

/// What a record with a field count other than the header's does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum Ragged {
    /// Its fields are written: a short record writes fewer, and a field past
    /// the header gets its [`ColumnNames`] name.
    #[default]
    Kept,
    /// It is [`CsvError::Columns`]. Needs a header, or `header_row` in a
    /// [`CsvReader`].
    Error,
}

/// Why a CSV config can't build a parser.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CsvConfigError {
    /// The delimiter or quote isn't one ASCII byte, or they are the same, or
    /// either is a line end.
    #[error("delimiter and quote must be two different ASCII characters, neither a line end")]
    Separators,
    /// `header_row` given to the one-record parser, or beside a `header`.
    #[error("header_row is a CsvReader's setting, and can't be set with a header")]
    HeaderRow,
    /// A reader's `max_bytes` is 0.
    #[error("max_bytes must be at least 1")]
    MaxBytes,
    /// [`Ragged::Error`] with no header to count against.
    #[error("ragged: error needs a header, or header_row in a reader")]
    Ragged,
    /// `strip_nul` given to a reader, or beside a NUL delimiter or quote.
    #[error("strip_nul is the one-record parser's, and can't drop the delimiter or quote")]
    StripNul,
    /// `skip_initial_space`, or a dialect's padding, with a space as the
    /// quote, or a tab under [`Dialect::Elasticsearch`], which it would drop.
    #[error("skip_initial_space can't drop spaces when the quote is a space")]
    SpaceQuote,
    /// [`Dialect::Elasticsearch`] with `skip_initial_space`, which is
    /// another rule for the same padding.
    #[error("dialect elasticsearch pads as it does and can't take skip_initial_space")]
    Dialect,
}

/// Why one CSV record doesn't read. The messages stay as they are, for
/// callers that show them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CsvError {
    /// A quoted field with no closing quote, under [`Quoting::Strict`].
    #[error("a quoted field is not closed")]
    Unclosed {
        /// Byte offset of the opening quote in the input.
        offset: usize,
    },
    /// Text after a closing quote, under [`Quoting::Strict`].
    #[error("text follows a closing quote")]
    AfterQuote {
        /// Byte offset of the text in the input.
        offset: usize,
    },
    /// More or fewer fields than the header, under [`Ragged::Error`].
    #[error("expected {expected} fields, got {got}")]
    Columns {
        /// The header's field count.
        expected: usize,
        /// The record's.
        got: usize,
    },
}

impl CsvError {
    /// The same error with its offset moved by `to`.
    fn moved(self, to: impl FnOnce(usize) -> usize) -> Self {
        match self {
            Self::Unclosed { offset } => Self::Unclosed { offset: to(offset) },
            Self::AfterQuote { offset } => Self::AfterQuote { offset: to(offset) },
            columns @ Self::Columns { .. } => columns,
        }
    }

    /// As [`Parser::parse`] reports it, for an input of `len` bytes.
    const fn parse_error(self, len: usize) -> ParseError {
        let (offset, reason) = match self {
            Self::Unclosed { offset } => (offset, "a quoted CSV field with no closing quote"),
            Self::AfterQuote { offset } => (offset, "text after a closing quote"),
            Self::Columns { .. } => (
                len,
                "a CSV record with more or fewer fields than the header",
            ),
        };
        ParseError::Malformed { offset, reason }
    }
}

/// A field count as [`Parser::parse`] reports it: none is `NoMatch`.
const fn parsed(read: Result<usize, CsvError>, len: usize) -> Result<Parsed, ParseError> {
    match read {
        Ok(0) => Ok(Parsed::NoMatch),
        Ok(_) => Ok(Parsed::Done),
        Err(e) => Err(e.parse_error(len)),
    }
}

/// What part of an input [`Csv::read`] takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Take {
    /// The whole input is one record.
    Record,
    /// The first record of the input.
    First,
}

/// The CSV parser, registered as `csv`.
#[derive(Debug, Clone)]
pub struct Csv {
    delimiter: u8,
    quote: u8,
    /// The header's names as field-name parts, each held whole so reading one checks no
    /// text boundary.
    header: Vec<String>,
    columns: ColumnNames,
    quoting: Quoting,
    ragged: Ragged,
    strip_bom: bool,
    strip_nul: bool,
    trim: Trim,
    /// Padding before a field is dropped: `skip_initial_space` or a dialect.
    pads: bool,
    dialect: Dialect,
    signature: Signature,
}

impl Csv {
    /// A CSV parser for `config`.
    ///
    /// # Errors
    ///
    /// [`CsvConfigError::Separators`] when the delimiter or quote is not one
    /// ASCII byte, is `\n` or `\r`, or both are the same.
    /// [`CsvConfigError::HeaderRow`] when
    /// `header_row` is set, [`CsvConfigError::Ragged`] for [`Ragged::Error`]
    /// with no header, [`CsvConfigError::StripNul`] for `strip_nul` with
    /// a NUL delimiter or quote, [`CsvConfigError::SpaceQuote`] for
    /// `skip_initial_space` with a space quote, and [`CsvConfigError::Dialect`]
    /// for [`Dialect::Elasticsearch`] with `skip_initial_space`.
    pub fn from_config(config: &CsvConfig) -> Result<Self, CsvConfigError> {
        if config.header_row {
            return Err(CsvConfigError::HeaderRow);
        }
        if config.ragged == Ragged::Error && config.header.is_empty() {
            return Err(CsvConfigError::Ragged);
        }
        Self::build(config.clone())
    }

    fn build(config: CsvConfig) -> Result<Self, CsvConfigError> {
        let byte = |c: char| u8::try_from(c).ok().filter(u8::is_ascii);
        let (Some(delimiter), Some(quote)) = (byte(config.delimiter), byte(config.quote)) else {
            return Err(CsvConfigError::Separators);
        };
        if delimiter == quote
            || [delimiter, quote]
                .iter()
                .any(|&b| matches!(b, b'\n' | b'\r'))
        {
            return Err(CsvConfigError::Separators);
        }
        if config.strip_nul && (delimiter == 0 || quote == 0) {
            return Err(CsvConfigError::StripNul);
        }
        let es = config.dialect == Dialect::Elasticsearch;
        if es && config.skip_initial_space {
            return Err(CsvConfigError::Dialect);
        }
        if (config.skip_initial_space || es) && (quote == b' ' || (es && quote == b'\t')) {
            return Err(CsvConfigError::SpaceQuote);
        }
        let signature = super::empty_signature();
        Ok(Self {
            delimiter,
            quote,
            header: parts(config.header.into_iter().map(Cow::Owned)),
            columns: config.columns,
            quoting: config.quoting,
            ragged: config.ragged,
            strip_bom: config.strip_bom,
            strip_nul: config.strip_nul,
            trim: config.trim,
            pads: config.skip_initial_space || es,
            dialect: config.dialect,
            signature,
        })
    }

    /// Read `input` as one record, write its fields into `out`, and return
    /// how many. A byte order mark at the start and NUL bytes go first under
    /// `strip_bom` and `strip_nul`, then line ends after the record outside
    /// quotes. An empty input is no record: 0.
    ///
    /// # Errors
    ///
    /// A [`CsvError`] for a record that doesn't read, and `out` is left as
    /// it was, but for a [`FieldSink::repeat`] marked with no field after it.
    pub fn record<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<usize, CsvError> {
        let skip = self.bom_len(input);
        self.read(&input[skip..], Take::Record, out)
            .map_err(|e| e.moved(|at| at + skip))
    }

    /// Split `input` as [`Self::record`] reads one record and return its
    /// values in order, for a caller that keeps its own header. The parser's
    /// header, `ragged` and column names play no part, so any count of
    /// values comes back. A byte order mark and NUL bytes go as `strip_bom`
    /// and `strip_nul` say, and each value is trimmed as `trim` says. A
    /// value that isn't UTF-8 has its bad bytes replaced. One that is comes
    /// back borrowed from `input`, unless it held a doubled quote or
    /// `strip_nul` removed a byte. An empty input is no values.
    ///
    /// # Errors
    ///
    /// A [`CsvError::Unclosed`] or [`CsvError::AfterQuote`] under
    /// [`Quoting::Strict`], as [`Self::record`] gives.
    pub fn split_values<'a>(&self, input: &'a [u8]) -> Result<Vec<Cow<'a, str>>, CsvError> {
        let skip = self.bom_len(input);
        let input = &input[skip..];
        let trims = self.trims(false);
        if self.strip_nul && memchr::memchr(0, input).is_some() {
            let kept: Vec<u8> = input.iter().copied().filter(|&b| b != 0).collect();
            let values = self
                .values(&kept, trims)
                .map_err(|e| e.moved(|at| nul_offset(input, at) + skip))?;
            let owned = |value: Cow<'_, str>| Cow::Owned(value.into_owned());
            return Ok(values.into_iter().map(owned).collect());
        }
        self.values(input, trims)
            .map_err(|e| e.moved(|at| at + skip))
    }

    /// One record's values as text, in order.
    fn values<'a>(&self, line: &'a [u8], trims: Trims) -> Result<Vec<Cow<'a, str>>, CsvError> {
        let mut values = Vec::new();
        self.split(line, each(trims, |value| values.push(text_of(value))))?;
        Ok(values)
    }

    /// Read the first record of `input` as [`Self::record`] reads one, and
    /// leave the rest. Blank lines before it are skipped, and it ends at a
    /// line end outside quotes.
    ///
    /// # Errors
    ///
    /// As [`Self::record`].
    pub fn first_record<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<usize, CsvError> {
        let skip = self.bom_len(input);
        self.read(&input[skip..], Take::First, out)
            .map_err(|e| e.moved(|at| at + skip))
    }

    /// Whether the dialect is [`Dialect::Elasticsearch`].
    const fn es(&self) -> bool {
        matches!(self.dialect, Dialect::Elasticsearch)
    }

    /// What `trim` takes from the values of a header row, or of any other record.
    const fn trims(&self, header: bool) -> Trims {
        match (self.trim.applies(header), self.es()) {
            (false, _) => Trims::Nothing,
            (true, true) => Trims::Blanks,
            (true, false) => Trims::Space,
        }
    }

    fn bom_len(&self, input: &[u8]) -> usize {
        if self.strip_bom && input.starts_with(BOM) {
            BOM.len()
        } else {
            0
        }
    }

    /// [`Self::fields_as`], after dropping NUL bytes under `strip_nul`, and
    /// with `out` rolled back on an error. `skip_initial_space` picks the
    /// reading once a record, so the default one runs no test of it.
    fn read<'a>(
        &self,
        input: &'a [u8],
        take: Take,
        out: &mut dyn FieldSink<'a>,
    ) -> Result<usize, CsvError> {
        if self.pads {
            return self.read_skipping(input, take, out);
        }
        self.read_as::<false>(input, take, out)
    }

    /// [`Self::read`] under `skip_initial_space`, out of line so the default
    /// reading inlines as it would alone.
    #[inline(never)]
    fn read_skipping<'a>(
        &self,
        input: &'a [u8],
        take: Take,
        out: &mut dyn FieldSink<'a>,
    ) -> Result<usize, CsvError> {
        self.read_as::<true>(input, take, out)
    }

    /// [`Self::read`], built once for each `skip_initial_space`.
    fn read_as<'a, const SKIP_SPACE: bool>(
        &self,
        input: &'a [u8],
        take: Take,
        out: &mut dyn FieldSink<'a>,
    ) -> Result<usize, CsvError> {
        let mark = out.mark();
        let read = if self.strip_nul && memchr::memchr(0, input).is_some() {
            let kept: Vec<u8> = input.iter().copied().filter(|&b| b != 0).collect();
            self.fields_as::<SKIP_SPACE>(&kept, take, &mut *out, |out, name, text| {
                out.field_copy(name, text, Hint::Text);
            })
            .map_err(|e| e.moved(|at| nul_offset(input, at)))
        } else {
            self.fields_as::<SKIP_SPACE>(input, take, &mut *out, |out, name, text| {
                out.field(name, FieldValue::borrowed(text, Hint::Text));
            })
        };
        if read.is_err() {
            out.rollback(mark);
        }
        read
    }

    /// The part of `input` that `take` says, split into named fields, each
    /// written to `out` by `write` and counted.
    fn fields_as<'a, 'b, const SKIP_SPACE: bool>(
        &self,
        input: &'b [u8],
        take: Take,
        out: &mut dyn FieldSink<'a>,
        write: impl Fn(&mut dyn FieldSink<'a>, &str, &'b [u8]),
    ) -> Result<usize, CsvError> {
        let span = match take {
            Take::First => self.first_span::<SKIP_SPACE>(input),
            Take::Record => 0..input.len(),
        };
        let start = span.start;
        let expected = (self.ragged == Ragged::Error).then_some(self.header.len());
        let trims = self.trims(false);
        let named = Named {
            csv: self,
            names: match trims {
                Trims::Nothing if self.header.is_empty() => self.columns.generated(),
                Trims::Nothing => &self.header,
                Trims::Space | Trims::Blanks => &[],
            },
            expected,
            trims,
            out,
            write,
        };
        let split = self.split_as::<SKIP_SPACE, _>(&input[span], named);
        let got = split.map_err(|e| e.moved(|at| at + start))?;
        match expected {
            Some(expected) if got > 0 && got != expected => {
                Err(CsvError::Columns { expected, got })
            }
            _ => Ok(got),
        }
    }

    /// Where the first record of `input` lies: past blank lines, up to a
    /// line end outside quotes or the input's end.
    fn first_span<const SKIP_SPACE: bool>(&self, input: &[u8]) -> Range<usize> {
        let mut start = 0;
        let mut stops = self.stops(input);
        loop {
            match self.line_end_as::<SKIP_SPACE>(&mut Scan::FieldStart, &mut stops, start) {
                Some(end) if end == start => start += 1,
                Some(end) => return start..end,
                None => return start..input.len(),
            }
        }
    }

    /// Split one record, handing each field to `emit` with its column, and
    /// return how many. Line ends after the record outside quotes are left
    /// out, and an empty record gives 0.
    fn split<'b>(&self, line: &'b [u8], emit: impl Cells<'b>) -> Result<usize, CsvError> {
        if self.pads {
            return self.split_skipping(line, emit);
        }
        self.split_as::<false, _>(line, emit)
    }

    /// [`Self::split`] under `skip_initial_space`, out of line so the default
    /// split inlines as it would alone.
    #[inline(never)]
    fn split_skipping<'b>(&self, line: &'b [u8], emit: impl Cells<'b>) -> Result<usize, CsvError> {
        self.split_as::<true, _>(line, emit)
    }

    /// [`Self::split`], built once for each `skip_initial_space`, so the
    /// default costs no test a field.
    fn split_as<'b, const SKIP_SPACE: bool, E: Cells<'b>>(
        &self,
        line: &'b [u8],
        mut emit: E,
    ) -> Result<usize, CsvError> {
        let trail = line
            .iter()
            .rev()
            .take_while(|&&b| matches!(b, b'\n' | b'\r'))
            .count();
        let content = line.len() - trail;
        if content == 0 {
            return Ok(0);
        }
        let mut ends = Marks::new(&line[..content], [self.delimiter]);
        let mut i = 0;
        let mut column = 0;
        loop {
            let lead = i;
            if SKIP_SPACE {
                i = self.content_start(&line[..content], i);
                ends.skip(i);
            }
            let next = if line.get(i) == Some(&self.quote) {
                let next = self.quoted::<SKIP_SPACE, _>(line, content, i, column, &mut emit)?;
                ends.skip(next + 1);
                next
            } else {
                // A dialect's padding stays in the text of an unquoted field.
                let from = if SKIP_SPACE && self.es() { lead } else { i };
                let end = ends.next().unwrap_or(content);
                emit.cell(column, &line[from..end], false);
                end
            };
            column += 1;
            if next >= content {
                return Ok(column);
            }
            i = next + 1;
        }
    }

    /// The quoted field opening at `start`, handed to `emit` as column
    /// `column`, and where it ends: at a delimiter or at `content` or past it.
    fn quoted<'b, const SKIP_SPACE: bool, E: Cells<'b>>(
        &self,
        line: &'b [u8],
        content: usize,
        start: usize,
        column: usize,
        emit: &mut E,
    ) -> Result<usize, CsvError> {
        let quote = self.quote;
        let mut doubled = false;
        let mut quotes = Marks::new(line, [quote]);
        quotes.skip(start + 1);
        let close = loop {
            let at = quotes.next();
            if at.is_none_or(|at| line.get(at + 1) != Some(&quote)) {
                break at;
            }
            doubled = true;
            quotes.next();
        };
        let Some(close) = close else {
            return match self.quoting {
                Quoting::Strict => Err(CsvError::Unclosed { offset: start }),
                Quoting::Lenient => {
                    Self::inner(emit, column, &line[start + 1..], quote, doubled);
                    Ok(line.len())
                }
            };
        };
        let inner = &line[start + 1..close];
        let after = close + 1;
        let mut padded = after;
        if SKIP_SPACE && self.es() {
            while padded < content && self.blank(line[padded]) {
                padded += 1;
            }
        }
        if padded >= content || line[padded] == self.delimiter {
            Self::inner(emit, column, inner, quote, doubled);
            return Ok(padded);
        }
        if self.quoting == Quoting::Strict {
            return Err(CsvError::AfterQuote { offset: after });
        }
        let end =
            memchr::memchr(self.delimiter, &line[after..content]).map_or(content, |n| after + n);
        let mut joined = Vec::with_capacity(end - start);
        if doubled {
            unquote_into(inner, quote, &mut joined);
        } else {
            joined.extend_from_slice(inner);
        }
        joined.extend_from_slice(&line[after..end]);
        emit.joined(column, joined);
        Ok(end)
    }

    /// A quoted field's inner bytes, handed to `emit` as they are when no
    /// quote in them is doubled.
    #[inline]
    fn inner<'b, E: Cells<'b>>(
        emit: &mut E,
        column: usize,
        inner: &'b [u8],
        quote: u8,
        doubled: bool,
    ) {
        if doubled {
            emit.doubled(column, inner, quote);
        } else {
            emit.cell(column, inner, true);
        }
    }

    /// Where a record scan of `chunk` may stop.
    const fn stops<'c>(&self, chunk: &'c [u8]) -> Marks<'c, 3> {
        Marks::new(chunk, [self.quote, b'\n', b'\r'])
    }

    /// Scan a chunk's `stops` from `from` to the next line end outside quotes, keeping
    /// where it stands in `scan`. `None` when the chunk ends first. Built
    /// once for each `skip_initial_space`.
    #[allow(
        clippy::inline_always,
        reason = "out of line it costs the reader loop 9% more instructions"
    )]
    #[inline(always)]
    fn line_end_as<const SKIP_SPACE: bool>(
        &self,
        scan: &mut Scan,
        stops: &mut Marks<'_, 3>,
        from: usize,
    ) -> Option<usize> {
        let (delim, quote, chunk) = (self.delimiter, self.quote, stops.text());
        let mut i = from;
        while i < chunk.len() {
            match *scan {
                Scan::Quoted => {
                    let at = stops.next()?;
                    if chunk[at] == quote {
                        *scan = Scan::QuoteSeen;
                    }
                    i = at + 1;
                }
                Scan::QuoteSeen => {
                    let b = chunk[i];
                    if matches!(b, b'\n' | b'\r') {
                        return stops.next();
                    }
                    *scan = if b == quote {
                        stops.next();
                        Scan::Quoted
                    } else if b == delim {
                        Scan::FieldStart
                    } else {
                        Scan::Plain
                    };
                    i += 1;
                }
                Scan::FieldStart | Scan::Plain => {
                    let Some(at) = stops.next() else {
                        if SKIP_SPACE {
                            self.end_past_space(scan, chunk, i);
                        } else {
                            *scan = if chunk.last() == Some(&delim) {
                                Scan::FieldStart
                            } else {
                                Scan::Plain
                            };
                        }
                        return None;
                    };
                    if chunk[at] != quote {
                        return Some(at);
                    }
                    // A quote opens a field only at the field's start.
                    let opens = if SKIP_SPACE {
                        self.opens_past_space(*scan, chunk, i, at)
                    } else if at == i {
                        *scan == Scan::FieldStart
                    } else {
                        chunk[at - 1] == delim
                    };
                    *scan = if opens { Scan::Quoted } else { Scan::Plain };
                    i = at + 1;
                }
            }
        }
        None
    }

    /// A space `skip_initial_space` drops at a field's start. Under a space
    /// delimiter the spaces after the one that ends a field go too, as
    /// Python reads them. [`Dialect::Elasticsearch`] drops tabs as well, and
    /// never the delimiter.
    const fn blank(&self, b: u8) -> bool {
        if self.es() {
            matches!(b, b' ' | b'\t') && b != self.delimiter
        } else {
            b == b' '
        }
    }

    /// Where the text of a field that starts at `from` begins, past the
    /// spaces `skip_initial_space` drops. The field reader and the record
    /// scanner both read a field's start through it, so they can't disagree
    /// on where a quote opens.
    fn content_start(&self, bytes: &[u8], from: usize) -> usize {
        from + bytes[from..].iter().take_while(|&&b| self.blank(b)).count()
    }

    /// Under `skip_initial_space`, where the field holding `chunk[..end]`
    /// starts: past the last delimiter from `from` on, or at `from` when the
    /// scan stood at a field's start there. `None` inside a field's text.
    fn field_start(&self, scan: Scan, chunk: &[u8], from: usize, end: usize) -> Option<usize> {
        match memchr::memrchr(self.delimiter, &chunk[from..end]) {
            Some(n) => Some(from + n + 1),
            None if scan == Scan::FieldStart => Some(from),
            None => None,
        }
    }

    /// Under `skip_initial_space`, where a chunk with no quote or line end
    /// from `from` on leaves `scan`: at a field's start while its field holds
    /// only the spaces `content_start` drops.
    fn end_past_space(&self, scan: &mut Scan, chunk: &[u8], from: usize) {
        let open = self
            .field_start(*scan, chunk, from, chunk.len())
            .is_some_and(|field| self.content_start(chunk, field) == chunk.len());
        *scan = if open { Scan::FieldStart } else { Scan::Plain };
    }

    /// Under `skip_initial_space`, whether the quote at `at` opens a field:
    /// the field's text, as `content_start` finds it, starts there.
    fn opens_past_space(&self, scan: Scan, chunk: &[u8], from: usize, at: usize) -> bool {
        self.field_start(scan, chunk, from, at)
            .is_some_and(|field| self.content_start(&chunk[..at], field) == at)
    }
}

/// Appends `inner` to `out` with each doubled quote made one.
fn unquote_into(inner: &[u8], quote: u8, out: &mut Vec<u8>) {
    let (mut quotes, mut from) = (Marks::new(inner, [quote]), 0);
    while let Some(at) = quotes.next() {
        out.extend_from_slice(&inner[from..=at]);
        // The other quote of the pair, dropped.
        from = quotes.next().map_or(inner.len(), |at| at + 1);
    }
    out.extend_from_slice(&inner[from..]);
}

/// Takes the columns of a record as `Csv::split_as` reads them.
trait Cells<'b> {
    /// A column whose value is `text` as the record holds it, and whether it was
    /// quoted, which a dialect may read differently. A slice goes in registers,
    /// where a [`FieldValue`] is stored and read back at each call.
    fn cell(&mut self, column: usize, text: &'b [u8], quoted: bool);

    /// A quoted column whose `inner` bytes hold doubled quotes, each to be
    /// read as one.
    fn doubled(&mut self, column: usize, inner: &'b [u8], quote: u8);

    /// A quoted column joined to the text after its closing quote.
    fn joined(&mut self, column: usize, text: Vec<u8>);
}

/// A closure that takes each column's value, trimmed.
struct Each<F> {
    trims: Trims,
    each: F,
}

/// `each` as [`Each`], so the compiler reads the closure's arguments from the
/// bound.
const fn each<'b, F: FnMut(Cow<'b, [u8]>)>(trims: Trims, each: F) -> Each<F> {
    Each { trims, each }
}

impl<'b, F: FnMut(Cow<'b, [u8]>)> Cells<'b> for Each<F> {
    fn cell(&mut self, _column: usize, text: &'b [u8], quoted: bool) {
        (self.each)(Cow::Borrowed(self.trims.of(text, quoted)));
    }

    fn doubled(&mut self, column: usize, inner: &'b [u8], quote: u8) {
        let mut text = Vec::with_capacity(inner.len());
        unquote_into(inner, quote, &mut text);
        self.joined(column, text);
    }

    fn joined(&mut self, _column: usize, text: Vec<u8>) {
        let kept = self.trims.of(&text, true);
        let whole = kept.len() == text.len();
        (self.each)(Cow::Owned(if whole { text } else { kept.to_vec() }));
    }
}

/// Keeps where each column's value lies in `input`, `None` for one the reader joined.
struct Places<'o> {
    input: &'o [u8],
    at: &'o mut Vec<Option<Range<usize>>>,
}

impl<'b> Cells<'b> for Places<'_> {
    fn cell(&mut self, _column: usize, text: &'b [u8], _quoted: bool) {
        self.at
            .push(self.input.subslice_range(text).map(Range::from));
    }

    fn doubled(&mut self, column: usize, inner: &'b [u8], _quote: u8) {
        self.cell(column, inner, true);
    }

    fn joined(&mut self, _column: usize, _text: Vec<u8>) {
        self.at.push(None);
    }
}

/// A record's columns, each written under its name.
struct Named<'c, 'o, 'a, W> {
    csv: &'c Csv,
    /// The header's names, or the generated ones with no header. None when values are
    /// trimmed, so one look-up says a value goes out as it is.
    names: &'c [String],
    /// The header's width, where a column past it is dropped.
    expected: Option<usize>,
    trims: Trims,
    out: &'o mut dyn FieldSink<'a>,
    /// Writes a value the record holds as it is.
    write: W,
}

impl<'c, 'a, W> Named<'c, '_, 'a, W> {
    /// Column `column`'s name: the header's, else the generated name from the table, else
    /// one `namer` spells out. `None` past the width the record is held to.
    fn name<'n>(&self, namer: &'n mut Namer, column: usize) -> Option<&'n str>
    where
        'c: 'n,
    {
        let csv = self.csv;
        self.expected.is_none_or(|n| column < n).then(|| {
            let known = csv.header.get(column);
            known
                .or_else(|| csv.columns.generated().get(column))
                .map_or_else(|| namer.name(csv.columns, column), String::as_str)
        })
    }

    /// Writes a column `names` doesn't hold.
    #[inline(never)]
    fn other<'b>(&mut self, column: usize, text: &'b [u8], quoted: bool)
    where
        W: Fn(&mut dyn FieldSink<'a>, &str, &'b [u8]),
    {
        if let Some(name) = self.name(&mut Namer::default(), column) {
            (self.write)(self.out, name, self.trims.of(text, quoted));
        }
    }
}

impl<'a, 'b, W: Fn(&mut dyn FieldSink<'a>, &str, &'b [u8])> Cells<'b> for Named<'_, '_, 'a, W> {
    #[allow(
        clippy::inline_always,
        reason = "a call a column spills the split loop's registers"
    )]
    #[inline(always)]
    fn cell(&mut self, column: usize, text: &'b [u8], quoted: bool) {
        match self.names.get(column) {
            Some(name) => (self.write)(self.out, name, text),
            None => self.other(column, text, quoted),
        }
    }

    fn doubled(&mut self, column: usize, inner: &'b [u8], quote: u8) {
        if let Some(name) = self.name(&mut Namer::default(), column) {
            let inner = self.trims.of(inner, true);
            self.out
                .field_with(name, Hint::Text, inner.len(), &mut |buf| {
                    unquote_into(inner, quote, buf);
                });
        }
    }

    fn joined(&mut self, column: usize, text: Vec<u8>) {
        if let Some(name) = self.name(&mut Namer::default(), column) {
            self.out
                .field_copy(name, self.trims.of(&text, true), Hint::Text);
        }
    }
}

/// Where the byte `kept` bytes into `input`, NUL bytes not counted, lies.
fn nul_offset(input: &[u8], kept: usize) -> usize {
    input
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b != 0)
        .nth(kept)
        .map_or(input.len(), |(at, _)| at)
}

/// Names the columns past the generated table, written on the stack so a
/// record allocates nothing for its names.
#[derive(Default)]
struct Namer {
    buf: [u8; 32],
}

impl Namer {
    /// Column `column`'s generated name, which never needs quoting.
    fn name(&mut self, columns: ColumnNames, column: usize) -> &str {
        let (prefix, mut number) = match columns {
            ColumnNames::Column1 => ("column_", column.saturating_add(1)),
            ColumnNames::Col0 => ("col_", column),
        };
        // Digits are written back to front into 20 bytes, which hold any `usize`.
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b"0123456789"[number % 10];
            number /= 10;
            if number == 0 {
                break;
            }
        }
        let tail = &digits[at..];
        let end = prefix.len() + tail.len();
        self.buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
        self.buf[prefix.len()..end].copy_from_slice(tail);
        std::str::from_utf8(&self.buf[..end])
            .unwrap_or_else(|_| unreachable!("invariant: a prefix and ASCII digits are UTF-8"))
    }
}

impl Parser for Csv {
    fn name(&self) -> &'static str {
        "csv"
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn hands_on_body(&self) -> bool {
        false
    }

    /// Two columns can hold the same escaped text, so a value isn't searched for.
    fn locate_all(&self, input: &[u8]) -> Option<Vec<Range<usize>>> {
        if self.strip_nul && input.contains(&0) {
            return None;
        }
        let mut at = Vec::new();
        let places = Places { input, at: &mut at };
        self.split(&input[self.bom_len(input)..], places).ok()?;
        at.into_iter().collect()
    }

    /// As RFC 4180 writes a field: quoted, each quote doubled, when it
    /// holds the delimiter, the quote or a line end, is empty or starts with
    /// a byte order mark, or under `skip_initial_space` starts with a space.
    /// Under [`Dialect::Elasticsearch`] a value with a space or tab at either
    /// end is quoted too, and so is a value in place of a quoted one. A quoted
    /// field replaced takes its quotes with it, and the spaces and tabs a trim
    /// dropped inside them.
    /// Refused where the reader would change the value: whitespace around it
    /// under [`Trim::Fields`], a NUL under `strip_nul`.
    fn escape_value(
        &self,
        input: &[u8],
        _field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let trimmed_off = |b: &&u8| {
            self.trim.applies(false) && matches!(b, b' ' | b'\t') && **b != self.delimiter
        };
        let before = input[..at.start].iter().rev().take_while(trimmed_off);
        let after = input[at.end..].iter().take_while(trimmed_off);
        let whole = at.start - before.count()..at.end + after.count();
        let span = quoted_span(input, &whole, |b| b == self.quote);
        let padded = self.es()
            && [value.first(), value.last()]
                .iter()
                .any(|b| matches!(b, Some(b' ' | b'\t')));
        let trims = self.trims(false).of(value, true).len() != value.len();
        if trims || (self.strip_nul && value.contains(&0)) {
            return None;
        }
        let quoted = value.is_empty()
            || value.starts_with(BOM)
            || padded
            || (self.es() && span.is_some())
            || (self.pads && !self.es() && value.first() == Some(&b' '))
            || value
                .iter()
                .any(|&b| b == self.delimiter || b == self.quote || matches!(b, b'\n' | b'\r'));
        if !quoted {
            out.extend_from_slice(value);
            return Some(span.unwrap_or(at));
        }
        out.reserve(value.len() + 2);
        out.push(self.quote);
        for &b in value {
            if b == self.quote {
                out.push(b);
            }
            out.push(b);
        }
        out.push(self.quote);
        Some(span.unwrap_or(whole))
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        parsed(self.record(input, out), input.len())
    }
}

/// Where a [`CsvReader`] stands in the record it's reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// At a field's start, where a quote opens a quoted field.
    FieldStart,
    /// In an unquoted field, where a quote is text.
    Plain,
    /// In a quoted field, where a line end is text.
    Quoted,
    /// Just past a quote in a quoted field: a second quote is text, and
    /// anything else closes the field.
    QuoteSeen,
}

/// Reads one stream of CSV fed in chunks, such as a file or a body read
/// block by block. Keep one a stream.
///
/// A record ends at `\n`, `\r\n` or `\r` outside quotes, so a quoted field
/// can hold line ends and run across any number of chunks. A blank line is
/// no record. Only the record still open at a chunk's end is held between
/// calls, and every record is bounded by `max_bytes`, so the same input gives
/// the same records and errors however it is split.
#[derive(Debug, Clone)]
pub struct CsvReader {
    csv: Arc<Csv>,
    header_row: bool,
    /// The next record is the header.
    header_due: bool,
    /// At the stream's start, the bytes of a byte order mark read so far.
    /// `None` past the start, or with `strip_bom` off.
    bom: Option<usize>,
    held: Vec<u8>,
    scan: Scan,
    max_bytes: usize,
    /// A chunk failed and [`CsvReader::finish`] hasn't ended the stream.
    failed: bool,
    /// The bytes of the header's names up to and with each one.
    widths: Vec<usize>,
    /// The stream's bytes in records so far, and in the names of their rows.
    read: usize,
    names: usize,
}

/// None for a header of names up to 1 KiB each, which never pass the limit.
fn widths(header: &[String]) -> Vec<usize> {
    if header.iter().all(|name| name.len() <= 1 << 10) {
        return Vec::new();
    }
    let up_to = |total: &mut usize, name: &String| {
        *total += name.len();
        Some(*total)
    };
    header.iter().scan(0, up_to).collect()
}

impl CsvReader {
    /// A reader for `config`, at the start of a stream.
    ///
    /// # Errors
    ///
    /// [`CsvConfigError::Separators`] as [`Csv::from_config`].
    /// [`CsvConfigError::HeaderRow`] for
    /// `header_row` with a `header`, [`CsvConfigError::MaxBytes`] for a
    /// `max_bytes` of 0, [`CsvConfigError::Ragged`] for [`Ragged::Error`]
    /// with no header and no `header_row`, and [`CsvConfigError::StripNul`]
    /// for `strip_nul`.
    pub fn from_config(config: &CsvConfig) -> Result<Self, CsvConfigError> {
        if config.header_row && !config.header.is_empty() {
            return Err(CsvConfigError::HeaderRow);
        }
        if config.max_bytes == 0 {
            return Err(CsvConfigError::MaxBytes);
        }
        if config.ragged == Ragged::Error && config.header.is_empty() && !config.header_row {
            return Err(CsvConfigError::Ragged);
        }
        if config.strip_nul {
            return Err(CsvConfigError::StripNul);
        }
        let (header_row, max_bytes) = (config.header_row, config.max_bytes);
        let csv = Csv::build(config.clone())?;
        Ok(Self {
            bom: csv.strip_bom.then_some(0),
            widths: widths(&csv.header),
            read: 0,
            names: 0,
            csv: Arc::new(csv),
            header_row,
            header_due: header_row,
            held: Vec::new(),
            scan: Scan::FieldStart,
            max_bytes,
            failed: false,
        })
    }

    /// Read `chunk`, appending each record it finishes to `out`. A record
    /// the chunk holds whole is borrowed from it, and one begun in an
    /// earlier chunk is owned. With `header_row`, the stream's first record
    /// is the header and isn't appended. Under `strip_bom` a byte order mark
    /// at the stream's start is dropped, split across chunks or not.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] for a record longer than `max_bytes`, and for a
    /// stream whose rows would be written under more than 1 KiB of column
    /// names a byte of it, past the first MiB of names.
    /// [`ParseError::Malformed`] for a header row that doesn't parse. The
    /// records before it are in `out`. An error ends the stream: the reader
    /// drops what it held, refuses each chunk after it with
    /// [`ParseError::Malformed`], and [`Self::finish`] starts the next.
    pub fn frame<'a>(
        &mut self,
        chunk: &'a [u8],
        out: &mut Vec<Frame<'a>>,
    ) -> Result<(), ParseError> {
        if self.failed {
            return Err(ParseError::Malformed {
                offset: 0,
                reason: "a chunk after the stream failed, before finish ended it",
            });
        }
        let read = self.read(chunk, out);
        if read.is_err() {
            self.held.clear();
            self.scan = Scan::FieldStart;
            self.bom = None;
            self.failed = true;
        }
        read
    }

    /// End the stream. The held record, one with no line end after it, goes
    /// to `out`. The next chunk starts a new stream, and under `header_row`
    /// its first record is the header again. Until then [`Self::parse`]
    /// names fields by this stream's header.
    ///
    /// # Errors
    ///
    /// [`ParseError::Malformed`] when the held record is a header row that
    /// doesn't parse, and [`ParseError::Limit`] when it is the start of a
    /// byte order mark longer than `max_bytes`.
    pub fn finish(&mut self, out: &mut Vec<Frame<'_>>) -> Result<(), ParseError> {
        let mark = self.bom.take().unwrap_or(0);
        let result = self.fits(mark).and_then(|()| {
            self.held.extend_from_slice(&BOM[..mark]);
            self.emit(out)
        });
        self.restart();
        result
    }

    /// Stands at the start of a stream.
    fn restart(&mut self) {
        self.held.clear();
        self.scan = Scan::FieldStart;
        self.header_due = self.header_row;
        self.bom = self.csv.strip_bom.then_some(0);
        self.failed = false;
        (self.read, self.names) = (0, 0);
    }

    /// A reader that parses records as this one does now and holds none of its
    /// stream, for a caller that parses with this one let go.
    #[must_use]
    pub fn parsing(&self) -> Self {
        let mut reader = Self {
            csv: Arc::clone(&self.csv),
            held: Vec::new(),
            widths: self.widths.clone(),
            ..*self
        };
        reader.restart();
        reader
    }

    /// Write `record`'s fields into `out`, named by the header in force.
    /// Unlike [`Csv::record`], it leaves a byte order mark: the stream's was
    /// dropped by [`Self::frame`].
    ///
    /// # Errors
    ///
    /// [`ParseError::Malformed`] for each [`CsvError`] the one-record parser
    /// gives, such as text after a closing quote, a quote still open at the
    /// end of the stream under [`Quoting::Strict`], or a field count other
    /// than the header's under [`Ragged::Error`].
    pub fn parse<'a>(
        &self,
        record: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        parsed(self.csv.read(record, Take::Record, out), record.len())
    }

    /// Read `input`, a stream held whole in memory, and hand each record's
    /// fields to `each` in order. It is [`Self::frame`], [`Self::finish`] and
    /// [`Self::parse`] of every record in one call: the header row is read
    /// first under `header_row`, a record with no line end after it is the
    /// last, and the next call starts a new stream. A blank line is no record.
    ///
    /// # Errors
    ///
    /// As [`Self::frame`], [`Self::finish`] and [`Self::parse`]. A stream
    /// that doesn't frame hands nothing to `each`, and one with a record that
    /// doesn't parse hands on the records before it. The reader is ready for
    /// the next stream either way.
    pub fn read_all(
        &mut self,
        input: &[u8],
        mut each: impl FnMut(&Fields<'_>),
    ) -> Result<(), ParseError> {
        let mut frames = Vec::new();
        let cut = self.frame(input, &mut frames);
        let ended = self.finish(&mut frames);
        cut?;
        ended?;
        let mut buffers = FieldBuffers::new();
        for frame in &frames {
            let mut fields = buffers.open(&frame.bytes);
            self.parse(&frame.bytes, &mut fields)?;
            each(&fields);
            buffers = fields.close();
        }
        Ok(())
    }

    /// Bytes of the open record held right now.
    #[must_use]
    pub const fn held(&self) -> usize {
        self.held.len()
    }

    /// Frame `chunk`, the record scan picked once a chunk by
    /// `skip_initial_space`, so the default one runs no test of it.
    fn read<'a>(&mut self, chunk: &'a [u8], out: &mut Vec<Frame<'a>>) -> Result<(), ParseError> {
        if self.csv.pads {
            return self.read_skipping(chunk, out);
        }
        self.read_as::<false>(chunk, out)
    }

    /// [`Self::read`] under `skip_initial_space`, out of line so the default
    /// reading inlines as it would alone.
    #[inline(never)]
    fn read_skipping<'a>(
        &mut self,
        chunk: &'a [u8],
        out: &mut Vec<Frame<'a>>,
    ) -> Result<(), ParseError> {
        self.read_as::<true>(chunk, out)
    }

    fn read_as<'a, const SKIP_SPACE: bool>(
        &mut self,
        chunk: &'a [u8],
        out: &mut Vec<Frame<'a>>,
    ) -> Result<(), ParseError> {
        let chunk = self.skip_bom(chunk);
        let mut start = 0;
        let mut stops = self.csv.stops(chunk);
        while let Some(end) = self
            .csv
            .line_end_as::<SKIP_SPACE>(&mut self.scan, &mut stops, start)
        {
            self.scan = Scan::FieldStart;
            let tail = &chunk[start..end];
            self.fits(tail.len())?;
            if !self.held.is_empty() {
                self.held.extend_from_slice(tail);
                self.emit(out)?;
            } else if !tail.is_empty() {
                if self.header_due {
                    self.take_header(tail)?;
                } else {
                    self.charge(tail)?;
                    Frame::append(tail, out);
                }
            }
            start = end + 1;
        }
        let tail = &chunk[start..];
        self.fits(tail.len())?;
        self.held.extend_from_slice(tail);
        Ok(())
    }

    /// Drop the stream's byte order mark from the start of `chunk`. Part of
    /// a mark at the chunk's end waits for the next chunk, and bytes that
    /// turn out not to be one are the first record's.
    fn skip_bom<'c>(&mut self, chunk: &'c [u8]) -> &'c [u8] {
        let Some(seen) = self.bom else {
            return chunk;
        };
        let want = &BOM[seen..];
        let n = want.len().min(chunk.len());
        if chunk[..n] != want[..n] {
            self.bom = None;
            if seen > 0 {
                self.held.extend_from_slice(&BOM[..seen]);
                self.scan = Scan::Plain;
            }
            return chunk;
        }
        self.bom = (n < want.len()).then_some(seen + n);
        &chunk[n..]
    }

    const fn fits(&self, more: usize) -> Result<(), ParseError> {
        if self.held.len().saturating_add(more) > self.max_bytes {
            return Err(ParseError::Limit {
                what: "CSV record bytes",
            });
        }
        Ok(())
    }

    /// Hand on the held record: the header when one is due, else a frame.
    fn emit(&mut self, out: &mut Vec<Frame<'_>>) -> Result<(), ParseError> {
        let record = std::mem::take(&mut self.held);
        if record.is_empty() {
            return Ok(());
        }
        if self.header_due {
            return self.take_header(&record);
        }
        self.charge(&record)?;
        out.push(Frame::new(record));
        Ok(())
    }

    /// Count `record`'s bytes, and the names its row is written under.
    fn charge(&mut self, record: &[u8]) -> Result<(), ParseError> {
        self.read = self.read.saturating_add(record.len() + 1);
        let Some(last) = self.widths.len().checked_sub(1) else {
            return Ok(());
        };
        let field = memchr::memchr_iter(self.csv.delimiter, record).count();
        let names = self.widths[field.min(last)];
        self.names = self.names.saturating_add(names);
        if self.names > self.read.saturating_mul(1 << 10).max(1 << 20) {
            return Err(ParseError::Limit {
                what: "column names longer in total than the stream allows",
            });
        }
        Ok(())
    }

    #[cold]
    fn take_header(&mut self, record: &[u8]) -> Result<(), ParseError> {
        let names = self.csv.values(record, self.csv.trims(true));
        let header = parts(names.map_err(|e| e.parse_error(record.len()))?);
        self.widths = widths(&header);
        self.read = self.read.saturating_add(record.len() + 1);
        Arc::make_mut(&mut self.csv).header = header;
        self.header_due = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn csv(header: &[&str]) -> Csv {
        Csv::from_config(&CsvConfig {
            header: header.iter().map(|h| (*h).to_owned()).collect(),
            ..CsvConfig::default()
        })
        .unwrap()
    }

    /// `split_values` is the values `record` writes, in order, whatever the
    /// header says, and it reads what a caller's own header leaves alone.
    #[test]
    fn split_values_gives_a_records_values_with_no_header() {
        let rows: [(&str, &[&str]); 8] = [
            ("a,b,c", &["a", "b", "c"]),
            ("a,\"b,\"\"c\"\",d\",e\r\n", &["a", "b,\"c\",d", "e"]),
            (",,", &["", "", ""]),
            ("only", &["only"]),
            ("a,\"\n multi\nline \",z", &["a", "\n multi\nline ", "z"]),
            ("\u{e9},\u{4e16}\u{754c}", &["\u{e9}", "\u{4e16}\u{754c}"]),
            ("", &[]),
            ("\r\n", &[]),
        ];
        let any = csv(&[]);
        let named = csv(&["x"]);
        for (line, want) in rows {
            for p in [&any, &named] {
                let got = p.split_values(line.as_bytes()).unwrap();
                assert_eq!(got, want, "{line:?}");
            }
            let mut out = Fields::new();
            any.record(line.as_bytes(), &mut out).unwrap();
            let written: Vec<String> = out
                .iter()
                .map(|(_, v)| String::from_utf8_lossy(&v.bytes).into_owned())
                .collect();
            assert_eq!(written, want, "{line:?}");
        }
        // A value with no doubled quote is the input's own bytes.
        let values = any.split_values(b"plain,\"quoted\"").unwrap();
        assert!(
            values.iter().all(|v| matches!(v, Cow::Borrowed(_))),
            "{values:?}"
        );
    }

    #[test]
    fn split_values_follows_the_parsers_byte_rules() {
        let bom = |strip_bom| {
            Csv::from_config(&CsvConfig {
                strip_bom,
                ..CsvConfig::default()
            })
            .unwrap()
        };
        let line = b"\xEF\xBB\xBFa,b";
        assert_eq!(bom(true).split_values(line).unwrap(), ["a", "b"]);
        assert_eq!(bom(false).split_values(line).unwrap(), ["\u{feff}a", "b"]);

        let trimmer = Csv::from_config(&CsvConfig {
            trim: Trim::Fields,
            strip_nul: true,
            ..CsvConfig::default()
        })
        .unwrap();
        assert_eq!(
            trimmer.split_values(b" a ,\0b\0 ,c").unwrap(),
            ["a", "b", "c"]
        );
        // A byte that isn't UTF-8 is replaced.
        assert_eq!(csv(&[]).split_values(b"a,\xFF").unwrap(), ["a", "\u{fffd}"]);

        let strict = Csv::from_config(&CsvConfig {
            quoting: Quoting::Strict,
            ..CsvConfig::default()
        })
        .unwrap();
        assert_eq!(
            strict.split_values(b"a,\"open"),
            Err(CsvError::Unclosed { offset: 2 })
        );
        assert_eq!(
            strict.split_values(b"a,\"x\"y"),
            Err(CsvError::AfterQuote { offset: 5 })
        );
    }

    fn pairs(out: &Fields<'_>) -> Vec<(String, String)> {
        out.iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect()
    }

    fn fields(p: &Csv, line: &str) -> Result<Vec<(String, String)>, ParseError> {
        let mut out = Fields::new();
        p.parse(line.as_bytes(), &mut out)?;
        Ok(pairs(&out))
    }

    fn owned(want: &[(&str, &str)]) -> Vec<(String, String)> {
        want.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    /// `first_record`, else `record`, as each field's bytes. A failure must
    /// leave the sink empty.
    fn values(p: &Csv, input: &[u8], first: bool) -> Result<Vec<Vec<u8>>, CsvError> {
        let mut out = Fields::new();
        let got = if first {
            p.first_record(input, &mut out)
        } else {
            p.record(input, &mut out)
        };
        let written: Vec<Vec<u8>> = out.iter().map(|(_, v)| v.bytes.to_vec()).collect();
        match got {
            Ok(n) => {
                assert_eq!(n, written.len(), "{input:?}");
                Ok(written)
            }
            Err(e) => {
                assert!(written.is_empty(), "{e} wrote {written:?}");
                Err(e)
            }
        }
    }

    #[cfg(feature = "record")]
    #[test]
    fn a_dotted_header_name_is_written_quoted_and_reads_back_whole() {
        let p = csv(&["a.b", "c"]);
        for (name, value) in [(r#"["a.b"]"#, "1"), ("c", "2")] {
            let mut out = Fields::new();
            p.parse(b"1,2", &mut out).unwrap();
            let got = out
                .get(name)
                .map(|v| String::from_utf8_lossy(&v.bytes).into_owned());
            assert_eq!(got.as_deref(), Some(value), "{name}");
            {
                use crate::sub::record::record::Record;
                let keys: Vec<_> = crate::sub::core::path::keys(name).collect();
                let at = (&out).find(&keys[..]).unwrap();
                assert_eq!((&out).text(at).unwrap(), value, "{name}");
            }
        }
    }

    #[test]
    fn quoted_doubled_and_extra_columns() {
        let line = "2026-11-26,\"Smith, J\",\"said \"\"hi\"\"\",extra,\r\n";
        let p = csv(&["time", "user", "msg"]);
        let want = [
            ("time", "2026-11-26"),
            ("user", "Smith, J"),
            ("msg", "said \"hi\""),
            ("column_4", "extra"),
            ("column_5", ""),
        ];
        assert_eq!(fields(&p, line).unwrap(), owned(&want));
        let p = Csv::from_config(&CsvConfig {
            columns: ColumnNames::Col0,
            ..CsvConfig::default()
        })
        .unwrap();
        let got = fields(&p, "a,b").unwrap();
        assert_eq!(got, owned(&[("col_0", "a"), ("col_1", "b")]));
    }

    #[test]
    fn generated_names_run_on_past_the_table() {
        let columns = GENERATED + 44;
        let line = (0..columns)
            .map(|n| format!("v{n}"))
            .collect::<Vec<_>>()
            .join(",");
        for (scheme, name, header) in [
            (ColumnNames::Column1, "column_", vec![]),
            (ColumnNames::Col0, "col_", vec![]),
            (
                ColumnNames::Column1,
                "column_",
                vec!["a".to_owned(), "b".to_owned()],
            ),
            (
                ColumnNames::Col0,
                "col_",
                vec!["a".to_owned(), "b".to_owned()],
            ),
        ] {
            let named = header.len();
            let p = Csv::from_config(&CsvConfig {
                columns: scheme,
                header,
                ..CsvConfig::default()
            })
            .unwrap();
            let got = fields(&p, &line).unwrap();
            assert_eq!(got.len(), columns);
            let first = usize::from(scheme == ColumnNames::Column1);
            for (n, (field, value)) in got.iter().enumerate() {
                let want = match (n < named, n) {
                    (true, 0) => "a".to_owned(),
                    (true, _) => "b".to_owned(),
                    (false, _) => format!("{name}{}", n + first),
                };
                assert_eq!((field, value), (&want, &format!("v{n}")), "{scheme:?} {n}");
            }
        }
    }

    #[test]
    fn a_tab_separated_record_and_a_newline_inside_quotes() {
        let p = Csv::from_config(&CsvConfig {
            delimiter: '\t',
            ..CsvConfig::default()
        })
        .unwrap();
        let got = fields(&p, "a\t\"b\nc\"").unwrap();
        assert_eq!(got[1].1, "b\nc");
    }

    #[test]
    fn broken_records_and_configs() {
        let p = csv(&[]);
        assert!(matches!(
            fields(&p, "a,\"open"),
            Err(ParseError::Malformed { .. })
        ));
        assert!(matches!(
            fields(&p, "\"a\"b,c"),
            Err(ParseError::Malformed { .. })
        ));
        assert!(!p.detectable());
        let written = r#"{"header_row":true,"columns":"col_0","max_bytes":64}"#;
        let read: CsvConfig = serde_json::from_str(written).unwrap();
        assert_eq!(read, config(true, ColumnNames::Col0, 64));
        let written = r#"{"quoting":"lenient","ragged":"error","strip_bom":false,"strip_nul":true,"trim":"all"}"#;
        let read: CsvConfig = serde_json::from_str(written).unwrap();
        let want = CsvConfig {
            quoting: Quoting::Lenient,
            ragged: Ragged::Error,
            strip_bom: false,
            strip_nul: true,
            trim: Trim::All,
            ..CsvConfig::default()
        };
        assert_eq!(read, want);
        for bad in [
            r#"{"columns":"col_1"}"#,
            r#"{"quoting":"loose"}"#,
            r#"{"ragged":"drop"}"#,
            r#"{"trim":"both"}"#,
        ] {
            assert!(serde_json::from_str::<CsvConfig>(bad).is_err(), "{bad}");
        }
        let set = |f: fn(&mut CsvConfig)| {
            let mut c = CsvConfig::default();
            f(&mut c);
            c
        };
        // Each config, then whether the one-record parser and a reader take it.
        for (config, one_record, stream_ok) in [
            (set(|c| c.delimiter = '"'), false, false),
            (set(|c| c.delimiter = '\u{e9}'), false, false),
            (set(|c| c.delimiter = '\n'), false, false),
            (set(|c| c.quote = '\r'), false, false),
            (set(|c| c.header_row = true), false, true),
            (
                set(|c| {
                    c.header_row = true;
                    c.header = vec!["a".into()];
                }),
                false,
                false,
            ),
            (set(|c| c.max_bytes = 0), true, false),
            (set(|c| c.strip_nul = true), true, false),
            (
                set(|c| {
                    c.strip_nul = true;
                    c.delimiter = '\0';
                }),
                false,
                false,
            ),
            (set(|c| c.ragged = Ragged::Error), false, false),
            (
                set(|c| {
                    c.ragged = Ragged::Error;
                    c.header = vec!["a".into()];
                }),
                true,
                true,
            ),
            (
                set(|c| {
                    c.ragged = Ragged::Error;
                    c.header_row = true;
                }),
                false,
                true,
            ),
        ] {
            assert_eq!(Csv::from_config(&config).is_ok(), one_record, "{config:?}");
            let reader = CsvReader::from_config(&config);
            assert_eq!(reader.is_ok(), stream_ok, "{config:?}");
        }
    }

    /// A record case: a name, the config, whether it's `first_record`, the
    /// input, and its fields or error.
    type One<'c> = (
        &'c str,
        &'c CsvConfig,
        bool,
        &'c str,
        Result<&'c [&'c str], CsvError>,
    );

    /// Each case reads as it says, and on a one-record case the parser gives
    /// the same answer as `Done`, `NoMatch` or `Malformed`.
    fn check_records(cases: &[One<'_>]) {
        for (name, config, first, input, want) in cases {
            let p = Csv::from_config(config).unwrap();
            let want: Result<Vec<Vec<u8>>, CsvError> =
                want.map(|v| v.iter().map(|s| s.as_bytes().to_vec()).collect());
            assert_eq!(
                values(&p, input.as_bytes(), *first),
                want,
                "{name}: {input:?}"
            );
            if *first {
                continue;
            }
            let mut out = Fields::new();
            let parsed = p.parse(input.as_bytes(), &mut out);
            match &want {
                Ok(v) if v.is_empty() => assert_eq!(parsed.unwrap(), Parsed::NoMatch, "{name}"),
                Ok(_) => assert_eq!(parsed.unwrap(), Parsed::Done, "{name}"),
                Err(_) => assert!(
                    matches!(parsed, Err(ParseError::Malformed { .. })),
                    "{name}"
                ),
            }
        }
    }

    /// A log tailer's `split_csv` table and line handling: strict quotes,
    /// NUL dropped first, the byte order mark left to the tailer, and a field
    /// count held to the header, with its error messages.
    #[test]
    fn a_line_reads_as_the_tailer_splits_it() {
        use CsvError::{AfterQuote, Columns, Unclosed};
        let tailer = CsvConfig {
            strip_nul: true,
            strip_bom: false,
            ..CsvConfig::default()
        };
        let named = CsvConfig {
            header: vec!["a".into(), "b".into()],
            ragged: Ragged::Error,
            ..tailer
        };
        let t = &tailer;
        check_records(&[
            ("split_csv", t, false, "a,b,c", Ok(&["a", "b", "c"])),
            ("split_csv", t, false, "a,,c", Ok(&["a", "", "c"])),
            ("split_csv", t, false, "a,", Ok(&["a", ""])),
            ("split_csv", t, false, "\"a,b\",c", Ok(&["a,b", "c"])),
            (
                "split_csv",
                t,
                false,
                "\"say \"\"hi\"\"\",x",
                Ok(&["say \"hi\"", "x"]),
            ),
            (
                "split_csv",
                t,
                false,
                "\"two\nlines\",x",
                Ok(&["two\nlines", "x"]),
            ),
            ("split_csv", t, false, "x\"y,z", Ok(&["x\"y", "z"])),
            ("split_csv", t, false, "\"\"", Ok(&[""])),
            ("split_csv", t, false, "\"open", Err(Unclosed { offset: 0 })),
            (
                "split_csv",
                t,
                false,
                "\"ab\"c,d",
                Err(AfterQuote { offset: 4 }),
            ),
            ("field count", &named, false, "1,2", Ok(&["1", "2"])),
            (
                "field count",
                &named,
                false,
                "1",
                Err(Columns {
                    expected: 2,
                    got: 1,
                }),
            ),
            (
                "field count",
                &named,
                false,
                "1,2,3",
                Err(Columns {
                    expected: 2,
                    got: 3,
                }),
            ),
            (
                "a quote error first",
                &named,
                false,
                "\"open,2",
                Err(Unclosed { offset: 0 }),
            ),
            ("NUL dropped first", t, false, "a\0,\0b\0", Ok(&["a", "b"])),
            (
                "NUL dropped first",
                t,
                false,
                "\0\"x\0\"\0,y",
                Ok(&["x", "y"]),
            ),
            (
                "an offset counts NUL",
                t,
                false,
                "\0\"open",
                Err(Unclosed { offset: 1 }),
            ),
            ("NUL alone is blank", t, false, "\0\0", Ok(&[])),
            (
                "a mark mid-file stays",
                t,
                false,
                "\u{feff}a",
                Ok(&["\u{feff}a"]),
            ),
            // split_csv gives one empty field: the tailer skips a blank line first.
            ("an empty line", t, false, "", Ok(&[])),
            // split_csv keeps the `\r`: the tailer drops one `\r` a line first.
            ("a line end after it", t, false, "a\r", Ok(&["a"])),
            ("first, strict", t, true, "a\n\"b", Ok(&["a"])),
            (
                "first, broken",
                t,
                true,
                "\n\"a\"b\nc",
                Err(AfterQuote { offset: 4 }),
            ),
        ]);
        for (e, text) in [
            (Unclosed { offset: 0 }, "a quoted field is not closed"),
            (AfterQuote { offset: 4 }, "text follows a closing quote"),
            (
                Columns {
                    expected: 3,
                    got: 2,
                },
                "expected 3 fields, got 2",
            ),
        ] {
            assert_eq!(e.to_string(), text);
        }
    }

    /// csv-core's lenient reading of one record, and the first record of an
    /// input as a CSV function reads it, its upstream cases first.
    #[test]
    fn lenient_and_first_records_read_as_csv_core() {
        let lenient = CsvConfig {
            quoting: Quoting::Lenient,
            ..CsvConfig::default()
        };
        let spaced = CsvConfig {
            delimiter: ' ',
            ..lenient.clone()
        };
        let l = &lenient;
        check_records(&[
            (
                "text after a closing quote",
                l,
                false,
                "\"a\"b,c",
                Ok(&["ab", "c"]),
            ),
            (
                "quotes after it are text",
                l,
                false,
                "\"a\"b\"c\",d",
                Ok(&["ab\"c\"", "d"]),
            ),
            ("open quote at the end", l, false, "\"open", Ok(&["open"])),
            (
                "open quote after a pair",
                l,
                false,
                "\"ab\"\"",
                Ok(&["ab\""]),
            ),
            (
                "open quote keeps a line end",
                l,
                false,
                "\"a\n",
                Ok(&["a\n"]),
            ),
            ("closed, then a line end", l, false, "\"a\"\r\n", Ok(&["a"])),
            (
                "a mark at the start",
                l,
                false,
                "\u{feff}a,b",
                Ok(&["a", "b"]),
            ),
            (
                "parse_csv valid",
                l,
                true,
                "foo,bar,\"foo \"\", bar\"",
                Ok(&["foo", "bar", "foo \", bar"]),
            ),
            (
                "parse_csv custom_delimiter",
                &spaced,
                true,
                "foo bar",
                Ok(&["foo", "bar"]),
            ),
            ("parse_csv single_value", l, true, "foo", Ok(&["foo"])),
            ("parse_csv empty_string", l, true, "", Ok(&[])),
            (
                "parse_csv multiple_lines",
                l,
                true,
                "first,line\nsecond,line,with,more",
                Ok(&["first", "line"]),
            ),
            (
                "the first record only",
                l,
                true,
                "a,b\nc,d",
                Ok(&["a", "b"]),
            ),
            (
                "blank lines before it",
                l,
                true,
                "\r\n\na,b\nc",
                Ok(&["a", "b"]),
            ),
            (
                "a quoted line end in it",
                l,
                true,
                "a,\"b\nc\",d\ne",
                Ok(&["a", "b\nc", "d"]),
            ),
            (
                "an open quote to the end",
                l,
                true,
                "\"open\nrest",
                Ok(&["open\nrest"]),
            ),
            ("a mark before it", l, true, "\u{feff}a,b", Ok(&["a", "b"])),
            ("a mark alone", l, true, "\u{feff}", Ok(&[])),
            ("line ends alone", l, true, "\r\n\r\n", Ok(&[])),
            (
                "a DNS export row",
                l,
                true,
                "\"2020-07-23 23:00:02\",\"jdoe\",\"192.0.2.1\",\"Allowed\"\n",
                Ok(&["2020-07-23 23:00:02", "jdoe", "192.0.2.1", "Allowed"]),
            ),
        ]);
        let p = Csv::from_config(&lenient).unwrap();
        let want = vec![b"foo".to_vec(), b"b\xffar".to_vec()];
        assert_eq!(
            values(&p, b"foo,b\xffar", true),
            Ok(want),
            "parse_csv invalid_utf8"
        );
    }

    /// What a stream gave: each record's fields or the kind of its parse
    /// error, then the kind of the stream's own error.
    type Got = (
        Vec<Result<Vec<(String, String)>, &'static str>>,
        Option<&'static str>,
    );

    const fn kind(e: &ParseError) -> &'static str {
        match e {
            ParseError::Malformed { .. } => "malformed",
            ParseError::Limit { .. }
            | ParseError::Frame(crate::sub::parser::parse::FrameError::TooLong { .. }) => "limit",
            _ => "other",
        }
    }

    /// Feed `chunks` in order, stopping at the first error, then finish,
    /// which starts the next stream after an error too.
    fn stream(reader: &mut CsvReader, chunks: &[&[u8]]) -> Got {
        let mut frames = Vec::new();
        let failed = chunks
            .iter()
            .find_map(|&c| reader.frame(c, &mut frames).err());
        let finished = reader.finish(&mut frames);
        let failed = failed.or_else(|| finished.err()).map(|e| kind(&e));
        let rows = frames
            .iter()
            .map(|f| {
                let mut out = Fields::new();
                reader
                    .parse(&f.bytes, &mut out)
                    .map(|_| pairs(&out))
                    .map_err(|e| kind(&e))
            })
            .collect();
        (rows, failed)
    }

    /// A real file padded after each comma, its titles quoted. Under
    /// `skip_initial_space` each line is the three fields Python's
    /// `skipinitialspace` reads, however the stream is cut, and a title
    /// holding a comma is one field. By default the padding is text and the
    /// quote after it doesn't open a field.
    #[test]
    fn skip_initial_space_lets_a_quote_open_after_the_padding() {
        let file =
            grippo_testkit::corpus::file_bytes("jc", "tests/fixtures/generic/csv-deniro.csv");
        let skip = CsvConfig {
            skip_initial_space: true,
            ..CsvConfig::default()
        };
        let one = Csv::from_config(&skip).unwrap();
        let space_quote = CsvConfig {
            quote: ' ',
            ..skip.clone()
        };
        assert!(matches!(
            Csv::from_config(&space_quote),
            Err(CsvConfigError::SpaceQuote)
        ));
        assert!(matches!(
            CsvReader::from_config(&space_quote),
            Err(CsvConfigError::SpaceQuote)
        ));
        let lines: Vec<&[u8]> = grippo_testkit::corpus::lines(&file)
            .map(|(_, l)| l)
            .collect();
        assert_eq!(lines.len(), 88);
        for line in &lines {
            let values = one.split_values(line).unwrap();
            assert_eq!(values.len(), 3, "{values:?}");
            assert!(
                values.iter().all(|v| !v.starts_with([' ', '"'])),
                "{values:?}"
            );
        }
        assert_eq!(
            one.split_values(lines[0]).unwrap(),
            ["Year", "Score", "Title"]
        );
        let titled = |title: &str| {
            let line = lines
                .iter()
                .find(|l| l.ends_with(format!("\"{title}\"").as_bytes()))
                .unwrap();
            one.split_values(line).unwrap()[2].clone().into_owned()
        };
        for title in ["Hi, Mom!", "The Godfather, Part II", "New York, New York"] {
            assert_eq!(titled(title), title);
        }
        let plain = Csv::from_config(&CsvConfig::default()).unwrap();
        assert_eq!(
            plain.split_values(b"1970,  73, \"Hi, Mom!\"").unwrap(),
            ["1970", "  73", " \"Hi", " Mom!\""]
        );

        let streamed = CsvConfig {
            header_row: true,
            ..skip.clone()
        };
        let mut first: Option<Got> = None;
        for chunks in splits(&file) {
            let got = stream(&mut CsvReader::from_config(&streamed).unwrap(), &chunks);
            match &first {
                Some(want) => assert_eq!(&got, want, "cut at {}", chunks[0].len()),
                None => first = Some(got),
            }
        }
        let (rows, failed) = first.unwrap();
        assert_eq!((rows.len(), failed), (87, None));
        let mom = owned(&[("Year", "1970"), ("Score", "73"), ("Title", "Hi, Mom!")]);
        assert!(rows.contains(&Ok(mom)));

        let column = |c: CsvConfig| CsvConfig {
            columns: ColumnNames::Column1,
            ..c
        };
        check(&[
            (
                "padding cut before the quote, a delimiter inside it",
                column(skip.clone()),
                &["1,  ", " \"b,c\"\n"],
                &[Ok(&[("column_1", "1"), ("column_2", "b,c")])],
                None,
            ),
            (
                "padding at the record's start, a line end inside the quote",
                column(skip.clone()),
                &[" ", " \"a\nb\",c\n"],
                &[Ok(&[("column_1", "a\nb"), ("column_2", "c")])],
                None,
            ),
            (
                "a quote after text and spaces is text, so the line end ends the record",
                column(skip.clone()),
                &["a b \"c\nd\n"],
                &[Ok(&[("column_1", "a b \"c")]), Ok(&[("column_1", "d")])],
                None,
            ),
            (
                "under a space delimiter a run of spaces is one, cut across chunks",
                column(CsvConfig {
                    delimiter: ' ',
                    ..skip
                }),
                &["a ", " \"b c\"\n"],
                &[Ok(&[("column_1", "a"), ("column_2", "b c")])],
                None,
            ),
            (
                "off, the padding is text and the quote too",
                column(CsvConfig::default()),
                &["1,  ", " \"b,c\"\n"],
                &[Ok(&[
                    ("column_1", "1"),
                    ("column_2", "   \"b"),
                    ("column_3", "c\""),
                ])],
                None,
            ),
        ]);
    }

    fn elasticsearch(delimiter: char, trim: Trim) -> Csv {
        Csv::from_config(&CsvConfig {
            delimiter,
            trim,
            dialect: Dialect::Elasticsearch,
            ..CsvConfig::default()
        })
        .unwrap()
    }

    /// The Elasticsearch dialect pads and trims as its `csv` processor does,
    /// apart from trimming the last unquoted value's end too. Each row is the
    /// delimiter, the trim, an input, and its values or its error.
    #[test]
    fn the_elasticsearch_dialect_drops_padding_around_quotes_and_trims_unquoted_values() {
        type Row<'a> = (char, Trim, &'a str, Result<&'a [&'a str], CsvError>);
        let rows: &[Row<'_>] = &[
            // Without a trim an unquoted value keeps its whitespace.
            (',', Trim::None, " 1 , 2 ,3", Ok(&[" 1 ", " 2 ", "3"])),
            (',', Trim::Fields, " 1 , 2 ,3 ", Ok(&["1", "2", "3"])),
            // Padding around a quote is no text, with a trim or not.
            (',', Trim::None, "a, \"b,c\" ,d", Ok(&["a", "b,c", "d"])),
            (',', Trim::None, "1,\t\"x\"\t,3", Ok(&["1", "x", "3"])),
            (',', Trim::Fields, "a ,\"b \" ", Ok(&["a", "b "])),
            // A quoted value keeps what is inside its quotes, trimmed or not.
            (',', Trim::Fields, "\"  x  \",  y  ", Ok(&["  x  ", "y"])),
            (
                ',',
                Trim::None,
                "\"a \"\"q\"\" b\",\" z \"",
                Ok(&["a \"q\" b", " z "]),
            ),
            (',', Trim::Fields, "\"\",x", Ok(&["", "x"])),
            // A trim empties a value of blanks, and takes no other character.
            (',', Trim::Fields, "   ,x", Ok(&["", "x"])),
            (
                ',',
                Trim::Fields,
                "\u{a0}a\u{a0},b",
                Ok(&["\u{a0}a\u{a0}", "b"]),
            ),
            // A quote inside an unquoted value is text.
            (',', Trim::Fields, " a\"b ,c", Ok(&["a\"b", "c"])),
            // The delimiter is never padding, a tab included.
            ('\t', Trim::None, "a\t\tb", Ok(&["a", "", "b"])),
            ('\t', Trim::None, "a\t \"x y\"\tb", Ok(&["a", "x y", "b"])),
            // Text after a closing quote is an error, padding or not.
            (
                ',',
                Trim::None,
                "\"x\"y,2",
                Err(CsvError::AfterQuote { offset: 3 }),
            ),
            (
                ',',
                Trim::None,
                "\"x\" y,2",
                Err(CsvError::AfterQuote { offset: 3 }),
            ),
            (
                ',',
                Trim::None,
                "a,\"open",
                Err(CsvError::Unclosed { offset: 2 }),
            ),
            (',', Trim::None, "", Ok(&[])),
        ];
        for &(delimiter, trim, input, ref want) in rows {
            let got: Result<Vec<String>, CsvError> = elasticsearch(delimiter, trim)
                .split_values(input.as_bytes())
                .map(|v| v.into_iter().map(Cow::into_owned).collect());
            let want: Result<Vec<String>, CsvError> = match want {
                Ok(w) => Ok(w.iter().map(|&v| v.to_owned()).collect()),
                Err(e) => Err(*e),
            };
            assert_eq!(got, want, "{input:?}");
        }
        // The standard reading keeps the padding and the quote after it.
        assert_eq!(
            csv(&[]).split_values(b"a, \"b,c\"").unwrap(),
            ["a", " \"b", "c\""]
        );
    }

    /// Settings the dialect refuses: the other padding rule, and a quote it
    /// would drop.
    #[test]
    fn the_elasticsearch_dialect_refuses_what_it_would_pad_away() {
        let es = CsvConfig {
            dialect: Dialect::Elasticsearch,
            ..CsvConfig::default()
        };
        for (config, want) in [
            (
                CsvConfig {
                    skip_initial_space: true,
                    ..es.clone()
                },
                "dialect",
            ),
            (
                CsvConfig {
                    quote: ' ',
                    ..es.clone()
                },
                "space",
            ),
            (
                CsvConfig {
                    quote: '\t',
                    ..es.clone()
                },
                "space",
            ),
            (
                CsvConfig {
                    quote: '\t',
                    delimiter: ';',
                    ..CsvConfig::default()
                },
                "built",
            ),
            (es, "built"),
        ] {
            for built in [
                Csv::from_config(&config).map(drop),
                CsvReader::from_config(&config).map(drop),
            ] {
                match (built, want) {
                    (Err(CsvConfigError::Dialect), "dialect")
                    | (Err(CsvConfigError::SpaceQuote), "space")
                    | (Ok(()), "built") => {}
                    (got, _) => panic!("{config:?}: {got:?}"),
                }
            }
        }
    }

    /// A reader frames a quote that opens after the padding, however the
    /// stream is cut, and reads the values as the one-record parser does.
    #[test]
    fn a_reader_in_the_elasticsearch_dialect_finds_a_quote_after_padding() {
        let es = |trim| CsvConfig {
            dialect: Dialect::Elasticsearch,
            trim,
            ..CsvConfig::default()
        };
        check(&[
            (
                "padding before the quote, a line end inside it",
                es(Trim::None),
                &["a, \"x\n", "y\" ,b\nc,d,e\n"],
                &[
                    Ok(&[("column_1", "a"), ("column_2", "x\ny"), ("column_3", "b")]),
                    Ok(&[("column_1", "c"), ("column_2", "d"), ("column_3", "e")]),
                ],
                None,
            ),
            (
                "a tab before the quote and padding after, cut inside the padding",
                es(Trim::Fields),
                &["a,\t", "\"x\ny\"\t", " ,b \n"],
                &[Ok(&[
                    ("column_1", "a"),
                    ("column_2", "x\ny"),
                    ("column_3", "b"),
                ])],
                None,
            ),
            (
                "a quote after text and padding is text",
                es(Trim::None),
                &["a b \"c\nd\n"],
                &[Ok(&[("column_1", "a b \"c")]), Ok(&[("column_1", "d")])],
                None,
            ),
            (
                "padding the quote's end can't take is the record's error",
                es(Trim::None),
                &["\"x\" y,2\n"],
                &[Err("malformed")],
                None,
            ),
        ]);
    }

    /// A real file padded after each comma, as the Python reading takes it,
    /// reads the same under the dialect with a trim, header row included,
    /// however the stream is cut. Without one the unquoted values keep their
    /// padding.
    #[test]
    fn the_elasticsearch_dialect_reads_a_real_padded_file_as_python_does() {
        let file =
            grippo_testkit::corpus::file_bytes("jc", "tests/fixtures/generic/csv-deniro.csv");
        let python = CsvConfig {
            skip_initial_space: true,
            header_row: true,
            ..CsvConfig::default()
        };
        let es = |trim| CsvConfig {
            dialect: Dialect::Elasticsearch,
            header_row: true,
            trim,
            ..CsvConfig::default()
        };
        let want = stream(&mut CsvReader::from_config(&python).unwrap(), &[&file]);
        assert_eq!((want.0.len(), want.1), (87, None));
        for chunks in splits(&file) {
            let got = stream(
                &mut CsvReader::from_config(&es(Trim::All)).unwrap(),
                &chunks,
            );
            assert_eq!(got, want, "cut at {}", chunks[0].len());
        }
        let (rows, failed) = stream(
            &mut CsvReader::from_config(&es(Trim::None)).unwrap(),
            &[&file],
        );
        assert_eq!((rows.len(), failed), (87, None));
        // An unquoted score keeps its padding, a quoted title and header name lose theirs.
        let mom = owned(&[("Year", "1970"), ("Score", "  73"), ("Title", "Hi, Mom!")]);
        assert!(rows.contains(&Ok(mom)));
    }

    /// A value written for the dialect reads back as it was, blanks and all.
    #[test]
    fn a_value_written_for_the_elasticsearch_dialect_reads_back() {
        for trim in [Trim::None, Trim::Fields] {
            let es = elasticsearch(',', trim);
            for value in [" x ", "\tx", "x\t", " ", "a, b", "q\"q", "", "plain"] {
                let mut written = Vec::new();
                let span = es
                    .escape_value(b"1,2", 0, 2..3, value.as_bytes(), &mut written)
                    .unwrap();
                let line = [&b"1,"[..], &written, &b"1,2"[span.end..]].concat();
                let got = es.split_values(&line).unwrap();
                assert_eq!(got[1], value, "{value:?} under {trim:?}");
            }
        }
    }

    /// Python's `csv` module under `skipinitialspace` is the reference, for
    /// every delimiter. Each generated line and each line of the corpus's
    /// CSV files reads as it does, one at a time and as one stream cut every
    /// 7 bytes. `tests/fixtures/csv/skipinitialspace.py` writes the fixture.
    #[test]
    fn skip_initial_space_reads_as_python_does() {
        use std::collections::BTreeMap;

        let fixture = include_str!("../../../../../../tests/fixtures/csv/skipinitialspace.jsonl");
        let config = |delimiter: char| CsvConfig {
            delimiter,
            skip_initial_space: true,
            quoting: Quoting::Lenient,
            columns: ColumnNames::Column1,
            ..CsvConfig::default()
        };
        let mut streams: BTreeMap<char, (Vec<u8>, Vec<Vec<String>>)> = BTreeMap::new();
        for row in fixture.lines() {
            let row: serde_json::Value = serde_json::from_str(row).unwrap();
            let delimiter = row["delimiter"].as_str().unwrap().chars().next().unwrap();
            let line = row["line"].as_str().unwrap();
            let want: Vec<String> = row["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap().to_owned())
                .collect();
            let got: Vec<String> = Csv::from_config(&config(delimiter))
                .unwrap()
                .split_values(line.as_bytes())
                .unwrap()
                .into_iter()
                .map(Cow::into_owned)
                .collect();
            assert_eq!(got, want, "{delimiter:?} {line:?}");
            let (text, wants) = streams.entry(delimiter).or_default();
            text.extend_from_slice(line.as_bytes());
            text.push(b'\n');
            wants.push(want);
        }
        assert_eq!(streams.len(), 5);
        for (delimiter, (text, wants)) in &streams {
            let chunks: Vec<&[u8]> = text.chunks(7).collect();
            let (rows, failed) = stream(
                &mut CsvReader::from_config(&config(*delimiter)).unwrap(),
                &chunks,
            );
            assert_eq!(failed, None, "{delimiter:?}");
            let got: Vec<Vec<String>> = rows
                .into_iter()
                .map(|r| r.unwrap().into_iter().map(|(_, v)| v).collect())
                .collect();
            assert_eq!(&got, wants, "{delimiter:?}");
        }
    }

    #[test]
    fn trim_drops_whitespace_from_the_values_it_names() {
        let record = " a ,\" b \",c\u{a0}, ,\t";
        let cases: &[(Trim, &[&str])] = &[
            (Trim::None, &[" a ", " b ", "c\u{a0}", " ", "\t"]),
            (Trim::Headers, &[" a ", " b ", "c\u{a0}", " ", "\t"]),
            (Trim::Fields, &["a", "b", "c", "", ""]),
            (Trim::All, &["a", "b", "c", "", ""]),
        ];
        for &(trim, want) in cases {
            let p = Csv::from_config(&CsvConfig {
                header: ["v", "w", "x", "y", "z"].map(str::to_owned).to_vec(),
                trim,
                ..CsvConfig::default()
            })
            .unwrap();
            let mut out = Fields::new();
            assert_eq!(p.record(record.as_bytes(), &mut out), Ok(5), "{trim:?}");
            let got: Vec<&[u8]> = (0..out.len()).filter_map(|i| out.bytes_at(i)).collect();
            let want: Vec<&[u8]> = want.iter().map(|w| w.as_bytes()).collect();
            assert_eq!(got, want, "{trim:?}");
        }
        for (trim, names) in [
            (Trim::Headers, ["source_field", "destination_field"]),
            (Trim::All, ["source_field", "destination_field"]),
            (Trim::Fields, [" source_field", " destination_field "]),
        ] {
            let mut reader = CsvReader::from_config(&CsvConfig {
                header_row: true,
                trim,
                ..CsvConfig::default()
            })
            .unwrap();
            let (rows, failed) = stream(
                &mut reader,
                &[b" source_field, destination_field \n a , b \n"],
            );
            let value = |v: &str| {
                if trim == Trim::Headers {
                    v.to_owned()
                } else {
                    v.trim().to_owned()
                }
            };
            let want = vec![Ok(vec![
                (names[0].to_owned(), value(" a ")),
                (names[1].to_owned(), value(" b ")),
            ])];
            assert_eq!((rows, failed), (want, None), "{trim:?}");
        }
    }

    fn config(header_row: bool, columns: ColumnNames, max_bytes: usize) -> CsvConfig {
        CsvConfig {
            header_row,
            columns,
            max_bytes,
            ..CsvConfig::default()
        }
    }

    /// The config a file and REST fetcher reads with: csv-core's reading,
    /// columns past the header from `col_0`.
    fn fetcher(header_row: bool) -> CsvConfig {
        CsvConfig {
            header_row,
            columns: ColumnNames::Col0,
            quoting: Quoting::Lenient,
            ..CsvConfig::default()
        }
    }

    type Row = Result<&'static [(&'static str, &'static str)], &'static str>;

    type Case = (
        &'static str,
        CsvConfig,
        &'static [&'static str],
        &'static [Row],
        Option<&'static str>,
    );

    const MIB: usize = 1 << 20;

    /// Each case's chunks give its records, or record errors, and its stream
    /// error.
    fn check(cases: &[Case]) {
        for (name, config, chunks, rows, failed) in cases {
            let chunks: Vec<&[u8]> = chunks.iter().map(|c| c.as_bytes()).collect();
            let mut reader = CsvReader::from_config(config).unwrap();
            let got = stream(&mut reader, &chunks);
            let want: Vec<Result<Vec<(String, String)>, &str>> =
                rows.iter().map(|r| r.map(owned)).collect();
            assert_eq!(got, (want, *failed), "{name}");
        }
    }

    #[test]
    fn a_stream_reads_records_across_chunks() {
        use ColumnNames::{Col0, Column1};
        check(&[
            ("no chunks at all", config(true, Col0, MIB), &[], &[], None),
            (
                "a quoted newline across the chunk boundary",
                config(true, Col0, MIB),
                &["a,b\n\"x", "\ny\",2\n"],
                &[Ok(&[("a", "x\ny"), ("b", "2")])],
                None,
            ),
            (
                "ragged rows, under column_N",
                config(true, Column1, MIB),
                &["a,b\n1,2,3\n"],
                &[Ok(&[("a", "1"), ("b", "2"), ("column_3", "3")])],
                None,
            ),
            (
                "a quoted header name holding the delimiter",
                config(true, Col0, MIB),
                &["\"x,y\",z\n1,2\n"],
                &[Ok(&[("x,y", "1"), ("z", "2")])],
                None,
            ),
            (
                "a quoted header name holding doubled quotes is one quoted key",
                config(true, Col0, MIB),
                &["\"say \"\"hi\"\"\",\"a.b\",z\nv,1,2\n"],
                &[Ok(&[
                    ("[\"say \\\"hi\\\"\"]", "v"),
                    ("[\"a.b\"]", "1"),
                    ("z", "2"),
                ])],
                None,
            ),
            (
                "CRLF split across chunks, and a bare CR",
                config(false, Column1, MIB),
                &["a\r", "\nb\rc\r\n"],
                &[
                    Ok(&[("column_1", "a")]),
                    Ok(&[("column_1", "b")]),
                    Ok(&[("column_1", "c")]),
                ],
                None,
            ),
            (
                "a doubled quote split across chunks",
                config(false, Column1, MIB),
                &["\"x\"", "\"y\"\n"],
                &[Ok(&[("column_1", "x\"y")])],
                None,
            ),
            (
                "a quote inside an unquoted field is text, so the line end after it ends the record",
                config(false, Column1, MIB),
                &["a\"b\nc\n"],
                &[Ok(&[("column_1", "a\"b")]), Ok(&[("column_1", "c")])],
                None,
            ),
            (
                "a quote after the delimiter, at a chunk's start, opens a field",
                config(false, Column1, MIB),
                &["a,", "\"b\nc\"\n"],
                &[Ok(&[("column_1", "a"), ("column_2", "b\nc")])],
                None,
            ),
            (
                "with strip_bom off the mark is the header's",
                CsvConfig {
                    strip_bom: false,
                    ..config(true, Col0, MIB)
                },
                &["\u{feff}id\n1\n"],
                &[Ok(&[("\u{feff}id", "1")])],
                None,
            ),
        ]);
    }

    /// A file and REST fetcher's cases, read as it reads them with
    /// csv-core: lenient quotes, the byte order mark dropped, columns
    /// past the header from `col_0`.
    #[test]
    fn the_fetcher_reads_as_csv_core() {
        check(&[
            (
                "fetcher frame test: a record split across chunks, a quoted newline, a last record with no line end",
                fetcher(true),
                &[
                    "EVENT_TYPE,MESS",
                    "AGE\nLogin,\"multi\nli",
                    "ne\"\nLogout,ok",
                ],
                &[
                    Ok(&[("EVENT_TYPE", "Login"), ("MESSAGE", "multi\nline")]),
                    Ok(&[("EVENT_TYPE", "Logout"), ("MESSAGE", "ok")]),
                ],
                None,
            ),
            (
                "fetcher frame test: no header names columns from col_0, and a blank line is no record",
                fetcher(false),
                &["a,b\n\nc,d\n"],
                &[
                    Ok(&[("col_0", "a"), ("col_1", "b")]),
                    Ok(&[("col_0", "c"), ("col_1", "d")]),
                ],
                None,
            ),
            (
                "fetcher frame test: a header alone is no row",
                fetcher(true),
                &["only,header\n"],
                &[],
                None,
            ),
            (
                "fetcher frame test: an empty body is no row",
                fetcher(true),
                &[""],
                &[],
                None,
            ),
            (
                "fetcher page test: a whole body in one chunk",
                fetcher(true),
                &["h\nv\n"],
                &[Ok(&[("h", "v")])],
                None,
            ),
            (
                "fetcher decode test: a page with a header",
                fetcher(true),
                &["EVENT_TYPE,MESSAGE\nLogin,\"multi\nline\"\nLogout,ok\n"],
                &[
                    Ok(&[("EVENT_TYPE", "Login"), ("MESSAGE", "multi\nline")]),
                    Ok(&[("EVENT_TYPE", "Logout"), ("MESSAGE", "ok")]),
                ],
                None,
            ),
            (
                "fetcher decode test: a headless page",
                fetcher(false),
                &["a,b\n"],
                &[Ok(&[("col_0", "a"), ("col_1", "b")])],
                None,
            ),
            (
                "fetcher dump test: a file read 7 bytes at a time",
                fetcher(true),
                &["id,name", "\n5,\"x\ny", "\"\n6,z\n"],
                &[
                    Ok(&[("id", "5"), ("name", "x\ny")]),
                    Ok(&[("id", "6"), ("name", "z")]),
                ],
                None,
            ),
            (
                "ragged rows under col_N: `a,b` with `x,y,z` gives col_2",
                fetcher(true),
                &["a,b\n1\nx,y,z\n"],
                &[
                    Ok(&[("a", "1")]),
                    Ok(&[("a", "x"), ("b", "y"), ("col_2", "z")]),
                ],
                None,
            ),
            (
                "csv-core: text after a closing quote joins the field",
                fetcher(false),
                &["\"a\"b,c\nd\n"],
                &[
                    Ok(&[("col_0", "ab"), ("col_1", "c")]),
                    Ok(&[("col_0", "d")]),
                ],
                None,
            ),
            (
                "csv-core: a quote still open at the end of the stream still yields the row",
                fetcher(true),
                &["a,b\n\"x", "\ny"],
                &[Ok(&[("a", "x\ny")])],
                None,
            ),
            (
                "csv-core: a broken header row reads",
                fetcher(true),
                &["\"a\"b\n1\n"],
                &[Ok(&[("ab", "1")])],
                None,
            ),
            (
                "a byte order mark at the stream's start is dropped from the header",
                fetcher(true),
                &["\u{feff}id,name\n1,x\n"],
                &[Ok(&[("id", "1"), ("name", "x")])],
                None,
            ),
            (
                "a byte order mark past the start is text",
                fetcher(false),
                &["a\n\u{feff}b\n"],
                &[Ok(&[("col_0", "a")]), Ok(&[("col_0", "\u{feff}b")])],
                None,
            ),
        ]);
    }

    /// Every real CSV file through a reader that takes its header from the
    /// first record, against csv-core: a column's name decodes to the header
    /// field csv-core reads, and its value is the field csv-core reads.
    #[test]
    fn real_csv_files_read_as_csv_core_reads_them() {
        use grippo_testkit::corpus::files;
        let (mut compared, mut quoted) = (0, 0);
        for quoting in [Quoting::Strict, Quoting::Lenient] {
            for (source, file, bytes) in files("csv") {
                let at = format!("{}/{} {quoting:?}", source.id, file.path);
                let want = core_records(bytes.strip_prefix(BOM).unwrap_or(&bytes));
                let Some((header, rows)) = want.split_first() else {
                    continue;
                };
                let mut reader = CsvReader::from_config(&CsvConfig {
                    quoting,
                    ..fetcher(true)
                })
                .unwrap();
                let mut frames = Vec::new();
                let body = reader.frame(&bytes, &mut frames);
                let last = reader.finish(&mut frames);
                if body.is_err() || last.is_err() {
                    assert_eq!(quoting, Quoting::Strict, "{at}");
                    continue;
                }
                assert_eq!(frames.len(), rows.len(), "{at}");
                for (n, (frame, row)) in frames.iter().zip(rows).enumerate() {
                    let mut out = Fields::new();
                    if reader.parse(&frame.bytes, &mut out).is_err() {
                        assert_eq!(quoting, Quoting::Strict, "{at}");
                        continue;
                    }
                    assert_eq!(out.len(), row.len(), "{at} row {n}");
                    for (i, ((name, value), field)) in out.iter().zip(row).enumerate() {
                        let want_name = header.get(i).map_or_else(
                            || format!("col_{i}"),
                            |h| String::from_utf8_lossy(h).into_owned(),
                        );
                        let keys: Vec<String> = crate::sub::core::path::keys(name)
                            .map(Cow::into_owned)
                            .collect();
                        assert_eq!(keys, [want_name], "{at} row {n} column {i}");
                        assert_eq!(value.bytes.as_ref(), field.as_slice(), "{at} row {n}");
                        quoted += usize::from(n == 0 && name.starts_with("[\""));
                    }
                }
                compared += usize::from(!frames.is_empty());
            }
        }
        assert!(compared > 0, "no real CSV file compared");
        assert!(quoted > 0, "no real header needed a quoted name");
    }

    #[test]
    fn a_broken_stream_gives_a_defined_error() {
        use ColumnNames::{Col0, Column1};
        check(&[
            (
                "a quote still open at the end of the stream is that record's error",
                config(true, Col0, MIB),
                &["a,b\n\"x", "\ny"],
                &[Err("malformed")],
                None,
            ),
            (
                "text after a closing quote is that record's error, and the next record reads",
                config(false, Column1, MIB),
                &["\"a\"b,c\nd\n"],
                &[Err("malformed"), Ok(&[("column_1", "d")])],
                None,
            ),
            (
                "a held record over the cap, with the row before it out",
                config(true, Col0, 8),
                &["a,b\n1,2\n", "\"0123456789"],
                &[Ok(&[("a", "1"), ("b", "2")])],
                Some("limit"),
            ),
            (
                "a whole record over the cap stops the stream there",
                config(false, Column1, 8),
                &["x\n0123456789\ny\n"],
                &[Ok(&[("column_1", "x")])],
                Some("limit"),
            ),
            (
                "a record of exactly the cap",
                config(false, Column1, 8),
                &["0123", "4567", "\n"],
                &[Ok(&[("column_1", "01234567")])],
                None,
            ),
            (
                "a broken header row is the stream's error",
                config(true, Col0, MIB),
                &["\"a\"b\n1\n"],
                &[],
                Some("malformed"),
            ),
            (
                "a header row still open at the end of the stream",
                config(true, Col0, MIB),
                &["\"a"],
                &[],
                Some("malformed"),
            ),
            (
                "under ragged: error a record off the header row's count is its error",
                CsvConfig {
                    ragged: Ragged::Error,
                    ..config(true, Col0, MIB)
                },
                &["a,b\n1,2\n1\n1,2,3\n"],
                &[
                    Ok(&[("a", "1"), ("b", "2")]),
                    Err("malformed"),
                    Err("malformed"),
                ],
                None,
            ),
        ]);
    }

    #[test]
    fn a_record_inside_a_chunk_is_borrowed_and_one_across_chunks_owned() {
        let mut reader = CsvReader::from_config(&CsvConfig::default()).unwrap();
        let mut frames = Vec::new();
        reader.frame(b"a,b\nc,", &mut frames).unwrap();
        assert_eq!(reader.held(), 2);
        reader.frame(b"d\n", &mut frames).unwrap();
        assert!(matches!(frames[0].bytes, Cow::Borrowed(b"a,b")));
        assert!(matches!(&frames[1].bytes, Cow::Owned(b) if b == b"c,d"));
        assert_eq!(reader.held(), 0);
    }

    /// The held bytes never pass the cap, however many chunks feed a record
    /// that never ends.
    #[test]
    fn the_held_record_stays_under_the_cap() {
        let mut reader = CsvReader::from_config(&CsvConfig {
            max_bytes: 64,
            ..CsvConfig::default()
        })
        .unwrap();
        let mut frames = Vec::new();
        let chunk = [b'y'; 40];
        assert!(reader.frame(&chunk, &mut frames).is_ok());
        assert_eq!(reader.held(), 40);
        assert!(matches!(
            reader.frame(&chunk, &mut frames),
            Err(ParseError::Limit { .. })
        ));
        assert_eq!(reader.held(), 0, "an error drops what was held");
        reader.finish(&mut frames).unwrap();
        assert_eq!(frames.len(), 0);
    }

    #[test]
    fn finish_starts_a_new_stream_with_its_own_header() {
        let mut reader = CsvReader::from_config(&config(true, ColumnNames::Col0, 1 << 20)).unwrap();
        for (body, want) in [("a\n1\n", [("a", "1")]), ("\u{feff}b\n2", [("b", "2")])] {
            let (rows, failed) = stream(&mut reader, &[body.as_bytes()]);
            assert_eq!((rows, failed), (vec![Ok(owned(&want))], None), "{body:?}");
        }
        // A mark split across chunks goes, and the start of one that isn't is text.
        let marked: &[&[u8]] = &[b"\xef", b"", b"\xbb", b"\xbfc\n3\n"];
        let (rows, failed) = stream(&mut reader, marked);
        assert_eq!((rows, failed), (vec![Ok(owned(&[("c", "3")]))], None));
        let mut reader = CsvReader::from_config(&CsvConfig::default()).unwrap();
        let (rows, _) = stream(&mut reader, &[b"\xef", b"\xbbx\n"]);
        assert_eq!(rows, vec![Ok(owned(&[("column_1", "\u{fffd}x")]))]);
        let mut reader = CsvReader::from_config(&config(false, ColumnNames::Column1, 1)).unwrap();
        assert_eq!(stream(&mut reader, &[b"\xef\xbb"]), (vec![], Some("limit")));
    }

    /// What `read_all` handed on, and the kind of its error.
    fn read_all_rows(
        reader: &mut CsvReader,
        input: &[u8],
    ) -> (Vec<Vec<(String, String)>>, Option<&'static str>) {
        let mut rows = Vec::new();
        let failed = reader.read_all(input, |fields| rows.push(pairs(fields)));
        (rows, failed.err().map(|e| kind(&e)))
    }

    /// A whole stream in one call reads as `frame`, `finish` and `parse` of
    /// each record do, and leaves the reader ready for the next stream.
    #[test]
    fn read_all_reads_a_whole_stream_in_one_call() {
        use ColumnNames::{Col0, Column1};
        type Want = (
            &'static [&'static [(&'static str, &'static str)]],
            Option<&'static str>,
        );
        let rows: &[(&str, CsvConfig, &[u8], Want)] = &[
            (
                "a header row and no final line end",
                config(true, Col0, MIB),
                b"a,b\n1,2\n3,4",
                (
                    &[&[("a", "1"), ("b", "2")], &[("a", "3"), ("b", "4")]],
                    None,
                ),
            ),
            (
                "CRLF, a blank line and a quoted line end",
                config(true, Col0, MIB),
                b"a,b\r\n1,2\r\n\r\n3,\"x\ny\"\r\n",
                (
                    &[&[("a", "1"), ("b", "2")], &[("a", "3"), ("b", "x\ny")]],
                    None,
                ),
            ),
            (
                "no header names a column by its place",
                config(false, Column1, MIB),
                b"1,2\n",
                (&[&[("column_1", "1"), ("column_2", "2")]], None),
            ),
            ("an empty stream", config(true, Col0, MIB), b"", (&[], None)),
            (
                "a header and no record",
                config(true, Col0, MIB),
                b"a,b\n",
                (&[], None),
            ),
            (
                "a byte order mark before the header",
                config(true, Col0, MIB),
                b"\xef\xbb\xbfa\n1\n",
                (&[&[("a", "1")]], None),
            ),
            (
                "a record that doesn't parse follows the ones that do",
                config(true, Col0, MIB),
                b"a\n1\n\"x\"y\n3\n",
                (&[&[("a", "1")]], Some("malformed")),
            ),
            (
                "a quote still open at the end of the stream",
                config(true, Col0, MIB),
                b"a\n1\n\"x",
                (&[&[("a", "1")]], Some("malformed")),
            ),
            (
                "a record past max_bytes hands on nothing",
                config(true, Col0, 4),
                b"a,b\n1,2\n123456789\n",
                (&[], Some("limit")),
            ),
        ];
        for (name, config, input, (want, failed)) in rows {
            // Run each twice on one reader: the second call is a new stream.
            let mut reader = CsvReader::from_config(config).unwrap();
            for round in 0..2 {
                let want: Vec<Vec<(String, String)>> = want.iter().map(|r| owned(r)).collect();
                let got = read_all_rows(&mut reader, input);
                assert_eq!(got, (want, *failed), "{name}, round {round}");
            }
        }
    }

    /// A row is written under the header's names, so a long name over many short rows is refused
    /// once the names pass what the stream's size allows.
    #[test]
    fn read_all_bounds_the_names_it_writes() {
        for (name, whole) in [(1 << 10, true), (1 << 16, false)] {
            let stream = format!("{}\n{}", "a".repeat(name), "x\n".repeat(1 << 16));
            let mut reader = CsvReader::from_config(&config(true, ColumnNames::Col0, MIB)).unwrap();
            let mut rows = 0;
            let got = reader.read_all(stream.as_bytes(), |_| rows += 1);
            assert_eq!(got.is_ok(), whole, "{name}: {got:?}");
            assert_eq!(rows == 1 << 16, whole, "{name}: {rows} rows");
            // The limit falls at the same record however the stream is cut.
            let got = [stream.len(), 2, 1].map(|size| {
                let chunks: Vec<&[u8]> = stream.as_bytes().chunks(size).collect();
                let config = config(true, ColumnNames::Col0, MIB);
                let mut frames = Vec::new();
                let mut reader = CsvReader::from_config(&config).unwrap();
                let failed = chunks
                    .iter()
                    .find_map(|c| reader.frame(c, &mut frames).err());
                (frames.len(), failed.map(|e| kind(&e)))
            });
            assert_eq!(got[0].1.is_none(), whole, "{name}: {got:?}");
            assert_eq!(got, [got[0]; 3], "{name}");
        }
        // A name past the end of every row is written by none of them.
        let stream = format!("a,{}\n{}", "b".repeat(1 << 16), "x\n".repeat(1 << 16));
        let mut reader = CsvReader::from_config(&config(true, ColumnNames::Col0, MIB)).unwrap();
        let mut rows = 0;
        reader.read_all(stream.as_bytes(), |_| rows += 1).unwrap();
        assert_eq!(rows, 1 << 16);
    }

    /// A reader made to parse with stands at the start of a stream, whatever its own is inside.
    #[test]
    fn a_reader_to_parse_with_holds_none_of_the_stream() {
        let mut reader = CsvReader::from_config(&config(true, ColumnNames::Col0, MIB)).unwrap();
        reader.frame(b"a,b\n1,2\n3,\"4", &mut Vec::new()).unwrap();
        let mut other = reader.parsing();
        let mut out = Fields::new();
        other.parse(b"1,2", &mut out).unwrap();
        assert_eq!(
            out.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(other.held(), 0);
        let rows = [vec![("c".to_owned(), "5".to_owned())]];
        assert_eq!(read_all_rows(&mut other, b"c\n5\n"), (rows.to_vec(), None));
    }

    /// Every real CSV file, under both quoting rules, reads through `read_all`
    /// as the same stream through `frame`, `finish` and `parse`.
    #[test]
    fn read_all_reads_real_csv_files_as_the_chunked_reader_does() {
        use grippo_testkit::corpus::files;
        let mut compared = 0;
        for quoting in [Quoting::Strict, Quoting::Lenient] {
            for (source, file, bytes) in files("csv") {
                let at = format!("{}/{} {quoting:?}", source.id, file.path);
                let config = CsvConfig {
                    quoting,
                    ..fetcher(true)
                };
                let (rows, failed) =
                    stream(&mut CsvReader::from_config(&config).unwrap(), &[&bytes]);
                let want = failed.map_or_else(
                    || {
                        let ok = rows.iter().take_while(|r| r.is_ok()).count();
                        let cut = rows.get(ok).and_then(|r| r.as_ref().err().copied());
                        let good = rows.into_iter().take(ok).map(Result::unwrap).collect();
                        (good, cut)
                    },
                    |kind| (Vec::new(), Some(kind)),
                );
                let got = read_all_rows(&mut CsvReader::from_config(&config).unwrap(), &bytes);
                assert_eq!(got, want, "{at}");
                compared += usize::from(!got.0.is_empty());
            }
        }
        assert!(compared > 0, "no real CSV file read");
    }

    /// A row written as CSV, quoting what has to be and, by `quoted`, some
    /// fields that don't.
    fn write_row(row: &[String], quoted: &[bool]) -> String {
        let fields: Vec<String> = row
            .iter()
            .zip(quoted.iter().chain(std::iter::repeat(&false)))
            .map(|(f, &q)| {
                let must = f.contains([',', '"', '\r', '\n']) || (row.len() == 1 && f.is_empty());
                if must || q {
                    format!("\"{}\"", f.replace('"', "\"\""))
                } else {
                    f.clone()
                }
            })
            .collect();
        fields.join(",")
    }

    /// Records found by a step per byte, the reference for the reader's
    /// skipping scan.
    fn byte_walk(input: &[u8]) -> Vec<Vec<u8>> {
        let (mut records, mut record) = (Vec::new(), Vec::new());
        let mut scan = Scan::FieldStart;
        for &b in input {
            if matches!(b, b'\n' | b'\r') && scan != Scan::Quoted {
                if !record.is_empty() {
                    records.push(std::mem::take(&mut record));
                }
                scan = Scan::FieldStart;
                continue;
            }
            scan = match (scan, b) {
                (Scan::Quoted, b'"') => Scan::QuoteSeen,
                (Scan::Quoted, _) | (Scan::FieldStart | Scan::QuoteSeen, b'"') => Scan::Quoted,
                (_, b',') => Scan::FieldStart,
                _ => Scan::Plain,
            };
            record.push(b);
        }
        if !record.is_empty() {
            records.push(record);
        }
        records
    }

    /// Every way to feed `input`: whole, split once at each byte, and a byte
    /// at a time.
    fn splits(input: &[u8]) -> Vec<Vec<&[u8]>> {
        let mut all: Vec<Vec<&[u8]>> = (0..=input.len())
            .map(|k| vec![&input[..k], &input[k..]])
            .collect();
        all.push(input.chunks(1).collect());
        all.push(vec![input]);
        all
    }

    /// What a stream can start with: no mark, part of a byte order mark, one
    /// mark, or two.
    const HEADS: &[&[u8]] = &[
        b"",
        b"\xef",
        b"\xef\xbb",
        b"\xef\xbb\xbf",
        b"\xef\xbb\xbf\xef\xbb\xbf",
    ];

    /// Every record csv-core reads from `input` in one call, the reference for
    /// [`Quoting::Lenient`] and the byte order mark.
    fn core_records(input: &[u8]) -> Vec<Vec<Vec<u8>>> {
        let mut reader = csv_core::Reader::new();
        let mut bytes = vec![0; input.len() + 1];
        let mut ends = vec![0; input.len() + 2];
        let (mut records, mut pos, mut written, mut ended) = (Vec::new(), 0, 0, 0);
        loop {
            let (result, read, w, e) =
                reader.read_record(&input[pos..], &mut bytes[written..], &mut ends[ended..]);
            pos += read;
            written += w;
            ended += e;
            match result {
                csv_core::ReadRecordResult::Record => {
                    let mut start = 0;
                    let record: Vec<Vec<u8>> = ends[..ended]
                        .iter()
                        .map(|&end| {
                            let field = bytes[start..end].to_vec();
                            start = end;
                            field
                        })
                        .collect();
                    records.push(record);
                    (written, ended) = (0, 0);
                }
                csv_core::ReadRecordResult::End => return records,
                csv_core::ReadRecordResult::InputEmpty => {}
                full => unreachable!("the buffers hold the whole input: {full:?}"),
            }
        }
    }

    /// Feed `chunks` and finish, then each record's field values.
    fn stream_values(reader: &mut CsvReader, chunks: &[&[u8]]) -> Vec<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        for c in chunks {
            reader.frame(c, &mut frames).unwrap();
        }
        reader.finish(&mut frames).unwrap();
        frames
            .iter()
            .map(|f| {
                let mut out = Fields::new();
                reader.parse(&f.bytes, &mut out).unwrap();
                out.iter().map(|(_, v)| v.bytes.to_vec()).collect()
            })
            .collect()
    }

    /// `value` written over `at` of `record`: the record after, `None` when
    /// refused.
    fn written(p: &Csv, record: &str, at: Range<usize>, value: &str) -> Option<String> {
        let mut text = Vec::new();
        let span = p.escape_value(record.as_bytes(), 1, at, value.as_bytes(), &mut text)?;
        let text = String::from_utf8(text).unwrap();
        Some([&record[..span.start], &text, &record[span.end..]].concat())
    }

    #[test]
    fn a_value_goes_in_plain_or_quoted_as_rfc_4180_writes_it() {
        let p = csv(&["a", "b", "c"]);
        let trims = Csv::from_config(&CsvConfig {
            trim: Trim::Fields,
            strip_nul: true,
            ..CsvConfig::default()
        })
        .unwrap();
        let es = elasticsearch(',', Trim::None);
        let es_trims = elasticsearch('\t', Trim::Fields);
        let cases: &[(&Csv, &str, Range<usize>, &str, Option<&str>)] = &[
            // Padding the trim dropped goes with the quotes, inside them or out.
            (&trims, r#"1," x ",2"#, 4..5, "a,b", Some(r#"1,"a,b",2"#)),
            (&trims, r#"1," x ",2"#, 4..5, "z", Some("1,z,2")),
            (&trims, "1, x ,2", 3..4, "a,b", Some(r#"1,"a,b",2"#)),
            (&trims, "1, x ,2", 3..4, "z", Some("1, z ,2")),
            // The padding outside a quoted value is text once the quotes go.
            (&es, r#"1, "x" ,2"#, 4..5, "z", Some(r#"1, "z" ,2"#)),
            (&es_trims, "1\t x \t2", 3..4, "a\tb", Some("1\t\"a\tb\"\t2")),
            (&p, "1,x,2", 2..3, "plain text", Some("1,plain text,2")),
            (&p, "1,x,2", 2..3, "a,b", Some(r#"1,"a,b",2"#)),
            (
                &p,
                "1,x,2",
                2..3,
                r#"say "hi""#,
                Some(r#"1,"say ""hi""",2"#),
            ),
            (
                &p,
                "1,x,2",
                2..3,
                "two\r\nlines",
                Some("1,\"two\r\nlines\",2"),
            ),
            (&p, "1,x,2", 2..3, "", Some(r#"1,"",2"#)),
            (&p, r#"1,"x,y",2"#, 3..6, "z", Some("1,z,2")),
            (&p, r#"1,"",2"#, 3..3, "z", Some("1,z,2")),
            (&p, "x", 0..1, "\u{feff}bom", Some("\"\u{feff}bom\"")),
            (&trims, "1,x,2", 2..3, " padded", None),
            (&trims, "1,x,2", 2..3, "nul\0", None),
            (&trims, "1,x,2", 2..3, "in side", Some("1,in side,2")),
        ];
        for (p, record, at, value, want) in cases {
            let got = written(p, record, at.clone(), value);
            assert_eq!(got.as_deref(), *want, "{record} {value:?}");
        }
    }

    proptest! {
        /// A value written over a plain or quoted field reads back as
        /// written, the fields either side unchanged.
        #[test]
        fn an_escaped_value_reads_back(
            value in "[ab,;\"\r\n \u{e9}]{0,8}",
            old in prop::sample::select(vec!["x", "\"x,y\"", "\"\""]),
            semicolon in any::<bool>(),
        ) {
            let p = Csv::from_config(&CsvConfig {
                delimiter: if semicolon { ';' } else { ',' },
                header: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                ..CsvConfig::default()
            })
            .unwrap();
            let d = if semicolon { ";" } else { "," };
            let old = if semicolon { old.replace(',', ";") } else { old.to_owned() };
            let record = format!("1{d}{old}{d}2");
            let inner = usize::from(old.starts_with('"'));
            let at = 2 + inner..2 + old.len() - inner;
            let after = written(&p, &record, at, &value).unwrap();
            prop_assert_eq!(
                fields(&p, &after).unwrap(),
                owned(&[("a", "1"), ("b", &value), ("c", "2")])
            );
        }

        /// Rows written as CSV read back as the one-record parser reads each
        /// row, under the header row's names when there is one.
        #[test]
        fn a_chunked_read_gives_the_one_record_parse(
            rows in prop::collection::vec(
                prop::collection::vec("[ab,\"\r\n \u{e9}]{0,5}", 1..4),
                1..5,
            ),
            quoted in prop::collection::vec(any::<bool>(), 4),
            crlf in any::<bool>(),
            last_line_end in any::<bool>(),
            header_row in any::<bool>(),
        ) {
            let lines: Vec<String> = rows.iter().map(|r| write_row(r, &quoted)).collect();
            let mut input = lines.join(if crlf { "\r\n" } else { "\n" });
            if last_line_end {
                input.push('\n');
            }
            let (header, data) = if header_row {
                (rows[0].clone(), &lines[1..])
            } else {
                (Vec::new(), &lines[..])
            };
            let one = Csv::from_config(&CsvConfig { header, ..CsvConfig::default() }).unwrap();
            let want: Vec<Result<Vec<(String, String)>, &str>> =
                data.iter().map(|l| fields(&one, l).map_err(|e| kind(&e))).collect();
            prop_assert!(want.iter().all(Result::is_ok));
            let mut reader = CsvReader::from_config(&CsvConfig { header_row, ..CsvConfig::default() }).unwrap();
            for chunks in splits(input.as_bytes()) {
                prop_assert_eq!(stream(&mut reader, &chunks), (want.clone(), None), "{:?}", chunks);
            }
        }

        /// Any bytes, broken CSV, records over the cap and a byte order mark
        /// included, give the same records and errors however they are split,
        /// the held bytes stay within the cap, and the records are the byte
        /// walk's.
        #[test]
        fn a_split_never_changes_what_a_stream_gives(
            head in prop::sample::select(HEADS),
            body in "(a{0,9}[a,\"\r\n]){0,30}",
            max_bytes in 1_usize..90,
            header_row in any::<bool>(),
            lenient in any::<bool>(),
        ) {
            let bytes = [head, body.as_bytes()].concat();
            let quoting = if lenient { Quoting::Lenient } else { Quoting::Strict };
            let config = CsvConfig { header_row, max_bytes, quoting, ..CsvConfig::default() };
            let mut reader = CsvReader::from_config(&config).unwrap();
            let whole = stream(&mut reader, &[&bytes]);
            for chunks in splits(&bytes) {
                prop_assert_eq!(&stream(&mut reader, &chunks), &whole, "{:?}", chunks);
            }
            let mut frames = Vec::new();
            for c in bytes.chunks(3) {
                if reader.frame(c, &mut frames).is_err() {
                    break;
                }
                prop_assert!(reader.held() <= max_bytes);
            }
            let mut reader = CsvReader::from_config(&CsvConfig::default()).unwrap();
            let mut frames = Vec::new();
            reader.frame(&bytes, &mut frames).unwrap();
            reader.finish(&mut frames).unwrap();
            let got: Vec<Vec<u8>> = frames.iter().map(|f| f.bytes.to_vec()).collect();
            prop_assert_eq!(got, byte_walk(bytes.strip_prefix(BOM).unwrap_or(&bytes)));
        }

        /// Under any delimiter, quote, `skip_initial_space` and quoting, the
        /// record scanner and the field reader agree. A stream gives the same
        /// records however it is cut, and walking the first record of what is
        /// left gives them too. Every line end the scanner keeps in a record
        /// is inside one of the values the reader reads from it. Under
        /// `strip_nul` the one-record parser reads as it does with the NULs
        /// already gone.
        #[test]
        fn the_record_scanner_and_the_field_reader_agree(
            delimiter in prop::sample::select(vec![',', ';', '\t', ' ', '|']),
            quote in prop::sample::select(vec!['"', '\'']),
            skip_initial_space in any::<bool>(),
            lenient in any::<bool>(),
            body in prop::collection::vec(0_u8..14, 0..200),
            cuts in prop::collection::vec(1_usize..8, 1..6),
        ) {
            let alphabet = [b'a', b' ', delimiter as u8, quote as u8, b'\r', b'\n', 0];
            let body: Vec<u8> = body
                .iter()
                .map(|&k| alphabet.get(usize::from(k)).copied().unwrap_or(b'a'))
                .collect();
            let quoting = if lenient { Quoting::Lenient } else { Quoting::Strict };
            let config = CsvConfig {
                delimiter,
                quote,
                skip_initial_space,
                quoting,
                columns: ColumnNames::Column1,
                ..CsvConfig::default()
            };
            let mut reader = CsvReader::from_config(&config).unwrap();
            let whole = stream(&mut reader, &[&body]);
            let mut chunks = Vec::new();
            let mut at = 0;
            for n in cuts.iter().cycle() {
                if at >= body.len() {
                    break;
                }
                let end = (at + n).min(body.len());
                chunks.push(&body[at..end]);
                at = end;
            }
            prop_assert_eq!(&stream(&mut reader, &chunks), &whole, "{:?}", chunks);

            let mut frames = Vec::new();
            reader.frame(&body, &mut frames).unwrap();
            reader.finish(&mut frames).unwrap();
            let framed: Vec<Vec<u8>> = frames.iter().map(|f| f.bytes.to_vec()).collect();
            let one = Csv::from_config(&CsvConfig { quoting: Quoting::Lenient, ..config.clone() }).unwrap();
            let mut walked = Vec::new();
            let mut rest = &body[..];
            while !rest.is_empty() {
                let span = if skip_initial_space {
                    one.first_span::<true>(rest)
                } else {
                    one.first_span::<false>(rest)
                };
                if span.start < span.end {
                    walked.push(rest[span.clone()].to_vec());
                }
                rest = &rest[(span.end + 1).min(rest.len())..];
            }
            prop_assert_eq!(&walked, &framed);
            // The line ends a record ends in are inside a value only when its
            // quote never closes, so they count on the upper bound alone.
            let ends = |b: &[u8]| b.iter().filter(|&&b| matches!(b, b'\n' | b'\r')).count();
            for record in &framed {
                let body_end = record.len()
                    - record.iter().rev().take_while(|&&b| matches!(b, b'\n' | b'\r')).count();
                let read = values(&one, record, false).unwrap();
                let inside: usize = read.iter().map(|v| ends(v)).sum();
                prop_assert!(
                    (ends(&record[..body_end])..=ends(record)).contains(&inside),
                    "{:?} {:?}", record, read
                );
            }

            let nul = Csv::from_config(&CsvConfig { strip_nul: true, ..config.clone() }).unwrap();
            let plain = Csv::from_config(&config).unwrap();
            let kept: Vec<u8> = body.iter().copied().filter(|&b| b != 0).collect();
            // An error's offset counts the NULs, so only its kind is compared.
            let kind = |r: Result<Vec<Vec<u8>>, CsvError>| r.map_err(|e| std::mem::discriminant(&e));
            prop_assert_eq!(kind(values(&nul, &body, false)), kind(values(&plain, &kept, false)));
        }

        /// Under `lenient`, a stream split any way, and the first record of
        /// the whole input, read as csv-core reads them.
        #[test]
        fn lenient_reads_as_csv_core(
            head in prop::sample::select(HEADS),
            body in "(a{0,9}[a,\"\r\n]){0,30}",
        ) {
            let input = [head, body.as_bytes()].concat();
            let want = core_records(&input);
            let config = CsvConfig { quoting: Quoting::Lenient, ..CsvConfig::default() };
            let one = Csv::from_config(&config).unwrap();
            let first = values(&one, &input, true).unwrap();
            prop_assert_eq!(first, want.first().cloned().unwrap_or_default());
            let mut reader = CsvReader::from_config(&config).unwrap();
            for chunks in splits(&input) {
                prop_assert_eq!(&stream_values(&mut reader, &chunks), &want, "{:?}", chunks);
            }
        }

        /// Text with no quote splits at each delimiter, NUL dropped first and
        /// line ends after it left out, as the tailer's fuzz target asserts
        /// of its splitter.
        #[test]
        fn quote_free_text_splits_at_each_delimiter(
            text in "[a,\r\n\0 ]{0,30}",
            lenient in any::<bool>(),
        ) {
            let quoting = if lenient { Quoting::Lenient } else { Quoting::Strict };
            let p = Csv::from_config(&CsvConfig { quoting, strip_nul: true, ..CsvConfig::default() }).unwrap();
            let kept = text.replace('\0', "");
            let line = kept.trim_end_matches(['\r', '\n']);
            let want: Vec<Vec<u8>> = if line.is_empty() {
                Vec::new()
            } else {
                line.split(',').map(|f| f.as_bytes().to_vec()).collect()
            };
            prop_assert_eq!(values(&p, text.as_bytes(), false).unwrap(), want);
        }
    }

    /// After a chunk fails the stream is over: each chunk is refused until
    /// `finish` ends it, and the next stream starts clean.
    #[test]
    fn a_failed_stream_refuses_chunks_until_finish() {
        let mut reader = CsvReader::from_config(&CsvConfig {
            max_bytes: 4,
            ..CsvConfig::default()
        })
        .unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            reader.frame(b"abcdefgh\n", &mut out),
            Err(ParseError::Limit { .. })
        ));
        for chunk in [&b"ok\n"[..], b"ok\n"] {
            assert!(matches!(
                reader.frame(chunk, &mut out),
                Err(ParseError::Malformed { .. })
            ));
        }
        assert_eq!(out.len(), 0);
        reader.finish(&mut out).unwrap();
        reader.frame(b"ok\n", &mut out).unwrap();
        assert_eq!(out.len(), 1);
    }
}
