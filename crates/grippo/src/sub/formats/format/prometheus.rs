// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/prometheus.rs
// Purpose:   Prometheus text exposition and OpenMetrics, a sample a line
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The Prometheus text exposition format, and the `OpenMetrics` lines that are
//! a superset of it, read one line at a time.
//!
//! A sample line writes `name`, `labels.<label>`, `value` and `timestamp`,
//! and an `OpenMetrics` exemplar after `#` the same under `exemplar.`. A metric
//! or label name may be quoted, as Prometheus 3 writes a UTF-8 name:
//! `{"my.metric", "my.label"="x"} 1`.
//!
//! [`Prometheus`] is the parser a chain names. It writes a `# HELP`,
//! `# TYPE` or `# UNIT` line as `name` and `help`, `type` or `unit`.
//! [`PrometheusReader`] keeps the last of those for one stream, as a scrape
//! or a file is read, and writes each sample's `type` from it.
//! [`PrometheusReader::sample`] hands a sample back as a
//! [`PrometheusSample`], for a caller with no sink of its own.

use std::borrow::Cow;
use std::ops::Range;

use memchr::memchr2;

use crate::sub::core::path::{KeyRun, key_part, keys};
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{FieldSink, FieldValue, Fields, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// The metric types the two formats name, Prometheus's and `OpenMetrics`.
const TYPES: [&str; 9] = [
    "counter",
    "gauge",
    "histogram",
    "gaugehistogram",
    "summary",
    "untyped",
    "unknown",
    "stateset",
    "info",
];

/// The suffixes a type's samples add to its family name.
fn suffixes(kind: &str) -> &'static [&'static str] {
    match kind {
        "counter" => &["_total", "_created"],
        "histogram" => &["_bucket", "_count", "_sum", "_created"],
        "gaugehistogram" => &["_bucket", "_gcount", "_gsum"],
        "summary" => &["_count", "_sum", "_created"],
        "info" => &["_info"],
        _ => &[],
    }
}

/// What one line was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrometheusLine {
    /// A `# HELP`, `# TYPE` or `# UNIT` line.
    Directive,
    /// A blank line, `# EOF` or any other comment. It writes nothing.
    Comment,
    /// A sample, and the number of fields it wrote.
    Sample(usize),
}

/// One sample line, owned, as [`PrometheusReader::sample`] reads it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PrometheusSample {
    /// The metric's name.
    pub name: String,
    /// Its labels, in the order the line writes them. A repeated label
    /// repeats here.
    pub labels: Vec<(String, String)>,
    /// The value. `NaN` and the infinities are as written.
    pub value: f64,
    /// The timestamp as written: milliseconds in the Prometheus text format,
    /// seconds in `OpenMetrics`.
    pub timestamp: Option<f64>,
    /// The type of the family the last `# TYPE` named, when the sample
    /// belongs to it.
    pub kind: Option<&'static str>,
}

impl PrometheusSample {
    /// The sample in `out`, the fields of one sample line.
    fn read(out: &Fields<'_>) -> Result<Self, ParseError> {
        let mut sample = Self {
            name: String::new(),
            labels: Vec::new(),
            value: f64::NAN,
            timestamp: None,
            kind: None,
        };
        let number = |text: &str| text.parse::<f64>().ok();
        for (field, value) in out.iter() {
            let text = String::from_utf8_lossy(&value.bytes);
            match field {
                "name" => sample.name = text.into_owned(),
                "value" => {
                    sample.value = number(&text)
                        .ok_or_else(|| malformed(0, "a sample value that isn't a number"))?;
                }
                "timestamp" => sample.timestamp = number(&text),
                "type" => sample.kind = TYPES.iter().copied().find(|t| *t == text),
                _ => {
                    let mut parts = keys(field);
                    if let (Some(first), Some(label), None) =
                        (parts.next(), parts.next(), parts.next())
                        && first == "labels"
                    {
                        sample.labels.push((label.into_owned(), text.into_owned()));
                    }
                }
            }
        }
        Ok(sample)
    }
}

/// The Prometheus parser, registered as `prometheus`. It keeps nothing
/// between lines.
#[derive(Debug, Clone)]
pub struct Prometheus {
    signature: Signature,
}

impl Default for Prometheus {
    fn default() -> Self {
        Self::new()
    }
}

impl Prometheus {
    /// A Prometheus parser.
    #[must_use]
    pub fn new() -> Self {
        let signature = super::empty_signature();
        Self { signature }
    }
}

impl Parser for Prometheus {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "prometheus"
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    /// A blank line or a comment is [`Parsed::NoMatch`].
    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let mark = out.mark();
        let read = match read_line(input)? {
            Read::Comment => return Ok(Parsed::NoMatch),
            Read::Directive(d) => {
                let (field, written, escaped) = (d.kind.field(), d.written, d.escaped());
                out.field("name", text_value(d.name));
                if escaped {
                    out.field_with(field, Hint::Text, written.len(), &mut |buf| {
                        unescape_help_into(written, buf);
                    });
                } else {
                    out.field(field, FieldValue::borrowed(written.as_bytes(), Hint::Text));
                }
                Ok(())
            }
            Read::Sample(at) => write_sample(input, at, out).map(drop),
        };
        read.map(|()| Parsed::Done)
            .inspect_err(|_| out.rollback(mark))
    }
}

/// One stream's reader: the `# HELP`, `# TYPE` and `# UNIT` lines it has
/// read last, for the family they name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrometheusReader {
    family: Option<Family>,
}

/// What a stream's directives say about one metric family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Family {
    /// The family's name.
    pub name: String,
    /// Its `# TYPE`, one of the names the formats define.
    pub kind: Option<&'static str>,
    /// Its `# HELP` text, escapes undone.
    pub help: Option<String>,
    /// Its `# UNIT`.
    pub unit: Option<String>,
}

impl PrometheusReader {
    /// A reader that has read no directive.
    #[must_use]
    pub const fn new() -> Self {
        Self { family: None }
    }

    /// The family the last directive named, if one has been read.
    #[must_use]
    pub const fn family(&self) -> Option<&Family> {
        self.family.as_ref()
    }

    /// Reads one line, without its line end. A sample writes its fields and,
    /// when it belongs to the family the last `# TYPE` named, `type`. The
    /// help and unit text stay on [`Self::family`], so a sample copies
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`ParseError::Malformed`] for a broken line, a `# TYPE` naming no
    /// type the formats define included. A broken line writes nothing and
    /// leaves the family as it was.
    pub fn line<'a>(
        &mut self,
        line: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<PrometheusLine, ParseError> {
        let at = match read_line(line)? {
            Read::Comment => return Ok(PrometheusLine::Comment),
            Read::Directive(d) => {
                self.directive(&d);
                return Ok(PrometheusLine::Directive);
            }
            Read::Sample(at) => at,
        };
        let mark = out.mark();
        let (name, mut written) = match write_sample(line, at, out) {
            Ok(read) => read,
            Err(e) => {
                out.rollback(mark);
                return Err(e);
            }
        };
        if let Some(family) = &self.family
            && let Some(kind) = family.kind
            && belongs(&name, &family.name, kind)
        {
            out.field("type", FieldValue::borrowed(kind.as_bytes(), Hint::Text));
            written += 1;
        }
        Ok(PrometheusLine::Sample(written))
    }

    /// Reads one line as [`Self::line`] does and hands a sample back owned,
    /// for a caller with no [`FieldSink`] of its own. A directive updates
    /// [`Self::family`], and it and a comment give `None`. An exemplar after
    /// `#` is read for its syntax and not returned.
    ///
    /// # Errors
    ///
    /// [`ParseError::Malformed`] as [`Self::line`] gives it.
    pub fn sample(&mut self, line: &[u8]) -> Result<Option<PrometheusSample>, ParseError> {
        let mut out = Fields::new();
        match self.line(line, &mut out)? {
            PrometheusLine::Sample(_) => PrometheusSample::read(&out).map(Some),
            _ => Ok(None),
        }
    }

    fn directive(&mut self, d: &Directive<'_>) {
        if self.family.as_ref().is_some_and(|f| f.name != *d.name) {
            self.family = None;
        }
        let family = self.family.get_or_insert_with(|| Family {
            name: d.name.clone().into_owned(),
            ..Family::default()
        });
        match d.kind {
            Kind::Help => family.help = Some(d.text().into_owned()),
            Kind::Unit => family.unit = Some(d.written.to_owned()),
            Kind::Type => family.kind = TYPES.iter().copied().find(|t| *t == d.written),
        }
    }
}

/// `sample` is a sample of the family `family` of type `kind`.
fn belongs(sample: &str, family: &str, kind: &str) -> bool {
    sample
        .strip_prefix(family)
        .is_some_and(|rest| rest.is_empty() || suffixes(kind).contains(&rest))
}

/// Which directive a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Help,
    Type,
    Unit,
}

impl Kind {
    const fn field(self) -> &'static str {
        match self {
            Self::Help => "help",
            Self::Type => "type",
            Self::Unit => "unit",
        }
    }
}

/// A `# HELP`, `# TYPE` or `# UNIT` line's parts.
#[derive(Debug)]
struct Directive<'a> {
    kind: Kind,
    name: Cow<'a, str>,
    /// The text as written, a `# HELP`'s with its escapes still in.
    written: &'a str,
}

impl<'a> Directive<'a> {
    /// Whether the text holds escapes to undo.
    fn escaped(&self) -> bool {
        self.kind == Kind::Help && self.written.contains('\\')
    }

    /// The text with a `# HELP`'s escapes undone.
    fn text(&self) -> Cow<'a, str> {
        if self.escaped() {
            let mut out = Vec::with_capacity(self.written.len());
            unescape_help_into(self.written, &mut out);
            let text = String::from_utf8(out)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            Cow::Owned(text)
        } else {
            Cow::Borrowed(self.written)
        }
    }
}

/// What a line is, before a sample is read.
enum Read<'a> {
    Comment,
    Directive(Directive<'a>),
    /// A sample starting at this offset.
    Sample(usize),
}

const fn blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn text_value(text: Cow<'_, str>) -> FieldValue<'_> {
    match text {
        Cow::Borrowed(t) => FieldValue::borrowed(t.as_bytes(), Hint::Text),
        Cow::Owned(t) => FieldValue::owned(t.into_bytes(), Hint::Text),
    }
}

const fn malformed(offset: usize, reason: &'static str) -> ParseError {
    ParseError::Malformed { offset, reason }
}

/// Classifies `line`, reading a directive whole.
fn read_line(line: &[u8]) -> Result<Read<'_>, ParseError> {
    let mut c = Cursor {
        s: line,
        i: 0,
        keys: None,
    };
    c.blanks();
    match c.peek() {
        None | Some(b'\r') if c.rest().iter().all(|&b| blank(b) || b == b'\r') => Ok(Read::Comment),
        Some(b'#') => {
            c.i += 1;
            if c.blanks() == 0 {
                return Ok(Read::Comment);
            }
            let word = c.word();
            let kind = match word {
                b"HELP" => Kind::Help,
                b"TYPE" => Kind::Type,
                b"UNIT" => Kind::Unit,
                _ => return Ok(Read::Comment),
            };
            if c.blanks() == 0 {
                return Err(malformed(c.i, "a directive with no metric name"));
            }
            let name = c.metric_name()?;
            let written = if c.blanks() == 0 {
                if c.at_end() {
                    ""
                } else {
                    return Err(malformed(c.i, "text joined to a directive's name"));
                }
            } else {
                let rest = c.rest_trimmed();
                std::str::from_utf8(rest)
                    .map_err(|e| malformed(c.i + e.valid_up_to(), "a directive that isn't UTF-8"))?
            };
            if kind == Kind::Type && !TYPES.contains(&written) {
                return Err(malformed(c.i, "a # TYPE naming no metric type"));
            }
            Ok(Read::Directive(Directive {
                kind,
                name,
                written,
            }))
        }
        _ => Ok(Read::Sample(c.i)),
    }
}

/// Appends HELP `text` to `out` with `\\` and `\n` undone. Any other backslash
/// stays.
fn unescape_help_into(text: &str, out: &mut Vec<u8>) {
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match bytes.next() {
            Some(b'n') => out.push(b'\n'),
            Some(b'\\') | None => out.push(b'\\'),
            Some(other) => out.extend_from_slice(&[b'\\', other]),
        }
    }
}

/// Appends the bytes of a quoted string to `out` with `\\`, `\"` and `\n`
/// undone. Any other backslash stays with the byte after it.
fn unescape_quoted_into(bytes: &[u8], out: &mut Vec<u8>) {
    let mut at = 0;
    while at < bytes.len() {
        let b = bytes[at];
        let next = bytes.get(at + 1).copied();
        match (b, next) {
            (b'\\', Some(b'\\')) => out.push(b'\\'),
            (b'\\', Some(b'"')) => out.push(b'"'),
            (b'\\', Some(b'n')) => out.push(b'\n'),
            (b'\\', Some(other)) => out.extend_from_slice(&[b'\\', other]),
            _ => {
                out.push(b);
                at += 1;
                continue;
            }
        }
        at += 2;
    }
}

/// Writes the sample starting at `at` and returns its metric name and the
/// number of fields written.
fn write_sample<'a>(
    line: &'a [u8],
    at: usize,
    out: &mut dyn FieldSink<'a>,
) -> Result<(Cow<'a, str>, usize), ParseError> {
    let mut c = Cursor {
        s: line,
        i: at,
        keys: Some(KeyRun::new(line)),
    };
    let mut name = if c.peek() == Some(b'{') {
        None
    } else {
        Some(c.metric_name()?)
    };
    let before = c.i;
    c.blanks();
    let mut written = 1;
    if c.peek() == Some(b'{') {
        out.push_prefix("labels.");
        let read = c.labels(out, &mut name);
        out.pop_prefix();
        written += read?;
    } else {
        c.i = before;
    }
    let name = name.ok_or_else(|| malformed(at, "a sample with no metric name"))?;
    out.field("name", text_value(name.clone()));
    written += c.value_and_time(out)?;
    if c.blanks() > 0 && c.peek() == Some(b'#') {
        c.i += 1;
        if c.blanks() == 0 || c.peek() != Some(b'{') {
            return Err(malformed(c.i, "an exemplar with no labels"));
        }
        out.push_prefix("exemplar.");
        let read = c.exemplar(out);
        out.pop_prefix();
        written += read?;
    }
    c.blanks();
    if !c.at_end() {
        return Err(malformed(c.i, "text after a sample"));
    }
    Ok((name, written))
}

/// A position in one line, with the line's UTF-8 check where a sample's names need it.
struct Cursor<'a> {
    s: &'a [u8],
    i: usize,
    keys: Option<KeyRun<'a>>,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn rest(&self) -> &'a [u8] {
        &self.s[self.i.min(self.s.len())..]
    }

    /// The end of the line, a carriage return before it allowed.
    fn at_end(&self) -> bool {
        matches!(self.rest(), [] | [b'\r'])
    }

    fn rest_trimmed(&self) -> &'a [u8] {
        let rest = self.rest();
        let end = rest
            .iter()
            .rposition(|&b| !blank(b) && b != b'\r')
            .map_or(0, |p| p + 1);
        &rest[..end]
    }

    /// Skips spaces and tabs, and says how many.
    fn blanks(&mut self) -> usize {
        let start = self.i;
        while self.peek().is_some_and(blank) {
            self.i += 1;
        }
        self.i - start
    }

    /// The bytes to the next blank or the end, a trailing `\r` left out.
    fn word(&mut self) -> &'a [u8] {
        let start = self.i;
        while self.peek().is_some_and(|b| !blank(b)) {
            self.i += 1;
        }
        let mut word = &self.s[start..self.i];
        if self.i == self.s.len()
            && let [head @ .., b'\r'] = word
        {
            word = head;
            self.i -= 1;
        }
        word
    }

    /// A name of `[a-zA-Z_:][a-zA-Z0-9_:]*` for a metric, without `:` for a
    /// label, or a quoted one.
    fn name(&mut self, metric: bool) -> Result<Cow<'a, str>, ParseError> {
        if self.peek() == Some(b'"') {
            let name = self.quoted()?;
            return if name.is_empty() {
                Err(malformed(self.i, "an empty quoted name"))
            } else {
                Ok(name)
            };
        }
        let start = self.i;
        let ok = |b: u8, first: bool| {
            b.is_ascii_alphabetic()
                || b == b'_'
                || (metric && b == b':')
                || (!first && b.is_ascii_digit())
        };
        if !self.peek().is_some_and(|b| ok(b, true)) {
            return Err(malformed(start, "no metric or label name"));
        }
        while self.peek().is_some_and(|b| ok(b, false)) {
            self.i += 1;
        }
        // Only ASCII bytes were taken.
        Ok(Cow::Borrowed(self.text(start..self.i).unwrap_or_default()))
    }

    /// `at` of the line as text, from the line's UTF-8 check where it has one.
    fn text(&self, at: Range<usize>) -> Option<&'a str> {
        self.keys.as_ref().map_or_else(
            || std::str::from_utf8(self.s.get(at.clone())?).ok(),
            |keys| keys.key(at.clone()),
        )
    }

    fn metric_name(&mut self) -> Result<Cow<'a, str>, ParseError> {
        self.name(true)
    }

    /// The span of the `"`-quoted string at the cursor, between its quotes, and
    /// whether it holds an escape to undo. The cursor ends past the closing
    /// quote.
    fn quoted_span(&mut self) -> Result<(Range<usize>, bool), ParseError> {
        let open = self.i;
        self.i += 1;
        let start = self.i;
        let mut escaped = false;
        loop {
            let Some(at) = memchr2(b'"', b'\\', self.rest()) else {
                return Err(malformed(open, "a quoted string with no closing quote"));
            };
            self.i += at;
            if self.s[self.i] == b'"' {
                break;
            }
            let Some(&next) = self.s.get(self.i + 1) else {
                return Err(malformed(open, "a quoted string with no closing quote"));
            };
            escaped |= matches!(next, b'\\' | b'"' | b'n');
            self.i += 2;
        }
        let end = self.i;
        self.i += 1;
        Ok((start..end, escaped))
    }

    /// A `"`-quoted string with `\\`, `\"` and `\n` undone. Any other
    /// backslash stays with the byte after it.
    fn quoted(&mut self) -> Result<Cow<'a, str>, ParseError> {
        let (span, escaped) = self.quoted_span()?;
        let start = span.start;
        if !escaped {
            return self
                .text(span)
                .map(Cow::Borrowed)
                .ok_or_else(|| malformed(start, "a quoted string that isn't UTF-8"));
        }
        let mut buf = Vec::with_capacity(span.len());
        unescape_quoted_into(&self.s[span], &mut buf);
        String::from_utf8(buf)
            .map(Cow::Owned)
            .map_err(|_| malformed(start, "a quoted string that isn't UTF-8"))
    }

    /// A label's `"`-quoted value, written under `name`: borrowed from the
    /// line, or with its escapes undone in the sink's buffer.
    fn label_value(&mut self, out: &mut dyn FieldSink<'a>, name: &str) -> Result<(), ParseError> {
        let (span, escaped) = self.quoted_span()?;
        let start = span.start;
        let text = self
            .text(span)
            .ok_or_else(|| malformed(start, "a quoted string that isn't UTF-8"))?;
        if escaped {
            out.field_with(name, Hint::Text, text.len(), &mut |buf| {
                unescape_quoted_into(text.as_bytes(), buf);
            });
        } else {
            out.field(name, FieldValue::borrowed(text.as_bytes(), Hint::Text));
        }
        Ok(())
    }

    /// `{...}` at the cursor: each `label="value"` written, and a quoted
    /// name with no `=` taken as the metric's name when it has none yet.
    /// Returns the number of labels written.
    fn labels(
        &mut self,
        out: &mut dyn FieldSink<'a>,
        metric: &mut Option<Cow<'a, str>>,
    ) -> Result<usize, ParseError> {
        self.i += 1;
        let mut written = 0;
        loop {
            self.blanks();
            if self.peek() == Some(b'}') {
                self.i += 1;
                return Ok(written);
            }
            let quoted = self.peek() == Some(b'"');
            let at = self.i;
            let name = self.name(false)?;
            self.blanks();
            match self.peek() {
                Some(b'=') => {
                    self.i += 1;
                    self.blanks();
                    if self.peek() != Some(b'"') {
                        return Err(malformed(self.i, "a label value that isn't quoted"));
                    }
                    self.label_value(out, &key_part(name))?;
                    written += 1;
                }
                Some(b',' | b'}') if quoted && metric.is_none() => *metric = Some(name),
                _ => return Err(malformed(at, "a label with no `=`")),
            }
            self.blanks();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {}
                _ => return Err(malformed(self.i, "labels with no `,` or `}` between them")),
            }
        }
    }

    /// A blank, the value, and an optional blank and timestamp. Returns the
    /// number of fields written.
    fn value_and_time(&mut self, out: &mut dyn FieldSink<'a>) -> Result<usize, ParseError> {
        if self.blanks() == 0 {
            return Err(malformed(self.i, "a sample with no value"));
        }
        let at = self.i;
        let value = self.word();
        if !is_float(value) {
            return Err(malformed(at, "a sample value that isn't a number"));
        }
        out.field("value", FieldValue::borrowed(value, Hint::Float));
        let before = self.i;
        if self.blanks() == 0 || self.at_end() || self.peek() == Some(b'#') {
            self.i = before;
            return Ok(1);
        }
        let at = self.i;
        let time = self.word();
        let hint = if is_int(time) {
            Hint::Int
        } else if is_finite_float(time) {
            Hint::Float
        } else {
            return Err(malformed(at, "a timestamp that isn't a number"));
        };
        out.field("timestamp", FieldValue::borrowed(time, hint));
        Ok(2)
    }

    /// An exemplar's labels, value and optional timestamp. Returns the
    /// number of fields written.
    fn exemplar(&mut self, out: &mut dyn FieldSink<'a>) -> Result<usize, ParseError> {
        let mut none = Some(Cow::Borrowed(""));
        out.push_prefix("labels.");
        let read = self.labels(out, &mut none);
        out.pop_prefix();
        Ok(read? + self.value_and_time(out)?)
    }
}

/// `text` is a sign and digits.
fn is_int(text: &[u8]) -> bool {
    let digits = text
        .strip_prefix(b"-")
        .or_else(|| text.strip_prefix(b"+"))
        .unwrap_or(text);
    !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
}

/// `text` reads as a float: a decimal, `NaN` or an infinity.
fn is_float(text: &[u8]) -> bool {
    std::str::from_utf8(text).is_ok_and(|t| t.parse::<f64>().is_ok())
}

/// `text` reads as a float that is neither `NaN` nor an infinity, as a timestamp must be.
fn is_finite_float(text: &[u8]) -> bool {
    std::str::from_utf8(text).is_ok_and(|t| t.parse::<f64>().is_ok_and(f64::is_finite))
}

#[cfg(test)]
mod tests;
