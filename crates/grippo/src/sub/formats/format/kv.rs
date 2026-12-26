// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/kv.rs
// Purpose:   The key=value parser: logfmt and firewall-style pairs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `key=value` pairs, as logfmt and most firewalls write them.
//!
//! Pairs split on runs of the pair delimiter, whitespace by default. Either
//! delimiter may be several bytes, such as `::` or ` | `. A value may be
//! quoted, holding delimiters. In it `\\` and an escaped quote are undone and
//! any other backslash stays, so `"ACME\bob"` is `ACME\bob`. A token with no
//! separator writes nothing. It is never detected: a source or a field layer
//! names it.
//!
//! [`KvReading::Line`] reads the line whole instead: keys quoted too, plain
//! text trimmed, and a line that doesn't read whole as pairs is an error.
//! [`Kv::logfmt`] is that reading with logfmt's settings, registered as
//! `logfmt`. [`KvReading::Elasticsearch`] splits as the Elasticsearch `kv`
//! processor does, with no quotes.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;
#[cfg(feature = "format-kv-patterns")]
use std::sync::Arc;

use memchr::memmem;
use serde::{Deserialize, Serialize};

use crate::sub::core::escape::{quote_end, undo_by};
use crate::sub::core::hex;
use crate::sub::core::path::{KeyRun, first_key, key_part, key_part_flagged};
use crate::sub::core::tier::Tier;
use crate::sub::kernel::kernel::word;
use crate::sub::parser::parse::{
    FieldBuffers, FieldSink, FieldValue, Hint, ParseError, Parsed, Parser, quoted_span,
    without_trailing_cr,
};
use crate::sub::signature::signature::Signature;
#[cfg(feature = "format-kv-patterns")]
use crate::sub::strmatch::strmatch::{BuildError, Match, StrMatcher};

mod elasticsearch;
#[cfg(feature = "format-kv-patterns")]
mod esregex;

/// How a source writes its pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a separate choice a caller opts into"
)]
pub struct KvConfig {
    /// Between pairs. `None`, the default, is any run of ASCII whitespace,
    /// and one space under [`KvReading::Line`]. It must be set under
    /// [`KvReading::Elasticsearch`].
    pub pair: Option<String>,
    /// Between key and value. Default `=`.
    pub separator: String,
    /// Around a value that holds separators. Default `"`.
    pub quote: char,
    /// More characters that quote as `quote` does, each closed by itself,
    /// such as `'`. Default none.
    pub extra_quotes: String,
    /// A token with no separator is a key whose value is `true`, as some
    /// firewalls write a flag. Off by default: such a token writes nothing.
    pub standalone: bool,
    /// How a line reads. Default [`KvReading::Pairs`].
    pub reading: KvReading,
    /// What spaces and tabs around the separator do under
    /// [`KvReading::Line`], the only reading that takes
    /// [`KvWhitespace::Strict`]. Default [`KvWhitespace::Lenient`].
    pub whitespace: KvWhitespace,
    /// Which backslash escapes a quoted key or value undoes under
    /// [`KvReading::Line`]. Default [`KvEscapes::Basic`], the only set
    /// [`KvReading::Pairs`] takes.
    pub escapes: KvEscapes,
    /// Drop the `\r`s that end the record before reading it, as a line split
    /// at `\n` leaves them: `a=1;b=2\r` gives `b` = `2`, and `a="x"\r` reads
    /// the quoted value. Off by default. The default whitespace pair takes
    /// every `\r` as a delimiter already, and plain text under
    /// [`KvReading::Line`] loses it as `str::trim` does.
    pub trim_cr: bool,
    /// A regex between pairs in place of `pair`, such as `,\s*` or `\s*;\s*`.
    /// Under [`KvReading::Pairs`] it is Rust's regex syntax on the linear-time
    /// tiers, so lookaround and backreferences are refused: `next_key` and
    /// `escape` cover what they were for. Under [`KvReading::Elasticsearch`]
    /// it is the processor's `field_split`, a Java regex. A pattern that can
    /// match no bytes is refused. Needs the `format-kv-patterns` feature.
    /// Default none.
    ///
    /// Under `Pairs`, a quoted value still runs to its closing quote, and a
    /// backslash before a quote doesn't close it, so a delimiter inside
    /// quotes never splits, and no delimiter match holds a quote. Outside
    /// quotes the patterns read the text as written, backslashes included,
    /// and a value keeps its backslashes.
    ///
    /// Under `Elasticsearch`, the pattern is read as Java reads it: `\s`,
    /// `\w` and `\d` are ASCII and `(?i)` folds ASCII only. Lookbehinds sit
    /// at its start and lookaheads at its end, as in `(?<!\\),` or
    /// `,(?=\w+:)`. A lookbehind needs a longest match, and a lookahead after
    /// a match that can take several lengths must be the one positive
    /// lookahead. Lookaround elsewhere, an anchor and a backreference fail
    /// with [`KvConfigError::ElasticsearchPattern`]. Searches stay
    /// linear-time: a line they read more than `SEARCH_BUDGET` times over is
    /// [`ParseError::Limit`].
    pub pair_pattern: Option<String>,
    /// A regex between key and value in place of `separator`, read as
    /// `pair_pattern` is. A key runs to its first match, and a pair
    /// delimiter before that ends the key with no value. Default none.
    pub separator_pattern: Option<String>,
    /// A pair delimiter counts only where a key and its separator follow it,
    /// the key one or more bytes that can't start the pair delimiter or the
    /// separator. With `pair` `, ` and separator `=` it reads as the
    /// lookahead `, (?=[^,=]+=)`: `user=a, b,c, ip=1` gives `user` =
    /// `a, b,c`. Default off. Needs the `format-kv-patterns` feature.
    pub next_key: bool,
    /// A delimiter after an odd run of this byte doesn't count, so with `\`
    /// and `pair` `,` the name `CN=Smith\, John,DC=net` gives `CN` =
    /// `Smith\, John`. It counts the whole run, as RFC 4514 does, so
    /// `a\\,b=1` is an escaped backslash and then a delimiter, where the
    /// lookbehind `(?<!\\),` skips it. An escaped match is tried again a byte
    /// on. ASCII only. Default none. Needs the `format-kv-patterns` feature.
    pub escape: Option<char>,
    /// Under [`KvReading::Elasticsearch`] only: the processor's
    /// `strip_brackets`. A value loses a leading `(`, `[`, `<`, `"` or `'`
    /// and a trailing `]`, `)`, `>`, `"` or `'`, each alone, before the sink
    /// trims it. `FieldEdits::strip_brackets` takes a matched pair of
    /// brackets after the trim instead. Default off.
    pub strip_brackets: bool,
}

impl Default for KvConfig {
    fn default() -> Self {
        Self {
            pair: None,
            separator: "=".to_owned(),
            quote: '"',
            extra_quotes: String::new(),
            standalone: false,
            reading: KvReading::Pairs,
            whitespace: KvWhitespace::Lenient,
            escapes: KvEscapes::Basic,
            trim_cr: false,
            pair_pattern: None,
            separator_pattern: None,
            next_key: false,
            escape: None,
            strip_brackets: false,
        }
    }
}

impl KvConfig {
    /// logfmt: space between pairs, `=` between key and value, `"` or `'`
    /// around a value, a bare key `true`, read under [`KvReading::Line`] with
    /// [`KvWhitespace::Strict`]: a logfmt writer puts nothing around the `=`,
    /// so `a= b=2` is an empty `a` and then `b`, where a lenient reading takes
    /// the blanks as space around the separator and gives `a` the value `b=2`.
    /// Quoted text undoes [`KvEscapes::Go`].
    #[must_use]
    pub fn logfmt() -> Self {
        Self {
            pair: Some(" ".to_owned()),
            extra_quotes: "'".to_owned(),
            standalone: true,
            reading: KvReading::Line,
            whitespace: KvWhitespace::Strict,
            escapes: KvEscapes::Go,
            ..Self::default()
        }
    }
}

/// How a line reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum KvReading {
    /// Each pair where it sits. Text that isn't a pair writes nothing, and a
    /// quote still open at the end is [`ParseError::Malformed`].
    #[default]
    Pairs,
    /// The line reads whole as pairs, or it's [`ParseError::Malformed`] and
    /// writes nothing:
    ///
    /// - A key may be quoted as a value is. A quoted key or value counts
    ///   only when its closing quote is followed by the delimiter after it,
    ///   or by spaces and tabs to the end. Otherwise it reads as plain text,
    ///   quotes kept, and a quote never closed reads the same way.
    /// - Inside quotes the [`KvEscapes`] set is undone. Any other backslash
    ///   stays, with the character after it.
    /// - Plain text runs to the next delimiter and loses the whitespace
    ///   around it, as `str::trim` drops it.
    /// - With `standalone` off, a key runs to the next separator, past pair
    ///   delimiters: `a b=1` gives `a b` = `1`.
    /// - A space as the pair delimiter takes a run of spaces. One that
    ///   starts with a space, such as ` | `, matches as written, and any
    ///   other takes the spaces before it.
    /// - A key with no value is `true` only where the line gives it no value
    ///   elsewhere. It's written once, after the values.
    /// - Input that isn't UTF-8 reads with each broken sequence as U+FFFD,
    ///   every value copied, and an error's offset counts in that text.
    Line,
    /// A line split as the Elasticsearch `kv` processor splits it, with no
    /// quotes, escapes or standalone keys. `pair` is its `field_split` and
    /// `separator` its `value_split`, literal text, and one of `pair` and
    /// `pair_pattern` must be set. Where the processor's setting is a regex,
    /// `pair_pattern` and `separator_pattern` take it as a Java regex, with
    /// lookbehind at its start and lookahead at its end. A line that doesn't
    /// read is [`ParseError::Malformed`] and writes nothing:
    ///
    /// - A part with no separator, and an empty part before a later one,
    ///   fail the line. Empty parts at its end are dropped, as Java's
    ///   `String.split` drops them, and an empty line fails.
    /// - A part splits at its first separator, so `a=b=c` gives `a` = `b=c`.
    /// - A key is written as it stands, so `a.b` is the field path `a.b`. A
    ///   pair with an empty key writes nothing.
    /// - A value is text as written, quotes and spaces kept, unless
    ///   `strip_brackets` takes the brackets and quotes off its ends.
    /// - Input that isn't UTF-8 reads with each broken sequence as U+FFFD,
    ///   every value copied, and an error's offset counts in that text.
    Elasticsearch,
}

/// What spaces and tabs around the separator do under [`KvReading::Line`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum KvWhitespace {
    /// They belong to neither side: `a = 1` gives `a` = `1`.
    #[default]
    Lenient,
    /// The value starts straight after the separator, so `a= 1` gives `a`
    /// an empty value and leaves `1` as the next key.
    Strict,
}

/// Which backslash escapes a quoted key or value undoes under
/// [`KvReading::Line`]. An escape outside the set stays as written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub enum KvEscapes {
    /// `\n`, `\\` and `\"`.
    #[default]
    Basic,
    /// What Go's `strconv.Quote` writes, as `slog`'s text handler does:
    /// `\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\"`, a byte as
    /// `\xNN`, and a character as `\uNNNN` or `\UNNNNNNNN`. A run of `\x`
    /// bytes that isn't UTF-8, and a `\u` or `\U` that names no character,
    /// read as U+FFFD. One without all its hex digits stays as written.
    Go,
}

/// Why a key=value config can't build a parser.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KvConfigError {
    /// A delimiter is empty, a quote isn't one ASCII byte, or one of the
    /// delimiters and quotes starts another.
    #[error(
        "the pair delimiter, separator and quotes must be non-empty and none may start another"
    )]
    Separators,
    /// `pair_pattern` or `separator_pattern`, named by `which`, doesn't
    /// build.
    #[cfg(feature = "format-kv-patterns")]
    #[error("the kv {which}: {source}")]
    Pattern {
        /// `pair_pattern` or `separator_pattern`.
        which: &'static str,
        /// Why it didn't build.
        #[source]
        source: BuildError,
    },
    /// A delimiter pattern can match no bytes, so it could split between any
    /// two.
    #[error("the kv {which} can match no bytes, and a delimiter has to consume one")]
    EmptyMatch {
        /// `pair_pattern` or `separator_pattern`.
        which: &'static str,
    },
    /// A delimiter pattern needs lookaround or a backreference, which the
    /// linear-time regex tiers don't run.
    #[error(
        "the kv {which} needs lookaround or a backreference, and delimiter patterns are \
         linear-time regexes: set next_key for a delimiter only before a key, or escape \
         for one not after an escape byte"
    )]
    Backtracking {
        /// `pair_pattern` or `separator_pattern`.
        which: &'static str,
    },
    /// `next_key` can't read the kv `which`: it doesn't parse as plain regex
    /// syntax, or as the pair delimiter its matches aren't all one length,
    /// so a lookahead regex could take a shorter match where this takes one.
    #[error(
        "next_key needs a kv {which} in plain regex syntax, and a pair delimiter whose \
         matches are all one length, such as a literal"
    )]
    NextKey {
        /// `pair_pattern` or `separator_pattern`.
        which: &'static str,
    },
    /// A delimiter pattern under [`KvReading::Line`], which reads literal
    /// delimiters only, or `next_key` or `escape` under
    /// [`KvReading::Elasticsearch`], which has neither.
    #[error("kv delimiter patterns read under the pairs reading only")]
    PatternReading,
    /// [`KvEscapes`] other than [`KvEscapes::Basic`] under
    /// [`KvReading::Pairs`], where quoted text undoes `\\` and an escaped
    /// quote alone, or [`KvReading::Elasticsearch`], which has none.
    #[error("kv escapes other than basic read under the line reading only")]
    EscapesReading,
    /// A delimiter pattern in a build without the `format-kv-patterns`
    /// feature.
    #[error("kv delimiter patterns need the format-kv-patterns feature")]
    PatternsOff,
    /// [`KvWhitespace::Strict`] under [`KvReading::Pairs`] or
    /// [`KvReading::Elasticsearch`], which read the text around the separator
    /// as it splits it.
    #[error("kv strict whitespace reads under the line reading only")]
    WhitespaceReading,
    /// `strip_brackets` under a reading other than
    /// [`KvReading::Elasticsearch`], which is the one that takes it.
    #[error("kv strip_brackets reads under the elasticsearch reading only")]
    StripBracketsReading,
    /// A setting [`KvReading::Elasticsearch`] can't honour, or the one it
    /// needs, named by `why`.
    #[error("the kv elasticsearch reading {why}")]
    ElasticsearchReading {
        /// What the reading needs or doesn't take.
        why: &'static str,
    },
    /// A `pair_pattern` or `separator_pattern`, named by `which`, under
    /// [`KvReading::Elasticsearch`] that isn't a Java regex grippo runs
    /// exactly: it doesn't build as one, or its lookaround isn't a lookbehind
    /// at its start and a lookahead at its end, or Java's choice among
    /// several lengths of its match can't be reproduced.
    #[error("the kv {which} {why}")]
    ElasticsearchPattern {
        /// `pair_pattern` or `separator_pattern`.
        which: &'static str,
        /// What can't run.
        why: String,
    },
}

/// Why [`Kv::write_into`] wrote nothing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KvWriteError {
    /// The field at `field`, from 0, would not read back as given: its key is
    /// empty or holds a delimiter or the separator, or its value is refused
    /// by the quoting (see [`Kv::write_into`]). It is the first such field
    /// the check reached, and an earlier one can differ too.
    #[error("field {field} would not read back as written")]
    Unreadable {
        /// The field's position in the fields given.
        field: usize,
    },
}

/// The key=value parser, registered as `kv`, or `logfmt` from
/// [`Kv::logfmt`].
#[derive(Debug, Clone)]
pub struct Kv {
    name: &'static str,
    /// Between pairs as written: the config's, else one space.
    pair: Box<[u8]>,
    separator: Box<[u8]>,
    delimiters: Delimiters,
    quote: u8,
    /// Empty for one quote, so its check reads no memory past `quote`.
    extra_quotes: Box<[u8]>,
    standalone: bool,
    trim_cr: bool,
    signature: Signature,
    /// The settings it was built from, for [`Parser::is_stock`].
    config: KvConfig,
}

/// One-byte delimiters keep a scan of plain byte compares.
#[derive(Debug, Clone)]
enum Delimiters {
    Byte(Box<Byte>),
    Text(Box<Text>),
    Line(Box<Line>),
    Elasticsearch(Box<elasticsearch::Es>),
    #[cfg(feature = "format-kv-patterns")]
    Pattern(Arc<Patterns>),
}

/// `pair_pattern` and `separator_pattern`, each built once, with the rules
/// that keep a match from counting. A delimiter left literal is a pattern
/// of its text.
#[cfg(feature = "format-kv-patterns")]
#[derive(Debug)]
struct Patterns {
    pair: StrMatcher,
    separator: StrMatcher,
    /// A pair delimiter counts only before a key and its separator.
    next_key: bool,
    /// The bytes a `next_key` key is made of: none that can start the pair
    /// delimiter or the separator.
    key_byte: [bool; 256],
    /// A delimiter after an odd run of this byte doesn't count.
    escape: Option<u8>,
    /// The quote bytes, which no delimiter match spans.
    quotes: Box<[u8]>,
}

/// Bytes a record's delimiter searches may read, per byte of the record.
///
/// Every search is charged what it may read, and a record past
/// `SEARCH_BUDGET` times its length fails with [`ParseError::Limit`]. The
/// corpus's own lines read under 16 a byte. The charge is logical work: the
/// few vectors memchr, memmem and aho-corasick read ahead are a constant per
/// search, never past the record, and aren't counted.
#[cfg(feature = "format-kv-patterns")]
pub const SEARCH_BUDGET: usize = 64;

#[cfg(feature = "format-kv-patterns")]
impl Patterns {
    fn new(config: &KvConfig, quotes: &[u8]) -> Result<Self, KvConfigError> {
        let pair = config.pair_pattern.clone().unwrap_or_else(|| {
            config
                .pair
                .as_deref()
                .map_or_else(|| "[\\t\\n\\x0C\\r ]".to_owned(), literal)
        });
        let separator = config
            .separator_pattern
            .clone()
            .unwrap_or_else(|| literal(&config.separator));
        let escape = config
            .escape
            .map(|c| u8::try_from(c).ok().filter(u8::is_ascii))
            .map(|b| b.ok_or(KvConfigError::Separators))
            .transpose()?;
        let mut key_byte = [true; 256];
        if config.next_key {
            for (which, pattern) in [("pair_pattern", &pair), ("separator_pattern", &separator)] {
                let (starts, fixed) =
                    first_bytes(pattern).ok_or(KvConfigError::NextKey { which })?;
                // A pair match of one length is the only match at its start,
                // so trying it alone reads as the lookahead regex does.
                if which == "pair_pattern" && !fixed {
                    return Err(KvConfigError::NextKey { which });
                }
                for (b, starts) in starts.iter().enumerate() {
                    key_byte[b] &= !starts;
                }
            }
        }
        let pair_matcher = delimiter("pair_pattern", &pair)?;
        let separator_matcher = delimiter("separator_pattern", &separator)?;
        Ok(Self {
            pair: pair_matcher,
            separator: separator_matcher,
            next_key: config.next_key,
            key_byte,
            escape,
            quotes: quotes.into(),
        })
    }

    /// The pair delimiter's length at `i`, 0 when none starts there.
    fn pair_at(&self, input: &[u8], i: usize) -> usize {
        match self.pair.find_within(input, i, input.len()) {
            Some(m) if m.start == i => m.end - i,
            _ => 0,
        }
    }

    /// `text` holds a match of either pattern.
    fn in_text(&self, text: &[u8]) -> bool {
        self.pair.is_match(text) || self.separator.is_match(text)
    }
}

/// Every byte that can start a match of `pattern`, read from its parse, and
/// whether all its matches are one length. `None` when it doesn't parse.
#[cfg(feature = "format-kv-patterns")]
fn first_bytes(pattern: &str) -> Option<([bool; 256], bool)> {
    use regex_syntax::hir::{Class, Hir, HirKind};

    /// Mark the UTF-8 lead bytes of the characters `lo..=hi`.
    fn leads(lo: u32, hi: u32, set: &mut [bool; 256]) {
        let lead = |c: u32| -> usize {
            let b = match c {
                0..=0x7f => c,
                0x80..=0x7ff => 0xc0 | (c >> 6),
                0x800..=0xffff => 0xe0 | (c >> 12),
                _ => 0xf0 | (c >> 18),
            };
            b as usize
        };
        for (start, end) in [
            (0, 0x7f),
            (0x80, 0x7ff),
            (0x800, 0xffff),
            (0x1_0000, 0x10_ffff),
        ] {
            let (a, b) = (lo.max(start), hi.min(end));
            if a <= b {
                set[lead(a)..=lead(b)].fill(true);
            }
        }
    }

    /// Mark the bytes `h` can start with, and say whether it can match
    /// empty.
    fn mark(h: &Hir, set: &mut [bool; 256]) -> bool {
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => true,
            HirKind::Literal(lit) => {
                set[usize::from(lit.0[0])] = true;
                false
            }
            HirKind::Class(Class::Bytes(c)) => {
                for r in c.ranges() {
                    set[usize::from(r.start())..=usize::from(r.end())].fill(true);
                }
                false
            }
            HirKind::Class(Class::Unicode(c)) => {
                for r in c.ranges() {
                    leads(u32::from(r.start()), u32::from(r.end()), set);
                }
                false
            }
            HirKind::Repetition(r) => mark(&r.sub, set) || r.min == 0,
            HirKind::Capture(c) => mark(&c.sub, set),
            HirKind::Concat(parts) => parts.iter().all(|p| mark(p, set)),
            HirKind::Alternation(arms) => arms.iter().fold(false, |empty, a| mark(a, set) | empty),
        }
    }

    let hir = regex_syntax::parse(pattern).ok()?;
    let mut set = [false; 256];
    mark(&hir, &mut set);
    let props = hir.properties();
    let fixed = props.minimum_len().is_some() && props.minimum_len() == props.maximum_len();
    Some((set, fixed))
}

/// A record's quote positions, escape byte and search budget, shared by
/// its streams.
#[cfg(feature = "format-kv-patterns")]
struct Record<'i> {
    input: &'i [u8],
    quotes: Vec<usize>,
    escape: Option<u8>,
    /// Bytes the searches may still read.
    budget: std::cell::Cell<usize>,
}

#[cfg(all(test, feature = "format-kv-patterns"))]
thread_local! {
    /// Bytes charged to the delimiter searches and key reads, and the
    /// searches run.
    static WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(feature = "format-kv-patterns")]
impl Record<'_> {
    /// Charge `bytes` to the budget, failing the record past it.
    fn charge(&self, bytes: usize, search: bool) -> Result<(), ParseError> {
        #[cfg(test)]
        WORK.with(|w| {
            let (work, searches) = w.get();
            w.set((work + bytes, searches + usize::from(search)));
        });
        #[cfg(not(test))]
        let _ = search;
        let left = self
            .budget
            .get()
            .checked_sub(bytes)
            .ok_or(ParseError::Limit {
                what: "kv delimiter search budget",
            })?;
        self.budget.set(left);
        Ok(())
    }

    /// The first match of `m` inside `self.input[at..to]`, charged for every
    /// byte the search may read: the span on the regex tier, and on the
    /// literal tiers the bytes to the match's end and the literal's own
    /// overhead past it.
    fn search(&self, m: &StrMatcher, at: usize, to: usize) -> Result<Option<Match>, ParseError> {
        let found = m.find_within(self.input, at, to);
        let read = match (m.match_overhead(), found) {
            (Some(overhead), Some(hit)) => (hit.end - at).saturating_add(overhead),
            (Some(overhead), None) => (to - at).saturating_add(overhead),
            (None, _) => to - at,
        };
        self.charge(read, true)?;
        Ok(found)
    }

    /// An odd run of the escape byte ends at `start`.
    fn escaped(&self, start: usize) -> Result<bool, ParseError> {
        let Some(e) = self.escape else {
            return Ok(false);
        };
        let run = self.input[..start]
            .iter()
            .rev()
            .take_while(|&&b| b == e)
            .count();
        self.charge(run + 1, false)?;
        Ok(run % 2 == 1)
    }
}

/// One delimiter's matches over a record: at each start the leftmost match
/// inside the run of text between quote bytes, one after an odd run of the
/// escape byte passed over one byte on, as a regex search reads it. The
/// last answer is kept for the next query it still answers.
#[cfg(feature = "format-kv-patterns")]
struct Stream<'p> {
    matcher: &'p StrMatcher,
    /// The last search: where it started, where it stopped, and what it
    /// found.
    seen: Option<(usize, usize, Option<Match>)>,
}

#[cfg(feature = "format-kv-patterns")]
impl<'p> Stream<'p> {
    const fn new(matcher: &'p StrMatcher) -> Self {
        Self {
            matcher,
            seen: None,
        }
    }

    /// The first match that counts starting at `from` or later and ending
    /// by `end`.
    fn next(
        &mut self,
        rec: &Record<'_>,
        from: usize,
        end: usize,
    ) -> Result<Option<Match>, ParseError> {
        let mut at = from;
        match self.seen {
            Some((start, _, Some(m))) if start <= from && from <= m.start => {
                return Ok((m.end <= end).then_some(m));
            }
            // No match starts in `start..stop`, and none crosses `stop`, a
            // quote or the end.
            Some((start, stop, None)) if start <= from => at = at.max(stop),
            _ => {}
        }
        let mut quote = rec.quotes.partition_point(|&q| q < at);
        loop {
            if at >= end {
                self.seen = Some((from, at, None));
                return Ok(None);
            }
            while rec.quotes.get(quote).is_some_and(|&q| q < at) {
                quote += 1;
            }
            let run_end = rec.quotes.get(quote).copied().unwrap_or(rec.input.len());
            if at == run_end {
                at += 1;
                continue;
            }
            match rec.search(self.matcher, at, run_end)? {
                Some(m) if m.end <= m.start => {
                    return Err(ParseError::Malformed {
                        offset: m.start,
                        reason: "a kv delimiter pattern matched no bytes",
                    });
                }
                Some(m) if rec.escaped(m.start)? => at = m.start + 1,
                Some(m) => {
                    self.seen = Some((from, m.start, Some(m)));
                    return Ok((m.end <= end).then_some(m));
                }
                None => at = run_end + 1,
            }
        }
    }
}

/// One record's delimiter streams: the pair delimiter and the separator for
/// the reading, and a second separator stream for the `next_key` look past
/// a pair delimiter.
#[cfg(feature = "format-kv-patterns")]
struct Searches<'p, 'i> {
    p: &'p Patterns,
    rec: Record<'i>,
    pairs: Stream<'p>,
    separators: Stream<'p>,
    key_separators: Stream<'p>,
}

#[cfg(feature = "format-kv-patterns")]
impl<'p, 'i> Searches<'p, 'i> {
    fn new(p: &'p Patterns, input: &'i [u8]) -> Self {
        let quotes = input
            .iter()
            .enumerate()
            .filter(|(_, b)| p.quotes.contains(b))
            .map(|(i, _)| i)
            .collect();
        Self {
            p,
            rec: Record {
                input,
                quotes,
                escape: p.escape,
                budget: std::cell::Cell::new(input.len().saturating_mul(SEARCH_BUDGET)),
            },
            pairs: Stream::new(&p.pair),
            separators: Stream::new(&p.separator),
            key_separators: Stream::new(&p.separator),
        }
    }

    /// The first separator that counts in `from..end`.
    fn separator(&mut self, from: usize, end: usize) -> Result<Option<Match>, ParseError> {
        self.separators.next(&self.rec, from, end)
    }

    /// The first pair delimiter that counts in `from..end`, and under
    /// `next_key` has a key and its separator right after it.
    fn pair(&mut self, mut from: usize, end: usize) -> Result<Option<Match>, ParseError> {
        while let Some(m) = self.pairs.next(&self.rec, from, end)? {
            if !self.p.next_key || self.key_after(m.end)? {
                return Ok(Some(m));
            }
            from = m.start + 1;
        }
        Ok(None)
    }

    /// At `at` a run of one or more key bytes ends where a separator that
    /// counts starts.
    fn key_after(&mut self, at: usize) -> Result<bool, ParseError> {
        let input = self.rec.input;
        let key_end = input[at..]
            .iter()
            .position(|&b| !self.p.key_byte[usize::from(b)])
            .map_or(input.len(), |n| at + n);
        self.rec.charge(key_end - at, false)?;
        if key_end == at || key_end == input.len() {
            return Ok(false);
        }
        let separator = self.key_separators.next(&self.rec, key_end, input.len())?;
        Ok(separator.is_some_and(|s| s.start == key_end))
    }
}

/// `text` as a regex that matches it alone.
#[cfg(feature = "format-kv-patterns")]
fn literal(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || !c.is_ascii() {
            out.push(c);
        } else {
            let _ = write!(out, "\\x{{{:02X}}}", u32::from(c));
        }
    }
    out
}

/// A delimiter pattern built on the linear tiers, and refused when it needs
/// the backtracking tier or a match of it can be empty.
#[cfg(feature = "format-kv-patterns")]
fn delimiter(which: &'static str, pattern: &str) -> Result<StrMatcher, KvConfigError> {
    let m = StrMatcher::builder().build(pattern).map_err(|source| {
        let backtracks = StrMatcher::builder()
            .backtracking(true)
            .build(pattern)
            .is_ok();
        if backtracks {
            KvConfigError::Backtracking { which }
        } else {
            KvConfigError::Pattern { which, source }
        }
    })?;
    if !m.never_empty() {
        return Err(KvConfigError::EmptyMatch { which });
    }
    Ok(m)
}

/// The delimiters of [`KvReading::Line`]: their scan and each byte's class.
#[derive(Debug, Clone)]
struct Line {
    scan: LineScan,
    /// [`STOP`], [`QUOTE`] and [`NAME`] by byte.
    class: [u8; 256],
    /// The pair delimiter ends in whitespace, so blanks after it can still
    /// sit between a key and its separator.
    pair_ends_blank: bool,
}

/// The scan of [`Line`]: one-byte delimiters as [`Byte`], others as [`Text`].
#[derive(Debug, Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "Line is boxed whole, and a box a variant would add a load to every byte's lookup"
)]
enum LineScan {
    Byte(Byte),
    Text(Text),
}

/// The byte can start the pair delimiter or the separator.
const STOP: u8 = 1;
/// The byte opens a quoted key or value.
const QUOTE: u8 = 2;
/// The byte is `.`, `[`, `]` or `"`, which [`key_part`] quotes a key for.
const NAME: u8 = 4;

impl Line {
    fn new(pair: &[u8], separator: &[u8], quotes: &[u8]) -> Self {
        let mut class = [0; 256];
        class[usize::from(pair[0])] |= STOP;
        class[usize::from(separator[0])] |= STOP;
        for &q in quotes {
            class[usize::from(q)] |= QUOTE;
        }
        for b in *b".[]\"" {
            class[usize::from(b)] |= NAME;
        }
        let scan = match (pair, separator) {
            (&[p], &[s]) => LineScan::Byte(Byte::new(Some(p), s)),
            _ => LineScan::Text(Text::new(Some(pair), separator)),
        };
        let pair_ends_blank = std::str::from_utf8(pair)
            .ok()
            .and_then(|p| p.chars().next_back())
            .is_some_and(char::is_whitespace);
        Self {
            scan,
            class,
            pair_ends_blank,
        }
    }
}

impl Default for Kv {
    fn default() -> Self {
        Self::from_config(&KvConfig::default())
            .unwrap_or_else(|_| unreachable!("invariant: the default separators differ"))
    }
}

impl Kv {
    /// A key=value parser for `config`.
    ///
    /// # Errors
    ///
    /// [`KvConfigError::WhitespaceReading`] for [`KvWhitespace::Strict`]
    /// under [`KvReading::Pairs`].
    /// [`KvConfigError::Separators`] when a delimiter is empty, a quote
    /// isn't one ASCII byte, or one of the delimiters and quotes starts
    /// another. `KvConfigError::Pattern` for a delimiter pattern that
    /// doesn't build, [`KvConfigError::EmptyMatch`] for one that matches
    /// the empty text, [`KvConfigError::PatternReading`] for one under
    /// [`KvReading::Line`], and [`KvConfigError::PatternsOff`] for one in a
    /// build without the `format-kv-patterns` feature.
    /// [`KvConfigError::EscapesReading`] for escapes other than `basic` under
    /// [`KvReading::Pairs`].
    /// [`KvConfigError::ElasticsearchReading`] for [`KvReading::Elasticsearch`]
    /// with no `pair` or `pair_pattern`, a `standalone` key or quotes,
    /// [`KvConfigError::ElasticsearchPattern`] for a delimiter pattern that
    /// reading can't run exactly, and
    /// [`KvConfigError::StripBracketsReading`] for `strip_brackets` under any
    /// other reading.
    pub fn from_config(config: &KvConfig) -> Result<Self, KvConfigError> {
        if config.reading == KvReading::Elasticsearch {
            return Self::from_elasticsearch(config);
        }
        if config.strip_brackets {
            return Err(KvConfigError::StripBracketsReading);
        }
        if config.reading == KvReading::Pairs && config.whitespace != KvWhitespace::Lenient {
            return Err(KvConfigError::WhitespaceReading);
        }
        let quotes: Box<[u8]> = std::iter::once(config.quote)
            .chain(config.extra_quotes.chars())
            .map(|c| u8::try_from(c).ok().filter(u8::is_ascii))
            .collect::<Option<Box<[u8]>>>()
            .ok_or(KvConfigError::Separators)?;
        let separator = config.separator.as_bytes();
        let pair = match config.reading {
            KvReading::Pairs | KvReading::Elasticsearch => config.pair.as_deref(),
            KvReading::Line => Some(config.pair.as_deref().unwrap_or(" ")),
        }
        .map(str::as_bytes);
        if separator.is_empty() || pair.is_some_and(<[u8]>::is_empty) {
            return Err(KvConfigError::Separators);
        }
        let mut all: Vec<&[u8]> = quotes.chunks(1).collect();
        all.push(separator);
        all.extend(pair);
        // Whitespace splits pairs when no delimiter is given.
        let whitespace = pair.is_none()
            && (separator[0].is_ascii_whitespace() || quotes.iter().any(u8::is_ascii_whitespace));
        let overlap = all.iter().enumerate().any(|(i, a)| {
            all.iter()
                .enumerate()
                .any(|(j, b)| i != j && b.starts_with(a))
        });
        if overlap || whitespace {
            return Err(KvConfigError::Separators);
        }
        if config.reading == KvReading::Pairs && config.escapes != KvEscapes::Basic {
            return Err(KvConfigError::EscapesReading);
        }
        let patterned = config.pair_pattern.is_some()
            || config.separator_pattern.is_some()
            || config.next_key
            || config.escape.is_some();
        let delimiters = match (config.reading, pair, separator) {
            (KvReading::Line, _, _) if patterned => {
                return Err(KvConfigError::PatternReading);
            }
            #[cfg(feature = "format-kv-patterns")]
            _ if patterned => Delimiters::Pattern(Arc::new(Patterns::new(config, &quotes)?)),
            #[cfg(not(feature = "format-kv-patterns"))]
            _ if patterned => return Err(KvConfigError::PatternsOff),
            (KvReading::Line, Some(pair), _) => {
                Delimiters::Line(Box::new(Line::new(pair, separator, &quotes)))
            }
            (_, None | Some([_]), &[separator]) => {
                Delimiters::Byte(Box::new(Byte::new(pair.map(|p| p[0]), separator)))
            }
            _ => Delimiters::Text(Box::new(Text::new(pair, separator))),
        };
        let signature = super::empty_signature();
        Ok(Self {
            name: "kv",
            pair: pair.unwrap_or(b" ").into(),
            separator: separator.into(),
            delimiters,
            quote: quotes[0],
            extra_quotes: quotes[1..].into(),
            standalone: config.standalone,
            trim_cr: config.trim_cr,
            signature,
            config: config.clone(),
        })
    }

    /// The logfmt parser, registered as `logfmt`: [`KvConfig::logfmt`].
    #[must_use]
    pub fn logfmt() -> Self {
        let kv = Self::from_config(&KvConfig::logfmt())
            .unwrap_or_else(|_| unreachable!("invariant: logfmt's separators differ"));
        Self {
            name: "logfmt",
            ..kv
        }
    }

    /// The pairs of `line` in order, each a key and its value with the quotes
    /// and escapes undone, for a caller with no [`FieldSink`] of its own. The
    /// line reads as [`Parser::parse`] reads it, so the same settings give the
    /// same pairs, a key that stands alone under `standalone` has the value
    /// `true`, and a line with no pair gives none. A value borrows from `line`
    /// unless unquoting or an escape built it.
    ///
    /// # Errors
    ///
    /// The [`ParseError`] that [`Parser::parse`] gives for the line.
    pub fn pairs<'a>(
        &self,
        line: &'a str,
    ) -> Result<impl ExactSizeIterator<Item = (String, Cow<'a, str>)> + use<'a>, ParseError> {
        let mut fields = FieldBuffers::new().open_str(line);
        self.parse(line.as_bytes(), &mut fields)?;
        let mut pairs = Vec::with_capacity(fields.len());
        for i in 0..fields.len() {
            let (Some(name), Some(bytes)) = (fields.name_at(i), fields.bytes_at(i)) else {
                continue;
            };
            let key = if self.quoteless() {
                name.to_owned()
            } else {
                first_key(name).0.into_owned()
            };
            let value = fields
                .span_at(i)
                .and_then(|span| line.get(span))
                .map_or_else(
                    || Cow::Owned(String::from_utf8_lossy(bytes).into_owned()),
                    Cow::Borrowed,
                );
            pairs.push((key, value));
        }
        Ok(pairs.into_iter())
    }

    /// Appends `fields`, a name and a value each, to `out` as one record:
    /// `name<separator>value` joined by the pair delimiter (one space where
    /// the config has none), so that this parser reads the record back as the
    /// same names and value bytes in the same order.
    ///
    /// A value is written as it is when it reads back so, else quoted as
    /// [`Parser::escape_value`] quotes it: a value holding a delimiter, the
    /// separator, a quote or whitespace, or that is empty, and with `escape` set
    /// one that ends in an odd run of it or holds nothing else. A
    /// name is the key as written, so `a.b` reads back as the field name
    /// `["a.b"]`. The record is written whole and then read back, and nothing
    /// stays in `out` when it differs:
    ///
    /// - A key that is empty or holds the separator or a pair delimiter, or
    ///   under [`KvReading::Line`] has spaces or tabs at its ends.
    /// - Under [`KvReading::Line`], a value that isn't UTF-8, or that holds
    ///   every quote but `"` (only `\"` is undone there).
    /// - Under [`KvReading::Elasticsearch`], which has no quotes, a value that
    ///   holds the pair delimiter. An empty value is written empty, and `a.b`
    ///   reads back as the name `a.b`.
    ///
    /// `standalone` and `trim_cr` change how a record reads and not what is
    /// written, since a bare key is never written: a flag goes out as
    /// `flag=true`, and reads back as the text `true`.
    ///
    /// # Errors
    ///
    /// [`KvWriteError::Unreadable`] with a field that doesn't read back,
    /// the first one the check reached, and `out` as it was. An earlier
    /// field can differ too.
    pub fn write_into<'a>(
        &self,
        fields: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        out: &mut Vec<u8>,
    ) -> Result<(), KvWriteError> {
        let start = out.len();
        let mut given = Vec::new();
        let mut starts = Vec::new();
        // Which quote bytes the record so far holds an odd number of, kept as
        // the record grows so a value is never checked against a rescan.
        let mut odd = [false; 256];
        let mut seen = out.len();
        for (name, value) in fields {
            // A field's start takes in the delimiter before it, where a
            // record that stops reading there stops.
            starts.push(out.len() - start);
            if !given.is_empty() {
                out.extend_from_slice(&self.pair);
            }
            given.push((name, value));
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&self.separator);
            if value.is_empty() {
                if !self.quoteless() {
                    out.extend_from_slice(&[self.quote, self.quote]);
                }
                continue;
            }
            if self.plain(value) {
                out.extend_from_slice(value);
                continue;
            }
            for &b in &out[seen..] {
                if self.is_quote(b) {
                    odd[usize::from(b)] ^= true;
                }
            }
            seen = out.len();
            if self
                .quote_into(value, |q| !odd[usize::from(q)], out)
                .is_none()
            {
                // An earlier field that doesn't read back is the first.
                let n = given.len() - 1;
                let field = self
                    .reads_back(&out[start..start + starts[n]], &given[..n], &starts[..n])
                    .err()
                    .unwrap_or(n);
                out.truncate(start);
                return Err(KvWriteError::Unreadable { field });
            }
        }
        if let Err(field) = self.reads_back(&out[start..], &given, &starts) {
            out.truncate(start);
            return Err(KvWriteError::Unreadable { field });
        }
        Ok(())
    }

    /// `record` reads as `given`, or the first field it doesn't, where
    /// `starts` is the offset each field begins at, its leading delimiter
    /// included.
    fn reads_back(
        &self,
        record: &[u8],
        given: &[(&str, &[u8])],
        starts: &[usize],
    ) -> Result<(), usize> {
        if given.is_empty() {
            return Ok(());
        }
        let mut read = FieldBuffers::new().open(record);
        if let Err(ParseError::Malformed { offset, .. }) = self.parse(record, &mut read) {
            return Err(starts.partition_point(|&s| s <= offset).saturating_sub(1));
        }
        let bad = given
            .iter()
            .zip(read.iter())
            .position(|((name, value), (got, f))| {
                let want = if self.quoteless() {
                    Cow::Borrowed(*name)
                } else {
                    key_part(Cow::Borrowed(*name))
                };
                want != got || *value != &*f.bytes
            });
        match bad {
            Some(field) => Err(field),
            None if read.len() == given.len() => Ok(()),
            None => Err(given.len().min(read.len())),
        }
    }

    /// `value` quoted onto `out`, with a quote `even` says was seen an even
    /// number of times before it where the value starts with a delimiter.
    fn quote_into(&self, value: &[u8], even: impl Fn(u8) -> bool, out: &mut Vec<u8>) -> Option<()> {
        if self.quoteless() {
            return None;
        }
        let free = |q: &u8| !self.opens_with_delimiter(value) || even(*q);
        let quote = if let Delimiters::Line(_) = self.delimiters {
            std::str::from_utf8(value).ok()?;
            std::iter::once(self.quote)
                .chain(self.extra_quotes.iter().copied())
                .filter(free)
                .find(|q| !value.contains(q))
                .or_else(|| (self.is_quote(b'"') && free(&b'"')).then_some(b'"'))?
        } else {
            Some(self.quote).filter(free)?
        };
        out.reserve(value.len() + 2);
        out.push(quote);
        for &b in value {
            if b == quote || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(quote);
        Some(())
    }

    /// `b` opens a quoted value.
    fn is_quote(&self, b: u8) -> bool {
        b == self.quote || self.extra_quotes.contains(&b)
    }

    /// `inner`, from between quotes, with `\\` and an escaped quote undone.
    fn undo_quotes(&self, inner: &[u8], buf: &mut Vec<u8>) {
        undo_by(
            inner,
            |b| (b == b'\\' || self.is_quote(b)).then_some(b),
            buf,
        );
    }

    /// The reading has no quotes, so a value can't be quoted to hold a delimiter.
    const fn quoteless(&self) -> bool {
        matches!(self.delimiters, Delimiters::Elasticsearch(_))
    }

    /// `value` reads back as it is where a value sits unquoted: no quote,
    /// whitespace, delimiter or separator in it, and under the line reading
    /// not empty, since there the next pair would read as its value. Under
    /// the Elasticsearch reading only the pair delimiter splits a value.
    fn plain(&self, value: &[u8]) -> bool {
        let holds = |d: &[u8]| memmem::find(value, d).is_some();
        (self.quoteless()
            || !value
                .iter()
                .any(|&b| b.is_ascii_whitespace() || self.is_quote(b)))
            && match &self.delimiters {
                Delimiters::Byte(d) => !value.iter().any(|&b| d.key_end[usize::from(b)]),
                Delimiters::Text(d) => {
                    !d.pair.as_deref().is_some_and(holds) && !holds(&d.separator)
                }
                Delimiters::Line(_) => {
                    std::str::from_utf8(value).is_ok_and(|t| !t.is_empty() && t.trim() == t)
                        && !holds(&self.pair)
                        && !holds(&self.separator)
                }
                Delimiters::Elasticsearch(_) => !holds(&self.pair),
                // An odd escape run at the end would escape the delimiter
                // after the value, and a value of escape bytes alone joins
                // the run of whatever ends before it.
                #[cfg(feature = "format-kv-patterns")]
                Delimiters::Pattern(p) => {
                    !p.in_text(value)
                        && p.escape.is_none_or(|e| {
                            let run = value.iter().rev().take_while(|&&b| b == e).count();
                            run % 2 == 0 && run < value.len()
                        })
                }
            }
    }

    /// `value` starts with the separator or a pair delimiter.
    fn opens_with_delimiter(&self, value: &[u8]) -> bool {
        match &self.delimiters {
            Delimiters::Byte(d) => d.separator_at(value, 0) + d.pair_at(value, 0) > 0,
            Delimiters::Text(d) => d.separator_at(value, 0) + d.pair_at(value, 0) > 0,
            Delimiters::Line(_) | Delimiters::Elasticsearch(_) => {
                value.starts_with(&self.separator) || value.starts_with(&self.pair)
            }
            #[cfg(feature = "format-kv-patterns")]
            Delimiters::Pattern(p) => {
                p.pair_at(value, 0) > 0
                    || p.separator
                        .find_within(value, 0, value.len())
                        .is_some_and(|m| m.start == 0)
            }
        }
    }

    /// An unquoted value that ends at `i` reads as it was written: `i` is
    /// the input's end, a pair delimiter, or under the line reading only
    /// spaces and tabs to the end.
    fn stops_at(&self, input: &[u8], i: usize) -> bool {
        if i >= input.len() {
            return true;
        }
        match &self.delimiters {
            Delimiters::Byte(d) => d.value_ends(input, i),
            Delimiters::Text(d) => d.value_ends(input, i),
            Delimiters::Line(_) => {
                delimiter_at(input, &self.pair, i).is_some()
                    || input[i..].iter().all(|&b| is_blank(b))
            }
            Delimiters::Elasticsearch(_) => input[i..].starts_with(&self.pair),
            #[cfg(feature = "format-kv-patterns")]
            Delimiters::Pattern(p) => p.pair_at(input, i) > 0,
        }
    }

    /// `input` as one record, by the delimiters' kind.
    #[inline]
    fn parse_record<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        match &self.delimiters {
            Delimiters::Byte(d) => self.read(&**d, input, out),
            Delimiters::Text(d) => self.read(&**d, input, out),
            Delimiters::Line(line) => match &line.scan {
                LineScan::Byte(d) => self.line(d, line, input, out),
                LineScan::Text(d) => self.line(d, line, input, out),
            },
            Delimiters::Elasticsearch(es) => es.parse(input, out),
            #[cfg(feature = "format-kv-patterns")]
            Delimiters::Pattern(p) => self.read_patterned(p, input, out),
        }
    }

    /// [`Self::parse_record`] without the `\r`s that end `input`, apart from
    /// the default path.
    #[cold]
    #[inline(never)]
    fn parse_trimmed<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        self.parse_record(without_trailing_cr(input), out)
    }

    /// One record under [`KvReading::Pairs`]. Each reading is a call of its own, so the loops of
    /// one keep their registers.
    #[inline(never)]
    fn read<'a, D: Scan>(
        &self,
        d: &D,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let keys = KeyRun::new(input);
        let mut i = 0;
        let mut any = false;
        while i < input.len() {
            loop {
                let n = d.pair_at(input, i);
                if n == 0 {
                    break;
                }
                i += n;
            }
            let start = i;
            i = d.key_end(input, i);
            let n = d.separator_at(input, i);
            if n == 0 {
                if self.standalone
                    && i > start
                    && let Some(name) = keys.key(start..i)
                {
                    out.field(&key_part(Cow::Borrowed(name)), TRUE);
                    any = true;
                }
                continue;
            }
            let key = start..i;
            i += n;
            let value = if let Some(&quote) = input.get(i).filter(|&&b| self.is_quote(b)) {
                let (Raw { inner, escaped }, end) = quoted_value(input, i, quote)?;
                i = end;
                if escaped {
                    if let Some(name) = keys.key(key).filter(|name| !name.is_empty()) {
                        let name = key_part(Cow::Borrowed(name));
                        let raw = Raw { inner, escaped };
                        raw.write_undone(&name, out, |v, buf| self.undo_quotes(v, buf));
                        any = true;
                    }
                    continue;
                }
                FieldValue::borrowed(inner, Hint::Text)
            } else {
                let v0 = i;
                i = d.value_end(input, i);
                FieldValue::borrowed(&input[v0..i], Hint::Text)
            };
            if let Some(name) = keys.key(key)
                && !name.is_empty()
            {
                out.field(&key_part(Cow::Borrowed(name)), value);
                any = true;
            }
        }
        Ok(if any { Parsed::Done } else { Parsed::NoMatch })
    }

    /// [`Self::read`] with the delimiters found by `pair_pattern` and
    /// `separator_pattern`, matched between quote bytes, within the record's
    /// search budget. A quoted value is passed whole.
    #[cfg(feature = "format-kv-patterns")]
    #[inline(never)]
    fn read_patterned<'a>(
        &self,
        p: &Patterns,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let mut search = Searches::new(p, input);
        let keys = KeyRun::new(input);
        let len = input.len();
        let mut i = 0;
        let mut any = false;
        let mut last = None;
        while i < len {
            // Each pass starts past the last, so a line always ends.
            if last.is_some_and(|at| i <= at) {
                return Err(ParseError::Malformed {
                    offset: i,
                    reason: "a kv delimiter pattern stopped the reading moving on",
                });
            }
            last = Some(i);
            let separator = search.separator(i, len)?;
            let quoted = separator
                .map(|s| s.end)
                .filter(|&end| input.get(end).is_some_and(|&b| self.is_quote(b)));
            let next = search.pair(i, quoted.unwrap_or(len))?;
            if let Some(m) = next.filter(|m| m.start == i) {
                i = m.end;
                continue;
            }
            let start = i;
            let ends = next.map_or(len, |m| m.start);
            let separator = separator.filter(|s| s.start < ends);
            let Some(separator) = separator else {
                if self.standalone
                    && let Some(name) = keys.key(start..ends)
                    && !name.is_empty()
                {
                    out.field(&key_part(Cow::Borrowed(name)), TRUE);
                    any = true;
                }
                i = ends;
                continue;
            };
            let key = start..separator.start;
            i = separator.end;
            let value = if let Some(&quote) = input.get(i).filter(|&&b| self.is_quote(b)) {
                let (value, end) = quoted_value(input, i, quote)?;
                i = end;
                value
            } else {
                let end = search.pair(i, len)?.map_or(len, |m| m.start);
                let value = Raw::plain(&input[i..end]);
                i = end;
                value
            };
            if let Some(name) = keys.key(key)
                && !name.is_empty()
            {
                let name = key_part(Cow::Borrowed(name));
                value.write(&name, out, |v, buf| self.undo_quotes(v, buf));
                any = true;
            }
        }
        Ok(if any { Parsed::Done } else { Parsed::NoMatch })
    }

    /// One line under [`KvReading::Line`]. A failure rolls back what it
    /// wrote.
    #[inline(never)]
    fn line<'a, D: Scan>(
        &self,
        d: &D,
        line: &Line,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let mark = out.mark();
        let undo = self.line_undo();
        let read = if let Ok(text) = std::str::from_utf8(input) {
            out.input_text(text);
            self.read_line(d, line, text, &mut |name, value| match value {
                Some(raw) => raw.write(name, out, undo),
                None => out.field(name, TRUE),
            })
        } else {
            let text = String::from_utf8_lossy(input);
            self.read_line(d, line, &text, &mut |name, value| match value {
                Some(raw) => raw.write_copy(name, out, undo),
                None => out.field(name, TRUE),
            })
        };
        read.map(|()| Parsed::Done).map_err(|(offset, reason)| {
            out.rollback(mark);
            ParseError::Malformed {
                offset: offset.min(input.len()),
                reason,
            }
        })
    }

    /// Writes each pair of `text` through `emit` as a field name and its
    /// value, a key with no value as `None`, or gives the offset where the
    /// line stopped reading.
    fn read_line<'s, D: Scan>(
        &self,
        d: &D,
        line: &Line,
        text: &'s str,
        emit: &mut impl FnMut(&str, Option<Raw<'s>>),
    ) -> Result<(), (usize, &'static str)> {
        let walk = Walk {
            text,
            h: text.as_bytes(),
            d,
            line,
            kv: self,
        };
        // A key with a value anywhere on the line drops its `true`. The valued
        // keys after the first bare one are kept as they go by, and only the
        // pairs before it are read again.
        let mut bare: Vec<LineKey<'s>> = Vec::new();
        let mut valued: Vec<LineKey<'s>> = Vec::new();
        let (mut before, mut end) = (0, 0);
        let undo = self.line_undo();
        walk.pairs(|pair| {
            if let Some(value) = pair.value {
                if !bare.is_empty() {
                    valued.push(pair.key);
                }
                emit(&pair.key.name(undo), Some(value));
            } else {
                if bare.is_empty() {
                    before = end;
                }
                bare.push(pair.key);
            }
            end = pair.end;
        })?;
        if bare.is_empty() {
            return Ok(());
        }
        if before > 0 {
            walk.valued_to(before, &mut valued);
        }
        let escaped = valued
            .iter()
            .chain(&bare)
            .any(|k| matches!(k.kind, KeyKind::Quoted(true)));
        if escaped || bare.len() > LINEAR_BARE {
            emit_bare_once(&bare, &valued, undo, emit);
            return Ok(());
        }
        // With no escape, two keys spell the same text when their raw text is the same.
        for (n, &key) in bare.iter().enumerate() {
            if !valued.iter().chain(&bare[..n]).any(|&k| k.raw == key.raw) {
                emit(&key.name(undo), None);
            }
        }
        Ok(())
    }

    /// What undoes the escapes in quoted text under the line reading.
    const fn line_undo(&self) -> Undo {
        match self.config.escapes {
            KvEscapes::Basic => undo_line_escapes,
            KvEscapes::Go => undo_go_escapes,
        }
    }
}

/// How a key's field name is made.
#[derive(Clone, Copy)]
enum KeyKind {
    /// Plain text, holding a byte [`key_part`] quotes for when `true`.
    Plain(bool),
    /// Quoted, its escapes to undo when `true`.
    Quoted(bool),
}

/// A key's text in the line, between its quotes when it has them.
#[derive(Clone, Copy)]
struct LineKey<'s> {
    raw: &'s str,
    kind: KeyKind,
}

impl<'s> LineKey<'s> {
    /// The key as written, escapes undone by `undo`.
    fn text(self, undo: Undo) -> Cow<'s, str> {
        match self.kind {
            KeyKind::Quoted(true) => unescape(self.raw, undo),
            KeyKind::Plain(_) | KeyKind::Quoted(false) => Cow::Borrowed(self.raw),
        }
    }

    /// The key as one part of a field name.
    #[inline]
    fn name(self, undo: Undo) -> Cow<'s, str> {
        match self.kind {
            KeyKind::Plain(false) => Cow::Borrowed(self.raw),
            KeyKind::Plain(true) => key_part_flagged(self.raw, true),
            KeyKind::Quoted(_) => key_part(self.text(undo)),
        }
    }

    /// [`Self::name`] of a key whose [`Self::text`] is `text`.
    fn name_of<'t>(self, text: &'t str) -> Cow<'t, str>
    where
        's: 't,
    {
        match self.kind {
            KeyKind::Plain(quote) => key_part_flagged(self.raw, quote),
            KeyKind::Quoted(_) => key_part(Cow::Borrowed(text)),
        }
    }
}

/// Bare keys a line may hold before their `true`s are deduplicated through a
/// set, so a line of many distinct bare keys reads in linear time.
const LINEAR_BARE: usize = 8;

/// Writes each bare key's `true` unless a valued key or an earlier bare key
/// spells the same text, undoing each key's escapes once.
#[cold]
#[inline(never)]
#[allow(
    clippy::set_contains_or_insert,
    reason = "the name is written from the text before the set takes it"
)]
fn emit_bare_once<'s>(
    bare: &[LineKey<'s>],
    valued: &[LineKey<'s>],
    undo: Undo,
    emit: &mut impl FnMut(&str, Option<Raw<'s>>),
) {
    let mut seen: HashSet<Cow<'s, str>, ahash::RandomState> =
        HashSet::with_capacity_and_hasher(bare.len() + valued.len(), ahash::RandomState::new());
    seen.extend(valued.iter().map(|k| k.text(undo)));
    for &key in bare {
        let text = key.text(undo);
        if !seen.contains(&*text) {
            emit(&key.name_of(&text), None);
            seen.insert(text);
        }
    }
}

/// A key, its value or `None` for a bare key, and where the pair ends.
#[derive(Clone, Copy)]
struct LinePair<'s> {
    key: LineKey<'s>,
    value: Option<Raw<'s>>,
    end: usize,
}

/// What ended a scan for the separator or the pair delimiter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Separator,
    Pair,
    End,
}

/// One line's reading under [`KvReading::Line`]. Positions are byte offsets
/// at character boundaries: every one is an ASCII byte or a delimiter's
/// edge.
struct Walk<'s, 'k, D> {
    text: &'s str,
    h: &'s [u8],
    d: &'k D,
    line: &'k Line,
    kv: &'k Kv,
}

impl<'s, D: Scan> Walk<'s, '_, D> {
    /// Every pair of the line in order, or where the line stopped reading.
    fn pairs(&self, each: impl FnMut(&LinePair<'s>)) -> Result<(), (usize, &'static str)> {
        let i = self
            .pairs_to(self.h.len(), each)
            .ok_or((0, "a key=value line that starts with no pair"))?;
        let left = space_end(self.text, i, self.h.len());
        if left < self.h.len() {
            return Err((left, "text after the last key=value pair"));
        }
        Ok(())
    }

    /// The pairs that end by `to`, in order, and where the last one ends, or
    /// `None` when there is none.
    #[inline]
    fn pairs_to(&self, to: usize, mut each: impl FnMut(&LinePair<'s>)) -> Option<usize> {
        let (mut i, mut last) = (0, None);
        while let Some(pair) = &self.pair(i)
            && pair.end <= to
        {
            each(pair);
            last = Some(pair.end);
            // `pair` skips the blanks a delimiter of one space leaves.
            i = match self.d.pair_at(self.h, pair.end) {
                0 => match delimiter_at(self.h, &self.kv.pair, pair.end) {
                    Some(next) => next,
                    None => break,
                },
                n => pair.end + n,
            };
        }
        last
    }

    /// The keys with a value in the pairs that end by `to`, for the rare line
    /// with a bare key.
    #[cold]
    #[inline(never)]
    fn valued_to(&self, to: usize, valued: &mut Vec<LineKey<'s>>) {
        self.pairs_to(to, |pair| {
            if pair.value.is_some() {
                valued.push(pair.key);
            }
        });
    }

    /// A pair at `i`: spaces and tabs, a key, the separator unless the key
    /// stands alone, and a value. A bare key's value is read and dropped.
    #[inline]
    fn pair(&self, i: usize) -> Option<LinePair<'s>> {
        let i = i + run(self.h, i, is_blank);
        self.plain_pair(i).or_else(|| self.other_pair(i))
    }

    /// [`Self::pair`] for a pair [`Self::plain_pair`] leaves, out of line so most pairs save no
    /// registers for it.
    #[inline(never)]
    fn other_pair(&self, i: usize) -> Option<LinePair<'s>> {
        let (key, i) = self.key(i)?;
        let after = self.separator(i);
        if after.is_none() && !self.kv.standalone {
            return None;
        }
        let (value, end) = self.value(after.unwrap_or(i));
        Some(LinePair {
            key,
            value: after.map(|_| value),
            end,
        })
    }

    /// The pair at `i` as most are, read in one pass: a plain key that starts
    /// and ends on a word byte and runs to the separator, nothing blank around
    /// the separator, and a value that is plain with word bytes at its edges
    /// or quoted and closed right before a pair delimiter or the end. `None`
    /// for any other pair, which [`Self::key`] and [`Self::value`] read.
    #[allow(
        clippy::inline_always,
        reason = "one caller a scan, and a call costs a pair 40 instructions"
    )]
    #[inline(always)]
    fn plain_pair(&self, i: usize) -> Option<LinePair<'s>> {
        let (h, class, scan) = (self.h, &self.line.class, self.d);
        let first = *h.get(i)?;
        let lead = class[usize::from(first)];
        if !is_word(first) || lead & (STOP | QUOTE) != 0 {
            return None;
        }
        let (k, stop, seen) = self.next_stop(i + 1, true);
        if stop != Stop::Separator || !is_word(h[k - 1]) {
            return None;
        }
        let at = k + scan.separator_at(h, k);
        // Lenient whitespace skips blanks before it matches a separator, so
        // one that starts on a blank is the slow path's to read.
        let lenient = self.kv.config.whitespace == KvWhitespace::Lenient;
        if lenient && (is_blank(h[k]) || h.get(at).is_some_and(|&b| is_blank(b))) {
            return None;
        }
        let (value, end) = match h.get(at) {
            None => (Raw::plain(&h[at..]), at),
            Some(_) if scan.pair_at(h, at) > 0 => (Raw::plain(&h[at..at]), at),
            Some(&quote) if class[usize::from(quote)] & QUOTE != 0 => {
                let (close, escaped) = quote_end(h, at + 1, quote, Some)?;
                let end = close + 1;
                if end < h.len() && scan.pair_at(h, end) == 0 {
                    return None;
                }
                (
                    Raw {
                        inner: &h[at + 1..close],
                        escaped,
                    },
                    end,
                )
            }
            Some(&byte) if is_word(byte) => {
                let (value, first) = (at + 1, self.kv.pair[0]);
                let short = h.len().min(value + SHORT);
                let near = |word| word::equal(word, first);
                let mut end = value + word::until(&h[value..short], near, |b| b == first);
                if scan.pair_at(h, end) == 0 {
                    end = self.pair_from(end);
                }
                if !is_word(h[end - 1]) {
                    return None;
                }
                (Raw::plain(&h[at..end]), end)
            }
            Some(_) => return None,
        };
        let key = LineKey {
            raw: &self.text[i..k],
            kind: KeyKind::Plain((lead | seen) & NAME != 0),
        };
        Some(LinePair {
            key,
            value: Some(value),
            end,
        })
    }

    /// A key at `i` and where it ends: quoted, else plain to the separator,
    /// else, for a bare key, plain to the pair delimiter. An empty one
    /// fails, quoted or not.
    fn key(&self, i: usize) -> Option<(LineKey<'s>, usize)> {
        let (key, end) = if self.kv.standalone {
            self.quoted_key(i, &[&self.kv.separator, &self.kv.pair])
                .unwrap_or_else(|| self.bare_key(i))
        } else {
            self.quoted_key(i, &[&self.kv.separator])
                .unwrap_or_else(|| self.key_to_separator(i))
        };
        (!key.raw.is_empty()).then_some((key, end))
    }

    /// A key that may stand alone: plain to the first separator when no pair
    /// delimiter sits inside it once trimmed, else plain to the first pair
    /// delimiter. No scan reads past the first pair delimiter but for the
    /// blanks after one that ends in whitespace.
    fn bare_key(&self, i: usize) -> (LineKey<'s>, usize) {
        let h = self.h;
        let lead = space_end(self.text, i, h.len());
        let mut first_pair = None;
        let mut seen = 0;
        let mut k = i;
        let (separator, scanned) = loop {
            let (at, stop, bits) = self.next_stop(k, true);
            seen |= bits;
            match stop {
                // A pair delimiter in the blanks before the key starts.
                Stop::Pair if at < lead => {
                    first_pair.get_or_insert(at);
                    seen |= self.line.class[usize::from(h[at])];
                    k = at + 1;
                }
                Stop::Pair => {
                    let first = *first_pair.get_or_insert(at);
                    match self.past_pair(at) {
                        Some(separator) => break (separator, at),
                        None => return self.key_to(i, first),
                    }
                }
                Stop::Separator | Stop::End => break (at, at),
            }
        };
        let start = lead.min(separator);
        let stop = trim_end_at(self.text, separator, i);
        if start < stop {
            let exact = (start == i && stop == scanned).then_some(seen);
            return (self.plain_key(start, stop, exact), separator);
        }
        let end = first_pair.unwrap_or_else(|| self.pair_from((separator + 1).min(h.len())));
        self.key_to(i, end)
    }

    /// Where the separator a key at or before the pair delimiter at `p` reads
    /// to starts, with `h.len()` for none, or `None` when the trimmed key
    /// would hold that pair delimiter.
    fn past_pair(&self, p: usize) -> Option<usize> {
        let h = self.h;
        let end = p + self.kv.pair.len();
        // A separator that starts inside the pair delimiter ends the key first.
        if let Some(s) = (p + 1..end).find(|&q| self.d.separator_at(h, q) > 0) {
            return Some(s);
        }
        if !self.line.pair_ends_blank {
            return None;
        }
        let mut q = end;
        loop {
            if q >= h.len() || self.d.separator_at(h, q) > 0 {
                return Some(q);
            }
            let c = self.text[q..].chars().next()?;
            if !c.is_whitespace() {
                return None;
            }
            q += c.len_utf8();
        }
    }

    /// A key that can't stand alone: plain to the first separator, past any
    /// pair delimiter, or to the end.
    fn key_to_separator(&self, i: usize) -> (LineKey<'s>, usize) {
        let (separator, _, seen) = self.next_stop(i, false);
        let (start, stop) = trim(self.text, i, separator);
        let exact = (start == i && stop == separator).then_some(seen);
        (self.plain_key(start, stop, exact), separator)
    }

    /// Plain text from `i` to `end`, trimmed, as a key ending at `end`.
    fn key_to(&self, i: usize, end: usize) -> (LineKey<'s>, usize) {
        let (start, stop) = trim(self.text, i, end);
        (self.plain_key(start, stop, None), end)
    }

    /// The plain key `start..end`, given the class bits of exactly its bytes
    /// when a scan has them.
    fn plain_key(&self, start: usize, end: usize, seen: Option<u8>) -> LineKey<'s> {
        let class = &self.line.class;
        let bits = seen.unwrap_or_else(|| {
            self.h[start..end]
                .iter()
                .fold(0, |bits, &b| bits | class[usize::from(b)])
        });
        LineKey {
            raw: &self.text[start..end],
            kind: KeyKind::Plain(bits & NAME != 0),
        }
    }

    /// The first separator, or pair delimiter when `pairs`, at or after `k`,
    /// which it is, and the class bits of the bytes before it.
    #[inline]
    fn next_stop(&self, mut k: usize, pairs: bool) -> (usize, Stop, u8) {
        let (h, class) = (self.h, &self.line.class);
        let mut seen = 0;
        while let Some(&b) = h.get(k) {
            let c = class[usize::from(b)];
            if c & STOP != 0 {
                if self.d.separator_at(h, k) > 0 {
                    return (k, Stop::Separator, seen);
                }
                if pairs && self.d.pair_at(h, k) > 0 {
                    return (k, Stop::Pair, seen);
                }
            }
            seen |= c;
            k += 1;
        }
        (h.len(), Stop::End, seen)
    }

    /// The first pair delimiter at or after `i`, or the end.
    #[inline]
    fn pair_from(&self, i: usize) -> usize {
        let (h, first) = (self.h, self.kv.pair[0]);
        let mut k = i;
        while let Some(n) = memchr::memchr(first, &h[k..]) {
            k += n;
            if self.d.pair_at(h, k) > 0 {
                return k;
            }
            k += 1;
        }
        h.len()
    }

    /// Where the separator, and under [`KvWhitespace::Lenient`] the spaces
    /// and tabs around it, end at `i`.
    fn separator(&self, i: usize) -> Option<usize> {
        let h = self.h;
        let lenient = self.kv.config.whitespace == KvWhitespace::Lenient;
        let blanks = |k| if lenient { k + run(h, k, is_blank) } else { k };
        let i = blanks(i);
        let n = self.d.separator_at(h, i);
        (n > 0).then(|| blanks(i + n))
    }

    /// A value at `i` and where it ends: quoted, else plain to the pair
    /// delimiter, trimmed.
    fn value(&self, i: usize) -> (Raw<'s>, usize) {
        if let Some((close, escaped)) = self.quoted(i, &[&self.kv.pair]) {
            let inner = &self.h[i + 1..close];
            return (Raw { inner, escaped }, close + 1);
        }
        let end = self.pair_from(i);
        let (start, stop) = trim(self.text, i, end);
        (Raw::plain(&self.h[start..stop]), end)
    }

    /// A quoted key at `i` and where its closing quote ends, on the terms of
    /// [`Self::quoted`].
    fn quoted_key(&self, i: usize, terms: &[&[u8]]) -> Option<(LineKey<'s>, usize)> {
        let (close, escaped) = self.quoted(i, terms)?;
        let raw = &self.text[i + 1..close];
        let kind = KeyKind::Quoted(escaped);
        Some((LineKey { raw, kind }, close + 1))
    }

    /// Where the quote that opens at `i` closes, and whether a backslash is
    /// inside. `None` unless that quote is followed by one of `terms` or by
    /// spaces and tabs to the end.
    #[inline]
    fn quoted(&self, i: usize, terms: &[&[u8]]) -> Option<(usize, bool)> {
        let quote = *self
            .h
            .get(i)
            .filter(|&&b| self.line.class[usize::from(b)] & QUOTE != 0)?;
        self.closed(i, quote, terms)
    }

    /// [`Self::quoted`] for the `quote` at `i`, out of line as most keys and
    /// values aren't quoted.
    #[inline(never)]
    fn closed(&self, i: usize, quote: u8, terms: &[&[u8]]) -> Option<(usize, bool)> {
        let h = self.h;
        let (close, escaped) = quote_end(h, i + 1, quote, Some)?;
        let next = close + 1;
        let ends = next + run(h, next, is_blank) == h.len()
            || terms.iter().any(|t| delimiter_at(h, t, next).is_some());
        ends.then_some((close, escaped))
    }
}

/// A space or a tab.
const fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// An ASCII byte [`char::is_whitespace`] holds, `\x0B` included.
const fn is_space(b: u8) -> bool {
    matches!(b, b'\t'..=b'\r' | b' ')
}

/// How far [`Walk::plain_pair`] reads a value a word at a time before memchr
/// finds the rest.
const SHORT: usize = 16;

/// An ASCII byte that isn't whitespace, so no trim drops it.
const fn is_word(b: u8) -> bool {
    b.is_ascii() && !is_space(b)
}

/// `a..b` of `text` without the whitespace [`str::trim`] drops, read by bytes
/// unless an edge is past ASCII.
fn trim(text: &str, a: usize, b: usize) -> (usize, usize) {
    let h = text.as_bytes();
    if a < b && is_word(h[a]) && is_word(h[b - 1]) {
        return (a, b);
    }
    let (mut a, mut b) = (a, b);
    while a < b && is_space(h[a]) {
        a += 1;
    }
    while b > a && is_space(h[b - 1]) {
        b -= 1;
    }
    if a < b && !(h[a].is_ascii() && h[b - 1].is_ascii()) {
        let t = &text[a..b];
        let rest = t.trim_start();
        a += t.len() - rest.len();
        b = a + rest.trim_end().len();
    }
    (a, b)
}

/// Where the whitespace [`str::trim_start`] drops from `text[i..end]` ends.
fn space_end(text: &str, i: usize, end: usize) -> usize {
    let h = text.as_bytes();
    let mut j = i;
    while j < end && is_space(h[j]) {
        j += 1;
    }
    if j < end && !h[j].is_ascii() {
        let t = &text[j..end];
        j += t.len() - t.trim_start().len();
    }
    j
}

/// Where `text[..s]` ends without its trailing whitespace, and `floor` at
/// the least.
fn trim_end_at(text: &str, s: usize, floor: usize) -> usize {
    let h = text.as_bytes();
    let mut j = s;
    while j > floor && is_space(h[j - 1]) {
        j -= 1;
    }
    if j > floor && !h[j - 1].is_ascii() {
        j = floor + text[floor..j].trim_end().len();
    }
    j
}

/// How many bytes from `i` pass `f`.
fn run(h: &[u8], i: usize, f: impl Fn(u8) -> bool) -> usize {
    h[i..].iter().take_while(|&&b| f(b)).count()
}

/// Where a delimiter `term` ends at `i`: a run of spaces when it's a space,
/// `term` as written when it starts with one, else any spaces then `term`.
#[inline]
fn delimiter_at(h: &[u8], term: &[u8], i: usize) -> Option<usize> {
    let spaces = |at| at + run(h, at, |b| b == b' ');
    match term {
        b" " => Some(spaces(i)).filter(|&j| j > i),
        [b' ', ..] => h[i..].starts_with(term).then_some(i + term.len()),
        _ => {
            let j = spaces(i);
            h[j..].starts_with(term).then_some(j + term.len())
        }
    }
}

/// A quoted key with its escapes undone by `undo`, which keeps the text UTF-8.
fn unescape(inner: &str, undo: Undo) -> Cow<'_, str> {
    let mut out = Vec::with_capacity(inner.len());
    undo(inner.as_bytes(), &mut out);
    Cow::Owned(String::from_utf8_lossy_owned(out))
}

/// Where a pair and a key end.
trait Scan {
    /// The pair delimiter's length at `i`, 0 when there's none.
    fn pair_at(&self, h: &[u8], i: usize) -> usize;
    /// The separator's length at `i`, 0 when there's none.
    fn separator_at(&self, h: &[u8], i: usize) -> usize;
    /// Where a key read from `i` ends: a delimiter or the end of `h`.
    fn key_end(&self, h: &[u8], i: usize) -> usize {
        let ends = |&i: &usize| self.pair_at(h, i) > 0 || self.separator_at(h, i) > 0;
        (i..h.len()).find(ends).unwrap_or(h.len())
    }
    /// An unquoted value ends at `i`, an index below `h.len()`.
    fn value_ends(&self, h: &[u8], i: usize) -> bool {
        self.pair_at(h, i) > 0
    }
    /// Where an unquoted value read from `i` ends: a pair delimiter or the end of `h`.
    fn value_end(&self, h: &[u8], i: usize) -> usize {
        let ends = |&i: &usize| self.value_ends(h, i);
        (i..h.len()).find(ends).unwrap_or(h.len())
    }
}

/// Where the first byte of `h` from `i` on that `table` holds is, or the end of `h`.
#[inline]
fn until(table: &[bool; 256], h: &[u8], i: usize) -> usize {
    let found = h[i..].iter().position(|&b| table[usize::from(b)]);
    found.map_or(h.len(), |n| i + n)
}

/// One-byte delimiters, as tables so each byte costs one lookup. No pair
/// delimiter is whitespace.
#[derive(Debug, Clone)]
struct Byte {
    pair: [bool; 256],
    /// `pair`, plus the separator.
    key_end: [bool; 256],
    separator: u8,
}

impl Byte {
    fn new(pair: Option<u8>, separator: u8) -> Self {
        let mut table = [false; 256];
        for b in 0..=u8::MAX {
            table[usize::from(b)] = pair.map_or_else(|| b.is_ascii_whitespace(), |p| b == p);
        }
        let mut key_end = table;
        key_end[usize::from(separator)] = true;
        Self {
            pair: table,
            key_end,
            separator,
        }
    }
}

impl Scan for Byte {
    fn pair_at(&self, h: &[u8], i: usize) -> usize {
        usize::from(h.get(i).is_some_and(|&b| self.pair[usize::from(b)]))
    }

    fn separator_at(&self, h: &[u8], i: usize) -> usize {
        usize::from(h.get(i) == Some(&self.separator))
    }

    fn key_end(&self, h: &[u8], i: usize) -> usize {
        until(&self.key_end, h, i)
    }

    fn value_ends(&self, h: &[u8], i: usize) -> bool {
        self.pair[usize::from(h[i])]
    }

    fn value_end(&self, h: &[u8], i: usize) -> usize {
        until(&self.pair, h, i)
    }
}

/// Delimiters of several bytes, such as `::` or ` | `.
#[derive(Debug, Clone)]
struct Text {
    pair: Option<Box<[u8]>>,
    separator: Box<[u8]>,
    /// Bytes that can start a pair delimiter or the separator, so most bytes
    /// cost one lookup.
    key_first: [bool; 256],
}

impl Text {
    fn new(pair: Option<&[u8]>, separator: &[u8]) -> Self {
        let mut key_first = [false; 256];
        for b in 0..=u8::MAX {
            key_first[usize::from(b)] =
                pair.map_or_else(|| b.is_ascii_whitespace(), |p| b == p[0]) || b == separator[0];
        }
        Self {
            pair: pair.map(Into::into),
            separator: separator.into(),
            key_first,
        }
    }
}

/// The length of `d` when `h` holds it at `i`, else 0.
fn at(d: &[u8], h: &[u8], i: usize) -> usize {
    if h.get(i) == Some(&d[0]) && h[i..].starts_with(d) {
        d.len()
    } else {
        0
    }
}

impl Scan for Text {
    fn pair_at(&self, h: &[u8], i: usize) -> usize {
        self.pair.as_ref().map_or_else(
            || usize::from(h.get(i).is_some_and(u8::is_ascii_whitespace)),
            |p| at(p, h, i),
        )
    }

    fn separator_at(&self, h: &[u8], i: usize) -> usize {
        at(&self.separator, h, i)
    }

    fn key_end(&self, h: &[u8], i: usize) -> usize {
        let ends = |&i: &usize| {
            self.key_first[usize::from(h[i])]
                && (self.pair_at(h, i) > 0 || self.separator_at(h, i) > 0)
        };
        (i..h.len()).find(ends).unwrap_or(h.len())
    }
}

impl Parser for Kv {
    fn name(&self) -> &'static str {
        self.name
    }

    /// The stock settings: named `kv`, built from [`KvConfig::default`].
    fn is_stock(&self) -> bool {
        self.name == "kv" && self.config == KvConfig::default()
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

    /// A value goes in plain when it reads back so, else quoted with `\`
    /// before each backslash and the quote. The line reading undoes only
    /// `\"` of the quotes, so there a quote the value doesn't hold is taken
    /// first, and a value holding every quote but `"` is refused, as is one
    /// that isn't UTF-8. A quoted value replaced takes its quotes with it,
    /// unless text other than a pair delimiter follows the closing quote:
    /// the new value stays quoted, or that text would read as part of it.
    /// A value that starts with a delimiter takes a quote seen an even number
    /// of times before it, and is refused when there's none.
    fn escape_value(
        &self,
        input: &[u8],
        _field: usize,
        at: Range<usize>,
        value: &[u8],
        out: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let span = if self.quoteless() {
            at.clone()
        } else {
            quoted_span(input, &at, |b| self.is_quote(b)).unwrap_or_else(|| at.clone())
        };
        if (span == at || self.stops_at(input, span.end)) && self.plain(value) {
            out.extend_from_slice(value);
            return Some(span);
        }
        // A quote seen an odd number of times before the value may still be
        // open, and closes on this one when the value starts with a
        // delimiter: `"name="="` reads as the key `name=`.
        self.quote_into(
            value,
            |q| {
                memchr::memchr_iter(q, &input[..span.start])
                    .count()
                    .is_multiple_of(2)
            },
            out,
        )?;
        Some(span)
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        if self.trim_cr {
            return self.parse_trimmed(input, out);
        }
        self.parse_record(input, out)
    }
}

/// The value of a key that stands alone.
const TRUE: FieldValue<'static> = FieldValue::borrowed(b"true", Hint::Bool);

/// Appends a value's bytes to a buffer with its escapes undone.
type Undo = fn(&[u8], &mut Vec<u8>);

/// A value's bytes between its quotes, or as they stand, and whether a
/// backslash in them means an escape for an [`Undo`] to read.
#[derive(Clone, Copy)]
struct Raw<'a> {
    inner: &'a [u8],
    escaped: bool,
}

impl<'a> Raw<'a> {
    const fn plain(inner: &'a [u8]) -> Self {
        Self {
            inner,
            escaped: false,
        }
    }

    /// Write the value under `name`, the escapes undone by `undo` in the
    /// sink's own buffer.
    fn write(self, name: &str, out: &mut dyn FieldSink<'a>, undo: impl Fn(&[u8], &mut Vec<u8>)) {
        if self.escaped {
            self.write_undone(name, out, undo);
        } else {
            out.field(name, FieldValue::borrowed(self.inner, Hint::Text));
        }
    }

    /// [`Self::write`] for a sink that must not hold the value's lifetime.
    fn write_copy(self, name: &str, out: &mut dyn FieldSink<'_>, undo: Undo) {
        if self.escaped {
            self.write_undone(name, out, undo);
        } else {
            out.field_copy(name, self.inner, Hint::Text);
        }
    }

    fn write_undone(
        self,
        name: &str,
        out: &mut dyn FieldSink<'_>,
        undo: impl Fn(&[u8], &mut Vec<u8>),
    ) {
        let inner = self.inner;
        out.field_with(name, Hint::Text, inner.len(), &mut |buf| undo(inner, buf));
    }
}

/// `inner` with `\n`, `\\` and `\"` undone.
fn undo_line_escapes(inner: &[u8], buf: &mut Vec<u8>) {
    let map = |b| match b {
        b'n' => Some(b'\n'),
        b'\\' | b'"' => Some(b),
        _ => None,
    };
    undo_by(inner, map, buf);
}

/// `inner` with the [`KvEscapes::Go`] set undone. A run of `\x` bytes is
/// read as UTF-8 once the run ends, so the text stays UTF-8.
fn undo_go_escapes(inner: &[u8], buf: &mut Vec<u8>) {
    let mut rest = inner;
    // Where the run of `\x` bytes being read starts in `buf`.
    let mut run = None;
    while let Some(k) = memchr::memchr(b'\\', rest) {
        let after = &rest[k + 1..];
        let byte = match after {
            [b'x', digits @ ..] => hex::pair(digits),
            _ => None,
        };
        if (k > 0 || byte.is_none())
            && let Some(start) = run.take()
        {
            settle(buf, start);
        }
        buf.extend_from_slice(&rest[..k]);
        if let Some(byte) = byte {
            run = run.or(Some(buf.len()));
            buf.push(byte);
            rest = &after[3..];
            continue;
        }
        let (one, used) = match after.first() {
            Some(b'a') => (Some('\u{7}'), 1),
            Some(b'b') => (Some('\u{8}'), 1),
            Some(b'f') => (Some('\u{c}'), 1),
            Some(b'n') => (Some('\n'), 1),
            Some(b'r') => (Some('\r'), 1),
            Some(b't') => (Some('\t'), 1),
            Some(b'v') => (Some('\u{b}'), 1),
            Some(&c @ (b'\\' | b'"')) => (Some(char::from(c)), 1),
            Some(b'u') => (after.get(1..5).and_then(hex::value).map(code), 5),
            Some(b'U') => (after.get(1..9).and_then(hex::value).map(code), 9),
            _ => (None, 0),
        };
        if let Some(c) = one {
            buf.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            rest = &after[used..];
        } else {
            buf.push(b'\\');
            rest = after;
        }
    }
    if let Some(start) = run {
        settle(buf, start);
    }
    buf.extend_from_slice(rest);
}

/// The character `point` names, U+FFFD when it names none.
fn code(point: u64) -> char {
    u32::try_from(point)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// Reads `buf` from `start`, a run of `\x` bytes, as UTF-8, each broken
/// sequence as U+FFFD.
#[cold]
fn settle(buf: &mut Vec<u8>, start: usize) {
    if std::str::from_utf8(&buf[start..]).is_ok() {
        return;
    }
    let run = buf.split_off(start);
    for chunk in run.utf8_chunks() {
        buf.extend_from_slice(chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            buf.extend_from_slice("\u{fffd}".as_bytes());
        }
    }
}

/// The quoted value whose `quote` opens at `open`, and where its closing
/// quote ends.
fn quoted_value(input: &[u8], open: usize, quote: u8) -> Result<(Raw<'_>, usize), ParseError> {
    let (close, escaped) =
        quote_end(input, open + 1, quote, Some).ok_or(ParseError::Malformed {
            offset: open,
            reason: "a quoted value with no closing quote",
        })?;
    let inner = &input[open + 1..close];
    Ok((Raw { inner, escaped }, close + 1))
}

/// What `p` makes of `line`: its outcome and the fields written, as key text and
/// value bytes.
#[cfg(test)]
fn read_bytes(p: &Kv, line: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
    let mut out = crate::sub::parser::parse::Fields::new();
    let outcome = p.parse(line, &mut out);
    let fields = out.iter().map(|(n, v)| (n.to_owned(), v.bytes.to_vec()));
    (format!("{outcome:?}"), fields.collect())
}

/// A pair ahead of `line` whose key isn't UTF-8 writes nothing and leaves the rest as it
/// was. A pair with a non-ASCII key is written, and so is one whose value isn't UTF-8.
#[cfg(test)]
fn assert_keys_read_beside_broken_utf8(p: &Kv, line: &[u8]) {
    let shown = String::from_utf8_lossy(line);
    let (outcome, fields) = read_bytes(p, line);
    if outcome.starts_with("Err") {
        return;
    }
    let ahead = |pair: &[u8]| read_bytes(p, &[pair, b" ", line].concat());
    assert_eq!(ahead(b"\xff=0"), (outcome, fields.clone()), "{shown}");
    for (pair, key, value) in [
        (&b"\xc3\xa9=0"[..], "\u{e9}", &b"0"[..]),
        (b"k=\xff", "k", b"\xff"),
    ] {
        let (outcome, got) = ahead(pair);
        let mut want = vec![(key.to_owned(), value.to_vec())];
        want.extend(fields.iter().cloned());
        assert_eq!((outcome.as_str(), got), ("Ok(Done)", want), "{shown}");
    }
}

/// The line reading as a memmem search per delimiter, each first match kept
/// for the next query it answers: the walk [`Walk`] is held to.
#[cfg(test)]
mod reference {
    use std::borrow::Cow;
    use std::collections::HashSet;

    use memchr::memmem::Finder;

    use super::{Kv, KvWhitespace, Raw, delimiter_at, key_part, quote_end, run, unescape};

    /// A key, its value or `None` for a bare key, and where the pair ends.
    type Pair<'s> = (Cow<'s, str>, Option<Raw<'s>>, usize);

    /// A first match at or after `.0`, `None` when there's none.
    type Next = Option<(usize, Option<usize>)>;

    /// What a line reads as: each field's name, bytes and whether it's a
    /// bare key's `true`, or the offset and reason it stopped.
    pub(super) type Read = Result<Vec<(String, Vec<u8>, bool)>, (usize, &'static str)>;

    struct Finders {
        pair: Finder<'static>,
        separator: Finder<'static>,
        whitespace: KvWhitespace,
    }

    /// What `kv`, a line reader, makes of `input`.
    pub(super) fn read(kv: &Kv, input: &[u8]) -> Read {
        let finders = Finders {
            pair: Finder::new(&kv.pair).into_owned(),
            separator: Finder::new(&kv.separator).into_owned(),
            whitespace: kv.config.whitespace,
        };
        let text = String::from_utf8_lossy(input);
        let mut fields = Vec::new();
        read_line(kv, &finders, &text, &mut |name, value| {
            let name = key_part(Cow::Borrowed(name)).into_owned();
            fields.push(match value {
                Some(raw) => {
                    let mut bytes = Vec::new();
                    if raw.escaped {
                        kv.line_undo()(raw.inner, &mut bytes);
                    } else {
                        bytes.extend_from_slice(raw.inner);
                    }
                    (name, bytes, false)
                }
                None => (name, b"true".to_vec(), true),
            });
        })
        .map(|()| fields)
        .map_err(|(offset, reason)| (offset.min(input.len()), reason))
    }

    fn read_line<'s>(
        kv: &Kv,
        line: &Finders,
        text: &'s str,
        emit: &mut impl FnMut(&str, Option<Raw<'s>>),
    ) -> Result<(), (usize, &'static str)> {
        let mut bare: Vec<Cow<'s, str>> = Vec::new();
        let mut valued = false;
        pairs(kv, line, text, |key, value| match value {
            Some(value) => {
                valued = true;
                emit(&key, Some(value));
            }
            None => bare.push(key),
        })?;
        let mut written: HashSet<Cow<'s, str>> = HashSet::new();
        if valued && !bare.is_empty() {
            pairs(kv, line, text, |key, value| {
                if value.is_some() {
                    written.insert(key);
                }
            })?;
        }
        for key in bare {
            if written.insert(key.clone()) {
                emit(&key, None);
            }
        }
        Ok(())
    }

    fn pairs<'s>(
        kv: &Kv,
        line: &Finders,
        text: &'s str,
        mut each: impl FnMut(Cow<'s, str>, Option<Raw<'s>>),
    ) -> Result<(), (usize, &'static str)> {
        let mut cursor = Cursor {
            text,
            line,
            kv,
            next_pair: None,
            next_separator: None,
            before_separator: None,
        };
        let (key, value, mut i) = cursor
            .pair(0)
            .ok_or((0, "a key=value line that starts with no pair"))?;
        each(key, value);
        let h = text.as_bytes();
        while let Some(j) = delimiter_at(h, line.pair.needle(), i)
            && let Some((key, value, end)) = cursor.pair(j)
        {
            each(key, value);
            i = end;
        }
        let rest = &text[i..];
        let left = rest.trim_start();
        if left.is_empty() {
            Ok(())
        } else {
            Err((
                i + rest.len() - left.len(),
                "text after the last key=value pair",
            ))
        }
    }

    struct Cursor<'s, 'k> {
        text: &'s str,
        line: &'k Finders,
        kv: &'k Kv,
        next_pair: Next,
        next_separator: Next,
        /// A separator's offset and where the whitespace before it starts.
        before_separator: Option<(usize, usize)>,
    }

    impl<'s> Cursor<'s, '_> {
        fn pair(&mut self, i: usize) -> Option<Pair<'s>> {
            let h = self.text.as_bytes();
            let i = i + run(h, i, |b| b == b' ' || b == b'\t');
            let (key, i) = self.key(i)?;
            let after = self.separator(i);
            if after.is_none() && !self.kv.standalone {
                return None;
            }
            let (value, end) = self.value(after.unwrap_or(i));
            Some((key, after.map(|_| value), end))
        }

        fn key(&mut self, i: usize) -> Option<(Cow<'s, str>, usize)> {
            let line = self.line;
            let separator = line.separator.needle();
            let (key, end) = if self.kv.standalone {
                self.quoted(i, &[separator, line.pair.needle()])
                    .or_else(|| self.key_to_separator(i))
                    .unwrap_or_else(|| {
                        let (text, end) = self.plain_to_pair(i);
                        (Cow::Borrowed(text), end)
                    })
            } else {
                self.quoted(i, &[separator])
                    .unwrap_or_else(|| self.plain_to_separator(i))
            };
            (!key.is_empty()).then_some((key, end))
        }

        fn key_to_separator(&mut self, i: usize) -> Option<(Cow<'s, str>, usize)> {
            let end = self.find_separator(i).unwrap_or(self.text.len());
            let segment = &self.text[i..end];
            let start = i + segment.len() - segment.trim_start().len();
            let blank = match self.before_separator {
                Some((at, blank)) if at == end => blank,
                _ => {
                    let blank = self.text[..end].trim_end().len();
                    self.before_separator = Some((end, blank));
                    blank
                }
            };
            let stop = blank.max(i);
            if start >= stop {
                return None;
            }
            let pair = self.line.pair.needle().len();
            if self.find_pair(start).is_some_and(|at| at + pair <= stop) {
                return None;
            }
            Some((Cow::Borrowed(&self.text[start..stop]), end))
        }

        fn separator(&self, i: usize) -> Option<usize> {
            let h = self.text.as_bytes();
            let separator = self.line.separator.needle();
            let blank = |b: u8| b == b' ' || b == b'\t';
            match self.line.whitespace {
                KvWhitespace::Strict => h[i..].starts_with(separator).then(|| i + separator.len()),
                KvWhitespace::Lenient => {
                    let j = i + run(h, i, blank);
                    h[j..].starts_with(separator).then(|| {
                        let k = j + separator.len();
                        k + run(h, k, blank)
                    })
                }
            }
        }

        fn value(&mut self, i: usize) -> (Raw<'s>, usize) {
            let line = self.line;
            if let Some((inner, escaped, next)) = self.quoted_text(i, &[line.pair.needle()]) {
                return (
                    Raw {
                        inner: inner.as_bytes(),
                        escaped,
                    },
                    next,
                );
            }
            let (text, end) = self.plain_to_pair(i);
            let raw = Raw {
                inner: text.as_bytes(),
                escaped: false,
            };
            (raw, end)
        }

        fn plain_to_pair(&mut self, i: usize) -> (&'s str, usize) {
            let end = self.find_pair(i).unwrap_or(self.text.len());
            (self.text[i..end].trim(), end)
        }

        fn plain_to_separator(&mut self, i: usize) -> (Cow<'s, str>, usize) {
            let end = self.find_separator(i).unwrap_or(self.text.len());
            (Cow::Borrowed(self.text[i..end].trim()), end)
        }

        fn quoted(&self, i: usize, terms: &[&[u8]]) -> Option<(Cow<'s, str>, usize)> {
            let (inner, escaped, next) = self.quoted_text(i, terms)?;
            let key = if escaped {
                unescape(inner, self.kv.line_undo())
            } else {
                Cow::Borrowed(inner)
            };
            Some((key, next))
        }

        fn quoted_text(&self, i: usize, terms: &[&[u8]]) -> Option<(&'s str, bool, usize)> {
            let h = self.text.as_bytes();
            let quote = *h.get(i).filter(|&&b| self.kv.is_quote(b))?;
            let (close, escaped) = quote_end(h, i + 1, quote, Some)?;
            let next = close + 1;
            let ends = next + run(h, next, |b| b == b' ' || b == b'\t') == h.len()
                || terms.iter().any(|t| delimiter_at(h, t, next).is_some());
            if !ends {
                return None;
            }
            Some((&self.text[i + 1..close], escaped, next))
        }

        fn find_pair(&mut self, i: usize) -> Option<usize> {
            next_at(
                &self.line.pair,
                self.text.as_bytes(),
                &mut self.next_pair,
                i,
            )
        }

        fn find_separator(&mut self, i: usize) -> Option<usize> {
            next_at(
                &self.line.separator,
                self.text.as_bytes(),
                &mut self.next_separator,
                i,
            )
        }
    }

    fn next_at(finder: &Finder<'_>, h: &[u8], cache: &mut Next, i: usize) -> Option<usize> {
        if let Some((from, at)) = *cache
            && from <= i
            && at.is_none_or(|at| at >= i)
        {
            return at;
        }
        let at = finder.find(&h[i..]).map(|j| i + j);
        *cache = Some((i, at));
        at
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::btree_map::Entry;

    use serde_json::Value;

    use super::*;
    use crate::sub::parser::parse::Fields;
    use grippo_testkit::windows_text::lab;

    fn pairs(p: &Kv, line: &str) -> Result<(Parsed, Vec<(String, String)>), ParseError> {
        let mut out = Fields::new();
        let parsed = p.parse(line.as_bytes(), &mut out)?;
        Ok((
            parsed,
            out.iter()
                .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
                .collect(),
        ))
    }

    /// A line a Windows PowerShell `Set-Content` wrote, split at `\n`: the
    /// third line of the lab VMs' `ps_setcontent_default.txt`.
    const POWERSHELL_LINE: &[u8] = b"user=svc_backup host=WS01.example.com result=ok\r";

    #[test]
    fn corpus_keys_read_beside_broken_utf8() {
        let kv = Kv::default();
        let lines = grippo_testkit::corpus::for_each_record("logfmt", |r| {
            assert_keys_read_beside_broken_utf8(&kv, r.bytes);
        });
        assert!(lines > 0);
    }

    #[test]
    fn trim_cr_reads_a_split_windows_line_as_its_lf_twin() {
        let lf = &POWERSHELL_LINE[..POWERSHELL_LINE.len() - 1];
        let kv = |pair: Option<&str>, reading: KvReading, trim_cr: bool| {
            Kv::from_config(&KvConfig {
                pair: pair.map(str::to_owned),
                reading,
                trim_cr,
                ..KvConfig::default()
            })
            .unwrap()
        };
        let last = |p: &Kv, line: &[u8]| pairs_of(p, line).pop();
        let field = |key: &str, value: &str| Some((key.to_owned(), value.to_owned()));
        // One-byte and several-byte pair delimiters keep the `\r` until asked.
        for pair in [" ", "  ", " | "] {
            let line = String::from_utf8_lossy(POWERSHELL_LINE).replace(' ', pair);
            let lf_line = line.trim_end_matches('\r');
            let on = kv(Some(pair), KvReading::Pairs, true);
            let off = kv(Some(pair), KvReading::Pairs, false);
            assert_eq!(
                last(&on, line.as_bytes()),
                field("result", "ok"),
                "{pair:?} on"
            );
            assert_eq!(
                last(&off, lf_line.as_bytes()),
                field("result", "ok"),
                "{pair:?} twin"
            );
            assert_eq!(
                last(&off, line.as_bytes()),
                field("result", "ok\r"),
                "{pair:?} off"
            );
        }
        // The whitespace pair and the line reading lose the `\r` already.
        for (pair, reading) in [(None, KvReading::Pairs), (Some(" "), KvReading::Line)] {
            for trim_cr in [false, true] {
                let p = kv(pair, reading, trim_cr);
                let label = format!("{reading:?} trim_cr {trim_cr}");
                assert_eq!(last(&p, POWERSHELL_LINE), field("result", "ok"), "{label}");
                assert_eq!(pairs_of(&p, POWERSHELL_LINE), pairs_of(&p, lf), "{label}");
            }
        }
        // A quoted last value, a bare last key and a line of only `\r`s.
        let quoted = kv(Some(";"), KvReading::Pairs, true);
        assert_eq!(last(&quoted, b"a=1;b=\"x y\"\r"), field("b", "x y"));
        let line = kv(Some(" "), KvReading::Line, true);
        assert_eq!(last(&line, b"a=1 b=\"x y\"\r\r"), field("b", "x y"));
        let bare = Kv::from_config(&KvConfig {
            pair: Some(";".to_owned()),
            standalone: true,
            trim_cr: true,
            ..KvConfig::default()
        })
        .unwrap();
        assert_eq!(last(&bare, b"a=1;flag\r"), field("flag", "true"));
        assert_eq!(
            bare.parse(b"\r\r", &mut Fields::new()).unwrap(),
            Parsed::NoMatch
        );
        // The lab VMs hold the same line.
        for (image, bytes) in lab("ps_setcontent_default.txt") {
            let third = bytes.split(|&b| b == b'\n').nth(2);
            assert_eq!(third, Some(POWERSHELL_LINE), "{image}");
        }
    }

    /// Every field the parser wrote, as name and text.
    fn pairs_of(p: &Kv, line: &[u8]) -> Vec<(String, String)> {
        let mut out = Fields::new();
        let _ = p.parse(line, &mut out);
        out.iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect()
    }

    #[cfg(feature = "record")]
    #[test]
    fn a_dotted_key_is_written_quoted_and_reads_back_whole() {
        let kv = Kv::default();
        for (name, value) in [(r#"["a.b"]"#, "1"), ("c", "2")] {
            let mut out = Fields::new();
            kv.parse(b"a.b=1 c=2", &mut out).unwrap();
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
    fn firewall_and_logfmt_lines() {
        let (_, got) = pairs(
            &Kv::default(),
            r#"date=2026-11-26 devname="FG 100" srcip=10.1.2.3 msg="said \"hi\"" lone empty="" user="ACME\bob" file="C:\\tmp\n" x=1"#,
        )
        .unwrap();
        let want = [
            ("date", "2026-11-26"),
            ("devname", "FG 100"),
            ("srcip", "10.1.2.3"),
            ("msg", "said \"hi\""),
            ("empty", ""),
            ("user", r"ACME\bob"),
            ("file", r"C:\tmp\n"),
            ("x", "1"),
        ];
        assert_eq!(
            got,
            want.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn go_escapes_read_under_the_line_reading_only() {
        let pairs = Kv::from_config(&KvConfig {
            escapes: KvEscapes::Go,
            ..KvConfig::default()
        });
        assert!(matches!(pairs, Err(KvConfigError::EscapesReading)));
        let line = Kv::from_config(&KvConfig {
            reading: KvReading::Line,
            escapes: KvEscapes::Go,
            ..KvConfig::default()
        });
        assert!(line.is_ok());
    }

    #[test]
    fn logfmt_lines() {
        let p = Kv::logfmt();
        assert_eq!(p.name(), "logfmt");
        // A line, then the object it reads as, or the offset it stops at.
        let rows: &[(&[u8], Result<&str, usize>)] = &[
            (
                b"level=info msg=\"hello world\" took=12ms",
                Ok(r#"{"level":"info","msg":"hello world","took":"12ms"}"#),
            ),
            (
                br#"msg="say \"hi\"\n" path="C:\\tmp" re="a\.b""#,
                Ok(r#"{"msg":"say \"hi\"\n","path":"C:\\tmp","re":"a\\.b"}"#),
            ),
            (b"a='x y' b=\"it's\"", Ok(r#"{"a":"x y","b":"it's"}"#)),
            (b"debug level=warn", Ok(r#"{"debug":true,"level":"warn"}"#)),
            (b"debug debug=1", Ok(r#"{"debug":"1"}"#)),
            (b"a=\"\" b=", Ok(r#"{"a":"","b":""}"#)),
            (b"a=1 a=2", Ok(r#"{"a":["1","2"]}"#)),
            (b"  a=1   b=2  ", Ok(r#"{"a":"1","b":"2"}"#)),
            (b"http.status=200", Ok(r#"{"[\"http.status\"]":"200"}"#)),
            (b"msg=\"open", Ok(r#"{"msg":"\"open"}"#)),
            (b"user=\xc3\xa9mile", Ok(r#"{"user":"\u00e9mile"}"#)),
            (b"user=\xff", Ok(r#"{"user":"\ufffd"}"#)),
            (b"", Err(0)),
            (b"   ", Err(0)),
            (b"=x", Ok(r#"{"=x":true}"#)),
            (b"\"\"=x", Err(0)),
            // Lines Go 1.27's slog text handler wrote, quoted by strconv.Quote.
            (
                br#"level=INFO msg="tab\there" path=C:\tmp ctl="bell\a back\b ff\f vt\v cr\r nl\n" nul="a\x00b\x7f""#,
                Ok(
                    r#"{"level":"INFO","msg":"tab\there","path":"C:\\tmp","ctl":"bell\u0007 back\b ff\f vt\u000b cr\r nl\n","nul":"a\u0000b\u007f"}"#,
                ),
            ),
            (
                br#"level=INFO msg=runes bad="x\xffy\xe2\x82z" nonprint="zw\u200bsp\u2028ls" astral="a\U000e0001b" quote="say \"hi\"""#,
                Ok(
                    r#"{"level":"INFO","msg":"runes","bad":"x\ufffdy\ufffdz","nonprint":"zw\u200bsp\u2028ls","astral":"a\udb40\udc01b","quote":"say \"hi\""}"#,
                ),
            ),
            // A code that names no character is U+FFFD, a short escape stays.
            (
                br#"a="\ud800|\U00110000|\u12|\q|\xc3\xa9|\x4" b="\x41\xff\x42" c="\u00E9\U0001F600" "k\x41\u0042"=1"#,
                Ok(
                    r#"{"a":"\ufffd|\ufffd|\\u12|\\q|\u00e9|\\x4","b":"A\ufffdB","c":"\u00e9\ud83d\ude00","kAB":"1"}"#,
                ),
            ),
        ];
        for (line, want) in rows {
            let shown = String::from_utf8_lossy(line);
            match (object(&p, line), want) {
                (Ok(got), Ok(want)) => {
                    let want: BTreeMap<String, Value> = serde_json::from_str(want).unwrap();
                    assert_eq!(got, want, "{shown}");
                }
                (Err(ParseError::Malformed { offset, .. }), Err(want)) => {
                    assert_eq!(offset, *want, "{shown}");
                }
                (got, _) => panic!("{shown}: {got:?}"),
            }
        }
    }

    #[test]
    fn custom_separators() {
        let config = |pair: &str, separator: &str| KvConfig {
            pair: Some(pair.to_owned()),
            separator: separator.to_owned(),
            quote: '\'',
            ..KvConfig::default()
        };
        let want = |rows: &[(&str, &str)]| -> Vec<(String, String)> {
            rows.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        for (pair, separator, line) in [
            ("|", ":", "a:1|b:'x|y'|c:3"),
            (" | ", "::", "a::1 | b::'x | y' | c::3"),
            ("\u{2192}", "=", "a=1\u{2192}b='x\u{2192}y'\u{2192}c=3"),
        ] {
            let p = Kv::from_config(&config(pair, separator)).unwrap();
            let x_y = format!("x{pair}y");
            let (_, got) = pairs(&p, line).unwrap();
            assert_eq!(got, want(&[("a", "1"), ("b", &x_y), ("c", "3")]), "{line}");
        }
        // A key may hold a separator's first byte, and a value a delimiter's.
        let p = Kv::from_config(&config(" | ", "::")).unwrap();
        let (_, got) = pairs(&p, "a:b::1 |c | d::2").unwrap();
        assert_eq!(got, want(&[("a:b", "1 |c"), ("d", "2")]));
        // One delimiter starting another, or an empty one, is refused.
        for (pair, separator) in [("::", ":"), ("=", "=="), ("", "="), ("|", ""), ("'x", "=")] {
            assert!(
                Kv::from_config(&config(pair, separator)).is_err(),
                "{pair:?} {separator:?}"
            );
        }
    }

    #[test]
    fn nothing_to_read_or_broken() {
        assert_eq!(
            pairs(&Kv::default(), "no pairs here").unwrap().0,
            Parsed::NoMatch
        );
        assert!(matches!(
            pairs(&Kv::default(), r#"a="open"#),
            Err(ParseError::Malformed { .. })
        ));
        assert!(
            Kv::from_config(&KvConfig {
                separator: "\"".to_owned(),
                ..KvConfig::default()
            })
            .is_err()
        );
        assert!(!Kv::default().detectable());
    }

    #[test]
    fn a_standalone_key_reads_as_true_when_asked() {
        let flags = Kv::from_config(&KvConfig {
            standalone: true,
            ..KvConfig::default()
        })
        .unwrap();
        let rows = [
            (
                "a=1 trusted b=2",
                vec![("a", "1"), ("trusted", "true"), ("b", "2")],
            ),
            ("ssl", vec![("ssl", "true")]),
            ("a=1  ", vec![("a", "1")]),
        ];
        for (line, want) in rows {
            let (_, got) = pairs(&flags, line).unwrap();
            let want: Vec<(String, String)> = want
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(got, want, "{line}");
        }
        // Off by default: the flag writes nothing.
        let (_, got) = pairs(&Kv::default(), "a=1 trusted").unwrap();
        assert_eq!(got.len(), 1);
        // logfmt writes a bare key once, last, and not at all when the key
        // has a value before or after it.
        let rows = [
            (
                "Jan 15 host a=1 b=2",
                vec![
                    ("a", "1"),
                    ("b", "2"),
                    ("Jan", "true"),
                    ("15", "true"),
                    ("host", "true"),
                ],
            ),
            (
                "a=1 a b c=3 b c",
                vec![("a", "1"), ("c", "3"), ("b", "true")],
            ),
            (
                r#"x "q\"k" y "q\"k"=1 x"#,
                vec![("q\"k", "1"), ("x", "true"), ("y", "true")],
            ),
            (r#"k "k"=2"#, vec![("k", "2")]),
        ];
        for (line, want) in rows {
            let (_, got) = pairs(&Kv::logfmt(), line).unwrap();
            let want: Vec<(String, String)> = want
                .iter()
                .map(|(k, v)| (key_part(Cow::Borrowed(*k)).into_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(got, want, "{line}");
        }
    }

    #[test]
    fn extra_quotes_quote_a_value_in_either_reading() {
        let config = KvConfig {
            extra_quotes: "'".to_owned(),
            ..KvConfig::default()
        };
        let (_, got) = pairs(
            &Kv::from_config(&config).unwrap(),
            r#"a='x "y"' b="p q" c=it's d='it\'s'"#,
        )
        .unwrap();
        let want = [
            ("a", r#"x "y""#),
            ("b", "p q"),
            ("c", "it's"),
            ("d", "it's"),
        ];
        assert_eq!(
            got,
            want.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<Vec<_>>()
        );
        let bad = |extra: &str, reading: KvReading, separator: &str| KvConfig {
            extra_quotes: extra.to_owned(),
            reading,
            separator: separator.to_owned(),
            ..KvConfig::default()
        };
        // Not ASCII, a quote twice, a quote starting a delimiter, whitespace
        // beside the default pair delimiter, and a space between pairs.
        for (extra, reading, separator) in [
            ("\u{e9}", KvReading::Pairs, "="),
            ("\"", KvReading::Pairs, "="),
            ("=", KvReading::Line, "="),
            ("'", KvReading::Pairs, "'="),
            ("\t", KvReading::Pairs, "="),
            ("", KvReading::Line, " "),
            ("", KvReading::Line, " ="),
        ] {
            assert!(
                Kv::from_config(&bad(extra, reading, separator)).is_err(),
                "{extra:?} {reading:?} {separator:?}"
            );
        }
    }

    /// The reading [`KvReading::Line`] gives as a map: each key once, a
    /// repeated one as a list, a bare key as `true`. A failure writes
    /// nothing.
    fn object(p: &Kv, line: &[u8]) -> Result<BTreeMap<String, Value>, ParseError> {
        let mut out = Fields::new();
        let parsed = p.parse(line, &mut out);
        if parsed.is_err() {
            assert!(out.is_empty(), "{out:?}");
        }
        assert_eq!(parsed?, Parsed::Done);
        let mut map: BTreeMap<String, Value> = BTreeMap::new();
        for (name, field) in out.iter() {
            let value = if field.hint == Hint::Bool {
                Value::Bool(true)
            } else {
                Value::String(String::from_utf8(field.bytes.to_vec()).unwrap())
            };
            match map.entry(name.to_owned()) {
                Entry::Vacant(slot) => {
                    slot.insert(value);
                }
                Entry::Occupied(mut slot) => match slot.get_mut() {
                    Value::Array(list) => list.push(value),
                    first => *first = Value::Array(vec![first.take(), value]),
                },
            }
        }
        Ok(map)
    }

    fn line_reader(separator: &str, pair: &str, whitespace: KvWhitespace, standalone: bool) -> Kv {
        Kv::from_config(&KvConfig {
            pair: Some(pair.to_owned()),
            separator: separator.to_owned(),
            extra_quotes: "'".to_owned(),
            standalone,
            reading: KvReading::Line,
            whitespace,
            ..KvConfig::default()
        })
        .unwrap()
    }

    /// The function [`KvReading::Line`] follows, case by case with the
    /// output it gives there: its 23 function cases, its parser cases and
    /// its examples, then edges and broken input. `None` is an error.
    #[test]
    #[allow(clippy::too_many_lines, reason = "one table of 59 cases")]
    fn the_line_reading_gives_the_reference_outputs() {
        use KvWhitespace::{Lenient, Strict};
        let long = "a".repeat(65_535);
        let rows: [(&str, &str, &str, KvWhitespace, bool, Option<&str>); 60] = [
            // The function cases, its defaults where a case gives none.
            (
                r#"at=info method=GET path=/ host=myapp.example.com request_id=8601b555-6a83-4c12-8269-97c8e32cdb22 fwd="204.204.204.204" dyno=web.1 connect=1ms service=18ms status=200 bytes=13 tls_version=tls1.1 protocol=http"#,
                "=",
                " ",
                Lenient,
                true,
                Some(
                    r#"{"at": "info", "method": "GET", "path": "/", "host": "myapp.example.com", "request_id": "8601b555-6a83-4c12-8269-97c8e32cdb22", "fwd": "204.204.204.204", "dyno": "web.1", "connect": "1ms", "service": "18ms", "status": "200", "bytes": "13", "tls_version": "tls1.1", "protocol": "http"}"#,
                ),
            ),
            (
                r#"level=info msg="Stopping all fetchers" tag=stopping_fetchers id=ConsumerFetcherManager-1382721708341 module=kafka.consumer.ConsumerFetcherManager"#,
                "=",
                " ",
                Lenient,
                true,
                Some(
                    r#"{"level": "info", "msg": "Stopping all fetchers", "tag": "stopping_fetchers", "id": "ConsumerFetcherManager-1382721708341", "module": "kafka.consumer.ConsumerFetcherManager"}"#,
                ),
            ),
            (
                r#"SerialNum=100018002000001906146520 GenTime="2019-10-24 14:25:03" SrcIP=10.10.254.2 DstIP=10.10.254.7 Protocol=UDP SrcPort=137 DstPort=137 PolicyID=3 Action=PERMIT Content="Session Backout""#,
                "=",
                " ",
                Lenient,
                true,
                Some(
                    r#"{"SerialNum": "100018002000001906146520", "GenTime": "2019-10-24 14:25:03", "SrcIP": "10.10.254.2", "DstIP": "10.10.254.7", "Protocol": "UDP", "SrcPort": "137", "DstPort": "137", "PolicyID": "3", "Action": "PERMIT", "Content": "Session Backout"}"#,
                ),
            ),
            (
                "foo= bar= tar=data",
                "=",
                " ",
                Strict,
                true,
                Some(r#"{"foo": "", "bar": "", "tar": "data"}"#),
            ),
            (
                r#""zork one" : "zoog\"zink\"zork"        nonk          : nink"#,
                ":",
                " ",
                Lenient,
                true,
                Some(r#"{"zork one": "zoog\"zink\"zork", "nonk": "nink"}"#),
            ),
            (
                r#""zork one":"zoog\"zink\"zork", nonk:nink"#,
                ":",
                ",",
                Lenient,
                true,
                Some(r#"{"zork one": "zoog\"zink\"zork", "nonk": "nink"}"#),
            ),
            (
                r#""zork one" : "zoog\"zink\"zork"  ,      nonk          : nink"#,
                ":",
                ",",
                Lenient,
                true,
                Some(r#"{"zork one": "zoog\"zink\"zork", "nonk": "nink"}"#),
            ),
            (
                r#""zork one" -- "zoog\"zink\"zork"  ||    nonk          -- nink"#,
                "--",
                "||",
                Lenient,
                true,
                Some(r#"{"zork one": "zoog\"zink\"zork", "nonk": "nink"}"#),
            ),
            ("I am not a valid line.", "--", "||", Lenient, false, None),
            (
                "zork: zoog, nonk: nink norgle: noog",
                ":",
                ",",
                Lenient,
                true,
                Some(r#"{"zork": "zoog", "nonk": "nink norgle: noog"}"#),
            ),
            (
                r#"zork: zoog, nonk: "nink" norgle: noog"#,
                ":",
                ",",
                Lenient,
                true,
                Some(r#"{"zork": "zoog", "nonk": "\"nink\" norgle: noog"}"#),
            ),
            (
                "To: tom\ntest: \"tom\" test",
                ":",
                "\n",
                Lenient,
                true,
                Some(r#"{"To": "tom", "test": "\"tom\" test"}"#),
            ),
            (
                "To: tom\ntest: \"tom test\"  ",
                ":",
                "\n",
                Lenient,
                true,
                Some(r#"{"To": "tom", "test": "tom test"}"#),
            ),
            (
                r#"Cc:"tom" Cc:"bob""#,
                ":",
                " ",
                Lenient,
                true,
                Some(r#"{"Cc": ["tom", "bob"]}"#),
            ),
            (
                r#"Cc Cc:"bob""#,
                ":",
                " ",
                Lenient,
                true,
                Some(r#"{"Cc": "bob"}"#),
            ),
            (
                r#"level=info field="escaped tabs \t\t""#,
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"field": "escaped tabs \\t\\t", "level": "info"}"#),
            ),
            (
                r#"level=info field="quote -> \" <-""#,
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"field": "quote -> \" <-", "level": "info"}"#),
            ),
            (
                r#"level=error field="no quote here """#,
                "=",
                " ",
                Lenient,
                true,
                None,
            ),
            (
                "level=info =(key)",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"=(key)": true, "level": "info"}"#),
            ),
            (
                "argh=no =",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"argh": "no", "=": true}"#),
            ),
            (
                "argh=no '=",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"argh": "no", "'": ""}"#),
            ),
            (
                r#"argh="no =""#,
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"argh": "no ="}"#),
            ),
            (
                r#"\="oh boy""#,
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"\\": "oh boy"}"#),
            ),
            // The parser cases.
            (
                r#"key="a\a""#,
                "=",
                " ",
                Strict,
                true,
                Some(r#"{"key": "a\\a"}"#),
            ),
            (
                r#""a\ a"=val"#,
                "=",
                " ",
                Strict,
                true,
                Some(r#"{"a\\ a": "val"}"#),
            ),
            (
                r#"ook=pook @timestamp=2020-12-31T12:43:22.2322232Z key#hash=value "key=with=special=characters"=value key="with special=characters""#,
                "=",
                " ",
                Lenient,
                false,
                Some(
                    r#"{"ook": "pook", "@timestamp": "2020-12-31T12:43:22.2322232Z", "key#hash": "value", "key=with=special=characters": "value", "key": "with special=characters"}"#,
                ),
            ),
            (
                "ook=pook onk=ponk",
                "=",
                " ",
                Lenient,
                false,
                Some(r#"{"ook": "pook", "onk": "ponk"}"#),
            ),
            (
                "ook= onk=ponk",
                "=",
                " ",
                Strict,
                false,
                Some(r#"{"ook": "", "onk": "ponk"}"#),
            ),
            (
                "foo:bar ,   foobar   ",
                ":",
                ",",
                Lenient,
                true,
                Some(r#"{"foo": "bar", "foobar": true}"#),
            ),
            (
                "foo=bar foobar bar=baz barfoo",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"foo": "bar", "foobar": true, "bar": "baz", "barfoo": true}"#),
            ),
            (
                "foo bar foobar baz barfoo",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"foo": true, "bar": true, "foobar": true, "baz": true, "barfoo": true}"#),
            ),
            (
                "foobar",
                ":",
                ",",
                Lenient,
                true,
                Some(r#"{"foobar": true}"#),
            ),
            (
                "foo:bar ,   foobar   ",
                ":",
                ",",
                Strict,
                true,
                Some(r#"{"foo": "bar", "foobar": true}"#),
            ),
            (
                "key1=val1,key2='val2'",
                "=",
                ",",
                Strict,
                false,
                Some(r#"{"key1": "val1", "key2": "val2"}"#),
            ),
            (
                r#"key1=val1,key2='some value with "nested quotes"'"#,
                "=",
                ",",
                Strict,
                false,
                Some(r#"{"key1": "val1", "key2": "some value with \"nested quotes\""}"#),
            ),
            (&long, "=", " ", Lenient, false, None),
            // The examples.
            (
                "zork=zook zonk=nork",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"zork": "zook", "zonk": "nork"}"#),
            ),
            (
                r#"@timestamp="Sun Jan 10 16:47:39 EST 2021" level=info msg="Stopping all fetchers" tag#production=stopping_fetchers id=ConsumerFetcherManager-1382721708341 module=kafka.consumer.ConsumerFetcherManager"#,
                "=",
                " ",
                Lenient,
                true,
                Some(
                    r#"{"@timestamp": "Sun Jan 10 16:47:39 EST 2021", "level": "info", "msg": "Stopping all fetchers", "tag#production": "stopping_fetchers", "id": "ConsumerFetcherManager-1382721708341", "module": "kafka.consumer.ConsumerFetcherManager"}"#,
                ),
            ),
            (
                r#"path:"/cart_link", host:store.app.com, fwd: "102.30.171.16", dyno: web.1, connect:0ms, service:87ms, status:304, bytes:632, protocol:https"#,
                ":",
                ",",
                Lenient,
                true,
                Some(
                    r#"{"path": "/cart_link", "host": "store.app.com", "fwd": "102.30.171.16", "dyno": "web.1", "connect": "0ms", "service": "87ms", "status": "304", "bytes": "632", "protocol": "https"}"#,
                ),
            ),
            (
                "env:prod,service:backend,region:eu-east1,beta",
                ":",
                ",",
                Lenient,
                true,
                Some(
                    r#"{"env": "prod", "service": "backend", "region": "eu-east1", "beta": true}"#,
                ),
            ),
            (
                r#"at=info,method=GET,path="/index",status=200,tags=dev,tags=dummy"#,
                "=",
                ",",
                Lenient,
                true,
                Some(
                    r#"{"at": "info", "method": "GET", "path": "/index", "status": "200", "tags": ["dev", "dummy"]}"#,
                ),
            ),
            (
                "app=my-app ip=1.2.3.4 user= msg=hello-world",
                "=",
                " ",
                Strict,
                true,
                Some(r#"{"app": "my-app", "ip": "1.2.3.4", "user": "", "msg": "hello-world"}"#),
            ),
            // A quoted value holding a space, then edges and broken input.
            (
                "a='x y' b=2",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"a": "x y", "b": "2"}"#),
            ),
            ("", "=", " ", Lenient, true, None),
            ("  \t ", "=", " ", Lenient, true, None),
            ("a=1,", "=", ",", Lenient, true, None),
            ("a=b c", "=", " ", Lenient, false, None),
            (
                "a=1 | b=2",
                "=",
                " | ",
                Lenient,
                true,
                Some(r#"{"a": "1", "b": "2"}"#),
            ),
            (
                r#"a="x | y" | b=2"#,
                "=",
                " | ",
                Lenient,
                true,
                Some(r#"{"a": "x | y", "b": "2"}"#),
            ),
            (
                r#"a="open b=2"#,
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"a": "\"open", "b": "2"}"#),
            ),
            (
                "a=\"x\"\n",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"a": "\"x\""}"#),
            ),
            (
                "a=1 a a=2 b b",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"a": ["1", "2"], "b": true}"#),
            ),
            (
                "foo bar=baz",
                "=",
                " ",
                Lenient,
                false,
                Some(r#"{"foo bar": "baz"}"#),
            ),
            (
                "a = 1 b= 2",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"a": "1", "b": "2"}"#),
            ),
            (
                "a = 1",
                "=",
                " ",
                Strict,
                true,
                Some(r#"{"a": "", "1": true}"#),
            ),
            (
                "a=\u{a0}x\u{2003} b=2\u{3000}",
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"a": "x", "b": "2"}"#),
            ),
            (
                r#"m="\n\\\"\'\x""#,
                "=",
                " ",
                Lenient,
                true,
                Some(r#"{"m": "\n\\\"\\'\\x"}"#),
            ),
            (r#""k=1"=v '' x"#, "=", " ", Lenient, true, None),
            (
                "\"q\"\t=\t'v w'\t",
                "=",
                " ",
                Lenient,
                false,
                Some(r#"{"[\"\\\"q\\\"\"]": "v w"}"#),
            ),
            (
                "k:v\r\nn:\"two\"\r\n",
                ":",
                "\r\n",
                Lenient,
                true,
                Some(r#"{"k": "v", "n": "two"}"#),
            ),
        ];
        for (line, separator, pair, whitespace, standalone, want) in rows {
            let p = line_reader(separator, pair, whitespace, standalone);
            let got = object(&p, line.as_bytes());
            let want: Option<BTreeMap<String, Value>> =
                want.map(|w| serde_json::from_str(w).unwrap());
            assert_eq!(got.ok(), want, "{line:?}");
        }
    }

    /// An empty value before another pair is empty, where the blanks after
    /// its separator are the delimiter between the two.
    #[test]
    fn an_empty_value_before_another_pair_stays_empty() {
        let line = "level=info containerID= datapathPolicyRevision=0 ipv4= ipv6= subsys=endpoint";
        let mut out = Fields::new();
        Kv::logfmt().parse(line.as_bytes(), &mut out).unwrap();
        let got: Vec<(&str, &[u8])> = (0..out.len())
            .map(|i| (out.name_at(i).unwrap(), out.bytes_at(i).unwrap()))
            .collect();
        let want: Vec<(&str, &[u8])> = vec![
            ("level", b"info"),
            ("containerID", b""),
            ("datapathPolicyRevision", b"0"),
            ("ipv4", b""),
            ("ipv6", b""),
            ("subsys", b"endpoint"),
        ];
        assert_eq!(got, want);
        // Under the lenient reading, blanks around the separator belong to it.
        let lenient = line_reader("=", " ", KvWhitespace::Lenient, true);
        assert_eq!(
            object(&lenient, b"a= b=2").ok(),
            serde_json::from_str(r#"{"a": "b=2"}"#).ok()
        );
    }

    #[test]
    fn the_line_reading_reports_where_it_stopped() {
        let p = line_reader("=", " ", KvWhitespace::Lenient, false);
        for (line, offset) in [("x", 0), ("a=1 b", 4), ("a=1   \u{a0}b", 8)] {
            let mut out = Fields::new();
            let got = p.parse(line.as_bytes(), &mut out);
            assert!(
                matches!(got, Err(ParseError::Malformed { offset: o, .. }) if o == offset),
                "{line:?} {got:?}"
            );
        }
    }

    #[test]
    fn the_line_reading_borrows_unless_it_must_copy() {
        let p = line_reader("=", " ", KvWhitespace::Lenient, true);
        let mut out = Fields::new();
        p.parse(br#"a="x y" b="p\"q" c"#, &mut out).unwrap();
        let owned: Vec<bool> = (0..out.len()).map(|i| !out.lent_at(i)).collect();
        assert_eq!(owned, [false, true, false]);
        // Broken UTF-8 reads as replacement characters, every value a copy.
        let got = object(&p, b"a=\xff\xfe b=2 \xc3").unwrap();
        let want: BTreeMap<String, Value> =
            serde_json::from_str("{\"a\": \"\u{fffd}\u{fffd}\", \"b\": \"2\", \"\u{fffd}\": true}")
                .unwrap();
        assert_eq!(got, want);
        let mut out = Fields::new();
        p.parse(b"a=\xff b=2", &mut out).unwrap();
        assert!((0..out.len()).all(|i| !out.lent_at(i)));
    }

    /// 100,000 bare keys before one far separator, 100,000 spaces before a
    /// pair delimiter that starts with one, and 100,000 distinct bare keys,
    /// plain and quoted with an escape: a search per pair or per space to the
    /// far end, or a compare of each bare key with every key before it, would
    /// take minutes here.
    #[test]
    fn the_line_reading_stays_linear_on_bare_keys() {
        use std::fmt::Write as _;

        let n = 100_000;
        let spaces = " ".repeat(n);
        let (mut distinct, mut escaped) = (String::new(), String::new());
        for i in 0..n {
            write!(distinct, "k{i} ").unwrap();
            write!(escaped, r#""k\"{i}" "#).unwrap();
        }
        let want_of = |name: &dyn Fn(usize) -> String| {
            let mut all: serde_json::Map<String, Value> =
                (1..n).map(|i| (name(i), Value::Bool(true))).collect();
            all.insert(name(0), Value::String("v".to_owned()));
            serde_json::to_string(&all).unwrap()
        };
        let distinct_want = want_of(&|i| format!("k{i}"));
        let escaped_want = want_of(&|i| format!(r#"["k\"{i}"]"#));
        let rows = [
            (
                " ",
                format!("{}{spaces}=v", "k ".repeat(n)),
                r#"{"k": "v"}"#,
            ),
            (" | ", format!("{}k=v", "k | ".repeat(n)), r#"{"k": "v"}"#),
            (" | ", format!("k{spaces} | k=v"), r#"{"k": "v"}"#),
            (
                " | ",
                format!("a=1{spaces} | b=2"),
                r#"{"a": "1", "b": "2"}"#,
            ),
            (
                " ",
                format!("k \u{a0}{}x=v", "\t".repeat(n)),
                r#"{"k": true, "x": "v"}"#,
            ),
            (" ", format!("{distinct}{distinct}k0=v"), &*distinct_want),
            (" ", format!(r#"{escaped}"k\"0"=v"#), &*escaped_want),
        ];
        for (pair, line, want) in rows {
            let p = line_reader("=", pair, KvWhitespace::Lenient, true);
            let got = object(&p, line.as_bytes()).unwrap();
            let want: BTreeMap<String, Value> = serde_json::from_str(want).unwrap();
            assert_eq!(got, want, "{pair:?}");
        }
    }

    /// Each `parse_key_value` row of a consumer's config survey, in the file
    /// `GRIPPO_KV_CONFIGS` names, builds a line reader that reads a line
    /// written with its delimiters. Skipped when it's unset: the survey stays
    /// out of this repository.
    #[test]
    fn the_consumer_kv_configs_read() {
        let Some(path) = std::env::var_os("GRIPPO_KV_CONFIGS") else {
            return;
        };
        let text = std::fs::read_to_string(&path).unwrap();
        let mut read = 0;
        for row in text.lines().filter_map(|l| l.split('\t').next()) {
            let Some(mut rest) = row.strip_prefix("parse_key_value ") else {
                continue;
            };
            let mut config = KvConfig {
                pair: Some(" ".to_owned()),
                extra_quotes: "'".to_owned(),
                standalone: true,
                reading: KvReading::Line,
                ..KvConfig::default()
            };
            // Arguments are `name='value'`, and a value may hold a space.
            while let Some((name, after)) = rest.trim_start().split_once("='") {
                let close = after.find("' ").unwrap_or(after.len() - 1);
                let value = after[..close].replace("\\n", "\n").replace("\\t", "\t");
                rest = &after[close + 1..];
                match name {
                    "key_value_delimiter" => config.separator = value,
                    "field_delimiter" => config.pair = Some(value),
                    "accept_standalone_key" => config.standalone = value == "true",
                    "whitespace" if value == "strict" => config.whitespace = KvWhitespace::Strict,
                    "whitespace" => config.whitespace = KvWhitespace::Lenient,
                    other => panic!("{other} in {row}"),
                }
            }
            let p = Kv::from_config(&config).unwrap();
            let (separator, pair) = (&config.separator, config.pair.as_deref().unwrap());
            let line = format!("k1{separator}v1{pair}k2{separator}'x y'{pair}flag");
            let got = object(&p, line.as_bytes()).unwrap();
            let want: BTreeMap<String, Value> =
                serde_json::from_str(r#"{"k1": "v1", "k2": "x y", "flag": true}"#).unwrap();
            assert_eq!(got, want, "{row}");
            read += 1;
        }
        assert!(read > 0, "no parse_key_value row in {path:?}");
    }
}

#[cfg(test)]
mod line_reading {
    use proptest::prelude::*;

    use super::reference::{self, Read};
    use super::{Kv, KvConfig, KvConfigError, KvReading, KvWhitespace};
    use crate::sub::parser::parse::{Fields, Hint, ParseError, Parsed, Parser};
    use grippo_testkit::corpus;

    #[test]
    fn strict_whitespace_reads_under_the_line_reading_only() {
        let strict = |reading| {
            Kv::from_config(&KvConfig {
                reading,
                whitespace: KvWhitespace::Strict,
                ..KvConfig::default()
            })
        };
        assert!(matches!(
            strict(KvReading::Pairs),
            Err(KvConfigError::WhitespaceReading)
        ));
        assert!(strict(KvReading::Line).is_ok());
    }

    /// The delimiters the line reading is held to its reference under, as
    /// separator and pair delimiter: the first four are the ones every line
    /// reads under, the rest a pair delimiter of several bytes, one that
    /// starts or ends with a space, one past ASCII, one holding the
    /// separator, and a separator that starts with a tab.
    const DELIMITERS: [(&str, &str); 10] = [
        ("=", " "),
        (":", ","),
        ("=", "\n"),
        ("--", "||"),
        ("=", " | "),
        ("=", ", "),
        ("=", " ;"),
        ("=>", "\u{a0}"),
        ("=", "a="),
        ("\t=", " "),
    ];

    fn reader(separator: &str, pair: &str, standalone: bool, strict: bool) -> Kv {
        Kv::from_config(&KvConfig {
            pair: Some(pair.to_owned()),
            separator: separator.to_owned(),
            extra_quotes: "'".to_owned(),
            standalone,
            reading: KvReading::Line,
            whitespace: if strict {
                KvWhitespace::Strict
            } else {
                KvWhitespace::Lenient
            },
            ..KvConfig::default()
        })
        .unwrap()
    }

    /// What `p` makes of `line`, in the reference's terms. A failure writes
    /// nothing.
    fn walked(p: &Kv, line: &[u8]) -> Read {
        let mut out = Fields::new();
        match p.parse(line, &mut out) {
            Ok(_) => Ok(out
                .iter()
                .map(|(n, v)| (n.to_owned(), v.bytes.to_vec(), v.hint == Hint::Bool))
                .collect()),
            Err(ParseError::Malformed { offset, reason }) => {
                assert!(out.is_empty(), "{out:?}");
                Err((offset, reason))
            }
            Err(e) => panic!("{e:?}"),
        }
    }

    /// `line` and its variants with broken and multi-byte UTF-8 read as the
    /// reference reads them.
    fn assert_reads_as_the_reference(p: &Kv, line: &[u8]) {
        for line in std::iter::once(line.to_vec()).chain(corpus::utf8_variants(line)) {
            assert_eq!(
                walked(p, &line),
                reference::read(p, &line),
                "{:?}",
                String::from_utf8_lossy(&line)
            );
        }
    }

    #[test]
    fn corpus_lines_read_as_the_reference() {
        let readers = [
            Kv::logfmt(),
            reader("=", " ", true, false),
            reader("=", " ", false, false),
            reader("=", " | ", true, true),
        ];
        let lines = corpus::for_each_record("logfmt", |r| {
            for p in &readers {
                assert_reads_as_the_reference(p, r.bytes);
            }
        });
        assert!(lines > 0);
    }

    /// A separator that starts on a blank, under lenient whitespace, reads
    /// as the reference reads it.
    #[test]
    fn a_separator_starting_on_a_blank_reads_as_the_reference() {
        let p = reader("\t=", " ", true, false);
        for line in ["[\t=a ", "k\t=v", "a=b c\t=d", "k\t= v"] {
            assert_reads_as_the_reference(&p, line.as_bytes());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// Any line reads as the reference reads it: the same fields, or the
        /// same error at the same offset.
        #[test]
        fn a_line_reads_as_the_reference(
            text in r#"[a=: ,"'\\\t\nx\u{a0}.|;>\[\]\r\x0B\u{2003}\u{e9}-]{0,40}"#,
            config in 0_usize..DELIMITERS.len() * 4,
        ) {
            let (separator, pair) = DELIMITERS[config % DELIMITERS.len()];
            let mode = config / DELIMITERS.len();
            let p = reader(separator, pair, mode < 2, mode % 2 == 1);
            assert_reads_as_the_reference(&p, text.as_bytes());
        }
    }

    proptest! {
        /// Any line in any reader either reads, writing one field a key at
        /// least, or fails and writes nothing.
        #[test]
        fn a_line_reads_or_writes_nothing(
            text in r#"[a=: ,"'\\\t\nx\u{a0}]{0,40}"#,
            config in 0_usize..8,
        ) {
            let (separator, pair) = DELIMITERS[config % 4];
            let p = reader(separator, pair, config < 4, config % 2 == 1);
            let mut out = Fields::new();
            match p.parse(text.as_bytes(), &mut out) {
                Ok(parsed) => {
                    prop_assert_eq!(parsed, Parsed::Done);
                    prop_assert!(!out.is_empty());
                }
                Err(_) => prop_assert!(out.is_empty()),
            }
        }

        /// Pairs written plainly, double quoted or single quoted read back
        /// as written, under either whitespace mode.
        #[test]
        fn written_pairs_read_back(
            pairs in prop::collection::btree_map("[a-z]{1,4}", ("[a-z ]{0,5}", 0_u8..3), 1..6),
            strict in any::<bool>(),
        ) {
            let p = Kv::from_config(&KvConfig {
                pair: Some(",".to_owned()),
                extra_quotes: "'".to_owned(),
                reading: KvReading::Line,
                whitespace: if strict { KvWhitespace::Strict } else { KvWhitespace::Lenient },
                ..KvConfig::default()
            })
            .unwrap();
            let written: Vec<String> = pairs
                .iter()
                .map(|(k, (v, quote))| match quote {
                    0 => format!("{k}={v}"),
                    1 => format!("{k}=\"{v}\""),
                    _ => format!("{k}='{v}'"),
                })
                .collect();
            let line = written.join(",");
            let mut out = Fields::new();
            p.parse(line.as_bytes(), &mut out).unwrap();
            let got: Vec<(String, String)> = out
                .iter()
                .map(|(n, v)| (n.to_owned(), String::from_utf8(v.bytes.to_vec()).unwrap()))
                .collect();
            let want: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, (v, quote))| {
                    let v = if *quote == 0 { v.trim() } else { v.as_str() };
                    (k.clone(), v.to_owned())
                })
                .collect();
            prop_assert_eq!(got, want);
        }
    }
}

#[cfg(test)]
mod escape {
    use proptest::prelude::*;

    use super::{Kv, KvConfig, KvReading, KvWhitespace};
    use crate::sub::parser::parse::{Fields, Parser};

    /// Each reader the escaper writes for, `"` and `'` quoting in all: pairs
    /// split on whitespace, one-byte and text delimiters, and the line
    /// reading under either whitespace mode.
    fn readers() -> Vec<Kv> {
        let config = |pair: Option<&str>, separator: &str, reading, whitespace| {
            Kv::from_config(&KvConfig {
                pair: pair.map(str::to_owned),
                separator: separator.to_owned(),
                extra_quotes: "'".to_owned(),
                reading,
                whitespace,
                ..KvConfig::default()
            })
            .unwrap()
        };
        vec![
            config(None, "=", KvReading::Pairs, KvWhitespace::Lenient),
            config(Some("|"), ":", KvReading::Pairs, KvWhitespace::Lenient),
            config(Some(" | "), "::", KvReading::Pairs, KvWhitespace::Lenient),
            config(None, "=", KvReading::Line, KvWhitespace::Lenient),
            config(Some(","), "=", KvReading::Line, KvWhitespace::Strict),
        ]
    }

    /// `value` written over `at` of `record`: the record after, `None` when
    /// refused.
    fn written(p: &Kv, record: &str, at: std::ops::Range<usize>, value: &str) -> Option<String> {
        let mut text = Vec::new();
        let span = p.escape_value(record.as_bytes(), 1, at, value.as_bytes(), &mut text)?;
        let text = String::from_utf8(text).unwrap();
        Some([&record[..span.start], &text, &record[span.end..]].concat())
    }

    #[test]
    fn a_value_goes_in_plain_quoted_or_over_its_quotes() {
        let p = Kv::default();
        let cases: &[(&str, std::ops::Range<usize>, &str, Option<&str>)] = &[
            ("a=1 b=x", 6..7, "plain", Some("a=1 b=plain")),
            ("a=1 b=x", 6..7, "two words", Some(r#"a=1 b="two words""#)),
            ("a=1 b=x", 6..7, r#"q"and\"#, Some(r#"a=1 b="q\"and\\""#)),
            ("a=1 b=x", 6..7, "", Some("a=1 b=")),
            (r#"a=1 b="x y""#, 7..10, "z", Some("a=1 b=z")),
            (r#"a=1 b="x y""#, 7..10, "y z", Some(r#"a=1 b="y z""#)),
            ("a=1 b=\"x'", 7..8, "z", Some("a=1 b=\"z'")),
            // Text after the closing quote keeps the quotes, a delimiter or the end doesn't.
            (r#"a="x",b=2"#, 3..4, "z", Some(r#"a="z",b=2"#)),
            (r#"a="x"b=2"#, 3..4, "z", Some(r#"a="z"b=2"#)),
            (r#"a="x" b=2"#, 3..4, "z", Some("a=z b=2")),
            (r#"a="x""#, 3..4, "z", Some("a=z")),
        ];
        for (record, at, value, want) in cases {
            let got = written(&p, record, at.clone(), value);
            assert_eq!(got.as_deref(), *want, "{record} {value:?}");
        }
        let line = Kv::from_config(&KvConfig {
            reading: KvReading::Line,
            extra_quotes: "'".to_owned(),
            ..KvConfig::default()
        })
        .unwrap();
        let only = Kv::from_config(&KvConfig {
            reading: KvReading::Line,
            quote: '\'',
            ..KvConfig::default()
        })
        .unwrap();
        let cases: &[(&Kv, &str, Option<&str>)] = &[
            (&line, "a b", Some(r#"k="a b""#)),
            (&line, r#"a "b""#, Some(r#"k='a "b"'"#)),
            (&line, r#"a "b' \"#, Some(r#"k="a \"b' \\""#)),
            (&only, "it's here", None),
            (&only, "its here", Some("k='its here'")),
            (&line, " lead", Some(r#"k=" lead""#)),
        ];
        for (p, value, want) in cases {
            let got = written(p, "k=v", 2..3, value);
            assert_eq!(got.as_deref(), *want, "{value:?}");
        }
        let mut out = Vec::new();
        let not_utf8 = line.escape_value(b"k=v", 0, 2..3, b"a \xff", &mut out);
        assert_eq!((not_utf8, out.len()), (None, 0));
    }

    /// A value that starts with a delimiter is quoted with a quote that can't
    /// close one a bare key opened, so `"name` stays the key.
    #[test]
    fn a_value_after_a_key_that_opens_a_quote_reads_back() {
        let fields = |p: &Kv, line: &str| {
            let mut out = Fields::new();
            p.parse(line.as_bytes(), &mut out).unwrap();
            out.iter()
                .map(|(n, v)| (n.to_owned(), v.bytes.to_vec()))
                .collect::<Vec<_>>()
        };
        let logfmt = Kv::logfmt();
        let line = r#"x "name == 'sshd'", y=1"#;
        let at = line.find("= '").unwrap()..line.find("= '").unwrap() + 1;
        let got = written(&logfmt, line, at, "=").unwrap();
        assert_eq!(got, r#"x "name ='=' 'sshd'", y=1"#);
        assert_eq!(fields(&logfmt, &got), fields(&logfmt, line));
        // With `"` the one quote, there's none free, so the write is refused.
        let one = Kv::from_config(&KvConfig {
            pair: Some(" ".to_owned()),
            standalone: true,
            reading: KvReading::Line,
            ..KvConfig::default()
        })
        .unwrap();
        let at = r#"x "name ==y"#.len() - 2;
        assert_eq!(written(&one, r#"x "name ==y"#, at..at + 1, "=y"), None);
        // A value that doesn't open with a delimiter is quoted as before.
        assert_eq!(
            written(&one, r#"x "name =a b"#, 9..10, "a c").as_deref(),
            Some(r#"x "name ="a c" b"#)
        );
    }

    /// A quoted value followed by text that isn't a pair delimiter keeps its
    /// quotes in every delimiter kind, so the text reads as it did.
    #[test]
    fn a_value_before_other_text_keeps_its_quotes_in_every_reader() {
        let readers = readers();
        let cases: &[(usize, &str, Option<&str>)] = &[
            (1, r#"a:"x",b:2"#, Some(r#"a:"z",b:2"#)),
            (1, r#"a:"x"|b:2"#, Some("a:z|b:2")),
            (2, r#"a::"x",b::2"#, Some(r#"a::"z",b::2"#)),
            (2, r#"a::"x" | b::2"#, Some("a::z | b::2")),
            (4, r#"a="x",b=2"#, Some("a=z,b=2")),
        ];
        for &(reader, record, want) in cases {
            let at = record.find('"').unwrap() + 1;
            let got = written(&readers[reader], record, at..at + 1, "z");
            assert_eq!(got.as_deref(), want, "reader {reader}: {record}");
        }
    }

    proptest! {
        /// A value written over another reads back as written in every
        /// reader, the pair before and after it unchanged.
        #[test]
        fn an_escaped_value_reads_back(
            value in r#"[a-z =:|,"'\\\t]{0,10}"#,
            old in prop::sample::select(vec!["x", "\"x y\"", "'x'"]),
            reader in 0_usize..5,
        ) {
            let p = &readers()[reader];
            let (pair, separator) = match reader {
                1 => ("|", ":"),
                2 => (" | ", "::"),
                4 => (",", "="),
                _ => (" ", "="),
            };
            let record = format!("a{separator}1{pair}b{separator}{old}{pair}c{separator}2");
            let start = record.find(old).unwrap() + usize::from(old.len() > 1);
            let end = record.find(old).unwrap() + old.len() - usize::from(old.len() > 1);
            let Some(after) = written(p, &record, start..end, &value) else {
                return Ok(());
            };
            let mut out = Fields::new();
            p.parse(after.as_bytes(), &mut out).unwrap();
            let got: Vec<(&str, &[u8])> = (0..out.len())
                .map(|i| (out.name_at(i).unwrap(), out.bytes_at(i).unwrap()))
                .collect();
            prop_assert_eq!(got, vec![("a", &b"1"[..]), ("b", value.as_bytes()), ("c", b"2")]);
        }
    }
}

#[cfg(test)]
mod writer {
    use std::borrow::Cow;

    use super::{Kv, KvConfig, KvReading, KvWriteError};
    use crate::sub::parser::parse::{Fields, Parser};
    use grippo_testkit::corpus::{files, lines};

    /// The fields `p` reads from `record`, as key text and value bytes, or
    /// `None` when it reads none.
    fn read(p: &Kv, record: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
        let mut out = Fields::new();
        p.parse(record, &mut out).ok()?;
        let fields: Vec<_> = out
            .iter()
            .map(|(name, v)| {
                let key = crate::sub::core::path::keys(name)
                    .next()
                    .map(Cow::into_owned);
                (key.unwrap_or_default(), v.bytes.to_vec())
            })
            .collect();
        (!fields.is_empty()).then_some(fields)
    }

    fn write(p: &Kv, fields: &[(String, Vec<u8>)]) -> Result<Vec<u8>, KvWriteError> {
        let mut out = Vec::new();
        p.write_into(
            fields.iter().map(|(k, v)| (k.as_str(), v.as_slice())),
            &mut out,
        )?;
        Ok(out)
    }

    fn readers() -> Vec<(&'static str, Kv)> {
        let custom = |pair: &str, separator: &str| {
            Kv::from_config(&KvConfig {
                pair: Some(pair.to_owned()),
                separator: separator.to_owned(),
                extra_quotes: "'".to_owned(),
                ..KvConfig::default()
            })
            .unwrap()
        };
        vec![
            ("kv", Kv::default()),
            ("logfmt", Kv::logfmt()),
            ("pipe", custom("|", ":")),
            ("text", custom(" | ", "::")),
            (
                "line,",
                Kv::from_config(&KvConfig {
                    pair: Some(",".to_owned()),
                    reading: KvReading::Line,
                    ..KvConfig::default()
                })
                .unwrap(),
            ),
        ]
    }

    #[test]
    fn a_record_written_reads_back_as_given() {
        let values: [&[u8]; 14] = [
            b"plain",
            b"a=b",
            b"two words",
            b"say \"hi\"",
            b"it's",
            b"both \" and '",
            b"back\\slash",
            b"\\n is two bytes",
            b"line\nbreak",
            b"tab\there",
            b" lead",
            b"trail ",
            b"a|b, c::d | e",
            b"",
        ];
        for (label, p) in readers() {
            for value in values {
                let fields = [
                    ("k".to_owned(), value.to_vec()),
                    ("z".to_owned(), b"1".to_vec()),
                ];
                let text = write(&p, &fields).unwrap_or_else(|e| panic!("{label} {value:?}: {e}"));
                assert_eq!(
                    read(&p, &text).as_deref(),
                    Some(&fields[..]),
                    "{label} {value:?} -> {:?}",
                    String::from_utf8_lossy(&text)
                );
            }
        }
        let fields = [
            ("a".to_owned(), b"1".to_vec()),
            ("b".to_owned(), b"x y".to_vec()),
            ("c".to_owned(), b"".to_vec()),
        ];
        let text = write(&Kv::default(), &fields).unwrap();
        assert_eq!(text, br#"a=1 b="x y" c="""#);
    }

    #[test]
    fn a_key_that_would_not_read_back_is_an_error_and_writes_nothing() {
        let rows: [(&str, &str); 7] = [
            ("kv", ""),
            ("kv", "a=b"),
            ("kv", "a b"),
            ("logfmt", ""),
            ("logfmt", " a"),
            ("pipe", "a|b"),
            ("text", "a | b"),
        ];
        for (label, key) in rows {
            let p = &readers().into_iter().find(|(l, _)| *l == label).unwrap().1;
            let mut out = b"keep".to_vec();
            let err = p
                .write_into([("ok", &b"1"[..]), (key, b"2")], &mut out)
                .unwrap_err();
            assert!(
                matches!(err, KvWriteError::Unreadable { field: 1 }),
                "{label} {key:?}"
            );
            assert_eq!(out, b"keep", "{label} {key:?}");
        }
        // Under the line reading, bytes that aren't UTF-8 and a value no quote
        // fits are refused too.
        let (_, logfmt) = &readers()[1];
        let mut out = Vec::new();
        assert!(
            logfmt
                .write_into([("a", &b"\xff x"[..])], &mut out)
                .is_err()
        );
        assert_eq!(out.len(), 0);
        // The pairs reading takes the same bytes.
        let (_, kv) = &readers()[0];
        let fields = [("a".to_owned(), b"\xff x".to_vec())];
        assert_eq!(
            read(kv, &write(kv, &fields).unwrap()),
            Some(fields.to_vec())
        );
    }

    /// A record the parser fails on names the field it stopped at: the
    /// failure is at the delimiter before an empty key, which belongs to it.
    #[test]
    fn a_record_that_fails_to_parse_names_its_field() {
        let (_, line) = readers().into_iter().find(|(l, _)| *l == "line,").unwrap();
        let rows: [(&[(&str, &[u8])], usize); 3] = [
            (&[("", b"1")], 0),
            (&[("ok", b"1"), ("", b"2")], 1),
            (&[("a", b"1"), ("b", b"2"), ("", b"3")], 2),
        ];
        for (fields, want) in rows {
            let mut out = Vec::new();
            let err = line
                .write_into(fields.iter().copied(), &mut out)
                .unwrap_err();
            assert!(
                matches!(err, KvWriteError::Unreadable { field } if field == want),
                "{fields:?}: {err:?}"
            );
            assert_eq!(out.len(), 0);
        }
    }

    /// The first field that doesn't read back is the one named, whether the
    /// later one fails to parse, to quote or to compare.
    #[test]
    fn the_first_unreadable_field_is_named_when_a_later_value_cannot_quote() {
        let (_, logfmt) = readers().into_iter().find(|(l, _)| *l == "logfmt").unwrap();
        let rows: [(&[(&str, &[u8])], usize); 4] = [
            (&[("", b"1"), ("ok", b"\xff x")], 0),
            (&[("ok", b"1"), ("", b"2"), ("z", b"\xff x")], 1),
            (&[("ok", b"\xff x"), ("", b"1")], 0),
            (&[("ok", b"1"), ("z", b"\xff x")], 1),
        ];
        for (fields, want) in rows {
            let mut out = Vec::new();
            let err = logfmt
                .write_into(fields.iter().copied(), &mut out)
                .unwrap_err();
            assert!(
                matches!(err, KvWriteError::Unreadable { field } if field == want),
                "{fields:?}: {err:?}"
            );
            assert_eq!(out.len(), 0);
        }
    }

    /// Many values that start with a delimiter write in time that grows with
    /// the record: 32 times the fields costs under 256 times as much, where a
    /// rescan of the record for each field costs 1,024.
    #[test]
    fn values_that_start_with_a_delimiter_write_in_linear_time() {
        use grippo_testkit::corpus::{Join, Tally};
        let seeds: [(&str, &[u8]); 6] = [
            ("kv", b"=x"),
            ("logfmt", b"=x"),
            ("pipe", b"|x"),
            ("pipe", b":x"),
            ("text", b" | x"),
            ("text", b"::x"),
        ];
        let mut tally = Tally::default();
        for (label, seed) in seeds {
            let p = readers().into_iter().find(|(l, _)| *l == label).unwrap().1;
            tally.scales(
                &format!("write_into {label} {:?}", String::from_utf8_lossy(seed)),
                seed,
                Join::LINES,
                |input| {
                    let fields = input.split(|&b| b == b'\n').map(|v| ("k", v));
                    p.write_into(fields, &mut Vec::new()).unwrap();
                },
            );
        }
        tally.finish("kv writer cost");
    }

    /// Every real record the corpus tags `kv`, under each reader: read it,
    /// write the fields, read that. The same names and bytes in the same
    /// order, for every record a reader reads.
    #[test]
    fn corpus_records_round_trip() {
        for (label, p) in readers().into_iter().take(2) {
            let (mut records, mut read_n) = (0, 0);
            for (source, file, bytes) in files("kv") {
                for (n, record) in lines(&bytes) {
                    records += 1;
                    let Some(fields) = read(&p, record) else {
                        continue;
                    };
                    read_n += 1;
                    let at = format!("{label} {}/{}:{n}", source.id, file.path);
                    let text = write(&p, &fields).unwrap_or_else(|e| panic!("{at}: {e}"));
                    assert_eq!(read(&p, &text).as_ref(), Some(&fields), "{at}");
                }
            }
            println!(
                "kv writer {label}: {read_n} of {records} corpus records read and round-tripped"
            );
            assert!(read_n > 0, "{label} read no corpus record");
        }
    }
}

#[cfg(test)]
#[cfg(feature = "format-kv-patterns")]
mod patterns {
    use std::borrow::Cow;

    use crate::sub::core::path::key_part;
    use crate::sub::parser::parse::{EditSink, FieldEdits, Fields, ParseError, Parser};
    use crate::sub::strmatch::strmatch::StrMatcher;
    use grippo_testkit::corpus::{file_bytes, lines};

    use super::{Kv, KvConfig, KvConfigError, KvReading, assert_keys_read_beside_broken_utf8};

    fn kv(pair: &str) -> Kv {
        Kv::from_config(&KvConfig {
            pair_pattern: Some(pair.to_owned()),
            ..KvConfig::default()
        })
        .unwrap()
    }

    fn read(p: &Kv, line: &str) -> Result<Vec<(String, String)>, ParseError> {
        let mut out = Fields::new();
        p.parse(line.as_bytes(), &mut out)?;
        Ok(out
            .iter()
            .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect())
    }

    /// The pairs strmatch's own split at `pattern` gives, each cut at its
    /// first `=`, a piece with none dropped and a quoted value unquoted: a
    /// second route to the answer the reader walks to.
    fn split_at(pattern: &str, line: &str) -> Vec<(String, String)> {
        let m = StrMatcher::builder()
            .backtracking(true)
            .build(pattern)
            .unwrap();
        pairs_of_pieces(m.split_str(line))
    }

    /// Each piece cut at its first `=`, a piece with none dropped and a
    /// quoted value unquoted.
    fn pairs_of_pieces<'a>(pieces: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
        pieces
            .filter_map(|piece| piece.split_once('='))
            .map(|(k, v)| {
                let v = v
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(v);
                (key_part(Cow::Borrowed(k)).into_owned(), v.to_owned())
            })
            .collect()
    }

    /// [`split_at`] with each match after an odd run of backslashes passed
    /// over and the search tried again a byte on: the parity rule over the
    /// lookahead regex.
    fn split_escaped(pattern: &str, line: &str) -> Vec<(String, String)> {
        let m = StrMatcher::builder()
            .backtracking(true)
            .build(pattern)
            .unwrap();
        let bytes = line.as_bytes();
        let (mut pieces, mut start, mut at) = (Vec::new(), 0, 0);
        while let Some(hit) = m.try_find_from(bytes, at).unwrap() {
            let run = bytes[..hit.start]
                .iter()
                .rev()
                .take_while(|&&b| b == b'\\')
                .count();
            if run % 2 == 1 {
                at = hit.start + 1;
                continue;
            }
            pieces.push(&line[start..hit.start]);
            start = hit.end;
            at = hit.end;
        }
        pieces.push(&line[start..]);
        pairs_of_pieces(pieces.into_iter())
    }

    /// The pairs of a real mail log line: the text from the key of its first
    /// `=`, past the daemon's own `: ` headings.
    fn pairs_text(line: &str) -> Option<&str> {
        let eq = line.find('=')?;
        let from = line[..eq].rfind(": ").map_or(0, |at| at + 2);
        Some(&line[from..])
    }

    /// A kv parser for `pair` with `next_key` and `escape` set.
    fn ruled(pair: &str, next_key: bool, escape: Option<char>) -> Kv {
        Kv::from_config(&KvConfig {
            pair: Some(pair.to_owned()),
            next_key,
            escape,
            ..KvConfig::default()
        })
        .unwrap()
    }

    #[test]
    fn real_mail_log_keys_read_beside_broken_utf8() {
        let p = kv(" ");
        let file = file_bytes("own-syslog", "file/postfix.log");
        let mut read_lines = 0;
        for (_, line) in lines(&file) {
            assert_keys_read_beside_broken_utf8(&p, line);
            read_lines += 1;
        }
        assert!(read_lines > 20, "{read_lines} lines");
    }

    fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// `, ` and ` ` under `next_key` on real Dovecot and Postfix lines and a
    /// WAF's lines whose user agents hold spaces: each reads as strmatch's
    /// split at the lookahead `, (?=[^,=]+=)` or ` (?=[^ =]+=)` gives.
    #[test]
    fn next_key_reads_real_lines_as_the_lookahead_split_does() {
        let comma = ruled(", ", true, None);
        let mut read_lines = 0;
        for path in ["file/dovecot.log", "file/postfix.log"] {
            let file = file_bytes("own-syslog", path);
            for (_, line) in lines(&file) {
                let line = std::str::from_utf8(line).unwrap();
                let Some(text) = pairs_text(line).filter(|t| t.contains(", ")) else {
                    continue;
                };
                assert_eq!(
                    read(&comma, text).unwrap(),
                    split_at(", (?=[^,=]+=)", text),
                    "{line}"
                );
                assert!(work(&comma, text) < 16 * text.len(), "{line}");
                read_lines += 1;
            }
        }
        assert!(read_lines > 20, "{read_lines} lines");

        let space = ruled(" ", true, None);
        let file = file_bytes(
            "azure-sentinel",
            "Sample Data/Syslog/barracudasamplelogs.txt",
        );
        let mut agents = 0;
        for (_, line) in lines(&file) {
            let line = std::str::from_utf8(line).unwrap();
            let got = read(&space, line).unwrap();
            assert_eq!(got, split_at(" (?=[^ =]+=)", line), "{line}");
            assert!(work(&space, line) < 16 * line.len(), "{line}");
            let agent = got.iter().find(|(k, _)| k == "requestClientApplication");
            if agent.is_some_and(|(_, a)| {
                a.ends_with("Safari/537.36") && a.contains("(KHTML, like Gecko)")
            }) {
                agents += 1;
            }
        }
        assert!(agents > 10, "{agents} whole user agents");
    }

    /// `,` under `escape` `\` on RFC 4514's own example names: an escaped
    /// comma stays in the value, backslash and all, as the lookbehind
    /// `(?<!\\),` reads it. The escape counts by parity: an even run is
    /// escaped backslashes and the comma after them splits, which that
    /// lookbehind gets wrong.
    #[test]
    fn an_escaped_comma_stays_in_its_value() {
        let p = ruled(",", false, Some('\\'));
        let rows: [(&str, &[(&str, &str)]); 7] = [
            (r"k=a\,b=1", &[("k", r"a\,b=1")]),
            (r"k=a\\,b=1", &[("k", r"a\\"), ("b", "1")]),
            (r"k=a\\\,b=1", &[("k", r"a\\\,b=1")]),
            (
                r#"CN=James \"Jim\" Smith\, III,DC=example,DC=net"#,
                &[
                    ("CN", r#"James \"Jim\" Smith\, III"#),
                    ("DC", "example"),
                    ("DC", "net"),
                ],
            ),
            (
                "UID=jsmith,DC=example,DC=net",
                &[("UID", "jsmith"), ("DC", "example"), ("DC", "net")],
            ),
            (
                r"CN=Before\0DAfter,DC=example,DC=net",
                &[("CN", r"Before\0DAfter"), ("DC", "example"), ("DC", "net")],
            ),
            (r"CN=a\\,DC=net", &[("CN", r"a\\"), ("DC", "net")]),
        ];
        for (name, want) in rows {
            assert_eq!(read(&p, name).unwrap(), owned(want), "{name}");
            assert_eq!(read(&p, name).unwrap(), split_escaped(",", name), "{name}");
            if !name.contains(r"\\") {
                assert_eq!(
                    read(&p, name).unwrap(),
                    split_at(r"(?<!\\),", name),
                    "{name}"
                );
            }
        }
        // A literal comma with no escape splits the escaped one too.
        let cut = read(&ruled(",", false, None), rows[3].0).unwrap();
        assert_eq!(
            cut[0],
            ("CN".to_owned(), r#"James \"Jim\" Smith\"#.to_owned())
        );
    }

    /// A quoted value runs to its closing quote whatever the patterns match
    /// inside it, and only an escaped quote or backslash in it is undone.
    #[test]
    fn a_quote_wins_over_a_delimiter_pattern() {
        let rows = [
            (
                ruled(", ", true, None),
                r#"to=<alice@example.com>, relay=local, status="sent, x=1 (delivered)", dsn=2.0.0"#,
                "status",
                "sent, x=1 (delivered)",
            ),
            (
                ruled(",", false, Some('\\')),
                r#"CN="Smith, John",DC=example"#,
                "CN",
                "Smith, John",
            ),
            (
                ruled(",", false, Some('\\')),
                r#"CN="a\"b\, c",DC=example"#,
                "CN",
                r#"a"b\, c"#,
            ),
            (
                Kv::from_config(&KvConfig {
                    pair_pattern: Some(r",\s*".to_owned()),
                    quote: '\'',
                    ..KvConfig::default()
                })
                .unwrap(),
                r"a='it\'s', b=1",
                "a",
                "it's",
            ),
        ];
        for (p, line, key, value) in rows {
            let got = read(&p, line).unwrap();
            let found = got.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
            assert_eq!(found, Some(value), "{line}");
        }
        assert!(matches!(
            read(&ruled(", ", true, None), r#"a="open, b=1"#),
            Err(ParseError::Malformed { .. })
        ));
    }

    /// No delimiter match reaches into a quoted value: `k="a` before a quote
    /// isn't a delimiter, and `\b` reads the line around the quote.
    #[test]
    fn no_delimiter_match_reaches_a_quote() {
        let rows: [(&str, &str, &[(&str, &str)]); 4] = [
            (r#",|k="a"#, r#"k="abc",z=2"#, &[("k", "abc"), ("z", "2")]),
            (r#"x="|,"#, r#"x="v",y=1"#, &[("x", "v"), ("y", "1")]),
            (
                r",\b",
                r#"a=1,b="x",c=2"#,
                &[("a", "1"), ("b", "x"), ("c", "2")],
            ),
            (r"\s+", r#"a=" b " c=1"#, &[("a", " b "), ("c", "1")]),
        ];
        for (pattern, line, want) in rows {
            assert_eq!(
                read(&kv(pattern), line).unwrap(),
                owned(want),
                "{pattern} {line}"
            );
        }
    }

    /// A value ending in an odd escape run, or made of escape bytes alone,
    /// is written quoted, so the delimiter after it still splits, and one
    /// ending in an even run after other text goes in plain: each reads back
    /// as given, written whole or put in place, under `\` and `=` and under
    /// `^` and a separator `=^` that ends in it.
    #[test]
    fn a_trailing_escape_run_writes_so_it_reads_back() {
        let caret = Kv::from_config(&KvConfig {
            pair: Some(",".to_owned()),
            separator: "=^".to_owned(),
            escape: Some('^'),
            ..KvConfig::default()
        })
        .unwrap();
        let rows = [
            (ruled(",", false, Some('\\')), "=", r"x\", false),
            (ruled(",", false, Some('\\')), "=", r"x\\", true),
            (ruled(",", false, Some('\\')), "=", r"x\\\", false),
            (ruled(",", false, Some('\\')), "=", r"\\", false),
            (caret.clone(), "=^", "^^", false),
            (caret.clone(), "=^", "^", false),
            (caret, "=^", "x^^", true),
        ];
        for (p, separator, value, plain) in rows {
            let fields = [("a", value.as_bytes()), ("b", b"1".as_slice())];
            let mut out = Vec::new();
            p.write_into(fields, &mut out).unwrap();
            let record = String::from_utf8(out).unwrap();
            assert_eq!(
                read(&p, &record).unwrap(),
                owned(&[("a", value), ("b", "1")]),
                "{record}"
            );
            let opens = format!("a{separator}\"");
            assert_eq!(record.starts_with(&opens), !plain, "{record}");
            let input = format!("a{separator}1,b{separator}2");
            let input = input.as_bytes();
            let at = 1 + separator.len();
            let mut put = Vec::new();
            let span = p
                .escape_value(input, 0, at..at + 1, value.as_bytes(), &mut put)
                .unwrap();
            let replaced = [&input[..span.start], &put, &input[span.end..]].concat();
            let replaced = String::from_utf8(replaced).unwrap();
            assert_eq!(
                read(&p, &replaced).unwrap(),
                owned(&[("a", value), ("b", "2")]),
                "{replaced}"
            );
        }
    }

    /// A match of no bytes fails the record when it is found, should a
    /// pattern ever get past the build check.
    #[test]
    fn an_empty_match_at_read_fails_the_record() {
        let empty = StrMatcher::new(",?").unwrap();
        let rec = super::Record {
            input: b"xa,b",
            quotes: Vec::new(),
            escape: None,
            budget: std::cell::Cell::new(64),
        };
        assert!(matches!(
            super::Stream::new(&empty).next(&rec, 0, 4),
            Err(ParseError::Malformed { .. })
        ));
    }

    /// `next_key`'s key holds no byte that can start the pair delimiter or
    /// the separator, as `[^,=]+` in `, (?=[^,=]+=)`: a bare comma stays in
    /// the value.
    #[test]
    fn a_next_key_key_holds_no_delimiter_byte() {
        assert_eq!(
            read(&ruled(", ", true, None), "user=a, b,c=1").unwrap(),
            owned(&[("user", "a, b,c=1")])
        );
        assert_eq!(
            read(&ruled(", ", true, None), "user=a, b,c=1").unwrap(),
            split_at(", (?=[^,=]+=)", "user=a, b,c=1")
        );
    }

    /// The bytes charged to the delimiter searches reading `line` with `p`,
    /// and the searches run.
    fn charged(p: &Kv, line: &str) -> (usize, usize, Result<Vec<(String, String)>, ParseError>) {
        super::WORK.with(|w| w.set((0, 0)));
        let got = read(p, line);
        let (work, searches) = super::WORK.with(std::cell::Cell::get);
        (work, searches, got)
    }

    fn work(p: &Kv, line: &str) -> usize {
        charged(p, line).0
    }

    /// A long escape run before a delimiter that can match each of its
    /// bytes, a delimiter whose every match would hold a quote, `next_key`
    /// failing at every pair, and a self-overlapping delimiter: each reading
    /// at 1K, 10K and 100K bytes either finishes within its budget or fails
    /// with `Limit`, and never reads more than one search past it.
    #[test]
    fn each_reading_stays_within_its_search_budget() {
        let escapes = Kv::from_config(&KvConfig {
            pair_pattern: Some(r"[\\,]".to_owned()),
            escape: Some('\\'),
            ..KvConfig::default()
        })
        .unwrap();
        let quotes = kv(r#",[a,]*""#);
        let spaces = ruled(" ", true, None);
        let commas = ruled(",,", true, None);
        let regex = kv(r",\s*");
        let set = kv(",|,,,");
        let anchored = kv("^(?:,,,|,)|;");
        // An anchored set that misses is charged its span and a compare of
        // each literal.
        let prefixes: Vec<String> = (0..10).map(|n| format!("xxxxxxx{n}")).collect();
        let misses = kv(&format!("^(?:{})", prefixes.join("|")));
        let (work, _, _) = charged(&misses, "k=1");
        assert!(work >= 3 + 10 * 8, "{work}");
        for n in [1_000, 10_000, 100_000] {
            let cases = [
                (&escapes, format!("k={},x=1", "\\".repeat(n))),
                (&quotes, format!("k={}\"", ",a".repeat(n / 2))),
                (&spaces, format!("k=a{}b", " ".repeat(n))),
                (&spaces, format!("k={}", "a ".repeat(n / 2))),
                (&commas, format!("k={}b=1", ",".repeat(n))),
                (&regex, format!("k={}", ",".repeat(n))),
                (&set, format!("k={}", ",".repeat(n))),
                (&anchored, format!("k={}", ";".repeat(n))),
            ];
            for (p, line) in cases {
                let bytes = line.len();
                let (work, searches, got) = charged(p, &line);
                assert!(
                    searches > 0 && work >= searches,
                    "{searches} searches, {work} bytes"
                );
                assert!(
                    work <= (super::SEARCH_BUDGET + 1) * bytes,
                    "{work} for {bytes} bytes"
                );
                if work > super::SEARCH_BUDGET * bytes {
                    assert!(matches!(got, Err(ParseError::Limit { .. })), "{got:?}");
                }
            }
        }
    }

    /// A self-overlapping delimiter rejected by `next_key` is tried again
    /// one byte on, as its lookahead regex reads it.
    #[test]
    fn a_rejected_delimiter_is_tried_again_one_byte_on() {
        for (pair, line) in [
            (",,", "k=v,,,b=1"),
            (",,", "k=v,,,,b=1"),
            (", ", "a=1, ,b=2"),
        ] {
            let first = regex_syntax::escape(&pair[..1]);
            let oracle = format!("{}(?=[^{first}=]+=)", regex_syntax::escape(pair));
            assert_eq!(
                read(&ruled(pair, true, None), line).unwrap(),
                split_at(&oracle, line),
                "{pair} {line}"
            );
        }
        assert_eq!(
            read(&ruled(",,", true, None), "k=v,,,b=1").unwrap(),
            owned(&[("k", "v,"), ("b", "1")])
        );
    }

    /// Pieces of a quoted value as written and as read: only `\\` and an escaped quote are undone.
    const QUOTED: [(&str, &str); 12] = [
        ("a", "a"),
        ("k=", "k="),
        (" ", " "),
        (",", ","),
        (", ", ", "),
        (r"\\", r"\"),
        (r#"\""#, "\""),
        (r"\b", r"\b"),
        (r"\n", r"\n"),
        (r"\,", r"\,"),
        (r"\ ", r"\ "),
        (r"\=", r"\="),
    ];

    proptest::proptest! {
        /// Under each delimiter and rule, a line reads as it was built,
        /// whatever its quoted values hold: delimiters, separators, keys,
        /// spaces and escapes.
        #[test]
        fn quoted_text_never_moves_a_delimiter(
            which in 0_usize..6,
            pairs in proptest::collection::vec(
                (
                    "[a-z]{1,4}",
                    proptest::option::of("[a-z0-9]{1,5}"),
                    proptest::collection::vec(proptest::sample::select(&QUOTED[..]), 0..12),
                ),
                1..6,
            ),
        ) {
            let (p, join) = [
                (ruled(", ", true, None), ", "),
                (ruled(",", false, None), ","),
                (ruled(",", false, Some('\\')), ","),
                (ruled(" ", true, None), " "),
                (kv(r"\s+"), " "),
                (kv(r",\s*"), ", "),
            ]
            .into_iter()
            .nth(which)
            .unwrap();
            let mut line = String::new();
            let mut want = Vec::new();
            for (n, (key, plain, quoted)) in pairs.iter().enumerate() {
                if n > 0 {
                    line.push_str(join);
                }
                line.push_str(key);
                line.push('=');
                if let Some(v) = plain {
                    line.push_str(v);
                } else {
                    line.push('"');
                    line.extend(quoted.iter().map(|(written, _)| *written));
                    line.push('"');
                }
                let undone = || quoted.iter().map(|(_, read)| *read).collect();
                want.push((key.clone(), plain.clone().unwrap_or_else(undone)));
            }
            proptest::prop_assert_eq!(read(&p, &line).unwrap(), want, "{}", line);
        }

        /// `next_key` over a literal pair delimiter reads as strmatch's split
        /// at its lookahead, `P(?=[^p=]+=)` with `p` the delimiter's first
        /// byte, on lines whose keys and values hold punctuation.
        #[test]
        fn next_key_reads_as_its_lookahead(
            which in 0_usize..4,
            parts in proptest::collection::vec(
                ("[a-z][a-z,;]{0,3}", "[a-z ,;]{0,6}", proptest::bool::ANY),
                1..7,
            ),
        ) {
            let pair = [", ", ",", "; ", " "][which];
            let first = regex_syntax::escape(&pair[..1]);
            let oracle = format!("{}(?=[^{first}=]+=)", regex_syntax::escape(pair));
            let line = parts
                .iter()
                .map(|(key, value, keyed)| {
                    if *keyed { format!("{key}={value}") } else { value.clone() }
                })
                .collect::<Vec<_>>()
                .join(pair);
            let want: Vec<(String, String)> = split_at(&oracle, &line)
                .into_iter()
                .filter(|(k, _)| !k.is_empty())
                .collect();
            proptest::prop_assert_eq!(
                read(&ruled(pair, true, None), &line).unwrap(),
                want,
                "{:?}",
                line
            );
        }

        /// `next_key` with quoted values and an escape byte, against the
        /// lookahead regex with the parity rule, run on the line with each
        /// quoted value masked and the masks put back after. The pair
        /// delimiters include a self-overlapping one, and escape runs are any
        /// length.
        #[test]
        fn next_key_with_quotes_and_escapes_reads_as_its_regex(
            which in 0_usize..3,
            parts in proptest::collection::vec(
                (
                    "[a-z][a-z,;]{0,3}",
                    r"[a-z ,;\\]{0,6}",
                    proptest::option::of("[a-z ,;=]{0,6}"),
                    proptest::bool::ANY,
                ),
                1..7,
            ),
        ) {
            let pair = [", ", ",,", ","][which];
            let first = regex_syntax::escape(&pair[..1]);
            let oracle = format!("{}(?=[^{first}=]+=)", regex_syntax::escape(pair));
            // A quoted value opens only after a delimiter that counts, and
            // ends at a delimiter the regex reads too: the text before it
            // ends in no escape, and a key follows it.
            let mut parts = parts;
            for n in 0..parts.len() {
                if parts[n].2.is_some() {
                    parts[n].3 = true;
                    parts[n].0 = parts[n].0.replace(',', "");
                    if n > 0 {
                        let before = parts[n - 1].1.trim_end_matches('\\').to_owned();
                        parts[n - 1].1 = before;
                    }
                    if let Some(next) = parts.get_mut(n + 1) {
                        next.3 = true;
                        next.0 = next.0.replace(',', "");
                    }
                }
            }
            let (mut line, mut masked, mut masks) = (String::new(), String::new(), Vec::new());
            for (n, (key, plain, quoted, keyed)) in parts.iter().enumerate() {
                if n > 0 {
                    line.push_str(pair);
                    masked.push_str(pair);
                }
                if !keyed {
                    line.push_str(plain);
                    masked.push_str(plain);
                    continue;
                }
                for text in [&mut line, &mut masked] {
                    text.push_str(key);
                    text.push('=');
                }
                if let Some(q) = quoted {
                    let mask = char::from(b'A' + u8::try_from(n).unwrap()).to_string();
                    let mask = mask.repeat(q.len() + 1);
                    for (text, inner) in [(&mut line, q), (&mut masked, &mask)] {
                        text.push('"');
                        text.push_str(inner);
                        text.push('"');
                    }
                    masks.push((mask, q.clone()));
                } else {
                    line.push_str(plain);
                    masked.push_str(plain);
                }
            }
            let want: Vec<(String, String)> = split_escaped(&oracle, &masked)
                .into_iter()
                .filter(|(k, _)| !k.is_empty())
                .map(|(k, mut v)| {
                    for (mask, q) in &masks {
                        v = v.replace(&format!("\"{mask}\""), &format!("\"{q}\"")).replace(mask, q);
                    }
                    (k, v)
                })
                .collect();
            let p = Kv::from_config(&KvConfig {
                pair: Some(pair.to_owned()),
                next_key: true,
                escape: Some('\\'),
                ..KvConfig::default()
            })
            .unwrap();
            proptest::prop_assert_eq!(read(&p, &line).unwrap(), want, "{:?}", line);
        }

        /// No pair or separator match the reading takes holds a quote byte,
        /// for patterns that could match one.
        #[test]
        fn no_delimiter_match_holds_a_quote(
            which in 0_usize..4,
            line in r#"[a=,;" \\]{0,24}"#,
        ) {
            let pattern = [r#"[,"]"#, r#""?,"#, r",;|=", r"\s*[,;]\s*"][which];
            let p = kv(pattern);
            let super::Delimiters::Pattern(patterns) = &p.delimiters else {
                unreachable!("a pair pattern reads by patterns");
            };
            let input = line.as_bytes();
            let mut search = super::Searches::new(patterns, input);
            let mut at = 0;
            while let Ok(Some(m)) = search.pair(at, input.len()) {
                proptest::prop_assert!(!input[m.start..m.end].contains(&b'"'), "{}", line);
                at = m.end;
            }
            let _ = read(&p, &line);
        }
    }

    /// Lookaround, backreferences and `\K` need the backtracking tier, and
    /// a pattern that can match no bytes could split anywhere: each is
    /// refused when it is built, and patterns are refused under the line
    /// reading.
    #[test]
    fn a_backtracking_zero_width_or_broken_pattern_is_refused() {
        let build = |pair: &str| {
            Kv::from_config(&KvConfig {
                pair_pattern: Some(pair.to_owned()),
                ..KvConfig::default()
            })
        };
        for backtracking in [
            ", (?=[^,=]+=)",
            r"(?<!\\),",
            "(?=,)",
            r"(a)\1",
            r"a\K,",
            r"(?>a),",
        ] {
            let got = build(backtracking);
            assert!(
                matches!(got, Err(KvConfigError::Backtracking { .. })),
                "{backtracking}: {got:?}"
            );
            let message = got.unwrap_err().to_string();
            assert!(
                message.contains("next_key") && message.contains("escape"),
                "{message}"
            );
        }
        for empty in [",?", r"\s*", "a*", r"\b"] {
            assert!(
                matches!(build(empty), Err(KvConfigError::EmptyMatch { .. })),
                "{empty}"
            );
        }
        let separator = Kv::from_config(&KvConfig {
            separator_pattern: Some(":*".to_owned()),
            ..KvConfig::default()
        });
        assert!(matches!(separator, Err(KvConfigError::EmptyMatch { .. })));
        assert!(matches!(build("("), Err(KvConfigError::Pattern { .. })));
        let escape = Kv::from_config(&KvConfig {
            escape: Some('\u{e9}'),
            ..KvConfig::default()
        });
        assert!(matches!(escape, Err(KvConfigError::Separators)));
        for reading in [
            KvConfig {
                separator_pattern: Some(":+".to_owned()),
                ..KvConfig::default()
            },
            KvConfig {
                next_key: true,
                ..KvConfig::default()
            },
        ] {
            let line = Kv::from_config(&KvConfig {
                reading: KvReading::Line,
                ..reading
            });
            assert!(matches!(line, Err(KvConfigError::PatternReading)));
        }
    }

    /// `next_key` reads each pattern's parse before either is built: a pair
    /// delimiter of more than one length, or a pattern regex-syntax can't
    /// parse in either place, is `NextKey` naming that place.
    #[test]
    fn next_key_refuses_a_pattern_it_cannot_read() {
        let build = |pair: Option<&str>, separator: Option<&str>| {
            Kv::from_config(&KvConfig {
                pair_pattern: pair.map(str::to_owned),
                separator_pattern: separator.map(str::to_owned),
                next_key: true,
                ..KvConfig::default()
            })
        };
        for (pair, separator, which) in [
            (Some(r",\s*"), None, "pair_pattern"),
            (Some(", |,"), None, "pair_pattern"),
            (Some("(?=,)x"), None, "pair_pattern"),
            (None, Some("(?<=a)="), "separator_pattern"),
        ] {
            let got = build(pair, separator);
            assert!(
                matches!(got, Err(KvConfigError::NextKey { which: w }) if w == which),
                "{pair:?} {separator:?}: {got:?}"
            );
        }
        for fixed in ["[,;]", ", |; ", ","] {
            assert!(build(Some(fixed), None).is_ok(), "{fixed}");
        }
        assert!(build(None, Some(r"\s*=\s*")).is_ok());
    }

    /// A separator pattern alone, with the default whitespace pairs: a key
    /// runs to its first match, and a token with none before the next pair
    /// writes nothing.
    #[test]
    fn a_separator_pattern_takes_the_key_to_its_first_match() {
        let p = Kv::from_config(&KvConfig {
            separator_pattern: Some(r"\s*[:=]\s*".to_owned()),
            ..KvConfig::default()
        })
        .unwrap();
        let got = read(&p, "user:alice  pid = 42 orphan host=web01").unwrap();
        let keys: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["user", "host"]);
    }

    /// Real Dovecot pairs through an edit sink: brackets stripped, a key
    /// left out and a prefix on the rest.
    #[test]
    fn an_edit_sink_reshapes_the_pairs_a_pattern_reads() {
        let file = file_bytes("own-syslog", "file/dovecot.log");
        let line = lines(&file)
            .map(|(_, l)| std::str::from_utf8(l).unwrap())
            .find(|l| l.contains("Logged in: user=<alice>"))
            .unwrap();
        let text = pairs_text(line).unwrap();
        let mut edits = FieldEdits::new();
        edits.strip_brackets = true;
        edits.prefix = "imap.".into();
        edits.exclude.insert("mpid".into());
        let mut out = Fields::new();
        ruled(", ", true, None)
            .parse(text.as_bytes(), &mut EditSink::new(&edits, &mut out))
            .unwrap();
        let got: Vec<(&str, String)> = out
            .iter()
            .map(|(n, v)| (n, String::from_utf8_lossy(&v.bytes).into_owned()))
            .collect();
        assert_eq!(got[0], ("imap.user", "alice".to_owned()));
        assert!(
            got.iter()
                .all(|(n, _)| n.starts_with("imap.") && *n != "imap.mpid")
        );
        let session = got.iter().find(|(n, _)| *n == "imap.session").unwrap();
        assert!(!session.1.starts_with('<'), "{session:?}");
    }
}

#[cfg(test)]
mod pairs {
    use std::borrow::Cow;

    use super::{Kv, KvConfig, KvReading};
    use crate::sub::core::path::first_key;
    use crate::sub::parser::parse::{Fields, ParseError, Parser};
    use grippo_testkit::corpus::{files, for_each_record, lines};

    type Want = Result<&'static [(&'static str, &'static str)], usize>;

    fn kv(config: &KvConfig) -> Kv {
        Kv::from_config(config).unwrap()
    }

    /// The pairs of `line`, each an owned key and value.
    fn read(kv: &Kv, line: &str) -> Result<Vec<(String, String)>, ParseError> {
        kv.pairs(line)
            .map(|pairs| pairs.map(|(k, v)| (k, v.into_owned())).collect())
    }

    fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    /// The same line through `parse`, as the fields it writes with each key
    /// read back out of its field name.
    fn fields(kv: &Kv, line: &str) -> Result<Vec<(String, String)>, ParseError> {
        let mut out = Fields::new();
        kv.parse(line.as_bytes(), &mut out)?;
        Ok(out
            .iter()
            .map(|(name, v)| {
                (
                    first_key(name).0.into_owned(),
                    String::from_utf8_lossy(&v.bytes).into_owned(),
                )
            })
            .collect())
    }

    /// Each row is a reader's settings, a line, and the pairs it reads or the
    /// offset it fails at.
    #[test]
    fn pairs_are_the_keys_and_values_a_line_reads_as() {
        let line_reading = KvConfig {
            pair: Some(" ".to_owned()),
            reading: KvReading::Line,
            ..KvConfig::default()
        };
        let standalone = KvConfig {
            standalone: true,
            ..KvConfig::default()
        };
        let other = KvConfig {
            pair: Some(" | ".to_owned()),
            separator: "::".to_owned(),
            ..KvConfig::default()
        };
        let rows: Vec<(&str, KvConfig, &str, Want)> = vec![
            (
                "plain pairs",
                KvConfig::default(),
                "a=1 b=2",
                Ok(&[("a", "1"), ("b", "2")]),
            ),
            (
                "a quoted value holds a delimiter, an escape is undone",
                KvConfig::default(),
                r#"msg="say \"hi\" now" n=3"#,
                Ok(&[("msg", r#"say "hi" now"#), ("n", "3")]),
            ),
            (
                "a dotted key is the key as written",
                KvConfig::default(),
                "a.b=1 a=2 [c]=3",
                Ok(&[("a.b", "1"), ("a", "2"), ("[c]", "3")]),
            ),
            (
                "a repeated key repeats",
                KvConfig::default(),
                "a=1 a=2",
                Ok(&[("a", "1"), ("a", "2")]),
            ),
            (
                "a bare key writes nothing",
                KvConfig::default(),
                "flag a=1",
                Ok(&[("a", "1")]),
            ),
            (
                "a bare key is true when standalone",
                standalone,
                "flag a=1",
                Ok(&[("flag", "true"), ("a", "1")]),
            ),
            (
                "delimiters of several bytes",
                other,
                "a::1 | b::x y | c::3",
                Ok(&[("a", "1"), ("b", "x y"), ("c", "3")]),
            ),
            (
                "the line reading trims plain text and quotes a key",
                line_reading.clone(),
                r#""a b"=1 c =  two "#,
                Ok(&[("a b", "1"), ("c", "two")]),
            ),
            ("a line with no pair", KvConfig::default(), "", Ok(&[])),
            (
                "a quote still open",
                KvConfig::default(),
                r#"a=1 b="open"#,
                Err(6),
            ),
            (
                "a line that isn't whole pairs under the line reading",
                line_reading,
                "a=1 junk",
                Err(4),
            ),
        ];
        for (what, config, line, want) in rows {
            let parser = kv(&config);
            match (read(&parser, line), want) {
                (Ok(got), Ok(want)) => assert_eq!(got, owned(want), "{what}: {line:?}"),
                (Err(ParseError::Malformed { offset, .. }), Err(at)) => {
                    assert_eq!(offset, at, "{what}: {line:?}");
                }
                (got, want) => panic!("{what}: {line:?}: {got:?} against {want:?}"),
            }
        }
    }

    /// A value borrows from the line unless unquoting built it.
    #[test]
    fn a_value_borrows_unless_an_escape_built_it() {
        let parser = Kv::default();
        let line = r#"a=plain b="quoted" c="esc\"aped""#;
        let pairs: Vec<_> = parser.pairs(line).unwrap().collect();
        let kinds: Vec<(&str, bool)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), matches!(v, Cow::Borrowed(_))))
            .collect();
        assert_eq!(kinds, [("a", true), ("b", true), ("c", false)]);
    }

    /// Every real logfmt and key=value record reads through `pairs` as it
    /// reads through `parse`, under each reading: the same keys and values in
    /// order, or the same error.
    #[test]
    fn real_records_read_as_parse_reads_them() {
        let readers = [
            Kv::default(),
            Kv::logfmt(),
            kv(&KvConfig {
                standalone: true,
                ..KvConfig::default()
            }),
            kv(&KvConfig {
                pair: Some(" ".to_owned()),
                reading: KvReading::Line,
                ..KvConfig::default()
            }),
        ];
        let (mut compared, mut broken) = (0, 0);
        let mut check = |record: &[u8], at: &str| {
            let Ok(line) = std::str::from_utf8(record) else {
                return;
            };
            for (n, parser) in readers.iter().enumerate() {
                match (read(parser, line), fields(parser, line)) {
                    (Ok(got), Ok(want)) => {
                        assert_eq!(got, want, "reader {n} {at}");
                        compared += 1;
                    }
                    (Err(a), Err(b)) => {
                        assert_eq!(format!("{a:?}"), format!("{b:?}"), "reader {n} {at}");
                        broken += 1;
                    }
                    (a, b) => panic!("reader {n} {at}: {a:?} against {b:?}"),
                }
            }
        };
        for_each_record("logfmt", |r| check(r.bytes, r.file));
        for (source, file, bytes) in files("kv") {
            for (n, record) in lines(&bytes) {
                check(record, &format!("{}/{}:{n}", source.id, file.path));
            }
        }
        assert!(compared > 100, "{compared} records compared");
        assert!(broken > 0, "no real record was broken");
    }

    /// A quote closes a value only before the pair delimiter or the end of
    /// the line, the rule a firewall's `key="value"` log lines are cut by.
    /// Any other quote is text.
    #[test]
    fn a_quote_closes_a_value_only_before_the_pair_delimiter() {
        let parser = kv(&KvConfig {
            pair: Some(" ".to_owned()),
            reading: KvReading::Line,
            ..KvConfig::default()
        });
        let rows: &[(&str, Want)] = &[
            (
                r#"duration="10" sent_bytes="150" rcvd_bytes="1000""#,
                Ok(&[
                    ("duration", "10"),
                    ("sent_bytes", "150"),
                    ("rcvd_bytes", "1000"),
                ]),
            ),
            (
                r#"src_user="bob@Firebox-DB" dst_ip=8.8.8.8 geo_dst="USA""#,
                Ok(&[
                    ("src_user", "bob@Firebox-DB"),
                    ("dst_ip", "8.8.8.8"),
                    ("geo_dst", "USA"),
                ]),
            ),
            (r#"a="" b=2"#, Ok(&[("a", ""), ("b", "2")])),
            (r#"a="x" b="y""#, Ok(&[("a", "x"), ("b", "y")])),
            (r#"a="tail""#, Ok(&[("a", "tail")])),
            (r#"a="x"b c=1"#, Ok(&[("a", r#""x"b"#), ("c", "1")])),
            (r#"a="b "c d""#, Err(5)),
        ];
        for (line, want) in rows {
            match (read(&parser, line), want) {
                (Ok(got), Ok(want)) => assert_eq!(got, owned(want), "{line:?}"),
                (Err(ParseError::Malformed { offset, .. }), Err(at)) => {
                    assert_eq!(offset, *at, "{line:?}");
                }
                (got, want) => panic!("{line:?}: {got:?} against {want:?}"),
            }
        }
    }
}
