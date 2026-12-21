// Project:   grippo
// File:      crates/grippo/tests/scrub_leakgen.rs
// Purpose:   Credential lines built from parts, through every scrub entry point
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Credential lines built from parts: a key from the credential term list,
//! dressed and quoted, a separator, a secret, and a container around them.
//! Each goes through `scrub_text`, `scrub_json` and `scrub_value`, and these
//! hold for every line:
//!
//! 1. The secret never reaches the output under a key docs/scrub.md masks.
//! 2. Valid JSON in is valid JSON out.
//! 3. A second scrub changes nothing and counts no redaction.
//! 4. No input panics.
//!
//! Each leak class found has a minimal row below, ignored until its fix
//! lands, and the generator skips that class until then.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test setup"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

use grippo::scrub::field::SENSITIVE_FIELDS;
use grippo::scrub::{FindKind, Layer, Redaction, Report, ScrubRules, ScrubScratch, Scrubber};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FailurePersistence, TestRunner};
use serde_json::Value;

static SCRUBBER: LazyLock<Scrubber> = LazyLock::new(|| Scrubber::bundled().unwrap());

/// The terms docs/scrub.md calls everyday English words: each keeps its value
/// after an ordinary word.
const PROSE: [&str; 5] = ["pass", "auth", "token", "email", "phone"];

/// How a credential term is written as a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    Asis,
    Lower,
    Upper,
    Capital,
    Camel,
    Prefix,
    Suffix,
    Plural,
    Split,
    SplitBlank,
    Marks,
    Paren,
    Square,
    ZeroWidth,
    Homoglyph,
    FullWidth,
    Combining,
    Joiner,
    Ansi,
    UEscape,
    TabEscape,
    QuoteEscape,
    InnerColon,
    InnerEquals,
    InnerColonBlank,
    Long,
}

const FORMS: [Form; 26] = [
    Form::Asis,
    Form::Lower,
    Form::Upper,
    Form::Capital,
    Form::Camel,
    Form::Prefix,
    Form::Suffix,
    Form::Plural,
    Form::Split,
    Form::SplitBlank,
    Form::Marks,
    Form::Paren,
    Form::Square,
    Form::ZeroWidth,
    Form::Homoglyph,
    Form::FullWidth,
    Form::Combining,
    Form::Joiner,
    Form::Ansi,
    Form::UEscape,
    Form::TabEscape,
    Form::QuoteEscape,
    Form::InnerColon,
    Form::InnerEquals,
    Form::InnerColonBlank,
    Form::Long,
];

const KEY_HEADS: [&str; 6] = ["my_", "db_", "db.", "X-", "app_", "user."];
const KEY_TAILS: [&str; 6] = ["_value", "_v2", "-hash", "Data", "_primary", ".value"];
const SPLITS: [&str; 3] = ["_", "-", ""];
const MARKS: [char; 5] = ['!', '#', '?', '*', '~'];
const ZERO_WIDTH: [char; 4] = ['\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}'];
const JOINERS: [char; 3] = ['\u{2011}', '\u{ff3f}', '\u{2010}'];
const INNER_WORDS: [&str; 4] = ["word", "main", "db", "x1"];
/// Latin letters and the Cyrillic letter drawn the same.
const HOMOGLYPHS: [(char, char); 8] = [
    ('a', '\u{430}'),
    ('c', '\u{441}'),
    ('e', '\u{435}'),
    ('o', '\u{43e}'),
    ('p', '\u{440}'),
    ('x', '\u{445}'),
    ('y', '\u{443}'),
    ('i', '\u{456}'),
];

/// A key as written, and the byte of an ASCII letter written as a `\u` escape.
#[derive(Debug, Clone)]
struct Key {
    written: String,
    uescape: Option<usize>,
}

impl Key {
    #[allow(
        clippy::unnecessary_wraps,
        reason = "build_key gives every form as an Option"
    )]
    const fn plain(written: String) -> Option<Self> {
        Some(Self {
            written,
            uescape: None,
        })
    }

    /// The key as text writes it, a `\u` escape spelled out.
    fn text(&self) -> String {
        self.uescape.map_or_else(
            || self.written.clone(),
            |i| {
                format!(
                    "{}\\u{:04x}{}",
                    &self.written[..i],
                    self.written.as_bytes()[i],
                    &self.written[i + 1..]
                )
            },
        )
    }

    /// The key as a JSON string literal between `pre` and `post`.
    fn json(&self, pre: &str, post: &str) -> String {
        self.uescape.map_or_else(
            || serde_json::to_string(&format!("{pre}{}{post}", self.written)).unwrap(),
            |i| {
                let head = serde_json::to_string(&format!("{pre}{}", &self.written[..i])).unwrap();
                let tail =
                    serde_json::to_string(&format!("{}{post}", &self.written[i + 1..])).unwrap();
                format!(
                    "{}\\u{:04x}{}",
                    &head[..head.len() - 1],
                    self.written.as_bytes()[i],
                    &tail[1..]
                )
            },
        )
    }
}

/// Insert `piece` at char `at` of `term`.
fn insert_at(term: &str, at: usize, piece: &str) -> String {
    let byte = term.char_indices().nth(at).map_or(term.len(), |(i, _)| i);
    format!("{}{piece}{}", &term[..byte], &term[byte..])
}

/// `term` written in `form`, or `None` where the form doesn't apply to it.
fn build_key(term: &str, form: Form, pick: u16) -> Option<Key> {
    let p = usize::from(pick);
    let len = term.len();
    let alpha = term.bytes().all(|b| b.is_ascii_alphabetic());
    let interior = 1 + p % len.saturating_sub(1).max(1);
    match form {
        Form::Asis => Key::plain(term.to_owned()),
        Form::Lower => Key::plain(term.to_ascii_lowercase()),
        Form::Upper => Key::plain(term.to_ascii_uppercase()),
        Form::Capital => {
            let mut s = term.to_owned();
            s[..1].make_ascii_uppercase();
            Key::plain(s)
        }
        Form::Camel => {
            if !term.contains(['_', '-']) {
                return None;
            }
            let mut out = String::new();
            for (i, word) in term.split(['_', '-']).enumerate() {
                let mut w = word.to_ascii_lowercase();
                if i > 0 && !w.is_empty() {
                    w[..1].make_ascii_uppercase();
                }
                out.push_str(&w);
            }
            Key::plain(out)
        }
        Form::Prefix => Key::plain(format!("{}{term}", KEY_HEADS[p % KEY_HEADS.len()])),
        Form::Suffix => Key::plain(format!("{term}{}", KEY_TAILS[p % KEY_TAILS.len()])),
        Form::Plural => (alpha && len >= 6 && !term.ends_with(['s', 'S']))
            .then(|| Key::plain(format!("{term}s")))
            .flatten(),
        Form::Split | Form::SplitBlank => {
            if !alpha || len < 6 {
                return None;
            }
            let at = 2 + p % (len - 3);
            let lower = term.to_ascii_lowercase();
            let split = if form == Form::SplitBlank {
                " "
            } else {
                SPLITS[(p / 7) % SPLITS.len()]
            };
            if split.is_empty() {
                let mut s = lower;
                s[at..=at].make_ascii_uppercase();
                Key::plain(s)
            } else {
                Key::plain(format!("{}{split}{}", &lower[..at], &lower[at..]))
            }
        }
        Form::Marks => {
            let marks: String = (0..=p % 4)
                .map(|i| MARKS[(p / 4 + i) % MARKS.len()])
                .collect();
            Key::plain(format!("{term}{marks}"))
        }
        Form::Paren => Key::plain(format!("({term})")),
        Form::Square => Key::plain(format!("[{term}]")),
        Form::ZeroWidth => {
            let zw = ZERO_WIDTH[(p / 7) % ZERO_WIDTH.len()];
            Key::plain(insert_at(term, interior, &zw.to_string()))
        }
        Form::Homoglyph => {
            let spots: Vec<(usize, char)> = term
                .char_indices()
                .filter_map(|(i, c)| {
                    HOMOGLYPHS
                        .iter()
                        .find(|(latin, _)| *latin == c)
                        .map(|&(_, g)| (i, g))
                })
                .collect();
            let &(at, glyph) = spots.get(p % spots.len().max(1))?;
            let mut s = term.to_owned();
            s.replace_range(at..=at, &glyph.to_string());
            Key::plain(s)
        }
        Form::FullWidth => Key::plain(
            term.chars()
                .map(|c| match u32::from(c) {
                    0x21..=0x7e => char::from_u32(u32::from(c) + 0xfee0).unwrap(),
                    _ => c,
                })
                .collect(),
        ),
        Form::Combining => {
            let letters: Vec<usize> = term
                .char_indices()
                .filter(|(_, c)| c.is_ascii_alphabetic())
                .map(|(i, _)| i + 1)
                .collect();
            let &at = letters.get(p % letters.len().max(1))?;
            Key::plain(format!("{}\u{301}{}", &term[..at], &term[at..]))
        }
        Form::Joiner => {
            if !term.contains(['_', '-']) {
                return None;
            }
            let joiner = JOINERS[p % JOINERS.len()].to_string();
            Key::plain(term.replace(['_', '-'], &joiner))
        }
        Form::Ansi => Key::plain(insert_at(term, interior, "\x1b[1m")),
        Form::UEscape => {
            let letters: Vec<usize> = term
                .char_indices()
                .filter(|(_, c)| c.is_ascii_alphabetic())
                .map(|(i, _)| i)
                .collect();
            let &at = letters.get(p % letters.len().max(1))?;
            Some(Key {
                written: term.to_owned(),
                uescape: Some(at),
            })
        }
        Form::TabEscape => (len >= 2)
            .then(|| Key::plain(insert_at(term, interior, "\t")))
            .flatten(),
        Form::QuoteEscape => (len >= 2)
            .then(|| Key::plain(insert_at(term, interior, "\"")))
            .flatten(),
        Form::InnerColon => Key::plain(format!("{term}:{}", INNER_WORDS[p % INNER_WORDS.len()])),
        Form::InnerEquals => Key::plain(format!("{term}={}", INNER_WORDS[p % INNER_WORDS.len()])),
        Form::InnerColonBlank => {
            Key::plain(format!("{term}: {}", INNER_WORDS[p % INNER_WORDS.len()]))
        }
        Form::Long => Key::plain(format!("{}_{term}", "x".repeat(240 + p % 200))),
    }
}

/// Forms only a quoted key can hold.
const fn needs_quotes(form: Form) -> bool {
    matches!(
        form,
        Form::SplitBlank | Form::InnerColon | Form::InnerEquals | Form::InnerColonBlank
    )
}

/// Forms that join the term to another word, which docs/scrub.md says masks a
/// prose term anywhere.
const fn joined(form: Form) -> bool {
    matches!(
        form,
        Form::Camel | Form::Prefix | Form::Suffix | Form::Split | Form::Joiner | Form::Long
    )
}

/// How a text key is quoted. A `\"` quote comes from holding the line in a
/// JSON string: docs/scrub.md reads it only there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KeyQuote {
    Bare,
    Double,
    Single,
    Curly,
}

const KEY_QUOTES: [KeyQuote; 4] = [
    KeyQuote::Bare,
    KeyQuote::Double,
    KeyQuote::Single,
    KeyQuote::Curly,
];

impl KeyQuote {
    fn wrap(self, key: &str) -> String {
        match self {
            Self::Bare => key.to_owned(),
            Self::Double => format!("\"{key}\""),
            Self::Single => format!("'{key}'"),
            Self::Curly => format!("\u{201c}{key}\u{201d}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sep {
    Eq,
    Colon,
    ColonBlank,
    BlankEq,
    BlankColon,
    Arrow,
    BlankArrow,
    ColonEq,
    NbspEq,
    ColonNbsp,
    WideColon,
    WideEq,
    Pct3D,
}

const SEPS: [Sep; 13] = [
    Sep::Eq,
    Sep::Colon,
    Sep::ColonBlank,
    Sep::BlankEq,
    Sep::BlankColon,
    Sep::Arrow,
    Sep::BlankArrow,
    Sep::ColonEq,
    Sep::NbspEq,
    Sep::ColonNbsp,
    Sep::WideColon,
    Sep::WideEq,
    Sep::Pct3D,
];

impl Sep {
    const fn text(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Colon => ":",
            Self::ColonBlank => ": ",
            Self::BlankEq => " = ",
            Self::BlankColon => " : ",
            Self::Arrow => "=>",
            Self::BlankArrow => " => ",
            Self::ColonEq => ":=",
            Self::NbspEq => "\u{a0}=\u{a0}",
            Self::ColonNbsp => ":\u{a0}",
            Self::WideColon => "\u{ff1a}",
            Self::WideEq => "\u{ff1d}",
            Self::Pct3D => "%3D",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ValueQuote {
    Bare,
    Double,
    Single,
    Curly,
    Guillemet,
    Open,
    /// A JSON string, set for a container that writes the pair as a member.
    Json,
}

const VALUE_QUOTES: [ValueQuote; 6] = [
    ValueQuote::Bare,
    ValueQuote::Double,
    ValueQuote::Single,
    ValueQuote::Curly,
    ValueQuote::Guillemet,
    ValueQuote::Open,
];

/// What may sit between two chunks of a secret, by its quoting.
const BARE_JOINS: &[&str] = &["-", "_", ".", "+", "/", ",", ";", "!", "~", "*"];
const DOUBLE_JOINS: &[&str] = &[" ", ",", ";", "&", "=", ":", "'", "\\\"", "\\\\", "|"];
const SINGLE_JOINS: &[&str] = &[" ", ",", ";", "&", "=", ":", "\"", "\\\\", "|"];
const CURLY_JOINS: &[&str] = &[" ", ",", ";", "&", "=", ":", "\"", "'", "\\"];
const OPEN_JOINS: &[&str] = &[" ", ",", ";", "-"];
const JSON_JOINS: &[&str] = &[
    " ", ",", ";", "&", "=", ":", "\"", "\\", "'", "\t", "{", "]",
];

impl ValueQuote {
    const fn joins(self) -> &'static [&'static str] {
        match self {
            Self::Bare => BARE_JOINS,
            Self::Double => DOUBLE_JOINS,
            Self::Single => SINGLE_JOINS,
            Self::Curly | Self::Guillemet => CURLY_JOINS,
            Self::Open => OPEN_JOINS,
            Self::Json => JSON_JOINS,
        }
    }

    fn wrap(self, value: &str) -> String {
        match self {
            Self::Bare | Self::Json => value.to_owned(),
            Self::Double => format!("\"{value}\""),
            Self::Single => format!("'{value}'"),
            Self::Curly => format!("\u{201c}{value}\u{201d}"),
            Self::Guillemet => format!("\u{ab}{value}\u{bb}"),
            Self::Open => format!("\"{value}"),
        }
    }
}

/// Where a terminal colour code sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ansi {
    None,
    Key,
    Sep,
    Value,
}

const ANSIS: [Ansi; 4] = [Ansi::None, Ansi::Key, Ansi::Sep, Ansi::Value];

/// Line heads, and whether each ends on an ordinary word.
const HEADS: [(&str, bool); 8] = [
    ("", false),
    ("[INFO] ", false),
    ("<34>Dec 21 10:00:00 host app[812]: ", false),
    ("<165>1 2026-12-21T10:00:00Z host app 812 ID47 - ", false),
    ("CEF:0|Acme|Gateway|1.0|100|login|5|src=10.0.0.1 ", false),
    ("LEEF:2.0|Acme|Gateway|1.0|login|src=10.0.0.1\t", false),
    ("2026-12-21T10:00:00Z INFO ", true),
    ("\x1b[32mINFO\x1b[0m ", true),
];
const TAILS: [&str; 6] = ["", " n=1", ", n=1", "; n=1", "\tn=1", " (ok)"];
const GAPS: [&str; 5] = [" ", ", ", "; ", "\t", " | "];
const BEFORE: [&str; 6] = [
    "",
    "\"a\":1,",
    "\"arr\":[1,2],",
    "\"o\":{},",
    "\"l\":[{}],",
    "\"s\":\"x\",",
];

/// What holds the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    /// A text line: a head, the pair, a tail.
    Line { head: usize, tail: usize },
    /// The pair between two other pairs.
    List { gap: usize },
    /// A JSON member after `before`, `depth` objects down, maybe in an array.
    Json {
        before: usize,
        depth: usize,
        array: bool,
    },
    /// A JSON object held in a JSON string `depth` times.
    JsonInString { depth: usize },
    /// A text line held in a JSON string `depth` times.
    LineInString { depth: usize, head: usize },
    /// A line head and then a JSON object.
    HeadJson { head: usize },
    /// An XML element named by the key, or an attribute, `depth` elements down.
    Xml { attr: bool, depth: usize },
}

impl Container {
    const fn kind(self) -> &'static str {
        match self {
            Self::Line { .. } => "line",
            Self::List { .. } => "list",
            Self::Json { .. } => "json",
            Self::JsonInString { .. } => "json-in-string",
            Self::LineInString { .. } => "line-in-string",
            Self::HeadJson { .. } => "head-json",
            Self::Xml { .. } => "xml",
        }
    }

    /// The pair is written as a JSON member.
    const fn member(self) -> bool {
        matches!(
            self,
            Self::Json { .. } | Self::JsonInString { .. } | Self::HeadJson { .. }
        )
    }

    /// The pair ends the line or string, so an open quote has nothing after it.
    const fn pair_ends(self) -> bool {
        matches!(self, Self::Line { tail: 0, .. } | Self::LineInString { .. })
    }

    /// The pair follows an ordinary word.
    const fn after_word(self) -> bool {
        match self {
            Self::Line { head, .. } | Self::LineInString { head, .. } | Self::HeadJson { head } => {
                HEADS[head].1
            }
            _ => false,
        }
    }

    const fn is_json(self) -> bool {
        matches!(
            self,
            Self::Json { .. } | Self::JsonInString { .. } | Self::LineInString { .. }
        )
    }
}

fn container_strategy() -> impl Strategy<Value = Container> {
    prop_oneof![
        (0..HEADS.len(), 0..TAILS.len()).prop_map(|(head, tail)| Container::Line { head, tail }),
        (0..GAPS.len()).prop_map(|gap| Container::List { gap }),
        (0..BEFORE.len(), 0usize..3, any::<bool>()).prop_map(|(before, depth, array)| {
            Container::Json {
                before,
                depth,
                array,
            }
        }),
        (1usize..=3).prop_map(|depth| Container::JsonInString { depth }),
        (1usize..=2, 0..HEADS.len())
            .prop_map(|(depth, head)| Container::LineInString { depth, head }),
        (1..HEADS.len()).prop_map(|head| Container::HeadJson { head }),
        (any::<bool>(), 0usize..3).prop_map(|(attr, depth)| if cfg!(feature = "xml") {
            Container::Xml { attr, depth }
        } else {
            Container::Json {
                before: 0,
                depth,
                array: false,
            }
        }),
    ]
}

/// The scrub call a line goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Entry {
    Text,
    Json,
    Value,
    Xml,
    Fields,
    Layered,
}

/// What a scrub wrote, what a second scrub of that changed, and what the
/// second scrub redacted.
type Scrubbed = (Vec<u8>, Option<Vec<u8>>, u32);

/// The forms an XML name can hold.
const fn xml_name(form: Form) -> bool {
    matches!(
        form,
        Form::Asis
            | Form::Lower
            | Form::Upper
            | Form::Capital
            | Form::Camel
            | Form::Prefix
            | Form::Suffix
            | Form::Plural
            | Form::Split
            | Form::Homoglyph
            | Form::Long
    )
}

fn xml_escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The property a line broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Prop {
    Leak,
    Break,
    Repeat,
}

#[derive(Debug, Clone)]
struct Case {
    term: &'static str,
    form: Form,
    key: Key,
    key_quote: KeyQuote,
    sep: Sep,
    value_quote: ValueQuote,
    ansi: Ansi,
    /// The secret's chunks: none may reach the output.
    chunks: Vec<String>,
    value: String,
    container: Container,
}

impl Case {
    #[allow(clippy::too_many_arguments, reason = "one argument a part")]
    fn new(
        term: &'static str,
        form: Form,
        pick: u16,
        key_quote: KeyQuote,
        sep: Sep,
        value_quote: ValueQuote,
        ansi: Ansi,
        chunks: Vec<String>,
        joins: &[u8],
        container: Container,
    ) -> Self {
        let member = container.member();
        let mut form = form;
        if !member && matches!(form, Form::TabEscape | Form::QuoteEscape) {
            form = Form::Split;
        }
        // A `\u` spelled out in text a JSON string holds is an escaped
        // backslash there, no escape of the letter.
        if form == Form::UEscape && matches!(container, Container::LineInString { .. }) {
            form = Form::Asis;
        }
        let xml = matches!(container, Container::Xml { .. });
        if xml && !xml_name(form) {
            form = Form::Asis;
        }
        let key = build_key(term, form, pick).unwrap_or_else(|| {
            form = Form::Asis;
            build_key(term, form, pick).unwrap()
        });
        let (mut key_quote, mut sep, mut value_quote, mut ansi) =
            (key_quote, sep, value_quote, ansi);
        if xml {
            // A terminal code is no XML character.
            (key_quote, sep, value_quote, ansi) =
                (KeyQuote::Bare, Sep::Eq, ValueQuote::Json, Ansi::None);
        } else if member {
            (key_quote, sep, value_quote) = (KeyQuote::Bare, Sep::Eq, ValueQuote::Json);
            if ansi == Ansi::Sep {
                ansi = Ansi::None;
            }
        } else {
            if needs_quotes(form) && key_quote == KeyQuote::Bare {
                key_quote = KeyQuote::Double;
            }
            if value_quote == ValueQuote::Open && !container.pair_ends() {
                value_quote = ValueQuote::Double;
            }
            if sep == Sep::Pct3D && value_quote != ValueQuote::Bare {
                sep = Sep::Eq;
            }
        }
        let allowed = value_quote.joins();
        let mut value = String::new();
        for (i, chunk) in chunks.iter().enumerate() {
            if i > 0 {
                value.push_str(allowed[usize::from(joins[i - 1]) % allowed.len()]);
            }
            value.push_str(chunk);
        }
        Self {
            term,
            form,
            key,
            key_quote,
            sep,
            value_quote,
            ansi,
            chunks,
            value,
            container,
        }
    }

    /// The pair as text writes it.
    fn pair(&self) -> String {
        let key = self.key_quote.wrap(&self.key.text());
        let sep = self.sep.text();
        let value = self.value_quote.wrap(&self.value);
        match self.ansi {
            Ansi::None => format!("{key}{sep}{value}"),
            Ansi::Key => format!("\x1b[1m{key}\x1b[0m{sep}{value}"),
            Ansi::Sep => format!("{key}\x1b[2m{sep}\x1b[0m{value}"),
            Ansi::Value => format!("{key}{sep}\x1b[31m{value}\x1b[0m"),
        }
    }

    /// The pair as a JSON member.
    fn member(&self) -> String {
        let (key, value) = match self.ansi {
            Ansi::Key => (self.key.json("\x1b[1m", "\x1b[0m"), self.value.clone()),
            Ansi::Value => (
                self.key.json("", ""),
                format!("\x1b[31m{}\x1b[0m", self.value),
            ),
            Ansi::None | Ansi::Sep => (self.key.json("", ""), self.value.clone()),
        };
        format!("{key}:{}", serde_json::to_string(&value).unwrap())
    }

    fn render(&self) -> String {
        let in_string = |mut s: String, depth: usize| {
            for _ in 0..depth {
                s = format!("{{\"msg\":{}}}", serde_json::to_string(&s).unwrap());
            }
            s
        };
        match self.container {
            Container::Line { head, tail } => {
                format!("{}{}{}", HEADS[head].0, self.pair(), TAILS[tail])
            }
            Container::List { gap } => {
                let gap = GAPS[gap];
                format!("a=1{gap}{}{gap}b=2", self.pair())
            }
            Container::Json {
                before,
                depth,
                array,
            } => {
                let mut s = format!("{{{}{}}}", BEFORE[before], self.member());
                for _ in 0..depth {
                    s = format!("{{\"n\":{s}}}");
                }
                if array { format!("[1,{{}},{s}]") } else { s }
            }
            Container::JsonInString { depth } => in_string(format!("{{{}}}", self.member()), depth),
            Container::LineInString { depth, head } => {
                in_string(format!("{}{}", HEADS[head].0, self.pair()), depth)
            }
            Container::HeadJson { head } => format!("{}{{{}}}", HEADS[head].0, self.member()),
            Container::Xml { attr, depth } => {
                let (key, value) = (&self.key.written, xml_escaped(&self.value));
                let mut s = if attr {
                    format!("<e {key}=\"{value}\"/>")
                } else {
                    format!("<{key}>{value}</{key}>")
                };
                for _ in 0..depth {
                    s = format!("<n>{s}</n>");
                }
                format!("<r>{s}</r>")
            }
        }
    }

    fn entries(&self) -> Vec<Entry> {
        match self.container {
            Container::Xml { .. } => vec![Entry::Xml],
            c if c.is_json() => {
                let mut all = vec![Entry::Text, Entry::Json, Entry::Value];
                if cfg!(feature = "parse") {
                    all.push(Entry::Layered);
                }
                let object = !matches!(c, Container::Json { array: true, .. });
                if cfg!(all(feature = "parse", feature = "format-ndjson")) && object {
                    all.push(Entry::Fields);
                }
                all
            }
            _ => vec![Entry::Text],
        }
    }

    /// Whether docs/scrub.md says the value masks, through every entry point.
    fn masks(&self) -> bool {
        // A certificate's hash is a thumbprint anyone can read, so its value
        // stays.
        if self.term.contains("cert") && self.key.written.to_ascii_lowercase().contains("hash") {
            return false;
        }
        let prose = PROSE.contains(&self.term);
        // Layers: a prose `key:` keeps its value after an ordinary word.
        !(prose
            && !joined(self.form)
            && self.key_quote == KeyQuote::Bare
            && !self.container.member()
            && self.container.after_word())
    }

    /// One label a dimension, for the survey's tallies.
    fn labels(&self, entry: Entry) -> [String; 8] {
        [
            format!("entry={entry:?}"),
            format!("container={}", self.container.kind()),
            format!("form={:?}", self.form),
            format!("kq={:?}", self.key_quote),
            format!("sep={:?}", self.sep),
            format!("vq={:?}", self.value_quote),
            format!("ansi={:?}", self.ansi),
            format!("term={}", self.term),
        ]
    }
}

fn alnum() -> Vec<char> {
    ('a'..='z').chain('A'..='Z').chain('0'..='9').collect()
}

fn case_strategy() -> impl Strategy<Value = Case> {
    let chunk = proptest::collection::vec(proptest::sample::select(alnum()), 6..=10)
        .prop_map(String::from_iter);
    (
        (
            proptest::sample::select(SENSITIVE_FIELDS),
            proptest::sample::select(FORMS.to_vec()),
            any::<u16>(),
        ),
        (
            proptest::sample::select(KEY_QUOTES.to_vec()),
            proptest::sample::select(SEPS.to_vec()),
            proptest::sample::select(VALUE_QUOTES.to_vec()),
            proptest::sample::select(ANSIS.to_vec()),
        ),
        (
            proptest::collection::vec(chunk, 2..=4),
            proptest::collection::vec(any::<u8>(), 3),
        ),
        container_strategy(),
    )
        .prop_map(
            |((term, form, pick), (kq, sep, vq, ansi), (chunks, joins), container)| {
                Case::new(
                    term, form, pick, kq, sep, vq, ansi, chunks, &joins, container,
                )
            },
        )
}

/// A property one entry point broke, with what it wrote.
#[derive(Debug, Clone)]
struct Broken {
    prop: Prop,
    entry: Entry,
    output: String,
}

fn redactions(report: &Report) -> u32 {
    report
        .entries()
        .filter(|e| matches!(e.kind, FindKind::Redacted | FindKind::Malformed))
        .map(|e| e.count)
        .sum()
}

#[cfg(feature = "xml")]
fn xml_once(text: &[u8], scratch: &mut ScrubScratch, report: &mut Report) -> Option<Vec<u8>> {
    SCRUBBER.scrub_xml_with(text, scratch, report)
}

#[cfg(not(feature = "xml"))]
fn xml_once(_: &[u8], _: &mut ScrubScratch, _: &mut Report) -> Option<Vec<u8>> {
    unreachable!("no XML line is built without the xml feature")
}

/// The plans a layered read takes: the record alone, and the record with the
/// JSON its `msg` string holds as a layer.
#[cfg(feature = "parse")]
static PLANS: LazyLock<[grippo::record::LayerPlan; 2]> = LazyLock::new(|| {
    let parsers = grippo::parse::Parsers::new();
    [
        grippo::record::LayerPlan::from_chain("ndjson", &parsers).unwrap(),
        grippo::record::LayerPlan::from_chain(r#"ndjson > field("msg"):ndjson"#, &parsers).unwrap(),
    ]
});

#[cfg(feature = "parse")]
fn layered_once(
    container: Container,
    text: &[u8],
    scratch: &mut ScrubScratch,
    report: &mut Report,
) -> Option<Vec<u8>> {
    let plan = &PLANS[usize::from(matches!(container, Container::JsonInString { .. }))];
    SCRUBBER.scrub_layered_with(plan, text, scratch, report)
}

#[cfg(not(feature = "parse"))]
fn layered_once(_: Container, _: &[u8], _: &mut ScrubScratch, _: &mut Report) -> Option<Vec<u8>> {
    unreachable!("no layered read runs without the parse feature")
}

/// Each field as `name=value` on its own line.
#[cfg(all(feature = "parse", feature = "format-ndjson"))]
fn written(fields: &grippo::parse::Fields<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields.iter() {
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(&value.bytes);
        out.push(b'\n');
    }
    out
}

/// `input` parsed as NDJSON into fields and scrubbed there twice, or `None`
/// when it doesn't parse.
#[cfg(all(feature = "parse", feature = "format-ndjson"))]
fn fields_twice(input: &str, scratch: &mut ScrubScratch, report: &mut Report) -> Option<Scrubbed> {
    use grippo::parse::Parser as _;
    let mut fields = grippo::parse::Fields::new();
    grippo::format::ndjson::Ndjson::new()
        .parse(input.as_bytes(), &mut fields)
        .ok()?;
    report.clear();
    SCRUBBER.scrub_fields_with(&mut fields, scratch, report);
    let out = written(&fields);
    report.clear();
    let again = SCRUBBER
        .scrub_fields_with(&mut fields, scratch, report)
        .then(|| written(&fields))
        .filter(|again| *again != out);
    Some((out, again, redactions(report)))
}

#[cfg(not(all(feature = "parse", feature = "format-ndjson")))]
fn fields_twice(_: &str, _: &mut ScrubScratch, _: &mut Report) -> Option<Scrubbed> {
    unreachable!("no field read runs without the parse and format-ndjson features")
}

/// `input` through `entry`: what it wrote, and what a second scrub of that
/// changed and redacted. `None` when the entry can't read `input`.
fn scrub_twice(
    entry: Entry,
    input: &str,
    container: Container,
    scratch: &mut ScrubScratch,
    report: &mut Report,
) -> Option<Scrubbed> {
    if entry == Entry::Fields {
        return fields_twice(input, scratch, report);
    }
    let s = &*SCRUBBER;
    let once = |text: &[u8], scratch: &mut ScrubScratch, report: &mut Report| {
        report.clear();
        match entry {
            Entry::Text => s.scrub_text_with(text, scratch, report),
            Entry::Json => s.scrub_json_with(text, scratch, report),
            Entry::Value => {
                let mut v: Value = serde_json::from_slice(text).unwrap();
                s.scrub_value_with(&mut v, scratch, report)
                    .then(|| serde_json::to_vec(&v).unwrap())
            }
            Entry::Xml => xml_once(text, scratch, report),
            Entry::Layered => layered_once(container, text, scratch, report),
            Entry::Fields => unreachable!("fields are read above"),
        }
    };
    let out = once(input.as_bytes(), scratch, report).unwrap_or_else(|| match entry {
        Entry::Value => serde_json::to_vec(&serde_json::from_str::<Value>(input).unwrap()).unwrap(),
        _ => input.as_bytes().to_vec(),
    });
    let again = once(&out, scratch, report).filter(|again| *again != out);
    Some((out, again, redactions(report)))
}

/// Every property `case` breaks, through every entry point it fits.
fn check(case: &Case) -> Vec<Broken> {
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let input = case.render();
    let valid = serde_json::from_str::<Value>(&input).is_ok();
    let mut broken = Vec::new();
    for entry in case.entries() {
        let Some((out, again, redacted)) =
            scrub_twice(entry, &input, case.container, &mut scratch, &mut report)
        else {
            continue;
        };
        let shown = String::from_utf8_lossy(&out).into_owned();
        let writes_json = matches!(entry, Entry::Text | Entry::Json | Entry::Layered);
        if case.masks() && case.chunks.iter().any(|c| shown.contains(c.as_str())) {
            broken.push(Broken {
                prop: Prop::Leak,
                entry,
                output: shown.clone(),
            });
        }
        if valid && writes_json && serde_json::from_slice::<Value>(&out).is_err() {
            broken.push(Broken {
                prop: Prop::Break,
                entry,
                output: shown.clone(),
            });
        }
        if again.is_some() || redacted > 0 {
            let again =
                again.map_or_else(String::new, |a| String::from_utf8_lossy(&a).into_owned());
            broken.push(Broken {
                prop: Prop::Repeat,
                entry,
                output: format!("{shown} -> {again} ({redacted} redacted)"),
            });
        }
    }
    broken
}

/// The leak class a known failure belongs to, while its fix is open: none is.
const fn open_class(_case: &Case, _broken: &Broken) -> Option<u8> {
    None
}

/// The two halves of every row's secret.
const SECRETS: [&str; 2] = ["Zq3k9x", "Zq4m2w"];

/// `text` held in a JSON string `depth` times.
fn held(text: &str, depth: usize) -> String {
    let mut s = text.to_owned();
    for _ in 0..depth {
        s = format!("{{\"msg\":{}}}", serde_json::to_string(&s).unwrap());
    }
    s
}

/// What `input` scrubs to through `entry`.
fn scrubbed(entry: Entry, input: &str) -> String {
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let container = Container::Line { head: 0, tail: 0 };
    let (out, _, _) = scrub_twice(entry, input, container, &mut scratch, &mut report).unwrap();
    String::from_utf8(out).unwrap()
}

/// Asserts `input` through `entry` hides every one of `secrets`, keeps valid
/// JSON valid, and scrubs to itself a second time.
fn assert_hidden(entry: Entry, input: &str, secrets: &[&str]) {
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let container = Container::Line { head: 0, tail: 0 };
    let (out, again, redacted) =
        scrub_twice(entry, input, container, &mut scratch, &mut report).unwrap();
    let shown = String::from_utf8_lossy(&out);
    for secret in secrets {
        assert!(
            !shown.contains(secret),
            "{entry:?} leaks {secret}: {input:?} -> {shown:?}"
        );
    }
    if serde_json::from_str::<Value>(input).is_ok() && entry != Entry::Value {
        assert!(
            serde_json::from_slice::<Value>(&out).is_ok(),
            "{entry:?} breaks the JSON: {input:?} -> {shown:?}"
        );
    }
    assert!(
        again.is_none() && redacted == 0,
        "{entry:?} scrubs {shown:?} again to {again:?}, {redacted} redacted"
    );
}

/// A backslash run past the quoted-key bound after a `%3D` separator never
/// slices past the run's end.
#[test]
fn class_0_a_backslash_run_after_an_encoded_separator_never_panics() {
    let input = format!("password%3D{}password", "\\".repeat(257));
    let out = SCRUBBER.scrub_text(input.as_bytes());
    assert!(out.is_none_or(|out| std::str::from_utf8(&out).is_ok()));
}

/// A JSON member name ending in a separator keeps its record JSON, after a
/// backslash run past the quoted-key bound, a quote or blanks of another
/// script too.
#[test]
fn class_10_a_member_name_ending_in_a_separator_keeps_json() {
    for key in [
        format!("{}password=", "\\".repeat(257)),
        "password'%3D".to_owned(),
        "password\u{a0}=\u{a0}".to_owned(),
        format!("{}--password =\x1b[31m", "\\".repeat(257)),
    ] {
        let input = serde_json::json!({ key: "v" }).to_string();
        assert_hidden(Entry::Text, &input, &[]);
    }
}

/// The credential after a scheme, in text a JSON string holds, never ends
/// inside an escaped quote: the string stays closed where it was.
#[test]
fn class_11_a_mask_never_splits_an_escaped_quote() {
    let run = "k".repeat(257);
    for line in [
        "password%3DBasic \"".to_owned(),
        "password =Basic \"".to_owned(),
        format!("\"{run}authorization\"%3D] password\""),
        format!("\"{run}authorization\"=password \"{run}password\""),
        format!("\"{run}authorisation\"=>] \\\""),
    ] {
        let input = serde_json::json!({ "m": line }).to_string();
        assert_hidden(Entry::Text, &input, &[]);
    }
}

/// The open leak class a hostile record hits, held as `wrap` says: none is.
const fn hostile_class(_junk: &str, _wrap: u8) -> Option<u8> {
    None
}

/// A value quoted for JSON held in a string twice, `\\\"`, is quoted.
#[test]
fn class_1_a_value_in_doubly_escaped_quotes_masks_whole() {
    let [a, b] = SECRETS;
    for text in [
        format!(r#"{{"password":"{a} {b}"}}"#),
        format!(r#"{{"password":"{a} 0{b}"}}"#),
        format!(r#"password="{a} {b}""#),
        format!(r#"authorization="{a} {b}""#),
    ] {
        assert_hidden(Entry::Text, &held(&text, 2), &SECRETS);
        assert_hidden(Entry::Json, &held(&text, 3), &SECRETS);
    }
}

/// After a `:` separator a `,` with no key after it carries a bare value on.
#[test]
fn class_2_a_comma_after_a_colon_separator_carries_the_value_on() {
    let [a, b] = SECRETS;
    for input in [
        format!("password:{a},{b}"),
        format!("password: {a},{b} n=1"),
        format!("password\u{ff1a}{a},{b}"),
        format!("\"pwd:word\"={a},{b}"),
    ] {
        assert_hidden(Entry::Text, &input, &SECRETS);
    }
}

/// A terminal code or a JSON `\t` before `(key):` is no word against the
/// bracket.
#[test]
fn class_3_a_code_or_escape_before_a_bracketed_key_is_no_word() {
    let [a, b] = SECRETS;
    assert_hidden(
        Entry::Text,
        &format!("\x1b[1m(password)\x1b[0m: {a}-{b}"),
        &SECRETS,
    );
    assert_hidden(
        Entry::Text,
        &format!("\x1b[1m(password)\x1b[0m\u{ff1a}{a}-{b}"),
        &SECRETS,
    );
    assert_hidden(
        Entry::Text,
        &held(&format!("a\t(password): {a}-{b}"), 1),
        &SECRETS,
    );
}

/// A key holding `=` reads past the terminal codes around it in JSON held in
/// a string.
#[test]
fn class_4_a_coloured_key_holding_a_separator_masks_in_held_json() {
    let [a, b] = SECRETS;
    let object = format!(r#"{{"\u001b[1maccess_key=word\u001b[0m":"{a} {b}"}}"#);
    assert_hidden(Entry::Text, &held(&object, 1), &SECRETS);
}

/// A terminal code closing a value stays, before a `,` or `;` as anywhere.
#[test]
fn class_5_a_closing_code_before_punctuation_stays() {
    let [a, b] = SECRETS;
    for gap in [",", ";"] {
        let input = format!("pwd=\x1b[31m{a}-{b}\x1b[0m{gap} n=1");
        let want = format!("pwd=\x1b[31m[CREDENTIAL_FIELD_REDACTED]\x1b[0m{gap} n=1");
        assert_eq!(scrubbed(Entry::Text, &input), want);
    }
    let input = format!("pwd=\x1b[31m\u{201c}{a} {b}\u{201d}\x1b[0m, n=1");
    assert_hidden(Entry::Text, &input, &SECRETS);
}

/// A structured key holding `=` masks its value as the text layer does, and
/// a second scrub changes nothing.
#[test]
fn class_6_a_structured_key_holding_a_separator_masks_its_value() {
    let [a, b] = SECRETS;
    let input = format!(r#"{{"passcode=word":"{a}\t{b}=aaabbh=cidefjklg"}}"#);
    assert_hidden(Entry::Text, &input, &SECRETS);
    assert_hidden(Entry::Json, &input, &SECRETS);
    assert_hidden(Entry::Value, &input, &SECRETS);
}

/// A terminal code in text held in a JSON string twice is skipped as it is
/// held once.
#[test]
fn class_7_a_code_held_twice_is_skipped() {
    let [a, b] = SECRETS;
    for text in [
        format!("password\x1b[2m=\x1b[0m{a}-{b}"),
        format!("\x1b[1m\"token\"\x1b[0m={a}-{b}"),
    ] {
        assert_hidden(Entry::Text, &held(&text, 2), &SECRETS);
    }
}

/// A certificate's hash is a public thumbprint, so it passes through every
/// entry point unchanged.
#[test]
fn class_8_a_certificate_hash_passes_through() {
    let [a, b] = SECRETS;
    for input in [
        format!("certificate-hash={a}-{b}"),
        format!("cert_hash={a}-{b}"),
    ] {
        assert_eq!(scrubbed(Entry::Text, &input), input);
    }
    let input = format!(r#"{{"certificate-hash":"{a} {b}"}}"#);
    for entry in [Entry::Text, Entry::Json, Entry::Value] {
        assert_eq!(scrubbed(entry, &input), input, "{entry:?}");
    }
}

/// `bearer` before a blank and any spelling of `=` or `:` is a key, not a scheme.
#[test]
fn class_9_bearer_before_a_spaced_separator_is_a_key() {
    let [a, b] = SECRETS;
    for input in [
        format!("bearer = \"{a} {b}\""),
        format!("bearer => '{a} {b}'"),
        format!("bearer\u{a0}=\u{a0}\"{a} {b}\""),
        format!("bearer \u{ff1d} \"{a} {b}\""),
        format!("bearer \u{ff1a} \"{a} {b}\""),
        format!("bearer %3D \"{a} {b}\""),
        format!("bearer %3a \"{a} {b}\""),
    ] {
        assert_hidden(Entry::Text, &input, &SECRETS);
    }
    let out = scrubbed(Entry::Text, &format!("Bearer = {a}-{b}"));
    assert!(out.starts_with("Bearer = "), "{out:?}");
}

/// A quoted credential's value that opens with a separator masks, after a
/// string-valued member before it too.
#[test]
fn class_12_a_quoted_value_opening_with_a_separator_masks() {
    let [a, _] = SECRETS;
    for sep in [":", "=", ": ", "\u{ff1a}"] {
        let input = serde_json::json!({ "s": "x", "password": format!("{sep}{a}") }).to_string();
        for entry in [Entry::Text, Entry::Json, Entry::Value] {
            assert_hidden(entry, &input, &[a]);
        }
    }
}

/// A bare credential value before `,` and a quoted credential key ends at the
/// comma, so the record stays JSON and the next key masks its own value.
#[test]
fn class_13_a_bare_value_ends_before_a_quoted_key() {
    let [a, _] = SECRETS;
    for value in ["42", "true", "null", "1.5"] {
        for key in ["API Key", "api_key", "my \\\"x\\\" token", "pass:word"] {
            let input = format!(r#"{{"password":{value},"{key}":"{a}","n":1}}"#);
            assert_hidden(Entry::Text, &input, &[a]);
        }
    }
    assert_hidden(Entry::Text, &format!("password: x,'api key': {a}"), &[a]);
}

/// A structured name's credential word before `:` or `=` names it as the
/// text layer reads it: escaped too, but not a prose word after a word and
/// before `: `, and a plural's count stays.
#[test]
fn class_14_a_structured_name_reads_its_separators_as_text_does() {
    let [a, _] = SECRETS;
    for key in [
        "%70asscode=word",
        "pa\\x73scode:word",
        "user:password",
        "x=api_key",
        "pass: word",
    ] {
        let input = serde_json::json!({ key: a }).to_string();
        for entry in [Entry::Text, Entry::Json, Entry::Value] {
            assert_hidden(entry, &input, &[a]);
        }
    }
    for input in [
        r#"{"Did not pass: quality":"visible"}"#,
        r#"{"max_tokens=10":10}"#,
    ] {
        for entry in [Entry::Text, Entry::Json, Entry::Value] {
            let out: Value = serde_json::from_str(&scrubbed(entry, input)).unwrap();
            assert_eq!(
                out,
                serde_json::from_str::<Value>(input).unwrap(),
                "{entry:?}"
            );
        }
    }
}

/// A YAML `&anchor` or `!tag` after a key in a JSON string ends at the
/// string's close, so the record stays JSON.
#[test]
fn class_15_a_yaml_property_ends_at_its_string() {
    let run = "\\".repeat(300);
    for key in [
        format!("{run}password:&xBasic "),
        "password: !tag ".to_owned(),
        "password: &a ".to_owned(),
    ] {
        let input = serde_json::json!({ key.clone(): "v" }).to_string();
        assert_hidden(Entry::Text, &input, &[]);
        let input = serde_json::json!({ "m": key }).to_string();
        assert_hidden(Entry::Text, &input, &[]);
    }
}

/// A key in brackets of its own reads what is open before them, after a code
/// held in a string between its words too.
#[test]
fn class_16_a_bracketed_key_reads_what_is_open_before_it() {
    for input in [
        r#"{"msg":"(pass\\u001b[1mword)=S3cret)Value123"}"#,
        r#"{"msg":"[pass\\u001b[1mword]=S3cret]Value123"}"#,
    ] {
        for entry in [Entry::Text, Entry::Json, Entry::Value] {
            assert_hidden(entry, input, &["Value123"]);
        }
    }
}

/// A quoted key holding a separator opens at its own quote, past an
/// apostrophe or an escaped quote inside it.
#[test]
fn class_17_a_quoted_key_opens_past_a_quote_inside_it() {
    let [a, _] = SECRETS;
    for key in [
        "user's password:x",
        "a \"b\" password:x",
        "it's a pass:word",
    ] {
        let input = serde_json::json!({ key: a }).to_string();
        assert_hidden(Entry::Text, &input, &[a]);
    }
}

/// In JSON held in a string twice, a key or value ending in an escaped `\`
/// closes at its own quote.
#[test]
fn class_18_a_held_twice_string_closes_past_an_escaped_backslash() {
    let [a, _] = SECRETS;
    let key = held(&serde_json::json!({ "pass:x\\": a }).to_string(), 2);
    assert_hidden(Entry::Text, &key, &[a]);
    let value = held(
        &serde_json::json!({ "password": "ab\\", "n": "keep" }).to_string(),
        2,
    );
    assert_hidden(Entry::Text, &value, &[]);
    let out = scrubbed(Entry::Text, &value);
    assert!(out.contains("keep"), "{out:?}");
}

/// `\\"` closing a string the pair sits in ends its value, so what follows
/// the string stays.
#[test]
fn class_19_an_escaped_backslash_and_quote_close_the_string() {
    let out = scrubbed(Entry::Text, r#"msg="password=\\" env="prod""#);
    assert!(out.ends_with(r#"" env="prod""#), "{out:?}");
    let input = r#"{"msg":"password=\\\\","b":"keep"}"#;
    assert_hidden(Entry::Text, input, &[]);
    assert!(scrubbed(Entry::Text, input).contains("keep"));
}

/// A code held in a string twice reads as a terminal reads any code, a
/// 24-bit colour pair's long parameters included.
#[test]
fn class_20_a_long_held_code_reads_as_any_code() {
    let [a, _] = SECRETS;
    let code = "\\u001b[1;38;2;255;128;255;48;2;0;0;0m";
    for line in [
        format!("password{code}={a}"),
        format!("password={code}{a}"),
        format!("pass{code}word={a}"),
    ] {
        let input = serde_json::json!({ "msg": line }).to_string();
        assert_hidden(Entry::Text, &input, &[a]);
    }
}

/// A quoted key's string opens no further back than the string bounding it,
/// so an apostrophe in another member never pairs with one after the key.
#[test]
fn class_21_a_quoted_key_opens_inside_its_own_string() {
    let [a, _] = SECRETS;
    for (input, kept) in [
        (
            format!(r#"{{"a":"it's","m":"password={a}","n":"'=bar"}}"#),
            "'=bar",
        ),
        (
            format!(r#"{{"a": "user's", "b": "password:{a}", "c": "foo':keep"}}"#),
            "foo':keep",
        ),
    ] {
        assert_hidden(Entry::Text, &input, &[a]);
        assert!(scrubbed(Entry::Text, &input).contains(kept), "{input:?}");
    }
}

/// A key in quotes of one kind inside a string of another reads the string
/// as its key, so the member's value masks.
#[test]
fn class_22_a_key_quoted_inside_another_string_masks_its_member() {
    let [a, _] = SECRETS;
    for input in [
        format!(r#"{{"a 'password':":"{a}"}}"#),
        format!(r#"prefix {{"'password':":"{a}"}}"#),
    ] {
        assert_hidden(Entry::Text, &input, &[a]);
    }
}

/// A structured name holding a separator reads the whole run before it, a
/// multi-word, quoted, bracketed, punctuated or qualified name included.
#[test]
fn class_23_a_structured_name_reads_the_run_before_its_separator() {
    let [a, _] = SECRETS;
    for key in [
        "API Key:prod",
        "'password':x",
        "[password]:x",
        "cfg.password:x",
        "password!:x",
        "'passcode':prod",
        "[token]:prod",
        "API Key!:prod",
    ] {
        let input = serde_json::json!({ key: a }).to_string();
        for entry in [Entry::Json, Entry::Value, Entry::Text] {
            assert_hidden(entry, &input, &[a]);
        }
    }
}

/// A value in `\\\"` quotes left open in a JSON string masks to that
/// string's close.
#[test]
fn class_24_an_open_held_twice_value_masks_to_its_string() {
    let [a, b] = SECRETS;
    let input = format!(r#"{{"outer":"\"{{\\\"password\\\":\\\"{a} {b}\""}}"#);
    assert_hidden(Entry::Text, &input, &SECRETS);
}

/// A held code whose final byte is `[` reads as a code.
#[test]
fn class_25_a_held_code_ending_in_a_bracket_reads_as_one() {
    let [a, _] = SECRETS;
    let input = format!(r#"{{"msg":"password\\u001b[1[={a}"}}"#);
    assert_hidden(Entry::Text, &input, &[a]);
}

/// A value in `\\\"` quotes masks to its own close however long it runs, and
/// the escape that closes it stays whole.
#[test]
fn class_26_a_doubled_quoted_value_masks_whole_at_any_length() {
    let [a, b] = SECRETS;
    for n in [4095, 4096, 4097, 9000] {
        let long = a.repeat(n / a.len() + 1);
        let value = format!("password=\\\"{long}{b}\\\"");
        let input = serde_json::json!({ "m": value, "z": "keep" }).to_string();
        let inner = serde_json::json!({ "password": format!("{long}\"{b}") }).to_string();
        let held = serde_json::json!({ "outer": format!("\"{inner}\"") }).to_string();
        for input in [&input, &held] {
            for entry in [Entry::Text, Entry::Json] {
                assert_hidden(entry, input, &[a, b]);
            }
        }
        assert!(
            scrubbed(Entry::Text, &input).contains(r#""z":"keep""#),
            "{n}"
        );
    }
}

/// A quote of another kind in the credential's own member never pairs with
/// one in the next member, so the credential masks and its sibling stays.
#[test]
fn class_27_an_apostrophe_beside_a_credential_stays_in_its_member() {
    let [a, _] = SECRETS;
    let top = format!(r#"{{"m":"it's password={a}","n":"'=bar"}}"#);
    for input in [held(&top, 1), top] {
        for entry in [Entry::Text, Entry::Json] {
            assert_hidden(entry, &input, &[a]);
            assert!(
                scrubbed(entry, &input).contains("'=bar"),
                "{entry:?}: {input:?}"
            );
        }
    }
}

/// A key in quotes of its own reads its value in quotes of another kind, a
/// separator at the value's start included, and outside any string a `"`
/// pair inside a key's own quotes leaves the key whole.
#[test]
fn class_28_quotes_of_two_kinds_keep_each_pair_whole() {
    let [a, b] = SECRETS;
    for input in [
        format!(r#"{{'a':"ok",'password':":{a} {b}"}}"#),
        format!(r#"'a "b" password:x': {a}"#),
        format!("\u{201c}a \"b\" password:x\u{201d}: {a}"),
    ] {
        assert_hidden(Entry::Text, &input, &[a, b]);
    }
}

/// An escaped `(` before a key wraps nothing, so the pair's value stops at
/// the `)` it opened before, and a `\\"` that closes a string ends the value.
#[test]
fn class_29_an_escaped_bracket_or_quote_closes_nothing_of_the_value() {
    let [a, _] = SECRETS;
    for (input, kept) in [
        (format!(r"(\(password)={a})keep"), ")keep"),
        (r#"msg="password=\\" foo="""#.to_owned(), r#" foo="""#),
    ] {
        assert_hidden(Entry::Text, &input, &[a]);
        assert!(scrubbed(Entry::Text, &input).ends_with(kept), "{input:?}");
    }
    let input = format!(r#"["password=\\",{}]"#, "1".repeat(5000));
    let out = scrubbed(Entry::Text, &input);
    assert!(
        out.ends_with(&format!(r#"",{}]"#, "1".repeat(5000))),
        "{out:?}"
    );
}

/// A member name ending in its separator counts and changes nothing, and one
/// holding a credential before that counts that credential once.
#[test]
fn class_30_a_bare_credential_name_counts_only_what_it_masks() {
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    for (input, finds) in [
        (r#"{"password=":null}"#, 0),
        (r#"{"password=": ""}"#, 0),
        (r#"{"password=secret foo=": ""}"#, 1),
        (r#"{"password=secret bob@example.com=": ""}"#, 2),
    ] {
        report.clear();
        let out = s.scrub_json_with(input.as_bytes(), &mut scratch, &mut report);
        let counted: u32 = report
            .entries()
            .filter(|e| e.kind == FindKind::Redacted)
            .map(|e| e.count)
            .sum();
        assert_eq!(
            counted,
            finds,
            "{input}: {:?}",
            report.entries().collect::<Vec<_>>()
        );
        assert_eq!(report.changed(), finds > 0, "{input}");
        assert_eq!(out.is_some(), finds > 0, "{input}");
    }
}

/// A credential pair with more words after it inside a member name masks its
/// value in text as the JSON layer masks it, and the member's own value masks
/// too.
#[test]
fn class_31_a_pair_inside_a_member_name_masks_its_value() {
    let [a, b] = SECRETS;
    for top in [
        format!(r#"{{"password={a} password":"{b}"}}"#),
        format!(r#"{{"password: {a} pass":"{b}"}}"#),
        format!(r#"{{"m":"keep","password={a} token":"{b}","z":"keep"}}"#),
    ] {
        for input in [held(&top, 1), top] {
            for entry in [Entry::Text, Entry::Json] {
                assert_hidden(entry, &input, &[a, b]);
            }
        }
    }
}

fn shown(case: &Case, broken: &[Broken]) -> String {
    let mut out = format!(
        "term={} form={:?} kq={:?} sep={:?} vq={:?} ansi={:?} container={:?}\n  in:  {:?}",
        case.term,
        case.form,
        case.key_quote,
        case.sep,
        case.value_quote,
        case.ansi,
        case.container,
        case.render()
    );
    for b in broken {
        write!(out, "\n  {:?} {:?}: {:?}", b.prop, b.entry, b.output).unwrap();
    }
    out
}

/// Text built of the pieces scrub reads specially, run long.
const HOSTILE: &[&str] = &[
    "password",
    "pass",
    "token",
    "=",
    ":",
    ": ",
    "\"",
    "'",
    "\\\"",
    "\\\\\"",
    "\\",
    "{",
    "}",
    "[",
    "]",
    ",",
    ";",
    "&",
    " ",
    "\u{a0}",
    "\u{201c}",
    "\u{201d}",
    "\x1b[31m",
    "%3D",
    "=>",
    "\n",
    "\t",
    "x",
    "Zq9hunter",
    "Basic ",
    "--password ",
    "-p",
    "net user bob ",
    "\u{200b}",
    "\\u0070",
];

fn hostile_piece() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => proptest::sample::select(HOSTILE).prop_map(str::to_owned),
        1 => (257usize..600).prop_map(|n| "\\".repeat(n)),
        1 => (257usize..400, proptest::sample::select(SENSITIVE_FIELDS))
            .prop_map(|(n, term)| format!("\"{}{term}\"", "k".repeat(n))),
    ]
}

/// `junk` alone, or held in a JSON record three ways.
fn hostile_record(junk: &str, wrap: u8) -> String {
    match wrap {
        0 => junk.to_owned(),
        1 => serde_json::json!({ "m": junk }).to_string(),
        2 => serde_json::json!({ junk: "v" }).to_string(),
        _ => serde_json::json!({ "password": junk }).to_string(),
    }
}

/// Pieces that repeat into lines with many keys, quotes, brackets and
/// backslashes, for the linear-time property.
const REPEATED: &[&str] = &[
    "(pass\\u001b[1mword)=x ",
    "(pass\\\\u001b[1mword)=x ",
    "(password)=x ",
    "[token]: y ",
    "\"password\": \"x\", ",
    "pass\\\\u001b[1mword=x ",
    "'a b' ",
    "\"",
    "\\\\",
    "\\\"",
    "password: &a ",
    "x,",
    "(",
    "[",
    "password=\\\\\" ",
    "\"k\": 1, ",
    "name=x \\\\u001b[1[value=y x=z ",
    "\\\"'password'=no password=x\\\"=no ",
];

/// An error when `work` on `long`, eight times `short`, costs over twelve times the instructions
/// it costs on `short`. Where the kernel counts no instructions it says so and times the two
/// instead, the least of three runs each, against 24 times.
fn grows_linearly(short: &str, long: &str, mut work: impl FnMut(&str)) -> Result<(), String> {
    let counted =
        grippo_testkit::instructions::user_instructions(|| work(short)).and_then(|once| {
            grippo_testkit::instructions::user_instructions(|| work(long))
                .map(|eight| (once, eight))
        });
    match counted {
        Ok((once, eight)) if eight > 12 * once + 100_000 => {
            Err(format!("{once} instructions, {eight} at 8x the length"))
        }
        Ok(_) => Ok(()),
        Err(why) => {
            eprintln!("no instruction count, {why}: timed instead");
            let (once, eight) = (least_time(short, &mut work), least_time(long, &mut work));
            if eight > 24 * once.max(std::time::Duration::from_micros(1)) {
                return Err(format!("{once:?}, {eight:?} at 8x the length"));
            }
            Ok(())
        }
    }
}

/// The time `scrub` takes on `text`, the least of three runs.
fn least_time(text: &str, scrub: &mut impl FnMut(&str)) -> std::time::Duration {
    (0..3)
        .map(|_| {
            let start = std::time::Instant::now();
            scrub(text);
            start.elapsed()
        })
        .min()
        .unwrap_or_default()
}

/// A JSON object with `key` set to `value` between two plain members, laid
/// out on one line, pretty-printed, or broken only before the last member.
fn between_siblings(key: &str, value: &str, layout: u8) -> String {
    let (key, value) = (
        serde_json::to_string(key).unwrap(),
        serde_json::to_string(value).unwrap(),
    );
    match layout {
        0 => format!(r#"{{"a":"keep a",{key}:{value},"z":"keep z"}}"#),
        1 => format!("{{\n  \"a\": \"keep a\",\n  {key}: {value},\n  \"z\": \"keep z\"\n}}"),
        _ => format!("{{\"a\":\"keep a\",{key}:{value},\n  \"z\": \"keep z\"}}"),
    }
}

/// What `entries` report per rule, the redacted and observed counts as one. A PII
/// rule counts once: a PII check rereads the text after it writes a token, which
/// can anchor a second find, and an observed value writes none.
fn finds(report: &Report) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    for entry in report.entries() {
        if matches!(entry.kind, FindKind::Redacted | FindKind::Observed) {
            let total = out.entry(entry.rule.to_owned()).or_default();
            *total = if entry.layer == Layer::Pii {
                1
            } else {
                *total + entry.count
            };
        }
    }
    out
}

/// Whether `more` counts at least `less` for every rule `less` counts.
fn covers(more: &BTreeMap<String, u32>, less: &BTreeMap<String, u32>) -> bool {
    less.iter()
        .all(|(rule, n)| more.get(rule).is_some_and(|m| m >= n))
}

/// Whether `report` holds an observed find and no redaction.
fn only_observed(report: &Report) -> bool {
    report.entries().any(|e| e.kind == FindKind::Observed)
        && report.entries().all(|e| e.kind != FindKind::Redacted)
}

/// The bundled rules under [`Redaction::Observe`].
static OBSERVER: LazyLock<Scrubber> = LazyLock::new(|| {
    ScrubRules::bundled()
        .and_then(|rules| rules.policy().redaction(Redaction::Observe).build())
        .unwrap()
});

proptest! {
    #![proptest_config(Config {
        cases: 24,
        failure_persistence: None::<Box<dyn FailurePersistence>>,
        ..Config::default()
    })]

    /// A line repeating one unit of keys, quotes, brackets and backslashes
    /// between two credentials masks both, and costs about eight times as many
    /// instructions at eight times the length.
    #[test]
    fn a_repeated_unit_scrubs_in_linear_time(
        parts in proptest::collection::vec(proptest::sample::select(REPEATED), 1..5),
        wrap in 0u8..2,
    ) {
        let unit = parts.concat();
        // From 16 KiB a bounded look-ahead costs each byte the same at both lengths.
        let n = 1 + 16384 / unit.len();
        let [a, b] = SECRETS;
        let line = |reps: usize| {
            hostile_record(&format!("password={a} {} password={b}", unit.repeat(reps)), wrap)
        };
        let (short, long) = (line(n), line(8 * n));
        let s = &*SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for text in [&short, &long] {
            report.clear();
            let out = s
                .scrub_text_with(text.as_bytes(), &mut scratch, &mut report)
                .unwrap_or_else(|| text.as_bytes().to_vec());
            let out = String::from_utf8_lossy(&out);
            prop_assert!(!out.contains(a) && !out.contains(b), "{unit:?} keeps a secret: {out:?}");
        }
        let scrub = |t: &str| {
            report.clear();
            let _ = s.scrub_text_with(t.as_bytes(), &mut scratch, &mut report);
        };
        grows_linearly(&short, &long, scrub)
            .map_err(|why| TestCaseError::fail(format!("{unit:?}: {why}")))?;
    }

}

proptest! {
    #![proptest_config(Config {
        cases: 1024,
        failure_persistence: None::<Box<dyn FailurePersistence>>,
        ..Config::default()
    })]

    /// Masking a credential, a member or a pair in another member's text,
    /// never changes the members beside it, and the record stays JSON, however
    /// it is laid out.
    #[test]
    fn a_mask_never_reaches_another_member(
        term in proptest::sample::select(SENSITIVE_FIELDS),
        parts in proptest::collection::vec(prop_oneof![
            1 => hostile_piece(),
            3 => proptest::sample::select(&["&a ", "!t ", "&a", "\n  ", "\n", "password: ", "| ", "\\\"", "'", ",\n"][..]).prop_map(str::to_owned),
        ], 0..4),
        layout in 0u8..3,
        in_text in any::<bool>(),
    ) {
        // The credential as a member, or as a pair in the text of another member's value.
        let [a, _] = SECRETS;
        let value = format!("{a}{}", parts.concat());
        let input = if in_text {
            between_siblings("msg", &format!("{term}: {value}"), layout)
        } else {
            between_siblings(term, &value, layout)
        };
        let s = &*SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for entry in [Entry::Text, Entry::Json] {
            let out = match entry {
                Entry::Text => s.scrub_text_with(input.as_bytes(), &mut scratch, &mut report),
                _ => s.scrub_json_with(input.as_bytes(), &mut scratch, &mut report),
            }
            .ok_or_else(|| TestCaseError::fail(format!("{entry:?} masks nothing: {input:?}")))?;
            let shown = String::from_utf8_lossy(&out);
            prop_assert!(!shown.contains(a), "{:?} keeps the secret: {:?} -> {:?}", entry, input, shown);
            let value: Value = serde_json::from_slice(&out).map_err(|e| {
                TestCaseError::fail(format!("{entry:?} breaks the JSON ({e}): {input:?} -> {shown:?}"))
            })?;
            prop_assert_eq!(&value["a"], "keep a", "{:?}: {:?}", entry, input);
            prop_assert_eq!(&value["z"], "keep z", "{:?}: {:?}", entry, input);
        }
    }

    /// Observing a record keeps its bytes and reports every find masking it
    /// does as observed, a name holding one included. It may report more: an
    /// observed value is still read by the other layers, where a mask would
    /// have hidden what they find.
    #[test]
    fn observing_reports_what_masking_finds(
        parts in proptest::collection::vec(prop_oneof![
            4 => hostile_piece(),
            1 => proptest::sample::select(&["bob@example.com", "4111 1111 1111 1111", " "][..]).prop_map(str::to_owned),
        ], 1..10),
        wrap in 0u8..4,
    ) {
        let [secret, _] = SECRETS;
        let input = hostile_record(&format!("password={secret} {}", parts.concat()), wrap);
        let (mask, observe) = (&*SCRUBBER, &*OBSERVER);
        let (mut scratch, mut masked, mut observed) = (mask.scratch(), mask.report(), observe.report());
        let out = mask
            .scrub_text_with(input.as_bytes(), &mut scratch, &mut masked)
            .ok_or_else(|| TestCaseError::fail(format!("masking changes nothing: {input:?}")))?;
        // Text reads a member name holding a separator as one name, so a secret seeded there is
        // checked through the value, which masks names.
        prop_assert!(wrap == 2 || !String::from_utf8_lossy(&out).contains(secret), "masking keeps the secret: {:?}", input);
        let kept = observe.scrub_text_with(input.as_bytes(), &mut scratch, &mut observed);
        prop_assert!(kept.is_none(), "observing changes the bytes: {:?}", input);
        prop_assert!(only_observed(&observed), "text: {:?}: {:?}", input, finds(&observed));
        prop_assert!(covers(&finds(&observed), &finds(&masked)), "text: {:?}: {:?} against {:?}", input, finds(&observed), finds(&masked));
        if wrap > 0 {
            let value: Value = serde_json::from_str(&input).unwrap();
            let (mut a, mut b) = (value.clone(), value.clone());
            masked.clear();
            observed.clear();
            mask.scrub_value_with(&mut a, &mut scratch, &mut masked);
            observe.scrub_value_with(&mut b, &mut scratch, &mut observed);
            prop_assert!(!a.to_string().contains(secret), "masking keeps the secret: {:?}", input);
            prop_assert_eq!(&b, &value, "observing changes the value: {:?}", input);
            prop_assert!(only_observed(&observed), "value: {:?}: {:?}", input, finds(&observed));
            prop_assert!(covers(&finds(&observed), &finds(&masked)), "value: {:?}: {:?} against {:?}", input, finds(&observed), finds(&masked));
        }
    }
}

proptest! {
    #![proptest_config(Config {
        cases: 256,
        failure_persistence: None::<Box<dyn FailurePersistence>>,
        ..Config::default()
    })]

    /// A credential line from parts keeps its secret out, its JSON valid, and
    /// scrubs to itself a second time, through every entry point it fits.
    #[test]
    fn a_generated_credential_line_holds_every_property(case in case_strategy()) {
        let broken: Vec<Broken> = check(&case)
            .into_iter()
            .filter(|b| open_class(&case, b).is_none())
            .collect();
        prop_assert!(broken.is_empty(), "{}", shown(&case, &broken));
    }

    /// Hostile text, long backslash runs and keys past the quoted-key bound
    /// included, never panics, writes UTF-8, and keeps valid JSON valid.
    #[test]
    fn hostile_text_never_panics_or_breaks_json(
        parts in proptest::collection::vec(hostile_piece(), 0..24),
        wrap in 0u8..4,
    ) {
        hostile_holds(&parts.concat(), wrap)?;
    }
}

proptest! {
    #![proptest_config(Config {
        cases: survey_cases(),
        failure_persistence: None::<Box<dyn FailurePersistence>>,
        ..Config::default()
    })]

    /// The hostile property's deep run, `PROPTEST_CASES` records (20,000 by
    /// default).
    #[test]
    #[ignore = "the deep run -- run: PROPTEST_CASES=100000 cargo nextest run -p grippo --features scrub,scrub-json --test scrub_leakgen --run-ignored only -E 'test(deep)'"]
    fn hostile_text_deep_run(
        parts in proptest::collection::vec(hostile_piece(), 0..24),
        wrap in 0u8..4,
    ) {
        hostile_holds(&parts.concat(), wrap)?;
    }
}

/// `junk` held as `wrap` says never panics a scrub, writes UTF-8, and keeps
/// valid JSON valid.
fn hostile_holds(junk: &str, wrap: u8) -> Result<(), TestCaseError> {
    let input = hostile_record(junk, wrap);
    let valid = wrap > 0;
    let s = &*SCRUBBER;
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let text = s.scrub_text_with(input.as_bytes(), &mut scratch, &mut report);
    let text = text.unwrap_or_else(|| input.as_bytes().to_vec());
    prop_assert!(std::str::from_utf8(&text).is_ok(), "{input:?}");
    let json = s.scrub_json_with(input.as_bytes(), &mut scratch, &mut report);
    let json = json.unwrap_or_else(|| input.as_bytes().to_vec());
    // An open leak class may break the text read of such a record.
    if valid && hostile_class(junk, wrap).is_none() {
        prop_assert!(
            serde_json::from_slice::<Value>(&text).is_ok(),
            "text: {input:?} -> {:?}",
            String::from_utf8_lossy(&text)
        );
    }
    if valid {
        prop_assert!(
            serde_json::from_slice::<Value>(&json).is_ok(),
            "json: {input:?} -> {:?}",
            String::from_utf8_lossy(&json)
        );
        let mut v: Value = serde_json::from_str(&input).unwrap();
        s.scrub_value_with(&mut v, &mut scratch, &mut report);
    }
    Ok(())
}

fn survey_cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000)
}

/// Shrink `tree` to the simplest case `still` holds for.
fn shrink(tree: &mut impl ValueTree<Value = Case>, still: impl Fn(&Case) -> bool) -> Case {
    let mut best = tree.current();
    if !tree.simplify() {
        return best;
    }
    for _ in 0..4096 {
        let case = tree.current();
        if still(&case) {
            best = case;
            if !tree.simplify() {
                break;
            }
        } else if !tree.complicate() {
            break;
        }
    }
    best
}

/// The deep run: `PROPTEST_CASES` lines (20,000 by default) through every
/// entry point. It prints each dimension's leak rate and one shrunk line for
/// each property, entry point, container and value quoting that broke outside
/// the open classes, and fails when there is any.
#[test]
#[ignore = "the deep run -- run: PROPTEST_CASES=100000 cargo nextest run -p grippo --features scrub,scrub-json,xml,format-ndjson --test scrub_leakgen --run-ignored only --no-capture -E 'test(survey)'"]
fn survey_leak_classes() {
    let strategy = case_strategy();
    let mut runner = TestRunner::default();
    let mut tally: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    let mut groups: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let cases = survey_cases();
    for _ in 0..cases {
        let mut tree = strategy.new_tree(&mut runner).unwrap();
        let case = tree.current();
        let broken: Vec<Broken> = check(&case)
            .into_iter()
            .filter(|b| open_class(&case, b).is_none())
            .collect();
        for entry in case.entries() {
            let leaked = broken
                .iter()
                .any(|b| b.prop == Prop::Leak && b.entry == entry);
            for label in case.labels(entry) {
                let row = tally.entry(label).or_default();
                row.1 += 1;
                row.0 += u32::from(leaked);
            }
        }
        for b in &broken {
            let group = format!(
                "{:?} {:?} {} {:?}",
                b.prop,
                b.entry,
                case.container.kind(),
                case.value_quote
            );
            if let Some(row) = groups.get_mut(&group) {
                row.0 += 1;
                continue;
            }
            let (prop, entry, kind, quote) =
                (b.prop, b.entry, case.container.kind(), case.value_quote);
            let small = shrink(&mut tree, |c| {
                c.container.kind() == kind
                    && c.value_quote == quote
                    && check(c)
                        .iter()
                        .any(|x| x.prop == prop && x.entry == entry && open_class(c, x).is_none())
            });
            let again: Vec<Broken> = check(&small)
                .into_iter()
                .filter(|x| x.prop == prop && x.entry == entry)
                .collect();
            groups.insert(group, (1, shown(&small, &again)));
            break;
        }
    }
    println!("== leak rate by dimension, {cases} lines ==");
    let mut rows: Vec<_> = tally.iter().filter(|(_, (f, _))| *f > 0).collect();
    rows.sort_by(|a, b| {
        (u64::from(b.1.0) * u64::from(a.1.1)).cmp(&(u64::from(a.1.0) * u64::from(b.1.1)))
    });
    for (label, (fails, total)) in rows {
        println!("{label:40} {fails:6}/{total:6}");
    }
    println!("== {} groups ==", groups.len());
    for (group, (count, example)) in &groups {
        println!("-- {group} x{count}\n{example}");
    }
    assert!(
        groups.is_empty(),
        "{} groups broke outside the open classes",
        groups.len()
    );
}
