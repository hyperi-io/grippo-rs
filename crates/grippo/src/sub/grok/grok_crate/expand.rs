// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok_crate/expand.rs
// Purpose:   A pattern and its definitions as the one text grippo's grok builds from
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The grok crate pastes each definition into one regex and hands it to Oniguruma. This pastes the
//! same text for grippo's reader, but for the default definitions grippo has a scanner for.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use super::native::{Exact, GrokError, named_group};
use super::split::{Piece, next_piece};
use super::{Error, Grok, patterns};
use crate::sub::core::Dialect;
use crate::sub::grok::field::verbatim;

/// The deepest a definition may nest others.
const MAX_RECURSION: usize = 1024;

/// The most bytes a pattern's definitions, names and extracts may expand to.
const MAX_EXPANDED: usize = 1 << 20;

/// Default definitions that match what grippo's field of the same name does, but for an `IPV6`
/// that ends in digits past ASCII.
const FIELDS: [&str; 20] = [
    "USERNAME",
    "INT",
    "BASE10NUM",
    "POSINT",
    "NONNEGINT",
    "WORD",
    "NOTSPACE",
    "SPACE",
    "DATA",
    "GREEDYDATA",
    "UUID",
    "IPV6",
    "IPV4",
    "HOSTNAME",
    "URIPATH",
    "URIPARAM",
    "WINPATH",
    "HOUR",
    "MINUTE",
    "SECOND",
];

/// Default definitions and a text with the same matches that the steps take, while the names it
/// holds have their default definitions too. A `<` never starts the `HOUR` of a `TIME`.
const PLAIN: [(&str, &str); 3] = [
    ("YEAR", r"(?:\d\d){1,2}"),
    ("TIME", r"%{HOUR}:%{MINUTE}(?::%{SECOND})(?![0-9])"),
    (
        "HAPROXYTIME",
        r"%{HOUR:haproxy_hour}:%{MINUTE:haproxy_minute}(?::%{SECOND:haproxy_second})(?![0-9])",
    ),
];

/// A pattern's expansion.
#[derive(Default)]
pub(super) struct Expansion {
    pub(super) text: String,
    /// The name a value is filed under, by the name the grok crate gives its group.
    pub(super) keys: HashMap<String, String>,
    pub(super) extracts: HashMap<String, String>,
    /// How many captures each key has.
    uses: HashMap<String, usize>,
}

impl Grok {
    /// Whether `name` has its default definition, and so has each it refers to.
    fn stock(&self, name: &str) -> bool {
        let all = patterns();
        let Ok(at) = all.binary_search_by_key(&name, |&(name, _)| name) else {
            return false;
        };
        let mut rest = all[at].1;
        if self.patterns.get(name).is_none_or(|text| **text != *rest) {
            return false;
        }
        while let Ok(Some(piece)) = next_piece(&mut rest) {
            if let Piece::Reference { name, .. } = piece
                && !self.stock(name)
            {
                return false;
            }
        }
        true
    }

    /// `pattern` as one text, each reference a group of its definition's, as the grok crate
    /// writes it.
    pub(super) fn expand(&self, pattern: &str, with_alias_only: bool) -> Result<Expansion, Error> {
        let mut out = Expansion::default();
        // The bytes of names and extracts kept.
        let mut kept = 0;
        // How much of the text is read for the classes it opens, and how many are open.
        let (mut read, mut class) = (0, 0);
        // What is left of each text open, and the inline definitions it has made so far.
        let mut open = vec![(pattern, BTreeMap::new())];
        while let Some((rest, inline)) = open.last_mut() {
            let piece =
                next_piece(rest).map_err(|e| Error::GenericCompilationFailure(format!("{e:?}")))?;
            match piece {
                None => {
                    open.pop();
                    if !open.is_empty() {
                        out.text.push(')');
                    }
                }
                // A `%{` is text behind another `%`, and no reference in `[%]{`.
                Some(Piece::Text(text)) => out.text.push_str(&text.replace("%{", "[%]{")),
                Some(Piece::Reference {
                    name,
                    alias,
                    extract,
                    definition,
                }) => {
                    if !definition.is_empty() {
                        inline.insert(name, definition);
                    }
                    let own = inline.get(name).copied();
                    let mut text = own
                        .or_else(|| self.patterns.get(name).map(|text| &**text))
                        .ok_or_else(|| Error::DefinitionNotFound(name.into()))?;
                    while let Some(c) = out.text[read..].chars().next() {
                        let left = &out.text[read..];
                        // A `[` in a group's name opens no class.
                        if class == 0
                            && let Some((_, body)) = named_group(left, true, Exact::Yes)
                        {
                            read += left.len() - body.len();
                            continue;
                        }
                        let copied = verbatim(left, &mut class, Dialect::Rust);
                        read += copied.max(c.len_utf8());
                    }
                    let slashes = out.text.len() - out.text.trim_end_matches('\\').len();
                    if class > 0 || slashes % 2 == 1 {
                        let why = GrokError::Unread("a %{...} in a class or after a \\");
                        return Err(out.failed(&why));
                    }
                    let group = if with_alias_only && alias.is_empty() {
                        String::new()
                    } else {
                        let named = if alias.is_empty() { name } else { alias };
                        kept += named.len() + extract.len();
                        out.key(named, extract)?
                    };
                    let stock = own.is_none() && self.stock(name);
                    let quoted = name == "QUOTEDSTRING";
                    if stock && (quoted || FIELDS.contains(&name)) {
                        let field = if group.is_empty() {
                            format!("%{{{name}}}")
                        } else {
                            format!("%{{{name}:{group}}}")
                        };
                        let _ = if quoted {
                            write!(out.text, r"(?:(?<!\\){field})")
                        } else {
                            write!(out.text, "{field}")
                        };
                    } else {
                        let plain = PLAIN.iter().find(|(held, _)| stock && *held == name);
                        text = plain.map_or(text, |(_, plain)| plain);
                        let _ = if group.is_empty() {
                            write!(out.text, "(?:")
                        } else {
                            write!(out.text, "(?<{group}>")
                        };
                        open.push((text, BTreeMap::new()));
                    }
                }
            }
            if open.len() > MAX_RECURSION {
                return Err(Error::RecursionTooDeep);
            }
            if out.text.len() + kept > MAX_EXPANDED {
                let why = format!("{pattern} expands past 1 MiB");
                return Err(Error::RegexCompilationFailed(why));
            }
        }
        if out.text.is_empty() {
            return Err(Error::CompiledPatternIsEmpty(pattern.into()));
        }
        // Grippo's dialect lets a `\r` end the line before the last `$`, as joni does.
        if out.text.ends_with('$') {
            out.text.push_str("(?:)");
        }
        Ok(out)
    }
}

impl Expansion {
    /// The name of the grok crate's group for a capture named `named`, or `named[1]` where that is
    /// taken.
    fn key(&mut self, named: &str, extract: &str) -> Result<String, Error> {
        let count = self.uses.entry(named.into()).or_insert(0);
        let key = if *count == 0 {
            named.to_owned()
        } else {
            format!("{named}[{count}]")
        };
        *count += 1;
        if *count > 1 && self.uses.contains_key(&key) {
            let why = format!("Alias {key} already exists");
            return Err(Error::GenericCompilationFailure(why));
        }
        if !extract.is_empty() {
            self.extracts.insert(key.clone(), extract.to_owned());
        }
        let group = format!("_n_{}", self.keys.len());
        self.keys.insert(group.clone(), key);
        Ok(group)
    }

    /// The error for a regex that `why` stops, as the grok crate words it.
    pub(super) fn failed(&self, why: &dyn std::error::Error) -> Error {
        let text = &self.text;
        let why = std::iter::successors(Some(why), |why| why.source()).last();
        let why = why.map_or_else(String::new, ToString::to_string);
        Error::RegexCompilationFailed(format!("Regex compilation failed: {why}:\n{text}"))
    }
}
