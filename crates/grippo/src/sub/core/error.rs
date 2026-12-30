// Project:   grippo
// File:      crates/grippo/src/sub/core/error.rs
// Purpose:   One classification every grippo error, miss and refusal reports
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`ErrorClass`] and [`Classify`]: a consumer matches one enum, whichever
//! grippo type the failure came from, and uses [`ErrorClass::as_str`] as its
//! dead-letter reason or metric label.

use std::cell::Cell;
use std::fmt::{self, Write as _};

/// What kind of failure an error is.
///
/// The class describes what the operation that failed was asked to do, which
/// is not always what was wrong with the data. A `Miss::WrongParentType`
/// is [`Self::Type`] to a record read, where a step met a value of the wrong
/// type, and missing to a cel expression, which sees no key there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorClass {
    /// The input or the config text doesn't parse as what it claims to be.
    Malformed,
    /// Something named isn't there: a field, a key, a parser, a rule.
    Missing,
    /// A size, depth, count or budget bound was reached.
    Limit,
    /// A value is of a type the operation doesn't take.
    Type,
    /// A value is of the right type and out of its range.
    Range,
    /// The input is well formed and grippo declines it: a form outside what
    /// it runs, a feature this build left out, or a policy that says no.
    Refused,
    /// The operation isn't valid in the state it was called in, such as a
    /// chunk pushed after the last one.
    State,
    /// The failure came from upstream of grippo, such as a SOAP fault the
    /// document carries.
    External,
}

impl ErrorClass {
    /// Every class, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::Malformed,
        Self::Missing,
        Self::Limit,
        Self::Type,
        Self::Range,
        Self::Refused,
        Self::State,
        Self::External,
    ];

    /// The class as a lower-case word, stable across releases: a dead-letter
    /// reason or a metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Missing => "missing",
            Self::Limit => "limit",
            Self::Type => "type",
            Self::Range => "range",
            Self::Refused => "refused",
            Self::State => "state",
            Self::External => "external",
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How many bytes of a name or a word an error shows.
const NAME: usize = 64;

/// How many bytes [`brief_message`] keeps of each end of a long text.
const END: usize = 340;

/// A name as an error shows it, `...` standing for what's past its first [`NAME`] bytes.
#[doc(hidden)]
pub struct Brief<T>(pub T);

impl<T: AsRef<str>> Brief<T> {
    fn parts(&self) -> (&str, &str) {
        let name = self.0.as_ref();
        if WHOLE.get() {
            return (name, "");
        }
        let shown = &name[..name.floor_char_boundary(NAME)];
        (shown, if shown.len() < name.len() { "..." } else { "" })
    }
}

impl<T: AsRef<str>> fmt::Display for Brief<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, rest) = self.parts();
        write!(f, "{name}{rest}")
    }
}

impl<T: AsRef<str>> fmt::Debug for Brief<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, rest) = self.parts();
        write!(f, "{name:?}{rest}")
    }
}

thread_local! {
    static WHOLE: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with no name cut in the error text it writes, for text an error keeps in a field.
#[doc(hidden)]
pub fn whole_names<T>(f: impl FnOnce() -> T) -> T {
    let _before = Restore(WHOLE.replace(true));
    f()
}

struct Restore(bool);

impl Drop for Restore {
    fn drop(&mut self) {
        WHOLE.set(self.0);
    }
}

/// Text that may quote a long name, as an error shows it: each word or quoted name cut as
/// [`Brief`] cuts a name, and past 1 KB the two ends and how many lines went between them.
#[doc(hidden)]
#[must_use]
pub fn brief_message(text: impl fmt::Display) -> String {
    if WHOLE.get() {
        return text.to_string();
    }
    let mut out = Message::default();
    let _ = write!(out, "{text}");
    if let Some((at, lines)) = out.left {
        let count = if lines > 0 {
            format!(" {lines} more lines ...")
        } else {
            String::new()
        };
        out.text.insert_str(at, &format!("...{count}"));
    }
    out.text
}

#[derive(Default)]
struct Message {
    text: String,
    /// The bytes of the name being written, those left out too.
    name: usize,
    /// The quote that closes the name being written.
    quote: Option<char>,
    escaped: bool,
    /// Where the middle left out was, and the line ends it held.
    left: Option<(usize, usize)>,
}

impl fmt::Write for Message {
    fn write_str(&mut self, more: &str) -> fmt::Result {
        for c in more.chars() {
            // `</name>` and `'name'` are shown as written, their marks no part of the name.
            let ends = match self.quote {
                Some(quote) => {
                    "\n<>{}&".contains(c)
                        || (c == '/' && self.name == 0)
                        || (c == quote && !self.escaped)
                }
                None => {
                    c.is_whitespace()
                        || "\"'`<>{}&;:,()[]%$".contains(c)
                        || (c == '/' && self.name == 0)
                }
            };
            self.escaped = c == '\\' && !self.escaped;
            self.quote = match self.quote {
                Some(quote) if c != '\n' && !(ends && c == quote) => Some(quote),
                None if matches!(c, '"' | '`') => Some(c),
                _ => None,
            };
            let before = if ends { 0 } else { self.name };
            self.name = if ends { 0 } else { before + c.len_utf8() };
            if self.name <= NAME {
                self.text.push(c);
            } else if before <= NAME {
                self.text.push_str("...");
            }
            // Room for the count once a middle is left out.
            let most = if self.left.is_some() { 980 } else { 1024 };
            if self.text.len() > most {
                let (head, lines) = self
                    .left
                    .unwrap_or_else(|| (self.text.floor_char_boundary(END), 0));
                let tail = self.text.ceil_char_boundary(self.text.len() - END);
                let more = self.text.drain(head..tail).filter(|&c| c == '\n').count();
                self.left = Some((head, lines + more));
            }
        }
        Ok(())
    }
}

/// A failure that reports its [`ErrorClass`].
pub trait Classify {
    /// The class of this failure.
    fn class(&self) -> ErrorClass;
}

impl Classify for crate::sub::core::Miss {
    /// [`ErrorClass::Type`] for a step into a value that isn't an object.
    fn class(&self) -> ErrorClass {
        match self {
            Self::MissingRoot | Self::MissingField => ErrorClass::Missing,
            Self::WrongParentType => ErrorClass::Type,
            Self::Malformed => ErrorClass::Malformed,
            Self::Refused => ErrorClass::Refused,
        }
    }
}

impl Classify for crate::sub::core::path::PathError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::Empty | Self::Syntax { .. } => ErrorClass::Malformed,
            Self::TooManyParts { .. } => ErrorClass::Limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use super::{Brief, Classify, ErrorClass, brief_message, whole_names};
    use crate::sub::core::Miss;
    use crate::sub::core::path::PathError;

    #[test]
    fn every_class_has_its_own_word() {
        let words: Vec<&str> = ErrorClass::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            words,
            [
                "malformed",
                "missing",
                "limit",
                "type",
                "range",
                "refused",
                "state",
                "external"
            ]
        );
        assert_eq!(ErrorClass::Limit.to_string(), "limit");
    }

    #[test]
    fn a_long_name_is_cut_on_a_character() {
        let long = "n".repeat(64);
        for (name, shown) in [
            (String::new(), String::new()),
            (long.clone(), long.clone()),
            (format!("{long}n"), format!("{long}...")),
            (
                long[1..].to_owned() + "\u{e9}n",
                long[1..].to_owned() + "...",
            ),
        ] {
            assert_eq!(Brief(&name).to_string(), shown);
            for (open, close) in [
                ("a ", " b"),
                ("\"", "\": b"),
                ("%{", "}"),
                ("&", ";"),
                ("`", "`"),
            ] {
                let message = brief_message(format_args!("{open}{name}{close}"));
                assert_eq!(message, format!("{open}{shown}{close}"));
            }
            // Cut once, however often it is shown.
            let once = format!("no {:?} here", Brief(&name));
            assert_eq!(brief_message(&once), once);
            assert_eq!(whole_names(|| format!("{}", Brief(&name))), name);
            assert_eq!(whole_names(|| brief_message(&name)), name);
            let panicked = std::panic::catch_unwind(|| {
                whole_names::<()>(|| std::panic::resume_unwind(Box::new(())));
            });
            assert!(panicked.is_err());
            assert_eq!(Brief(&name).to_string(), shown);
        }
        let spaced = "n \\\"".repeat(20);
        assert_eq!(
            brief_message(format_args!("\"{spaced}\" is no key")),
            format!("\"{}...\" is no key", &spaced[..64])
        );
        assert_eq!(
            format!("{:?}", Brief(long.clone() + "n")),
            format!("{long:?}...")
        );
    }

    #[test]
    fn a_long_message_leaves_out_its_middle_alone() {
        let tail = " ".repeat(337) + "END";
        for (width, lines) in (0..5).flat_map(|width| [(width, 400), (width, 3_000)]) {
            let head = " ".repeat(340 - width);
            // A character across the cut goes with the middle.
            let text = brief_message(format!("{head}\u{1f600}{}{tail}", "\n".repeat(lines)));
            let head = if width == 4 { head + "\u{1f600}" } else { head };
            let rest = text.strip_prefix(&(head + "... ")).unwrap();
            let (count, rest) = rest.split_once(" more lines ...").unwrap();
            let shown = rest.matches('\n').count();
            assert_eq!(count.parse::<usize>().unwrap() + shown, lines, "{width}");
            assert!(rest.ends_with(&tail), "{width}: {text}");
        }
        let fits = "a ".repeat(512);
        assert_eq!(brief_message(&fits), fits);
    }

    #[test]
    fn a_long_message_keeps_its_ends_however_it_is_written() {
        for pieces in 1..100 {
            // Writes on whatever each write returns, as a formatter may.
            let text = brief_message(fmt::from_fn(|f| {
                for i in 0..pieces {
                    let _ = write!(f, "part\u{e9}{i} ");
                    let _ = f.write_str(&"\u{e9}".repeat(100));
                }
                f.write_str(" and why")
            }));
            assert!(text.starts_with("part\u{e9}0 "), "{text}");
            assert!(text.ends_with(" and why"), "{text}");
            assert!(text.capacity() <= 4096 && text.len() <= 1024, "{text}");
        }
    }

    #[test]
    fn each_core_failure_has_its_class() {
        let rows: [(&dyn Classify, ErrorClass); 8] = [
            (&Miss::MissingRoot, ErrorClass::Missing),
            (&Miss::MissingField, ErrorClass::Missing),
            (&Miss::WrongParentType, ErrorClass::Type),
            (&Miss::Malformed, ErrorClass::Malformed),
            (&Miss::Refused, ErrorClass::Refused),
            (&PathError::Empty, ErrorClass::Malformed),
            (
                &PathError::Syntax {
                    offset: 0,
                    reason: "x",
                },
                ErrorClass::Malformed,
            ),
            (&PathError::TooManyParts { parts: 99 }, ErrorClass::Limit),
        ];
        for (failure, class) in rows {
            assert_eq!(failure.class(), class);
        }
    }
}
