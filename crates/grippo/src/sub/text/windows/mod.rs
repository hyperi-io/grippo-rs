// Project:   grippo
// File:      crates/grippo/src/sub/text/windows/mod.rs
// Purpose:   A Windows command line split into arguments as the C runtime reads it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Windows command line split into arguments as the Microsoft C runtime
//! reads it, each argument a span of the line.
//!
//! [`argv`] gives the spans. [`normalized`] gives each span with its value,
//! the text the program receives, so a rule keyed on the value can't be
//! dodged by quoting: `-Pass"word"` reads as `-Password`. The rules are the
//! ones the C runtime has used since Visual C++ 2008, written up in
//! [Parsing C command-line arguments](https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments).
//! [`argv_as`] and [`normalized_as`] take [`PairCloses`] for a program that
//! reads `""` by the rule before that.
//!
//! The first argument is the program name and has its own rule. Only a
//! program that reads its line this way sees these values: cmd.exe, its
//! `^` escapes and `&` included, reads its own, and PowerShell reads command
//! text through [`powershell`].
//!
//! ```
//! use grippo::windows::normalized;
//!
//! let mut line = String::from(r#""C:\Tools\db.exe" -Pass"word" "hunter 2" --verbose"#);
//! let args: Vec<_> = normalized(&line).collect();
//! let secret = args
//!     .windows(2)
//!     .find(|pair| pair[0].value.eq_ignore_ascii_case("-password"))
//!     .map(|pair| pair[1].span.clone());
//! line.replace_range(secret.unwrap(), "[REDACTED]");
//! assert_eq!(line, r#""C:\Tools\db.exe" -Pass"word" [REDACTED] --verbose"#);
//! ```

use std::borrow::Cow;
use std::iter::{FusedIterator, repeat_n};
use std::marker::PhantomData;
use std::ops::Range;

pub mod powershell;

/// One argument: where it sits in the line, and the text the program gets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Arg<'a> {
    /// The argument as written, quotes and backslashes included, without the
    /// white space around it. The program name's span is empty when the line
    /// starts with white space.
    pub span: Range<usize>,
    /// The normalized form: the argument with its quoting read away. It
    /// borrows the line when the argument holds no `"`, and for
    /// [`powershell`] no other quote, dash or backtick to read either.
    pub value: Cow<'a, str>,
}

/// What `""` inside a quoted run reads as: [`Crt`] or [`PairCloses`]. The
/// rules agree on everything else, the program name's own rule included. It
/// is a type, so the default reading carries no check for the other.
pub trait ArgvRule: sealed::Sealed + Copy + Default + std::fmt::Debug + 'static {
    /// The pair closes the quoted run.
    #[doc(hidden)]
    const PAIR_CLOSES: bool;
}

/// The C runtime since Visual C++ 2008: `""` inside a quoted run is one
/// literal `"`, and the run stays open. `"a""b c"` is one argument, `a"b c`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Crt;

/// The doubled-quote rule before Visual C++ 2008, which Go's `os` package reads.
///
/// `""` inside a quoted run is one literal `"`, and the run closes: `"a""b c"`
/// is two arguments, `a"b` and `c`. The program name keeps the C runtime's own
/// rule: a `"` toggles, a backslash is literal, and the name ends at white
/// space outside quotes. Go reads the program name as any other argument,
/// which this doesn't.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PairCloses;

impl ArgvRule for Crt {
    const PAIR_CLOSES: bool = false;
}

impl ArgvRule for PairCloses {
    const PAIR_CLOSES: bool = true;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Crt {}
    impl Sealed for super::PairCloses {}
}

/// The arguments of a line as spans, the program name first. See [`argv`].
#[derive(Debug, Clone)]
pub struct Argv<'a, R: ArgvRule = Crt> {
    line: &'a str,
    pos: usize,
    program_done: bool,
    rule: PhantomData<R>,
}

/// The arguments of a line with their values. See [`normalized`].
#[derive(Debug, Clone)]
pub struct Normalized<'a, R: ArgvRule = Crt> {
    spans: Argv<'a, R>,
}

/// The spans of `line`'s arguments, read as the Microsoft C runtime reads them.
///
/// The first span is always the program name, and is empty for an empty line
/// or one that starts with a space or tab. Arguments are separated by spaces
/// and tabs only. A `"` opens and closes a quoted run, `\"` is a literal quote
/// and `""` inside a quoted run is one literal quote. A quoted run left open
/// at the end of the line takes the rest of it. Nothing is allocated.
#[must_use]
pub const fn argv(line: &str) -> Argv<'_> {
    argv_as(line)
}

/// The spans of `line`'s arguments read by `R`: `argv_as::<PairCloses>(line)`.
#[must_use]
pub const fn argv_as<R: ArgvRule>(line: &str) -> Argv<'_, R> {
    Argv {
        line,
        pos: 0,
        program_done: false,
        rule: PhantomData,
    }
}

/// The arguments of `line` with the values the program receives.
///
/// The spans are those of [`argv`]. Case isn't folded, so a rule that wants
/// `-PASSWORD` as well as `-Password` folds it.
#[must_use]
pub const fn normalized(line: &str) -> Normalized<'_> {
    normalized_as(line)
}

/// The arguments of `line` with their values, read by `R`:
/// `normalized_as::<PairCloses>(line)`.
#[must_use]
pub const fn normalized_as<R: ArgvRule>(line: &str) -> Normalized<'_, R> {
    Normalized {
        spans: argv_as(line),
    }
}

// One impl a rule, built in this crate: a generic impl that the caller's crate
// instantiates runs 1.7% more instructions on the default reading.
impl Iterator for Argv<'_, Crt> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        self.step()
    }
}

impl Iterator for Argv<'_, PairCloses> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        self.step()
    }
}

impl<'a> Iterator for Normalized<'a, Crt> {
    type Item = Arg<'a>;

    fn next(&mut self) -> Option<Arg<'a>> {
        self.step()
    }
}

impl<'a> Iterator for Normalized<'a, PairCloses> {
    type Item = Arg<'a>;

    fn next(&mut self) -> Option<Arg<'a>> {
        self.step()
    }
}

impl<R: ArgvRule> Argv<'_, R> {
    fn step(&mut self) -> Option<Range<usize>> {
        let bytes = self.line.as_bytes();
        if !self.program_done {
            self.program_done = true;
            self.pos = program_end(bytes);
            return Some(0..self.pos);
        }
        let mut start = self.pos;
        while matches!(bytes.get(start), Some(b' ' | b'\t')) {
            start += 1;
        }
        if start >= bytes.len() {
            self.pos = start;
            return None;
        }
        self.pos = arg_end::<R>(bytes, start);
        Some(start..self.pos)
    }
}

impl FusedIterator for Argv<'_, Crt> {}
impl FusedIterator for Argv<'_, PairCloses> {}

impl<'a, R: ArgvRule> Normalized<'a, R> {
    fn step(&mut self) -> Option<Arg<'a>> {
        let program = !self.spans.program_done;
        let span = self.spans.step()?;
        let raw = self.spans.line.get(span.clone())?;
        let value = if program {
            strip_quotes(raw)
        } else {
            decode_arg::<R>(raw)
        };
        Some(Arg { span, value })
    }
}

impl FusedIterator for Normalized<'_, Crt> {}
impl FusedIterator for Normalized<'_, PairCloses> {}

/// The end of the program name: the first space or tab outside quotes.
/// A backslash is never an escape here.
fn program_end(bytes: &[u8]) -> usize {
    let mut in_quotes = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b' ' | b'\t' if !in_quotes => return i,
            _ => {}
        }
    }
    bytes.len()
}

/// The end of the argument starting at `start`, a byte that isn't white space.
fn arg_end<R: ArgvRule>(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut in_quotes = false;
    loop {
        let mut slashes = 0_usize;
        while bytes.get(i) == Some(&b'\\') {
            i += 1;
            slashes += 1;
        }
        if bytes.get(i) == Some(&b'"') && slashes.is_multiple_of(2) {
            if in_quotes && bytes.get(i + 1) == Some(&b'"') {
                i += 1;
                in_quotes = !R::PAIR_CLOSES;
            } else {
                in_quotes = !in_quotes;
            }
        }
        match bytes.get(i) {
            None => return i,
            Some(b' ' | b'\t') if !in_quotes => return i,
            Some(_) => i += 1,
        }
    }
}

fn strip_quotes(raw: &str) -> Cow<'_, str> {
    if raw.contains('"') {
        Cow::Owned(raw.replace('"', ""))
    } else {
        Cow::Borrowed(raw)
    }
}

/// An argument's value. Backslashes count only in front of a `"`: 2n of them
/// make n and a quote that toggles, 2n + 1 make n and a literal `"`.
fn decode_arg<R: ArgvRule>(raw: &str) -> Cow<'_, str> {
    if !raw.contains('"') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();
    loop {
        let mut slashes = 0_usize;
        while chars.next_if_eq(&'\\').is_some() {
            slashes += 1;
        }
        if chars.next_if_eq(&'"').is_some() {
            out.extend(repeat_n('\\', slashes / 2));
            if slashes % 2 == 1 || (in_quotes && chars.next_if_eq(&'"').is_some()) {
                out.push('"');
                if R::PAIR_CLOSES && slashes.is_multiple_of(2) {
                    in_quotes = false;
                }
            } else {
                in_quotes = !in_quotes;
            }
        } else {
            out.extend(repeat_n('\\', slashes));
            let Some(c) = chars.next() else {
                return Cow::Owned(out);
            };
            out.push(c);
        }
    }
}

#[cfg(test)]
mod tests;
