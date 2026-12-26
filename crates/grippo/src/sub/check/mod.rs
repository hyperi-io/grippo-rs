// Project:   grippo
// File:      crates/grippo/src/sub/check/mod.rs
// Purpose:   What a check of a developer's own part found, and how it reads
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The checks grippo's own fields pass, for a field or a CEL function of your
//! own, run in your own tests.

#![forbid(unsafe_code)]

mod field;
#[cfg(feature = "expr-cel")]
mod function;
#[cfg(test)]
mod tests;

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub use field::field;
#[cfg(feature = "expr-cel")]
pub use function::function;

/// What a check found. [`Report::require`] makes a test of it, and it prints
/// for a person to read.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
#[must_use = "a report nobody reads checks nothing: call `require`"]
pub struct Report {
    /// The part's name.
    pub name: String,
    /// Each broken rule once, with the first text that broke it, the place in
    /// it, what was expected and what came back.
    pub problems: Vec<String>,
    /// What never fails a check and is worth a look.
    pub notes: Vec<String>,
}

impl Report {
    fn new(name: &str) -> Self {
        let name = name.to_owned();
        Self {
            name,
            ..Self::default()
        }
    }

    fn broke(&mut self, rule: &str, text: impl AsRef<[u8]>, at: usize, want: &str, got: &str) {
        if !self.problems.iter().any(|p| p.starts_with(rule)) {
            let (line, rest) = (shown(text.as_ref()), shown(&text.as_ref()[at..]));
            self.problems.push(format!(
                "{rule}\n    in        {line}\n    at {at:<6} {rest}\n    expected  {want}\n    got       {got}"
            ));
        }
    }

    fn note(&mut self, note: &str, text: &[u8]) {
        if !self.notes.iter().any(|n| n.starts_with(note)) {
            self.notes.push(format!("{note} {}", shown(text)));
        }
    }

    /// Fails the test with the whole report when a rule was broken, and
    /// otherwise prints it to stderr, which `cargo test -- --nocapture` shows.
    ///
    /// # Panics
    ///
    /// When [`Report::problems`] holds any.
    #[track_caller]
    pub fn require(&self) {
        assert!(self.problems.is_empty(), "{self}");
        eprintln!("{self}");
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, broken rules: {}", self.name, self.problems.len())?;
        (self.problems.iter()).try_for_each(|p| write!(f, "\n  {p}"))?;
        (self.notes.iter()).try_for_each(|n| write!(f, "\n  note: {n}"))
    }
}

fn shown(text: &[u8]) -> String {
    let more = if text.len() > 120 { "..." } else { "" };
    format!("\"{}\"{more}", text[..text.len().min(120)].escape_ascii())
}

/// What `call` gives, unless it panics.
fn caught<T>(call: impl FnOnce() -> T) -> Result<T, String> {
    let call = catch_unwind(AssertUnwindSafe(call));
    call.map_err(|_| "a panic, printed above".to_owned())
}
