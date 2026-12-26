// Project:   grippo
// File:      crates/grippo/src/sub/expr/expr/mod.rs
// Purpose:   CEL predicates broken into grippo's primitives
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! CEL filter expressions lowered to prefix, suffix, substring, exact and
//! number checks over a [`crate::sub::expr::record::Record`], with no interpreter.
//!
//! The result is cel's, with each root field a variable holding that field's
//! value. Raw JSON bytes go straight to `eval`, and a raw line or a parser
//! chain's fields to `eval_record`. An expression outside the lowered subset is a [`RefusalError`]
//! naming the first form that left it, so the caller runs its interpreter.
//! With the `expr-cel` feature and [`Fallback::Cel`], grippo runs that
//! text on cel-rust itself, and [`Program::engine`] says which ran.
//!
//! ```
//! use grippo::expr::{Outcome, Program};
//!
//! let p = Program::compile(r#"event.dns.type == "query" || event.dns.type == "answer""#)?;
//! assert_eq!(p.eval(br#"{"event":{"dns":{"type":"answer"}}}"#), Outcome::True);
//! assert!(!p.matches(b"{}"));
//! # Ok::<(), grippo::expr::RefusalError>(())
//! ```

#[cfg(feature = "expr-cel")]
mod check;
#[cfg(feature = "expr-cel")]
mod fallback;
mod lex;
mod names;
#[cfg(feature = "expr-cel")]
mod own;
mod parse;
mod program;
#[cfg(all(feature = "expr-cel", feature = "semver"))]
mod semver;
mod set;
#[cfg(feature = "expr-cel")]
mod time;
#[cfg(feature = "expr-cel")]
mod tree;
mod value;
mod valued;

pub use crate::sub::core::Value;
#[cfg(feature = "expr-cel")]
pub use check::{Diag, Stats, check};
pub use names::{Call, Names, names};
#[cfg(feature = "expr-cel")]
pub use own::{CallError, FunctionError};
pub use parse::RefusalError;
pub use program::{Engine, Fallback, MAX_FIELDS, Options, Outcome, Program};
pub use set::{MAX_SET_FIELDS, ProgramSet, SetError};
#[cfg(feature = "expr-cel")]
pub use tree::{Literal, Node, NodeKind, Operator, parse};
pub use value::EvalError;
pub use valued::ValueProgram;

#[cfg(all(test, feature = "expr-cel"))]
pub(in crate::sub::expr) use fallback::parse as cel_parse;
#[cfg(test)]
mod cel_interpreter_tests;
#[cfg(test)]
mod tests;
