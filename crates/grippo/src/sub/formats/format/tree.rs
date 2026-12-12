// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/tree.rs
// Purpose:   The field writer the tree-shaped formats share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Writes a document of maps, lists and scalars as `ndjson` writes a JSON
//! record: a nested key joins its parents with `.`, a list writes each element
//! under its own key, and a key holding `.`, `[`, `]` or `"` is quoted.
//!
//! It holds the bounds `ndjson` holds: 64 containers deep, the root counted,
//! and the name bytes a record writes. A document that fails anywhere leaves
//! the sink as it was.

use super::NameBudget;
use crate::sub::parser::parse::{FieldSink, FieldValue, ParseError, SinkMark};

/// Containers a document may nest, the root counted as the first.
pub const MAX_DEPTH: usize = 64;

/// A document's walk into a sink. Each value call takes the name part its
/// value goes under, from `path::key_part`, or `None` for an element of a
/// list at the root, which writes no field.
pub struct Tree<'s, 'a> {
    out: &'s mut dyn FieldSink<'a>,
    mark: SinkMark,
    /// Containers open, the root counted.
    depth: usize,
    /// Bytes of the prefixes this walk has pushed.
    prefix: usize,
    names: NameBudget,
}

impl<'s, 'a> Tree<'s, 'a> {
    /// A walk into `out` for a document of `len` bytes.
    pub fn new(out: &'s mut dyn FieldSink<'a>, len: usize) -> Self {
        let mark = out.mark();
        Self {
            out,
            mark,
            depth: 0,
            prefix: 0,
            names: NameBudget::new(len),
        }
    }

    /// `name`, charged to the name budget with the prefix it sits under.
    const fn charged<'n>(&mut self, name: Option<&'n str>) -> Result<Option<&'n str>, ParseError> {
        match name {
            Some(name) if !self.names.charge(self.prefix + name.len()) => Err(ParseError::Limit {
                what: "field names longer in total than the document allows",
            }),
            _ => Ok(name),
        }
    }

    /// Write `value` under `name`.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    pub fn scalar(&mut self, name: Option<&str>, value: FieldValue<'a>) -> Result<(), ParseError> {
        if let Some(name) = self.charged(name)? {
            self.out.field(name, value);
        }
        Ok(())
    }

    /// Write `number` under `name`, held as a number.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(
        feature = "format-yaml",
        feature = "format-msgpack",
        feature = "format-toml",
        feature = "format-protobuf"
    ))]
    pub fn number(
        &mut self,
        name: Option<&str>,
        number: crate::sub::core::number::Number,
    ) -> Result<(), ParseError> {
        if let Some(name) = self.charged(name)? {
            self.out.number(name, number);
        }
        Ok(())
    }

    /// Write `bytes` under `name`, which the sink copies if it keeps it.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(feature = "format-toml", feature = "format-protobuf"))]
    pub fn copy(
        &mut self,
        name: Option<&str>,
        bytes: &[u8],
        hint: crate::sub::parser::parse::Hint,
    ) -> Result<(), ParseError> {
        if let Some(name) = self.charged(name)? {
            self.out.field_copy(name, bytes, hint);
        }
        Ok(())
    }

    /// Write the value `fill` appends to the sink's buffer under `name`.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(feature = "format-toml", feature = "format-protobuf"))]
    pub fn with(
        &mut self,
        name: Option<&str>,
        hint: crate::sub::parser::parse::Hint,
        len_hint: usize,
        fill: &mut dyn FnMut(&mut Vec<u8>),
    ) -> Result<(), ParseError> {
        if let Some(name) = self.charged(name)? {
            self.out.field_with(name, hint, len_hint, fill);
        }
        Ok(())
    }

    /// Run `body` one container deeper.
    fn deeper(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        if self.depth >= MAX_DEPTH {
            return Err(ParseError::Limit {
                what: "a document nested deeper than 64 levels",
            });
        }
        self.depth += 1;
        let result = body(self);
        self.depth -= 1;
        result
    }

    /// Run `body` for a map under `name`: its entries' names join `name` with
    /// `.`. Every prefix it pushes is popped whatever `body` returns.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`], or `body`'s error.
    pub fn map(
        &mut self,
        name: Option<&str>,
        body: impl FnOnce(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        self.deeper(|tree| {
            let Some(name) = name else {
                return body(tree);
            };
            tree.out.push_prefix(name);
            tree.out.push_prefix(".");
            tree.prefix += name.len() + 1;
            let result = body(tree);
            tree.out.pop_prefix();
            tree.out.pop_prefix();
            tree.prefix -= name.len() + 1;
            result
        })
    }

    /// Run `body` for a list, which writes each element under the list's own
    /// name.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`], or `body`'s error.
    pub fn list(
        &mut self,
        body: impl FnOnce(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        self.deeper(body)
    }

    /// The walk's outcome: on an error the sink is rolled back.
    ///
    /// # Errors
    ///
    /// `result`'s error.
    pub fn finish(self, result: Result<(), ParseError>) -> Result<(), ParseError> {
        if result.is_err() {
            self.out.rollback(self.mark);
        }
        result
    }
}
