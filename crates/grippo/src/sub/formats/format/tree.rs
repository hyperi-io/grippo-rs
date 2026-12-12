// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/tree.rs
// Purpose:   The field writer the tree-shaped formats share
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Writes a document of maps, lists and scalars as `ndjson` writes a JSON
//! record: a nested key joins its parents with `.`, a list of two or more
//! scalars writes each element under its own key, and a key holding `.`, `[`,
//! `]` or `"` is quoted. Any other list below the root, and an empty map below
//! it, is one JSON field, since names alone can't keep its elements apart.
//!
//! It holds the bounds `ndjson` holds: 64 containers deep, the root counted,
//! and the name bytes a record writes. A document that fails anywhere leaves
//! the sink as it was.

use std::borrow::Cow;

use super::NameBudget;
use crate::sub::core::number::{Number, NumberText, number_from_hint};
use crate::sub::core::path::key_part;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, SinkMark};

/// Containers a document may nest, the root counted as the first.
pub const MAX_DEPTH: usize = 64;

/// One open container.
#[derive(Debug)]
enum Open {
    /// A map, the key its next value goes under once that key is read, the
    /// name it pushed as a prefix, if it pushed one, and whether it held a key.
    Map {
        key: Option<String>,
        pushed: Option<String>,
        held: bool,
    },
    /// A list, whose elements go under `key`, or under no name at the root.
    List { key: Option<String> },
}

/// A list below the root, written as JSON text as it is read.
struct Whole {
    /// The field the text goes under.
    name: String,
    text: Vec<u8>,
    /// The closing bracket of each container open in the text.
    closers: Vec<u8>,
    /// While the list may still be written element by element: where its
    /// fields start, the name budget there, and its elements so far.
    list: Option<(SinkMark, NameBudget, usize)>,
}

impl Whole {
    /// Start the next value of the text.
    fn value(&mut self) {
        if !matches!(self.text.last(), Some(b'[' | b'{' | b':')) {
            self.text.push(b',');
        }
    }

    /// Append a scalar the parser saw as `hint`.
    fn scalar(&mut self, bytes: &[u8], hint: Hint) {
        self.value();
        match hint {
            Hint::Json => self.text.extend_from_slice(bytes),
            Hint::Bool if matches!(bytes, b"true" | b"false") => {
                self.text.extend_from_slice(bytes);
            }
            _ => match number_from_hint(bytes, hint) {
                Some(number) => self.number(number),
                None => json_string(&mut self.text, bytes),
            },
        }
    }

    /// Append `number`, as a string when it is a float JSON has no number
    /// for.
    fn number(&mut self, number: Number) {
        match number {
            Number::Float(f) if !f.is_finite() => {
                json_string(&mut self.text, f.to_string().as_bytes());
            }
            _ => self.text.extend_from_slice(NumberText::new().write(number)),
        }
    }
}

/// `bytes` as a JSON string, invalid UTF-8 replaced.
fn json_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    serde_json::to_writer(&mut *out, &*text)
        .unwrap_or_else(|_| unreachable!("invariant: a str is always JSON"));
}

/// A document's walk into a sink.
pub struct Tree<'s, 'a> {
    out: &'s mut dyn FieldSink<'a>,
    mark: SinkMark,
    open: Vec<Open>,
    /// Bytes of the prefixes this walk has pushed.
    prefix: usize,
    names: NameBudget,
    whole: Option<Whole>,
}

impl<'s, 'a> Tree<'s, 'a> {
    /// A walk into `out` for a document of `len` bytes.
    pub fn new(out: &'s mut dyn FieldSink<'a>, len: usize) -> Self {
        let mark = out.mark();
        Self {
            out,
            mark,
            open: Vec::new(),
            prefix: 0,
            names: NameBudget::new(len),
            whole: None,
        }
    }

    /// The next value's key, in the map that is open.
    pub fn key(&mut self, key: Cow<'_, str>) {
        if let Some(whole) = &mut self.whole {
            if whole.text.last() != Some(&b'{') {
                whole.text.push(b',');
            }
            json_string(&mut whole.text, key.as_bytes());
            whole.text.push(b':');
        } else if let Some(Open::Map {
            key: slot, held, ..
        }) = self.open.last_mut()
        {
            *slot = Some(key_part(key).into_owned());
            *held = true;
        }
    }

    /// The name part the next value goes under, taken from its map.
    fn take_name(&mut self) -> Option<String> {
        match self.open.last_mut() {
            Some(Open::Map { key, .. }) => key.take(),
            Some(Open::List { key }) => key.clone(),
            None => None,
        }
    }

    /// Charge a name of `len` bytes under the pushed prefixes.
    const fn charge(&mut self, len: usize) -> Result<(), ParseError> {
        if self.names.charge(self.prefix + len) {
            Ok(())
        } else {
            Err(ParseError::Limit {
                what: "field names longer in total than the document allows",
            })
        }
    }

    /// The name of the next value, charged to the name budget. `None` when it
    /// has none, such as an element of a list at the root.
    fn named(&mut self) -> Result<Option<String>, ParseError> {
        let Some(name) = self.take_name() else {
            return Ok(None);
        };
        self.charge(name.len())?;
        Ok(Some(name))
    }

    /// Hand the next value to the list read whole, if one is open. `true` when
    /// the sink takes the value as well, as the next element of a list still
    /// written element by element.
    fn hand_to_whole(&mut self, append: impl FnOnce(&mut Whole)) -> bool {
        let Some(whole) = &mut self.whole else {
            return true;
        };
        append(whole);
        match &mut whole.list {
            Some((_, _, elements)) => {
                *elements += 1;
                true
            }
            None => false,
        }
    }

    /// Take back the fields the open list wrote element by element: from here
    /// it is read whole.
    fn read_whole(&mut self) {
        if let Some(whole) = &mut self.whole
            && let Some((mark, names, _)) = whole.list.take()
        {
            self.out.rollback(mark);
            self.names = names;
        }
    }

    /// Write `value` as the next value.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    pub fn scalar(&mut self, value: FieldValue<'a>) -> Result<(), ParseError> {
        if self.hand_to_whole(|whole| whole.scalar(&value.bytes, value.hint))
            && let Some(name) = self.named()?
        {
            self.out.field(&name, value);
        }
        Ok(())
    }

    /// Write `number` as the next value, held as a number.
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
    pub fn number(&mut self, number: Number) -> Result<(), ParseError> {
        self.number_as(number, |whole| whole.number(number))
    }

    /// Write a 64-bit integer as the next value, held as a number, which JSON
    /// text holds as a string, as protobuf's JSON mapping writes it.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(feature = "format-protobuf")]
    pub fn wide_number(&mut self, number: Number) -> Result<(), ParseError> {
        self.number_as(number, |whole| {
            json_string(&mut whole.text, NumberText::new().write(number));
        })
    }

    /// Write `number`, which `append` writes into a list read whole.
    #[cfg(any(
        feature = "format-yaml",
        feature = "format-msgpack",
        feature = "format-toml",
        feature = "format-protobuf"
    ))]
    fn number_as(
        &mut self,
        number: Number,
        append: impl FnOnce(&mut Whole),
    ) -> Result<(), ParseError> {
        if self.hand_to_whole(|whole| {
            whole.value();
            append(whole);
        }) && let Some(name) = self.named()?
        {
            self.out.number(&name, number);
        }
        Ok(())
    }

    /// Write `bytes` as the next value, which the sink copies if it keeps it.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    #[cfg(any(feature = "format-toml", feature = "format-protobuf"))]
    pub fn copy(&mut self, bytes: &[u8], hint: Hint) -> Result<(), ParseError> {
        if self.hand_to_whole(|whole| whole.scalar(bytes, hint))
            && let Some(name) = self.named()?
        {
            self.out.field_copy(&name, bytes, hint);
        }
        Ok(())
    }

    /// Skip the next value, a null, which a list read whole keeps.
    #[cfg(any(feature = "format-yaml", feature = "format-msgpack"))]
    pub fn skip(&mut self) {
        self.read_whole();
        if let Some(whole) = &mut self.whole {
            whole.value();
            whole.text.extend_from_slice(b"null");
        } else {
            self.take_name();
        }
    }

    fn deeper(&self) -> Result<(), ParseError> {
        let inner = self
            .whole
            .as_ref()
            .map_or(0, |whole| whole.closers.len().saturating_sub(1));
        if self.open.len() + inner >= MAX_DEPTH {
            return Err(ParseError::Limit {
                what: "a document nested deeper than 64 levels",
            });
        }
        Ok(())
    }

    /// Open a container, `open` and `close` its brackets, in the list read
    /// whole, if one is open. `true` when it took the container.
    fn open_in_whole(&mut self, open: u8, close: u8) -> bool {
        self.read_whole();
        let Some(whole) = &mut self.whole else {
            return false;
        };
        whole.value();
        whole.text.push(open);
        whole.closers.push(close);
        true
    }

    /// Open a map as the next value.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`].
    pub fn open_map(&mut self) -> Result<(), ParseError> {
        self.deeper()?;
        if self.open_in_whole(b'{', b'}') {
            return Ok(());
        }
        let pushed = self.take_name().inspect(|name| {
            self.out.push_prefix(name);
            self.out.push_prefix(".");
            self.prefix += name.len() + 1;
        });
        self.open.push(Open::Map {
            key: None,
            pushed,
            held: false,
        });
        Ok(())
    }

    /// Open a list as the next value. At the root its elements have no name
    /// and write nothing.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past [`MAX_DEPTH`] or the name budget.
    pub fn open_list(&mut self) -> Result<(), ParseError> {
        self.deeper()?;
        if self.open_in_whole(b'[', b']') {
            return Ok(());
        }
        let key = self.take_name();
        if let Some(name) = &key {
            self.whole = Some(Whole {
                name: name.clone(),
                text: vec![b'['],
                closers: vec![b']'],
                list: Some((self.out.mark(), self.names, 0)),
            });
        }
        self.open.push(Open::List { key });
        Ok(())
    }

    /// Close the container opened last.
    ///
    /// # Errors
    ///
    /// [`ParseError::Limit`] past the name budget.
    pub fn close(&mut self) -> Result<(), ParseError> {
        if let Some(whole) = &mut self.whole {
            if let Some(closer) = whole.closers.pop() {
                whole.text.push(closer);
            }
            if !whole.closers.is_empty() {
                return Ok(());
            }
            self.open.pop();
            if let Some(whole) = self.whole.take() {
                self.write_whole(whole)?;
            }
            return Ok(());
        }
        if let Some(Open::Map {
            pushed: Some(name),
            held,
            ..
        }) = self.open.pop()
        {
            self.out.pop_prefix();
            self.out.pop_prefix();
            self.prefix -= name.len() + 1;
            if !held {
                self.charge(name.len())?;
                self.out
                    .field(&name, FieldValue::borrowed(b"{}", Hint::Json));
            }
        }
        Ok(())
    }

    /// Write a closed list: kept as written when it wrote two or more
    /// scalars element by element, else as its one JSON field.
    fn write_whole(&mut self, whole: Whole) -> Result<(), ParseError> {
        match whole.list {
            Some((_, _, elements)) if elements >= 2 => {}
            list => {
                if let Some((mark, names, _)) = list {
                    self.out.rollback(mark);
                    self.names = names;
                }
                self.charge(whole.name.len())?;
                self.out
                    .field(&whole.name, FieldValue::owned(whole.text, Hint::Json));
            }
        }
        Ok(())
    }

    /// The walk's outcome: on an error every prefix it pushed is popped and
    /// the sink rolled back.
    ///
    /// # Errors
    ///
    /// `result`'s error.
    pub fn finish(mut self, result: Result<(), ParseError>) -> Result<(), ParseError> {
        while let Some(open) = self.open.pop() {
            if let Open::Map {
                pushed: Some(_), ..
            } = open
            {
                self.out.pop_prefix();
                self.out.pop_prefix();
            }
        }
        if result.is_err() {
            self.out.rollback(self.mark);
        }
        result
    }
}
