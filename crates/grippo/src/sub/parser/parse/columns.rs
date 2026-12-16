// Project:   grippo
// File:      crates/grippo/src/sub/parser/parse/columns.rs
// Purpose:   A header's column names, each written once as a field-name part
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The names a header line gives, each quoted once where a field name needs
//! it, so a record reads its names without scanning them again.

use std::borrow::Cow;

use crate::sub::core::path::key_part;

/// A header's names as field-name parts, held in one buffer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Columns {
    parts: String,
    ends: Box<[usize]>,
}

impl Columns {
    /// The parts of `names`, in order.
    #[must_use]
    pub fn new<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let names = names.into_iter();
        let (count, _) = names.size_hint();
        // About 8 bytes a name, and no growth for a header whose names read that short.
        let mut parts = String::with_capacity(count * 8);
        let mut ends = Vec::with_capacity(count);
        for name in names {
            parts.push_str(&key_part(Cow::Borrowed(name.as_ref())));
            ends.push(parts.len());
        }
        Self {
            parts,
            ends: ends.into_boxed_slice(),
        }
    }

    /// The number of names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether the header named nothing.
    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Column `i`'s name as a part: quoted when it holds `.`, `[`, `]` or `"`.
    #[must_use]
    pub fn part(&self, i: usize) -> Option<&str> {
        let end = *self.ends.get(i)?;
        let start = i.checked_sub(1).map_or(0, |j| self.ends[j]);
        self.parts.get(start..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_name_is_its_field_name_part() {
        let names = ["date", "cs(User-Agent)", "id.orig_h", "", "a\"b"];
        let columns = Columns::new(names);
        assert_eq!(columns.len(), names.len());
        for (i, name) in names.iter().enumerate() {
            assert_eq!(
                columns.part(i),
                Some(key_part(Cow::Borrowed(*name)).as_ref()),
                "{name}"
            );
        }
        assert_eq!(columns.part(names.len()), None);
        assert!(Columns::new(Vec::<String>::new()).is_empty());
    }
}
