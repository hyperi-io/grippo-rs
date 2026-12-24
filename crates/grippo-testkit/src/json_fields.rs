// Project:   grippo
// File:      crates/grippo-testkit/src/json_fields.rs
// Purpose:   A JSON object record's fields read with serde_json, for picking bench inputs
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A JSON record's fields as grippo's NDJSON reader writes them by default, read with `serde_json`.
//!
//! The reader under test plays no part, so a bench picks the same records, keys and counts
//! whatever the build does with them.
//!
//! Nested keys are a field's keys, and `null` writes nothing. An array of two or more scalars and
//! no `null` is one field an element under its key. Any other array, and an empty object below the
//! root, is one field.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

/// The deepest nesting the reader takes, the root object counted.
const READER_DEPTH: usize = 64;

/// What a field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    String,
    Number,
    Bool,
    Array,
    /// An empty object.
    Object,
}

/// One field of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The keys from the record's top level down to the field.
    pub keys: Vec<String>,
    pub kind: Kind,
    /// A string's text unescaped, and any other value's JSON text as written.
    pub text: String,
}

impl Field {
    /// The record's top-level key the field sits under.
    #[must_use]
    pub fn top(&self) -> &str {
        &self.keys[0]
    }

    /// The keys joined with `.`.
    #[must_use]
    pub fn path(&self) -> String {
        self.keys.join(".")
    }

    /// Whether the field is a member of the top-level object itself.
    #[must_use]
    pub const fn is_top(&self) -> bool {
        self.keys.len() == 1
    }
}

/// The fields of a record in document order, or `None` for a record the reader refuses.
///
/// The reader refuses a record that isn't a JSON object starting at its first byte, nests past
/// its depth or writes more name bytes than it allows. A record with a byte order mark or a
/// number past `f64` has none either, as other readers a bench compares fail on it.
#[must_use]
pub fn fields(bytes: &[u8]) -> Option<Vec<Field>> {
    if bytes.first() != Some(&b'{') || depth(bytes) > READER_DEPTH {
        return None;
    }
    serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let mut out = Out {
        fields: Vec::new(),
        names: bytes.len().saturating_mul(16).max(1 << 20),
    };
    push_members(members(bytes)?, &[], &mut out)?;
    Some(out.fields)
}

/// The fields read, and the name bytes the rest may write.
struct Out {
    fields: Vec<Field>,
    names: usize,
}

impl Out {
    /// A name is charged at most 3 times its bytes and 5 more a key, quoting included.
    fn push(&mut self, keys: &[String], kind: Kind, text: String) -> Option<()> {
        let path = keys.iter().map(|k| k.len() + 1).sum::<usize>() - 1;
        self.names = self.names.checked_sub(3 * path + 5 * keys.len())?;
        let keys = keys.to_vec();
        self.fields.push(Field { keys, kind, text });
        Some(())
    }
}

/// A JSON object's members in document order, repeated keys included, each value as its JSON
/// text.
#[must_use]
pub fn members(bytes: &[u8]) -> Option<Vec<(String, &RawValue)>> {
    let members: Members<'_> = serde_json::from_slice(bytes).ok()?;
    Some(members.0)
}

/// Whether every field is a member of the top-level object under a key with no `.`.
#[must_use]
pub fn is_flat(fields: &[Field]) -> bool {
    fields.iter().all(|f| f.is_top() && !f.top().contains('.'))
}

fn push_members(list: Vec<(String, &RawValue)>, above: &[String], out: &mut Out) -> Option<()> {
    for (key, raw) in list {
        let mut keys = above.to_vec();
        keys.push(key);
        let text = raw.get();
        match text.as_bytes().first()? {
            b'{' => {
                let inner = members(text.as_bytes())?;
                if inner.is_empty() {
                    out.push(&keys, Kind::Object, text.to_owned())?;
                } else {
                    push_members(inner, &keys, out)?;
                }
            }
            b'[' => push_array(&keys, text, out)?,
            b'n' => {}
            _ => push_scalar(&keys, text, out)?,
        }
    }
    Some(())
}

/// Two or more strings, numbers or bools and nothing else as one field each, else the array whole.
fn push_array(keys: &[String], text: &str, out: &mut Out) -> Option<()> {
    let items: Vec<&RawValue> = serde_json::from_str(text).ok()?;
    let scalars = items
        .iter()
        .all(|item| !item.get().starts_with(['{', '[', 'n']));
    if scalars && items.len() >= 2 {
        (items.iter()).try_for_each(|item| push_scalar(keys, item.get(), out))
    } else {
        out.push(keys, Kind::Array, text.to_owned())
    }
}

/// A string, number or bool as a field.
fn push_scalar(keys: &[String], text: &str, out: &mut Out) -> Option<()> {
    let (kind, text) = match text.as_bytes().first()? {
        b'"' => (Kind::String, serde_json::from_str(text).ok()?),
        b't' | b'f' => (Kind::Bool, text.to_owned()),
        _ => (Kind::Number, text.to_owned()),
    };
    out.push(keys, kind, text)
}

/// The deepest nesting of objects and arrays, outside strings.
fn depth(bytes: &[u8]) -> usize {
    let (mut level, mut deepest) = (0_usize, 0_usize);
    let (mut in_string, mut escaped) = (false, false);
    for &b in bytes {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                level += 1;
                deepest = deepest.max(level);
            }
            b'}' | b']' => level = level.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// An object's members in document order, each value left as its JSON text.
struct Members<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Ordered;
        impl<'de> Visitor<'de> for Ordered {
            type Value = Members<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members<'de>, A::Error> {
                let mut members = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    members.push((key, map.next_value()?));
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(json: &str) -> Vec<(String, Kind, String)> {
        fields(json.as_bytes())
            .unwrap()
            .into_iter()
            .map(|f| (f.path(), f.kind, f.text))
            .collect()
    }

    fn want(rows: &[(&str, Kind, &str)]) -> Vec<(String, Kind, String)> {
        rows.iter()
            .map(|(p, k, t)| ((*p).to_owned(), *k, (*t).to_owned()))
            .collect()
    }

    #[test]
    fn fields_as_the_reader_writes_them() {
        let cases: &[(&str, &[(&str, Kind, &str)])] = &[
            (
                r#"{"z":1,"a":{"y":"x\"y","n":null},"e":{},"t":true,"f":1.50e3}"#,
                &[
                    ("z", Kind::Number, "1"),
                    ("a.y", Kind::String, "x\"y"),
                    ("e", Kind::Object, "{}"),
                    ("t", Kind::Bool, "true"),
                    ("f", Kind::Number, "1.50e3"),
                ],
            ),
            (
                r#"{"s":["a",false,2],"z":[1,null],"o":[1,{"c":2}],"one":[1],"none":[]}"#,
                &[
                    ("s", Kind::String, "a"),
                    ("s", Kind::Bool, "false"),
                    ("s", Kind::Number, "2"),
                    ("z", Kind::Array, "[1,null]"),
                    ("o", Kind::Array, r#"[1,{"c":2}]"#),
                    ("one", Kind::Array, "[1]"),
                    ("none", Kind::Array, "[]"),
                ],
            ),
            (r#"{"n":null,"m":{"x":null}}"#, &[]),
        ];
        for (json, expected) in cases {
            assert_eq!(rows(json), want(expected), "{json}");
        }
    }

    #[test]
    fn records_the_reader_refuses_have_no_fields() {
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(64), "]".repeat(64));
        let deepest = format!("{{\"a\":{}1{}}}", "[".repeat(63), "]".repeat(63));
        let named = format!("{{\"{}\":[0{}]}}", "k".repeat(100), ",0".repeat(20_000));
        for bad in [
            "[1,2]",
            "\"s\"",
            "3",
            "{\"a\":",
            "{} x",
            "",
            " {}",
            "{\"f\":1e999}",
            "{\"o\":[{\"f\":-1e999}]}",
            deep.as_str(),
            named.as_str(),
        ] {
            assert!(fields(bad.as_bytes()).is_none(), "{bad:.40}");
        }
        assert!(fields(deepest.as_bytes()).is_some());
        // The names stop at their limit: 4,096 copies of this one are 16 MiB.
        let long = format!("{{\"{}\":[0{}]}}", "k".repeat(4096), ",0".repeat(4095));
        let (read, held) = crate::alloc::peak_of(|| fields(long.as_bytes()));
        assert!(read.is_none() && held < 4 << 20, "{held} bytes held");
        assert_eq!(fields(b"{}"), Some(Vec::new()));
        assert!(fields(b"\xEF\xBB\xBF{\"a\":1}").is_none());
    }

    #[test]
    fn flat_and_top() {
        let nested = fields(br#"{"a":1,"b":{"c":2}}"#).unwrap();
        assert!(!is_flat(&nested));
        assert_eq!(nested[1].top(), "b");
        assert!(is_flat(&fields(br#"{"a":1,"b":[{"c":2}]}"#).unwrap()));
        assert!(!is_flat(&fields(br#"{"a.b":1}"#).unwrap()));
    }
}
