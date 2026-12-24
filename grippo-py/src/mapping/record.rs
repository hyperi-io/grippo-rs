// Project:   grippo
// File:      grippo-py/src/mapping/record.rs
// Purpose:   A Mapping read in place by a CEL program, one lookup for each field it asks for
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A `Mapping` as grippo's [`Record`], so a program's own checks run on the
//! Python objects.
//!
//! Each value answers as the JSON `mapping_json` writes for it would. Only the
//! fields a program asks for are looked up, each once, so a value it never reads
//! can't raise.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::iter;

use grippo::expr::Value;
use grippo::path::same_bytes;
use grippo::record::{Json, Kind, Miss, PlainLiteral, Record};
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyDict, PyDictMethods, PyFloat, PyFloatMethods, PyInt,
    PyList, PyString, PyStringMethods, PyTuple,
};
use pyo3::{Bound, PyAny, PyErr, PyResult, Python};

use super::{Step, below, is_mapping, members, non_finite, write_json};
use crate::arguments::as_kind;
use crate::fields::readable;

/// What a lone surrogate reads as, in a key as in a value.
const REPLACED: char = '\u{FFFD}';

/// The most fields compared in turn. A larger filter's are searched by halves.
const IN_TURN: usize = 32;

/// The fields a program names, the record's root first, then by the field above and their text.
pub struct Keys(Box<[Key]>);

struct Key {
    text: Box<str>,
    /// What a `Mapping` is asked for, `None` for text only its own keys can be matched with.
    step: Option<Step>,
    /// How many keys down it sits.
    depth: usize,
    /// The place of the field it is below.
    above: usize,
}

impl Keys {
    /// The fields of `paths` and those above them, each once.
    pub fn of<'k>(py: Python<'_>, paths: impl Iterator<Item = &'k [String]>) -> Self {
        let paths: Vec<Vec<&str>> = paths
            .map(|path| path.iter().map(String::as_str).collect())
            .collect();
        let alone = paths.iter().filter(|path| path.len() == 1);
        let roots: BTreeSet<&str> = alone.map(|path| path[0]).collect();
        let mut fields = BTreeSet::from([(0, Vec::new())]);
        let mut add = |path: &[&'k str]| {
            fields.extend((1..=path.len()).map(|n| (n, path[..n].to_vec())));
        };
        for path in &paths {
            add(path);
            // The root key `a.b` is read as the start of `a.b.c`.
            for n in 2..path.len() {
                if let Some(root) = roots.get(&*path[..n].join(".")) {
                    add(&[&[*root], &path[n..]].concat());
                }
            }
        }
        let fields: Vec<_> = fields.into_iter().collect();
        let key = |(depth, path): &(usize, Vec<&str>)| {
            let (text, above) = path.split_last().unwrap_or((&"", &[]));
            let above = (depth.saturating_sub(1), above);
            Key {
                text: (*text).into(),
                step: (!text.contains(REPLACED))
                    .then(|| Step::Key(PyString::intern(py, text).unbind())),
                depth: *depth,
                above: fields.partition_point(|(n, path)| (*n, &path[..]) < above),
            }
        };
        Self(fields.iter().map(key).collect())
    }

    /// The field `text` below the one at `at`, and its place.
    #[inline]
    fn below(&self, at: usize, text: &str) -> Option<(usize, &Key)> {
        if self.0.len() <= IN_TURN {
            let same = |key: &Key| same_bytes(key.text.as_bytes(), text.as_bytes());
            let mut keys = self.0.iter().enumerate().skip(1);
            return keys.find(|(_, key)| key.above == at && same(key));
        }
        let keys = &self.0[1..];
        let i = keys.binary_search_by(|key| (key.above, &*key.text).cmp(&(at, text)));
        i.ok().map(|i| (i + 1, &keys[i]))
    }
}

/// The member of `parent` under `key`.
#[inline]
fn member<'py>(parent: &Bound<'py, PyAny>, key: &Key) -> PyResult<Option<Bound<'py, PyAny>>> {
    if let (Ok(dict), Some(Step::Key(held))) = (parent.cast_exact::<PyDict>(), &key.step) {
        return dict.get_item(held);
    }
    member_of_any(parent, key)
}

/// As [`member`], for a `parent` that isn't a `dict` or a key only a scan finds.
#[cold]
#[inline(never)]
fn member_of_any<'py>(
    parent: &Bound<'py, PyAny>,
    key: &Key,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    // A type that is no `Mapping` is asked through Python's ABC, which costs more than the read.
    if kind_of(parent) != Kind::Map {
        return Ok(None);
    }
    if let Some(step) = &key.step {
        return below(parent, step, 0);
    }
    if is_mapping(parent) {
        for (name, member) in members(parent)? {
            if readable(&name)? == *key.text {
                return Ok(Some(member));
            }
        }
    }
    Ok(None)
}

/// What the JSON written for `value` is.
fn kind_of(value: &Bound<'_, PyAny>) -> Kind {
    if value.is_instance_of::<PyString>() {
        Kind::Str
    } else if let Some(float) = as_kind::<PyFloat>(value) {
        if float.value().is_finite() {
            Kind::Number
        } else {
            Kind::Str
        }
    } else if value.is_instance_of::<PyBool>() {
        Kind::Bool
    } else if value.is_instance_of::<PyInt>() {
        Kind::Number
    } else if value.is_none() {
        Kind::Null
    } else if (value.is_instance_of::<PyList>() || value.is_instance_of::<PyTuple>())
        && !is_mapping(value)
    {
        Kind::List
    } else {
        Kind::Map
    }
}

/// A value a program found, and the place of its key.
pub struct Found<'py> {
    value: Bound<'py, PyAny>,
    key: usize,
}

/// One field of a record, once it is looked up.
type Place<'py> = OnceCell<Option<Found<'py>>>;

/// A `Mapping` as the record a program reads.
#[derive(Clone, Copy)]
pub struct InPlace<'a, 'py> {
    root: &'a Bound<'py, PyAny>,
    keys: &'a Keys,
    /// A place for each of `keys`.
    places: &'a [Place<'py>],
    /// The first exception a lookup raised.
    raised: &'a OnceCell<PyErr>,
}

/// What `run` gives on the `Mapping` `root`, or the first exception a lookup raised.
pub fn in_place<'py, T>(
    root: &Bound<'py, PyAny>,
    keys: &Keys,
    run: impl FnOnce(InPlace<'_, 'py>) -> PyResult<T>,
) -> PyResult<T> {
    let raised = OnceCell::new();
    let count = keys.0.len();
    // Each place is set and dropped whether or not it is read, so a small filter takes fewer.
    let (few, some, many): ([Place<'py>; 4], [Place<'py>; 8], Vec<Place<'py>>);
    let places = if count <= 4 {
        few = [const { OnceCell::new() }; 4];
        &few[..]
    } else if count <= 8 {
        some = [const { OnceCell::new() }; 8];
        &some[..]
    } else {
        many = iter::repeat_with(OnceCell::new).take(count).collect();
        &many[..]
    };
    let got = run(InPlace {
        root,
        keys,
        places,
        raised: &raised,
    });
    raised.into_inner().map_or(got, Err)
}

impl<'a, 'py> InPlace<'a, 'py> {
    /// What `ask` gives, its exception kept for [`in_place`] to raise. A record that has raised
    /// is asked no more.
    #[inline]
    fn asked<T>(self, ask: impl FnOnce() -> PyResult<T>) -> Result<T, Miss> {
        if self.raised.get().is_some() {
            return Err(Miss::Malformed);
        }
        ask().map_err(|e| {
            let _ = self.raised.set(e);
            Miss::Malformed
        })
    }

    /// The JSON text of the value at `at`.
    fn written(self, at: &Found<'py>) -> Result<String, Miss> {
        let mut out = Vec::new();
        self.asked(|| write_json(&mut out, &at.value, self.keys.0[at.key].depth))?;
        String::from_utf8(out).map_err(|_| Miss::Malformed)
    }

    /// The list, object or int past `i64` at `at`, read from its JSON text, so a number rounds or
    /// is refused as a JSON record's is.
    fn as_json(self, at: &Found<'py>) -> Result<Value<'a>, Miss> {
        let text = self.written(at)?;
        match Json::new(b"").value(&text)? {
            Value::List(_) => Ok(Value::List(Cow::Owned(text))),
            Value::Map(_) => Ok(Value::Map(Cow::Owned(text))),
            Value::Int(n) => Ok(Value::Int(n)),
            Value::UInt(n) => Ok(Value::UInt(n)),
            Value::Float(n) => Ok(Value::Float(n)),
            _ => Err(Miss::Malformed),
        }
    }

    /// The value under the key `text` of `parent`, whose own key is at `above`.
    #[inline]
    fn step(
        self,
        parent: &Bound<'py, PyAny>,
        above: usize,
        text: &str,
    ) -> Result<&'a Found<'py>, Miss> {
        let Some((at, key)) = self.keys.below(above, text) else {
            unreachable!("invariant: a program asks only for the fields it reads");
        };
        let place = &self.places[at];
        let found = match place.get() {
            Some(found) => found,
            None => {
                let value = self.asked(|| member(parent, key))?;
                place.get_or_init(|| value.map(|value| Found { value, key: at }))
            }
        };
        match found {
            Some(found) => Ok(found),
            None if key.depth == 1 => Err(Miss::MissingRoot),
            None if kind_of(parent) == Kind::Map => Err(Miss::MissingField),
            None => Err(Miss::WrongParentType),
        }
    }
}

impl<'a, 'py> Record<'a> for InPlace<'a, 'py> {
    type At = &'a Found<'py>;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<Self::At, Miss> {
        let (first, rest) = path.split_first().ok_or(Miss::MissingRoot)?;
        self.find_below(self.step(self.root, 0, first.as_ref())?, rest)
    }

    fn find_below<K: AsRef<str>>(self, at: Self::At, path: &[K]) -> Result<Self::At, Miss> {
        path.iter()
            .try_fold(at, |at, key| self.step(&at.value, at.key, key.as_ref()))
    }

    fn kind(self, at: Self::At) -> Result<Kind, Miss> {
        Ok(kind_of(&at.value))
    }

    fn value(self, at: Self::At) -> Result<Value<'a>, Miss> {
        match self.scalar(at)? {
            Some(value) => Ok(value),
            None => self.as_json(at),
        }
    }

    /// As [`Record::value`], the one reading a program takes.
    fn value_exact(self, at: Self::At) -> Result<Value<'a>, Miss> {
        self.value(at)
    }

    fn scalar(self, at: Self::At) -> Result<Option<Value<'a>>, Miss> {
        let value = &at.value;
        // An `int` falls past the slower checks below.
        if value.is_exact_instance_of::<PyInt>()
            && let Ok(n) = value.extract::<i64>()
        {
            return Ok(Some(Value::Int(n)));
        }
        if let Some(text) = as_kind::<PyString>(value) {
            let text = match text.to_str() {
                Ok(text) => Cow::Borrowed(text),
                Err(_) => self.asked(|| readable(text))?,
            };
            return Ok(Some(Value::Str(text)));
        }
        if let Some(float) = as_kind::<PyFloat>(value) {
            let float = float.value();
            return Ok(Some(if float.is_finite() {
                Value::Float(float)
            } else {
                Value::Str(Cow::Borrowed(non_finite(float)))
            }));
        }
        if let Some(flag) = as_kind::<PyBool>(value) {
            return Ok(Some(Value::Bool(flag.is_true())));
        }
        if value.is_instance_of::<PyInt>() {
            if let Ok(n) = value.extract::<i64>() {
                return Ok(Some(Value::Int(n)));
            }
            return self.as_json(at).map(Some);
        }
        Ok(value.is_none().then_some(Value::Null))
    }

    fn is_plain_str(self, at: Self::At, plain: &PlainLiteral) -> Option<bool> {
        Some(self.plain_str(at)? == plain.as_str())
    }

    fn plain_str(self, at: Self::At) -> Option<&'a str> {
        as_kind::<PyString>(&at.value)?.to_str().ok()
    }

    fn text(self, at: Self::At) -> Result<Cow<'a, str>, Miss> {
        if let Some(Value::Str(text)) = self.scalar(at)? {
            return Ok(text);
        }
        self.written(at).map(Cow::Owned)
    }
}
