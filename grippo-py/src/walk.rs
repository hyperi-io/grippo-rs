// Project:   grippo
// File:      grippo-py/src/walk.rs
// Purpose:   A Python value to JSON as a log record's fields are read, and back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A Python value to a `serde_json::Value` for `Scrubber::scrub_value_with`, the
//! way a log record's field walker reads one, and the scrubbed value back.
//!
//! The walk writes the walker's placeholders: `<depth limit>`, `<cycle>`,
//! `<elided>` once the string budget is spent, NaN and the infinities by
//! name, and `<unprintable TYPE>` for a value that raises. A list or object
//! a budget cuts partway is elided whole, and so is each holding it below the
//! record, so a value never goes out without the keys beside it, as
//! `{"value": ..., "name": "password"}` needs. A value JSON has no
//! type for goes through `default`. Every scrub decision stays with grippo's
//! own `scrub_value`, which reads the key paths this walk writes.

use std::borrow::Cow;
use std::collections::HashMap;

use grippo::scrub::field::{CredentialMatcher, Spellings};
use grippo::scrub::{Report, ScrubScratch, Scrubber};
use pyo3::exceptions::{PyException, PyMemoryError};
use pyo3::types::{
    PyAnyMethods, PyBool, PyBoolMethods, PyBytes, PyBytesMethods, PyDict, PyDictMethods, PyFloat,
    PyFloatMethods, PyInt, PyList, PyListMethods, PyString, PyStringMethods, PyTuple,
    PyTypeMethods,
};
use pyo3::{Bound, IntoPyObject, PyAny, PyErr, PyResult, Python};
use serde_json::{Map, Number, Value};

use crate::fields::readable;

const ELIDED: &str = "<elided>";

/// How far a walk reads, and what it renders a non-JSON value with.
pub struct Limits<'py> {
    /// Called with a value JSON has no type for. Its result is walked in
    /// that value's place, through `str()` when it is still not JSON.
    pub default: Bound<'py, PyAny>,
    /// A container this many containers deep is `<depth limit>`.
    pub max_depth: usize,
    /// Strings read inside containers before the rest are `<elided>`.
    pub max_strings: Option<usize>,
    /// Values read inside containers, a list read twice counted twice,
    /// before the rest are `<elided>`. It bounds the work and the output
    /// however the value shares its parts.
    pub max_nodes: Option<usize>,
}

/// A key as the walk reads it.
struct Key {
    /// Its text, what its value's names are read under. Empty when it has no
    /// text.
    raw: String,
    /// What the record holds it as.
    name: String,
    /// It has text, and the budget is charged for it inside a container.
    printable: bool,
    /// It names a credential for the value it holds.
    credential: bool,
}

struct Walk<'a, 'py> {
    default: Bound<'py, PyAny>,
    max_depth: usize,
    /// Strings left to read inside containers, `None` for no limit.
    budget: Option<usize>,
    /// Values left to read inside containers, `None` for no limit.
    nodes: Option<usize>,
    /// Above zero while a credential's value is read for its token, which
    /// charges nothing and pairs nothing.
    held: usize,
    /// A budget left part of the container being read unread, so it and
    /// every container holding it, short of the record, are elided whole.
    cut: bool,
    /// The containers being read, by address.
    open: Vec<usize>,
    /// The key path to the value being read, as `scrub_value` reads it.
    keys: Vec<String>,
    /// `None` when the scrubber runs no field layer.
    credentials: Option<&'a CredentialMatcher>,
    spellings: Spellings,
    scrubber: &'a Scrubber,
    scratch: &'a mut ScrubScratch,
    report: &'a mut Report,
    /// The values [`Walk::token`] scrubs once the record is whole.
    tokens: Vec<Token>,
    /// An error no value stands in for, which ends the walk: one that isn't
    /// an `Exception`, such as `KeyboardInterrupt`, or a `MemoryError`.
    fatal: Option<PyErr>,
}

/// A credential's value [`Walk::token`] put in the record as it read it,
/// scrubbed once the record is whole, as the record is the unit a `LogFP`
/// exemption reads.
struct Token {
    /// The address of the string the record holds in its place.
    at: usize,
    path: Vec<String>,
    bytes: Vec<u8>,
    /// The value as read, put back when the scrub leaves it.
    held: Value,
}

/// `value` as JSON for `scrubber`'s `scrub_value`. A dict is a record: its
/// own keys and string values are never elided.
///
/// # Errors
///
/// The first error raised while reading `value` that isn't an `Exception`,
/// or is a `MemoryError`. Any other reads as `<unprintable TYPE>`.
pub fn to_json<'py>(
    value: &Bound<'py, PyAny>,
    limits: Limits<'py>,
    credentials: Option<&CredentialMatcher>,
    scrubber: &Scrubber,
    scratch: &mut ScrubScratch,
    report: &mut Report,
) -> PyResult<Value> {
    let mut walk = Walk {
        default: limits.default,
        max_depth: limits.max_depth,
        budget: limits.max_strings,
        nodes: limits.max_nodes,
        held: 0,
        cut: false,
        open: Vec::new(),
        keys: Vec::new(),
        credentials,
        spellings: Spellings::default(),
        scrubber,
        scratch,
        report,
        tokens: Vec::new(),
        fatal: None,
    };
    let mut json = match value.cast::<PyDict>() {
        Ok(dict) => walk.record(dict).unwrap_or_else(|e| {
            walk.stand_in(e);
            Value::String(unprintable(value))
        }),
        Err(_) => walk.value(value, 0, "", false),
    };
    if let Some(fatal) = walk.fatal.take() {
        return Err(fatal);
    }
    walk.settle(&mut json);
    Ok(json)
}

impl<'py> Walk<'_, 'py> {
    fn record(&mut self, dict: &Bound<'py, PyDict>) -> PyResult<Value> {
        let mut out = Map::new();
        let mut alike = false;
        for (key, item) in dict.copy()?.iter() {
            let key = self.key(&key, &item, "");
            let value = self.under(&key, &item, 0);
            // A record's own members are all read, so a cut ends at its value.
            self.cut = false;
            alike |= put(&mut out, key.name, value);
        }
        Ok(closed_if(alike, out))
    }

    /// The value `key` holds: whole for a credential, for its token.
    fn under(&mut self, key: &Key, item: &Bound<'py, PyAny>, depth: usize) -> Value {
        self.keys.push(key.name.clone());
        let value = if key.credential {
            self.held(item, depth, &key.raw)
        } else {
            self.value(item, depth, &key.raw, false)
        };
        self.keys.pop();
        value
    }

    fn key(&mut self, key: &Bound<'py, PyAny>, value: &Bound<'py, PyAny>, parent: &str) -> Key {
        let raw = key
            .cast::<PyString>()
            .map_or_else(|_| key.str().ok().map(|s| lossy(&s)), |s| Some(lossy(s)));
        let Some(raw) = raw else {
            return Key {
                raw: String::new(),
                name: unprintable(key),
                printable: false,
                credential: false,
            };
        };
        Key {
            credential: self.names_credential(&raw, parent, value),
            name: raw.clone(),
            raw,
            printable: true,
        }
    }

    /// Whether `name` under `parent` is a credential for `value`: a number
    /// under a short term's plural, as `max_tokens` holds, is not.
    fn names_credential(&mut self, name: &str, parent: &str, value: &Bound<'py, PyAny>) -> bool {
        let Some(credentials) = self.credentials else {
            return false;
        };
        if self.held > 0 || !credentials.matches_with(name, parent, &mut self.spellings) {
            return false;
        }
        let number = number_text(value);
        credentials.matches_value(name, parent, number.as_bytes(), &mut self.spellings)
    }

    fn value(
        &mut self,
        value: &Bound<'py, PyAny>,
        depth: usize,
        parent: &str,
        entry: bool,
    ) -> Value {
        if self.fatal.is_some() {
            return Value::Null;
        }
        self.read(value, depth, parent, entry).unwrap_or_else(|e| {
            self.stand_in(e);
            Value::String(unprintable(value))
        })
    }

    /// Keeps `err` to end the walk unless it is an `Exception` other than
    /// `MemoryError`, which a stand-in text replaces.
    fn stand_in(&mut self, err: PyErr) {
        let py = self.default.py();
        let ordinary =
            err.is_instance_of::<PyException>(py) && !err.is_instance_of::<PyMemoryError>(py);
        if !ordinary && self.fatal.is_none() {
            self.fatal = Some(err);
        }
    }

    /// `entry` is true for an item of a list or tuple, where a two-item list
    /// can be a pair.
    fn read(
        &mut self,
        value: &Bound<'py, PyAny>,
        depth: usize,
        parent: &str,
        entry: bool,
    ) -> PyResult<Value> {
        if value.is_none() {
            return Ok(Value::Null);
        }
        if let Ok(b) = value.cast::<PyBool>() {
            return Ok(Value::Bool(b.is_true()));
        }
        if value.is_instance_of::<PyInt>() {
            return int(value);
        }
        if let Ok(f) = value.cast::<PyFloat>() {
            return Ok(finite(f.value()));
        }
        if let Ok(s) = value.cast::<PyString>() {
            return Ok(self.string(lossy(s), depth > 0));
        }
        if is_container(value) {
            return self.container(value, depth, parent, entry);
        }
        let shown = self.default.call1((value,))?;
        if is_container(&shown) || is_scalar(&shown) {
            return self.read(&shown, depth, parent, entry);
        }
        Ok(self.string(lossy(&shown.str()?), depth > 0))
    }

    fn string(&mut self, text: String, nested: bool) -> Value {
        if self.charge(nested) {
            Value::String(text)
        } else {
            self.cut = true;
            Value::String(ELIDED.to_owned())
        }
    }

    /// Take one string from the budget when it sits inside a container.
    /// `false` once the budget is spent.
    const fn charge(&mut self, nested: bool) -> bool {
        if !nested || self.held > 0 {
            return true;
        }
        match &mut self.budget {
            None => true,
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
        }
    }

    const fn spent(&self) -> bool {
        self.held == 0 && matches!(self.budget, Some(0))
    }

    /// Take one value inside a container from the node budget, a credential's
    /// included. `false` once the budget is spent.
    const fn node(&mut self) -> bool {
        match &mut self.nodes {
            None => true,
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
        }
    }

    fn container(
        &mut self,
        value: &Bound<'py, PyAny>,
        depth: usize,
        parent: &str,
        entry: bool,
    ) -> PyResult<Value> {
        if depth >= self.max_depth {
            return Ok(Value::String("<depth limit>".to_owned()));
        }
        let at = value.as_ptr().addr();
        if self.open.contains(&at) {
            return Ok(Value::String("<cycle>".to_owned()));
        }
        self.open.push(at);
        let out = match value.cast::<PyDict>() {
            Ok(dict) => self.mapping(dict, depth + 1, parent),
            Err(_) => self.sequence(value, depth + 1, parent, entry),
        };
        self.open.pop();
        out
    }

    fn mapping(
        &mut self,
        dict: &Bound<'py, PyDict>,
        depth: usize,
        parent: &str,
    ) -> PyResult<Value> {
        let entries = dict.copy()?;
        let len = entries.len();
        let tokens = self.tokens.len();
        let mut out = Map::new();
        let mut alike = false;
        for (key, item) in entries.iter() {
            if self.spent() || !self.node() {
                self.cut = true;
                break;
            }
            let key = self.key(&key, &item, parent);
            if key.printable && !self.charge(true) {
                self.cut = true;
                break;
            }
            let value = self.under(&key, &item, depth);
            if self.cut {
                break;
            }
            alike |= put(&mut out, key.name, value);
        }
        let elided = || {
            let more = Value::String(format!("{len} more entries"));
            Value::Object(Map::from_iter([(ELIDED.to_owned(), more)]))
        };
        let read = closed_if(alike, out);
        Ok(self.close(tokens, alike, read, elided))
    }

    fn sequence(
        &mut self,
        value: &Bound<'py, PyAny>,
        depth: usize,
        parent: &str,
        entry: bool,
    ) -> PyResult<Value> {
        let tuple = value.is_instance_of::<PyTuple>();
        let len = value.len()?;
        let tokens = self.tokens.len();
        let elided = || Value::Array(vec![Value::String(format!("<elided: {len} more items>"))]);
        if len == 2 && (entry || tuple) {
            let (name, held) = (value.get_item(0)?, value.get_item(1)?);
            if let Some(pair) = self.pair(&name, &held, depth, parent, entry) {
                return Ok(self.close(tokens, false, pair, elided));
            }
        }
        // Items are read one at a time, so a list far past the budget is
        // neither copied nor given room in the output.
        let room = self
            .nodes
            .map_or(len, |left| len.min(left.saturating_add(1)));
        let mut out = Vec::with_capacity(room);
        for item in value.try_iter()? {
            if self.spent() || !self.node() {
                self.cut = true;
                break;
            }
            out.push(self.value(&item?, depth, parent, true));
            if self.cut {
                break;
            }
        }
        Ok(self.close(tokens, false, Value::Array(out), elided))
    }

    /// A list or object as `read` holds it, or `elided` when a budget cut it,
    /// so no value goes out without the members that give it meaning. The cut
    /// stays set, for the container holding this one. One elided, or `alike`
    /// for duplicate keys, drops the tokens read inside it, `tokens` on, as
    /// their strings are gone and another may reuse an address.
    fn close(
        &mut self,
        tokens: usize,
        alike: bool,
        read: Value,
        elided: impl FnOnce() -> Value,
    ) -> Value {
        if self.cut || alike {
            self.tokens.truncate(tokens);
        }
        if self.cut { elided() } else { read }
    }

    /// `[name, value]` when `name`, a `str` or latin-1 `bytes`, is a
    /// credential for `value`, as in a header list. `scrub_value` reads a
    /// pair it can see itself. The rest are given their token here.
    fn pair(
        &mut self,
        name: &Bound<'py, PyAny>,
        held: &Bound<'py, PyAny>,
        depth: usize,
        parent: &str,
        entry: bool,
    ) -> Option<Value> {
        if self.held > 0 {
            return None;
        }
        let spelt = if let Ok(s) = name.cast::<PyString>() {
            lossy(s)
        } else if let Ok(b) = name.cast::<PyBytes>() {
            b.as_bytes().iter().copied().map(char::from).collect()
        } else {
            return None;
        };
        if !self.names_credential(&spelt, parent, held) {
            return None;
        }
        let first = self.value(name, depth, "", false);
        let seen = entry
            && match (&first, self.credentials) {
                (Value::String(s), Some(c)) => c.matches_with(s, parent, &mut self.spellings),
                _ => false,
            };
        let second = if seen {
            self.held(held, depth, &spelt)
        } else {
            self.token(held, depth, &spelt)
        };
        Some(Value::Array(vec![first, second]))
    }

    /// A credential's value, read without charging the budget.
    fn held(&mut self, value: &Bound<'py, PyAny>, depth: usize, parent: &str) -> Value {
        self.held += 1;
        let out = self.value(value, depth, parent, false);
        self.held -= 1;
        out
    }

    /// `value` as the field `name` holds it under the current key path, read
    /// now and scrubbed by [`Walk::settle`].
    fn token(&mut self, value: &Bound<'py, PyAny>, depth: usize, name: &str) -> Value {
        let held = self.held(value, depth, name);
        let bytes = match &held {
            Value::Null => return held,
            Value::String(s) => s.clone().into_bytes(),
            other => other.to_string().into_bytes(),
        };
        if bytes.is_empty() {
            return held;
        }
        // A string of its own, so its address names it in the record.
        let stand_in = String::from_utf8_lossy(&bytes).into_owned();
        let mut path = self.keys.clone();
        path.push(name.to_owned());
        self.tokens.push(Token {
            at: stand_in.as_ptr().addr(),
            path,
            bytes,
            held,
        });
        Value::String(stand_in)
    }

    /// Scrubs each value [`Walk::token`] read, with `json`, the record now
    /// whole, as the unit, and puts its result in the value's place.
    fn settle(&mut self, json: &mut Value) {
        if self.tokens.is_empty() {
            return;
        }
        let mut done: HashMap<usize, Value> = HashMap::new();
        for token in std::mem::take(&mut self.tokens) {
            let path: Vec<&str> = token.path.iter().map(String::as_str).collect();
            let out = self.scrubber.scrub_record_field_with(
                json,
                &path,
                &token.bytes,
                self.scratch,
                self.report,
            );
            let value = out.map_or(token.held, |out| {
                Value::String(String::from_utf8_lossy(&out).into_owned())
            });
            done.insert(token.at, value);
        }
        let mut todo = vec![json];
        while let Some(node) = todo.pop() {
            match node {
                Value::String(s) => {
                    if let Some(value) = done.remove(&s.as_ptr().addr()) {
                        *node = value;
                    }
                }
                Value::Array(items) => todo.extend(items.iter_mut()),
                Value::Object(map) => todo.extend(map.values_mut()),
                _ => {}
            }
        }
    }
}

/// Insert `value` under `name`, `true` when a key read the same way is there
/// already, as `1` and `"1"` are. `<elided>` names many on purpose.
fn put(out: &mut Map<String, Value>, name: String, value: Value) -> bool {
    let alike = name != ELIDED && out.contains_key(&name);
    out.insert(name, value);
    alike
}

/// `out`, or `<duplicate keys>` in its place when two of its keys read
/// alike: the dict fails closed, as an object whose keys a scrub would make
/// one does.
fn closed_if(alike: bool, out: Map<String, Value>) -> Value {
    if alike {
        Value::String("<duplicate keys>".to_owned())
    } else {
        Value::Object(out)
    }
}

/// `value` back as Python, its keys as `scrub_value_with` wrote them.
pub fn to_python(py: Python<'_>, value: Value) -> PyResult<Bound<'_, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(b) => PyBool::new(py, b).to_owned().into_any(),
        Value::Number(n) => number(py, &n)?,
        Value::String(s) => PyString::new(py, &s).into_any(),
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(to_python(py, item)?)?;
            }
            list.into_any()
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                dict.set_item(key, to_python(py, item)?)?;
            }
            dict.into_any()
        }
    })
}

fn number<'py>(py: Python<'py>, n: &Number) -> PyResult<Bound<'py, PyAny>> {
    if let Some(i) = n.as_i64() {
        return Ok(i.into_pyobject(py)?.into_any());
    }
    if let Some(u) = n.as_u64() {
        return Ok(u.into_pyobject(py)?.into_any());
    }
    Ok(PyFloat::new(py, n.as_f64().unwrap_or_default()).into_any())
}

/// An int as a JSON number, or as its decimal text past 64 bits.
fn int(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    if let Ok(i) = value.extract::<i64>() {
        return Ok(Value::from(i));
    }
    if let Ok(u) = value.extract::<u64>() {
        return Ok(Value::from(u));
    }
    Ok(Value::String(lossy(&value.str()?)))
}

/// Strict JSON has no NaN or infinity, so those are written by name.
fn finite(f: f64) -> Value {
    Number::from_f64(f).map_or_else(
        || {
            let name = if f.is_nan() {
                "NaN"
            } else if f > 0.0 {
                "Infinity"
            } else {
                "-Infinity"
            };
            Value::String(name.to_owned())
        },
        Value::Number,
    )
}

/// The text the number rule reads: an int or float as `str()` writes it,
/// a string as it is, nothing for anything else.
fn number_text(value: &Bound<'_, PyAny>) -> String {
    if value.is_instance_of::<PyBool>() {
        return String::new();
    }
    if let Ok(s) = value.cast::<PyString>() {
        return lossy(s);
    }
    if value.is_instance_of::<PyInt>() || value.is_instance_of::<PyFloat>() {
        return value.str().map(|s| lossy(&s)).unwrap_or_default();
    }
    String::new()
}

fn is_container(value: &Bound<'_, PyAny>) -> bool {
    value.is_instance_of::<PyDict>()
        || value.is_instance_of::<PyList>()
        || value.is_instance_of::<PyTuple>()
}

fn is_scalar(value: &Bound<'_, PyAny>) -> bool {
    value.is_none()
        || value.is_instance_of::<PyInt>()
        || value.is_instance_of::<PyFloat>()
        || value.is_instance_of::<PyString>()
}

/// A `str`'s text, each lone surrogate read as one U+FFFD.
fn lossy(s: &Bound<'_, PyString>) -> String {
    readable(s).map_or_else(|_| s.to_string_lossy().into_owned(), Cow::into_owned)
}

fn unprintable(value: &Bound<'_, PyAny>) -> String {
    let name = value
        .get_type()
        .name()
        .map_or_else(|_| "object".to_owned(), |n| lossy(&n));
    format!("<unprintable {name}>")
}
