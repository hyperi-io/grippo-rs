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
use std::collections::{HashMap, HashSet};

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

use crate::arguments::as_kind;
use crate::fields::readable;
use crate::mapping::{int_digits, own_text};

const ELIDED: &str = "<elided>";

/// Items a list is given room for before any is read.
const LIST_ROOM: usize = 1024;

/// A placeholder the walk writes in a value's place, by why.
#[derive(Clone, Copy)]
enum StandIn {
    Strings,
    Nodes,
    Depth,
    Cycle,
    Unprintable,
    DuplicateKeys,
}

const KINDS: [&str; 6] = [
    "max_strings",
    "max_nodes",
    "max_depth",
    "cycle",
    "unprintable",
    "duplicate_keys",
];

/// One step from a container to what it holds.
enum Step {
    Key(Box<str>),
    Index(usize),
}

/// A [`Step`] borrowed from the record [`StandIns::locate`] reads.
#[derive(Clone, Copy)]
enum StepIn<'a> {
    Key(&'a str),
    Index(usize),
}

/// A step and the edge it follows, `None` for one from the root.
struct Edge {
    up: Option<usize>,
    step: Step,
}

/// A placeholder in the record before the scrub: the edge to its string,
/// `None` for the root, and the string's address. A placeholder key's edge is
/// the key itself.
struct Spot {
    edge: Option<usize>,
    at: usize,
    kind: StandIn,
}

/// One step on the path [`StandIns::locate`] reads, and its edge once copied.
type PathStep<'a> = (StepIn<'a>, Option<usize>);

/// The placeholders a walk wrote, each by the address of its string and its
/// text, then by where [`StandIns::locate`] found each in the record. Spots
/// share their edges, so a key above many placeholders is copied once.
#[derive(Default)]
pub struct StandIns {
    wrote: Vec<(usize, Box<str>, StandIn)>,
    edges: Vec<Edge>,
    spots: Vec<Spot>,
}

impl StandIns {
    fn note(&mut self, text: &str, kind: StandIn) {
        self.wrote.push((text.as_ptr().addr(), text.into(), kind));
    }

    /// Finds each placeholder in `record`, the record before the scrub.
    pub fn locate(&mut self, record: &Value, settled: &Settled) {
        let Self {
            wrote,
            edges,
            spots,
        } = self;
        if wrote.is_empty() {
            return;
        }
        let mut wrote: Vec<(usize, &str, StandIn)> = wrote
            .iter()
            .map(|(at, text, kind)| (*at, &**text, *kind))
            .collect();
        // Stable, so of two placeholders at one freed address the later is last.
        wrote.sort_by_key(|&(at, ..)| at);
        // Most strings open with a byte no placeholder does and are passed over.
        let mut firsts = [false; 256];
        for &(_, text, _) in &wrote {
            if let Some(&b) = text.as_bytes().first() {
                firsts[usize::from(b)] = true;
            }
        }
        let found = |text: &str| {
            let &first = text.as_bytes().first()?;
            if !firsts[usize::from(first)] {
                return None;
            }
            let at = text.as_ptr().addr();
            let end = wrote.partition_point(|&(written, ..)| written <= at);
            let &(written, placeholder, kind) = wrote.get(end.checked_sub(1)?)?;
            (written == at && text == placeholder).then_some((at, kind))
        };
        let mut path: Vec<PathStep<'_>> = Vec::new();
        let mut todo: Vec<(usize, Option<PathStep<'_>>, &Value)> = vec![(0, None, record)];
        while let Some((depth, step, node)) = todo.pop() {
            path.truncate(depth);
            path.extend(step);
            match node {
                Value::String(text) => {
                    if let Some((at, kind)) = found(text) {
                        let edge = copy_path(edges, &mut path);
                        spots.push(Spot { edge, at, kind });
                    }
                }
                Value::Array(items) => {
                    // Restored before the rows are read, so a held-out value is found here.
                    let held = settled.get(items);
                    todo.extend(items.iter().enumerate().map(|(i, item)| {
                        let item = if i == 1 { held.unwrap_or(item) } else { item };
                        (path.len(), Some((StepIn::Index(i), None)), item)
                    }));
                }
                Value::Object(map) => {
                    for (key, item) in map {
                        let mut step: PathStep<'_> = (StepIn::Key(key), None);
                        if let Some((at, kind)) = found(key) {
                            path.push(step);
                            step.1 = copy_path(edges, &mut path);
                            path.pop();
                            spots.push(Spot {
                                edge: step.1,
                                at,
                                kind,
                            });
                        }
                        todo.push((path.len(), Some(step), item));
                    }
                }
                _ => {}
            }
        }
    }

    /// `(kind, count)` for each kind of placeholder `value`, the scrubbed
    /// output, still holds where [`StandIns::locate`] found it, in `KINDS`
    /// order. A mask is a string of its own, so one never counts. A
    /// placeholder under a key the scrub renames isn't counted.
    pub fn rows(&self, value: &Value) -> Vec<(&'static str, u32)> {
        // An edge comes after the edge it follows, so one pass finds each once.
        let mut found: Vec<Option<(Option<&str>, &Value)>> = Vec::with_capacity(self.edges.len());
        for edge in &self.edges {
            let node = match edge.up {
                None => Some(value),
                Some(up) => found[up].map(|(_, node)| node),
            };
            let here = match (&edge.step, node) {
                (Step::Key(key), Some(Value::Object(map))) => map
                    .get_key_value(&**key)
                    .map(|(name, item)| (Some(name.as_str()), item)),
                (Step::Index(i), Some(Value::Array(items))) => {
                    items.get(*i).map(|item| (None, item))
                }
                _ => None,
            };
            found.push(here);
        }
        let mut counts = [0_u32; KINDS.len()];
        for spot in &self.spots {
            let is_it = |text: &str| text.as_ptr().addr() == spot.at;
            let (name, node) = match spot.edge {
                None => (None, Some(value)),
                Some(id) => found[id].map_or((None, None), |(name, node)| (name, Some(node))),
            };
            // The scrub's `replace` builds each rewrite before it drops the value
            // it replaces, so a rewrite at this path never has the placeholder's address.
            if name.is_some_and(is_it) || matches!(node, Some(Value::String(text)) if is_it(text)) {
                counts[spot.kind as usize] += 1;
            }
        }
        KINDS
            .into_iter()
            .zip(counts)
            .filter(|&(_, n)| n > 0)
            .collect()
    }
}

/// The edge at the end of `path`, copying each step on it not yet copied.
/// The copied steps are a prefix of `path`, so only the rest is read.
fn copy_path(edges: &mut Vec<Edge>, path: &mut [PathStep<'_>]) -> Option<usize> {
    let copied = path.iter().rposition(|(_, edge)| edge.is_some());
    let mut up = copied.and_then(|i| path[i].1);
    let start = copied.map_or(0, |i| i + 1);
    for (step, edge) in &mut path[start..] {
        let id = *edge.get_or_insert_with(|| {
            let step = match *step {
                StepIn::Key(key) => Step::Key(key.into()),
                StepIn::Index(i) => Step::Index(i),
            };
            edges.push(Edge { up, step });
            edges.len() - 1
        });
        up = Some(id);
    }
    up
}

/// Each key that is a number and prints as something else, by the address of the string the
/// record holds it as: what it prints, which names it to the scrub, and the number it is.
#[derive(Default)]
pub struct Numbered(HashMap<usize, (String, String)>);

impl Numbered {
    /// `key` as the scrubbed value has it.
    fn written<'a>(&'a self, key: &'a str) -> &'a str {
        match self.0.get(&key.as_ptr().addr()) {
            Some((shown, number)) if shown == key => number,
            _ => key,
        }
    }

    /// Whether two keys of `map` are written alike.
    fn alike(&self, map: &Map<String, Value>) -> bool {
        let keys = || map.keys().map(|key| self.written(key));
        !self.0.is_empty() && keys().collect::<HashSet<_>>().len() < map.len()
    }
}

/// Where a container's reading starts, so a container elided whole drops
/// the tokens and placeholders read inside it.
#[derive(Clone, Copy)]
struct Mark {
    tokens: usize,
    stand_ins: usize,
}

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
    /// The budget that left part of the container being read unread, so it
    /// and every container holding it, short of the record, are elided whole.
    cut: Option<StandIn>,
    stand_ins: StandIns,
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
    numbered: Numbered,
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

/// `value` as JSON for `scrubber`'s `scrub_value`, and the placeholders it
/// holds. A dict is a record: its own keys and string values are never elided.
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
) -> PyResult<(Value, StandIns, Settled, Numbered)> {
    let mut walk = Walk {
        default: limits.default,
        max_depth: limits.max_depth,
        budget: limits.max_strings,
        nodes: limits.max_nodes,
        held: 0,
        cut: None,
        stand_ins: StandIns::default(),
        open: Vec::new(),
        keys: Vec::new(),
        credentials,
        spellings: Spellings::default(),
        scrubber,
        scratch,
        report,
        tokens: Vec::new(),
        numbered: Numbered::default(),
        fatal: None,
    };
    let mut json = match value.cast::<PyDict>() {
        Ok(dict) => walk
            .record(dict)
            .unwrap_or_else(|e| walk.unprintable(e, value)),
        Err(_) => walk.value(value, 0, "", false),
    };
    walk.cut = None;
    if let Some(fatal) = walk.fatal.take() {
        return Err(fatal);
    }
    let settled = walk.settle(&mut json);
    Ok((json, walk.stand_ins, settled, walk.numbered))
}

impl<'py> Walk<'_, 'py> {
    fn record(&mut self, dict: &Bound<'py, PyDict>) -> PyResult<Value> {
        let mut out = Map::new();
        let mut alike = false;
        for (key, item) in dict.copy()?.iter() {
            let key = self.key(&key, &item, "");
            let value = self.under(&key, &item, 0);
            // A record's own members are all read, so a cut ends at its value.
            self.cut = None;
            alike |= put(&mut out, key.name, value);
        }
        alike |= self.numbered.alike(&out);
        let read = closed_if(alike, out);
        if alike {
            // The record fails closed, so the tokens and placeholders its members read go too.
            self.tokens.clear();
            self.stand_ins.wrote.clear();
            self.note_marker(&read, StandIn::DuplicateKeys);
        }
        Ok(read)
    }

    /// Notes the placeholder `marker` holds: a string, a list's one item or
    /// an object's one key.
    fn note_marker(&mut self, marker: &Value, kind: StandIn) {
        let text = match marker {
            Value::String(text) => Some(text),
            Value::Array(items) => items.first().and_then(|item| match item {
                Value::String(text) => Some(text),
                _ => None,
            }),
            Value::Object(map) => map.keys().next(),
            _ => None,
        };
        if let Some(text) = text {
            self.stand_ins.note(text, kind);
        }
    }

    /// The string `text` as a placeholder of `kind`.
    fn stand_in_text(&mut self, text: String, kind: StandIn) -> Value {
        self.stand_ins.note(&text, kind);
        Value::String(text)
    }

    const fn mark(&self) -> Mark {
        Mark {
            tokens: self.tokens.len(),
            stand_ins: self.stand_ins.wrote.len(),
        }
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
        let raw = match key.cast::<PyString>() {
            Ok(s) => Some(lossy(s)),
            Err(_) => match key.str() {
                Ok(s) => Some(lossy(&s)),
                Err(err) => {
                    self.stand_in(err);
                    None
                }
            },
        };
        let Some(raw) = raw else {
            let name = unprintable(key);
            self.stand_ins.note(&name, StandIn::Unprintable);
            return Key {
                raw: String::new(),
                name,
                printable: false,
                credential: false,
            };
        };
        let (mut name, mut credential) = (raw.clone(), self.names_credential(&raw, parent, value));
        let number = (!key.is_instance_of::<PyBool>()).then(|| own_text(key));
        let number = number.unwrap_or(Ok(None)).unwrap_or_else(|err| {
            self.stand_in(err);
            None
        });
        if let Some(number) = number.filter(|number| *number != raw) {
            // The scrub reads one name: the number where only that names a credential.
            let named = !credential && self.names_credential(&number, parent, value);
            if named || raw.is_empty() {
                (credential, name) = (credential || named, number);
            } else {
                let shown = (raw.clone(), number);
                self.numbered.0.insert(name.as_ptr().addr(), shown);
            }
        }
        Key {
            raw,
            name,
            printable: true,
            credential,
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
        let number = match number_text(value) {
            Ok(number) => number,
            Err(err) => {
                self.stand_in(err);
                String::new()
            }
        };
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
        let mark = self.mark();
        self.read(value, depth, parent, entry).unwrap_or_else(|e| {
            self.rewind(mark);
            self.unprintable(e, value)
        })
    }

    /// Drops the tokens and placeholders read since `mark`, whose strings are
    /// gone, so another string reusing an address isn't counted.
    fn rewind(&mut self, mark: Mark) {
        self.tokens.truncate(mark.tokens);
        self.stand_ins.wrote.truncate(mark.stand_ins);
    }

    /// `<unprintable TYPE>` for `value`, which raised `err`.
    fn unprintable(&mut self, err: PyErr, value: &Bound<'py, PyAny>) -> Value {
        self.stand_in(err);
        self.stand_in_text(unprintable(value), StandIn::Unprintable)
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
        if let Some(b) = as_kind::<PyBool>(value) {
            return Ok(Value::Bool(b.is_true()));
        }
        if value.is_instance_of::<PyInt>() {
            return int(value);
        }
        if let Some(f) = as_kind::<PyFloat>(value) {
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
            self.cut = Some(StandIn::Strings);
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

    /// Whether no more strings are read inside a container.
    const fn strings_spent(&self) -> bool {
        self.held == 0 && matches!(self.budget, Some(0))
    }

    /// The budget that stops the next value inside a container, taking one
    /// from the node budget when none does.
    const fn exhausted(&mut self) -> Option<StandIn> {
        if self.strings_spent() {
            Some(StandIn::Strings)
        } else if self.node() {
            None
        } else {
            Some(StandIn::Nodes)
        }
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
            return Ok(self.stand_in_text("<depth limit>".to_owned(), StandIn::Depth));
        }
        let at = value.as_ptr().addr();
        if self.open.contains(&at) {
            return Ok(self.stand_in_text("<cycle>".to_owned(), StandIn::Cycle));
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
        // The node budget bounds the entries read, so only that many are copied, plus one
        // so a budget that stops the loop shows as a cut. With no node budget the dict is
        // copied, so the loop reads a snapshot that no Python code can change. A spent
        // string budget stops at the first entry.
        let room = if self.strings_spent() {
            Some(0)
        } else {
            self.nodes
        };
        let entries: Box<dyn Iterator<Item = (Bound<'py, PyAny>, Bound<'py, PyAny>)>> = match room {
            Some(left) => Box::new(
                dict.iter()
                    .take(left.saturating_add(1))
                    .collect::<Vec<_>>()
                    .into_iter(),
            ),
            None => Box::new(dict.copy()?.iter()),
        };
        let len = dict.len();
        let mark = self.mark();
        let mut out = Map::new();
        let mut alike = false;
        for (key, item) in entries {
            self.cut = self.exhausted();
            if self.cut.is_some() {
                break;
            }
            let key = self.key(&key, &item, parent);
            if key.printable && !self.charge(true) {
                self.cut = Some(StandIn::Strings);
                break;
            }
            let value = self.under(&key, &item, depth);
            if self.cut.is_some() {
                break;
            }
            alike |= put(&mut out, key.name, value);
        }
        alike |= self.numbered.alike(&out);
        let elided = || {
            let more = Value::String(format!("{len} more entries"));
            Value::Object(Map::from_iter([(ELIDED.to_owned(), more)]))
        };
        let read = closed_if(alike, out);
        Ok(self.close(mark, alike, read, elided))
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
        let mark = self.mark();
        let elided = || Value::Array(vec![Value::String(format!("<elided: {len} more items>"))]);
        if len == 2 && (entry || tuple) {
            let (name, held) = (value.get_item(0)?, value.get_item(1)?);
            if let Some(pair) = self.pair(&name, &held, depth, parent, entry) {
                return Ok(self.close(mark, false, pair, elided));
            }
        }
        // Items are read one at a time, so a list far past the budget is
        // neither copied nor given room in the output. A list subclass can
        // give any length.
        let mut out = Vec::with_capacity(len.min(LIST_ROOM));
        for item in value.try_iter()? {
            self.cut = self.exhausted();
            if self.cut.is_some() {
                break;
            }
            out.push(self.value(&item?, depth, parent, true));
            if self.cut.is_some() {
                break;
            }
        }
        Ok(self.close(mark, false, Value::Array(out), elided))
    }

    /// A list or object as `read` holds it, or `elided` when a budget cut it,
    /// so no value goes out without the members that give it meaning. The cut
    /// stays set, for the container holding this one. One elided, or `alike`
    /// for duplicate keys, drops the tokens and placeholders read inside it,
    /// from `mark` on, as their strings are gone and another may reuse an
    /// address.
    fn close(
        &mut self,
        mark: Mark,
        alike: bool,
        read: Value,
        elided: impl FnOnce() -> Value,
    ) -> Value {
        if self.cut.is_none() && !alike {
            return read;
        }
        self.rewind(mark);
        let (out, kind) = match self.cut {
            Some(cause) => (elided(), cause),
            None => (read, StandIn::DuplicateKeys),
        };
        self.note_marker(&out, kind);
        out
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
        if !(self.node() && self.node()) {
            self.cut = Some(StandIn::Nodes);
            return Some(Value::Null);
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
    /// whole, as the unit. The value's place in its pair is null, which no
    /// rule of the record scrub reads, and [`Settled::restore`] puts the
    /// result there after it.
    fn settle(&mut self, json: &mut Value) -> Settled {
        if self.tokens.is_empty() {
            return Settled::default();
        }
        let mut done: Vec<(usize, Option<(Value, Vec<u8>)>)> =
            Vec::with_capacity(self.tokens.len());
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
                Value::String(String::from_utf8_lossy_owned(out))
            });
            done.push((token.at, Some((value, token.bytes))));
        }
        // Stable, so of two tokens at one freed address the later is last.
        done.sort_by_key(|&(at, _)| at);
        let mut held = Vec::with_capacity(done.len());
        let mut raw = Vec::with_capacity(done.len());
        let mut todo = vec![json];
        while let Some(node) = todo.pop() {
            match node {
                Value::Array(items) => {
                    // A token is always the second of its pair's two items.
                    let at = match items.as_slice() {
                        [_, Value::String(s)] => Some(s.as_ptr().addr()),
                        _ => None,
                    };
                    if let Some((value, bytes)) = at.and_then(|at| take_at(&mut done, at)) {
                        items[1] = Value::Null;
                        raw.push((std::ptr::from_ref(&items[1]).addr(), bytes));
                        held.push((items.as_ptr().addr(), Some(value)));
                    }
                    todo.extend(items.iter_mut());
                }
                Value::Object(map) => todo.extend(map.values_mut()),
                _ => {}
            }
        }
        held.sort_by_key(|&(at, _)| at);
        raw.sort_by_key(|&(at, _)| at);
        Settled { held, raw }
    }
}

/// The value `done` holds for a token at `at`, taken.
fn take_at(done: &mut [(usize, Option<(Value, Vec<u8>)>)], at: usize) -> Option<(Value, Vec<u8>)> {
    let end = done.partition_point(|&(token, _)| token <= at);
    let (token, value) = done.get_mut(end.checked_sub(1)?)?;
    (*token == at).then(|| value.take()).flatten()
}

/// The values [`Walk::settle`] scrubbed, by the address of the pair array
/// each belongs in. The record scrub writes strings, never an array, so an
/// address it frees and takes again never reads as a pair.
#[derive(Default)]
pub struct Settled {
    held: Vec<(usize, Option<Value>)>,
    /// The string each held-out value was, by the address of the null in its place.
    raw: Vec<(usize, Vec<u8>)>,
}

impl Settled {
    /// Where `items`, a pair whose value is held out, is in `held`.
    fn index(&self, items: &[Value]) -> Option<usize> {
        let [_, Value::Null] = items else {
            return None;
        };
        let at = items.as_ptr().addr();
        self.held.binary_search_by_key(&at, |&(held, _)| held).ok()
    }

    /// The string held out of `slot`, a null of the record.
    pub fn raw_of(&self, slot: &Value) -> Option<Vec<u8>> {
        let at = std::ptr::from_ref(slot).addr();
        let i = self.raw.binary_search_by_key(&at, |&(held, _)| held).ok()?;
        self.raw.get(i).map(|(_, bytes)| bytes.clone())
    }

    /// The scrubbed value of the pair `items`.
    fn get(&self, items: &[Value]) -> Option<&Value> {
        self.held.get(self.index(items)?)?.1.as_ref()
    }

    /// Put each scrubbed value back in its pair. A pair the record scrub
    /// replaced, or removed with a value holding it, keeps what the record
    /// scrub wrote.
    pub fn restore(mut self, json: &mut Value) {
        if self.held.is_empty() {
            return;
        }
        let mut todo = vec![json];
        while let Some(node) = todo.pop() {
            match node {
                Value::Array(items) => {
                    if let Some(i) = self.index(items)
                        && let Some((_, value)) = self.held.get_mut(i)
                        && let Some(value) = value.take()
                    {
                        items[1] = value;
                    } else {
                        todo.extend(items.iter_mut());
                    }
                }
                Value::Object(map) => todo.extend(map.values_mut()),
                _ => {}
            }
        }
    }
}

/// Insert `value` under `name`, `true` when a key read the same way is there
/// already, as `1` and `"1"` are.
fn put(out: &mut Map<String, Value>, name: String, value: Value) -> bool {
    out.insert(name, value).is_some()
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

/// `value` back as Python, its keys as `scrub_value_with` wrote them, or the number each is.
pub fn to_python<'py>(
    py: Python<'py>,
    value: Value,
    numbered: &Numbered,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(b) => PyBool::new(py, b).to_owned().into_any(),
        Value::Number(n) => number(py, &n)?,
        Value::String(s) => PyString::new(py, &s).into_any(),
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(to_python(py, item, numbered)?)?;
            }
            list.into_any()
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                dict.set_item(numbered.written(&key), to_python(py, item, numbered)?)?;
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
    int_digits(value).map(Value::String)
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

/// The text the number rule reads: the value of an int or float, a string as
/// it is, nothing for anything else.
fn number_text(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if value.is_instance_of::<PyBool>() {
        return Ok(String::new());
    }
    if let Ok(s) = value.cast::<PyString>() {
        return Ok(lossy(s));
    }
    Ok(own_text(value)?.unwrap_or_default())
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
