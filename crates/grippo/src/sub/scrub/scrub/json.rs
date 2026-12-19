// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/json.rs
// Purpose:   Scrub a JSON record in place, field by field with its key path
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Scrubber::scrub_value_with`]: the record's structure rules, then every string
//! through [`Scrubber::scrub_field_with`] with its key path. An array element
//! takes the array's key as its name, so `passwords: [..]` redacts each
//! element. Both walks keep their own stack. `serde_json` recurses to clone
//! and to drop a `Value`, as a scrub does with one it copies or replaces
//! whole, so a `Value` built deeper than `serde_json`'s parser allows, 128
//! levels, is the caller's to bound.

use std::borrow::Cow;
use std::convert::Infallible;
use std::fmt::Write as _;

use serde_json::Value;

use super::logfp::{RecordUnit, UnitOf};
use super::walk::{Event, ValueKind, Values, recycle, surviving, unit_text};
use super::{FindKind, Report, Scrub, ScrubScratch, Scrubber};

impl Scrubber {
    /// [`Scrubber::scrub_value_with`] on buffers from [`Scrubber::with_buffers`].
    pub fn scrub_value(&self, value: &mut Value) -> bool {
        self.with_buffers(|scratch, report| self.scrub_value_with(value, scratch, report))
    }

    /// Scrub `value` in place. `true` when anything changed.
    ///
    /// A redacted number or boolean becomes its token, a string. A number or
    /// boolean is redacted only under a credential field name, never for its
    /// digits. A key holding a secret becomes the mask, counted as
    /// [`FindKind::Malformed`] on the credential-field row, and its value is
    /// scrubbed as any other. Any other key the text or PII layers change
    /// becomes what they write, its finds counted as a value's are. An object
    /// where two keys would become one, two holding a secret, one beside the
    /// mask, or two the layers write alike, fails the whole value closed: it
    /// becomes the mask, counted once as malformed, and its other finds
    /// aren't counted. A key below a list or object replaced whole goes with
    /// it and isn't read.
    pub fn scrub_value_with(
        &self,
        value: &mut Value,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        self.scrub_value_read(value, &ValueReads::NONE, scratch, report)
    }

    /// [`Scrubber::scrub_value_with`] for a caller that took a string out of
    /// `value` and left a null in its place, to scrub it as the field it is
    /// once the record is whole. `held` gives that string for each null of
    /// `value` it is called with, `None` for a null that is one. A list or
    /// object a rule replaces whole is hashed with the string in the null's
    /// place, so the hash follows the secret the container holds. Nothing
    /// else reads it.
    pub fn scrub_value_held_with(
        &self,
        value: &mut Value,
        held: &dyn Fn(&Value) -> Option<Vec<u8>>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        self.scrub_value_read(value, &ValueReads(Some(held)), scratch, report)
    }

    fn scrub_value_read(
        &self,
        value: &mut Value,
        reads: &ValueReads<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        let Some((edits, rekey)) = self.value_edits(value, reads, scratch, report) else {
            return self
                .value_closed(report)
                .map(|mask| *value = mask)
                .is_some();
        };
        if !edits.is_empty() {
            replace(value, &edits);
        }
        let rekeyed = rekey && self.rename_keys(value, scratch);
        !edits.is_empty() || rekeyed
    }

    /// Scrub one field's value as [`Scrubber::scrub_field_with`] does, `path`
    /// naming it in `record`, the record it belongs to. Every name and value
    /// of `record`, with `path` and `value`, is the unit a [`super::LogFp`]
    /// exemption reads, so the field counts before it is inserted. For a
    /// caller that scrubs a value of a record it builds, before the record is
    /// whole.
    pub fn scrub_record_field_with(
        &self,
        record: &Value,
        path: &[&str],
        value: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let fill = |out: &mut String| {
            unit_text(&events(record, |_| {}), &ValueReads::NONE, out);
            for key in path {
                out.push_str(key);
                out.push('\n');
            }
            out.push_str(&String::from_utf8_lossy(value));
        };
        let unit = RecordUnit::new(&fill);
        self.scrub_field_in(path, value, UnitOf::Record(&unit), scratch, report)
    }

    /// Each value of `root` the rules replace, by its index in [`events`]'
    /// walk, with its new bytes, in document order, and whether a key is
    /// renamed. `None`, with nothing counted, when two keys of an object
    /// would become one. With a scope or an exception, keys are read once the
    /// values are, so a key below a value replaced whole goes unread.
    fn value_edits(
        &self,
        root: &Value,
        reads: &ValueReads<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<(Vec<(usize, Vec<u8>)>, bool)> {
        self.counted(scratch, report, |scratch, report| {
            let mut edits: Vec<(usize, Vec<u8>)> = Vec::new();
            let scoped = self.names_scoped();
            let mut names = self.take_names(scratch);
            let mut may_mask = false;
            let mut events = recycle(std::mem::take(&mut scratch.value_events));
            let mut todo = recycle(std::mem::take(&mut scratch.value_todo));
            let memo = &mut scratch.keys;
            fill_events(root, (&mut events, &mut todo), |key| {
                if !scoped {
                    names.push(key.as_bytes());
                    may_mask = may_mask || self.key_may_mask(key.as_bytes(), memo);
                }
            });
            scratch.value_todo = recycle(todo);
            let mut observed = Vec::new();
            let mut held = self.names_hold_secret(names, scratch, &mut observed);
            let read = self.scrub_events(&mut events, reads, scratch, report, |at, out, _| {
                edits.push((at.0, out));
            });
            // A Value's reads can't fail.
            debug_assert!(read.is_ok());
            // Keys below a value replaced whole go with it, so an observed
            // find is read again without them.
            if scoped || (!observed.is_empty() && !edits.is_empty()) {
                observed.clear();
                (held, may_mask) = self.read_keys_mask(&events, &edits, scratch, &mut observed);
            }
            self.count_observed(observed, report);
            let rekey = if held || may_mask {
                self.count_renames(root, &edits, scratch, report)
            } else {
                Ok(false)
            };
            scratch.value_events = recycle(events);
            Ok::<_, Collide>((edits, rekey?))
        })
        .ok()
    }

    /// Whether a key of `events` read as a name, below no value `edits`
    /// replaced whole, holds a secret, and whether the text or PII layers
    /// may change one, each observed secret put in `observed`.
    #[cold]
    #[inline(never)]
    fn read_keys_mask(
        &self,
        events: &[Event<'_, (usize, &Value)>],
        edits: &[(usize, Vec<u8>)],
        scratch: &mut ScrubScratch,
        observed: &mut Vec<(usize, Vec<u8>)>,
    ) -> (bool, bool) {
        let left = surviving(events, edits.iter().map(|(at, _)| *at), Vec::new());
        let mut names = self.take_names(scratch);
        let mut may_mask = false;
        for i in self.names_left(events, left) {
            if let Some(key) = events[i].key() {
                names.push(key.as_bytes());
                may_mask = may_mask || self.key_may_mask(key.as_bytes(), &mut scratch.keys);
            }
        }
        (self.names_hold_secret(names, scratch, observed), may_mask)
    }

    /// The key `key` of an object at `path` becomes: the mask when it holds a
    /// secret, else what the text and PII layers write, `None` when it stays,
    /// as it does where the scope or an exception leaves it unread. A
    /// secret's find is counted malformed, the rest as a value's finds.
    fn renamed_key(
        &self,
        (path, key): (&[Cow<'_, str>], &str),
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<String> {
        if self.names_scoped() {
            let full: Vec<&str> = path.iter().map(|k| &**k).chain([key]).collect();
            if !self.reads_name(&full) {
                return None;
            }
        }
        if self.value_key_holds_secret(key, scratch) {
            report.add_n(self.compiled().rules.len(), FindKind::Malformed, 1);
            return Some(self.pair_token.clone());
        }
        let out = self.mask_name(key.as_bytes(), scratch, report)?;
        Some(String::from_utf8_lossy(&out).into_owned())
    }

    /// Counts every key of `root` renamed, below no value `edits` replaced
    /// whole. `true` when one is renamed, `false` under observe. `Collide`
    /// when two keys of an object would become one.
    fn count_renames(
        &self,
        root: &Value,
        edits: &[(usize, Vec<u8>)],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Collide> {
        let mut replaced = edits.iter().map(|(at, _)| *at).peekable();
        let mut index = 0;
        let mut renamed = false;
        let mut at = Path::default();
        let mut todo: Vec<(&Value, usize, Option<Cow<'_, str>>)> = vec![(root, 0, None)];
        while let Some((node, depth, key)) = todo.pop() {
            if replaced.next_if_eq(&index).is_some() {
                index += values_in(node);
                continue;
            }
            index += 1;
            let path = at.enter(depth, key);
            match node {
                Value::Object(map) => {
                    // Each key as it will read, once one is renamed.
                    let mut finals: Option<Vec<Cow<'_, str>>> = None;
                    for (n, key) in map.keys().enumerate() {
                        let new = self.renamed_key((path, key), scratch, report);
                        if new.is_some() && finals.is_none() {
                            let before = map.keys().take(n).map(|k| Cow::Borrowed(k.as_str()));
                            finals = Some(before.collect());
                        }
                        if let Some(finals) = finals.as_mut() {
                            renamed |= new.is_some();
                            finals.push(new.map_or(Cow::Borrowed(key.as_str()), Cow::Owned));
                        }
                    }
                    if let Some(mut finals) = finals {
                        finals.sort_unstable();
                        if finals.windows(2).any(|w| w[0] == w[1]) {
                            return Err(Collide);
                        }
                    }
                    let members = map.iter().rev();
                    todo.extend(
                        members.map(|(k, c)| (c, depth + 1, Some(Cow::Borrowed(k.as_str())))),
                    );
                }
                Value::Array(items) => {
                    todo.extend(items.iter().rev().map(|c| (c, depth + 1, None)));
                }
                _ => {}
            }
        }
        let rekey = renamed && !self.redactor.observes();
        if rekey {
            report.set_changed();
        }
        Ok(rekey)
    }

    /// Whether `key` holds a secret. The mask never does, even when a rule
    /// matches it, so a scrubbed value scrubs again unchanged.
    fn value_key_holds_secret(&self, key: &str, scratch: &mut ScrubScratch) -> bool {
        key != self.pair_token && self.holds_secret(key.as_bytes(), scratch)
    }

    /// Counts a value failing closed as one malformed find: the mask it
    /// becomes, `None` under observe.
    #[cold]
    fn value_closed(&self, report: &mut Report) -> Option<Value> {
        self.own(report);
        report.add_n(self.compiled().rules.len(), FindKind::Malformed, 1);
        if self.redactor.observes() {
            return None;
        }
        report.set_changed();
        Some(Value::String(self.pair_token.clone()))
    }

    /// Renames each key of `root` that [`Scrubber::count_renames`] counted,
    /// once every value it replaced is written. `true` when one was.
    #[cold]
    fn rename_keys(&self, root: &mut Value, scratch: &mut ScrubScratch) -> bool {
        // The finds were counted with the edits.
        let mut probe = self.report();
        let mut renamed = false;
        let mut at = Path::default();
        let mut todo: Vec<(&mut Value, usize, Option<Cow<'_, str>>)> = vec![(root, 0, None)];
        while let Some((node, depth, key)) = todo.pop() {
            let path = at.enter(depth, key);
            match node {
                Value::Object(map) => {
                    let mut keys: Vec<(String, String)> = Vec::new();
                    for key in map.keys() {
                        if let Some(new) = self.renamed_key((path, key), scratch, &mut probe) {
                            keys.push((key.clone(), new));
                        }
                    }
                    // Every old key goes before a new one comes, so none is overwritten.
                    let moved: Vec<(String, Value, String)> = keys
                        .into_iter()
                        .filter_map(|(old, new)| Some((new, map.remove(&old)?, old)))
                        .collect();
                    renamed |= !moved.is_empty();
                    // A member's path keeps the key it had, as count_renames read it.
                    let mut was: Vec<(String, String)> = Vec::new();
                    for (new, value, old) in moved {
                        if self.names_scoped() {
                            was.push((new.clone(), old));
                        }
                        map.insert(new, value);
                    }
                    todo.extend(map.iter_mut().map(|(k, c)| {
                        let old = was.iter().find(|(new, _)| new == k);
                        let key = old.map_or(Cow::Borrowed(k.as_str()), |(_, old)| {
                            Cow::Owned(old.clone())
                        });
                        (c, depth + 1, Some(key))
                    }));
                }
                Value::Array(items) => {
                    todo.extend(items.iter_mut().map(|c| (c, depth + 1, None)));
                }
                _ => {}
            }
        }
        renamed
    }
}

/// Two keys of one object that would become one.
#[derive(Debug)]
struct Collide;

/// The keys of the node a depth-first walk of a `Value` is at, a list's
/// items adding none.
#[derive(Debug, Default)]
struct Path<'v> {
    keys: Vec<Cow<'v, str>>,
    /// The length of `keys` at each depth.
    lens: Vec<usize>,
}

impl<'v> Path<'v> {
    /// The path of the node at `depth` under `key`, the walk's last node one
    /// above it or beside one of its ancestors.
    fn enter(&mut self, depth: usize, key: Option<Cow<'v, str>>) -> &[Cow<'v, str>] {
        self.lens.truncate(depth);
        self.keys.truncate(self.lens.last().copied().unwrap_or(0));
        self.keys.extend(key);
        self.lens.push(self.keys.len());
        &self.keys
    }
}

impl Scrub for Value {
    type Error = Infallible;

    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Infallible> {
        Ok(scrubber.scrub_value_with(self, scratch, report))
    }

    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Infallible> {
        let Some((edits, rekey)) = scrubber.value_edits(self, &ValueReads::NONE, scratch, report)
        else {
            return Ok(scrubber.value_closed(report));
        };
        if edits.is_empty() && !rekey {
            return Ok(None);
        }
        let mut copy = self.clone();
        if !edits.is_empty() {
            replace(&mut copy, &edits);
        }
        let rekeyed = rekey && scrubber.rename_keys(&mut copy, scratch);
        Ok((!edits.is_empty() || rekeyed).then_some(copy))
    }
}

/// The values of a `serde_json::Value`, each with its index in document order.
type Events<'a> = Vec<Event<'a, (usize, &'a Value)>>;

/// A value of a `serde_json::Value` still to read: the value, its depth and its key.
pub(super) type Todo<'a> = (&'a Value, usize, Option<&'a str>);

/// Every value in `root`, in document order with its index in that order,
/// each object's keys handed to `key`.
fn events(root: &Value, key: impl FnMut(&str)) -> Events<'_> {
    let (mut out, mut todo) = (Vec::new(), Vec::new());
    fill_events(root, (&mut out, &mut todo), key);
    out
}

/// [`events`] into `out`, both it and the working space `todo` empty to start,
/// `todo` empty at the end.
fn fill_events<'a>(
    root: &'a Value,
    (out, todo): (&mut Events<'a>, &mut Vec<Todo<'a>>),
    mut key: impl FnMut(&str),
) {
    todo.push((root, 0, None));
    while let Some((v, depth, at)) = todo.pop() {
        let kind = match v {
            Value::Null => ValueKind::Null,
            Value::Bool(_) | Value::Number(_) => ValueKind::Scalar,
            Value::String(_) => ValueKind::Str,
            Value::Array(items) => {
                todo.extend(items.iter().rev().map(|c| (c, depth + 1, None)));
                ValueKind::List
            }
            Value::Object(map) => {
                map.keys().for_each(|k| key(k));
                todo.extend(
                    map.iter()
                        .rev()
                        .map(|(k, c)| (c, depth + 1, Some(k.as_str()))),
                );
                ValueKind::Map
            }
        };
        let index = out.len();
        out.push(Event::new(depth, at.map(Cow::Borrowed), kind, (index, v)));
    }
}

/// Replaces the value at each index in `edits` with its string, the indices
/// ascending in the order [`events`] walks, in `root` or in a clone of it.
fn replace(root: &mut Value, edits: &[(usize, Vec<u8>)]) {
    let mut next = edits.iter().peekable();
    let mut index = 0;
    let mut todo: Vec<&mut Value> = vec![root];
    while let Some(node) = todo.pop() {
        let Some((at, out)) = next.peek() else {
            break;
        };
        if *at == index {
            index += values_in(node);
            *node = Value::String(String::from_utf8_lossy(out).into_owned());
            next.next();
            continue;
        }
        index += 1;
        match node {
            Value::Object(map) => todo.extend(map.values_mut().rev()),
            Value::Array(items) => todo.extend(items.iter_mut().rev()),
            _ => {}
        }
    }
}

/// How many values [`events`] walks in `root`, itself included.
fn values_in(root: &Value) -> usize {
    let mut n = 0;
    let mut todo = vec![root];
    while let Some(node) = todo.pop() {
        n += 1;
        match node {
            Value::Object(map) => todo.extend(map.values()),
            Value::Array(items) => todo.extend(items),
            _ => {}
        }
    }
    n
}

/// The rules' reads over a `Value` and its walk index, and the strings held
/// out of its nulls.
struct ValueReads<'h>(Option<&'h dyn Fn(&Value) -> Option<Vec<u8>>>);

impl ValueReads<'_> {
    const NONE: Self = Self(None);
}

impl<'a> Values<'a, (usize, &'a Value)> for ValueReads<'_> {
    fn held(&self, (_, at): (usize, &'a Value)) -> Option<Cow<'a, [u8]>> {
        self.0?(at).map(Cow::Owned)
    }

    fn bytes(&self, (_, at): (usize, &'a Value)) -> Option<Cow<'a, [u8]>> {
        match at {
            Value::String(s) => Some(Cow::Borrowed(s.as_bytes())),
            _ => None,
        }
    }

    fn scalar(&self, (_, at): (usize, &'a Value), out: &mut String) -> Option<()> {
        match at {
            // Writing to a String can't fail.
            Value::Number(n) => write!(out, "{n}").ok(),
            Value::Bool(b) => {
                out.push_str(if *b { "true" } else { "false" });
                Some(())
            }
            _ => None,
        }
    }
}
