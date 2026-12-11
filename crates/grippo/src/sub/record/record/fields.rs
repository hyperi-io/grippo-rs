// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields.rs
// Purpose:   The fields a parser chain wrote, read as a nested record by dotted name
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Fields`] as a [`Record`]. A full name splits into keys as
//! [`crate::sub::record::path`] writes them, so `syslog.host` is the key `host` in the
//! object `syslog`, and `labels["app.kind"]` the key `app.kind` in `labels`.
//! A name written more than once is a list, a name with longer names below it
//! is an object, and a `Hint::Json` value is read as JSON, paths below it
//! included. Two spellings of one key, `a` and `["a"]`, are one name.
//!
//! The fields are a flat namespace, so a field named `a` and fields named
//! `a.b` coexist. `find` of a path is the field of that name, else the object
//! of the names below it, else a value inside the nearest `Hint::Json` field
//! above it. [`Record::find_below`] is `find` of the place's path joined with
//! the rest, so `find_below(find(p), q)` is `find(p ++ q)` for every list,
//! object and field, and inside a `Hint::Json` value it reads the JSON.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::ops::Range;

use thiserror::Error;
use wide::u8x32;

use crate::sub::core::Value;

use crate::sub::record::json::string_pieces;
use crate::sub::record::number::{Number, NumberReading, Whole, number_from_hint, whole};
use crate::sub::record::parse::{FieldValue, Fields, Hint};
use crate::sub::record::path::{after_key, below, first_key, keys};

use super::{Kind, Miss, Node, Reads, Record, Walk, Wanted, json, number};

/// How deep an object built from dotted names may nest before it's refused
/// as malformed, so the build's recursion stays bounded.
const MAX_NESTING: usize = 64;

/// Where a value sits in [`Fields`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldsAt<'a>(Place<'a>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place<'a> {
    /// The field at this position, its name written once.
    One(usize),
    /// A name written more than once, its first position: a list.
    Many(usize),
    /// The names below a prefix: the first `len` bytes of this field's name.
    Object { witness: usize, len: usize },
    /// A value inside the `Hint::Json` field at this position, its JSON text.
    Json(usize, &'a str),
}

impl<'a, 'v: 'a> Record<'a> for &'a Fields<'v> {
    type At = FieldsAt<'a>;
    const ONE_PASS: bool = true;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<FieldsAt<'a>, Miss> {
        locate(self, None, path).map(FieldsAt)
    }

    /// The fields grouped once by their first key, so each path looks only at
    /// the fields that share its first key.
    fn find_all<F: FnMut(usize, Result<FieldsAt<'a>, Miss>)>(self, reads: &Reads, out: F) {
        self.find_some(reads, &Wanted::all(), out);
    }

    /// As [`Record::find_all`], for the paths `wanted` names: the grouping is
    /// built once and only those paths look in it.
    fn find_some<F: FnMut(usize, Result<FieldsAt<'a>, Miss>)>(
        self,
        reads: &Reads,
        wanted: &Wanted,
        mut out: F,
    ) {
        let level = Level::new(self, Within::All, None);
        let groups: HashMap<&str, &[usize]> = level
            .keys
            .iter()
            .map(|(key, run)| (&**key, &level.order[run.clone()]))
            .collect();
        for (i, path) in reads.paths().enumerate().filter(|&(i, _)| wanted.has(i)) {
            let group = path
                .first()
                .and_then(|key| groups.get(key.as_str()))
                .copied()
                .unwrap_or_default();
            out(
                i,
                locate_in(self, named(self, group.iter().copied()), None, path).map(FieldsAt),
            );
        }
    }

    fn find_below<K: AsRef<str>>(self, at: FieldsAt<'a>, path: &[K]) -> Result<FieldsAt<'a>, Miss> {
        if path.is_empty() {
            return Ok(at);
        }
        let place = match at.0 {
            Place::One(i) | Place::Many(i) => {
                joined(self, self.name_at(i).ok_or(Miss::Malformed)?, path)?
            }
            Place::Object { witness, len } => joined(self, prefix_of(self, witness, len)?, path)?,
            Place::Json(i, raw) => Place::Json(i, json::below(raw, path)?),
        };
        Ok(FieldsAt(place))
    }

    /// A `Hint::Json` field is the kind its first byte names, its JSON
    /// unchecked.
    fn kind(self, at: FieldsAt<'a>) -> Result<Kind, Miss> {
        match at.0 {
            Place::One(i) => kind(value(self, i)?),
            Place::Many(_) => Ok(Kind::List),
            Place::Object { .. } => Ok(Kind::Map),
            Place::Json(_, raw) => json::kind(raw),
        }
    }

    /// A number reads as [`NumberReading::Cel`], which reads the spelling
    /// and not the hint. A number or bool hint whose text isn't one is a
    /// string, as the parser wrote it.
    fn value(self, at: FieldsAt<'a>) -> Result<Value<'a>, Miss> {
        read(self, at, NumberReading::Cel)
    }

    /// A number reads as [`NumberReading::Exact`] under the hint, as
    /// `number_from_hint` reads it. A number that has no value there is a
    /// string, as the parser wrote it.
    fn value_exact(self, at: FieldsAt<'a>) -> Result<Value<'a>, Miss> {
        read(self, at, NumberReading::Exact)
    }

    /// A number a parser wrote as a number is that number, parsed from
    /// nothing.
    fn scalar(self, at: FieldsAt<'a>) -> Result<Option<Value<'a>>, Miss> {
        match at.0 {
            Place::One(i) => scalar(value(self, i)?, NumberReading::Cel),
            Place::Many(_) | Place::Object { .. } => Ok(None),
            Place::Json(_, raw) => json::scalar(raw, NumberReading::Cel),
        }
    }

    fn text(self, at: FieldsAt<'a>) -> Result<Cow<'a, str>, Miss> {
        match at.0 {
            Place::One(i) => {
                let value = value(self, i)?;
                if value.hint == Hint::Json {
                    json::text(json_text(value)?)
                } else {
                    value.utf8().map(Cow::Borrowed)
                }
            }
            Place::Json(_, raw) => json::text(raw),
            place => {
                let mut out = String::new();
                write_json(self, place, Within::All, 0, Form::Text, &mut out).map_err(miss)?;
                Ok(Cow::Owned(out))
            }
        }
    }
}

impl<'a, 'v: 'a> Walk<'a> for &'a Fields<'v> {
    /// Members come in first-written order. Every field is reached: longer
    /// names below a name that is a path follow it as an object with the same
    /// key, and any field the nesting doesn't reach comes last, whole, at
    /// depth 0.
    /// A `Hint::Json` value that doesn't parse is a string.
    fn walk<F: FnMut(Node<'a, FieldsAt<'a>>)>(self, mut visit: F) -> Result<(), Miss> {
        if names(self).any(|name| keys(name).nth(MAX_NESTING + 1).is_some()) {
            return Err(Miss::Malformed);
        }
        let mut seen = vec![false; self.len()];
        members(self, Within::All, None, 0, &mut seen, &mut visit)?;
        for i in 0..self.len() {
            if !seen[i] {
                let key = Cow::Borrowed(name_at(self, i));
                one(self, i, 0, Some(key), &mut seen, &mut visit)?;
            }
        }
        Ok(())
    }

    /// Each field's whole name. A key inside a value holding JSON is its
    /// node's, at its [`Node::key_at`].
    fn walk_named<F: FnMut(Node<'a, FieldsAt<'a>>)>(
        self,
        visit: F,
        names_of: &dyn Fn(super::Name<'_>, super::NameKeys<'_>),
    ) -> Result<(), Miss> {
        for name in names(self) {
            let path = |visit: &mut dyn FnMut(&str)| keys(name).for_each(|key| visit(&key));
            names_of(super::Name::Path(name.as_bytes()), Some(&path));
        }
        self.walk(visit)
    }

    /// `false` when a `Hint::Json` field isn't UTF-8 JSON, which the walk
    /// reads as a string.
    fn read_whole(self) -> bool {
        !json_unread(self)
    }

    /// A field's bytes as they are, UTF-8 or not, unless it holds JSON.
    fn bytes(self, at: FieldsAt<'a>) -> Result<Cow<'a, [u8]>, Miss> {
        if let Place::One(i) = at.0 {
            let value = value(self, i)?;
            let json = (value.hint == Hint::Json).then(|| json_text(value));
            return match json {
                Some(Ok(text)) => json::text(text).map(super::text_bytes),
                _ => Ok(Cow::Borrowed(value.bytes)),
            };
        }
        self.text(at).map(super::text_bytes)
    }

    /// One place by field position. A field holding JSON and the root of
    /// that JSON, as the walk gives it, are one place, and a value inside the
    /// JSON is placed by its span.
    fn same_place(self, one: FieldsAt<'a>, other: FieldsAt<'a>) -> bool {
        let field = |at: FieldsAt<'a>| match at.0 {
            Place::Json(i, raw) if json_root(self, i, raw) => Place::One(i),
            place => place,
        };
        match (field(one), field(other)) {
            (Place::Json(i, raw), Place::Json(j, other)) => i == j && std::ptr::eq(raw, other),
            (place, other) => place == other,
        }
    }

    /// A list or object is read as JSON, which leaves out any name below a
    /// name it holds as a value, so such a list or object opens no layer, and
    /// nor does a field hinted as JSON that doesn't parse.
    fn mount_bytes(self, at: FieldsAt<'a>) -> Result<Cow<'a, [u8]>, Miss> {
        if let Place::One(i) = at.0 {
            let value = value(self, i)?;
            if value.hint == Hint::Json {
                return json::text(json_text(value)?).map(super::text_bytes);
            }
        }
        let dropped = match at.0 {
            Place::Many(first) => self
                .name_at(first)
                .is_some_and(|name| names(self).any(|n| under(n, Some(name)).is_some())),
            Place::Object { witness, len } => {
                let prefix = prefix_of(self, witness, len)?;
                nests(self, prefix)
            }
            Place::One(_) | Place::Json(..) => false,
        };
        if dropped {
            return Err(Miss::Malformed);
        }
        self.bytes(at)
    }
}

/// Every field's name, in write order.
fn names<'f>(fields: &'f Fields<'_>) -> impl Iterator<Item = &'f str> {
    fields.names()
}

/// The fields at `positions`, each with its name.
fn named<'f>(
    fields: &'f Fields<'_>,
    positions: impl Iterator<Item = usize>,
) -> impl Iterator<Item = (usize, &'f str)> {
    positions.map(move |i| (i, name_at(fields, i)))
}

/// The name of field `i`, which is one of `fields`.
fn name_at<'f>(fields: &'f Fields<'_>, i: usize) -> &'f str {
    fields.name_at(i).unwrap_or_default()
}

/// One field's value, as the read rules take it.
#[derive(Clone, Copy)]
struct Val<'f> {
    fields: &'f Fields<'f>,
    i: usize,
    bytes: &'f [u8],
    hint: Hint,
}

impl<'f> Val<'f> {
    /// The bytes as text.
    fn utf8(self) -> Result<&'f str, Miss> {
        match self.fields.text_at(self.i) {
            Some(Ok(text)) => Ok(text),
            _ => Err(Miss::Malformed),
        }
    }

    /// The number a parser wrote as one, else the text read under the hint.
    fn number(self) -> Option<Number> {
        self.fields
            .number_at(self.i)
            .or_else(|| number_from_hint(self.bytes, self.hint))
    }
}

/// Whether a name below `prefix` has another name below it, so the object
/// holds a value and names under it. Sorted by keys, a name that has names
/// below it sits right before one of them.
fn nests(fields: &Fields<'_>, prefix: &str) -> bool {
    let mut rests: Vec<Vec<Cow<'_, str>>> = names(fields)
        .filter_map(|name| under(name, Some(prefix)))
        .map(|rest| keys(rest).collect())
        .collect();
    rests.sort_unstable();
    rests
        .windows(2)
        .any(|pair| pair[1].len() > pair[0].len() && pair[1].starts_with(&pair[0]))
}

/// Whether `raw` is the whole JSON value field `i` holds.
fn json_root(fields: &Fields<'_>, i: usize, raw: &str) -> bool {
    value(fields, i)
        .and_then(json_text)
        .is_ok_and(|text| std::ptr::eq(text, raw))
}

/// A `Hint::Json` field's text less the whitespace around its value, the
/// root the walk gives, so a lookup reads the same text the walk does.
/// `Malformed` when it isn't JSON, which the walk reads as a string.
fn json_text(value: Val<'_>) -> Result<&str, Miss> {
    json_text_within(value, 0)
}

/// As [`json_text`], for a value written inside `outer` containers.
fn json_text_within(value: Val<'_>, outer: usize) -> Result<&str, Miss> {
    let text = value.utf8()?;
    if !json::valid_within(text, outer) {
        return Err(Miss::Malformed);
    }
    Ok(text.trim_matches(JSON_SPACE))
}

/// The bytes JSON reads as white space.
const JSON_SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// Whether a `Hint::Json` field in `fields` isn't UTF-8 JSON.
pub(super) fn json_unread(fields: &Fields<'_>) -> bool {
    (0..fields.len()).any(|i| {
        fields.hint_at(i) == Some(Hint::Json) && value(fields, i).and_then(json_text).is_err()
    })
}

/// Where a prefix's fields can be: among every field, or among those below
/// its parent prefix, since a name below a prefix is below the parent it
/// extends.
#[derive(Clone, Copy)]
enum Within<'p> {
    All,
    Group(&'p [usize]),
}

impl Within<'_> {
    /// How many fields it holds.
    const fn len(self, fields: &Fields<'_>) -> usize {
        match self {
            Self::All => fields.len(),
            Self::Group(group) => group.len(),
        }
    }

    /// The fields it holds, in order, each with its name.
    fn named<'f>(self, fields: &'f Fields<'_>) -> impl Iterator<Item = (usize, &'f str)> {
        let (all, group) = match self {
            Self::All => (Some(names(fields).enumerate()), None),
            Self::Group(group) => (None, Some(named(fields, group.iter().copied()))),
        };
        all.into_iter().flatten().chain(group.into_iter().flatten())
    }
}

/// The fields below a prefix, grouped by the first key of their names, so a
/// key looks only at the fields that share it.
struct Level<'a> {
    /// The positions with one first key together and in order.
    order: Vec<usize>,
    /// Each distinct first key in first-written order, and its run in `order`.
    keys: Vec<(Cow<'a, str>, Range<usize>)>,
}

impl<'a> Level<'a> {
    /// The fields in `within` below `prefix`, `None` for the root.
    fn new(fields: &'a Fields<'_>, within: Within<'_>, prefix: Option<&str>) -> Self {
        let mut keyed: Vec<(Cow<'a, str>, usize)> = Vec::with_capacity(within.len(fields));
        let mut keep = |i: usize, name: &'a str| {
            if let Some(rest) = under(name, prefix) {
                keyed.push((first_key(rest).0, i));
            }
        };
        match within {
            Within::All => names(fields)
                .enumerate()
                .for_each(|(i, name)| keep(i, name)),
            Within::Group(group) => group.iter().for_each(|&i| keep(i, name_at(fields, i))),
        }
        keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut order = Vec::with_capacity(keyed.len());
        let mut keys: Vec<(Cow<'a, str>, Range<usize>)> = Vec::with_capacity(keyed.len());
        for (key, i) in keyed {
            match keys.last_mut() {
                Some((last, run)) if *last == key => run.end += 1,
                _ => keys.push((key, order.len()..order.len() + 1)),
            }
            order.push(i);
        }
        keys.sort_unstable_by_key(|(_, run)| order[run.start]);
        Self { order, keys }
    }
}

/// The positions, in order, of the fields in `group` below `prefix`. A group
/// is the fields that share one first key, so a prefix that starts with that
/// key finds every field below it there, however a name spells its keys.
fn below_in(fields: &Fields<'_>, group: &[usize], prefix: &str) -> Vec<usize> {
    group
        .iter()
        .copied()
        .filter(|&i| under(name_at(fields, i), Some(prefix)).is_some())
        .collect()
}

/// The bytes the first `keys` keys of `name` take, as `name` spells them.
fn key_bytes(name: &str, keys: usize) -> Option<usize> {
    let mut left = name;
    for at in 0..keys {
        if at > 0 {
            left = after_key(left)?;
        }
        left = first_key(left).1;
    }
    Some(name.len() - left.len())
}

/// Visits each member of the fields in `within` below `prefix`, `None` for
/// the root, once per key.
fn members<'a, F: FnMut(Node<'a, FieldsAt<'a>>)>(
    fields: &'a Fields<'_>,
    within: Within<'_>,
    prefix: Option<&'a str>,
    depth: usize,
    seen: &mut [bool],
    visit: &mut F,
) -> Result<(), Miss> {
    let level = Level::new(fields, within, prefix);
    for (key, run) in &level.keys {
        let group = &level.order[run.clone()];
        let node = |kind, place| Node {
            depth,
            key: Some(key.clone()),
            kind,
            at: FieldsAt(place),
            key_is_value: false,
            key_at: None,
        };
        let group_names = named(fields, group.iter().copied());
        let exact: &'a str = match locate_in(fields, group_names, prefix, &[&**key])? {
            Place::One(i) => {
                one(fields, i, depth, Some(key.clone()), seen, visit)?;
                name_at(fields, i)
            }
            Place::Many(first) => {
                let name = name_at(fields, first);
                visit(node(Kind::List, Place::Many(first)));
                for &i in group {
                    if same_name(name_at(fields, i), name) {
                        one(fields, i, depth + 1, None, seen, visit)?;
                    }
                }
                name
            }
            Place::Object { witness, len } => {
                visit(node(Kind::Map, Place::Object { witness, len }));
                let inner = prefix_of(fields, witness, len)?;
                let below = below_in(fields, group, inner);
                members(
                    fields,
                    Within::Group(&below),
                    Some(inner),
                    depth + 1,
                    seen,
                    visit,
                )?;
                continue;
            }
            Place::Json(..) => return Err(Miss::Malformed),
        };
        let below = below_in(fields, group, exact);
        if let Some(&witness) = below.first() {
            // The prefix is as the witness spells it, which `exact` may not.
            let len =
                key_bytes(name_at(fields, witness), keys(exact).count()).ok_or(Miss::Malformed)?;
            visit(node(Kind::Map, Place::Object { witness, len }));
            members(
                fields,
                Within::Group(&below),
                Some(exact),
                depth + 1,
                seen,
                visit,
            )?;
        }
    }
    Ok(())
}

/// Visits the field at `i`, and the values inside it when it holds JSON.
fn one<'a, F: FnMut(Node<'a, FieldsAt<'a>>)>(
    fields: &'a Fields<'_>,
    i: usize,
    depth: usize,
    key: Option<Cow<'a, str>>,
    seen: &mut [bool],
    visit: &mut F,
) -> Result<(), Miss> {
    if let Some(s) = seen.get_mut(i) {
        *s = true;
    }
    let value = value(fields, i)?;
    if value.hint == Hint::Json
        && let Ok(text) = value.utf8()
    {
        let mut root = Some(key.clone());
        let walked = json::values(text, |level, inner, kind, raw| {
            let (key, key_at) = match inner {
                _ if level == 0 => (root.take().flatten(), None),
                Some((name, raw_key)) => (Some(name), Some(FieldsAt(Place::Json(i, raw_key)))),
                None => (None, None),
            };
            visit(Node {
                depth: depth + level,
                key,
                kind,
                at: FieldsAt(Place::Json(i, raw)),
                key_is_value: false,
                key_at,
            });
        });
        if walked.is_ok() {
            return Ok(());
        }
    }
    visit(Node {
        depth,
        key,
        kind: hinted(value),
        at: FieldsAt(Place::One(i)),
        key_is_value: false,
        key_at: None,
    });
    Ok(())
}

/// Where a value sits in [`Fields`], by position, so the fields can be
/// changed while it's held.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum Spot {
    /// One field.
    One(usize),
    /// Every field written under the name at this position.
    Many(usize),
    /// Every field below the first `len` bytes of this field's name.
    Object { witness: usize, len: usize },
    /// A span of a `Hint::Json` field's bytes.
    Inside { field: usize, span: Range<usize> },
}

/// Where `at` sits, by position.
#[doc(hidden)]
pub fn spot(fields: &Fields<'_>, at: FieldsAt<'_>) -> Result<Spot, Miss> {
    Ok(match at.0 {
        Place::One(i) => Spot::One(i),
        Place::Many(i) => Spot::Many(i),
        Place::Object { witness, len } => Spot::Object { witness, len },
        Place::Json(field, raw) => {
            let bytes = fields.bytes_at(field).ok_or(Miss::Malformed)?;
            let span = json::span_in(bytes, raw).ok_or(Miss::Malformed)?;
            Spot::Inside { field, span }
        }
    })
}

/// Sets each value at a [`Spot`] to a string of the bytes given for it. A
/// list or object becomes one field under its name. Spots come from one walk
/// of these fields, none inside another.
#[doc(hidden)]
pub fn write_strings(fields: &mut Fields<'_>, mut edits: Vec<(Spot, Vec<u8>)>) -> Result<(), Miss> {
    edits.sort_by_key(|(spot, _)| match spot {
        Spot::Inside { field, span } => (*field, span.start),
        _ => (usize::MAX, 0),
    });
    let mut k = 0;
    while let Some((Spot::Inside { field, .. }, _)) = edits.get(k) {
        let field = *field;
        let bytes = fields.bytes_at(field).ok_or(Miss::Malformed)?;
        let mut out = Vec::with_capacity(bytes.len());
        let mut copied = 0;
        while let Some((Spot::Inside { field: f, span }, masked)) = edits.get(k)
            && *f == field
        {
            out.extend_from_slice(bytes.get(copied..span.start).ok_or(Miss::Malformed)?);
            json::push_string(&mut out, masked);
            copied = span.end;
            k += 1;
        }
        out.extend_from_slice(bytes.get(copied..).ok_or(Miss::Malformed)?);
        fields.set(field, &out, Hint::Json);
    }
    let (landed, gone) = landings(fields, edits[k..].iter().map(|(spot, _)| spot))?;
    let mut names: Vec<Option<String>> = Vec::new();
    for ((_, masked), (i, name)) in edits.drain(k..).zip(landed) {
        if i >= fields.len() {
            return Err(Miss::Malformed);
        }
        fields.set(i, &masked, Hint::Text);
        if name.is_some() {
            names.resize(fields.len(), None);
            names[i] = name;
        }
    }
    if !names.is_empty() {
        fields.rename_each(|i, _| names.get_mut(i).and_then(Option::take));
    }
    let mut i = 0;
    fields.retain(|_, _| {
        i += 1;
        !gone[i - 1]
    });
    Ok(())
}

/// The names [`write_strings`] leaves once `edits` are written, in order: a
/// list or object replaced whole once, under its name, and none below it.
#[doc(hidden)]
pub fn names_after<'f>(
    fields: &'f Fields<'_>,
    edits: &[(Spot, Vec<u8>)],
) -> Result<Vec<Cow<'f, str>>, Miss> {
    let whole = edits
        .iter()
        .map(|(spot, _)| spot)
        .filter(|spot| !matches!(spot, Spot::Inside { .. }));
    let (landed, gone) = landings(fields, whole)?;
    let mut all: Vec<Cow<'f, str>> = names(fields).map(Cow::Borrowed).collect();
    for (i, name) in landed {
        if let Some(name) = name {
            all[i] = Cow::Owned(name);
        }
    }
    Ok(all
        .into_iter()
        .zip(gone)
        .filter_map(|(name, gone)| (!gone).then_some(name))
        .collect())
}

/// Where each spot outside a `Hint::Json` field lands: the field written,
/// with the name it takes when an object is replaced whole, and whether
/// each field goes, as one below a list or object replaced whole does.
type Landings = (Vec<(usize, Option<String>)>, Vec<bool>);

/// See [`Landings`].
fn landings<'s>(
    fields: &Fields<'_>,
    spots: impl Iterator<Item = &'s Spot>,
) -> Result<Landings, Miss> {
    let mut gone = vec![false; fields.len()];
    let mut landed = Vec::new();
    for spot in spots {
        landed.push(match *spot {
            Spot::One(i) => (i, None),
            Spot::Many(first) => {
                let name = fields.name_at(first).ok_or(Miss::Malformed)?;
                for (i, n) in names(fields).enumerate() {
                    gone[i] |= i != first && same_name(n, name);
                }
                (first, None)
            }
            Spot::Object { witness, len } => {
                let prefix = prefix_of(fields, witness, len)?;
                let mut members = (0..fields.len())
                    .filter(|&i| under(name_at(fields, i), Some(prefix)).is_some());
                let first = members.next().ok_or(Miss::Malformed)?;
                for i in members {
                    gone[i] = true;
                }
                (first, Some(prefix.to_owned()))
            }
            Spot::Inside { .. } => return Err(Miss::Malformed),
        });
    }
    Ok((landed, gone))
}

/// How a field's name stands to a path below the same prefix.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum Relation {
    /// Unrelated.
    None,
    /// The first key matches and nothing more.
    Root,
    /// The name is the path.
    Exact,
    /// The name runs on below the path, which takes this many of its bytes.
    Below(usize),
    /// The name is the path's first this many keys.
    Into(usize),
}

/// Whether a path's first key is one a name spells plain, with no `.`, `[`,
/// `]` or `"`, so [`relate_plain`] can read a name against it by its bytes.
fn plain_key(key: &str) -> bool {
    !key.is_empty() && !key.bytes().any(|b| matches!(b, b'.' | b'[' | b']' | b'"'))
}

/// [`relate`] for a plain first key and a name that doesn't open with `[`,
/// whose first key is then its text up to a `.` or a quoted part. A name the
/// bytes leave open is read by [`relate`].
fn relate_plain<K: AsRef<str>>(rest: &str, first: &str, path: &[K]) -> Relation {
    let (name, key) = (rest.as_bytes(), first.as_bytes());
    if name.first() != key.first() || name.get(..key.len()) != Some(key) {
        return Relation::None;
    }
    match name.get(key.len()) {
        None if path.len() == 1 => Relation::Exact,
        Some(b'.') if path.len() == 1 => Relation::Below(key.len()),
        None | Some(b'.' | b'[') => relate(rest, path),
        Some(_) => Relation::None,
    }
}

/// How `rest`, a name with the prefix taken off, stands to `path`, key by
/// key: a key holding a dot matches only the quoted key it was written as.
#[allow(
    clippy::inline_always,
    reason = "left to the compiler, a call per field added up to 250 instructions to a lookup"
)]
#[inline(always)]
fn relate<K: AsRef<str>>(rest: &str, path: &[K]) -> Relation {
    let mut left = rest;
    for (i, key) in path.iter().enumerate() {
        let (first, after) = first_key(left);
        if first != key.as_ref() {
            return if i == 0 {
                Relation::None
            } else {
                Relation::Root
            };
        }
        let Some(next) = after_key(after) else {
            return if i + 1 == path.len() {
                Relation::Exact
            } else {
                Relation::Into(i + 1)
            };
        };
        if i + 1 == path.len() {
            return Relation::Below(rest.len() - after.len());
        }
        left = next;
    }
    Relation::None
}

#[cfg(test)]
thread_local! {
    /// Calls of [`under`] on this thread: how many times a test's walk looked
    /// at a field's name.
    static UNDER_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The name with `prefix` and the `.` after it taken off, or `None` outside
/// it. A quoted key below the prefix follows it with no `.`. The prefix is
/// read by its keys, so `a.x` is below `["a"]`.
fn under<'n>(name: &'n str, prefix: Option<&str>) -> Option<&'n str> {
    #[cfg(test)]
    UNDER_CALLS.with(|calls| calls.set(calls.get() + 1));
    let Some(p) = prefix else {
        return Some(name);
    };
    match name.strip_prefix(p).and_then(below) {
        None if spelled_apart(name, p) => under_keys(name, p),
        found => found,
    }
}

/// [`under`] by decoded keys, for a name that spells `prefix` another way.
fn under_keys<'n>(name: &'n str, prefix: &str) -> Option<&'n str> {
    let mut left = name;
    for (at, want) in keys(prefix).enumerate() {
        if at > 0 {
            left = after_key(left)?;
        }
        let (key, after) = first_key(left);
        if key != want {
            return None;
        }
        left = after;
    }
    below(left)
}

/// The place `path` names below `prefix`, `None` for the record's root. A
/// name that is the path wins over longer names below it.
fn locate<'a, K: AsRef<str>>(
    fields: &'a Fields<'_>,
    prefix: Option<&str>,
    path: &[K],
) -> Result<Place<'a>, Miss> {
    locate_in(fields, names(fields).enumerate(), prefix, path)
}

/// [`locate`] among the fields at `positions`, each with its name, which hold
/// every name that starts with the path's first key below `prefix`.
fn locate_in<'a, 'n, K: AsRef<str>>(
    fields: &'a Fields<'_>,
    positions: impl Iterator<Item = (usize, &'n str)>,
    prefix: Option<&str>,
    path: &[K],
) -> Result<Place<'a>, Miss> {
    if path.is_empty() {
        return Err(Miss::MissingRoot);
    }
    let mut exact: Option<(usize, bool)> = None;
    let mut below: Option<(usize, usize)> = None;
    let mut into: Option<(usize, usize)> = None;
    let mut root = false;
    let first = path[0].as_ref();
    let plain = plain_key(first);
    for (i, name) in positions {
        let Some(rest) = under(name, prefix) else {
            continue;
        };
        let relation = if plain && !rest.starts_with('[') {
            relate_plain(rest, first, path)
        } else {
            relate(rest, path)
        };
        match relation {
            Relation::None => {}
            Relation::Root => root = true,
            Relation::Exact => match &mut exact {
                Some((_, many)) => *many = true,
                None => exact = Some((i, false)),
            },
            Relation::Below(taken) => {
                below.get_or_insert((i, name.len() - rest.len() + taken));
            }
            Relation::Into(keys) => {
                if into.is_none_or(|(_, k)| keys < k) {
                    into = Some((i, keys));
                }
            }
        }
    }
    if let Some((i, many)) = exact {
        return Ok(if many { Place::Many(i) } else { Place::One(i) });
    }
    if let Some((witness, len)) = below {
        return Ok(Place::Object { witness, len });
    }
    if let Some((i, keys)) = into {
        let name = name_at(fields, i);
        let value = value(fields, i)?;
        let repeated = names(fields)
            .filter(|n| same_name(n, name))
            .nth(1)
            .is_some();
        if repeated || value.hint != Hint::Json {
            return Err(Miss::WrongParentType);
        }
        return json::below(json_text(value)?, &path[keys..]).map(|raw| Place::Json(i, raw));
    }
    Err(if prefix.is_none() && !root {
        Miss::MissingRoot
    } else {
        Miss::MissingField
    })
}

/// The value at position `i`. An `At` from another record may point past
/// this one's end.
fn value<'f>(fields: &'f Fields<'_>, i: usize) -> Result<Val<'f>, Miss> {
    match fields.value_at(i) {
        Some(FieldValue {
            bytes: Cow::Borrowed(bytes),
            hint,
        }) => Ok(Val {
            fields,
            i,
            bytes,
            hint,
        }),
        _ => Err(Miss::Malformed),
    }
}

/// The first `len` bytes of the name at position `witness`.
fn prefix_of<'f>(fields: &'f Fields<'_>, witness: usize, len: usize) -> Result<&'f str, Miss> {
    fields
        .name_at(witness)
        .and_then(|name| name.get(..len))
        .ok_or(Miss::Malformed)
}

/// The place `path` names below the name `base`, found as the full path
/// `base` and `path` make, so a lookup in steps reads what one lookup reads.
fn joined<'a, K: AsRef<str>>(
    fields: &'a Fields<'_>,
    base: &str,
    path: &[K],
) -> Result<Place<'a>, Miss> {
    let whole: Vec<Cow<'_, str>> = keys(base)
        .chain(path.iter().map(|k| Cow::Borrowed(k.as_ref())))
        .collect();
    locate(fields, None, &whole)
}

/// Whether two field names are one name: the same text, or the same keys
/// where one quotes a key the other writes plain.
fn same_name(one: &str, other: &str) -> bool {
    one == other || (spelled_apart(one, other) && keys(one).eq(keys(other)))
}

/// Whether `name` has a part that may be quoted, so it can spell the same
/// keys as a name that reads differently.
fn quotable(name: &str) -> bool {
    name.as_bytes().contains(&b'[')
}

/// Whether two different texts might name the same keys.
fn spelled_apart(one: &str, other: &str) -> bool {
    quotable(one) || quotable(other)
}

/// What a field's bytes are under a hint other than `Json`: a number or a
/// bool where they read as one, else a string. Only a number's bytes are
/// read as text, so a string's length costs nothing, and a number a parser
/// wrote as one is read from nothing.
fn hinted(value: Val<'_>) -> Kind {
    let number = || {
        value.fields.number_at(value.i).is_some()
            || std::str::from_utf8(value.bytes).is_ok_and(|t| NumberReading::Cel.read(t).is_some())
    };
    match value.hint {
        Hint::Int | Hint::Float if number() => Kind::Number,
        Hint::Bool if matches!(value.bytes, b"true" | b"false") => Kind::Bool,
        _ => Kind::Str,
    }
}

/// What a field's value is, as [`scalar`] and [`read`] read it, from its
/// hint and at most a number's or a JSON value's first bytes.
fn kind(value: Val<'_>) -> Result<Kind, Miss> {
    if value.hint == Hint::Json {
        let first = value
            .bytes
            .iter()
            .find(|b| !JSON_SPACE.contains(&char::from(**b)));
        return json::kind_of(first);
    }
    Ok(hinted(value))
}

/// The value at `at` with a number under `reading`, a list or an object as
/// its JSON text.
fn read<'a>(
    fields: &'a Fields<'_>,
    at: FieldsAt<'a>,
    reading: NumberReading,
) -> Result<Value<'a>, Miss> {
    match at.0 {
        Place::One(i) => {
            let value = value(fields, i)?;
            if value.hint == Hint::Json {
                return json::value(json_text(value)?, reading);
            }
            scalar(value, reading)?.ok_or(Miss::Malformed)
        }
        Place::Json(_, raw) => json::value(raw, reading),
        place @ (Place::Many(_) | Place::Object { .. }) => container(fields, place, reading),
    }
}

/// A list's or an object's value, its JSON built with numbers under `reading`.
fn container<'a>(
    fields: &Fields<'_>,
    place: Place<'_>,
    reading: NumberReading,
) -> Result<Value<'a>, Miss> {
    let mut out = String::new();
    write_json(
        fields,
        place,
        Within::All,
        0,
        Form::Value(reading),
        &mut out,
    )
    .map_err(miss)?;
    Ok(if matches!(place, Place::Many(_)) {
        Value::List(Cow::Owned(out))
    } else {
        Value::Map(Cow::Owned(out))
    })
}

/// A field's value read by its hint, a number under `reading`: `Cel` reads
/// the spelling, `Exact` reads under the hint as [`number_from_hint`] does.
/// A number a parser wrote as one reads the same under both, from nothing.
/// A number or bool hint whose text has no such value is a string, as the
/// parser wrote it. `None` for a `Hint::Json` list or object.
fn scalar(value: Val<'_>, reading: NumberReading) -> Result<Option<Value<'_>>, Miss> {
    if let Some(native) = value.fields.number_at(value.i) {
        return Ok(Some(Value::from(native)));
    }
    let text = value.utf8()?;
    let kept = || Value::Str(Cow::Borrowed(text));
    Ok(Some(match (value.hint, reading) {
        (Hint::Json, _) => return json::scalar(json_text(value)?, reading),
        (Hint::Int | Hint::Float, NumberReading::Exact) => {
            number_from_hint(value.bytes, value.hint).map_or_else(kept, Value::from)
        }
        // Cel, and a reading the core crate adds later.
        (Hint::Int | Hint::Float, _) => number(text, reading).unwrap_or_else(|_| kept()),
        (Hint::Bool, _) => match text {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => kept(),
        },
        _ => kept(),
    }))
}

/// What [`write_json`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// A record's text: numbers read as cel, and the text need not be JSON
    /// `serde_json` reads.
    Text,
    /// A value's JSON, its numbers under the reading. A name below a name that
    /// holds a value is left out.
    Value(NumberReading),
    /// A whole record's JSON. As [`Form::Value`], except that a name below a
    /// name that holds a value is written beside it, the value under `#text`.
    Record(NumberReading),
}

impl Form {
    const fn reading(self) -> Option<NumberReading> {
        match self {
            Self::Text => None,
            Self::Value(reading) | Self::Record(reading) => Some(reading),
        }
    }
}

/// Why [`Fields::write_json`] can't write a record as JSON. A record that
/// raises one is never written in part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FieldsJsonError {
    /// Names or `Hint::Json` values nest more than 64 containers deep.
    #[error("the record nests more than {max} containers deep", max = MAX_NESTING)]
    TooDeep,
    /// One key can't hold what the names ask of it. Either a name written
    /// more than once has names below it, or a name below a value is `#text`,
    /// the key the value is written under.
    #[error("field {field} can't share its key with the names below it")]
    Clash {
        /// The position of the field that holds the value, as
        /// [`Fields::name_at`] takes it.
        field: usize,
    },
    /// A `Hint::Json` field isn't JSON `serde_json` reads where it sits: it
    /// isn't valid, isn't UTF-8 or nests past the depth `serde_json` reads.
    #[error("field {field} is hinted as JSON and isn't JSON serde_json reads")]
    RawJson {
        /// The position of the field.
        field: usize,
    },
    /// A field that isn't JSON holds bytes that aren't UTF-8, which no JSON
    /// string spells.
    #[error("field {field} isn't UTF-8")]
    NotUtf8 {
        /// The position of the field.
        field: usize,
    },
    /// The fields can't be read, as a position past their end can't. A parser
    /// doesn't write such a record.
    #[error("the fields can't be read: {0}")]
    Read(#[from] Miss),
}

/// The [`Miss`] a read of a record gives for what stopped a write.
const fn miss(error: FieldsJsonError) -> Miss {
    match error {
        FieldsJsonError::Read(miss) => miss,
        _ => Miss::Malformed,
    }
}

impl Fields<'_> {
    /// Appends the record to `out` as one JSON object that `serde_json` reads.
    ///
    /// Names nest as [`Record`] reads them: `a.b` is the key `b` in the object
    /// `a`, a name written more than once is a list, and a `Hint::Json` value
    /// is written as its JSON. Keys come in first-written order. An empty
    /// record is `{}`.
    ///
    /// Where a name holds a value and names sit below it, as XML's `x` and
    /// `x.@attr` do, the value is written in the object of the names below
    /// under `#text`, as xmltodict writes it.
    ///
    /// A number is written under `reading`. `NumberReading::Exact` writes a
    /// `Float` field as spelled where the text is a JSON number, so a long
    /// integer and `-0` keep their text. `NumberReading::Cel` writes the double
    /// cel reads from it. An `Int` field's whole number is written from its
    /// digits under either, so none is rounded.
    ///
    /// JSON has no number for NaN or an infinity, so a native float that
    /// isn't finite is written as the string `"NaN"`, `"Infinity"` or
    /// `"-Infinity"`, never as `null`. Text that is no finite number, `inf`
    /// and `1e999` among it, is written as a string of that text.
    ///
    /// ```
    /// use grippo::number::NumberReading;
    /// use grippo::parse::{FieldSink, FieldValue, Fields, Hint};
    ///
    /// let mut fields = Fields::new();
    /// fields.field("host", FieldValue::borrowed(b"web-1", Hint::Text));
    /// fields.field("http.status", FieldValue::borrowed(b"404", Hint::Int));
    /// fields.field("tag", FieldValue::borrowed(b"a", Hint::Text));
    /// fields.field("tag", FieldValue::borrowed(b"b", Hint::Text));
    ///
    /// let mut json = String::new();
    /// fields.write_json(NumberReading::Exact, &mut json)?;
    /// assert_eq!(json, r#"{"host":"web-1","http":{"status":404},"tag":["a","b"]}"#);
    /// # Ok::<(), grippo::record::FieldsJsonError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`FieldsJsonError::Clash`] where one key can't hold what the names ask
    /// of it, [`FieldsJsonError::TooDeep`] past 64 containers,
    /// [`FieldsJsonError::RawJson`] for a `Hint::Json` field that isn't JSON
    /// and [`FieldsJsonError::NotUtf8`] for any other field that isn't text.
    /// `out` is left as it was.
    pub fn write_json(
        &self,
        reading: NumberReading,
        out: &mut String,
    ) -> Result<(), FieldsJsonError> {
        let start = out.len();
        let form = Form::Record(reading);
        let written = write_object(self, Within::All, None, 0, form, None, out);
        if written.is_err() {
            out.truncate(start);
        }
        written
    }
}

/// Appends the JSON for `place`, found among the fields in `within`, inside
/// `depth` containers, written as `form` says.
fn write_json(
    fields: &Fields<'_>,
    place: Place<'_>,
    within: Within<'_>,
    depth: usize,
    form: Form,
    out: &mut String,
) -> Result<(), FieldsJsonError> {
    if depth > MAX_NESTING {
        return Err(FieldsJsonError::TooDeep);
    }
    let reading = form.reading();
    match place {
        Place::One(i) => write_value(value(fields, i)?, depth, reading, out),
        Place::Json(i, raw) => {
            if reading.is_some() && !json::valid_within(raw, depth) {
                return Err(FieldsJsonError::RawJson { field: i });
            }
            out.push_str(raw);
            Ok(())
        }
        Place::Many(first) => {
            let name = fields.name_at(first).ok_or(Miss::Malformed)?;
            out.push('[');
            let same = within
                .named(fields)
                .filter(|&(_, n)| same_name(n, name))
                .map(|(i, _)| i);
            for (k, i) in same.enumerate() {
                if k > 0 {
                    out.push(',');
                }
                write_value(value(fields, i)?, depth + 1, reading, out)?;
            }
            out.push(']');
            Ok(())
        }
        Place::Object { witness, len } => {
            let prefix = prefix_of(fields, witness, len)?;
            write_object(fields, within, Some(prefix), depth, form, None, out)
        }
    }
}

/// The key a value is written under when names sit below its name.
const TEXT_KEY: &str = "#text";

/// Appends the object of the fields in `within` below `prefix`, `None` for the
/// record's root, inside `depth` containers. The value of field `text`, where
/// there is one, is a member of it under [`TEXT_KEY`], in first-written order.
fn write_object(
    fields: &Fields<'_>,
    within: Within<'_>,
    prefix: Option<&str>,
    depth: usize,
    form: Form,
    text: Option<usize>,
    out: &mut String,
) -> Result<(), FieldsJsonError> {
    if depth > MAX_NESTING {
        return Err(FieldsJsonError::TooDeep);
    }
    let level = Level::new(fields, within, prefix);
    let mut pending = text;
    let mut written = 0_usize;
    out.push('{');
    for (key, run) in &level.keys {
        if let Some(field) = text
            && &**key == TEXT_KEY
        {
            return Err(FieldsJsonError::Clash { field });
        }
        if let Some(field) = pending.filter(|&field| field < level.order[run.start]) {
            separate(&mut written, out);
            write_text(fields, field, depth, form, out)?;
            pending = None;
        }
        separate(&mut written, out);
        write_string(key, out);
        out.push(':');
        let group = &level.order[run.clone()];
        match locate_in(
            fields,
            named(fields, group.iter().copied()),
            prefix,
            &[&**key],
        )? {
            child @ Place::Object { witness, len } => {
                let below = below_in(fields, group, prefix_of(fields, witness, len)?);
                write_json(fields, child, Within::Group(&below), depth + 1, form, out)?;
            }
            child => match leaf_beside_names(fields, group, child, form)? {
                Some(field) => {
                    let name = name_at(fields, field);
                    let below = below_in(fields, group, name);
                    let within = Within::Group(&below);
                    write_object(
                        fields,
                        within,
                        Some(name),
                        depth + 1,
                        form,
                        Some(field),
                        out,
                    )?;
                }
                None => write_json(fields, child, Within::Group(group), depth + 1, form, out)?,
            },
        }
    }
    if let Some(field) = pending {
        separate(&mut written, out);
        write_text(fields, field, depth, form, out)?;
    }
    out.push('}');
    Ok(())
}

/// Appends a `,` where a member was written before, and counts this one.
fn separate(written: &mut usize, out: &mut String) {
    if *written > 0 {
        out.push(',');
    }
    *written += 1;
}

/// Appends `"#text":` and the value of field `field`, inside `depth` containers.
fn write_text(
    fields: &Fields<'_>,
    field: usize,
    depth: usize,
    form: Form,
    out: &mut String,
) -> Result<(), FieldsJsonError> {
    write_string(TEXT_KEY, out);
    out.push(':');
    write_value(value(fields, field)?, depth + 1, form.reading(), out)
}

/// The field whose value `place` is, where a record is written whole and the
/// names in `group`, the fields that share a first key, sit below it. Such a
/// value is written beside them. `Clash` where the name is written more than
/// once, since the names below can't be told apart by which one they follow.
fn leaf_beside_names(
    fields: &Fields<'_>,
    group: &[usize],
    place: Place<'_>,
    form: Form,
) -> Result<Option<usize>, FieldsJsonError> {
    if !matches!(form, Form::Record(_)) {
        return Ok(None);
    }
    match place {
        // One field has this name, so any other in the group is below it.
        Place::One(i) => Ok((group.len() > 1).then_some(i)),
        Place::Many(first) => {
            let name = name_at(fields, first);
            let other = |&i: &usize| !same_name(name_at(fields, i), name);
            if group.iter().any(other) {
                return Err(FieldsJsonError::Clash { field: first });
            }
            Ok(None)
        }
        Place::Object { .. } | Place::Json(..) => Ok(None),
    }
}

/// The digits of an `Int` field's whole number past `u64`, or `None` when the
/// text isn't whole or fits 64 bits. A number past `u64` keeps every digit.
fn digits_past_u64(value: Val<'_>) -> Result<Option<String>, Miss> {
    let text = value.utf8()?;
    Ok(matches!(whole(text.as_bytes()), Err(Whole::Past)).then(|| {
        let digits = text.trim_start_matches(['+', '-']).trim_start_matches('0');
        let sign = if text.starts_with('-') { "-" } else { "" };
        format!("{sign}{digits}")
    }))
}

/// Appends one field's value as JSON, inside `outer` containers, a number
/// under `reading`, `None` for a record's text. An `Int` field's whole number
/// that reads as a finite double is written from its digits, so none is
/// rounded. Under [`NumberReading::Exact`] a `Float` field spelled as such a
/// JSON number is written as spelled, so a long integer and `-0` keep their
/// text. Any other number is written as the field reads alone.
fn write_value(
    value: Val<'_>,
    outer: usize,
    reading: Option<NumberReading>,
    out: &mut String,
) -> Result<(), FieldsJsonError> {
    let field = value.i;
    let not_utf8 = |_: Miss| FieldsJsonError::NotUtf8 { field };
    if value.hint == Hint::Json {
        let text = json_text_within(value, if reading.is_some() { outer } else { 0 })
            .map_err(|_| FieldsJsonError::RawJson { field })?;
        out.push_str(text);
        return Ok(());
    }
    if value.hint == Hint::Int {
        // A whole number of 64 bits is a JSON number a finite double reads, as it is.
        match value.number() {
            Some(Number::Int(n)) => {
                write_decimal(n, out);
                return Ok(());
            }
            Some(Number::UInt(n)) => {
                write_decimal(n, out);
                return Ok(());
            }
            _ => {}
        }
        if let Some(digits) = digits_past_u64(value).map_err(not_utf8)?
            && (reading.is_none() || json::is_number(&digits))
        {
            out.push_str(&digits);
            return Ok(());
        }
    }
    if value.hint == Hint::Float
        && reading == Some(NumberReading::Exact)
        && value.fields.number_at(value.i).is_none()
    {
        let text = value.utf8().map_err(not_utf8)?;
        if json::is_number(text) {
            out.push_str(text);
            return Ok(());
        }
    }
    match scalar(value, reading.unwrap_or(NumberReading::Cel)).map_err(not_utf8)? {
        Some(Value::Str(s)) => write_string(&s, out),
        Some(Value::Int(n)) => write_decimal(n, out),
        Some(Value::UInt(n)) => write_decimal(n, out),
        Some(Value::Float(n)) => write_float(n, out)?,
        Some(Value::Bool(b)) => out.push_str(if b { "true" } else { "false" }),
        Some(Value::Null) => out.push_str("null"),
        // A list or an object, and a kind the core crate adds later.
        _ => return Err(Miss::Malformed.into()),
    }
    Ok(())
}

/// Appends a float as its shortest JSON number, or as the string `"NaN"`,
/// `"Infinity"` or `"-Infinity"` where it has none.
fn write_float(n: f64, out: &mut String) -> Result<(), FieldsJsonError> {
    if n.is_finite() {
        out.push_str(&serde_json::to_string(&n).map_err(|_| Miss::Malformed)?);
    } else if n.is_nan() {
        out.push_str(r#""NaN""#);
    } else if n.is_sign_negative() {
        out.push_str(r#""-Infinity""#);
    } else {
        out.push_str(r#""Infinity""#);
    }
    Ok(())
}

/// Appends `n` in decimal.
fn write_decimal(n: impl std::fmt::Display, out: &mut String) {
    let _ = write!(out, "{n}");
}

/// Appends `s` as a JSON string.
fn write_string(s: &str, out: &mut String) {
    if escape_free(s.as_bytes()) {
        out.push('"');
        out.push_str(s);
        out.push('"');
    } else {
        string_pieces(s, |piece| out.push_str(piece));
    }
}

/// Whether no byte of `bytes` needs a JSON escape: `"`, `\` or one below U+0020.
fn escape_free(bytes: &[u8]) -> bool {
    let (quote, backslash, high, zero) = (
        u8x32::splat(b'"'),
        u8x32::splat(b'\\'),
        u8x32::splat(0xE0),
        u8x32::splat(0),
    );
    // A byte below U+0020 has none of its top three bits set.
    let escapes = |block: &[u8; 32]| {
        let v = u8x32::new(*block);
        (v.simd_eq(quote) | v.simd_eq(backslash) | (v & high).simd_eq(zero)).to_bitmask() != 0
    };
    let (blocks, tail) = bytes.as_chunks::<32>();
    if blocks.iter().any(escapes) {
        return false;
    }
    bytes.last_chunk::<32>().map_or_else(
        || !tail.iter().any(|&b| b == b'"' || b == b'\\' || b < 0x20),
        |last| tail.is_empty() || !escapes(last),
    )
}

#[cfg(test)]
mod json_tests;
#[cfg(all(
    test,
    feature = "format-kv",
    feature = "format-ndjson",
    feature = "format-xml"
))]
mod oracle;
#[cfg(all(
    test,
    feature = "format-kv",
    feature = "format-ndjson",
    feature = "format-xml"
))]
mod oracle_tests;
#[cfg(test)]
mod tests;
