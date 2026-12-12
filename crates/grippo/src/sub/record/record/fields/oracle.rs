// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/oracle.rs
// Purpose:   The parsed-field record before its rebuild, kept as a test oracle
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The parsed-field record as it was before one name buffer and value spans:
//! a `String` and a `FieldValue` a field, read by the same rules. The rebuilt
//! record is held to it field by field over the corpus. It goes at GA.
//!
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
use std::ops::Range;

use crate::sub::core::Value;

use crate::sub::record::json::string_pieces;
use crate::sub::record::number::{Number, NumberReading, Whole, number_from_hint, whole};
use crate::sub::record::parse::{FieldSink, FieldValue, Hint, PrefixStack, SinkMark};
use crate::sub::record::path::{after_key, below, first_key, keys};

use super::super::{Kind, Miss, Node, Reads, Record, Walk, json, number};

/// Every field in write order, a `String` and a `FieldValue` each.
#[derive(Debug, Clone, Default)]
pub struct Fields<'a> {
    fields: Vec<(String, FieldValue<'a>)>,
    prefixes: PrefixStack,
}

impl<'a> Fields<'a> {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every field in write order.
    pub fn as_slice(&self) -> &[(String, FieldValue<'a>)] {
        &self.fields
    }

    fn as_mut_slice(&mut self) -> &mut [(String, FieldValue<'a>)] {
        &mut self.fields
    }

    fn retain(&mut self, mut keep: impl FnMut(&str, &FieldValue<'a>) -> bool) {
        self.fields.retain(|(name, value)| keep(name, value));
    }
}

impl<'a> FieldSink<'a> for Fields<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        let full = self.prefixes.with_full(name, str::to_owned);
        self.fields.push((full, value));
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.prefixes.push(prefix);
    }

    fn pop_prefix(&mut self) {
        self.prefixes.pop();
    }

    fn mark(&self) -> SinkMark {
        SinkMark(self.fields.len())
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.fields.truncate(mark.0);
    }
}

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

type Pairs<'v> = [(String, FieldValue<'v>)];

impl<'a, 'v: 'a> Record<'a> for &'a Fields<'v> {
    type At = FieldsAt<'a>;

    fn find<K: AsRef<str>>(self, path: &[K]) -> Result<FieldsAt<'a>, Miss> {
        locate(self.as_slice(), None, path).map(FieldsAt)
    }

    /// The fields grouped once by their first key, so each path looks only at
    /// the fields that share its first key.
    fn find_all<F: FnMut(usize, Result<FieldsAt<'a>, Miss>)>(self, reads: &Reads, mut out: F) {
        let fields = self.as_slice();
        let level = Level::new(fields, Within::All, None);
        let groups: HashMap<&str, &[usize]> = level
            .keys
            .iter()
            .map(|(key, run)| (&**key, &level.order[run.clone()]))
            .collect();
        for (i, path) in reads.paths().enumerate() {
            let group = path
                .first()
                .and_then(|key| groups.get(key.as_str()))
                .copied()
                .unwrap_or_default();
            out(
                i,
                locate_in(fields, group.iter().copied(), None, path).map(FieldsAt),
            );
        }
    }

    fn find_below<K: AsRef<str>>(self, at: FieldsAt<'a>, path: &[K]) -> Result<FieldsAt<'a>, Miss> {
        if path.is_empty() {
            return Ok(at);
        }
        let fields = self.as_slice();
        let place = match at.0 {
            Place::One(i) | Place::Many(i) => {
                joined(fields, &fields.get(i).ok_or(Miss::Malformed)?.0, path)?
            }
            Place::Object { witness, len } => {
                joined(fields, prefix_of(fields, witness, len)?, path)?
            }
            Place::Json(i, raw) => Place::Json(i, json::below(raw, path)?),
        };
        Ok(FieldsAt(place))
    }

    /// A `Hint::Json` field is the kind its first byte names, its JSON
    /// unchecked.
    fn kind(self, at: FieldsAt<'a>) -> Result<Kind, Miss> {
        match at.0 {
            Place::One(i) => kind(value(self.as_slice(), i)?),
            Place::Many(_) => Ok(Kind::List),
            Place::Object { .. } => Ok(Kind::Map),
            Place::Json(_, raw) => json::kind(raw),
        }
    }

    /// A number reads as [`NumberReading::Cel`], which reads the spelling
    /// and not the hint. A number or bool hint whose text isn't one is a
    /// string, as the parser wrote it.
    fn value(self, at: FieldsAt<'a>) -> Result<Value<'a>, Miss> {
        read(self.as_slice(), at, NumberReading::Cel)
    }

    /// A number reads as [`NumberReading::Exact`] under the hint, as
    /// `number_from_hint` reads it. A number that has no value there is a
    /// string, as the parser wrote it.
    fn value_exact(self, at: FieldsAt<'a>) -> Result<Value<'a>, Miss> {
        read(self.as_slice(), at, NumberReading::Exact)
    }

    fn scalar(self, at: FieldsAt<'a>) -> Result<Option<Value<'a>>, Miss> {
        match at.0 {
            Place::One(i) => scalar(value(self.as_slice(), i)?, NumberReading::Cel),
            Place::Many(_) | Place::Object { .. } => Ok(None),
            Place::Json(_, raw) => json::scalar(raw, NumberReading::Cel),
        }
    }

    fn text(self, at: FieldsAt<'a>) -> Result<Cow<'a, str>, Miss> {
        let fields = self.as_slice();
        match at.0 {
            Place::One(i) => {
                let value = value(fields, i)?;
                if value.hint == Hint::Json {
                    json::text(json_text(value)?)
                } else {
                    utf8(value).map(Cow::Borrowed)
                }
            }
            Place::Json(_, raw) => json::text(raw),
            place => {
                let mut out = String::new();
                write_json(fields, place, Within::All, 0, None, &mut out)?;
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
        let fields = self.as_slice();
        if fields
            .iter()
            .any(|(name, _)| keys(name).nth(MAX_NESTING + 1).is_some())
        {
            return Err(Miss::Malformed);
        }
        let mut seen = vec![false; fields.len()];
        members(fields, Within::All, None, 0, &mut seen, &mut visit)?;
        for (i, (name, _)) in fields.iter().enumerate() {
            if !seen[i] {
                one(
                    fields,
                    i,
                    0,
                    Some(Cow::Borrowed(name)),
                    &mut seen,
                    &mut visit,
                )?;
            }
        }
        Ok(())
    }

    /// Each field's whole name. A key inside a value holding JSON is its
    /// node's, at its [`Node::key_at`].
    fn walk_named<F: FnMut(Node<'a, FieldsAt<'a>>)>(
        self,
        visit: F,
        names: &dyn Fn(super::super::Name<'_>, super::super::NameKeys<'_>),
    ) -> Result<(), Miss> {
        for (name, _) in self.as_slice() {
            let path =
                |visit: super::super::KeyVisit<'_>| keys(name).try_for_each(|key| visit(&key));
            names(super::super::Name::Path(name.as_bytes()), Some(&path));
        }
        self.walk(visit)
    }

    /// `false` when a `Hint::Json` field isn't UTF-8 JSON, which the walk
    /// reads as a string.
    fn read_whole(self) -> bool {
        !json_unread(self.as_slice())
    }

    /// A field's bytes as they are, UTF-8 or not, unless it holds JSON.
    fn bytes(self, at: FieldsAt<'a>) -> Result<Cow<'a, [u8]>, Miss> {
        if let Place::One(i) = at.0 {
            let value = value(self.as_slice(), i)?;
            let json = (value.hint == Hint::Json).then(|| json_text(value));
            return match json {
                Some(Ok(text)) => json::text(text).map(super::super::text_bytes),
                _ => Ok(Cow::Borrowed(&value.bytes)),
            };
        }
        self.text(at).map(super::super::text_bytes)
    }

    /// One place by field position. A field holding JSON and the root of
    /// that JSON, as the walk gives it, are one place, and a value inside the
    /// JSON is placed by its span.
    fn same_place(self, one: FieldsAt<'a>, other: FieldsAt<'a>) -> bool {
        let fields = self.as_slice();
        let field = |at: FieldsAt<'a>| match at.0 {
            Place::Json(i, raw) if json_root(fields, i, raw) => Place::One(i),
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
        let fields = self.as_slice();
        if let Place::One(i) = at.0 {
            let value = value(fields, i)?;
            if value.hint == Hint::Json {
                return json::text(json_text(value)?).map(super::super::text_bytes);
            }
        }
        let dropped = match at.0 {
            Place::Many(first) => fields.get(first).is_some_and(|(name, _)| {
                fields.iter().any(|(n, _)| under(n, Some(name)).is_some())
            }),
            Place::Object { witness, len } => {
                let prefix = prefix_of(fields, witness, len)?;
                nests(fields, prefix)
            }
            Place::One(_) | Place::Json(..) => false,
        };
        if dropped {
            return Err(Miss::Malformed);
        }
        self.bytes(at)
    }
}

/// Whether a name below `prefix` has another name below it, so the object
/// holds a value and names under it. Sorted by keys, a name that has names
/// below it sits right before one of them.
fn nests(fields: &Pairs<'_>, prefix: &str) -> bool {
    let mut rests: Vec<Vec<Cow<'_, str>>> = fields
        .iter()
        .filter_map(|(name, _)| under(name, Some(prefix)))
        .map(|rest| keys(rest).collect())
        .collect();
    rests.sort_unstable();
    rests
        .windows(2)
        .any(|pair| pair[1].len() > pair[0].len() && pair[1].starts_with(&pair[0]))
}

/// Whether `raw` is the whole JSON value field `i` holds.
fn json_root(fields: &Pairs<'_>, i: usize, raw: &str) -> bool {
    value(fields, i)
        .and_then(json_text)
        .is_ok_and(|text| std::ptr::eq(text, raw))
}

/// A `Hint::Json` field's text less the whitespace around its value, the
/// root the walk gives, so a lookup reads the same text the walk does.
/// `Malformed` when it isn't JSON, which the walk reads as a string.
fn json_text<'a>(value: &'a FieldValue<'_>) -> Result<&'a str, Miss> {
    json_text_within(value, 0)
}

/// As [`json_text`], for a value written inside `outer` containers.
fn json_text_within<'a>(value: &'a FieldValue<'_>, outer: usize) -> Result<&'a str, Miss> {
    let text = utf8(value)?;
    if !json::valid_within(text, outer) {
        return Err(Miss::Malformed);
    }
    Ok(text.trim_matches(JSON_SPACE))
}

/// The bytes JSON reads as white space.
const JSON_SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// Whether a `Hint::Json` field in `fields` isn't UTF-8 JSON.
pub(super) fn json_unread(fields: &Pairs<'_>) -> bool {
    fields
        .iter()
        .any(|(_, value)| value.hint == Hint::Json && json_text(value).is_err())
}

/// Where a prefix's fields can be: among every field, or among those below
/// its parent prefix, since a name below a prefix is below the parent it
/// extends.
#[derive(Clone, Copy)]
enum Within<'p> {
    All,
    Group(&'p [usize]),
}

impl<'p> Within<'p> {
    fn positions(self, len: usize) -> impl Iterator<Item = usize> + 'p {
        let (all, group) = match self {
            Self::All => (0..len, &[][..]),
            Self::Group(group) => (0..0, group),
        };
        all.chain(group.iter().copied())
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
    fn new(fields: &'a Pairs<'_>, within: Within<'_>, prefix: Option<&str>) -> Self {
        let mut keyed: Vec<(Cow<'a, str>, usize)> = within
            .positions(fields.len())
            .filter_map(|i| {
                let rest = under(&fields[i].0, prefix)?;
                Some((first_key(rest).0, i))
            })
            .collect();
        keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let mut order = Vec::with_capacity(keyed.len());
        let mut keys: Vec<(Cow<'a, str>, Range<usize>)> = Vec::new();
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
fn below_in(fields: &Pairs<'_>, group: &[usize], prefix: &str) -> Vec<usize> {
    group
        .iter()
        .copied()
        .filter(|&i| under(&fields[i].0, Some(prefix)).is_some())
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
    fields: &'a Pairs<'_>,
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
        let exact: &'a str = match locate_in(fields, group.iter().copied(), prefix, &[&**key])? {
            Place::One(i) => {
                one(fields, i, depth, Some(key.clone()), seen, visit)?;
                &fields[i].0
            }
            Place::Many(first) => {
                let name = &fields[first].0;
                visit(node(Kind::List, Place::Many(first)));
                for &i in group {
                    if same_name(&fields[i].0, name) {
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
            let len = key_bytes(&fields[witness].0, keys(exact).count()).ok_or(Miss::Malformed)?;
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
    fields: &'a Pairs<'_>,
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
        && let Ok(text) = utf8(value)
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
    let kind = hinted(value.hint, &value.bytes);
    visit(Node {
        depth,
        key,
        kind,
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
            let bytes = &value(fields.as_slice(), field)?.bytes;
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
    let slice = fields.as_mut_slice();
    let mut k = 0;
    while let Some((Spot::Inside { field, .. }, _)) = edits.get(k) {
        let field = *field;
        let (_, value) = slice.get_mut(field).ok_or(Miss::Malformed)?;
        let mut out = Vec::with_capacity(value.bytes.len());
        let mut copied = 0;
        while let Some((Spot::Inside { field: f, span }, masked)) = edits.get(k)
            && *f == field
        {
            out.extend_from_slice(value.bytes.get(copied..span.start).ok_or(Miss::Malformed)?);
            json::push_string(&mut out, masked);
            copied = span.end;
            k += 1;
        }
        out.extend_from_slice(value.bytes.get(copied..).ok_or(Miss::Malformed)?);
        *value = FieldValue::owned(out, Hint::Json);
    }
    let (landed, gone) = landings(&*slice, edits[k..].iter().map(|(spot, _)| spot))?;
    for ((_, masked), (i, name)) in edits.drain(k..).zip(landed) {
        let field = slice.get_mut(i).ok_or(Miss::Malformed)?;
        field.1 = FieldValue::owned(masked, Hint::Text);
        if let Some(name) = name {
            field.0 = name;
        }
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
    let slice = fields.as_slice();
    let whole = edits
        .iter()
        .map(|(spot, _)| spot)
        .filter(|spot| !matches!(spot, Spot::Inside { .. }));
    let (landed, gone) = landings(slice, whole)?;
    let mut names: Vec<Cow<'f, str>> = slice
        .iter()
        .map(|(n, _)| Cow::Borrowed(n.as_str()))
        .collect();
    for (i, name) in landed {
        if let Some(name) = name {
            names[i] = Cow::Owned(name);
        }
    }
    Ok(names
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
    slice: &Pairs<'_>,
    spots: impl Iterator<Item = &'s Spot>,
) -> Result<Landings, Miss> {
    let mut gone = vec![false; slice.len()];
    let mut landed = Vec::new();
    for spot in spots {
        landed.push(match *spot {
            Spot::One(i) => (i, None),
            Spot::Many(first) => {
                let name = &slice.get(first).ok_or(Miss::Malformed)?.0;
                for (i, (n, _)) in slice.iter().enumerate() {
                    gone[i] |= i != first && same_name(n, name);
                }
                (first, None)
            }
            Spot::Object { witness, len } => {
                let prefix = prefix_of(slice, witness, len)?;
                let mut members =
                    (0..slice.len()).filter(|&i| under(&slice[i].0, Some(prefix)).is_some());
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

/// How `rest`, a name with the prefix taken off, stands to `path`, key by
/// key: a key holding a dot matches only the quoted key it was written as.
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

/// The name with `prefix` and the `.` after it taken off, or `None` outside
/// it. A quoted key below the prefix follows it with no `.`. The prefix is
/// read by its keys, so `a.x` is below `["a"]`.
fn under<'n>(name: &'n str, prefix: Option<&str>) -> Option<&'n str> {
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
    fields: &'a Pairs<'_>,
    prefix: Option<&str>,
    path: &[K],
) -> Result<Place<'a>, Miss> {
    locate_in(fields, 0..fields.len(), prefix, path)
}

/// [`locate`] among the fields at `positions`, which hold every name that
/// starts with the path's first key below `prefix`.
fn locate_in<'a, K: AsRef<str>>(
    fields: &'a Pairs<'_>,
    positions: impl Iterator<Item = usize>,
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
    for i in positions {
        let name = &fields[i].0;
        let Some(rest) = under(name, prefix) else {
            continue;
        };
        match relate(rest, path) {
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
        let (name, value) = &fields[i];
        let repeated = fields
            .iter()
            .filter(|(n, _)| same_name(n, name))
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
fn value<'f, 'v>(fields: &'f Pairs<'v>, i: usize) -> Result<&'f FieldValue<'v>, Miss> {
    fields.get(i).map(|(_, v)| v).ok_or(Miss::Malformed)
}

/// The first `len` bytes of the name at position `witness`.
fn prefix_of<'f>(fields: &'f Pairs<'_>, witness: usize, len: usize) -> Result<&'f str, Miss> {
    fields
        .get(witness)
        .and_then(|(name, _)| name.get(..len))
        .ok_or(Miss::Malformed)
}

/// The place `path` names below the name `base`, found as the full path
/// `base` and `path` make, so a lookup in steps reads what one lookup reads.
fn joined<'a, K: AsRef<str>>(
    fields: &'a Pairs<'_>,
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

/// A field's bytes as text.
fn utf8<'a>(value: &'a FieldValue<'_>) -> Result<&'a str, Miss> {
    std::str::from_utf8(&value.bytes).map_err(|_| Miss::Malformed)
}

/// What a field's bytes are under a hint other than `Json`: a number or a
/// bool where they read as one, else a string. Only a number's bytes are
/// read as text, so a string's length costs nothing.
fn hinted(hint: Hint, bytes: &[u8]) -> Kind {
    let number = || std::str::from_utf8(bytes).is_ok_and(|t| NumberReading::Cel.read(t).is_some());
    match hint {
        Hint::Int | Hint::Float if number() => Kind::Number,
        Hint::Bool if matches!(bytes, b"true" | b"false") => Kind::Bool,
        _ => Kind::Str,
    }
}

/// What a field's value is, as [`scalar`] and [`read`] read it, from its
/// hint and at most a number's or a JSON value's first bytes.
fn kind(value: &FieldValue<'_>) -> Result<Kind, Miss> {
    if value.hint == Hint::Json {
        let first = value
            .bytes
            .iter()
            .find(|b| !JSON_SPACE.contains(&char::from(**b)));
        return json::kind_of(first);
    }
    Ok(hinted(value.hint, &value.bytes))
}

/// The value at `at` with a number under `reading`, a list or an object as
/// its JSON text.
fn read<'a>(
    fields: &'a Pairs<'_>,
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
    fields: &Pairs<'_>,
    place: Place<'_>,
    reading: NumberReading,
) -> Result<Value<'a>, Miss> {
    let mut out = String::new();
    write_json(fields, place, Within::All, 0, Some(reading), &mut out)?;
    Ok(if matches!(place, Place::Many(_)) {
        Value::List(Cow::Owned(out))
    } else {
        Value::Map(Cow::Owned(out))
    })
}

/// A field's value read by its hint, a number under `reading`: `Cel` reads
/// the spelling, `Exact` reads under the hint as [`number_from_hint`] does.
/// A number or bool hint whose text has no such value is a string, as the
/// parser wrote it. `None` for a `Hint::Json` list or object.
fn scalar<'a>(
    value: &'a FieldValue<'_>,
    reading: NumberReading,
) -> Result<Option<Value<'a>>, Miss> {
    let text = utf8(value)?;
    let kept = || Value::Str(Cow::Borrowed(text));
    Ok(Some(match (value.hint, reading) {
        (Hint::Json, _) => return json::scalar(json_text(value)?, reading),
        (Hint::Int | Hint::Float, NumberReading::Exact) => {
            number_from_hint(&value.bytes, value.hint).map_or_else(kept, Value::from)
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

/// Appends the JSON for `place`, found among the fields in `within`, inside
/// `depth` containers, its numbers under `reading`. `None` is a record's text:
/// numbers read as cel, and the text need not be JSON `serde_json` reads.
fn write_json(
    fields: &Pairs<'_>,
    place: Place<'_>,
    within: Within<'_>,
    depth: usize,
    reading: Option<NumberReading>,
    out: &mut String,
) -> Result<(), Miss> {
    if depth > MAX_NESTING {
        return Err(Miss::Malformed);
    }
    match place {
        Place::One(i) => write_value(value(fields, i)?, depth, reading, out),
        Place::Json(_, raw) => {
            if reading.is_some() && !json::valid_within(raw, depth) {
                return Err(Miss::Malformed);
            }
            out.push_str(raw);
            Ok(())
        }
        Place::Many(first) => {
            let name = &fields.get(first).ok_or(Miss::Malformed)?.0;
            out.push('[');
            let same = within
                .positions(fields.len())
                .filter(|&i| same_name(&fields[i].0, name));
            for (k, i) in same.enumerate() {
                if k > 0 {
                    out.push(',');
                }
                write_value(&fields[i].1, depth + 1, reading, out)?;
            }
            out.push(']');
            Ok(())
        }
        Place::Object { witness, len } => {
            let prefix = prefix_of(fields, witness, len)?;
            let level = Level::new(fields, within, Some(prefix));
            out.push('{');
            for (k, (key, run)) in level.keys.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                let group = &level.order[run.clone()];
                match locate_in(fields, group.iter().copied(), Some(prefix), &[&**key])? {
                    child @ Place::Object { witness, len } => {
                        let below = below_in(fields, group, prefix_of(fields, witness, len)?);
                        write_json(
                            fields,
                            child,
                            Within::Group(&below),
                            depth + 1,
                            reading,
                            out,
                        )?;
                    }
                    child => {
                        write_json(fields, child, Within::Group(group), depth + 1, reading, out)?;
                    }
                }
            }
            out.push('}');
            Ok(())
        }
    }
}

/// The digits of an `Int` field's whole number as JSON writes them, or `None`
/// when the text isn't whole. A number past `u64` keeps every digit.
fn whole_digits(value: &FieldValue<'_>) -> Result<Option<String>, Miss> {
    Ok(match value.number() {
        Some(Number::Int(n)) => Some(n.to_string()),
        Some(Number::UInt(n)) => Some(n.to_string()),
        _ => {
            let text = utf8(value)?;
            matches!(whole(text.as_bytes()), Err(Whole::Past)).then(|| {
                let digits = text.trim_start_matches(['+', '-']).trim_start_matches('0');
                let sign = if text.starts_with('-') { "-" } else { "" };
                format!("{sign}{digits}")
            })
        }
    })
}

/// Appends one field's value as JSON, inside `outer` containers, a number
/// under `reading` as [`write_json`] takes it. An `Int` field's whole number that reads as a finite
/// double is written from its digits. Under [`NumberReading::Exact`] a `Float`
/// field spelled as such a JSON number is written as spelled. Any other number
/// is written as the field reads alone.
fn write_value(
    value: &FieldValue<'_>,
    outer: usize,
    reading: Option<NumberReading>,
    out: &mut String,
) -> Result<(), Miss> {
    if value.hint == Hint::Json {
        out.push_str(json_text_within(
            value,
            if reading.is_some() { outer } else { 0 },
        )?);
        return Ok(());
    }
    if value.hint == Hint::Int
        && let Some(digits) = whole_digits(value)?
        && (reading.is_none() || json::is_number(&digits))
    {
        out.push_str(&digits);
        return Ok(());
    }
    if value.hint == Hint::Float && reading == Some(NumberReading::Exact) {
        let text = utf8(value)?;
        if json::is_number(text) {
            out.push_str(text);
            return Ok(());
        }
    }
    match scalar(value, reading.unwrap_or(NumberReading::Cel))? {
        Some(Value::Str(s)) => write_string(&s, out),
        Some(Value::Int(n)) => out.push_str(&n.to_string()),
        Some(Value::UInt(n)) => out.push_str(&n.to_string()),
        Some(Value::Float(n)) => {
            out.push_str(&serde_json::to_string(&n).map_err(|_| Miss::Malformed)?);
        }
        Some(Value::Bool(b)) => out.push_str(if b { "true" } else { "false" }),
        Some(Value::Null) => out.push_str("null"),
        // A list or an object, and a kind the core crate adds later.
        _ => return Err(Miss::Malformed),
    }
    Ok(())
}

/// Appends `s` as a JSON string.
fn write_string(s: &str, out: &mut String) {
    string_pieces(s, |piece| out.push_str(piece));
}
