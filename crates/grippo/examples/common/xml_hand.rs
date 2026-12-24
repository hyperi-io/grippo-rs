// Project:   grippo
// File:      crates/grippo/examples/common/xml_hand.rs
// Purpose:   XML to JSON the way a developer writes it over quick-xml
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! quick-xml's events built into a `serde_json::Value` or `sonic_rs::Value`
//! tree and written by its crate: the hand arms of `instr_xml_fields`, held to
//! grippo's JSON by `tests/xml_hand_equal.rs`.

#![allow(clippy::unwrap_used, reason = "the stack always holds its root")]

use std::borrow::Cow;

use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use serde_json::{Map, Value};

/// The config `xml::to_json` and `xml::to_records` are counted with: the work
/// `by_hand` does, so text kept as written, no `_xml` meta and no envelope
/// unwrapped.
pub fn to_json_config() -> grippo::xml::XmlConfig {
    use grippo::xml::{Arrays, Envelopes, XmlConfig};
    let mut cfg = XmlConfig::default();
    cfg.arrays = Arrays::Auto;
    cfg.meta_key = None;
    cfg.trim_text = false;
    cfg.dialects = Envelopes::Off;
    cfg
}

/// The JSON tree a hand loop builds: `serde_json::Value` or `sonic_rs::Value`.
pub trait Tree: Sized {
    type Map: Default;
    fn text(text: String) -> Self;
    fn object(map: Self::Map) -> Self;
    fn is_empty(map: &Self::Map) -> bool;
    fn insert(map: &mut Self::Map, key: String, value: Self);
    /// A name met twice, element or attribute, is a list.
    fn put(map: &mut Self::Map, key: String, value: Self);
    fn write(map: &Self::Map) -> String;
}

impl Tree for Value {
    type Map = Map<String, Self>;
    fn text(text: String) -> Self {
        Self::String(text)
    }
    fn object(map: Self::Map) -> Self {
        Self::Object(map)
    }
    fn is_empty(map: &Self::Map) -> bool {
        map.is_empty()
    }
    fn insert(map: &mut Self::Map, key: String, value: Self) {
        map.insert(key, value);
    }
    fn put(map: &mut Self::Map, key: String, value: Self) {
        match map.get_mut(&key) {
            None => {
                map.insert(key, value);
            }
            Some(Self::Array(list)) => list.push(value),
            Some(other) => *other = Self::Array(vec![other.take(), value]),
        }
    }
    fn write(map: &Self::Map) -> String {
        serde_json::to_string(map).unwrap()
    }
}

impl Tree for sonic_rs::Value {
    type Map = sonic_rs::Object;
    fn text(text: String) -> Self {
        Self::from(Cow::Owned(text))
    }
    fn object(map: Self::Map) -> Self {
        Self::from(map)
    }
    fn is_empty(map: &Self::Map) -> bool {
        map.is_empty()
    }
    fn insert(map: &mut Self::Map, key: String, value: Self) {
        map.insert(&key, value);
    }
    fn put(map: &mut Self::Map, key: String, value: Self) {
        use sonic_rs::JsonValueMutTrait;
        match map.get_mut(&key) {
            None => {
                map.insert(&key, value);
            }
            Some(other) => match other.as_array_mut() {
                Some(list) => list.push(value),
                None => *other = Self::from(vec![other.take(), value]),
            },
        }
    }
    fn write(map: &Self::Map) -> String {
        sonic_rs::to_string(map).unwrap()
    }
}

/// An open element: its name, its attributes and children so far, its text,
/// whether it has a child, and whether its text is more than white space.
struct Open<T: Tree> {
    name: String,
    map: T::Map,
    text: String,
    child: bool,
    counts: bool,
}

impl<T: Tree> Default for Open<T> {
    fn default() -> Self {
        Self {
            name: String::new(),
            map: T::Map::default(),
            text: String::new(),
            child: false,
            counts: false,
        }
    }
}

/// Each of an element's attributes as an `@` key and its value, namespace
/// declarations left out. A key is the local name, except that a prefixed
/// attribute whose key repeats another takes its qualified name, until no key
/// repeats.
fn each_attribute(start: &BytesStart<'_>, mut put: impl FnMut(String, String)) {
    let value = |a: &Attribute<'_>| {
        quick_xml::escape::unescape(&a.value).map_or_else(|_| a.value.to_string(), Cow::into_owned)
    };
    let attributes = start
        .attributes()
        .flatten()
        .filter(|a| a.key.as_namespace_binding().is_none());
    if !start.attributes_raw().contains(':') {
        for a in attributes {
            put(format!("@{}", a.key.local_name().as_ref()), value(&a));
        }
        return;
    }
    let mut all: Vec<(String, String, String)> = attributes
        .map(|a| {
            let local = format!("@{}", a.key.local_name().as_ref());
            (local, format!("@{}", a.key.as_ref()), value(&a))
        })
        .collect();
    loop {
        let moving: Vec<usize> = (0..all.len())
            .filter(|&i| all[i].0 != all[i].1)
            .filter(|&i| (0..all.len()).any(|j| j != i && all[j].0 == all[i].0))
            .collect();
        if moving.is_empty() {
            break;
        }
        for i in moving {
            let entry = &mut all[i];
            entry.0.clone_from(&entry.1);
        }
    }
    for (key, _, value) in all {
        put(key, value);
    }
}

fn open<T: Tree>(start: &BytesStart<'_>) -> Open<T> {
    let name = start.local_name().as_ref().to_owned();
    let mut map = T::Map::default();
    each_attribute(start, |key, value| T::put(&mut map, key, T::text(value)));
    Open {
        name,
        map,
        ..Open::default()
    }
}

/// Text beside child elements is kept only where it is more than white space.
fn close<T: Tree>(stack: &mut [Open<T>], mut one: Open<T>) {
    let value = if T::is_empty(&one.map) {
        T::text(one.text)
    } else {
        if !one.child || one.counts {
            T::insert(&mut one.map, "#text".into(), T::text(one.text));
        }
        T::object(one.map)
    };
    let parent = stack.last_mut().unwrap();
    parent.child = true;
    T::put(&mut parent.map, one.name, value);
}

/// Add `piece` to the open element's text: `plain` text counts only where it is
/// more than white space.
fn add_text<T: Tree>(stack: &mut [Open<T>], piece: &str, plain: bool) {
    let one = stack.last_mut().unwrap();
    one.counts |= !plain
        || !piece
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    one.text.push_str(piece);
}

/// An entity reference's text, or the reference as written when unknown.
fn reference(name: &str) -> String {
    let code = match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => name
            .strip_prefix("#x")
            .map_or_else(
                || name.strip_prefix('#')?.parse().ok(),
                |hex| u32::from_str_radix(hex, 16).ok(),
            )
            .and_then(char::from_u32),
    };
    code.map_or_else(|| format!("&{name};"), String::from)
}

/// The document as quick-xml's events build it: attributes under `@`, text
/// under `#text`, a repeated name a list, the root element its one key.
fn tree<T: Tree>(doc: &str) -> T::Map {
    let mut reader = Reader::from_str(doc);
    let mut stack = vec![Open::<T>::default()];
    while let Ok(event) = reader.read_event() {
        match event {
            Event::Start(start) => stack.push(open(&start)),
            Event::Empty(start) => {
                let one = open(&start);
                close(&mut stack, one);
            }
            Event::End(_) if stack.len() > 1 => {
                let one = stack.pop().unwrap();
                close(&mut stack, one);
            }
            Event::Text(run) => add_text(&mut stack, &run.into_inner(), true),
            Event::CData(run) => add_text(&mut stack, &run.into_inner(), false),
            Event::GeneralRef(name) => add_text(&mut stack, &reference(&name.into_inner()), false),
            Event::Eof => break,
            _ => {}
        }
    }
    while stack.len() > 1 {
        let one = stack.pop().unwrap();
        close(&mut stack, one);
    }
    stack.pop().unwrap().map
}

/// The document as one JSON object, as `Fields::write_json` writes it, built
/// as a `T` tree and written by its crate.
pub fn by_hand<T: Tree>(input: &[u8]) -> String {
    T::write(&tree::<T>(&String::from_utf8_lossy(input)))
}

/// How far an element's object is written.
#[derive(Default, PartialEq, Eq)]
enum Object {
    /// Not opened: the element is text so far.
    #[default]
    None,
    /// `{` written.
    Open,
    /// A member written.
    Member,
}

/// An element being written by [`by_stream`]: its text so far, its object,
/// whether it has a child, and whether its text is more than white space.
#[derive(Default)]
struct Level {
    text: String,
    object: Object,
    child: bool,
    counts: bool,
}

/// Opens `level`'s object if it isn't, then writes the key `name`.
fn key(out: &mut Vec<u8>, level: &mut Level, name: &str) {
    match level.object {
        Object::None => out.push(b'{'),
        Object::Open => {}
        Object::Member => out.push(b','),
    }
    level.object = Object::Member;
    serde_json::to_writer(&mut *out, name).unwrap();
    out.push(b':');
}

fn stream_open(out: &mut Vec<u8>, stack: &mut Vec<Level>, start: &BytesStart<'_>) {
    let parent = stack.last_mut().unwrap();
    parent.child = true;
    key(out, parent, start.local_name().as_ref());
    let mut level = Level::default();
    each_attribute(start, |name, value| {
        key(out, &mut level, &name);
        serde_json::to_writer(&mut *out, &value).unwrap();
    });
    stack.push(level);
}

fn stream_close(out: &mut Vec<u8>, mut level: Level) {
    if level.object == Object::None {
        serde_json::to_writer(&mut *out, &level.text).unwrap();
        return;
    }
    if !level.child || level.counts {
        let text = std::mem::take(&mut level.text);
        key(out, &mut level, "#text");
        serde_json::to_writer(&mut *out, &text).unwrap();
    }
    out.push(b'}');
}

/// The document as JSON text written straight from quick-xml's events, with
/// no tree: what `by_hand` writes, except that a name met twice is written as
/// a second member of that name, because making it a list needs the whole
/// element first.
pub fn by_stream(input: &[u8]) -> Vec<u8> {
    let doc = String::from_utf8_lossy(input);
    let mut reader = Reader::from_str(&doc);
    let mut out = Vec::with_capacity(input.len());
    let mut stack = vec![Level {
        object: Object::Open,
        ..Level::default()
    }];
    out.push(b'{');
    while let Ok(event) = reader.read_event() {
        match event {
            Event::Start(start) => stream_open(&mut out, &mut stack, &start),
            Event::Empty(start) => {
                stream_open(&mut out, &mut stack, &start);
                let one = stack.pop().unwrap();
                stream_close(&mut out, one);
            }
            Event::End(_) if stack.len() > 1 => {
                let one = stack.pop().unwrap();
                stream_close(&mut out, one);
            }
            Event::Text(run) => add_stream_text(&mut stack, &run.into_inner(), true),
            Event::CData(run) => add_stream_text(&mut stack, &run.into_inner(), false),
            Event::GeneralRef(name) => {
                add_stream_text(&mut stack, &reference(&name.into_inner()), false);
            }
            Event::Eof => break,
            _ => {}
        }
    }
    while stack.len() > 1 {
        let one = stack.pop().unwrap();
        stream_close(&mut out, one);
    }
    out.push(b'}');
    out
}

/// [`add_text`] for [`by_stream`].
fn add_stream_text(stack: &mut [Level], piece: &str, plain: bool) {
    let one = stack.last_mut().unwrap();
    one.counts |= !plain
        || !piece
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    one.text.push_str(piece);
}

/// An element's value as `xml::to_json` writes it, by the differences
/// `agrees_with_to_json` in `format/xml.rs` lists: text alone goes under
/// `#text`, and an empty `#text` is left out.
pub fn as_to_json(value: Value) -> Value {
    fn walk(value: &mut Value) {
        if let Value::Object(object) = value {
            if object.get("#text").and_then(Value::as_str) == Some("") {
                object.remove("#text");
            }
            object.values_mut().for_each(walk);
        } else if let Value::Array(values) = value {
            values.iter_mut().for_each(walk);
        }
    }
    let mut value = match value {
        Value::String(text) if text.is_empty() => Value::Object(Map::new()),
        Value::String(text) => {
            Value::Object(Map::from_iter([("#text".into(), Value::String(text))]))
        }
        value => value,
    };
    walk(&mut value);
    value
}

/// The one of `names` that opens first under the element at `path`, which the tree's
/// sorted keys don't tell.
fn first_open<'n>(doc: &str, path: &[String], names: &[&'n String]) -> Option<&'n String> {
    let (mut reader, mut open) = (Reader::from_str(doc), Vec::new());
    loop {
        let event = reader.read_event().ok()?;
        if let Event::Start(start) | Event::Empty(start) = &event {
            let name = start.local_name();
            if open == path
                && let Some(found) = names.iter().find(|n| n.as_str() == name.as_ref())
            {
                return Some(found);
            }
        }
        match event {
            Event::Start(start) => open.push(start.local_name().as_ref().to_owned()),
            Event::End(_) => drop(open.pop()),
            Event::Eof => return None,
            _ => {}
        }
    }
}

/// The path of the record elements `RecordSpec::Auto` picks, read off the document's
/// `tree`: the children of the first element down the spine with a repeated child name.
/// `None` is the whole document.
fn record_path(doc: &str, tree: &Value) -> Option<Vec<String>> {
    let (name, mut at) = tree.as_object()?.iter().next()?;
    let mut path = vec![name.clone()];
    loop {
        let children: Vec<(&String, &Value)> = at
            .as_object()?
            .iter()
            .filter(|(name, _)| !name.starts_with(['@', '#']))
            .collect();
        let times = |value: &Value| value.as_array().map_or(1, Vec::len);
        let most = children.iter().map(|(_, v)| times(v)).max()?;
        if most >= 2 {
            let tied = children.iter().filter(|(_, v)| times(v) == most);
            let tied: Vec<&String> = tied.map(|(name, _)| *name).collect();
            let name = match tied[..] {
                [one] => one,
                _ => first_open(doc, &path, &tied)?,
            };
            path.push(name.clone());
            return Some(path);
        }
        let [(name, child)] = children[..] else {
            return None;
        };
        path.push(name.clone());
        at = child;
    }
}

/// The document's records as `xml::to_records` writes them with
/// `to_json_config`: each record element's value, or the root's when no
/// element down the spine repeats a child name.
pub fn records_by_hand(input: &[u8]) -> Vec<String> {
    let doc = String::from_utf8_lossy(input);
    let mut at = Value::Object(tree::<Value>(&doc));
    let records = match record_path(&doc, &at) {
        Some(path) => {
            for name in &path {
                at = at[name].take();
            }
            match at {
                Value::Array(records) => records,
                one => vec![one],
            }
        }
        None => vec![
            at.as_object_mut()
                .and_then(|root| root.values_mut().next())
                .map(Value::take)
                .unwrap(),
        ],
    };
    records
        .into_iter()
        .map(|record| serde_json::to_string(&as_to_json(record)).unwrap())
        .collect()
}
