// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/walk.rs
// Purpose:   The structured scrub rules over one walk of a record, whatever holds it
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The rules a record's structure adds to [`Scrubber::scrub_field_with`], over a
//! flat list of its values in document order:
//!
//! - A number or bool is redacted only under a credential field name.
//! - A list or object under a credential field name goes whole.
//! - A list element `[name, value]` whose name is a credential is a pair:
//!   the value is scrubbed as a field of that name.
//! - In a list, the item after a flag such as `--password` or `--card` is
//!   scrubbed as a field of the flag's name.
//!
//! A source turns its record into [`Event`]s and reads values through
//! [`Values`], so a serde `Value`, raw JSON and parser fields get the same
//! answers. A number's text is read as `serde_json` writes it, and a list or
//! object is written as canonical JSON from its events, so a hashed token, and
//! a count under a name such as `max_tokens`, read the same from every source.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::Arc;

use super::field::CredentialMatcher;
use super::held::{At, HeldJson, opens_json, quoted};
use super::logfp::{RecordUnit, UnitOf};
use super::pii::Gate;
use super::scope::ScopeLevels;
use super::written::{Held, Written};
use super::{
    FieldLayer, FindKind, Layer, Report, Role, Scope, ScrubScratch, Scrubber, near, role_of,
};
use crate::sub::core::lease::recycle;
use crate::sub::core::number::number_form;
use crate::sub::scrub::record::Walk;

/// The values a [`super::LogFp`] exemption left in one event's value, by the
/// event's index and place.
type HeldIn<P> = (usize, P, Vec<Held>);

/// What a value is, as far as the rules care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ValueKind {
    Str,
    /// A number or a bool.
    Scalar,
    Null,
    List,
    Map,
}

/// One value of a record, in document order.
#[derive(Debug, Clone)]
pub(super) struct Event<'a, P> {
    pub(super) depth: usize,
    key: Option<Cow<'a, str>>,
    pub(super) kind: ValueKind,
    pub(super) pos: P,
    /// The index of the first event after its members.
    next: usize,
    /// Whether its key is a value the record holds.
    key_is_value: bool,
    /// What the value is known to hold before any name reads it.
    marked: Marked,
    /// Where its key is written, when a write-back can replace it.
    pub(super) key_at: Option<P>,
    /// A name a sibling gives the value, read beside its own key.
    also: Option<Also<'a>>,
    /// The PII checks its object's kind members anchor, as `card` does in
    /// `{"type": "card", "number": ...}`, a bit each from
    /// [`Gate::kind_anchors`]. Its PII checks, and those of every value a
    /// list or object holds, read each check's word as a key above the
    /// value's. They never make a value a credential.
    anchors: u32,
    /// A string holding JSON, `pos` being the string and `kind` the list or
    /// object it holds. [`string_of`] still reads its text.
    pub(super) opened: bool,
    /// The depth of the string whose JSON holds it, its key with it.
    pub(super) inside: Option<usize>,
}

/// A name a value of an object is read under, from a sibling, beside its
/// own key, which stays its key for scope, exceptions and names. A list's or
/// object's name gives the PII checks of every value below it their context,
/// never a credential name.
#[derive(Debug, Clone)]
pub(super) enum Also<'a> {
    /// The name of a name and value pair, as `password` is in
    /// `{"name": "password", "value": ...}`, read as the value's key.
    Named(GivenName<'a>),
    /// The name of a two-item list, as `api_hash` is in `["api_hash", ...]`,
    /// read as a key below the list's.
    Under(GivenName<'a>),
}

/// A sibling's or flag's text. Many values can be read under one, so a clone
/// shares the text a record holds decoded.
#[derive(Debug, Clone)]
pub(super) enum GivenName<'a> {
    Written(&'a str),
    Decoded(Arc<str>),
}

impl<'a> From<Cow<'a, str>> for GivenName<'a> {
    fn from(text: Cow<'a, str>) -> Self {
        match text {
            Cow::Borrowed(text) => Self::Written(name_end(text)),
            Cow::Owned(text) => Self::Decoded(name_end(&text).into()),
        }
    }
}

/// The most bytes of a name a value is read under. Every value below a name
/// reads it, so a longer one would cost its length at each.
const NAME_LIMIT: usize = 256;

/// The last [`NAME_LIMIT`] bytes of a longer `name`, up to its last letter or digit, where a
/// credential's name ends.
#[inline]
fn name_end(name: &str) -> &str {
    if name.len() <= NAME_LIMIT {
        return name;
    }
    let name = name.trim_end_matches(|c: char| !c.is_alphanumeric());
    &name[name.ceil_char_boundary(name.len().saturating_sub(NAME_LIMIT))..]
}

impl Deref for GivenName<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Written(text) => text,
            Self::Decoded(text) => text,
        }
    }
}

/// A credential a value holds whatever its key or the credential terms say.
/// Only an exception on the value's own path keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marked {
    No,
    /// A `user:password` curl's `-u` names, its password masked alone.
    UserInfo,
    /// A member of a Kubernetes Secret's `data` or `stringData`.
    Secret,
}

impl<'a, P> Event<'a, P> {
    pub(super) const fn new(
        depth: usize,
        key: Option<Cow<'a, str>>,
        kind: ValueKind,
        pos: P,
    ) -> Self {
        Self {
            depth,
            key,
            kind,
            pos,
            next: 0,
            key_is_value: false,
            marked: Marked::No,
            key_at: None,
            also: None,
            anchors: 0,
            opened: false,
            inside: None,
        }
    }

    /// The event, its key a value the record holds when `valued`.
    pub(super) const fn valued(mut self, valued: bool) -> Self {
        self.key_is_value = valued;
        self
    }

    /// The event, its key written at `key_at`.
    pub(super) fn placed(mut self, key_at: Option<P>) -> Self {
        self.key_at = key_at;
        self
    }

    /// The value's key, `None` for a list's item.
    pub(super) fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// The value's key when it is a value the record holds.
    pub(super) fn valued_key(&self) -> Option<&str> {
        self.key.as_deref().filter(|_| self.key_is_value)
    }

    /// Whether the value is a string, one holding JSON too.
    fn is_string(&self) -> bool {
        self.kind == ValueKind::Str || self.opened
    }

    /// An event no rule has read yet, its place and its key's as `at` gives them.
    pub(super) fn moved<Q>(self, at: impl Fn(P) -> Q) -> Event<'a, Q> {
        let key_at = self.key_at.map(&at);
        let event = Event::new(self.depth, self.key, self.kind, at(self.pos));
        event.valued(self.key_is_value).placed(key_at)
    }
}

/// What an edit replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Value,
    /// A key, at its event's key place.
    Key,
    /// A string, given as the JSON text that writes it.
    Written,
}

/// Reads the values the rules need from a source. `None` when the value
/// can't be read.
pub(super) trait Values<'a, P> {
    /// A string's bytes, decoded.
    fn bytes(&self, pos: P) -> Option<Cow<'a, [u8]>>;
    /// A number's or bool's text as `serde_json` writes it, into `out`.
    fn scalar(&self, pos: P, out: &mut String) -> Option<()>;
    /// The text a null stands for where a list or object holding it is
    /// hashed, `None` for a null that is one.
    fn held(&self, _pos: P) -> Option<Cow<'a, [u8]>> {
        None
    }
    /// Whether the string at `pos` opens a JSON object or array.
    fn opens_json(&self, pos: P) -> bool {
        self.bytes(pos).is_some_and(|b| opens_json(&b))
    }
    /// The JSON text that writes the string at `pos`, where the source takes
    /// an edit of it as [`Part::Written`].
    fn written(&self, _pos: P) -> Option<&str> {
        None
    }
}

/// The list or object at `events[at]` as canonical JSON, so it hashes the
/// same from every source: an object's members by key, each string as
/// `serde_json` escapes it and each number as it writes it. A value that
/// can't be read writes `null`.
fn canonical<'a, P: Copy>(
    events: &[Event<'a, P>],
    at: usize,
    values: &impl Values<'a, P>,
) -> String {
    let string = |text: Option<Cow<'_, [u8]>>| text.map_or_else(|| "null".into(), |b| quoted(&b));
    if events[at].opened
        && let Some(text) = values.bytes(events[at].pos)
    {
        return String::from_utf8_lossy(&text).into_owned();
    }
    // A container's members, last first, so popping gives an object's in key order.
    let members = |j: usize| {
        let mut m = Vec::new();
        let mut k = j + 1;
        while k < events[j].next {
            m.push(k);
            k = events[k].next.max(k + 1);
        }
        if events[j].kind == ValueKind::Map {
            m.sort_by(|&a, &b| events[a].key.cmp(&events[b].key));
        }
        m.reverse();
        m
    };
    let brackets = |j: usize| {
        if events[j].kind == ValueKind::Map {
            ('{', '}')
        } else {
            ('[', ']')
        }
    };
    let mut out = String::from(brackets(at).0);
    let mut open = vec![(at, members(at), true)];
    while let Some(&mut (j, ref mut rest, ref mut first)) = open.last_mut() {
        let Some(k) = rest.pop() else {
            out.push(brackets(j).1);
            open.pop();
            continue;
        };
        if !std::mem::take(first) {
            out.push(',');
        }
        if events[j].kind == ValueKind::Map {
            let key = events[k].key.as_deref().unwrap_or_default();
            out.push_str(&quoted(key.as_bytes()));
            out.push(':');
        }
        let e = &events[k];
        let kind = [e.kind, ValueKind::Str][usize::from(e.opened)];
        match kind {
            ValueKind::Str => out.push_str(&string(values.bytes(e.pos))),
            ValueKind::Scalar => {
                let mark = out.len();
                if values.scalar(e.pos, &mut out).is_none() {
                    out.truncate(mark);
                    out.push_str("null");
                }
            }
            ValueKind::Null => out.push_str(&string(values.held(e.pos))),
            ValueKind::List | ValueKind::Map => {
                out.push(brackets(k).0);
                open.push((k, members(k), true));
            }
        }
    }
    out
}

/// A value a source couldn't read.
#[derive(Debug)]
pub(super) struct Malformed;

/// The names and other text a record walk holds outside its nodes, kept as
/// read until a unit asks for them.
#[derive(Debug, Default)]
pub(super) struct UnitNames {
    bytes: Vec<u8>,
    /// Where each name ends, and whether it's a field's name.
    ends: Vec<(usize, bool)>,
}

impl crate::sub::core::lease::Scratch for UnitNames {
    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    fn room(&self) -> usize {
        crate::sub::core::lease::Scratch::room(&self.bytes)
            + crate::sub::core::lease::Scratch::room(&self.ends)
    }
}

impl UnitNames {
    pub(super) fn clear(&mut self) {
        crate::sub::core::lease::Scratch::clear(self);
    }

    /// Adds `name`, a field's name when `path`.
    pub(super) fn push(&mut self, name: &[u8], path: bool) {
        self.bytes.extend_from_slice(name);
        self.ends.push((self.bytes.len(), path));
    }

    /// Writes each name to `out` as a line, and after a field's name its
    /// keys, decoded, a line each.
    fn write(&self, out: &mut String) {
        let mut start = 0;
        for &(end, path) in &self.ends {
            let name = self.bytes.get(start..end).unwrap_or_default();
            start = end;
            let name = String::from_utf8_lossy(name);
            out.push_str(&name);
            out.push('\n');
            if path {
                for key in crate::sub::scrub::path::keys(&name) {
                    out.push_str(&key);
                    out.push('\n');
                }
            }
        }
    }
}

impl Scrubber {
    /// Scrub the values in `events`, and each key a write-back can replace,
    /// calling `masked` with each one replaced and its new bytes, a string,
    /// in document order, a key before its value. Only once every value has
    /// read: `Malformed` when one can't, when a key the edits leave holds a
    /// secret, or when two keys of one object would read the same that didn't
    /// before. A key below a list or object replaced whole goes with it,
    /// unread, and so does one the scope or an exception leaves unread.
    ///
    /// A string holding JSON is walked as the list or object it holds.
    pub(super) fn scrub_events<'a, P: Copy>(
        &self,
        events: &mut [Event<'a, P>],
        values: &impl Values<'a, P>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        masked: impl FnMut(P, Vec<u8>, Part),
    ) -> Result<(), Malformed> {
        let Some((held, mut opened)) = HeldJson::open(values, events, scratch) else {
            return self.scrub_opened(events, values, scratch, report, masked);
        };
        // The caller reads which of its own events the edits leave.
        link(events, &mut scratch.stack);
        let mut edits = Vec::new();
        self.scrub_opened(&mut opened, &held, scratch, report, |at, out, part| {
            edits.push((at, out, part));
        })?;
        // And the names its values were read under.
        let own = opened.iter_mut().filter(|e| matches!(e.pos, At::Own(_)));
        for (e, own) in events.iter_mut().zip(own) {
            e.also = own.also.take();
        }
        held.write(edits, masked);
        Ok(())
    }

    /// [`Scrubber::scrub_events`] once each string holding JSON is opened.
    fn scrub_opened<'a, P: Copy>(
        &self,
        events: &mut [Event<'a, P>],
        values: &impl Values<'a, P>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        mut masked: impl FnMut(P, Vec<u8>, Part),
    ) -> Result<(), Malformed> {
        self.own(report);
        let mut stack = std::mem::take(&mut scratch.stack);
        let mut path: Vec<&str> = recycle(std::mem::take(&mut scratch.path));
        let mut context: Vec<InForce<'_>> = recycle(std::mem::take(&mut scratch.context));
        let mut opened: Vec<Opened<'_>> = recycle(std::mem::take(&mut scratch.opened));
        link(events, &mut stack);
        let flags = self.layers.runs(Layer::Field) || self.layers.runs(Layer::Pii);
        let spellings = &mut scratch.spellings;
        let mut credential = |name: &str| self.credentials.matches_with(name, "", spellings);
        mark_objects(
            events,
            values,
            &self.compiled().pii_gate,
            flags.then_some((&self.credentials, self.layers.runs(Layer::Field))),
            &mut credential,
        );
        let mut edits: Vec<(usize, P, Vec<u8>)> = Vec::new();
        let mut held: Vec<HeldIn<P>> = Vec::new();
        let mut whole = std::mem::take(&mut scratch.whole);
        let names = std::mem::take(&mut scratch.unit_names);
        let done = self.scrub_linked(
            events,
            (values, &names),
            scratch,
            report,
            |i, at, out| edits.push((i, at, out)),
            (&mut held, &mut whole),
            (&mut stack, &mut path, &mut context, &mut opened),
        );
        scratch.unit_names = names;
        scratch.outer = 0;
        scratch.stack = stack;
        scratch.path = recycle(path);
        scratch.context = recycle(context);
        scratch.opened = recycle(opened);
        done?;
        let left = std::mem::take(&mut scratch.left);
        let mut left = surviving(events, whole.iter().copied(), left);
        scratch.whole = recycle(whole);
        // No other key is read past here.
        left.retain(|&i| events[i].key_at.is_some());
        let left = self.names_left(events, left);
        let mut observed = Vec::new();
        if self.keys_hold_secret(events, (&left, false), scratch, &mut observed) {
            self.count_observed(observed, report);
            scratch.left = left;
            return Err(Malformed);
        }
        let mut found = Vec::new();
        let inside = events.iter().any(|e| e.inside.is_some())
            && self.keys_hold_secret(events, (&left, true), scratch, &mut found);
        // Masking the names in held JSON counts what it observes in them.
        if !inside {
            observed.append(&mut found);
        }
        self.count_observed(observed, report);
        let keys = self.key_edits(events, (&left, inside), scratch, report);
        scratch.left = left;
        let keys = keys?;
        if !held.is_empty() {
            self.settle_held((events, values), &mut edits, &keys, held, report)?;
        }
        let mut keys = keys.into_iter();
        let mut key = keys.next();
        for (i, at, out) in edits {
            while let Some((_, key_at, name)) = key.take_if(|(k, ..)| *k <= i) {
                masked(key_at, name, Part::Key);
                key = keys.next();
            }
            masked(at, out, Part::Value);
        }
        for (_, key_at, name) in key.into_iter().chain(keys) {
            masked(key_at, name, Part::Key);
        }
        Ok(())
    }

    /// Masks each value an exemption left that a token the walk wrote, in
    /// any value or key, makes sensitive, as a second scrub reads them in
    /// its unit, and counts the rest as [`FindKind::LogFp`]. `edits`, by
    /// event in order, gains or changes the values masked. A token written
    /// here can make another value sensitive, so it reads again until none
    /// is masked.
    fn settle_held<'a, P: Copy>(
        &self,
        (events, values): (&[Event<'a, P>], &impl Values<'a, P>),
        edits: &mut Vec<(usize, P, Vec<u8>)>,
        keys: &[(usize, P, Vec<u8>)],
        mut held: Vec<HeldIn<P>>,
        report: &mut Report,
    ) -> Result<(), Malformed> {
        loop {
            // Each entry of `held` with values to mask, by its place there.
            let mut masked: Vec<(usize, Vec<Held>)> = Vec::new();
            {
                let tokens: Vec<Cow<'_, str>> = edits
                    .iter()
                    .chain(keys)
                    .map(|(.., out)| String::from_utf8_lossy(out))
                    .collect();
                if tokens.is_empty() {
                    break;
                }
                let mut vetoed = self.vetoed(&tokens);
                for (j, (.., left)) in held.iter_mut().enumerate() {
                    let (now, kept): (Vec<_>, _) =
                        std::mem::take(left).into_iter().partition(&mut vetoed);
                    *left = kept;
                    if !now.is_empty() {
                        masked.push((j, now));
                    }
                }
            }
            if masked.is_empty() {
                break;
            }
            // Each event is held once, so the edits added here can wait to be sorted in.
            let sorted = edits.len();
            for (j, mut now) in masked {
                let (index, at, left) = &mut held[j];
                now.sort_unstable_by_key(|h| (h.span.start, h.span.end));
                let slot = edits[..sorted].binary_search_by_key(index, |(i, ..)| *i);
                let current = match slot {
                    Ok(s) => std::mem::take(&mut edits[s].2),
                    Err(_) => value_bytes(&events[*index], values).ok_or(Malformed)?,
                };
                let mut written = Written::holding(std::mem::take(left));
                let out = self.write_held(&current, now, &mut written, report);
                *left = written.held;
                for row in written.spent {
                    report.add(row, FindKind::LogFp);
                }
                match slot {
                    Ok(s) => edits[s].2 = out,
                    Err(_) => edits.push((*index, *at, out)),
                }
            }
            edits.sort_by_key(|(i, ..)| *i);
            report.set_changed();
        }
        for h in held.into_iter().flat_map(|(.., left)| left) {
            report.add(h.row, FindKind::LogFp);
        }
        Ok(())
    }

    /// Whether the secret layer finds a secret in a key a write-back can
    /// replace of the events `left`, those `inside` JSON a string holds or
    /// the others, each secret an observed rule finds put in `observed`. A key
    /// that is a value the record holds is read before the walk.
    fn keys_hold_secret<P>(
        &self,
        events: &[Event<'_, P>],
        (left, inside): (&[usize], bool),
        scratch: &mut ScrubScratch,
        observed: &mut Vec<(usize, Vec<u8>)>,
    ) -> bool {
        let mut names = self.take_names(scratch);
        for &i in left {
            let e = &events[i];
            if e.key_at.is_some() && !e.key_is_value && e.inside.is_some() == inside {
                names.push(e.key.as_deref().unwrap_or_default().as_bytes());
            }
        }
        self.names_hold_secret(names, scratch, observed)
    }

    /// Each key of the events `left` a write-back can replace that the text
    /// or PII layers change, by event, with its new text. `Malformed` when
    /// two keys of one object would read the same that didn't before, as one
    /// would hide the other, a key left unread among them. In JSON a string
    /// holds, keys may read the same, and with `inside` the secret layer
    /// changes them too.
    fn key_edits<P: Copy>(
        &self,
        events: &[Event<'_, P>],
        (left, inside): (&[usize], bool),
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Vec<(usize, P, Vec<u8>)>, Malformed> {
        let mut keys = Vec::new();
        for &i in left {
            let e = &events[i];
            let (Some(key), Some(at)) = (e.key.as_deref().map(str::as_bytes), e.key_at) else {
                continue;
            };
            let out = if inside && e.inside.is_some() {
                self.scrub_text_in(key, UnitOf::Sensitive, scratch, report)
            } else {
                self.mask_name(key, scratch, report)
            };
            keys.extend(out.map(|out| (i, at, out)));
        }
        if !keys.is_empty() && collide(events, &keys) {
            return Err(Malformed);
        }
        Ok(keys)
    }

    /// Of the events `left`, those whose key is read as a name.
    #[inline]
    pub(super) fn names_left<P>(&self, events: &[Event<'_, P>], left: Vec<usize>) -> Vec<usize> {
        match left.first().and_then(|_| self.events_read(events)) {
            Some(read) => left.into_iter().filter(|&i| read[i]).collect(),
            None => left,
        }
    }

    /// Whether each event's key is read as a name, as
    /// [`Scrubber::reads_name`] would say of its path. `None` when every key
    /// is: no scope, and no key an exception's path starts with.
    pub(super) fn events_read<P>(&self, events: &[Event<'_, P>]) -> Option<Vec<bool>> {
        let excepts = |e: &Event<'_, P>| {
            let mut firsts = self.exceptions.iter().map(|x| x.segments.first());
            e.key()
                .is_some_and(|key| firsts.any(|first| first.is_none_or(|first| first == key)))
        };
        if !self.names_scoped() || (self.scope.is_empty() && !events.iter().any(excepts)) {
            return None;
        }
        let mut read = vec![false; events.len()];
        let mut levels = ScopeLevels::default();
        self.own_levels(&mut levels);
        // The levels placed after the event at each depth.
        let mut lens: Vec<usize> = Vec::new();
        for (e, read) in events.iter().zip(&mut read) {
            lens.truncate(e.depth);
            levels.truncate(lens.last().copied().unwrap_or(0));
            if let Some(key) = e.key.as_deref() {
                *read = self.enter(&mut levels, key);
            }
            lens.push(levels.len());
        }
        Some(read)
    }

    /// [`Scrubber::scrub_events`] once `events` are linked and their pairs
    /// marked, with `lens` and `path` as working space. `masked` gets each
    /// value replaced by its event's index, and `held` each value's
    /// exemptions, to settle once every value is read. `whole` gets each
    /// event replaced, and each string holding JSON that an exception keeps.
    /// `names` are the record's names and other text outside its events.
    #[allow(clippy::too_many_arguments, reason = "the walk's working buffers")]
    fn scrub_linked<'a, 'e, P: Copy>(
        &'e self,
        events: &'e [Event<'a, P>],
        (values, names): (&impl Values<'a, P>, &UnitNames),
        scratch: &mut ScrubScratch,
        report: &mut Report,
        mut masked: impl FnMut(usize, P, Vec<u8>),
        (held, whole): (&mut Vec<HeldIn<P>>, &mut Vec<usize>),
        (lens, path, context, opened): Buffers<'_, 'e>,
    ) -> Result<(), Malformed> {
        // The path's length after the event at each depth.
        lens.clear();
        let fill = |out: &mut String| {
            unit_text(events, values, out);
            names.write(out);
        };
        let unit = RecordUnit::deferred(&fill);
        let mut i = 0;
        while let Some(e) = events.get(i) {
            let (index, mut kind) = (i, e.kind);
            lens.truncate(e.depth);
            path.truncate(lens.last().copied().unwrap_or(0));
            while context.pop_if(|&mut (at, ..)| at >= e.depth).is_some() {}
            while opened.last().is_some_and(|&(depth, ..)| depth >= e.depth) {
                close(opened);
            }
            if let Some(k) = e.key.as_deref() {
                path.push(name_end(k));
                for word in self.compiled().pii_gate.anchor_words(e.anchors) {
                    context.push((e.depth, path.len() - 1, word));
                }
            }
            // A container's name gives every value below it PII context, as a key above them
            // would, whatever the container's own scope.
            if matches!(e.kind, ValueKind::List | ValueKind::Map)
                && let Some(Also::Named(name) | Also::Under(name)) = &e.also
            {
                context.push((e.depth, path.len(), name.as_ref()));
            }
            lens.push(path.len());
            let own = near(path);
            let far = path.len() - own.len();
            let outer = e.inside.map_or(0, |string| lens[string]);
            scratch.outer = outer.saturating_sub(far);
            i += 1;
            if e.opened && self.reads_as_text(e, path, opened) {
                whole.push(index);
                (i, kind) = (e.next, ValueKind::Str);
            }
            match self.scope_of(path) {
                Scope::In => {}
                Scope::Above => {
                    self.opened_above(e, path, opened, scratch);
                    continue;
                }
                Scope::Out => {
                    i = e.next;
                    continue;
                }
            }
            let out = match kind {
                ValueKind::Null => None,
                _ if let Some((_, true, renamed)) = opened.last()
                    && (matches!(kind, ValueKind::List | ValueKind::Map)
                        || !self.excepted_at(path, e.also.as_ref(), renamed.as_ref())) =>
                {
                    let at = (&path[..], renamed.as_ref());
                    match self.below_opened((events, index, kind), values, at, (scratch, report))? {
                        Below::Walk(open, renamed) => {
                            opened.push((e.depth, open, renamed));
                            continue;
                        }
                        Below::Scrubbed(out) => {
                            i = e.next;
                            out
                        }
                    }
                }
                ValueKind::List | ValueKind::Map => {
                    if e.key.is_none() && e.also.is_none() {
                        continue;
                    }
                    let by_name = read_under((own, 0), &[], e.also.as_ref());
                    let read = by_name.as_deref().unwrap_or(own);
                    let read = self.credential_read(read, own, None, scratch);
                    if !self.layers.runs(Layer::Field)
                        || !(e.marked == Marked::Secret || self.credential_at(read, None, scratch))
                    {
                        self.name_below(e, path, opened);
                        continue;
                    }
                    let renamed = renamed_of(opened);
                    let excepted = self.excepted_at(path, e.also.as_ref(), renamed);
                    let opens = !excepted && self.opens(path, e.also.as_ref(), renamed);
                    if excepted || opens {
                        let renamed = self.renamed_at(path, e.also.as_ref(), renamed);
                        opened.push((e.depth, opens, renamed));
                    }
                    if opens {
                        continue;
                    }
                    // Its members are walked too where no token replaces it.
                    let unwritten = excepted || self.observes(self.compiled().rules.len());
                    let text = if unwritten {
                        String::new()
                    } else {
                        canonical(events, index, values)
                    };
                    let field = self.field_token(text.as_bytes(), excepted, report);
                    let kept = matches!(field, FieldLayer::Kept) && !excepted;
                    if kept || matches!(field, FieldLayer::Replaced(_)) {
                        i = e.next;
                    }
                    field.replaced()
                }
                ValueKind::Str => {
                    let bytes = values.bytes(e.pos).ok_or(Malformed)?;
                    let (read, keys) = read_and_keys((own, far), context, e.also.as_ref());
                    let read = read.as_deref().unwrap_or(own);
                    let unit = UnitOf::Record(&unit);
                    let keys = near(keys.as_deref().unwrap_or(read));
                    let read = self.credential_read(read, own, Some(&bytes), scratch);
                    if self.lifted(path, e.also.as_ref(), opened) {
                        self.named_excepted((read, keys), &bytes, true, scratch, report)
                    } else {
                        self.scrub_string(e, &bytes, (path, read, keys), unit, scratch, report)
                    }
                }
                ValueKind::Scalar => {
                    let mut text = std::mem::take(&mut scratch.number);
                    text.clear();
                    let read = values.scalar(e.pos, &mut text);
                    let num = text.as_bytes();
                    let (under, keys) = read_and_keys((own, far), context, e.also.as_ref());
                    let under = under.as_deref().unwrap_or(own);
                    let keys = near(keys.as_deref().unwrap_or(under));
                    let under = self.credential_read(under, own, Some(num), scratch);
                    let out = read.and_then(|()| {
                        let unit = UnitOf::Record(&unit);
                        if self.lifted(path, e.also.as_ref(), opened) {
                            return self.named_excepted((under, keys), num, false, scratch, report);
                        }
                        self.scrub_scalar(e, num, (path, under, keys), unit, scratch, report)
                    });
                    scratch.number = text;
                    read.ok_or(Malformed)?;
                    out
                }
            };
            let left = unit.take_held();
            if !left.is_empty() {
                held.push((index, e.pos, left));
            }
            if let Some(out) = out {
                whole.push(index);
                masked(index, e.pos, out);
            }
        }
        Ok(())
    }

    /// Whether a string holding JSON is read as text: an exception on the
    /// string keeps it whole, whatever it holds, and curl's `-u` takes text.
    fn reads_as_text<P>(&self, e: &Event<'_, P>, path: &[&str], opened: &[Opened<'_>]) -> bool {
        e.marked == Marked::UserInfo || self.excepted_at(path, e.also.as_ref(), renamed_of(opened))
    }

    /// [`Scrubber::scrub_number`] for a number or bool, where a Secret's
    /// member masks as a credential at `path`, or one the FIELD layer leaves
    /// stays a number.
    fn scrub_scalar<P>(
        &self,
        e: &Event<'_, P>,
        num: &[u8],
        (path, under, keys): (&[&str], &[&str], &[&str]),
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        if e.marked != Marked::Secret {
            return self.scrub_number(path, (under, keys), num, unit, scratch, report);
        }
        let (field, excepted) = self.credential_field(path, num, report);
        field.or_else(|| self.number_past_field(keys, num, excepted, unit, scratch, report))
    }

    /// [`Scrubber::scrub_field_as`] for a string value, where a marked one
    /// masks as a credential at `path`, curl's `user:password` its password alone.
    fn scrub_string<P>(
        &self,
        e: &Event<'_, P>,
        bytes: &[u8],
        (path, read, keys): (&[&str], &[&str], &[&str]),
        unit: UnitOf<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        match e.marked {
            Marked::Secret => {
                return self.scrub_credential(path, keys, bytes, unit, scratch, report);
            }
            Marked::UserInfo => {
                if let Some(out) = super::user_password(bytes, |password| {
                    self.scrub_credential(path, keys, password, unit, scratch, report)
                }) {
                    return Some(out);
                }
            }
            Marked::No => {}
        }
        self.scrub_field_as(path, (read, keys), bytes, unit, scratch, report)
    }

    /// The path the FIELD layer reads a value a sibling or a flag names under:
    /// `read`, with that name, unless only the record's `path` reads as a
    /// credential, as an empty name never does. A name adds credential meaning
    /// and never takes it away. `read` is `path` itself where nothing names it.
    #[inline]
    fn credential_read<'r>(
        &self,
        read: &'r [&'r str],
        path: &'r [&'r str],
        value: Option<&[u8]>,
        scratch: &mut ScrubScratch,
    ) -> &'r [&'r str] {
        if !std::ptr::eq(read, path)
            && !self.field_credential(read, value, scratch)
            && self.field_credential(path, value, scratch)
        {
            path
        } else {
            read
        }
    }

    /// Puts a credential list or object above the scope on the `opened` stack,
    /// as the walk does one in scope with an exception below it, so a value
    /// below it in scope is masked: names are read whatever the scope.
    #[cold]
    #[inline(never)]
    fn opened_above<'e, P: Copy>(
        &self,
        e: &'e Event<'_, P>,
        path: &[&'e str],
        opened: &mut Vec<(usize, bool, Option<Renamed<'e>>)>,
        scratch: &mut ScrubScratch,
    ) {
        let container = matches!(e.kind, ValueKind::List | ValueKind::Map);
        if !container || (e.key.is_none() && e.also.is_none()) {
            return;
        }
        let own = near(path);
        let by_name = read_under((own, 0), &[], e.also.as_ref());
        let read = by_name.as_deref().unwrap_or(own);
        let read = self.credential_read(read, own, None, scratch);
        // Above the scope, its name still renames the values below it.
        if !self.layers.runs(Layer::Field)
            || !(e.marked == Marked::Secret || self.credential_at(read, None, scratch))
        {
            self.name_below(e, path, opened);
            return;
        }
        let renamed = renamed_of(opened);
        let excepted = self.excepted_at(path, e.also.as_ref(), renamed);
        // Observed, a value below is read by the other layers as it would be in scope.
        if excepted || !self.observes(self.compiled().rules.len()) {
            let renamed = self.renamed_at(path, e.also.as_ref(), renamed);
            opened.push((e.depth, !excepted, renamed));
        }
    }

    /// Puts the paths the name of a list or object that isn't a credential
    /// gives it on the `opened` stack, for the exceptions below it to read.
    #[inline]
    fn name_below<'e, P: Copy>(
        &self,
        e: &'e Event<'_, P>,
        path: &[&'e str],
        opened: &mut Vec<(usize, bool, Option<Renamed<'e>>)>,
    ) {
        if !self.exceptions.is_empty() && e.also.is_some() {
            self.push_named(e, path, opened);
        }
    }

    /// Pushes the list or object of event `e` at `path` on the `opened` stack,
    /// masked as the entry above it is, with its [`Renamed`] paths.
    #[cold]
    #[inline(never)]
    fn push_named<'e, P: Copy>(
        &self,
        e: &'e Event<'_, P>,
        path: &[&'e str],
        opened: &mut Vec<Opened<'e>>,
    ) {
        let masked = opened.last().is_some_and(|&(_, masked, _)| masked);
        let renamed = self.renamed_at(path, e.also.as_ref(), renamed_of(opened));
        opened.push((e.depth, masked, renamed));
    }

    /// The [`Renamed`] of a list or object at `path`: the renames of the one
    /// above it, `above`, then its own sibling's or flag's name, `also`, where
    /// an exception runs that deep. `None` when no name applies.
    fn renamed_at<'p>(
        &self,
        path: &[&'p str],
        also: Option<&'p Also<'_>>,
        above: Option<&Renamed<'p>>,
    ) -> Option<Renamed<'p>> {
        let deepest = self.exceptions.iter().map(|x| x.segments.len() + 1).max();
        let mut renames: Renamed<'p> = above.cloned().unwrap_or_default();
        let also = also.filter(|_| deepest >= Some(path.len()));
        renames.extend(also.map(|also| (path.len(), Rename::of(also))));
        (!renames.is_empty()).then_some(renames)
    }

    /// Whether an exception keeps a value a sibling or a flag names, or one
    /// below an entry on the `opened` stack, by any path it reads under, so it
    /// is scrubbed as excepted.
    #[inline]
    fn lifted(
        &self,
        path: &[&str],
        also: Option<&Also<'_>>,
        opened: &[(usize, bool, Option<Renamed<'_>>)],
    ) -> bool {
        (also.is_some() || !opened.is_empty()) && self.excepted_at(path, also, renamed_of(opened))
    }

    /// Whether an exception covers the value at `path` by any path it reads
    /// under, as [`Scrubber::on_any_path`] lists them.
    #[inline]
    fn excepted_at(
        &self,
        path: &[&str],
        also: Option<&Also<'_>>,
        renamed: Option<&Renamed<'_>>,
    ) -> bool {
        !self.exceptions.is_empty() && self.on_any_path((path, also, renamed), Reach::Covers)
    }

    /// Whether an exception reaches the value at `path` as `reach` asks, by
    /// any path it reads under: its record path with any of the renames the
    /// lists and objects above it give, `renamed`, and its own, `also`.
    #[inline(never)]
    fn on_any_path(
        &self,
        (path, also, renamed): (&[&str], Option<&Also<'_>>, Option<&Renamed<'_>>),
        reach: Reach,
    ) -> bool {
        let own = also.map(|also| (path.len(), Rename::of(also)));
        let above = renamed.map_or(&[][..], Vec::as_slice);
        if above.is_empty() && own.is_none() {
            return match reach {
                Reach::Covers => self.excepts(path),
                Reach::Below => self.exceptions.iter().any(|x| x.lies_below(path)),
            };
        }
        self.exceptions.iter().any(|x| {
            let n = x.segments.len();
            let done = |at: usize| match reach {
                Reach::Covers => at == n + usize::from(x.below),
                Reach::Below => at < n || (x.below && at == n),
            };
            any_renaming(&x.segments, path, above.iter().copied().chain(own), done)
        })
    }

    /// A value an exception on its sibling's or flag's name covers: left as it
    /// is, with what the FIELD layer finds counted, and with `text` what the
    /// secret, text and PII layers find, under `keys`, as a string's are.
    #[cold]
    #[inline(never)]
    fn named_excepted(
        &self,
        (read, keys): (&[&str], &[&str]),
        value: &[u8],
        text: bool,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let field = self.field_layer(read, value, true, scratch, report);
        if text && !matches!(field, FieldLayer::Kept) {
            self.count_excepted(value, keys, scratch, report);
        }
        None
    }

    /// Whether an exception names a value strictly below the list or object
    /// at `path`, by any path it reads under.
    fn excepted_below(
        &self,
        path: &[&str],
        also: Option<&Also<'_>>,
        renamed: Option<&Renamed<'_>>,
    ) -> bool {
        !self.exceptions.is_empty() && self.on_any_path((path, also, renamed), Reach::Below)
    }

    /// Whether a credential list or object at `path` is walked into rather
    /// than masked whole: an exception lies below it, by any path, and the
    /// FIELD layer masks rather than observes.
    fn opens(&self, path: &[&str], also: Option<&Also<'_>>, renamed: Option<&Renamed<'_>>) -> bool {
        self.excepted_below(path, also, renamed) && !self.observes(self.compiled().rules.len())
    }

    /// A value below a credential list or object the walk went into, read as
    /// `kind`, one no exception covers unless it is a list or object: masked as a credential,
    /// or a list or object to walk into, as an exception covers it or lies
    /// below it.
    #[cold]
    #[inline(never)]
    fn below_opened<'a, 'e, P: Copy>(
        &self,
        (events, at, kind): (&'e [Event<'a, P>], usize, ValueKind),
        values: &impl Values<'a, P>,
        (path, renamed): (&[&'e str], Option<&Renamed<'e>>),
        (scratch, report): (&mut ScrubScratch, &mut Report),
    ) -> Result<Below<'e>, Malformed> {
        let e = &events[at];
        let mut text = std::mem::take(&mut scratch.number);
        text.clear();
        let value = match kind {
            ValueKind::List | ValueKind::Map => {
                let excepted = self.excepted_at(path, e.also.as_ref(), renamed);
                if excepted || self.excepted_below(path, e.also.as_ref(), renamed) {
                    scratch.number = text;
                    let renamed = self.renamed_at(path, e.also.as_ref(), renamed);
                    return Ok(Below::Walk(!excepted, renamed));
                }
                Some(Cow::Owned(canonical(events, at, values).into_bytes()))
            }
            ValueKind::Str => values.bytes(e.pos),
            ValueKind::Scalar | ValueKind::Null => values
                .scalar(e.pos, &mut text)
                .map(|()| Cow::Borrowed(text.as_bytes())),
        };
        let out = value.map(|value| {
            (!value.is_empty())
                .then(|| self.field_token(&value, false, report).replaced())
                .flatten()
        });
        scratch.number = text;
        out.map(Below::Scrubbed).ok_or(Malformed)
    }
}

/// Marks the item after each flag of `list` to be read under the flag's name.
/// A list holding a flag reads as a command line, so a second pass marks the
/// item after each bare credential word too.
fn mark_flags<'a, P: Copy>(
    events: &mut [Event<'a, P>],
    values: &impl Values<'a, P>,
    list: usize,
    (credentials, userinfo): (&CredentialMatcher, bool),
) {
    let end = events[list].next;
    if userinfo {
        mark_userinfo(events, values, list);
    }
    let mut command = false;
    for words in [false, true] {
        let mut j = list + 1;
        while j < end {
            let next = events[j].next;
            // The first pass reads the last item too, for a flag that ends the line.
            let open = if next < end {
                events[next].also.is_none()
            } else {
                !words
            };
            if open
                && let Some(flag) = string_of(&events[j], values)
                    .and_then(|flag| flag_name(flag, credentials, words))
            {
                command = true;
                if next < end
                    && let Flag::Names(name) = flag
                {
                    events[next].also = Some(Also::Under(name.into()));
                }
            }
            j = next;
        }
        if !command {
            return;
        }
    }
}

/// What a flag in a command-line list says of the item after it.
enum Flag<'a> {
    /// It names the item, as `--password` does.
    Names(Cow<'a, str>),
    /// It holds its own value, as `--token=abc` does, so the list is a
    /// command line and the item is named by nothing.
    Holds,
}

/// How many items a list's wrappers, such as `env A=1` or `sudo -u bob`,
/// may stand before curl.
const CURL_WITHIN: usize = 8;

/// Marks the item after each of [`super::USER_FLAGS`], and each item that
/// [`super::holds_userinfo`], after curl in a list.
fn mark_userinfo<'a, P: Copy>(
    events: &mut [Event<'a, P>],
    values: &impl Values<'a, P>,
    list: usize,
) {
    let end = events[list].next;
    let is_curl = |program: &[u8]| {
        let name = program
            .rsplit(|&b| b == b'/' || b == b'\\')
            .next()
            .unwrap_or(&[]);
        name.eq_ignore_ascii_case(b"curl") || name.eq_ignore_ascii_case(b"curl.exe")
    };
    let (mut j, mut n) = (list + 1, 0);
    while j < end && !string_of(&events[j], values).is_some_and(|program| is_curl(&program)) {
        n += 1;
        if n == CURL_WITHIN {
            return;
        }
        j = events[j].next;
    }
    if j < end {
        mark_after_curl(events, values, j, end);
    }
}

/// [`mark_userinfo`] for the items from `j`, curl's, to `end`.
#[cold]
#[inline(never)]
fn mark_after_curl<'a, P: Copy>(
    events: &mut [Event<'a, P>],
    values: &impl Values<'a, P>,
    mut j: usize,
    end: usize,
) {
    while j < end {
        let next = events[j].next;
        let Some(flag) = string_of(&events[j], values) else {
            j = next;
            continue;
        };
        if super::holds_userinfo(&flag) {
            events[j].marked = Marked::UserInfo;
        } else if next < end
            && events[next].is_string()
            && super::USER_FLAGS.iter().any(|f| f.as_bytes() == &*flag)
        {
            events[next].marked = Marked::UserInfo;
        }
        j = next;
    }
}

/// The name an item such as `--password`, `-Passw`, `/password=` or, with
/// `words`, a bare `password` gives the next item, as [`super::flag_name`]
/// reads it for [`Scrubber::scrub_argument_with`].
fn flag_name<'a>(
    flag: Cow<'a, [u8]>,
    credentials: &CredentialMatcher,
    words: bool,
) -> Option<Flag<'a>> {
    // A dash past ASCII is 3 bytes, led by 0xE2.
    let word = words || flag.last().is_some_and(|&b| b == b'=' || b == b':');
    let opens =
        |b: u8| matches!(b, b'-' | b'/' | 0xE2) || (word && (b.is_ascii_alphabetic() || b >= 0x80));
    if !flag.first().is_some_and(|&b| opens(b)) {
        return None;
    }
    let holds = |s: &str| super::holds_value(credentials, s).then_some(Flag::Holds);
    match utf8(flag)? {
        Cow::Borrowed(s) => super::flag_name(credentials, s, words)
            .map(|found| Flag::Names(found.name))
            .or_else(|| holds(s)),
        Cow::Owned(s) => super::flag_name(credentials, &s, words)
            .map(|found| Flag::Names(Cow::Owned(found.name.into_owned())))
            .or_else(|| holds(&s)),
    }
}

/// A word a value or a container gives the PII checks of itself and of
/// every value below it, never its credential name: a kind's word for a
/// check it anchors, or the name a sibling or a flag gives a list or object.
/// Beside it, the depth of the event that gives it and the place in the path
/// it goes before.
pub(super) type InForce<'p> = (usize, usize, &'p str);

/// A credential list or object opened for an exception below it: its depth,
/// whether it masks, and its renamed path.
pub(super) type Opened<'p> = (usize, bool, Option<Renamed<'p>>);

/// The buffers a record walk works in, leased from the scratch and empty to
/// start: the path's length after the event at each depth, the key path, the
/// context of the event and each container above it, and each credential list
/// or object opened for an exception below it, by depth, `true`, and each
/// excepted one, `false`, with its renamed path. Every value below the last
/// `true` is masked unless an exception covers it.
type Buffers<'b, 'e> = (
    &'b mut Vec<usize>,
    &'b mut Vec<&'e str>,
    &'b mut Vec<InForce<'e>>,
    &'b mut Vec<Opened<'e>>,
);

/// The renames a list or object and each above it give, by the length of
/// the record path each applies at, in rising order. A value below reads
/// under its record path with any of them applied.
pub(super) type Renamed<'p> = Vec<(usize, Rename<'p>)>;

/// What a sibling's or flag's name does to the path it applies at.
#[derive(Debug, Clone, Copy)]
pub(super) enum Rename<'p> {
    /// Replaces its last key, as [`Also::Named`] reads.
    Named(&'p str),
    /// Follows its last key, as [`Also::Under`] reads.
    Under(&'p str),
}

impl<'p> Rename<'p> {
    fn of(also: &'p Also<'_>) -> Self {
        match also {
            Also::Named(name) => Self::Named(name.as_ref()),
            Also::Under(name) => Self::Under(name.as_ref()),
        }
    }
}

/// How an exception has to reach a path.
#[derive(Clone, Copy)]
enum Reach {
    /// It covers the value at the path.
    Covers,
    /// It names a value strictly below the path.
    Below,
}

/// Whether `done` holds for how far along `segments` some reading of `path`
/// runs, with any of `renames` applied in order. A reading that leaves
/// `segments` runs to their length plus one.
///
/// Each step keeps every pair of offsets before and after the last key read,
/// at most `(n + 2)^2` of them, so the cost grows with the number of renames
/// rather than doubling with each. A key that misses keeps its pair, with no
/// offset after, until a [`Rename::Named`] at that length has had the chance
/// to replace it.
fn any_renaming<'p>(
    segments: &[String],
    path: &[&str],
    renames: impl Iterator<Item = (usize, Rename<'p>)>,
    done: impl Fn(usize) -> bool,
) -> bool {
    let n = segments.len();
    let step = |at: usize, key: &str| {
        segments
            .get(at)
            .map_or(Some(n + 1), |segment| (segment == key).then_some(at + 1))
    };
    let push = |states: &mut Vec<(usize, Option<usize>)>, state| {
        if !states.contains(&state) {
            states.push(state);
        }
    };
    let mut renames = renames.peekable();
    let mut states: Vec<(usize, Option<usize>)> = vec![(0, Some(0))];
    for len in 0..=path.len() {
        if let Some(key) = len.checked_sub(1).map(|at| path[at]) {
            let mut next = Vec::with_capacity(states.len());
            for &(_, after) in &states {
                if let Some(after) = after {
                    push(&mut next, (after, step(after, key)));
                }
            }
            states = next;
        }
        while let Some((_, rename)) = renames.next_if(|&(at, _)| at == len) {
            for i in 0..states.len() {
                let (before, after) = states[i];
                let read = match rename {
                    Rename::Named(name) if len > 0 => Some((before, step(before, name))),
                    Rename::Named(_) => None,
                    Rename::Under(name) => after.map(|after| (after, step(after, name))),
                };
                if let Some(read @ (_, Some(_))) = read {
                    push(&mut states, read);
                }
            }
        }
        states.retain(|&(_, after)| after.is_some());
        // No key or rename further on moves a reading that left `segments`.
        if states.iter().all(|&(before, _)| before > n) {
            break;
        }
    }
    states.iter().any(|&(_, after)| after.is_some_and(&done))
}

/// The [`Renamed`] path of the last entry on the opened stack.
fn renamed_of<'r, 'p>(opened: &'r [(usize, bool, Option<Renamed<'p>>)]) -> Option<&'r Renamed<'p>> {
    opened.last().and_then(|(.., renamed)| renamed.as_ref())
}

/// Pops the last entry of the `opened` stack, its paths freed out of line.
#[cold]
#[inline(never)]
fn close(opened: &mut Vec<(usize, bool, Option<Renamed<'_>>)>) {
    opened.pop();
}

/// What becomes of a value below a credential list or object the walk went into.
enum Below<'p> {
    /// A list or object to walk into, with its entry on the opened stack:
    /// `false` when an exception covers it, so the values below it are
    /// scrubbed as any other.
    Walk(bool, Option<Renamed<'p>>),
    /// The value's token, `None` when it is empty or the token already.
    Scrubbed(Option<Vec<u8>>),
}

/// The path a value's credential name is read under, its sibling's name
/// applied and no context word, then the path its PII checks read, with the
/// context words too. Either is `None` when it is the one before it, `path`
/// first, the record's keys from `far` on.
fn read_and_keys<'p>(
    (path, far): (&[&'p str], usize),
    context: &[InForce<'p>],
    also: Option<&'p Also<'_>>,
) -> (Option<Vec<&'p str>>, Option<Vec<&'p str>>) {
    let context = &context[context.partition_point(|&(_, at, _)| at < far)..];
    let read = read_under((path, far), &[], also);
    let keys = (!context.is_empty())
        .then(|| read_under((path, far), context, also))
        .flatten();
    (read, keys)
}

/// The path a value is read under: `path`, the record's keys from `far` on,
/// with each word of `context` at its place, then its own key replaced by a
/// pair's name, or a list's name set below it. `None` when it is `path`.
fn read_under<'p>(
    (path, far): (&[&'p str], usize),
    context: &[InForce<'p>],
    also: Option<&'p Also<'_>>,
) -> Option<Vec<&'p str>> {
    if context.is_empty() && also.is_none() {
        return None;
    }
    let mut out: Vec<&'p str> = Vec::with_capacity(path.len() + context.len() + 1);
    let mut sets = context.iter().peekable();
    for (i, key) in path.iter().enumerate() {
        while let Some(&(_, _, word)) = sets.next_if(|&&(_, at, _)| at == far + i) {
            out.push(word);
        }
        out.push(*key);
    }
    out.extend(sets.map(|&(_, _, word)| word));
    match also {
        Some(Also::Named(name)) => {
            out.pop()?;
            out.push(name.as_ref());
        }
        Some(Also::Under(name)) => out.push(name.as_ref()),
        None => {}
    }
    Some(out)
}

/// Marks each value a sibling or a flag names. With `flags`, the item after
/// each flag in a list, as `--password`, `--card` or, in a list holding a
/// flag, a bare `password`, is read under the flag's name, so the FIELD
/// layer and the PII checks read it as they would a key of that name. Its
/// `bool` says the FIELD layer runs, the only layer curl's `user:password`
/// is marked for. In an object of one name and one value, as
/// `{"name": "password", "value": ...}`, the value is read under the name,
/// and so is the second item of a list item `[name, value]` that no flag
/// named. With more than one name or value, every value is read under the
/// first name `credential` accepts, and under none when it accepts none. With
/// no name, the first kind member names every value where `credential`
/// accepts it, as in `{"type": "password", "value": ...}`. A
/// label member, as CEF's `cs1Label`, names the sibling its key starts with.
/// Each keeps its own key and path for scope and exceptions.
/// Beside members naming the object's kind with PII anchor words, as
/// `"type": "card"` does, every other member's PII checks read all of those
/// words, whatever the members' order. Each event is visited once as its
/// parent's member.
/// A source that gives a root object no event, its members keyed at depth 0,
/// has them marked as that object's.
fn mark_objects<'a, P: Copy>(
    events: &mut [Event<'a, P>],
    values: &impl Values<'a, P>,
    gate: &Gate,
    flags: Option<(&CredentialMatcher, bool)>,
    credential: &mut impl FnMut(&str) -> bool,
) {
    if events
        .first()
        .is_some_and(|e| e.depth == 0 && e.key.is_some())
    {
        mark_members(events, values, (0, events.len()), None, gate, credential);
    }
    for i in 0..events.len() {
        let end = events[i].next;
        if let Some(flags) = flags
            && events[i].kind == ValueKind::List
        {
            mark_flags(events, values, i, flags);
        }
        if events[i].kind == ValueKind::List && (events[i].key.is_none() || events[i].opened) {
            let (first, second) = (i + 1, events.get(i + 1).map_or(end, |e| e.next));
            if first < end
                && second < end
                && events[second].next == end
                && events[second].key.is_none()
                && events[second].also.is_none()
                && let Some(name) = string_of(&events[first], values).and_then(utf8)
            {
                events[second].also = Some(Also::Under(name.into()));
            }
        }
        // A string's own members, past those of JSON it holds, are an XML element's attributes.
        let mut own = [end, i + 1][usize::from(events[i].is_string())];
        while own < end && events[own].inside != events[i].inside {
            own = events[own].next;
        }
        if events[i].kind == ValueKind::Map {
            mark_members(events, values, (i + 1, own), None, gate, credential);
        }
        if own < end {
            mark_members(events, values, (own, end), Some(i), gate, credential);
        }
    }
}

/// [`mark_objects`] for one object, its members the events from `first` to
/// `end` at the depth of `first`, or the attributes of an XML element whose
/// text is the event `own`. Text beside an `@name` that names it, as
/// `<property name="password">` does, is read under that name.
fn mark_members<'a, P: Copy>(
    events: &mut [Event<'a, P>],
    values: &impl Values<'a, P>,
    (first, end): (usize, usize),
    own: Option<usize>,
    gate: &Gate,
    credential: &mut impl FnMut(&str) -> bool,
) {
    let role = |e: &Event<'a, P>| e.key.as_deref().map_or(Role::Other, role_of);
    let text = |e: &Event<'a, P>| string_of(e, values).and_then(utf8);
    // The anchor set a kind member gives, `0` for any other member.
    let anchor_of = |e: &Event<'a, P>| {
        (role(e) == Role::Kind)
            .then(|| text(e))
            .flatten()
            .map_or(0, |text| gate.kind_anchors(&text))
    };
    let (mut name, mut value, mut anchors) = (None, None, 0);
    let (mut names, mut held, mut labels, mut text_at) = (0, 0, false, own);
    // The first kind member, read as a credential's name only where no name member is.
    let mut kind = None;
    // The member keyed `kind`, which a Kubernetes object names its kind with.
    let mut object_kind = None;
    // The pair the role words alone make, as `name` and `value` do.
    let (mut bare_names, mut bare_held, mut bare_name, mut bare_value) = (0, 0, None, None);
    let bare = |e: &Event<'a, P>| e.key.as_deref().is_some_and(super::is_role_word);
    let mut j = first;
    while j < end {
        let e = &events[j];
        match role(e) {
            Role::Name => {
                names += 1;
                name = text(e);
                if bare(e) {
                    bare_names += 1;
                    bare_name.clone_from(&name);
                }
            }
            Role::Value => {
                held += 1;
                value = Some(j);
                if bare(e) {
                    bare_held += 1;
                    bare_value = Some(j);
                }
            }
            Role::Kind => {
                anchors |= anchor_of(e);
                kind = kind.or(Some(j));
                if e.key.as_deref() == Some("kind") {
                    object_kind = Some(j);
                }
            }
            Role::Label => labels = true,
            Role::Text => text_at = text_at.or(Some(j)),
            Role::Other => {}
        }
        j = events[j].next;
    }
    if let Some(at) = text_at.filter(|_| names > 0) {
        let secret = first_name(events, values, (first, end), "@", credential);
        let or_any = events[at].also.is_none() && secret.is_none();
        let any = or_any.then(|| first_name(events, values, (first, end), "@", &mut |_| true));
        if let Some(name) = secret.or_else(|| any.flatten()) {
            let also = [Also::Named, Also::Under][usize::from(own.is_some())];
            events[at].also = Some(also(name));
        }
    }
    if labels {
        mark_labelled(events, values, (first, end));
    }
    if let Some(k) = object_kind
        && string_of(&events[k], values).as_deref() == Some(&b"Secret"[..])
    {
        mark_secret(events, (first, end));
    }
    if (names, held) == (1, 1) {
        // A label's name stays unless the pair's name is a credential.
        if let (Some(name), Some(value)) = (name, value)
            && (events[value].also.is_none() || credential(&name))
        {
            events[value].also = Some(Also::Named(name.into()));
        }
    } else if names > 0 && held > 0 {
        // More than one name or value: a name that is a credential's names them all.
        let credential_name = first_name(events, values, (first, end), "", credential);
        let mut j = first;
        while let Some(name) = credential_name.as_ref()
            && j < end
        {
            if role(&events[j]) == Role::Value {
                events[j].also = Some(Also::Named(name.clone()));
            }
            j = events[j].next;
        }
        // With no credential name, a lone `name` still names a lone `value`,
        // so `{"name": "card", "displayName": ..., "value": ...}` keeps `card`.
        if credential_name.is_none()
            && let (1, 1, Some(name), Some(value)) = (bare_names, bare_held, bare_name, bare_value)
            && events[value].also.is_none()
        {
            events[value].also = Some(Also::Named(name.into()));
        }
    } else if names == 0
        && held > 0
        && let Some(kind) = kind
            .and_then(|k| text(&events[k]))
            .filter(|kind| credential(kind))
            .map(GivenName::from)
    {
        let mut j = first;
        while j < end {
            if role(&events[j]) == Role::Value && events[j].also.is_none() {
                events[j].also = Some(Also::Named(kind.clone()));
            }
            j = events[j].next;
        }
    }
    if anchors != 0 {
        let mut j = first;
        while j < end {
            if events[j].key.is_some() && anchor_of(&events[j]) == 0 {
                events[j].anchors |= anchors;
            }
            j = events[j].next;
        }
    }
}

/// The text of the first name member, its key opening with `prefix`, that
/// `accept` takes.
fn first_name<'a, P: Copy>(
    events: &[Event<'a, P>],
    values: &impl Values<'a, P>,
    (mut j, end): (usize, usize),
    prefix: &str,
    accept: &mut impl FnMut(&str) -> bool,
) -> Option<GivenName<'a>> {
    while j < end {
        let e = &events[j];
        let named = |key: &str| key.starts_with(prefix) && role_of(key) == Role::Name;
        if e.key.as_deref().is_some_and(named)
            && let Some(name) = string_of(e, values).and_then(utf8)
            && !name.is_empty()
            && accept(&name)
        {
            return Some(name.into());
        }
        j = e.next;
    }
    None
}

/// Marks every member of a Kubernetes Secret's `data` and `stringData`.
#[cold]
#[inline(never)]
fn mark_secret<P: Copy>(events: &mut [Event<'_, P>], (first, end): (usize, usize)) {
    let mut j = first;
    while j < end {
        if events[j].kind == ValueKind::Map
            && matches!(events[j].key.as_deref(), Some("data" | "stringData"))
        {
            let mut m = j + 1;
            while m < events[j].next {
                events[m].marked = Marked::Secret;
                m = events[m].next;
            }
        }
        j = events[j].next;
    }
}

/// Reads each member a label member names under the label's text, as CEF's
/// `cs1Label=Password` names `cs1`. The named member is the one keyed as the
/// label's key less its last word and any separator before it.
#[cold]
#[inline(never)]
fn mark_labelled<'a, P: Copy>(
    events: &mut [Event<'a, P>],
    values: &impl Values<'a, P>,
    (first, end): (usize, usize),
) {
    // Each label's text under the name it gives, sorted to search, so many labels don't each read
    // every member.
    let mut labels: Vec<(&str, GivenName<'a>)> = Vec::new();
    let mut j = first;
    while j < end {
        let e = &events[j];
        if let Some(name) = e
            .key
            .as_deref()
            .filter(|key| role_of(key) == Role::Label)
            .map(|key| key[..key.len() - "label".len()].trim_end_matches(['_', '-', '.']))
            .filter(|name| !name.is_empty())
            && let Some(label) = string_of(e, values).and_then(utf8)
        {
            labels.push((name, label.into()));
        }
        j = e.next;
    }
    // A stable sort, so the first label of a name is the one a search finds.
    labels.sort_by(|(a, _), (b, _)| cmp_ignore_case(a, b));
    let mut marks: Vec<(usize, GivenName<'a>)> = Vec::new();
    let mut j = first;
    while j < end {
        let e = &events[j];
        if let (Some(key), None) = (e.key.as_deref(), &e.also) {
            let at = labels.partition_point(|(name, _)| cmp_ignore_case(name, key).is_lt());
            if let Some((name, label)) = labels.get(at)
                && name.eq_ignore_ascii_case(key)
            {
                marks.push((j, label.clone()));
            }
        }
        j = e.next;
    }
    for (j, label) in marks {
        events[j].also = Some(Also::Named(label));
    }
}

/// Orders names by length, then by their bytes with ASCII case ignored.
fn cmp_ignore_case(a: &str, b: &str) -> Ordering {
    let fold = |b: u8| b.to_ascii_lowercase();
    (a.len().cmp(&b.len())).then_with(|| a.bytes().map(fold).cmp(b.bytes().map(fold)))
}

/// Writes each name and value of `events` to `out`, a line each: the unit a
/// [`super::LogFp`] exemption in the record reads.
pub(super) fn unit_text<'a, P: Copy>(
    events: &[Event<'a, P>],
    values: &impl Values<'a, P>,
    out: &mut String,
) {
    let mut number = String::new();
    for e in events {
        if let Some(key) = e.key.as_deref() {
            out.push_str(key);
            out.push('\n');
        }
        // The members of an opened string follow, each on its own line.
        if !e.opened
            && let Some(bytes) = string_of(e, values)
        {
            out.push_str(&String::from_utf8_lossy(&bytes));
            out.push('\n');
        }
        number.clear();
        if e.kind == ValueKind::Scalar && values.scalar(e.pos, &mut number).is_some() {
            out.push_str(&number);
            out.push('\n');
        }
    }
}

/// The bytes of `e`'s string or scalar as the walk scrubbed them, `None` for
/// any other value or one that doesn't read.
fn value_bytes<'a, P: Copy>(e: &Event<'a, P>, values: &impl Values<'a, P>) -> Option<Vec<u8>> {
    if e.kind == ValueKind::Scalar {
        let mut number = String::new();
        values.scalar(e.pos, &mut number)?;
        return Some(number.into_bytes());
    }
    string_of(e, values).map(Cow::into_owned)
}

/// Sets each event's `next`: the first event that isn't one of its members.
fn link<P>(events: &mut [Event<'_, P>], open: &mut Vec<usize>) {
    open.clear();
    for i in 0..events.len() {
        while let Some(&j) = open.last() {
            if events[j].depth < events[i].depth {
                break;
            }
            events[j].next = i;
            open.pop();
        }
        open.push(i);
    }
    for &j in &*open {
        events[j].next = events.len();
    }
}

/// The index of each event the edits leave, in `left`: a list or object
/// `replaced` whole, by event in order, stays, its key with it, and its
/// members go.
pub(super) fn surviving<P>(
    events: &[Event<'_, P>],
    replaced: impl Iterator<Item = usize>,
    mut left: Vec<usize>,
) -> Vec<usize> {
    let mut whole = replaced
        .filter(|&j| matches!(events[j].kind, ValueKind::List | ValueKind::Map))
        .peekable();
    left.clear();
    left.reserve(events.len());
    let mut i = 0;
    while let Some(e) = events.get(i) {
        left.push(i);
        while whole.next_if(|&j| j < i).is_some() {}
        i = whole.next_if_eq(&i).map_or(i + 1, |_| e.next);
    }
    left
}

/// Whether a key `renamed` gives, by event in order, reads as another key of
/// its object reads once renamed too, where the two read apart before. Keys
/// alike before, as a duplicate key is, stay alike, and so may those of JSON
/// a string holds. One pass over `events`.
fn collide<P>(events: &[Event<'_, P>], renamed: &[(usize, P, Vec<u8>)]) -> bool {
    // The list or object each event sits in, `usize::MAX` for the root.
    let mut parent = vec![usize::MAX; events.len()];
    let mut open: Vec<usize> = Vec::new();
    for (i, e) in events.iter().enumerate() {
        while open.last().is_some_and(|&p| events[p].next <= i) {
            open.pop();
        }
        parent[i] = open.last().copied().unwrap_or(usize::MAX);
        if matches!(e.kind, ValueKind::List | ValueKind::Map) {
            open.push(i);
        }
    }
    let own = renamed.iter().filter(|(i, ..)| events[*i].inside.is_none());
    let touched: HashSet<usize> = own.map(|(i, ..)| parent[*i]).collect();
    let mut new = renamed
        .iter()
        .map(|(i, _, n)| (*i, n.as_slice()))
        .peekable();
    // Each key as it will read, under its parent, to the key it was.
    let mut was: HashMap<(usize, &[u8]), &str> = HashMap::new();
    for (i, e) in events.iter().enumerate() {
        let renamed_to = new.next_if(|&(k, _)| k == i).map(|(_, n)| n);
        let Some(key) = e.key.as_deref() else {
            continue;
        };
        if !touched.contains(&parent[i]) {
            continue;
        }
        let reads = renamed_to.unwrap_or(key.as_bytes());
        if *was.entry((parent[i], reads)).or_insert(key) != key {
            return true;
        }
    }
    false
}

/// The bytes of `e` when it is a string, one holding JSON too.
fn string_of<'a, P: Copy>(e: &Event<'a, P>, values: &impl Values<'a, P>) -> Option<Cow<'a, [u8]>> {
    let string = e.is_string().then_some(e.pos)?;
    values.bytes(string)
}

/// Bytes as text, `None` when they aren't UTF-8.
pub(super) fn utf8(bytes: Cow<'_, [u8]>) -> Option<Cow<'_, str>> {
    match bytes {
        Cow::Borrowed(b) => std::str::from_utf8(b).ok().map(Cow::Borrowed),
        Cow::Owned(b) => String::from_utf8(b).ok().map(Cow::Owned),
    }
}

/// The rules' reads over any record that walks, and a raw JSON string's text.
pub(super) struct RecordValues<'a, R: Walk<'a>>(
    pub(super) R,
    pub(super) fn(R::At) -> Option<&'a str>,
);

impl<'a, R: Walk<'a>> Values<'a, R::At> for RecordValues<'a, R> {
    fn bytes(&self, at: R::At) -> Option<Cow<'a, [u8]>> {
        self.0.bytes(at).ok()
    }

    fn opens_json(&self, at: R::At) -> bool {
        self.0.may_open_json(at) && self.0.bytes(at).is_ok_and(|b| opens_json(&b))
    }

    fn written(&self, at: R::At) -> Option<&str> {
        self.1(at)
    }

    fn scalar(&self, at: R::At, out: &mut String) -> Option<()> {
        out.push_str(&number_form(&self.0.text(at).ok()?));
        Some(())
    }
}

/// Reads at places tagged with their event's index.
pub(super) struct Indexed<V>(pub(super) V);

impl<'a, P: Copy, V: Values<'a, P>> Values<'a, (usize, P)> for Indexed<V> {
    fn bytes(&self, (_, at): (usize, P)) -> Option<Cow<'a, [u8]>> {
        self.0.bytes(at)
    }

    fn scalar(&self, (_, at): (usize, P), out: &mut String) -> Option<()> {
        self.0.scalar(at, out)
    }

    fn held(&self, (_, at): (usize, P)) -> Option<Cow<'a, [u8]>> {
        self.0.held(at)
    }

    fn opens_json(&self, (_, at): (usize, P)) -> bool {
        self.0.opens_json(at)
    }

    fn written(&self, (_, at): (usize, P)) -> Option<&str> {
        self.0.written(at)
    }
}

impl Scrubber {
    /// Whether the character data in `events`, each value as its edit in
    /// `edits` left it, masks the same read joined in document order as read
    /// value by value. A value below a list or object that was replaced is
    /// read as that replacement. `data` says which values are character data,
    /// and `between` appends what a reader joins between two of them, such as
    /// white space between elements. A value the scrub leaves alone, out of
    /// its scope or excepted, ends a run of joined values, as joining across
    /// it would mask what it keeps. A key is no character data.
    pub(super) fn joined_alike<'a, P: Copy>(
        &self,
        events: &[Event<'a, (usize, P)>],
        edits: &[(usize, P, Vec<u8>, Part)],
        data: impl Fn((usize, P)) -> bool,
        between: impl Fn((usize, P), (usize, P), &mut Vec<u8>),
        values: &impl Values<'a, (usize, P)>,
        scratch: &mut ScrubScratch,
    ) -> bool {
        let mut edited: Vec<Option<&[u8]>> = vec![None; events.len()];
        for (i, _, out, part) in edits {
            if *part == Part::Value
                && let Some(slot) = edited.get_mut(*i)
            {
                *slot = Some(out);
            }
        }
        let mut joined = Vec::new();
        let mut ends = Vec::new();
        let mut skip: Option<usize> = None;
        let mut last = None;
        let (mut lens, mut path): (Vec<usize>, Vec<&str>) = (Vec::new(), Vec::new());
        for (e, edit) in events.iter().zip(&edited) {
            if let Some(depth) = skip {
                if e.depth > depth {
                    continue;
                }
                skip = None;
            }
            lens.truncate(e.depth);
            path.truncate(lens.last().copied().unwrap_or(0));
            if let Some(k) = e.key.as_deref() {
                path.push(k);
            }
            lens.push(path.len());
            let text = match (e.kind, edit) {
                (ValueKind::List | ValueKind::Map, Some(out)) => {
                    skip = Some(e.depth);
                    Some(Cow::Borrowed(*out))
                }
                (ValueKind::Str, Some(out)) => Some(Cow::Borrowed(*out)),
                (ValueKind::Str, None) => values.bytes(e.pos),
                _ => None,
            };
            let Some(text) = text.filter(|_| data(e.pos)) else {
                continue;
            };
            let scrubbed = matches!(self.scope_of(&path), Scope::In)
                && !self.excepted_at(&path, e.also.as_ref(), None);
            if !scrubbed {
                if !self.masks_alike(&joined, &ends, scratch) {
                    return false;
                }
                joined.clear();
                ends.clear();
                last = None;
                continue;
            }
            if let Some(before) = last {
                let gap = joined.len();
                between(before, e.pos, &mut joined);
                if joined.len() > gap {
                    ends.push(joined.len());
                }
            }
            joined.extend_from_slice(&text);
            ends.push(joined.len());
            last = Some(e.pos);
        }
        self.masks_alike(&joined, &ends, scratch)
    }

    /// Whether `joined`, values ending at each of `ends`, masks the same as a
    /// whole as each value does alone, with no [`super::LogFp`] member exempt
    /// in either, as what one is turns on its neighbours.
    fn masks_alike(&self, joined: &[u8], ends: &[usize], scratch: &mut ScrubScratch) -> bool {
        if ends.len() < 2 {
            return true;
        }
        let mut report = self.report();
        let Some(whole) = self.scrub_text_in(joined, UnitOf::Sensitive, scratch, &mut report)
        else {
            return true;
        };
        let mut parts = Vec::with_capacity(whole.len());
        let mut start = 0;
        for &end in ends {
            let piece = &joined[start..end];
            match self.scrub_text_in(piece, UnitOf::Sensitive, scratch, &mut report) {
                Some(masked) => parts.extend_from_slice(&masked),
                None => parts.extend_from_slice(piece),
            }
            start = end;
        }
        whole == parts
    }
}

/// What the rules read a record value of `kind` as.
pub(super) const fn value_kind(kind: crate::sub::scrub::record::Kind) -> ValueKind {
    use crate::sub::scrub::record::Kind;
    match kind {
        Kind::Str => ValueKind::Str,
        Kind::Null => ValueKind::Null,
        Kind::List => ValueKind::List,
        Kind::Map => ValueKind::Map,
        // Number, Bool, and a kind the record crate adds later.
        _ => ValueKind::Scalar,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Texts by their place, `None` for one that can't be read.
    struct Texts(Vec<Option<Cow<'static, [u8]>>>);

    impl Values<'static, usize> for Texts {
        fn bytes(&self, at: usize) -> Option<Cow<'static, [u8]>> {
            self.0[at].clone()
        }

        fn scalar(&self, _: usize, _: &mut String) -> Option<()> {
            None
        }
    }

    /// [`mark_labelled`] with every member read for each label.
    fn mark_each_label<'a, P: Copy>(
        events: &mut [Event<'a, P>],
        values: &impl Values<'a, P>,
        (first, end): (usize, usize),
    ) {
        let mut j = first;
        while j < end {
            let e = &events[j];
            let named = e
                .key
                .as_deref()
                .filter(|key| e.kind == ValueKind::Str && role_of(key) == Role::Label)
                .map(|key| key[..key.len() - "label".len()].trim_end_matches(['_', '-', '.']))
                .filter(|named| !named.is_empty())
                .and_then(|named| Some((named.to_owned(), values.bytes(e.pos).and_then(utf8)?)));
            if let Some((named, label)) = named {
                let mut k = first;
                while k < end {
                    let sibling = &events[k];
                    let alike = |key: &str| key.eq_ignore_ascii_case(&named);
                    if sibling.also.is_none() && sibling.key.as_deref().is_some_and(alike) {
                        events[k].also = Some(Also::Named(label.clone().into()));
                    }
                    k = events[k].next;
                }
            }
            j = events[j].next;
        }
    }

    /// One member of an object: its key, its kind, its text, whether a name is set on it already
    /// and whether it holds a member of its own.
    type Member = (
        Option<&'static str>,
        ValueKind,
        Option<Cow<'static, [u8]>>,
        bool,
        bool,
    );

    fn member() -> impl Strategy<Value = Member> {
        let keys = proptest::sample::select(vec![
            None,
            Some(""),
            Some("name"),
            Some("cs1"),
            Some("CS1"),
            Some("cS1"),
            Some("cs2"),
            Some("cs1Label"),
            Some("CS1Label"),
            Some("cs1_label"),
            Some("cs1-.LABEL"),
            Some("cs2Label"),
            Some("cs1LabelLabel"),
            Some("cs1_label_label"),
            Some("Label"),
            Some("_-Label"),
            Some("\u{e9}"),
            Some("\u{c9}"),
            Some("\u{e9}Label"),
        ]);
        let kinds = proptest::sample::select(vec![
            ValueKind::Str,
            ValueKind::Str,
            ValueKind::Str,
            ValueKind::Scalar,
            ValueKind::Null,
        ]);
        let texts = proptest::sample::select(vec![
            Some(Cow::Borrowed(&b"Password"[..])),
            Some(Cow::Borrowed(b"Rule")),
            Some(Cow::Borrowed(b"")),
            Some(Cow::Owned(b"Decoded".to_vec())),
            Some(Cow::Borrowed(b"\xff")),
            None,
        ]);
        let rare = || proptest::bool::weighted(0.2);
        (keys, kinds, texts, rare(), rare())
    }

    /// The name each event reads under once `mark` has read the object of `members`, which a
    /// `cs1` outside it follows.
    fn marks(
        members: &[Member],
        mark: impl Fn(&mut [Event<'static, usize>], &Texts, (usize, usize)),
    ) -> Vec<Option<String>> {
        let mut events = vec![Event::new(0, None, ValueKind::Map, 0)];
        let mut texts = Texts(vec![None]);
        let mut push = |depth, key: Option<&'static str>, kind, text, marked: bool| {
            let mut e = Event::new(depth, key.map(Cow::Borrowed), kind, events.len());
            let before: Cow<'static, str> = Cow::Borrowed("set before");
            e.also = marked.then(|| Also::Under(before.into()));
            events.push(e);
            texts.0.push(text);
        };
        for (key, kind, text, marked, nested) in members {
            let kind = if *nested { ValueKind::Map } else { *kind };
            push(1, *key, kind, text.clone(), *marked);
            if *nested {
                push(2, Some("cs1"), ValueKind::Str, None, false);
            }
        }
        push(0, Some("cs1"), ValueKind::Str, None, false);
        link(&mut events, &mut Vec::new());
        let end = events[0].next;
        mark(&mut events, &texts, (1, end));
        let name = |e: &Event<'_, usize>| match e.also.as_ref()? {
            Also::Named(name) => Some(format!("named {}", &**name)),
            Also::Under(name) => Some(format!("under {}", &**name)),
        };
        events.iter().map(name).collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4_096))]

        /// Labels read in one pass mark what each label reading every member marks: the first
        /// label of a name wins, a name set before stays, and a label can name a label.
        #[test]
        fn labels_mark_what_each_would_alone(
            members in proptest::collection::vec(member(), 0..16)
        ) {
            let want = marks(&members, mark_each_label);
            let got = marks(&members, mark_labelled);
            prop_assert_eq!(got, want);
        }
    }

    /// Values masked once every other is read join the edits in one pass, however many edits
    /// follow them. A place is wide, so moving an edit costs more than writing one.
    #[test]
    fn values_masked_late_join_the_edits_in_linear_time() {
        type Wide = [usize; 64];
        const SSH: &[u8] = b"chacha20-poly1305@openssh.com";
        struct Same;
        impl Values<'static, Wide> for Same {
            fn bytes(&self, _: Wide) -> Option<Cow<'static, [u8]>> {
                Some(Cow::Borrowed(SSH))
            }

            fn scalar(&self, _: Wide, _: &mut String) -> Option<()> {
                None
            }
        }
        let s = Scrubber::bundled().unwrap();
        let row = s.compiled().meta.iter().position(|m| &*m.id == "email");
        let row = row.unwrap();
        let mut report = s.report();
        let spaces = |n: usize| " ".repeat(n);
        super::super::tests::linear_time(500, spaces, |text| {
            let n = text.len();
            let event = |_| Event::new(0, None, ValueKind::Str, [0; 64]);
            let events: Vec<Event<'static, Wide>> = (0..2 * n).map(event).collect();
            let edit = |i| (i, [0; 64], b"[EMAIL_REDACTED]".to_vec());
            let mut edits: Vec<(usize, Wide, Vec<u8>)> = (n..2 * n).map(edit).collect();
            let span = 0..SSH.len();
            let left = || Held {
                span: span.clone(),
                row,
            };
            let held = (0..n).map(|i| (i, [0; 64], vec![left()])).collect();
            s.settle_held((&events, &Same), &mut edits, &[], held, &mut report)
                .unwrap();
            assert!(edits.iter().map(|(i, ..)| *i).eq(0..2 * n));
        });
    }
}
