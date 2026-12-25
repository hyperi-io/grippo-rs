// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/held.rs
// Purpose:   JSON a record holds in its strings, opened for the walk and written back
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A string that is one whole JSON object or array is walked as that object
//! or array, in the string's place, so every rule of the record reads it.
//! [`HeldJson::write`] puts what the rules replaced back in the string.

use std::borrow::Cow;
use std::ops::Range;

use super::ScrubScratch;
use super::walk::{Event, Part, ValueKind, Values, utf8, value_kind};
use crate::sub::core::escape::{Spelling, push_escaped, push_quoted_lossy};
use crate::sub::core::lease::recycle;
use crate::sub::core::number::number_form;
use crate::sub::core::path::escaped;
use crate::sub::core::space::skip_space;
use crate::sub::scrub::record::{Json, Kind, Miss, Walk, WalkBufs, Walked};

/// How many strings JSON is read through, each held in the last. Any deeper
/// is text.
const STRINGS: usize = 2;

/// Where a value sits: in the record, or in JSON one of its strings holds.
#[derive(Debug, Clone, Copy)]
pub(super) enum At<P> {
    Own(P),
    /// From the second to the third byte of the held JSON the first indexes.
    In(usize, usize, usize),
}

/// The JSON strings hold, over the reads of the record itself.
pub(super) struct HeldJson<'v, 'a, P, V> {
    values: &'v V,
    /// Each held JSON text, where its string sits and the text of the
    /// record's own string around it, itself or one before it.
    texts: Vec<(Cow<'a, str>, At<P>, usize)>,
}

/// A place in a text and what to write there, a [`Part::Written`] as it is
/// and any other as a JSON string.
type Edit = (Range<usize>, Vec<u8>, Part);

impl<'v, 'a, P: Copy, V: Values<'a, P>> HeldJson<'v, 'a, P, V> {
    /// `events` with each string that is one JSON object or array replaced by
    /// the events of that object or array. `None` when no string is one.
    pub(super) fn open(
        values: &'v V,
        events: &[Event<'a, P>],
        scratch: &mut ScrubScratch,
    ) -> Option<(Self, Vec<Event<'a, At<P>>>)> {
        let texts = Vec::new();
        let mut held = Self { values, texts };
        let (mut out, mut json, mut copied) = (Vec::new(), Vec::new(), 0);
        let own = |e: &Event<'a, P>| e.clone().moved(At::Own);
        for (i, e) in events.iter().enumerate() {
            if may_open(values, e)
                && let Some(kind) = held.read(At::Own(e.pos), e.depth, STRINGS, scratch, &mut json)
            {
                out.extend(events[copied..=i].iter().map(own));
                if let Some(string) = out.last_mut() {
                    (string.opened, string.kind) = (true, kind);
                }
                out.append(&mut json);
                copied = i + 1;
            }
        }
        if copied == 0 {
            return None;
        }
        out.extend(events[copied..].iter().map(own));
        Some((held, out))
    }

    /// The list or object the string at `pos` and `depth` holds as JSON, its
    /// members put in `out`, with those of any JSON held in it as far as
    /// `strings` allows. `None`, and nothing in `out`, when it isn't JSON.
    fn read(
        &mut self,
        pos: At<P>,
        depth: usize,
        strings: usize,
        scratch: &mut ScrubScratch,
        out: &mut Vec<Event<'a, At<P>>>,
    ) -> Option<ValueKind> {
        let text = self.bytes(pos).and_then(utf8);
        let text = text.filter(|t| opens_json(t.as_bytes()))?;
        let mut json = recycle(std::mem::take(&mut scratch.held));
        let (bufs, open) = (&mut scratch.json, &mut scratch.stack);
        if json_events(text.as_bytes(), bufs, open, &mut json).is_err() {
            scratch.held = recycle(json);
            return None;
        }
        // A root list has an event of its own, which the string's stands for.
        let list = usize::from(json.first().is_some_and(|root| root.key().is_none()));
        let index = self.texts.len();
        let place = |piece: &str| {
            let span = text.as_bytes().subslice_range(piece.as_bytes());
            span.map_or(At::In(index, 0, 0), |s| At::In(index, s.start, s.end))
        };
        let (string, depth) = (depth, depth + 1 - list);
        let members = json.iter().skip(list).map(|m| {
            let key = m.key().map(|key| Cow::Owned(key.to_owned()));
            let mut member = Event::new(depth + m.depth, key, m.kind, place(m.pos));
            (member.key_at, member.inside) = (m.key_at.map(place), Some(string));
            member
        });
        let members: Vec<Event<'a, At<P>>> = members.collect();
        scratch.held = recycle(json);
        let own = match pos {
            At::Own(_) => index,
            At::In(outer, ..) => self.texts[outer].2,
        };
        self.texts.push((text, pos, own));
        for m in members {
            let (at, pos, depth) = (out.len(), m.pos, m.depth);
            let may = strings > 1 && may_open(self, &m);
            out.push(m);
            if may && let Some(kind) = self.read(pos, depth, strings - 1, scratch, out) {
                (out[at].opened, out[at].kind) = (true, kind);
            }
        }
        Some([ValueKind::Map, ValueKind::List][list])
    }

    /// Hands `masked` each of `edits`, in document order, those in a string
    /// as the one string with them made.
    pub(super) fn write(
        &self,
        edits: Vec<(At<P>, Vec<u8>, Part)>,
        mut masked: impl FnMut(P, Vec<u8>, Part),
    ) {
        // How far each string and the text it writes are read.
        let mut read = vec![(1, 0); self.texts.len()];
        let mut within: Vec<Edit> = Vec::new();
        let mut edits = edits.into_iter().peekable();
        while let Some((at, out, part)) = edits.next() {
            let (mut text, mut span) = match at {
                At::Own(at) => {
                    masked(at, out, part);
                    continue;
                }
                At::In(text, start, end) => (text, start..end),
            };
            let mut out = quoted(&out).into_bytes();
            // Out through each string, the edit moved to where that string writes it.
            let own = loop {
                let at = self.texts[text].1;
                if let Some(raw) = self.written(at) {
                    span = place_in(raw, &mut read[text], span.start)
                        ..place_in(raw, &mut read[text], span.end);
                    let inner = std::mem::take(&mut out);
                    push_escaped(&mut out, &inner, Spelling::Named);
                }
                match at {
                    At::Own(at) => break at,
                    At::In(outer, start, _) => {
                        (text, span) = (outer, start + span.start..start + span.end);
                    }
                }
            };
            within.push((span, out, Part::Written));
            let more =
                |(at, ..): &(At<P>, _, _)| matches!(at, At::In(t, ..) if self.texts[*t].2 == text);
            if !edits.peek().is_some_and(more) {
                let raw = self.values.written(own);
                let part = raw.map_or(Part::Value, |_| Part::Written);
                let whole = raw.unwrap_or(&self.texts[text].0);
                let mut out = Vec::new();
                splice(whole.as_bytes(), std::mem::take(&mut within), &mut out);
                masked(own, out, part);
            }
        }
    }
}

impl<'a, P: Copy, V: Values<'a, P>> Values<'a, At<P>> for HeldJson<'_, 'a, P, V> {
    fn bytes(&self, at: At<P>) -> Option<Cow<'a, [u8]>> {
        if let At::Own(at) = at {
            return self.values.bytes(at);
        }
        let raw = self.written(at)?;
        let bytes = Json::new(raw.as_bytes()).bytes(raw).ok()?;
        Some(Cow::Owned(bytes.into_owned()))
    }

    fn scalar(&self, at: At<P>, out: &mut String) -> Option<()> {
        if let At::Own(at) = at {
            return self.values.scalar(at, out);
        }
        out.push_str(&number_form(self.written(at)?));
        Some(())
    }

    fn held(&self, at: At<P>) -> Option<Cow<'a, [u8]>> {
        match at {
            At::Own(at) => self.values.held(at),
            At::In(..) => None,
        }
    }

    fn written(&self, at: At<P>) -> Option<&str> {
        match at {
            At::Own(at) => self.values.written(at),
            At::In(text, start, end) => self.texts[text].0.get(start..end),
        }
    }
}

/// Puts the events of the JSON record `json` in `events`, with `open` as
/// working space. A root list has an event and a root object none.
#[inline]
pub(super) fn json_events<'t>(
    json: &'t [u8],
    bufs: &mut WalkBufs,
    open: &mut Vec<usize>,
    events: &mut Vec<Event<'t, &'t str>>,
) -> Result<(), Miss> {
    open.clear();
    Json::new(json).walk_once_in(bufs, |step| match step {
        Walked::Value(n) => {
            if let Kind::List | Kind::Map = n.kind {
                open.push(events.len());
            }
            let key_at = n.key_at();
            events.push(Event::new(n.depth, n.key, value_kind(n.kind), n.at).placed(key_at));
        }
        // The root object's close finds none open.
        Walked::Closed(at) => {
            if let Some(i) = open.pop() {
                events[i].pos = at;
            }
        }
    })
}

/// `false` only where `e` is no string that opens a JSON object or array,
/// told from its first byte where the source holds it as JSON.
#[inline]
fn may_open<'a, P: Copy>(values: &impl Values<'a, P>, e: &Event<'_, P>) -> bool {
    e.kind == ValueKind::Str
        && values.written(e.pos).map_or_else(
            || values.opens_json(e.pos),
            |raw| matches!(raw.as_bytes().get(1), Some(b'{' | b'[' | b' ' | b'\\')),
        )
}

/// Whether `text` opens a JSON array, or an object up to its first key.
pub(super) fn opens_json(text: &[u8]) -> bool {
    let open = skip_space(text, 0);
    match text.get(open) {
        Some(b'{') => matches!(text.get(skip_space(text, open + 1)), Some(b'"' | b'}')),
        first => first == Some(&b'['),
    }
}

/// `value` as a JSON string, invalid UTF-8 as U+FFFD.
pub(super) fn quoted(value: &[u8]) -> String {
    let mut out = Vec::new();
    push_quoted_lossy(&mut out, value);
    String::from_utf8(out).unwrap_or_default()
}

/// Writes `text` to `out` with each of `edits`, in order and apart, made.
pub(super) fn splice(text: &[u8], edits: impl IntoIterator<Item = Edit>, out: &mut Vec<u8>) {
    let edits = edits.into_iter();
    out.clear();
    out.reserve(text.len() + 32 * edits.size_hint().0);
    let mut copied = 0;
    for (span, value, part) in edits {
        out.extend_from_slice(&text[copied..span.start]);
        match part {
            Part::Written => out.extend_from_slice(&value),
            Part::Value | Part::Key => push_quoted_lossy(out, &value),
        }
        copied = span.end;
    }
    out.extend_from_slice(&text[copied..]);
}

/// Where the JSON string `raw` writes byte `to` of its text, read on from
/// `at` in `raw`, where it writes byte `read`.
fn place_in(raw: &str, (at, read): &mut (usize, usize), to: usize) -> usize {
    let bytes = raw.as_bytes();
    while *read < to && *at < bytes.len() {
        let rest = &bytes[*at..];
        let (len, wrote) = if let Some(Ok((c, after))) = rest.strip_prefix(b"\\").map(escaped) {
            (rest.len() - after.len(), c.len_utf8())
        } else {
            let rest = &rest[1..rest.len().min(to - *read)];
            let run = 1 + memchr::memchr(b'\\', rest).unwrap_or(rest.len());
            (run, run)
        };
        (*at, *read) = (*at + len, *read + wrote);
    }
    *at
}
