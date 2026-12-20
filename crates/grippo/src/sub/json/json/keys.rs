// Project:   grippo
// File:      crates/grippo/src/sub/json/json/keys.rs
// Purpose:   A JSON record's top-level keys indexed, stripped, set and spliced on its raw bytes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A record's top-level keys, found, stripped and set on its raw bytes.
//!
//! [`KeyIndex::read`] walks the top level of a JSON object record once, with
//! [`Paths`](super::Paths)' skipping, and keeps each member's decoded name
//! and where its value lies. [`Members`] counts and finds members by name, and
//! [`Members::splice`] writes the record with keys stripped or set, copying
//! every other member's bytes as they were. [`KeyIndex::read_tail_first`]
//! reads keys appended at a record's end from the end, and walks the whole
//! record only when the end doesn't hold them all.
//!
//! ```
//! use grippo::json::{Edit, KeyIndex, Park, Text};
//!
//! let mut index = KeyIndex::new();
//! let record = br#"{"tenant":"a","x":1.50,"tag":"t"}"#;
//! let mut members = index.read(record)?;
//! assert_eq!(members.count("tenant"), 1);
//!
//! let edits = [
//!     Edit::strip("tenant"),
//!     Edit::set("tag", Text::string("web"), Park::Always("_original")),
//! ];
//! let mut out = Vec::new();
//! let spliced = members.splice(&edits, &mut out)?;
//! assert_eq!(spliced.bytes(), br#"{"x":1.50,"tag":"web","tag_original":"t"}"#);
//! # Ok::<(), grippo::json::KeyError>(())
//! ```

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::Range;

use crate::sub::core::escape::{Spelling, push_quoted};
use crate::sub::core::space::{json_space as is_space, skip_space as space};

use crate::sub::core::lease::{Lease, Scratch};
use crate::sub::kernel::kernel::quoted;
use hashbrown::HashTable;
use hashbrown::hash_table::Entry;
use memchr::{memchr, memrchr};
use thiserror::Error;

use super::paths::{
    Kind, Malformed, Raw, checked, close, kind_of, quote_at, scalar_end, string_end, unescape,
    valid, value_end,
};

/// Why a record can't be indexed, or an edit can't be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The record's first byte opens a value of another type.
    #[error("the record is {0:?}, not an object")]
    NotAnObject(Kind),
    /// The record, or a [`Text::json`] value, isn't JSON where it was read.
    #[error("malformed JSON at byte {offset}")]
    Malformed {
        /// The offset of the token being read.
        offset: usize,
    },
    /// Two edits of one splice name the same key.
    #[error("edits {first} and {second} name the same key")]
    SameKey {
        /// The earlier edit's index.
        first: usize,
        /// The later edit's index.
        second: usize,
    },
    /// A splice of members read from the tail, which may not be all of them.
    #[error("a splice needs every member, and a tail read has only the last ones")]
    Tail,
}

/// Where one member lies in the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    /// The key's opening quote.
    key: usize,
    /// Just past the key's closing quote.
    key_end: usize,
    /// The value's first byte.
    value: usize,
    /// Just past the value.
    end: usize,
    kind: Kind,
    /// The key holds a backslash.
    escaped: bool,
}

impl Span {
    /// The key between its quotes, as the record spells it.
    fn raw_key(self, json: &[u8]) -> &[u8] {
        &json[self.key + 1..self.key_end - 1]
    }

    /// Whether the key decodes to `name`.
    fn named(self, json: &[u8], name: &str) -> bool {
        decodes_to(self.raw_key(json), self.escaped, name.as_bytes())
    }
}

/// What one edit found among the members.
#[derive(Debug, Clone, Copy, Default)]
struct Plan {
    count: usize,
    first: usize,
}

/// Scratch for reading a record's top-level keys, reused record to record.
///
/// Once it has grown to the widest record, a read allocates nothing. So does
/// a splice, past the caller's buffer, unless it parks a value or compares
/// two strings that both hold escapes. `Send + Sync`, one per worker.
#[derive(Debug, Clone, Default)]
pub struct KeyIndex {
    spans: Vec<Span>,
    /// The edit naming each member, for a splice.
    tags: Vec<Option<usize>>,
    plans: Vec<Plan>,
}

impl Scratch for KeyIndex {
    fn clear(&mut self) {
        self.spans.clear();
        self.tags.clear();
        self.plans.clear();
    }

    fn room(&self) -> usize {
        self.spans.capacity() * size_of::<Span>()
            + self.tags.capacity() * size_of::<Option<usize>>()
            + self.plans.capacity() * size_of::<Plan>()
    }
}

thread_local! {
    /// The thread's [`KeyIndex`], lent to [`read_keys`].
    static KEYS: Cell<KeyIndex> = const { Cell::new(KeyIndex::new()) };
}

/// Indexes every top-level member of the object `json` and gives them to
/// `f`: [`KeyIndex::read`] in the thread's own [`KeyIndex`].
///
/// A call that runs inside `f` gets scratch of its own. A reader of many
/// records in a hot loop keeps a [`KeyIndex`] and calls [`KeyIndex::read`].
///
/// # Errors
///
/// As [`KeyIndex::read`].
pub fn read_keys<T>(json: &[u8], f: impl FnOnce(Members<'_, '_>) -> T) -> Result<T, KeyError> {
    let mut index = Lease::take(&KEYS);
    index.read(json).map(f)
}

impl KeyIndex {
    /// Empty scratch. The first read sizes it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            spans: Vec::new(),
            tags: Vec::new(),
            plans: Vec::new(),
        }
    }

    /// Indexes every top-level member of the object `json`, in order.
    ///
    /// The read checks the object's braces, colons and commas, each key in
    /// full, and that nothing but whitespace follows the closing brace. A
    /// value is read by its extent only, its brackets and quotes, and checked
    /// when [`Member::value`] asks for it.
    ///
    /// # Errors
    ///
    /// [`KeyError::NotAnObject`] when the first byte past any whitespace opens
    /// another type, [`KeyError::Malformed`] when the object isn't JSON where
    /// it was read, or there's no value at all.
    pub fn read<'s, 'a>(&'s mut self, json: &'a [u8]) -> Result<Members<'s, 'a>, KeyError> {
        let close = top_level(json, &mut self.spans)?;
        Ok(self.members(json, close, true))
    }

    /// The members `names` name, read from the end of `json` where it ends
    /// in them, else every member as [`read`](Self::read) gives them.
    ///
    /// From the closing brace back, each member is read whole: its value, a
    /// string or a number or a literal, then its colon and key, and the comma
    /// or opening brace before it. The read stops as soon as every name has
    /// been seen, and the members read come back with
    /// [`is_whole`](Members::is_whole) unset. A member it doesn't want, a
    /// container value, no names, or anything it can't read that way sends it
    /// to the forward read. Reaching the opening brace reads them all.
    ///
    /// [`Members::last`] answers the same either way, for a name in `names`.
    /// A tail read checks only the members it reads, so a fault before them
    /// goes unseen.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read), when it falls back to it.
    pub fn read_tail_first<'s, 'a>(
        &'s mut self,
        json: &'a [u8],
        names: &[&str],
    ) -> Result<Members<'s, 'a>, KeyError> {
        match tail(json, names, &mut self.spans) {
            Some((close, whole)) => Ok(self.members(json, close, whole)),
            None => self.read(json),
        }
    }

    fn members<'a>(&mut self, json: &'a [u8], close: usize, whole: bool) -> Members<'_, 'a> {
        Members {
            json,
            spans: &self.spans,
            tags: &mut self.tags,
            plans: &mut self.plans,
            close,
            whole,
        }
    }
}

/// One record's top-level members, from [`KeyIndex::read`] or
/// [`KeyIndex::read_tail_first`].
#[derive(Debug)]
pub struct Members<'s, 'a> {
    json: &'a [u8],
    spans: &'s [Span],
    tags: &'s mut Vec<Option<usize>>,
    plans: &'s mut Vec<Plan>,
    /// The object's closing brace.
    close: usize,
    whole: bool,
}

impl<'a> Members<'_, 'a> {
    /// The number of members read.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.spans.len()
    }

    /// Whether none were read.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Whether these are all the record's members. A tail read that found
    /// every name short of the opening brace has only the last ones, so a
    /// count or a first match speaks of those alone.
    #[must_use]
    pub const fn is_whole(&self) -> bool {
        self.whole
    }

    /// Checks every member's value in full, so the record reads with
    /// `serde_json` when this returns `Ok`: each string's escapes and UTF-8,
    /// a lone surrogate included, each number and that it's finite as an
    /// f64, and nesting within `serde_json`'s 128 levels. A read checks a
    /// value's extent only.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] at the first token that fails, and
    /// [`KeyError::Tail`] for members from a tail read, which may not be
    /// all of them.
    pub fn check(&self) -> Result<(), KeyError> {
        // serde_json's 128 counts the record's own object and errors on reaching it.
        const DEPTH: usize = 126;
        if !self.whole {
            return Err(KeyError::Tail);
        }
        for span in self.spans {
            valid(self.json, span.value, span.end, DEPTH)
                .map_err(|at| KeyError::Malformed { offset: at })?;
        }
        Ok(())
    }

    /// Member `i`, in record order.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<Member<'a>> {
        self.spans.get(i).map(|&span| self.member(span))
    }

    /// Every member, in record order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Member<'a>> {
        self.spans.iter().map(|&span| self.member(span))
    }

    /// How many members decode to `name`.
    #[must_use]
    pub fn count(&self, name: &str) -> usize {
        self.spans
            .iter()
            .filter(|span| span.named(self.json, name))
            .count()
    }

    /// The first member that decodes to `name`, the one a forward reader such
    /// as [`Paths`](super::Paths) takes.
    #[must_use]
    pub fn first(&self, name: &str) -> Option<Member<'a>> {
        self.spans
            .iter()
            .find(|span| span.named(self.json, name))
            .map(|&span| self.member(span))
    }

    /// The last member that decodes to `name`.
    #[must_use]
    pub fn last(&self, name: &str) -> Option<Member<'a>> {
        self.spans
            .iter()
            .rfind(|span| span.named(self.json, name))
            .map(|&span| self.member(span))
    }

    const fn member(&self, span: Span) -> Member<'a> {
        Member {
            json: self.json,
            span,
        }
    }

    /// The record with `edits` made, appended to `out`, or the record as it
    /// came when they change nothing.
    ///
    /// Every member no edit names keeps its bytes, in order, and so does the
    /// whitespace around them. A stripped member goes with the comma before
    /// it, or after it when it was first. A set member keeps its key as
    /// spelled and takes the new value in place, every later member of that
    /// name is removed, and each value they held is parked as `park` says.
    /// Added and parked members go before the closing brace, edit by edit in
    /// the order of `edits`: a set's key where the record lacks it, else its
    /// parked values in record order.
    ///
    /// # Errors
    ///
    /// [`KeyError::SameKey`] when two edits name one key, [`KeyError::Tail`]
    /// on members from a tail read that stopped short of the opening brace.
    pub fn splice<'o>(
        &mut self,
        edits: &[Edit<'_>],
        out: &'o mut Vec<u8>,
    ) -> Result<Spliced<'a, 'o>, KeyError> {
        if !self.whole {
            return Err(KeyError::Tail);
        }
        for (second, edit) in edits.iter().enumerate() {
            if let Some(first) = edits[..second].iter().position(|e| e.name == edit.name) {
                return Err(KeyError::SameKey { first, second });
            }
        }
        if !self.plan(edits) {
            return Ok(Spliced::Unchanged(self.json));
        }
        let start = out.len();
        out.reserve(self.json.len() + 64 * edits.len());
        let mut kept = self.write_members(edits, out);
        self.write_appended(edits, out, &mut kept);
        out.extend_from_slice(&self.json[self.close..]);
        Ok(Spliced::Written(&out[start..]))
    }

    /// Tags each member with the edit naming it and counts each edit's
    /// members, and gives whether the edits change anything.
    fn plan(&mut self, edits: &[Edit<'_>]) -> bool {
        let json = self.json;
        let spans = self.spans;
        self.plans.clear();
        self.plans.resize(edits.len(), Plan::default());
        self.tags.clear();
        for (i, span) in spans.iter().enumerate() {
            let tag = edits.iter().position(|edit| span.named(json, edit.name));
            if let Some(j) = tag {
                let plan = &mut self.plans[j];
                if plan.count == 0 {
                    plan.first = i;
                }
                plan.count += 1;
            }
            self.tags.push(tag);
        }
        edits
            .iter()
            .zip(self.plans.iter())
            .any(|(edit, plan)| match edit.op {
                Op::Strip => plan.count > 0,
                Op::Set(text, park) => {
                    plan.count != 1
                        || matches!(park, Park::Always(_))
                        || !text.holds(self.member(self.spans[plan.first]))
                }
            })
    }

    /// Writes the record as edited up to its closing brace, and gives whether
    /// any member stays.
    fn write_members(&self, edits: &[Edit<'_>], out: &mut Vec<u8>) -> bool {
        let json = self.json;
        let spans = self.spans;
        let mut cursor = 0;
        let mut kept = false;
        for (i, (span, tag)) in spans.iter().zip(self.tags.iter()).enumerate() {
            let Some(j) = *tag else {
                kept = true;
                continue;
            };
            match edits[j].op {
                Op::Set(text, _) if self.plans[j].first == i => {
                    out.extend_from_slice(&json[cursor..span.value]);
                    text.write(out);
                    cursor = span.end;
                    kept = true;
                }
                // A strip, or a later member of a name a set takes.
                _ if kept => {
                    out.extend_from_slice(&json[cursor..spans[i - 1].end]);
                    cursor = span.end;
                }
                _ => {
                    out.extend_from_slice(&json[cursor..span.key]);
                    cursor = spans.get(i + 1).map_or(span.end, |next| next.key);
                }
            }
        }
        out.extend_from_slice(&json[cursor..self.close]);
        kept
    }

    /// Adds each set key the record lacks, then each set's parked values.
    fn write_appended(&self, edits: &[Edit<'_>], out: &mut Vec<u8>, kept: &mut bool) {
        let json = self.json;
        // Built at the first park: every member and edit name, and each name parked.
        let mut taken: Option<Taken<'a>> = None;
        for (j, edit) in edits.iter().enumerate() {
            let Op::Set(text, park) = edit.op else {
                continue;
            };
            if self.plans[j].count == 0 {
                push_key(out, kept, edit.name);
                text.write(out);
                continue;
            }
            let (Park::Always(suffix) | Park::IfChanged(suffix)) = park else {
                continue;
            };
            let mut n = 1;
            for (span, _) in self
                .spans
                .iter()
                .zip(self.tags.iter())
                .filter(|(_, tag)| **tag == Some(j))
            {
                if matches!(park, Park::IfChanged(_)) && text.holds(self.member(*span)) {
                    continue;
                }
                let taken = taken.get_or_insert_with(|| self.taken(edits));
                let name = free_name(taken, edit.name, suffix, &mut n);
                push_key(out, kept, &name);
                out.extend_from_slice(&json[span.value..span.end]);
                taken.insert(Cow::Owned(name.into_bytes()));
            }
        }
    }

    /// Every member's name, decoded, and every edit's.
    fn taken(&self, edits: &[Edit<'_>]) -> Taken<'a> {
        let mut taken = Taken::with_capacity_and_hasher(
            self.spans.len() + edits.len(),
            ahash::RandomState::new(),
        );
        for &span in self.spans {
            let raw = span.raw_key(self.json);
            taken.insert(if span.escaped {
                let mut decoded = Vec::with_capacity(raw.len());
                // The read checked the escapes, so this can't fail.
                let _ = unescape(raw, |part| decoded.extend_from_slice(part));
                Cow::Owned(decoded)
            } else {
                Cow::Borrowed(raw)
            });
        }
        taken.extend(
            edits
                .iter()
                .map(|edit| Cow::Owned(edit.name.as_bytes().to_vec())),
        );
        taken
    }
}

/// The names a park can't take, decoded.
type Taken<'a> = std::collections::HashSet<Cow<'a, [u8]>, ahash::RandomState>;

/// `<name><suffix>`, or the first `<name><suffix>_<n>` from 2 that `taken`
/// lacks. `n` starts at the last one a park of this edit took, since every
/// name below it is taken.
fn free_name(taken: &Taken<'_>, name: &str, suffix: &str, n: &mut u64) -> String {
    let mut candidate = format!("{name}{suffix}");
    let base = candidate.len();
    if *n > 1 {
        candidate.push('_');
        candidate.push_str(&n.to_string());
    }
    while taken.contains(candidate.as_bytes()) {
        *n += 1;
        candidate.truncate(base);
        candidate.push('_');
        candidate.push_str(&n.to_string());
    }
    candidate
}

/// One top-level member: its key, decoded on request, and where its value lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member<'a> {
    json: &'a [u8],
    span: Span,
}

impl<'a> Member<'a> {
    /// The key with its escapes decoded, borrowed when it holds none.
    #[must_use]
    pub fn name(&self) -> Cow<'a, str> {
        let raw = self.span.raw_key(self.json);
        if !self.span.escaped {
            return String::from_utf8_lossy(raw);
        }
        let mut decoded = Vec::with_capacity(raw.len());
        // The read checked the escapes, so this can't fail.
        let _ = unescape(raw, |part| decoded.extend_from_slice(part));
        Cow::Owned(
            String::from_utf8(decoded)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        )
    }

    /// The value's type, by its first byte.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.span.kind
    }

    /// The value, checked as [`Values::get`](super::Values::get) checks a
    /// found one. `None` when it's malformed.
    #[must_use]
    pub fn value(&self) -> Option<Raw<'a>> {
        let text = checked(self.span.kind, &self.json[self.span.value..self.span.end])?;
        Some(Raw::new(text, self.span.kind, self.span.value))
    }

    /// The value's offsets in the record.
    #[must_use]
    pub const fn value_span(&self) -> Range<usize> {
        self.span.value..self.span.end
    }

    /// The member's offsets in the record, from its key's opening quote to
    /// the end of its value.
    #[must_use]
    pub const fn span(&self) -> Range<usize> {
        self.span.key..self.span.end
    }
}

/// A value a splice writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text<'v> {
    text: &'v str,
    /// The text is a string's contents, written quoted and escaped.
    quote: bool,
}

impl<'v> Text<'v> {
    /// `s` as a JSON string, quoted and escaped as `serde_json` writes one.
    #[must_use]
    pub const fn string(s: &'v str) -> Self {
        Self {
            text: s,
            quote: true,
        }
    }

    /// `json` written as it is: one JSON value with no whitespace around it,
    /// checked as [`Values::get`](super::Values::get) checks a found one. An
    /// object or array is checked by its brackets and quotes only.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] when `json` isn't one value.
    pub fn json(json: &'v str) -> Result<Self, KeyError> {
        let bytes = json.as_bytes();
        let kind = bytes
            .first()
            .copied()
            .and_then(kind_of)
            .ok_or(KeyError::Malformed { offset: 0 })?;
        let end = match kind {
            Kind::Map | Kind::List => close(bytes, 1).ok(),
            Kind::Str => string_end(bytes, 1).ok().map(|(quote, _)| quote + 1),
            Kind::Number | Kind::Bool | Kind::Null => Some(bytes.len()),
        };
        let closer = match kind {
            Kind::Map => Some(b'}'),
            Kind::List => Some(b']'),
            _ => None,
        };
        let whole = end == Some(bytes.len())
            && closer.is_none_or(|b| bytes.last() == Some(&b))
            && checked(kind, bytes).is_some();
        if !whole {
            return Err(KeyError::Malformed {
                offset: end.unwrap_or(0),
            });
        }
        Ok(Self {
            text: json,
            quote: false,
        })
    }

    fn write(self, out: &mut Vec<u8>) {
        if self.quote {
            push_string(out, self.text);
        } else {
            out.extend_from_slice(self.text.as_bytes());
        }
    }

    /// Whether `held` holds this value: the same text, or the same string
    /// however it's escaped.
    fn holds(self, held: Member<'_>) -> bool {
        let raw = &held.json[held.span.value..held.span.end];
        let is_string = held.span.kind == Kind::Str;
        if self.quote {
            return is_string && string_is(raw, self.text.as_bytes());
        }
        if raw == self.text.as_bytes() {
            return true;
        }
        let ours = self.text.as_bytes();
        if !is_string || ours.first() != Some(&b'"') {
            return false;
        }
        let inner = &ours[1..ours.len() - 1];
        let held_inner = &raw[1..raw.len() - 1];
        match (
            memchr(b'\\', inner).is_some(),
            memchr(b'\\', held_inner).is_some(),
        ) {
            (false, held_escaped) => decodes_to(held_inner, held_escaped, inner),
            (true, false) => decodes_to(inner, true, held_inner),
            (true, true) => {
                let mut decoded = Vec::with_capacity(inner.len());
                unescape(inner, |part| decoded.extend_from_slice(part)).is_ok()
                    && decodes_to(held_inner, true, &decoded)
            }
        }
    }
}

impl<'v> From<Raw<'v>> for Text<'v> {
    /// A value found in a record, written as it was spelled there.
    fn from(raw: Raw<'v>) -> Self {
        Self {
            text: raw.text(),
            quote: false,
        }
    }
}

/// What becomes of a value a set replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Park<'p> {
    /// It's dropped.
    Never,
    /// It's kept as `<name><suffix>`, or the first `<name><suffix>_<n>` from
    /// 2 the record and the splice don't hold.
    Always(&'p str),
    /// As `Always`, except a value equal to the new one is dropped: the same
    /// text, or the same string however it's escaped.
    IfChanged(&'p str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op<'e> {
    Strip,
    Set(Text<'e>, Park<'e>),
}

/// One change a splice makes, to the top-level members a decoded name names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edit<'e> {
    name: &'e str,
    op: Op<'e>,
}

impl<'e> Edit<'e> {
    /// Removes every member named `name`.
    #[must_use]
    pub const fn strip(name: &'e str) -> Self {
        Self {
            name,
            op: Op::Strip,
        }
    }

    /// Gives `name` the value `value`: in place of the first member of that
    /// name, every later one removed, or added at the end when there's none.
    /// Each value replaced or removed goes as `park` says.
    #[must_use]
    pub const fn set(name: &'e str, value: Text<'e>, park: Park<'e>) -> Self {
        Self {
            name,
            op: Op::Set(value, park),
        }
    }
}

/// What a splice made of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Spliced<'a, 'o> {
    /// The edits change nothing, so nothing was written: the record as it came.
    Unchanged(&'a [u8]),
    /// The record as edited, the part of the caller's buffer the splice wrote.
    Written(&'o [u8]),
}

impl Spliced<'_, '_> {
    /// The record's bytes, edited or not.
    #[must_use]
    pub const fn bytes<'x>(&'x self) -> &'x [u8] {
        let same: &Spliced<'x, 'x> = self;
        match *same {
            Spliced::Unchanged(bytes) | Spliced::Written(bytes) => bytes,
        }
    }
}

/// The offset just past the last byte before `at` that isn't whitespace.
#[inline]
const fn space_back(json: &[u8], mut at: usize) -> usize {
    while at > 0 && is_space(json[at - 1]) {
        at -= 1;
    }
    at
}

/// Walks the object `json` holds, one span per member into `spans`, and gives
/// the offset of its closing brace. Out of line: inlined into `read`, a
/// 185-member record takes 5% more instructions.
#[inline(never)]
fn top_level(json: &[u8], spans: &mut Vec<Span>) -> Result<usize, KeyError> {
    spans.clear();
    let open = space(json, 0);
    match json.get(open) {
        Some(b'{') => {}
        Some(&b) => {
            return Err(
                kind_of(b).map_or(KeyError::Malformed { offset: open }, KeyError::NotAnObject)
            );
        }
        None => return Err(KeyError::Malformed { offset: open }),
    }
    let mut at = space(json, open + 1);
    let close = if json.get(at) == Some(&b'}') {
        at
    } else {
        loop {
            let span = member(json, at)?;
            spans.push(span);
            at = space(json, span.end);
            match json.get(at) {
                Some(b',') => at = space(json, at + 1),
                Some(b'}') => break at,
                _ => return Err(KeyError::Malformed { offset: at }),
            }
        }
    };
    let rest = space(json, close + 1);
    if rest < json.len() {
        return Err(KeyError::Malformed { offset: rest });
    }
    Ok(close)
}

/// The member whose key's opening quote should be at `at`.
#[allow(
    clippy::inline_always,
    reason = "the walk has one call site, so inlining keeps each span in registers"
)]
#[inline(always)]
fn member(json: &[u8], at: usize) -> Result<Span, KeyError> {
    let bad = |at| KeyError::Malformed { offset: at };
    if json.get(at) != Some(&b'"') {
        return Err(bad(at));
    }
    let (quote, escaped) = key_end(json, at).map_err(|_| bad(at))?;
    let colon = space(json, quote + 1);
    if json.get(colon) != Some(&b':') {
        return Err(bad(colon));
    }
    let value = space(json, colon + 1);
    let kind = json
        .get(value)
        .copied()
        .and_then(kind_of)
        .ok_or_else(|| bad(value))?;
    let end = match kind {
        Kind::Str => quote_at(json, value + 1).map(|quote| quote + 1),
        Kind::Map | Kind::List => close(json, value + 1),
        Kind::Number | Kind::Bool | Kind::Null => scalar_end(json, value),
    }
    .map_err(|_| bad(value))?;
    Ok(Span {
        key: at,
        key_end: quote + 1,
        value,
        end,
        kind,
        escaped,
    })
}

/// The offset of the quote closing the key that opens at `at`, and whether
/// the key holds a backslash, once [`key_ok`] passes it. A key that holds no
/// backslash or control byte takes one scan to its quote and a UTF-8 check
/// that reads ASCII in vector steps, and any other goes the long way.
#[allow(
    clippy::inline_always,
    reason = "the read has one call site per member, so inlining drops a call frame per key"
)]
#[inline(always)]
fn key_end(json: &[u8], at: usize) -> Result<(usize, bool), Malformed> {
    let inner = json.get(at + 1..).ok_or(Malformed)?;
    if let Some(len) = quoted::stop_or_control(inner)
        && inner[len] == b'"'
        && quoted::text(&inner[..len]).is_some()
    {
        return Ok((at + 1 + len, false));
    }
    key_end_slow(json, at)
}

/// [`key_end`] for a key that holds a backslash, a control byte or no closing quote.
#[inline(never)]
fn key_end_slow(json: &[u8], at: usize) -> Result<(usize, bool), Malformed> {
    let (quote, escaped) = string_end(json, at + 1)?;
    key_ok(&json[at + 1..quote], escaped, |_| {})?;
    Ok((quote, escaped))
}

/// Whether a key's text between its quotes is a JSON string's: no raw
/// control character, good escapes, and UTF-8. An escaped key's decoded parts
/// go to `part`.
fn key_ok(raw: &[u8], escaped: bool, part: impl FnMut(&[u8])) -> Result<(), Malformed> {
    if escaped {
        unescape(raw, part)?;
    } else if raw.iter().all(|&b| (0x20..0x80).contains(&b)) {
        return Ok(());
    } else if raw.iter().any(|&b| b < 0x20) {
        return Err(Malformed);
    }
    if raw.is_ascii() || std::str::from_utf8(raw).is_ok() {
        Ok(())
    } else {
        Err(Malformed)
    }
}

/// Whether a string's text between its quotes decodes to `want`, compared as
/// it decodes, with no copy.
fn decodes_to(raw: &[u8], escaped: bool, want: &[u8]) -> bool {
    if !escaped {
        return raw == want;
    }
    // Decoding never lengthens a string.
    if want.len() > raw.len() {
        return false;
    }
    let mut at = 0;
    let mut same = true;
    let decoded = unescape(raw, |part| {
        same = same && want.get(at..at + part.len()) == Some(part);
        at += part.len();
    });
    decoded.is_ok() && same && at == want.len()
}

/// Whether the quoted string `raw` decodes to `want`.
fn string_is(raw: &[u8], want: &[u8]) -> bool {
    let Some(inner) = raw.get(1..raw.len().saturating_sub(1)) else {
        return false;
    };
    decodes_to(inner, memchr(b'\\', inner).is_some(), want)
}

/// Appends `s` as a JSON string, escaping what `serde_json` escapes: the
/// quote, the backslash and control characters.
fn push_string(out: &mut Vec<u8>, s: &str) {
    push_quoted(out, s.as_bytes(), Spelling::Named);
}

/// Writes `"name":`, with a comma first once a member is written.
fn push_key(out: &mut Vec<u8>, kept: &mut bool, name: &str) {
    if *kept {
        out.push(b',');
    }
    *kept = true;
    push_string(out, name);
    out.push(b':');
}

/// Reads the members `names` name from the end of `json`, into `spans` in
/// record order, and gives the closing brace and whether every member was
/// read. `None` when the end doesn't hold every name in members read whole.
fn tail(json: &[u8], names: &[&str], spans: &mut Vec<Span>) -> Option<(usize, bool)> {
    spans.clear();
    let close = space_back(json, json.len()).checked_sub(1)?;
    if json[close] != b'}' {
        return None;
    }
    let wanted = names
        .iter()
        .enumerate()
        .filter(|(i, name)| !names[..*i].contains(name))
        .count();
    if wanted == 0 {
        return None;
    }
    let mut seen = 0;
    let mut end = space_back(json, close);
    if json.get(end.checked_sub(1)?) == Some(&b'{') {
        return opened(json, end - 1, close, spans);
    }
    loop {
        let span = member_back(json, end)?;
        let name = names.iter().find(|name| span.named(json, name))?;
        if !spans.iter().any(|earlier| earlier.named(json, name)) {
            seen += 1;
        }
        spans.push(span);
        let before = space_back(json, span.key).checked_sub(1)?;
        match json[before] {
            b'{' => return opened(json, before, close, spans),
            b',' if seen == wanted => {
                spans.reverse();
                return Some((close, false));
            }
            b',' => end = space_back(json, before),
            _ => return None,
        }
    }
}

/// The tail read reached the brace at `open`, so it read every member, once
/// nothing but whitespace comes before that brace.
fn opened(json: &[u8], open: usize, close: usize, spans: &mut [Span]) -> Option<(usize, bool)> {
    if !json[..open].iter().copied().all(is_space) {
        return None;
    }
    spans.reverse();
    Some((close, true))
}

/// Whether `b` can be part of a number or a literal.
const fn is_scalar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// The member whose value, a string, number or literal, ends just before
/// `end`, read from the end. Its key and value are checked in full.
fn member_back(json: &[u8], end: usize) -> Option<Span> {
    let last = *json.get(end.checked_sub(1)?)?;
    let value = if last == b'"' {
        string_back(json, end - 1)?
    } else if is_scalar(last) {
        json[..end].iter().rposition(|&b| !is_scalar(b))? + 1
    } else {
        return None;
    };
    let kind = kind_of(json[value])?;
    checked(kind, &json[value..end])?;
    let colon = space_back(json, value).checked_sub(1)?;
    if json[colon] != b':' {
        return None;
    }
    let quote = space_back(json, colon).checked_sub(1)?;
    if json[quote] != b'"' {
        return None;
    }
    let key = string_back(json, quote)?;
    let escaped = memchr(b'\\', &json[key + 1..quote]).is_some();
    key_ok(&json[key + 1..quote], escaped, |_| {}).ok()?;
    Some(Span {
        key,
        key_end: quote + 1,
        value,
        end,
        kind,
        escaped,
    })
}

/// The opening quote of the string whose closing quote is at `quote`, proved
/// by reading forward from it to that same closing quote.
fn string_back(json: &[u8], quote: usize) -> Option<usize> {
    let mut at = quote;
    let open = loop {
        let candidate = memrchr(b'"', &json[..at])?;
        let slashes = json[..candidate]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if slashes % 2 == 0 {
            break candidate;
        }
        at = candidate;
    };
    (string_end(json, open + 1).ok()?.0 == quote).then_some(open)
}

/// A key some object in a record holds twice, from [`repeated_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepeatedKey {
    /// The key, decoded.
    pub name: String,
    /// The byte offset of its second copy's opening quote.
    pub offset: usize,
}

/// A key [`repeated_key`] has met: its object, and where its decoded name
/// lies, in [`Repeats::decoded`] when `decoded` and in the record otherwise.
struct Seen {
    hash: u64,
    object: usize,
    start: usize,
    end: usize,
    decoded: bool,
}

/// The scratch of [`repeated_key`].
#[derive(Default)]
struct Repeats {
    /// Each open container: its opening offset, which names an object's keys
    /// in `seen`, and whether it's an object.
    open: Vec<(usize, bool)>,
    seen: HashTable<Seen>,
    /// The decoded names of escaped keys.
    decoded: Vec<u8>,
}

impl Repeats {
    const fn new() -> Self {
        Self {
            open: Vec::new(),
            seen: HashTable::new(),
            decoded: Vec::new(),
        }
    }
}

impl Scratch for Repeats {
    fn clear(&mut self) {
        self.open.clear();
        self.seen.clear();
        self.decoded.clear();
    }

    fn room(&self) -> usize {
        self.open.capacity() * size_of::<(usize, bool)>()
            + self.seen.allocation_size()
            + self.decoded.capacity()
    }
}

thread_local! {
    /// The thread's [`Repeats`], lent to [`repeated_key`].
    static REPEATS: Cell<Repeats> = const { Cell::new(Repeats::new()) };
    /// The thread's seed for [`Repeats::seen`], kept whatever the lease keeps.
    static SEED: ahash::RandomState = ahash::RandomState::new();
}

/// The first key that an object of the record `json` holds twice, at any
/// depth, compared decoded, so `"user"` and `"\u0075ser"` are one key.
///
/// Every path read takes a repeated key's first copy, as sonic-rs does. A
/// pipeline that filters a record and then stores it where the store reads
/// the last copy calls this before filtering, and rejects a record unless it
/// gives `Ok(None)`, since an `Err` stops the walk before any later repeat.
/// It walks the record once and costs nothing unless called.
///
/// # Errors
///
/// [`KeyError::Malformed`] at the first token that isn't JSON. A string or
/// number value is read by its extent, as [`KeyIndex::read`] reads it.
pub fn repeated_key(json: &[u8]) -> Result<Option<RepeatedKey>, KeyError> {
    let bad = |at| KeyError::Malformed { offset: at };
    let mut scratch = Lease::take(&REPEATS);
    let Repeats {
        open,
        seen,
        decoded,
    } = &mut *scratch;
    let hasher = SEED.try_with(ahash::RandomState::clone).unwrap_or_default();
    let mut at = space(json, 0);
    let mut key = false;
    loop {
        if key {
            let &(object, _) = open.last().ok_or_else(|| bad(at))?;
            if json.get(at) != Some(&b'"') {
                return Err(bad(at));
            }
            let (quote, escaped) = string_end(json, at + 1).map_err(|_| bad(at))?;
            let raw = &json[at + 1..quote];
            let from = decoded.len();
            key_ok(raw, escaped, |part| decoded.extend_from_slice(part)).map_err(|_| bad(at))?;
            let (start, end, name) = if escaped {
                (from, decoded.len(), &decoded[from..])
            } else {
                (at + 1, quote, raw)
            };
            let hash = hasher.hash_one((object, name));
            let name_of = |s: &Seen| {
                if s.decoded {
                    &decoded[s.start..s.end]
                } else {
                    &json[s.start..s.end]
                }
            };
            match seen.entry(
                hash,
                |s| s.object == object && name_of(s) == name,
                |s| s.hash,
            ) {
                Entry::Occupied(_) => {
                    return Ok(Some(RepeatedKey {
                        name: String::from_utf8_lossy(name).into_owned(),
                        offset: at,
                    }));
                }
                Entry::Vacant(slot) => {
                    slot.insert(Seen {
                        hash,
                        object,
                        start,
                        end,
                        decoded: escaped,
                    });
                }
            }
            let colon = space(json, quote + 1);
            if json.get(colon) != Some(&b':') {
                return Err(bad(colon));
            }
            at = space(json, colon + 1);
        }
        let kind = json
            .get(at)
            .copied()
            .and_then(kind_of)
            .ok_or_else(|| bad(at))?;
        if matches!(kind, Kind::Map | Kind::List) {
            let object = kind == Kind::Map;
            open.push((at, object));
            at = space(json, at + 1);
            if json.get(at) != Some(if object { &b'}' } else { &b']' }) {
                key = object;
                continue;
            }
            open.pop();
            at += 1;
        } else {
            at = value_end(json, at, kind).map_err(|_| bad(at))?;
        }
        // Past a value: close every container that ends here.
        loop {
            at = space(json, at);
            let Some(&(_, object)) = open.last() else {
                return if at < json.len() {
                    Err(bad(at))
                } else {
                    Ok(None)
                };
            };
            match json.get(at) {
                Some(b',') => {
                    at = space(json, at + 1);
                    key = object;
                    break;
                }
                Some(b'}') if object => {}
                Some(b']') if !object => {}
                _ => return Err(bad(at)),
            }
            open.pop();
            at += 1;
        }
    }
}

#[cfg(test)]
mod tests;
