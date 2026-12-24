// Project:   grippo
// File:      crates/grippo/src/sub/scrub/scrub/record.rs
// Purpose:   Scrub any record that walks: raw JSON bytes, parser fields, or a source of your own
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Scrubber::scrub_record_with`] runs the structure rules [`Scrubber::scrub_value_with`]
//! runs over any [`Walk`] record and hands back what it replaced.
//! [`Scrubber::scrub_json_with`] and [`Scrubber::scrub_fields_with`] write
//! those back to raw JSON and to [`Fields`], `scrub_xml_with` to raw XML, and
//! [`Scrubber::scrub_layered_with`] to a record read through a [`LayerPlan`].
//! [`JsonBytes`], `XmlBytes` and [`LayeredBytes`] name raw bytes' format for
//! [`Scrubber::scrub_in_place_with`] and [`Scrubber::scrub_with`].

use std::cell::RefCell;
#[cfg(feature = "parse")]
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;

use crate::sub::core::lease::recycle;
#[cfg(feature = "parse")]
use crate::sub::scrub::parse::{Fields, Hint};
#[cfg(feature = "parse")]
use crate::sub::scrub::path::keys;
#[cfg(feature = "parse")]
use crate::sub::scrub::record::{FirstRead, LayerCache, LayerPlan};
use crate::sub::scrub::record::{Json, KeyVisit, Miss, Name, NameKeys, Walk};
#[cfg(feature = "parse")]
use crate::sub::scrub::record::{NamesAfter, Spot};
#[cfg(feature = "xml")]
use crate::sub::scrub::record::{Xml, XmlAt};
#[cfg(feature = "xml")]
use crate::xml::Keyed;

#[cfg(feature = "parse")]
use super::Names;
use super::closed::{self, Unread};
use super::field;
use super::held::{json_events, splice};
use super::logfp::{Unit, UnitOf};
use super::walk::{Event, Indexed, Malformed, RecordValues, value_kind};
use super::written::Written;
use super::{Report, Scrub, ScrubScratch, Scrubber, SecretName};

/// A raw JSON record, for [`Scrubber::scrub_in_place_with`] and
/// [`Scrubber::scrub_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonBytes(pub Vec<u8>);

/// A raw XML document, for [`Scrubber::scrub_in_place_with`] and
/// [`Scrubber::scrub_with`].
#[cfg(feature = "xml")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlBytes(pub Vec<u8>);

/// A raw record read through the layers of `plan`, for
/// [`Scrubber::scrub_in_place_with`] and [`Scrubber::scrub_with`].
#[cfg(feature = "parse")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LayeredBytes<'p> {
    /// The layers the record is read through.
    pub plan: &'p LayerPlan,
    /// The record.
    pub bytes: Vec<u8>,
}

#[cfg(feature = "parse")]
impl<'p> LayeredBytes<'p> {
    /// `bytes` read through `plan`.
    #[must_use]
    pub const fn new(plan: &'p LayerPlan, bytes: Vec<u8>) -> Self {
        Self { plan, bytes }
    }
}

impl Scrubber {
    /// Scrub a record, calling `masked` with each value it replaces and the
    /// bytes that value becomes, a string, in document order.
    ///
    /// The rules are [`Scrubber::scrub_value_with`]'s: a string goes through
    /// [`Scrubber::scrub_field_with`] with its key path, a number or bool is
    /// redacted only under a credential field name, a list or object under
    /// one goes whole, a list element `[name, value]` naming a credential is
    /// a pair, and in a list the item after a flag naming a credential, as
    /// `--password` does, is read under that name. A string that is one JSON
    /// object or array is read as that object or array, through 2 such
    /// strings, and `masked` gets the string with everything in it replaced.
    ///
    /// A key the record can write text in, a JSON key or the attribute a
    /// keyed rule names an XML element by, goes through the text and PII
    /// layers as a value does, and `masked` gets its place, before its value's,
    /// when they change it.
    ///
    /// `masked` is called only once the whole record has walked and every
    /// value has read, and `report` gets the counts only on `Ok`.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when the record is broken or doesn't
    /// [`Walk::read_whole`], or when a value can't be read, with `masked`
    /// never called and nothing counted. The record isn't scrubbed, so don't
    /// pass it on: mask it, as [`Scrubber::scrub_json_with`] does. A record
    /// holding XML text beside a child element fails the same way when its
    /// character data masks more read joined than value by value. A reader
    /// that joins it would see what the scrub left. So does a record holding
    /// a secret in a name, an XML element's, attribute's or namespace prefix,
    /// an instruction's target, a JSON key or a field's name, or in a
    /// namespace declaration's URI. So does one with a name or URI no
    /// write-back can hold text in, any of those but a JSON key, that the
    /// text or PII layers change, and one with two keys of an object that
    /// would read the same masked, as one would hide the other. So does a
    /// record with a key that is one of its values, as an XML element a keyed
    /// rule names by an attribute's value is keyed, when that key holds a
    /// secret, or when the walk passed over it and the text or PII layers
    /// change it.
    pub fn scrub_record_with<'a, R: Walk<'a>>(
        &self,
        record: R,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        masked: impl FnMut(R::At, Vec<u8>),
    ) -> Result<(), Miss> {
        self.scrub_walked(
            record,
            Fixed::Refuse,
            &mut Vec::new(),
            scratch,
            report,
            masked,
        )
    }

    /// [`Scrubber::scrub_record_with`], with what `fixed` says of a name no
    /// write-back can hold text in that the text or PII layers change, and
    /// the buffer `events` the walk fills.
    fn scrub_walked<'a, R: Walk<'a>>(
        &self,
        record: R,
        fixed: Fixed,
        events: &mut Vec<Event<'a, R::At>>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        mut masked: impl FnMut(R::At, Vec<u8>),
    ) -> Result<(), Miss> {
        let (mut mixed, mut valued) = (false, false);
        let names = RefCell::new(self.take_names(scratch));
        let mut unit = std::mem::take(&mut scratch.unit_names);
        unit.clear();
        let unit = RefCell::new(unit);
        let memo = RefCell::new(std::mem::take(&mut scratch.keys));
        let name = |part: Name<'_>, at: NameKeys<'_>| {
            let (Name::Literal(text) | Name::Path(text) | Name::Context(text)) = part;
            unit.borrow_mut().push(text, matches!(part, Name::Path(_)));
            self.keep_fixed(&mut names.borrow_mut(), part, at, &mut memo.borrow_mut());
        };
        let walked = record.walk_named(
            |n| {
                let key_is_value = n.key_is_value();
                valued |= key_is_value;
                mixed |= record.mixed_text(n.at);
                let key_at = n.key_at();
                let event = Event::new(n.depth, n.key, value_kind(n.kind), n.at);
                events.push(event.valued(key_is_value).placed(key_at));
            },
            &name,
        );
        scratch.keys = memo.into_inner();
        let mut unit = unit.into_inner();
        record.passed_keys(&mut |key| unit.push(key.as_bytes(), false));
        // Fields' names are read once their edits are planned.
        let names = names.into_inner();
        // Counted once the record scrubs, as a rejected one counts nothing.
        let mut observed = Vec::new();
        let held = match fixed {
            Fixed::Refuse => self.names_hold_secret(names, scratch, &mut observed),
            Fixed::Renamed => {
                scratch.names = names;
                false
            }
        };
        walked?;
        let secret_key = (valued && self.key_holds_secret(events, scratch))
            || self.passed_key_holds_secret(record, scratch);
        if held || secret_key || !record.read_whole() {
            return Err(Miss::Malformed);
        }
        // The walk's names join its nodes in the unit, for this scrub alone:
        // the scratch holds none between calls.
        scratch.unit_names = unit;
        let done = if mixed {
            let events = std::mem::take(events).into_iter().enumerate();
            let events = events.map(|(i, e)| e.moved(|at| (i, at))).collect();
            self.scrub_joined_record(record, events, fixed, scratch, report, masked)
        } else {
            self.counted(scratch, report, |scratch, report| {
                if fixed == Fixed::Refuse && self.fixed_names_mask(scratch, report) {
                    return Err(Miss::Malformed);
                }
                let read = RecordValues(record, |_| None);
                self.scrub_events(events, &read, scratch, report, |at, out, _| {
                    masked(at, out);
                })
                .map_err(|Malformed| Miss::Malformed)
            })
        };
        scratch.unit_names.clear();
        if done.is_ok() {
            self.count_observed(observed, report);
        }
        done
    }

    /// Whether the secret layer finds a secret in a key of `events` that is
    /// a value the record holds, and is read as a name, each key read on its
    /// own so no match runs across two, counting nothing.
    #[cold]
    #[inline(never)]
    fn key_holds_secret<P>(&self, events: &[Event<'_, P>], scratch: &mut ScrubScratch) -> bool {
        let mut probe = self.report();
        let read = self.events_read(events);
        let reads = |i: usize| read.as_ref().is_none_or(|read| read[i]);
        let keys = events.iter().enumerate().filter(|&(i, _)| reads(i));
        keys.filter_map(|(_, e)| e.valued_key())
            .any(|key| self.is_secret_key(key.as_bytes(), scratch, &mut probe))
    }

    /// Whether the secret layer changes `key`, its finds put in `probe`.
    fn is_secret_key(&self, key: &[u8], scratch: &mut ScrubScratch, probe: &mut Report) -> bool {
        let mut unit = Unit::new(UnitOf::Sensitive, key);
        let (name, mut written) = (SecretName::default(), Written::default());
        self.scrub_secrets(key, name, scratch, probe, &mut written, &mut unit)
            .is_some()
    }

    /// As [`Scrubber::key_holds_secret`], for the keys `record`'s walk
    /// passed over: [`Walk::passed_keys`]. No write-back reaches such a key,
    /// so one the text or PII layers change counts too.
    fn passed_key_holds_secret<'a, R: Walk<'a>>(
        &self,
        record: R,
        scratch: &mut ScrubScratch,
    ) -> bool {
        let (mut found, mut probe) = (false, None);
        record.passed_keys(&mut |key| {
            if !found {
                let probe = probe.get_or_insert_with(|| self.report());
                let key = key.as_bytes();
                found = self.is_secret_key(key, scratch, probe)
                    || self.mask_name(key, scratch, probe).is_some();
            }
        });
        found
    }

    /// As [`Scrubber::scrub_record_with`], for a record holding mixed text,
    /// each event's place beside its index: the edits are held back until
    /// the character data, joined, masks as its values do.
    fn scrub_joined_record<'a, R: Walk<'a>>(
        &self,
        record: R,
        mut events: Vec<Event<'a, (usize, R::At)>>,
        fixed: Fixed,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        mut masked: impl FnMut(R::At, Vec<u8>),
    ) -> Result<(), Miss> {
        let values = Indexed(RecordValues(record, |_| None));
        self.counted(scratch, report, |scratch, report| {
            if fixed == Fixed::Refuse && self.fixed_names_mask(scratch, report) {
                return Err(Miss::Malformed);
            }
            let mut edits = Vec::new();
            self.scrub_events(
                &mut events,
                &values,
                scratch,
                report,
                |(i, at), out, part| {
                    edits.push((i, at, out, part));
                },
            )
            .map_err(|Malformed| Miss::Malformed)?;
            let data = |(_, at): (usize, R::At)| record.character_data(at);
            let between =
                |(_, before): (usize, R::At), (_, at): (usize, R::At), out: &mut Vec<u8>| {
                    record.character_data_between(before, at, out);
                };
            if !self.joined_alike(&events, &edits, data, between, &values, scratch) {
                return Err(Miss::Malformed);
            }
            for (_, at, out, _) in edits {
                masked(at, out);
            }
            Ok(())
        })
    }

    /// [`Scrubber::scrub_json_with`] on buffers from [`Scrubber::with_buffers`].
    pub fn scrub_json(&self, json: &[u8]) -> Option<Vec<u8>> {
        self.with_buffers(|scratch, report| self.scrub_json_with(json, scratch, report))
    }

    /// Scrub a raw JSON record. `None` when nothing changed, else the record
    /// with each replaced value written as a JSON string at its place and
    /// every other byte as it was. A key the text or PII layers change is
    /// written the same way, at the key.
    ///
    /// A record that doesn't parse, whose key holds a secret, or with two
    /// keys of an object that would read the same masked, fails closed.
    /// Every key and value of one that parses is masked, each key after the
    /// first numbered so none hides another, and only the delimiters and
    /// white space stay. One that doesn't becomes `{"M":"M"}`, `["M"]` or
    /// `"M"`, `M` the mask, by the byte it starts with. Each value and key
    /// masked is counted as [`super::FindKind::Malformed`] on the
    /// credential-field row, and nothing else of the record is counted. The
    /// original bytes are never returned. Under
    /// [`Redaction::Observe`](super::Redaction::Observe) the count is made and
    /// the bytes are left alone.
    pub fn scrub_json_with(
        &self,
        json: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let changed = self.splice_json(json, scratch, report, &mut out);
        changed.then_some(out)
    }

    /// As [`Scrubber::scrub_json_with`], the record written to `out` and
    /// `true` when anything changed. `out` is left alone when nothing did.
    /// The finds count only once the record is written back, so a record
    /// that fails closed counts its masks alone.
    fn splice_json(
        &self,
        json: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> bool {
        let body = Json::without_bom(json);
        let done = self.counted(scratch, report, |scratch, report| {
            self.splice_parsed_json(body, scratch, report, out)
        });
        match done {
            Ok(true) => {
                out.splice(0..0, json[..json.len() - body.len()].iter().copied());
                true
            }
            Ok(false) => false,
            Err(_) => self.fail_closed(Unread::Json, json, report, out),
        }
    }

    /// A record that didn't read, or couldn't be written back, masked as the
    /// kind `unread` names: see [`closed::mask`]. `true` when `out` holds the
    /// masked record, `false` under observe and for a record masked already.
    #[cold]
    #[inline(never)]
    pub(super) fn fail_closed(
        &self,
        unread: Unread,
        bytes: &[u8],
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> bool {
        self.own(report);
        let (masked, n) = closed::mask(unread, bytes, &self.pair_token);
        if masked == bytes {
            return false;
        }
        report.add_n(self.compiled().rules.len(), super::FindKind::Malformed, n);
        if self.redactor.observes() {
            return false;
        }
        report.set_changed();
        *out = masked;
        true
    }

    /// As [`Scrubber::splice_json`], for a record that parses.
    fn splice_parsed_json(
        &self,
        json: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> Result<bool, Miss> {
        let mut edits = Vec::new();
        // The walk's buffers live in the scratch, so its walk allocates nothing.
        let mut events: Vec<Event<'_, &str>> = recycle(std::mem::take(&mut scratch.events));
        let walked = json_events(json, &mut scratch.json, &mut scratch.stack, &mut events);
        // Every name and value is a piece of the record, so one scan of it tells
        // whether any of them can need an escape, a colour sequence or another script.
        scratch
            .spellings
            .set_plain(self.tokens_plain && field::is_plain(json));
        let scrubbed = walked.and_then(|()| {
            self.scrub_events(
                &mut events,
                &RecordValues(Json::new(json), Some),
                scratch,
                report,
                |at, out, part| {
                    if let Some(span) = json.subslice_range(at.as_bytes()) {
                        edits.push((span.into(), out, part));
                    }
                },
            )
            .map_err(|Malformed| Miss::Malformed)
        });
        scratch.spellings.set_plain(false);
        scratch.events = recycle(events);
        scrubbed?;
        if edits.is_empty() {
            return Ok(false);
        }
        splice(json, edits, out);
        Ok(true)
    }

    /// Scrub a raw XML document. `None` when nothing changed, else the
    /// document with each replaced value written as escaped text at its
    /// place and every other byte as it was. [`Xml::splice_text`] says how an
    /// element with child elements is replaced.
    ///
    /// A document a walk doesn't read, UTF-8 well-formed XML, or that can't
    /// be written back, as one whose element's name is masked can't, fails
    /// closed: it becomes `<redacted>M</redacted>`, `M` the mask, counted as
    /// [`super::FindKind::Malformed`] once.
    #[cfg(feature = "xml")]
    pub fn scrub_xml_with(
        &self,
        xml: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let changed = self.splice_xml(xml, scratch, report, &mut out);
        changed.then_some(out)
    }

    /// As [`Scrubber::scrub_xml_with`], the document written to `out` and
    /// `true` when anything changed. `out` is left alone when nothing did.
    /// The finds count only once the document is written back.
    #[cfg(feature = "xml")]
    fn splice_xml(
        &self,
        xml: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> bool {
        let done = self.counted(scratch, report, |scratch, report| {
            self.splice_read_xml(xml, scratch, report, out)
        });
        done.unwrap_or_else(|_| self.fail_closed(Unread::Xml, xml, report, out))
    }

    /// As [`Scrubber::splice_xml`], for a document that reads.
    #[cfg(feature = "xml")]
    fn splice_read_xml(
        &self,
        xml: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> Result<bool, Miss> {
        let record = Xml::new(xml).with_keyed(&EVENT_DATA[..]);
        let mut edits: Vec<(XmlAt, Vec<u8>)> = Vec::new();
        self.scrub_record_with(record, scratch, report, |at, out| edits.push((at, out)))?;
        if edits.is_empty() {
            return Ok(false);
        }
        out.clear();
        out.reserve(xml.len() + 32 * edits.len());
        record.splice_text(&edits, out)?;
        Ok(true)
    }

    /// Scrub a record read through the layers of `plan`. `None` when nothing changed,
    /// else the record with each replaced value written back into the layer
    /// that holds it, innermost first, as
    /// [`crate::sub::scrub::record::Layered::splice`] writes it. A value inside a layer
    /// is scrubbed under its full path from the record's root. A value its
    /// layer can't hold with a token's `[` and `]`, a syslog hostname or
    /// tag, is written with every `[` and `]` dropped: `EMAIL_REDACTED`.
    ///
    /// A record fails closed when the first hop's format doesn't read it, a
    /// layer opens and its values don't walk, or a layer can't be written
    /// back as it reads, with brackets or without. A record the first layer
    /// read as JSON or XML is masked as [`Scrubber::scrub_json_with`] or
    /// `scrub_xml_with` masks one that doesn't read, and any other is the
    /// mask whole.
    #[cfg(feature = "parse")]
    pub fn scrub_layered_with(
        &self,
        plan: &LayerPlan,
        record: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let changed = self.splice_layered(plan, record, scratch, report, &mut out);
        changed.then_some(out)
    }

    /// As [`Scrubber::scrub_layered_with`], the record written to `out` and
    /// `true` when anything changed. `out` is left alone when nothing did.
    /// The finds count only once every layer is written back.
    #[cfg(feature = "parse")]
    fn splice_layered(
        &self,
        plan: &LayerPlan,
        record: &[u8],
        scratch: &mut ScrubScratch,
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> bool {
        let cache = LayerCache::new();
        let done = self.counted(scratch, report, |scratch, report| {
            self.splice_read_layered(plan, record, &cache, scratch, report, out)
        });
        done.unwrap_or_else(|_| {
            let unread = match cache.first_read() {
                Some(FirstRead::Json) => Unread::Json,
                #[cfg(feature = "xml")]
                Some(FirstRead::Xml) => Unread::Xml,
                Some(FirstRead::Fields) | None => Unread::Whole,
            };
            self.fail_closed(unread, record, report, out)
        })
    }

    /// As [`Scrubber::splice_layered`], for a record whose layers read and
    /// write back.
    #[cfg(feature = "parse")]
    fn splice_read_layered<'c>(
        &self,
        plan: &'c LayerPlan,
        record: &'c [u8],
        cache: &'c LayerCache<'c>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
        out: &mut Vec<u8>,
    ) -> Result<bool, Miss> {
        let layered = plan.open(record, cache)?;
        let mut edits: Vec<(_, Vec<u8>)> = Vec::new();
        self.scrub_record_with(layered, scratch, report, |at, out| edits.push((at, out)))?;
        if edits.is_empty() {
            return Ok(false);
        }
        out.clear();
        out.reserve(record.len() + 32 * edits.len());
        if layered.splice(&edits, out).is_ok() {
            return Ok(true);
        }
        // A field whose grammar has no room for a bracket, such as a syslog
        // hostname, takes its tokens without them. Halving the edits finds
        // those fields in a few splices of the record, not one an edit.
        let mut groups = Vec::new();
        groups.push(0..edits.len());
        let mut alone = Vec::new();
        while let Some(group) = groups.pop() {
            let whole = group.len() == edits.len();
            alone.clear();
            if !whole && layered.splice(&edits[group.clone()], &mut alone).is_ok() {
                continue;
            }
            if group.len() == 1 {
                edits[group.start].1.retain(|b| !matches!(b, b'[' | b']'));
                continue;
            }
            let mid = group.start + group.len() / 2;
            groups.extend([group.start..mid, mid..group.end]);
        }
        out.clear();
        layered.splice(&edits, out)?;
        Ok(true)
    }

    /// Scrub the fields a parser chain wrote, in place, read as
    /// [`Walk`] reads them. `true` when anything changed.
    ///
    /// A replaced value becomes a `Hint::Text` field. A list or object under
    /// a credential name becomes one field under that name. A value inside a
    /// `Hint::Json` field is replaced in its JSON, and so is a key there the
    /// text or PII layers change. A field's name is read a key at a time, as
    /// the record reads it, and once its values are written back, a key they
    /// change is written as they write it, its finds counted as a value's.
    ///
    /// Fields that don't walk, such as a name that nests too deep, or whose
    /// edits can't be written, fail closed: every value becomes the mask, a
    /// `Hint::Text` field, each counted as [`super::FindKind::Malformed`] on the
    /// credential-field row, and the finds of the failed scrub aren't. So do
    /// fields holding a secret in a name, whole or in a key, or two keys
    /// under one parent that would read the same renamed, at any depth, of
    /// the names a list or object replaced whole leaves. A
    /// name holding a secret becomes the mask too, a key the
    /// text or PII layers change what they write, and other names stay. Under
    /// [`Redaction::Observe`](super::Redaction::Observe) the count is made and
    /// the fields are left alone.
    #[cfg(feature = "parse")]
    pub fn scrub_fields_with(
        &self,
        fields: &mut Fields<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        let written = self.counted(scratch, report, |scratch, report| {
            let Some(plan) = self.planned_fields(fields, scratch, report)? else {
                return Ok(false);
            };
            self.write_planned(fields, plan, scratch)?;
            Ok::<_, Miss>(true)
        });
        written.unwrap_or_else(|_| self.fields_closed(fields, scratch, report))
    }

    /// The edits [`Scrubber::scrub_fields_with`] writes to `fields`, and
    /// whether a name changes, their finds counted. Names are read for a
    /// secret and compared as they stand once the values are written, so a
    /// name below a list or object replaced whole goes unread. `None` when
    /// nothing changes.
    #[cfg(feature = "parse")]
    fn planned_fields(
        &self,
        fields: &Fields<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<FieldsPlan>, Miss> {
        let spots = self.field_spots(fields, scratch, report)?;
        let names = crate::sub::scrub::record::names_after(fields, &spots)?;
        let mut held = self.take_names(scratch);
        if self.names_scoped() {
            self.keep_scoped_paths(&mut held, &names, &mut scratch.keys);
        } else {
            for name in names.iter() {
                let name = Name::Path(name.as_bytes());
                self.keep_fixed(&mut held, name, None, &mut scratch.keys);
            }
        }
        let mut observed = Vec::new();
        let secret = self.names_hold_secret(held, scratch, &mut observed);
        self.count_observed(observed, report);
        if secret {
            return Err(Miss::Malformed);
        }
        let renames = self.counted_renames(&names, scratch, report)?;
        Ok((!spots.is_empty() || renames).then_some((spots, renames)))
    }

    /// Holds the fixed names of `names`, fields' names, each read at its own path.
    #[cfg(feature = "parse")]
    #[cold]
    #[inline(never)]
    fn keep_scoped_paths(
        &self,
        held: &mut Names,
        names: &NamesAfter<'_>,
        memo: &mut super::KeyMemo,
    ) {
        for name in names.iter() {
            let path = |visit: KeyVisit<'_>| keys(name).try_for_each(|key| visit(&key));
            self.keep_fixed(held, Name::Path(name.as_bytes()), Some(&path), memo);
        }
    }

    /// Writes a plan [`Scrubber::planned_fields`] made for `fields`.
    #[cfg(feature = "parse")]
    fn write_planned(
        &self,
        fields: &mut Fields<'_>,
        (spots, renames): FieldsPlan,
        scratch: &mut ScrubScratch,
    ) -> Result<(), Miss> {
        crate::sub::scrub::record::write_strings(fields, spots)?;
        if renames {
            self.rename_fields(fields, scratch);
        }
        Ok(())
    }

    /// Fields that didn't walk or write, every value masked, every name
    /// holding a secret the mask, and every key the text or PII layers
    /// change what they write: see [`Scrubber::scrub_fields_with`]. `true`
    /// when they changed, `false` under observe.
    #[cfg(feature = "parse")]
    #[cold]
    fn fields_closed(
        &self,
        fields: &mut Fields<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> bool {
        self.own(report);
        let n = fields.len().max(1);
        report.add_n(self.compiled().rules.len(), super::FindKind::Malformed, n);
        if self.redactor.observes() {
            return false;
        }
        // The failed scrub's finds aren't counted.
        let mut probe = self.report();
        // Two names masked alike would read as one field.
        let mut taken: HashSet<String> = fields.iter().map(|(name, _)| name.to_owned()).collect();
        let mask = self.pair_token.as_bytes();
        let mut changed = fields.iter().any(|(_, value)| *value.bytes != *mask);
        let mut n = 1;
        fields.rename_each(|_, name| {
            let masked = if self.path_holds_secret(name, scratch) {
                self.pair_token.clone()
            } else {
                self.masked_path(name, scratch, &mut probe)?
            };
            let mut distinct = masked.clone();
            while !taken.insert(distinct.clone()) {
                n += 1;
                let quoted = masked.strip_suffix("\"]");
                distinct =
                    quoted.map_or_else(|| format!("{masked}_{n}"), |key| format!("{key}_{n}\"]"));
            }
            changed = true;
            Some(distinct)
        });
        for i in 0..fields.len() {
            fields.set(i, mask, Hint::Text);
        }
        if changed {
            report.set_changed();
        }
        changed
    }

    /// Counts each key of `names`, the fields' names once their values are
    /// written, that the text and PII layers change. `true` when one is.
    /// `Malformed` when two keys under one parent, at any depth, would read
    /// the same that didn't before, as their fields would join, or a value
    /// would hide an object's members.
    #[cfg(feature = "parse")]
    fn counted_renames(
        &self,
        names: &NamesAfter<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Miss> {
        let mut renamed: Vec<(usize, String)> = Vec::new();
        for (i, name) in names.iter().enumerate() {
            if let Some(out) = self.masked_path(name, scratch, report) {
                renamed.push((i, out));
            }
        }
        if renamed.is_empty() {
            return Ok(false);
        }
        // Each path a name passes through, as its parent's id and its last
        // key: as it was, to its id, and renamed, to its id and the id it was.
        let mut was: HashMap<(usize, String), usize> = HashMap::new();
        let mut now: HashMap<(usize, String), (usize, usize)> = HashMap::new();
        for (j, name) in names.iter().enumerate() {
            let new = renamed.binary_search_by_key(&j, |(k, _)| *k);
            let after = new.map_or(name, |n| renamed[n].1.as_str());
            let (mut before, mut renamed) = (0, 0);
            for (old, new) in keys(name).zip(keys(after)) {
                let id = was.len() + 1;
                before = *was.entry((before, old.into_owned())).or_insert(id);
                let id = now.len() + 1;
                let (at, owner) = *now
                    .entry((renamed, new.into_owned()))
                    .or_insert((id, before));
                if owner != before {
                    return Err(Miss::Malformed);
                }
                renamed = at;
            }
        }
        Ok(true)
    }

    /// Writes each field's name as the text and PII layers write its keys,
    /// once [`Scrubber::counted_renames`] counted them. A name a list or
    /// object written as one field took is read as it now stands.
    #[cfg(feature = "parse")]
    #[cold]
    fn rename_fields(&self, fields: &mut Fields<'_>, scratch: &mut ScrubScratch) {
        let mut probe = self.report();
        fields.rename_each(|_, name| self.masked_path(name, scratch, &mut probe));
    }

    /// Each place in `fields` the rules replace, with its new bytes. A field's
    /// name the text or PII layers change is left to the caller to rename.
    #[cfg(feature = "parse")]
    fn field_spots(
        &self,
        fields: &Fields<'_>,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Vec<(Spot, Vec<u8>)>, Miss> {
        let mut edits = Vec::new();
        let mut events = recycle(std::mem::take(&mut scratch.fields_events));
        let walked = self.scrub_walked(
            fields,
            Fixed::Renamed,
            &mut events,
            scratch,
            report,
            |at, out| {
                edits.push((at, out));
            },
        );
        scratch.fields_events = recycle(events);
        walked?;
        edits
            .into_iter()
            .map(|(at, out)| crate::sub::scrub::record::spot(fields, at).map(|s| (s, out)))
            .collect()
    }
}

/// The values to write into fields, and whether a name changes.
#[cfg(feature = "parse")]
type FieldsPlan = (Vec<(Spot, Vec<u8>)>, bool);

/// What a record's scrub does with a name no write-back can hold text in
/// that the text or PII layers change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fixed {
    /// Fail the record closed.
    Refuse,
    /// Leave it to the caller, which renames it: a field's name.
    #[cfg_attr(
        not(feature = "parse"),
        allow(dead_code, reason = "fields alone are renamed")
    )]
    Renamed,
}

/// Splices with `splice` into the scratch's buffer, then copies the result
/// over `bytes`, whose allocation is kept where it's big enough.
fn rewrite(
    bytes: &mut Vec<u8>,
    scratch: &mut ScrubScratch,
    splice: impl FnOnce(&[u8], &mut ScrubScratch, &mut Vec<u8>) -> bool,
) -> bool {
    let mut out = std::mem::take(&mut scratch.spliced);
    let changed = splice(bytes, scratch, &mut out);
    if changed {
        bytes.clear();
        bytes.extend_from_slice(&out);
    }
    scratch.spliced = out;
    changed
}

impl Scrub for JsonBytes {
    type Error = Infallible;

    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Infallible> {
        Ok(rewrite(&mut self.0, scratch, |json, scratch, out| {
            scrubber.splice_json(json, scratch, report, out)
        }))
    }

    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Infallible> {
        Ok(scrubber.scrub_json_with(&self.0, scratch, report).map(Self))
    }
}

#[cfg(feature = "xml")]
impl Scrub for XmlBytes {
    type Error = Infallible;

    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Infallible> {
        Ok(rewrite(&mut self.0, scratch, |xml, scratch, out| {
            scrubber.splice_xml(xml, scratch, report, out)
        }))
    }

    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Infallible> {
        Ok(scrubber.scrub_xml_with(&self.0, scratch, report).map(Self))
    }
}

#[cfg(feature = "parse")]
impl Scrub for LayeredBytes<'_> {
    type Error = Infallible;

    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Infallible> {
        let plan = self.plan;
        Ok(rewrite(&mut self.bytes, scratch, |record, scratch, out| {
            scrubber.splice_layered(plan, record, scratch, report, out)
        }))
    }

    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Infallible> {
        let out = scrubber.scrub_layered_with(self.plan, &self.bytes, scratch, report);
        Ok(out.map(|bytes| Self {
            plan: self.plan,
            bytes,
        }))
    }
}

#[cfg(feature = "parse")]
impl Scrub for Fields<'_> {
    type Error = Infallible;

    fn scrub_in_place(
        &mut self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<bool, Infallible> {
        Ok(scrubber.scrub_fields_with(self, scratch, report))
    }

    fn scrubbed(
        &self,
        scrubber: &Scrubber,
        scratch: &mut ScrubScratch,
        report: &mut Report,
    ) -> Result<Option<Self>, Infallible> {
        let written = scrubber.counted(scratch, report, |scratch, report| {
            let Some(plan) = scrubber.planned_fields(self, scratch, report)? else {
                return Ok(None);
            };
            let mut copy = self.clone();
            scrubber.write_planned(&mut copy, plan, scratch)?;
            Ok::<_, Miss>(Some(copy))
        });
        Ok(written.unwrap_or_else(|_| {
            let mut copy = self.clone();
            scrubber
                .fields_closed(&mut copy, scratch, report)
                .then_some(copy)
        }))
    }
}

/// A Windows event's `Data` elements, each named by its `Name`, so
/// `<Data Name="Password">x</Data>` masks as `{"Password": "x"}` does.
#[cfg(feature = "xml")]
static EVENT_DATA: std::sync::LazyLock<[Keyed; 3]> = std::sync::LazyLock::new(|| {
    ["Event.EventData.Data", "EventData.Data", "Data"].map(|path| Keyed::new(path, "Name"))
});
