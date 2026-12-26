// Project:   grippo
// File:      crates/grippo/src/sub/record/record/nested/write.rs
// Purpose:   A layered record written back, innermost layer first, each in its own escaping
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Each layer's edits are spliced into its bytes, then those bytes replace
//! the value the layer was read from, in the layer before's own escaping.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::Range;

use memchr::memmem;

use crate::sub::core::escape::push_quoted_lossy;
use crate::sub::core::path::keys;
use crate::sub::record::parse::{FieldBuffers, Fields, Parsed, Parser};
use crate::sub::record::record::fields::{Spot, by_field, splice_inside};
use crate::sub::record::record::{json, spot};

#[cfg(feature = "xml")]
use super::XmlAt;
use super::{
    Kind, Layered, LayeredAt, Miss, Opened, Place, Read, Record, Source, SourceAt, Src, SrcAt,
};

/// A value's new bytes, and whether they go in as they are rather than as
/// the layer before's string.
struct Put {
    bytes: Vec<u8>,
    raw: bool,
}

impl Put {
    fn json(&self) -> Vec<u8> {
        if self.raw {
            return self.bytes.clone();
        }
        let mut text = Vec::with_capacity(self.bytes.len() + 2);
        push_quoted_lossy(&mut text, &self.bytes);
        text
    }
}

impl<'a> Layered<'a, Source<'a>> {
    /// Writes the record to `out` with each value in `edits` replaced by a
    /// string of the bytes given for it. Each layer that changed is written
    /// back into the value it was read from: as a JSON string, as escaped XML
    /// text, or as its parser's [`Parser::escape_value`] writes it, checked
    /// by parsing the layer again. A layer's whole record replaced takes its
    /// value's place, and the same bytes replace each attribute of an XML text
    /// element it was read from, which the walk gives below the layer.
    ///
    /// Each `At` is from this record, as [`crate::sub::record::record::Walk::walk`] gives
    /// them, none inside another. The record is one [`super::LayerPlan::open`]
    /// gave.
    ///
    /// # Errors
    ///
    /// [`Miss::Malformed`] when an `At` names nothing in this record, two overlap,
    /// a parser refuses to escape a value, or a parser's layer doesn't read
    /// back as written, with `out` left as it was.
    pub fn splice<B: AsRef<[u8]>>(
        self,
        edits: &[(LayeredAt<'a, SourceAt<'a>>, B)],
        out: &mut Vec<u8>,
    ) -> Result<(), Miss> {
        let mark = out.len();
        self.write(edits, out).inspect_err(|_| out.truncate(mark))
    }

    fn write<B: AsRef<[u8]>>(
        self,
        edits: &[(LayeredAt<'a, SourceAt<'a>>, B)],
        out: &mut Vec<u8>,
    ) -> Result<(), Miss> {
        let n = self.layers.layers.len();
        let mut puts: Vec<Vec<(SourceAt<'a>, Put)>> = (0..n).map(|_| Vec::new()).collect();
        let mut whole: Vec<Option<Vec<u8>>> = vec![None; n];
        let mut bodies: Vec<Option<Vec<u8>>> = vec![None; n];
        for (at, bytes) in edits {
            let put = Put {
                bytes: bytes.as_ref().to_vec(),
                raw: false,
            };
            match at.place {
                Place::Base(at) => puts[0].push((at, put)),
                Place::Root(k) => {
                    self.source(k)?;
                    let whole = whole.get_mut(usize::from(k)).ok_or(Miss::Malformed)?;
                    if whole.replace(put.bytes).is_some() {
                        return Err(Miss::Malformed);
                    }
                }
                Place::Inner(k, at) => {
                    puts.get_mut(usize::from(k))
                        .ok_or(Miss::Malformed)?
                        .push((at, put));
                }
            }
        }
        for k in (1..n).rev() {
            #[cfg(feature = "xml")]
            let replaced = whole[k].is_some();
            let put = if let Some(bytes) = whole[k].take() {
                // An edit inside a layer replaced whole would be lost.
                if !puts[k].is_empty() || bodies[k].is_some() {
                    return Err(Miss::Malformed);
                }
                Put { bytes, raw: false }
            } else if puts[k].is_empty() && bodies[k].is_none() {
                continue;
            } else {
                let opened = self.opened(k).ok_or(Miss::Malformed)?;
                let mut bytes = Vec::with_capacity(opened.bytes.len() + 32);
                let body = bodies[k].take();
                self.write_layer(k, opened, &puts[k], body.as_deref(), &mut bytes)?;
                Put { bytes, raw: true }
            };
            let layer = &self.layers.layers[k];
            if layer.body {
                bodies[k - 1] = Some(put.bytes);
                continue;
            }
            let parent = self.opened(k - 1).ok_or(Miss::Malformed)?;
            let anchor = Source(parent.source).find(&layer.mount)?;
            // The walk gives a text element's attributes below its layer, so a
            // layer replaced whole takes them with it.
            #[cfg(feature = "xml")]
            if replaced && let (Src::Xml(xml), SrcAt::Xml(at)) = (parent.source, anchor.0) {
                for attribute in xml.attributes_kept(at)? {
                    let bytes = put.bytes.clone();
                    let put = Put { bytes, raw: false };
                    puts[k - 1].push((SourceAt(SrcAt::Xml(attribute)), put));
                }
            }
            // A layer read from a JSON string goes back as one, and from raw JSON as it is.
            let raw =
                put.raw && matches!(Source(parent.source).kind(anchor)?, Kind::Map | Kind::List);
            puts[k - 1].push((
                anchor,
                Put {
                    bytes: put.bytes,
                    raw,
                },
            ));
        }
        let base = self.opened(0).ok_or(Miss::Malformed)?;
        let body = bodies[0].take();
        self.write_layer(0, base, &puts[0], body.as_deref(), out)
    }

    /// Layer `k`'s bytes with `puts` written in, and its body replaced.
    fn write_layer(
        self,
        k: usize,
        opened: Opened<'a>,
        puts: &[(SourceAt<'a>, Put)],
        body: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) -> Result<(), Miss> {
        match opened.source {
            Src::Json(_) if body.is_none() => {
                let mut spans = Vec::with_capacity(puts.len());
                for (at, put) in puts {
                    let SrcAt::Json(raw) = at.0 else {
                        return Err(Miss::Malformed);
                    };
                    let span = json::span_in(opened.bytes, raw).ok_or(Miss::Malformed)?;
                    spans.push((span, put.json()));
                }
                splice(opened.bytes, &mut spans, out)
            }
            #[cfg(feature = "xml")]
            Src::Xml(xml) if body.is_none() => {
                let edits = puts
                    .iter()
                    .map(|(at, put)| match at.0 {
                        SrcAt::Xml(at) => Ok((at, put.bytes.as_slice())),
                        _ => Err(Miss::Malformed),
                    })
                    .collect::<Result<Vec<(XmlAt, &[u8])>, Miss>>()?;
                xml.splice_text(&edits, out)
            }
            Src::Fields(fields) => self.write_fields(k, opened, fields, puts, body, out),
            _ => Err(Miss::Malformed),
        }
    }

    /// A parser's layer with `puts` and `body` written in, then parsed again
    /// to check every field reads back as written.
    fn write_fields(
        self,
        k: usize,
        opened: Opened<'a>,
        fields: &'a Fields<'a>,
        puts: &[(SourceAt<'a>, Put)],
        body: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) -> Result<(), Miss> {
        let format = self
            .layers
            .layers
            .get(k)
            .and_then(|l| l.formats.get(opened.format))
            .ok_or(Miss::Malformed)?;
        let Read::Parser(parser) = &format.read else {
            return Err(Miss::Malformed);
        };
        // Writing back through a decoder would need its bytes encoded again.
        if parser.decodes() {
            return Err(Miss::Malformed);
        }
        let parser = parser.as_ref();
        let located = OnceCell::new();
        let mut spans: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
        let mut reads: Vec<(usize, Cow<'_, [u8]>)> = Vec::new();
        let mut insides: Vec<(usize, Range<usize>, Vec<u8>)> = Vec::new();
        let mut repeated: HashMap<Vec<Cow<'_, str>>, &[u8], ahash::RandomState> =
            HashMap::default();
        for (at, put) in puts {
            let SrcAt::Fields(at) = at.0 else {
                return Err(Miss::Malformed);
            };
            match spot(fields, at)? {
                Spot::One(i) => reads.push((i, Cow::Borrowed(&put.bytes))),
                Spot::Many(first) if !put.raw => {
                    let name = fields.name_at(first).ok_or(Miss::Malformed)?;
                    if repeated.insert(keys(name).collect(), &put.bytes).is_some() {
                        return Err(Miss::Malformed);
                    }
                }
                Spot::Inside { field, span } => insides.push((field, span, put.json())),
                // The fields hold a list's or an object's values apart, not its JSON.
                Spot::Many(_) | Spot::Object { .. } => return Err(Miss::Malformed),
            }
        }
        if !repeated.is_empty() {
            for (i, (name, _)) in fields.iter().enumerate() {
                if let Some(bytes) = repeated.get(&keys(name).collect::<Vec<_>>()) {
                    reads.push((i, Cow::Borrowed(*bytes)));
                }
            }
        }
        reads.sort_by_key(|(i, _)| *i);
        if reads.array_windows().any(|[a, b]| a.0 == b.0) {
            return Err(Miss::Malformed);
        }
        let mut passed = (0, 0);
        for (i, bytes) in &reads {
            let span = field_span(parser, opened.bytes, fields, *i, &located, &mut passed)?;
            let mut text = Vec::with_capacity(bytes.len() + 2);
            let span = parser
                .escape_value(opened.bytes, *i, span, bytes, &mut text)
                .ok_or(Miss::Malformed)?;
            spans.push((span, text));
        }
        // A string inside a JSON field is spliced where it was lent, so the field
        // keeps its JSON type and another field may be lent the bytes beside it.
        for group in by_field(&mut insides) {
            let (field, ..) = group[0];
            let raw = fields.bytes_at(field).ok_or(Miss::Malformed)?;
            let at = json::span_in(opened.bytes, raw).ok_or(Miss::Malformed)?;
            let joined = splice_inside(raw, group)?;
            for (_, span, text) in group {
                spans.push((at.start + span.start..at.start + span.end, text.clone()));
            }
            reads.push((field, Cow::Owned(joined)));
        }
        if let Some(body) = body {
            let lent = opened.body.ok_or(Miss::Malformed)?;
            let at = json::span_in(opened.bytes, lent).ok_or(Miss::Malformed)?;
            spans.push((at, body.to_vec()));
        }
        let mark = out.len();
        splice(opened.bytes, &mut spans, out)?;
        if reads_back(parser, fields, &out[mark..], &reads, body) {
            Ok(())
        } else {
            Err(Miss::Malformed)
        }
    }
}

/// Whether `written` parses to fields of the same names as `before`, each
/// field in `reads` holding its bytes, and the body `body` when given.
fn reads_back(
    parser: &dyn Parser,
    before: &Fields<'_>,
    written: &[u8],
    reads: &[(usize, Cow<'_, [u8]>)],
    body: Option<&[u8]>,
) -> bool {
    let mut again = FieldBuffers::new().open(written);
    let span = match parser.parse(written, &mut again) {
        Ok(Parsed::Done) => None,
        Ok(Parsed::Body { span, .. }) => Some(span),
        _ => return false,
    };
    again.len() == before.len()
        && again.iter().zip(before.iter()).all(|(a, b)| a.0 == b.0)
        && reads
            .iter()
            .all(|(i, want)| again.bytes_at(*i) == Some(&**want))
        && body.is_none_or(|b| span.and_then(|s| written.get(s)) == Some(b))
}

/// Where field `i`'s value is written in `bytes`: where its bytes are, when
/// the parser lent them, else where the parser says it read them, else its
/// escaped form after the last value before it whose place is known. `passed`
/// holds how many fields earlier calls placed or passed, and where the last
/// of them ends, so calls in field order read the record once.
fn field_span(
    parser: &dyn Parser,
    bytes: &[u8],
    fields: &Fields<'_>,
    i: usize,
    located: &OnceCell<Option<Vec<Range<usize>>>>,
    passed: &mut (usize, usize),
) -> Result<Range<usize>, Miss> {
    let value = fields.bytes_at(i).ok_or(Miss::Malformed)?;
    if let Some(span) = json::span_in(bytes, value) {
        return Ok(span);
    }
    if let Some(span) = located
        .get_or_init(|| parser.locate_all(bytes))
        .as_ref()
        .and_then(|spans| spans.get(i))
    {
        return Ok(span.clone());
    }
    let (first, mut from) = *passed;
    let mut same = 0;
    for before in (first..i).rev().filter_map(|j| fields.bytes_at(j)) {
        if let Some(span) = json::span_in(bytes, before) {
            from = span.end;
            break;
        }
        same += usize::from(before == value);
    }
    let mut escaped = Vec::with_capacity(value.len());
    parser
        .escape_value(&[], i, 0..0, value, &mut escaped)
        .ok_or(Miss::Malformed)?;
    if escaped.is_empty() {
        return Err(Miss::Malformed);
    }
    // Each field between that holds the same value takes one place before this one's.
    let at = memmem::find_iter(&bytes[from..], &escaped)
        .take(same + 1)
        .last()
        .ok_or(Miss::Malformed)?;
    let end = from + at + escaped.len();
    *passed = (i + 1, end);
    Ok(from + at..end)
}

fn splice(
    bytes: &[u8],
    spans: &mut [(Range<usize>, Vec<u8>)],
    out: &mut Vec<u8>,
) -> Result<(), Miss> {
    spans.sort_unstable_by_key(|(span, _)| span.start);
    let edits = spans.iter().map(|(span, text)| Some((span.clone(), text)));
    json::splice(bytes, edits, out, |out, text| out.extend_from_slice(text))
}
