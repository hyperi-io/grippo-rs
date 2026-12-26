// Project:   grippo
// File:      crates/grippo/src/sub/framing/frame/otlp_protobuf.rs
// Purpose:   OTLP logs in protobuf, each log record a frame
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The protobuf twin of the `otlp_json` framer. A logs export decodes by the
//! OTLP schema built into `format::protobuf`, and each log record becomes a
//! frame of its own protobuf bytes, with its resource and scope as protobuf
//! context. `Protobuf::otlp` reads each of them into the fields `ndjson`
//! writes for the OTLP/JSON form.
//!
//! Each frame is the record's bytes as the sender wrote them, borrowed from
//! the export, once every field in the export is known to decode. The resource
//! and scope are copied once and shared by the frames under them, so an export
//! of many records under one large resource holds that resource once.

use std::borrow::Cow;
use std::sync::Arc;

use prost::encoding::{WireType, decode_key, decode_varint};
use prost_reflect::{DescriptorPool, DynamicMessage, Kind, MessageDescriptor};

use super::{Frame, FrameContext, Shared};
use crate::sub::parser::parse::FrameError;

/// The OTLP common, resource and logs schema, compiled by protox from the
/// files under `proto/opentelemetry-proto`.
#[doc(hidden)]
pub const OTLP_LOGS: &[u8] = include_bytes!("otlp_logs.binpb");

/// [`OTLP_LOGS`] decoded once.
#[doc(hidden)]
pub fn otlp_pool() -> &'static DescriptorPool {
    static POOL: std::sync::LazyLock<DescriptorPool> = std::sync::LazyLock::new(|| {
        DescriptorPool::decode(OTLP_LOGS)
            .unwrap_or_else(|_| unreachable!("invariant: a test decodes the built-in OTLP schema"))
    });
    &POOL
}

/// Why a wire scan stopped before the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The bytes don't read as fields.
    Unreadable,
    /// More log records than the cap.
    Records,
    /// More resources and scopes than the cap.
    Groups,
}

impl From<prost::DecodeError> for Stop {
    fn from(_: prost::DecodeError) -> Self {
        Self::Unreadable
    }
}

/// Unknown groups in the envelope nest at most this deep before the scan
/// refuses the export. Inside a resource, scope or record, prost's own
/// recursion limit of 100 governs when the export decodes.
const GROUP_DEPTH: usize = 64;

/// Move `buf` past a value of a wire type that isn't a group, and give the
/// value's bytes, or none for a varint.
fn value<'b>(buf: &mut &'b [u8], wire: WireType) -> Result<&'b [u8], Stop> {
    let len = match wire {
        WireType::Varint => {
            decode_varint(buf)?;
            0
        }
        WireType::SixtyFourBit => 8,
        WireType::ThirtyTwoBit => 4,
        WireType::LengthDelimited => {
            usize::try_from(decode_varint(buf)?).map_err(|_| Stop::Unreadable)?
        }
        WireType::StartGroup | WireType::EndGroup => return Err(Stop::Unreadable),
    };
    let (body, rest) = buf.split_at_checked(len).ok_or(Stop::Unreadable)?;
    *buf = rest;
    Ok(body)
}

/// Move `buf` past the rest of the group `tag`, whose start tag was just
/// read, nested groups included. An end tag that doesn't match, or groups
/// deeper than [`GROUP_DEPTH`], fail.
fn skip_group(buf: &mut &[u8], tag: u32) -> Result<(), Stop> {
    let mut open = vec![tag];
    while let Some(&inner) = open.last() {
        let (next, wire) = decode_key(buf)?;
        match wire {
            WireType::StartGroup if open.len() < GROUP_DEPTH => open.push(next),
            WireType::EndGroup if next == inner => {
                open.pop();
            }
            WireType::StartGroup | WireType::EndGroup => return Err(Stop::Unreadable),
            wire => {
                value(buf, wire)?;
            }
        }
    }
    Ok(())
}

/// Each field of an envelope message by number: its schema fields are 1 to
/// `last`, all length-delimited, and 3 is a schema URL. The rest are skipped,
/// unknown groups included. Fails on bytes prost wouldn't read as fields, on a
/// schema field written as any other wire type, and on a URL that isn't UTF-8.
fn each_field<'b>(
    mut buf: &'b [u8],
    last: u32,
    mut f: impl FnMut(u32, &'b [u8]) -> Result<(), Stop>,
) -> Result<(), Stop> {
    while !buf.is_empty() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag <= last {
            let body = value(&mut buf, wire)?;
            let text = tag != 3 || std::str::from_utf8(body).is_ok();
            if wire != WireType::LengthDelimited || !text {
                return Err(Stop::Unreadable);
            }
            f(tag, body)?;
        } else if wire == WireType::StartGroup {
            skip_group(&mut buf, tag)?;
        } else {
            value(&mut buf, wire)?;
        }
    }
    Ok(())
}

/// Count the export `input`'s log records and its resources and scopes
/// together from the wire before any message is decoded, stopping at the
/// first record past `max` or group past `max_groups`. Anything it can't
/// count fails, so no export is decoded unless its count is whole.
pub(crate) fn scan(input: &[u8], max: usize, max_groups: usize) -> Result<(usize, usize), Stop> {
    // LogsData: resource_logs 1. ResourceLogs: resource 1, scope_logs 2,
    // schema_url 3. ScopeLogs: scope 1, log_records 2, schema_url 3.
    let (mut records, mut groups) = (0_usize, 0_usize);
    let mut group = || {
        groups += 1;
        if groups > max_groups {
            Err(Stop::Groups)
        } else {
            Ok(())
        }
    };
    each_field(input, 1, |_, resource| {
        group()?;
        each_field(resource, 3, |tag, scope| {
            if tag != 2 {
                return Ok(());
            }
            group()?;
            each_field(scope, 3, |tag, _| {
                records += usize::from(tag == 2);
                if records > max {
                    Err(Stop::Records)
                } else {
                    Ok(())
                }
            })
        })
    })?;
    Ok((records, groups))
}

/// Messages nested deeper than this are left to prost, whose limit is 100.
const MESSAGE_DEPTH: usize = 64;

/// Succeeds when prost is sure to decode `buf` as `message`. An unknown group,
/// or messages nested past `depth`, fail and may decode all the same.
fn decodes(message: &MessageDescriptor, mut buf: &[u8], depth: usize) -> Result<(), Stop> {
    while !buf.is_empty() {
        let (tag, wire) = decode_key(&mut buf)?;
        let body = value(&mut buf, wire)?;
        match message.get_field(tag).map(|field| field.kind()) {
            Some(kind) if kind.wire_type() != wire => return Err(Stop::Unreadable),
            Some(Kind::String) if std::str::from_utf8(body).is_err() => {
                return Err(Stop::Unreadable);
            }
            Some(Kind::Message(_)) if depth == 0 => return Err(Stop::Unreadable),
            Some(Kind::Message(inner)) => decodes(&inner, body, depth - 1)?,
            _ => {}
        }
    }
    Ok(())
}

/// A `ResourceLogs` or a `ScopeLogs`, whose fields take the same numbers.
struct Group<'b> {
    /// The resource or scope, when it is set.
    about: Option<Arc<[u8]>>,
    /// The scopes or records.
    items: Vec<&'b [u8]>,
    /// The schema URL, when it isn't empty.
    url: Option<Arc<[u8]>>,
}

fn group(buf: &[u8]) -> Result<Group<'_>, Stop> {
    let (mut about, mut items, mut url) = (None::<Cow<'_, [u8]>>, Vec::new(), &b""[..]);
    each_field(buf, 3, |tag, body| {
        match (tag, &mut about) {
            // Protobuf merges a message written twice into what the two read
            // as end to end.
            (1, Some(about)) => about.to_mut().extend_from_slice(body),
            (1, about) => *about = Some(Cow::Borrowed(body)),
            (2, _) => items.push(body),
            _ => url = body,
        }
        Ok(())
    })?;
    Ok(Group {
        about: about.map(Arc::from),
        items,
        url: (!url.is_empty()).then(|| Arc::from(url)),
    })
}

/// Append a frame for each log record in the export `input`, or none when it
/// holds more than `max` records or `max_groups` resources and scopes.
pub(super) fn frame<'a>(
    input: &'a [u8],
    max: usize,
    max_groups: usize,
    out: &mut Vec<Frame<'a>>,
) -> Result<(), FrameError> {
    let refused = |stop| match stop {
        Stop::Records => FrameError::TooMany { max },
        Stop::Groups => FrameError::TooManyGroups { max: max_groups },
        Stop::Unreadable => FrameError::Malformed {
            offset: 0,
            reason: "an OTLP logs export whose fields don't read",
        },
    };
    let logs = otlp_pool()
        .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
        .unwrap_or_else(|| unreachable!("invariant: the built-in OTLP schema has LogsData"));
    let (records, _) = scan(input, max, max_groups).map_err(refused)?;
    if decodes(&logs, input, MESSAGE_DEPTH).is_err() {
        DynamicMessage::decode(logs, input).map_err(|_| FrameError::Malformed {
            offset: 0,
            reason: "an OTLP logs export that doesn't decode as protobuf",
        })?;
    }
    out.reserve(records);
    each_field(input, 1, |_, resource| {
        let resource = group(resource)?;
        for scope in resource.items {
            let scope = group(scope)?;
            let context: FrameContext<'a> = [
                ("resource", &resource.about),
                ("resource_schema_url", &resource.url),
                ("scope", &scope.about),
                ("scope_schema_url", &scope.url),
            ]
            .into_iter()
            .filter_map(|(name, shared)| Some((name, Shared::Shared(Arc::clone(shared.as_ref()?)))))
            .collect();
            out.extend(scope.items.into_iter().map(|record| Frame {
                bytes: Cow::Borrowed(record),
                context: context.clone(),
            }));
        }
        Ok(())
    })
    .map_err(refused)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{DynamicMessage, Stop, otlp_pool, scan};

    /// The messages in the repeated field `name`.
    fn messages(m: &DynamicMessage, name: &str) -> Vec<DynamicMessage> {
        let held = m.get_field_by_name(name).unwrap();
        let items = held.as_list().unwrap().iter();
        items.map(|v| v.as_message().unwrap().clone()).collect()
    }

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push(u8::try_from(v & 0x7f).unwrap() | 0x80);
            v >>= 7;
        }
        out.push(u8::try_from(v).unwrap());
    }

    fn field(number: u64, body: &[u8], out: &mut Vec<u8>) {
        varint((number << 3) | 2, out);
        varint(u64::try_from(body.len()).unwrap(), out);
        out.extend_from_slice(body);
    }

    /// An unknown field by `kind`: a varint, fixed64, bytes or fixed32, or a
    /// group holding up to `depth` more levels, empty at the last.
    fn unknown(kind: u8, depth: u8, out: &mut Vec<u8>) {
        let number = 50 + u64::from(kind % 40);
        match kind % 5 {
            0 => {
                varint(number << 3, out);
                varint(300, out);
            }
            1 => {
                varint((number << 3) | 1, out);
                out.extend_from_slice(&[7; 8]);
            }
            2 => field(number, b"\x08\x01junk", out),
            3 => {
                varint((number << 3) | 5, out);
                out.extend_from_slice(&[7; 4]);
            }
            _ => {
                varint((number << 3) | 3, out);
                if depth > 0 {
                    unknown(kind / 5, depth - 1, out);
                }
                varint((number << 3) | 4, out);
            }
        }
    }

    /// `levels` unknown groups, each inside the one before.
    fn nested(levels: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..levels {
            varint((60 << 3) | 3, &mut out);
        }
        for _ in 0..levels {
            varint((60 << 3) | 4, &mut out);
        }
        out
    }

    /// The records, and resources and scopes together, a decode of `input`
    /// holds.
    fn decoded(input: &[u8]) -> (usize, usize) {
        let logs = otlp_pool()
            .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
            .unwrap();
        let export = DynamicMessage::decode(logs, input).unwrap();
        let (mut records, mut groups) = (0, 0);
        for r in messages(&export, "resource_logs") {
            groups += 1;
            for s in messages(&r, "scope_logs") {
                groups += 1;
                records += messages(&s, "log_records").len();
            }
        }
        (records, groups)
    }

    proptest! {
        /// On an export with unknown fields of every wire type and nested
        /// and empty groups at each level, the scan counts what a decode
        /// holds, a cap one under either count stops it, and it refuses the
        /// export itself when a field won't read.
        #[test]
        fn the_scan_counts_what_a_decode_holds(
            shape in prop::collection::vec(
                (any::<u8>(), prop::collection::vec((any::<u8>(), 0_usize..4, any::<bool>()), 0..3)),
                0..4,
            ),
            top in any::<u8>(),
        ) {
            let mut export = Vec::new();
            unknown(top, 3, &mut export);
            for (kind, scopes) in &shape {
                let mut resource = Vec::new();
                unknown(*kind, 2, &mut resource);
                field(1, b"\x0a\x00", &mut resource);
                for (kind, records, url) in scopes {
                    let mut scope = Vec::new();
                    for n in 0..*records {
                        unknown(kind.wrapping_add(u8::try_from(n).unwrap()), 1, &mut scope);
                        field(2, b"\x10\x09", &mut scope);
                    }
                    if *url {
                        field(3, b"https://example.com/s", &mut scope);
                    }
                    field(2, &scope, &mut resource);
                }
                field(1, &resource, &mut export);
            }
            let (records, groups) = decoded(&export);
            prop_assert_eq!(scan(&export, usize::MAX, usize::MAX), Ok((records, groups)));
            prop_assert_eq!(scan(&export, records, groups), Ok((records, groups)));
            if records > 0 {
                prop_assert_eq!(scan(&export, records - 1, usize::MAX), Err(Stop::Records));
            }
            if groups > 0 {
                prop_assert_eq!(scan(&export, usize::MAX, groups - 1), Err(Stop::Groups));
            }
            for bad in [&[0x08_u8, 0x01][..], &[0x0f], &[0x4b, 0x54], &[0xe3, 0x03]] {
                let broken = [export.as_slice(), bad].concat();
                prop_assert_eq!(scan(&broken, usize::MAX, usize::MAX), Err(Stop::Unreadable), "{:?}", bad);
            }
        }
    }

    /// A schema URL that isn't UTF-8, in a resource or a scope, is refused by
    /// the scan, as prost refuses it.
    #[test]
    fn a_schema_url_that_isnt_utf8_is_refused_by_the_scan() {
        let bad = b"https://\xff";
        let mut resource = Vec::new();
        field(3, bad, &mut resource);
        let mut export = Vec::new();
        field(1, &resource, &mut export);
        assert_eq!(scan(&export, usize::MAX, usize::MAX), Err(Stop::Unreadable));
        let mut scope = Vec::new();
        field(3, bad, &mut scope);
        let mut resource = Vec::new();
        field(2, &scope, &mut resource);
        let mut export = Vec::new();
        field(1, &resource, &mut export);
        assert_eq!(scan(&export, usize::MAX, usize::MAX), Err(Stop::Unreadable));
        let logs = otlp_pool()
            .get_message_by_name("opentelemetry.proto.logs.v1.LogsData")
            .unwrap();
        assert!(DynamicMessage::decode(logs, export.as_slice()).is_err());
    }

    /// Unknown groups in the envelope nest 64 deep and decode. At 65 the
    /// scan refuses the export.
    #[test]
    fn envelope_groups_nest_64_deep() {
        let deepest = nested(64);
        assert_eq!(scan(&deepest, usize::MAX, usize::MAX), Ok((0, 0)));
        assert_eq!(decoded(&deepest), (0, 0));
        assert_eq!(
            scan(&nested(65), usize::MAX, usize::MAX),
            Err(Stop::Unreadable)
        );
    }
}
