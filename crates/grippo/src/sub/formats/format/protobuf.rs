// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/protobuf.rs
// Purpose:   The protobuf parser: one message an input, read by a descriptor set
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One protobuf message an input, read by a descriptor set from config.
//!
//! Fields are named by their field names as `ndjson` names a JSON record's: a
//! nested message joins its parent with `.`, and a repeated field is written
//! as `ndjson` writes an array.
//!
//! Protobuf is binary, so it goes through prost-reflect rather than a walker
//! of grippo's own. The descriptor set is the bytes `protoc
//! --descriptor_set_out` writes, given in config. Every value is copied: a
//! string, bytes as their raw bytes, an enum as its value's name or, when the
//! descriptor has none, its number. A map field writes `<field>.<key>` in key
//! order. A field the input leaves at its default writes nothing, and a field
//! the descriptor doesn't know is dropped. Nesting past 64 containers, the
//! root counted, is `ParseError::Limit`.
//!
//! With `format-otlp`, [`Protobuf::otlp`] reads an OTLP logs message by the
//! OTLP schema built in, compiled from opentelemetry-proto v1.11.1. It writes
//! the names and values OTLP/JSON gives: `body.stringValue`, `traceId` in
//! hex, `severityNumber` as its number.

use std::borrow::Cow;

use prost_reflect::{
    DescriptorPool, DynamicMessage, FieldDescriptor, Kind, MapKey, MessageDescriptor, Value,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::tree::{Tree, each_scalar};
use crate::sub::core::number::Number;
use crate::sub::core::path::key_part;
use crate::sub::core::tier::Tier;
use crate::sub::core::{Brief, brief_message, hex};
#[cfg(feature = "format-otlp")]
use crate::sub::framing::frame::otlp_pool;
use crate::sub::kernel::kernel::base64;
use crate::sub::parser::parse::{FieldSink, FieldValue, Hint, ParseError, Parsed, Parser};
use crate::sub::signature::signature::Signature;

/// A protobuf parser's settings, as a chain's `settings` holds them. The name
/// picks the schema: `protobuf` reads by `descriptors`, `otlp` by the OTLP
/// logs schema built in.
///
/// ```yaml
/// protobuf:events:
///   descriptors: CpYBCgthY21lLnByb3Rv...
///   message: acme.v1.Event
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct ProtobufConfig {
    /// `protobuf` alone: the encoded `FileDescriptorSet` as standard base64,
    /// line breaks allowed. `otlp` takes none.
    pub descriptors: String,
    /// The full name of the message each input holds, such as
    /// `acme.v1.Event`.
    pub message: String,
}

/// Why a [`Protobuf`] parser could not be built.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProtobufError {
    /// The descriptor set doesn't decode, or its files don't link.
    #[error("a descriptor set that doesn't decode: {}", brief_message(.0))]
    Descriptor(String),
    /// The descriptor set has no message of this full name.
    #[error("no message {:?} in the descriptor set", Brief(.0))]
    NoMessage(String),
    /// The name's format isn't `protobuf`, or `otlp` where this build has it.
    #[error("parser name {:?} is not a protobuf format this build has", Brief(.0))]
    Name(String),
    /// Descriptors for `otlp`, which has its schema built in.
    #[error("{:?} reads the OTLP schema built in and takes no descriptors", Brief(.0))]
    BuiltIn(String),
}

/// The protobuf parser, registered as `protobuf`, or `otlp` for the OTLP
/// schema built in.
#[derive(Debug, Clone)]
pub struct Protobuf {
    message: MessageDescriptor,
    naming: Naming,
    signature: Signature,
}

/// How field names and values are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Naming {
    /// Field names as declared, bytes raw, an enum by its value's name.
    Declared,
    /// As OTLP/JSON writes them: JSON names, bytes in hex, an enum by number.
    OtlpJson,
}

impl Protobuf {
    /// A parser for the message `message`, a full name such as
    /// `acme.v1.Event`, from the encoded `FileDescriptorSet` `descriptors`.
    ///
    /// # Errors
    ///
    /// [`ProtobufError`] when the set doesn't decode or holds no such message.
    ///
    /// # Panics
    ///
    /// Never: an empty signature always builds.
    pub fn new(descriptors: &[u8], message: &str) -> Result<Self, ProtobufError> {
        let pool = DescriptorPool::decode(descriptors)
            .map_err(|e| ProtobufError::Descriptor(e.to_string()))?;
        let message = pool
            .get_message_by_name(message)
            .ok_or_else(|| ProtobufError::NoMessage(message.to_owned()))?;
        Ok(Self::of(message, Naming::Declared))
    }

    /// A parser for the OTLP message `message`, such as
    /// `opentelemetry.proto.logs.v1.LogRecord`, writing OTLP/JSON's names and
    /// values. It is registered as `otlp`.
    ///
    /// # Errors
    ///
    /// [`ProtobufError::NoMessage`] for a message the OTLP logs schema lacks.
    #[cfg(feature = "format-otlp")]
    pub fn otlp(message: &str) -> Result<Self, ProtobufError> {
        let found = otlp_pool()
            .get_message_by_name(message)
            .ok_or_else(|| ProtobufError::NoMessage(message.to_owned()))?;
        Ok(Self::of(found, Naming::OtlpJson))
    }

    /// The parser for `name`, such as `protobuf:events`, its format picking
    /// the schema.
    ///
    /// # Errors
    ///
    /// [`ProtobufError::Name`] for a name of another format,
    /// [`ProtobufError::Descriptor`] for descriptors that aren't base64 or
    /// don't decode, [`ProtobufError::BuiltIn`] for descriptors given to
    /// `otlp`, and [`ProtobufError::NoMessage`].
    pub fn from_config(name: &str, config: &ProtobufConfig) -> Result<Self, ProtobufError> {
        match crate::sub::parser::parse::format_of(name) {
            "protobuf" => {
                let text = config.descriptors.as_bytes();
                let mut set = Vec::with_capacity(text.len() / 4 * 3);
                base64::decode(&base64::STANDARD, text, true, &mut set, text.len()).map_err(
                    |_| ProtobufError::Descriptor("descriptors that aren't base64".to_owned()),
                )?;
                Self::new(&set, &config.message)
            }
            #[cfg(feature = "format-otlp")]
            "otlp" if !config.descriptors.is_empty() => {
                Err(ProtobufError::BuiltIn(name.to_owned()))
            }
            #[cfg(feature = "format-otlp")]
            "otlp" => Self::otlp(&config.message),
            _ => Err(ProtobufError::Name(name.to_owned())),
        }
    }

    fn of(message: MessageDescriptor, naming: Naming) -> Self {
        let signature = super::empty_signature();
        Self {
            message,
            naming,
            signature,
        }
    }

    /// The full name of the message it reads.
    #[must_use]
    pub fn message(&self) -> &str {
        self.message.full_name()
    }
}

fn map_key(key: &MapKey) -> Cow<'_, str> {
    match key {
        MapKey::Bool(b) => Cow::Owned(b.to_string()),
        MapKey::I32(n) => Cow::Owned(n.to_string()),
        MapKey::I64(n) => Cow::Owned(n.to_string()),
        MapKey::U32(n) => Cow::Owned(n.to_string()),
        MapKey::U64(n) => Cow::Owned(n.to_string()),
        MapKey::String(s) => Cow::Borrowed(s),
    }
}

/// Append `bytes` to `out` as lower-case hex.
fn hex_text(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend(bytes.iter().flat_map(|&b| hex::lower(b)));
}

/// Append `bytes` to `out` as standard base64, padded: how OTLP/JSON writes a
/// bytes value.
fn base64_text(bytes: &[u8], out: &mut Vec<u8>) {
    use ::base64::display::Base64Display;
    use ::base64::engine::general_purpose::STANDARD;
    use std::io::Write as _;
    let _ = write!(out, "{}", Base64Display::new(bytes, &STANDARD));
}

/// Whether OTLP/JSON writes the bytes field `name` as hex: the ids of a
/// trace, a span and a span's parent. Every other bytes field is base64.
fn is_id(name: &str) -> bool {
    matches!(name, "trace_id" | "span_id" | "parent_span_id")
}

/// Write `value`, of `field`, under `name`. `in_map` when `value` is a value
/// of the map `field`, and `id` when `field` is one of the ids OTLP/JSON
/// writes as hex.
fn walk(
    tree: &mut Tree<'_, '_>,
    name: Option<&str>,
    value: &Value,
    field: &FieldDescriptor,
    in_map: bool,
    naming: Naming,
    id: bool,
) -> Result<(), ParseError> {
    match value {
        Value::Bool(b) => {
            let text: &'static [u8] = if *b { b"true" } else { b"false" };
            tree.scalar(name, FieldValue::borrowed(text, Hint::Bool))?;
        }
        Value::EnumNumber(n) if naming == Naming::Declared => {
            let kind = match field.kind() {
                Kind::Message(entry) if in_map => entry.map_entry_value_field().kind(),
                kind => kind,
            };
            match kind.as_enum().and_then(|e| e.get_value(*n)) {
                Some(v) => tree.copy(name, v.name().as_bytes(), Hint::Text)?,
                None => tree.number(name, Number::Int(i64::from(*n)))?,
            }
        }
        Value::I32(n) | Value::EnumNumber(n) => tree.number(name, Number::Int(i64::from(*n)))?,
        Value::I64(n) => tree.wide_number(name, Number::Int(*n))?,
        Value::U32(n) => tree.number(name, Number::Int(i64::from(*n)))?,
        Value::U64(n) => tree.wide_number(name, Number::from_u64(*n))?,
        Value::F32(f) => tree.float(name, f64::from(*f))?,
        Value::F64(f) if naming == Naming::OtlpJson && f.is_infinite() => {
            let text: &[u8] = if *f > 0.0 { b"Infinity" } else { b"-Infinity" };
            tree.copy(name, text, Hint::Text)?;
        }
        Value::F64(f) => tree.float(name, *f)?,
        Value::String(s) => tree.copy(name, s.as_bytes(), Hint::Text)?,
        Value::Bytes(b) if naming == Naming::OtlpJson && id => {
            tree.with(name, Hint::Text, b.len() * 2, &mut |out| hex_text(b, out))?;
        }
        Value::Bytes(b) if naming == Naming::OtlpJson => {
            tree.with(name, Hint::Text, b.len().div_ceil(3) * 4, &mut |out| {
                base64_text(b, out);
            })?;
        }
        Value::Bytes(b) => {
            let bytes = tree.binary(b);
            tree.copy(name, &bytes, Hint::Text)?;
        }
        Value::Message(m) => {
            let mut fields = m.fields().peekable();
            if fields.peek().is_none() {
                tree.empty_map(name)?;
            } else {
                tree.map(name, |tree| message(tree, fields, naming))?;
            }
        }
        Value::List(items) => {
            let each = each_scalar(items, |item| {
                !matches!(item, Value::Message(_) | Value::List(_) | Value::Map(_))
            });
            tree.list(name, each, |tree| {
                items
                    .iter()
                    .try_for_each(|item| walk(tree, name, item, field, in_map, naming, id))
            })?;
        }
        Value::Map(entries) if entries.is_empty() => tree.empty_map(name)?,
        Value::Map(entries) => {
            let mut sorted: Vec<(&MapKey, &Value)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            tree.map(name, |tree| {
                sorted.into_iter().try_for_each(|(key, item)| {
                    let key = key_part(map_key(key));
                    walk(tree, Some(&key), item, field, true, naming, false)
                })
            })?;
        }
    }
    Ok(())
}

/// Write the set `fields` of a message, each under its name.
fn message<'v>(
    tree: &mut Tree<'_, '_>,
    mut fields: impl Iterator<Item = (FieldDescriptor, &'v Value)>,
    naming: Naming,
) -> Result<(), ParseError> {
    fields.try_for_each(|(field, value)| {
        let name = match naming {
            Naming::Declared => field.name(),
            Naming::OtlpJson => field.json_name(),
        };
        let id = naming == Naming::OtlpJson && is_id(field.name());
        let name = key_part(Cow::Borrowed(name));
        walk(tree, Some(&name), value, &field, false, naming, id)
    })
}

impl Parser for Protobuf {
    fn hands_on_body(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        match self.naming {
            Naming::Declared => "protobuf",
            Naming::OtlpJson => "otlp",
        }
    }

    fn tier(&self) -> Tier {
        Tier::Field
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn parse<'a>(
        &self,
        input: &'a [u8],
        out: &mut dyn FieldSink<'a>,
    ) -> Result<Parsed, ParseError> {
        let m =
            DynamicMessage::decode(self.message.clone(), input).map_err(|e| decode_error(&e))?;
        let mut tree = Tree::new(out, input);
        let walked = tree.map(None, |tree| message(tree, m.fields(), self.naming));
        tree.finish(walked)?;
        Ok(Parsed::Done)
    }
}

/// Why `input` didn't decode. prost stops at 100 nested messages, past the 64 the tree allows, so
/// its depth error is the same limit.
#[cold]
fn decode_error(error: &prost_reflect::prost::DecodeError) -> ParseError {
    if error.to_string().ends_with("recursion limit reached") {
        ParseError::Limit {
            what: "a document nested deeper than 64 levels",
        }
    } else {
        ParseError::Malformed {
            offset: 0,
            reason: "protobuf that doesn't decode as the configured message",
        }
    }
}

#[cfg(test)]
mod tests {
    use prost_reflect::prost::Message;
    use prost_reflect::prost_types::field_descriptor_proto::{Label, Type};
    use prost_reflect::prost_types::{
        DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
        FileDescriptorProto, FileDescriptorSet, MessageOptions,
    };

    use super::*;
    use crate::sub::parser::parse::Fields;

    fn field(
        name: &str,
        number: i32,
        ty: Type,
        label: Label,
        type_name: &str,
    ) -> FieldDescriptorProto {
        FieldDescriptorProto {
            name: Some(name.to_owned()),
            number: Some(number),
            r#type: Some(ty as i32),
            label: Some(label as i32),
            type_name: (!type_name.is_empty()).then(|| type_name.to_owned()),
            ..FieldDescriptorProto::default()
        }
    }

    /// `acme.Event` and the types it uses, as an encoded descriptor set.
    fn descriptors() -> Vec<u8> {
        use Label::{Optional, Repeated};
        let entry = DescriptorProto {
            name: Some("CountsEntry".to_owned()),
            field: vec![
                field("key", 1, Type::String, Optional, ""),
                field("value", 2, Type::Int32, Optional, ""),
            ],
            options: Some(MessageOptions {
                map_entry: Some(true),
                ..MessageOptions::default()
            }),
            ..DescriptorProto::default()
        };
        let event = DescriptorProto {
            name: Some("Event".to_owned()),
            field: vec![
                field("host", 1, Type::String, Optional, ""),
                field("n", 2, Type::Int64, Optional, ""),
                field("tags", 3, Type::String, Repeated, ""),
                field("inner", 4, Type::Message, Optional, ".acme.Inner"),
                field(
                    "counts",
                    5,
                    Type::Message,
                    Repeated,
                    ".acme.Event.CountsEntry",
                ),
                field("level", 6, Type::Enum, Optional, ".acme.Level"),
                field("raw", 7, Type::Bytes, Optional, ""),
                field("ratio", 8, Type::Double, Optional, ""),
                field("ok", 9, Type::Bool, Optional, ""),
                field("levels", 10, Type::Enum, Repeated, ".acme.Level"),
                field("blobs", 11, Type::Bytes, Repeated, ""),
            ],
            nested_type: vec![entry],
            ..DescriptorProto::default()
        };
        let inner = DescriptorProto {
            name: Some("Inner".to_owned()),
            field: vec![
                field("a_b", 1, Type::String, Optional, ""),
                field("child", 2, Type::Message, Optional, ".acme.Inner"),
            ],
            ..DescriptorProto::default()
        };
        let level = EnumDescriptorProto {
            name: Some("Level".to_owned()),
            value: ["UNSET", "INFO", "WARN"]
                .iter()
                .zip(0..)
                .map(|(name, number)| EnumValueDescriptorProto {
                    name: Some((*name).to_owned()),
                    number: Some(number),
                    ..EnumValueDescriptorProto::default()
                })
                .collect(),
            ..EnumDescriptorProto::default()
        };
        let file = FileDescriptorProto {
            name: Some("acme.proto".to_owned()),
            package: Some("acme".to_owned()),
            message_type: vec![event, inner],
            enum_type: vec![level],
            syntax: Some("proto3".to_owned()),
            ..FileDescriptorProto::default()
        };
        FileDescriptorSet { file: vec![file] }.encode_to_vec()
    }

    fn parser() -> Protobuf {
        Protobuf::new(&descriptors(), "acme.Event").unwrap()
    }

    fn event(set: &[(&str, Value)]) -> Vec<u8> {
        let desc = parser().message;
        let mut m = DynamicMessage::new(desc);
        for (name, value) in set {
            m.set_field_by_name(name, value.clone());
        }
        m.encode_to_vec()
    }

    /// An event holding `levels` messages around a last one, which is empty
    /// or holds a string.
    fn nested(levels: usize, empty: bool) -> Vec<u8> {
        let pool = DescriptorPool::decode(descriptors().as_slice()).unwrap();
        let inner = pool.get_message_by_name("acme.Inner").unwrap();
        let mut m = DynamicMessage::new(inner.clone());
        if !empty {
            m.set_field_by_name("a_b", Value::String("leaf".to_owned()));
        }
        for _ in 0..levels {
            let mut up = DynamicMessage::new(inner.clone());
            up.set_field_by_name("child", Value::Message(m));
            m = up;
        }
        event(&[("inner", Value::Message(m))])
    }

    /// The fields an input writes, or the error it gives.
    type Want<'a> = Result<Vec<(&'a str, &'a [u8], Hint)>, &'a str>;

    /// A number reaches the sink as a number, a bool as static text, and the
    /// text is the one a plain sink holds.
    #[test]
    fn numbers_are_written_natively() {
        let counts =
            Value::Map(std::iter::once((MapKey::String("a".to_owned()), Value::I32(1))).collect());
        let full = event(&[
            ("host", Value::String("web01".to_owned())),
            ("n", Value::I64(-7)),
            ("counts", counts),
            ("level", Value::EnumNumber(5)),
            ("raw", Value::Bytes(vec![0, 255].into())),
            ("ratio", Value::F64(0.5)),
            ("ok", Value::Bool(true)),
            ("levels", Value::List(vec![Value::EnumNumber(1)])),
        ]);
        let numbers = crate::sub::formats::format::native_sink::agree(&parser(), &full);
        assert_eq!(
            numbers,
            [
                Number::Int(-7),
                Number::Int(1),
                Number::Int(5),
                Number::Float(0.5),
            ]
        );
        let bool_is_static = {
            let mut out = Fields::new();
            parser().parse(&full, &mut out).unwrap();
            (0..out.len()).any(|i| out.name_at(i) == Some("ok") && out.lent_at(i))
        };
        assert!(bool_is_static);
    }

    #[test]
    fn messages_read_into_fields_or_fail_whole() {
        use Hint::{Bool, Float, Int, Json, Text};
        let pool = DescriptorPool::decode(descriptors().as_slice()).unwrap();
        let inner_desc = pool.get_message_by_name("acme.Inner").unwrap();
        let mut inner = DynamicMessage::new(inner_desc);
        inner.set_field_by_name("a_b", Value::String("x".to_owned()));
        let counts = Value::Map(
            [("b", 2), ("x.y", 3), ("a", 1)]
                .into_iter()
                .map(|(k, v)| (MapKey::String(k.to_owned()), Value::I32(v)))
                .collect(),
        );
        let full = event(&[
            ("host", Value::String("web01".to_owned())),
            ("n", Value::I64(-7)),
            (
                "tags",
                Value::List(vec![
                    Value::String("a".to_owned()),
                    Value::String("b".to_owned()),
                ]),
            ),
            ("inner", Value::Message(inner)),
            ("counts", counts),
            ("level", Value::EnumNumber(2)),
            ("raw", Value::Bytes(vec![0, 255].into())),
            ("ratio", Value::F64(0.5)),
            ("ok", Value::Bool(true)),
            (
                "levels",
                Value::List(vec![Value::EnumNumber(1), Value::EnumNumber(9)]),
            ),
        ]);
        let mut truncated = full.clone();
        truncated.truncate(full.len() - 3);
        let deepest_empty = format!("outer.inner{}", ".child".repeat(62));
        let cases: Vec<(Vec<u8>, Want<'_>)> = vec![
            (
                full,
                Ok(vec![
                    ("outer.host", b"web01", Text),
                    ("outer.n", b"-7", Int),
                    ("outer.tags", b"a", Text),
                    ("outer.tags", b"b", Text),
                    ("outer.inner.a_b", b"x", Text),
                    ("outer.counts.a", b"1", Int),
                    ("outer.counts.b", b"2", Int),
                    ("outer.counts[\"x.y\"]", b"3", Int),
                    ("outer.level", b"WARN", Text),
                    ("outer.raw", &[0, 255], Text),
                    ("outer.ratio", b"0.5", Float),
                    ("outer.ok", b"true", Bool),
                    ("outer.levels", b"INFO", Text),
                    ("outer.levels", b"9", Int),
                ]),
            ),
            (event(&[("n", Value::I64(0))]), Ok(vec![])),
            (
                event(&[("ratio", Value::F64(f64::NEG_INFINITY))]),
                Ok(vec![("outer.ratio", b"-inf", Text)]),
            ),
            // Raw bytes in a field of its own, and base64 in JSON text.
            (
                vec![0x5a, 0x01, 0xff],
                Ok(vec![("outer.blobs", br#"["/w=="]"#, Json)]),
            ),
            (
                vec![0x5a, 0x01, 0xff, 0x5a, 0x01, 0xfe],
                Ok(vec![
                    ("outer.blobs", &[0xff], Text),
                    ("outer.blobs", &[0xfe], Text),
                ]),
            ),
            (Vec::new(), Ok(vec![])),
            (truncated, Err("malformed")),
            (vec![0xff, 0xff, 0xff], Err("malformed")),
            (nested(70, false), Err("limit")),
            (nested(120, false), Err("limit")),
            // The empty message is the 64th container, then the 65th.
            (
                nested(62, true),
                Ok(vec![(deepest_empty.as_str(), b"{}", Json)]),
            ),
            (nested(63, true), Err("limit")),
        ];
        for (input, want) in cases {
            let mut out = Fields::new();
            out.push_prefix("outer.");
            let got = parser().parse(&input, &mut out);
            out.pop_prefix();
            out.field("after", FieldValue::borrowed(b"1", Hint::Int));
            let mut rows: Vec<(String, Vec<u8>, Hint)> = out
                .iter()
                .map(|(n, v)| (n.to_owned(), v.bytes.to_vec(), v.hint))
                .collect();
            assert_eq!(rows.pop().map(|r| r.0), Some("after".to_owned()));
            match (got, want) {
                (Ok(Parsed::Done), Ok(want)) => {
                    let want: Vec<(String, Vec<u8>, Hint)> = want
                        .into_iter()
                        .map(|(n, v, h)| (n.to_owned(), v.to_vec(), h))
                        .collect();
                    assert_eq!(rows, want);
                }
                (Err(ParseError::Malformed { .. }), Err("malformed"))
                | (Err(ParseError::Limit { .. }), Err("limit")) => {
                    assert!(rows.is_empty(), "{rows:?}");
                }
                (got, want) => panic!("{input:x?}: {got:?}, want {want:?}"),
            }
        }
        let deep = nested(60, false);
        let mut out = Fields::new();
        assert!(matches!(parser().parse(&deep, &mut out), Ok(Parsed::Done)));
        assert_eq!(out.len(), 1);
    }

    /// A wire message can't hold a map with no entry, so the value is walked directly.
    #[test]
    fn a_map_value_with_no_entry_is_one_json_field() {
        let pool = DescriptorPool::decode(descriptors().as_slice()).unwrap();
        let counts = pool
            .get_message_by_name("acme.Event")
            .and_then(|event| event.get_field_by_name("counts"))
            .unwrap();
        let mut out = Fields::new();
        let mut tree = Tree::new(&mut out, b"");
        let none = Value::Map(std::collections::HashMap::new());
        let walked = walk(
            &mut tree,
            Some("counts"),
            &none,
            &counts,
            false,
            Naming::Declared,
            false,
        );
        tree.finish(walked).unwrap();
        let rows: Vec<(String, Vec<u8>, Hint)> = out
            .iter()
            .map(|(name, value)| (name.to_owned(), value.bytes.to_vec(), value.hint))
            .collect();
        assert_eq!(rows, [("counts".to_owned(), b"{}".to_vec(), Hint::Json)]);
    }

    #[cfg(feature = "format-otlp")]
    #[test]
    fn otlp_writes_a_double_with_no_number_as_its_json_does() {
        let p = Protobuf::otlp("opentelemetry.proto.common.v1.AnyValue").unwrap();
        for (double, want) in [
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (f64::NAN, "NaN"),
        ] {
            // Field 4, `double_value`, as a fixed64.
            let message = [&[0x21][..], &double.to_le_bytes()].concat();
            let mut out = Fields::new();
            p.parse(&message, &mut out).unwrap();
            let got: Vec<_> = out.iter().map(|(n, v)| (n, v.bytes.to_vec())).collect();
            assert_eq!(got, [("doubleValue", want.as_bytes().to_vec())]);
        }
    }

    /// The checked-in OTLP descriptor set is what protox compiles from the
    /// pinned .proto files. `GRIPPO_WRITE_OTLP=1` rewrites it.
    #[cfg(feature = "format-otlp")]
    #[test]
    fn the_otlp_schema_compiles_from_the_pinned_protos() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let protos = root.join("../../proto/opentelemetry-proto");
        let files = [
            "common/v1/common.proto",
            "resource/v1/resource.proto",
            "logs/v1/logs.proto",
        ]
        .map(|f| format!("opentelemetry/proto/{f}"));
        let built = protox::Compiler::new([&protos])
            .unwrap()
            .include_imports(true)
            .include_source_info(false)
            .open_files(files)
            .unwrap()
            .encode_file_descriptor_set();
        if std::env::var_os("GRIPPO_WRITE_OTLP").is_some() {
            std::fs::write(root.join("src/sub/framing/frame/otlp_logs.binpb"), &built).unwrap();
        }
        assert!(
            built == crate::sub::framing::frame::OTLP_LOGS,
            "regenerate with GRIPPO_WRITE_OTLP=1"
        );
        let record = Protobuf::otlp("opentelemetry.proto.logs.v1.LogRecord").unwrap();
        assert_eq!(record.name(), "otlp");
        assert!(matches!(
            Protobuf::otlp("acme.Event"),
            Err(ProtobufError::NoMessage(_))
        ));
    }

    #[test]
    fn bad_config_is_refused() {
        use ::base64::Engine;
        assert!(matches!(
            Protobuf::new(b"\xff\xff", "acme.Event"),
            Err(ProtobufError::Descriptor(_))
        ));
        assert!(matches!(
            Protobuf::new(&descriptors(), "acme.Nope"),
            Err(ProtobufError::NoMessage(_))
        ));
        assert_eq!(parser().message(), "acme.Event");

        // The same through config: name, descriptors in base64, message.
        let encoded = ::base64::engine::general_purpose::STANDARD.encode(descriptors());
        let lines: Vec<u8> = encoded
            .as_bytes()
            .chunks(76)
            .flat_map(|line| [line, &b"\n"[..]].concat())
            .collect();
        let wrapped = String::from_utf8_lossy(&lines).into_owned();
        let config = |descriptors: &str, message: &str| ProtobufConfig {
            descriptors: descriptors.to_owned(),
            message: message.to_owned(),
        };
        for text in [&encoded, &wrapped] {
            let built = Protobuf::from_config("protobuf:acme", &config(text, "acme.Event"));
            assert_eq!(built.unwrap().message(), "acme.Event");
        }
        let refused = [
            ("protobuf", config("%%%", "acme.Event"), "Descriptor"),
            ("protobuf", config(&encoded, "acme.Nope"), "NoMessage"),
            ("protobuff:x", config(&encoded, "acme.Event"), "Name"),
            #[cfg(feature = "format-otlp")]
            ("otlp", config(&encoded, "acme.Event"), "BuiltIn"),
        ];
        for (name, config, want) in refused {
            let got = Protobuf::from_config(name, &config).unwrap_err();
            assert!(format!("{got:?}").starts_with(want), "{name}: {got:?}");
        }
    }
}
