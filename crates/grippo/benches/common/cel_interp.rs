// Project:   grippo
// File:      crates/grippo/benches/common/cel_interp.rs
// Purpose:   A CEL filter on a raw JSON record through the cel crate's interpreter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! [`Interp`] is what a developer without grippo writes against the cel crate. The standard
//! `Env` is built once and the `Program` compiled once, as the cel README shows. Each record
//! gets a `Context` over that `Env`, and each top-level member the program names is read with
//! sonic-rs, parsed with `serde_json` and bound as a cel `Value`, as scalo's tier 2 binds it.
//!
//! `examples/instr_one.rs` and `examples/instr_set.rs` count it against the lowered program,
//! and `benches/expr.rs` times it.

#![allow(
    dead_code,
    reason = "the instruction examples and the Criterion bench each use their own part"
)]
#![allow(
    clippy::expect_used,
    reason = "a filter that fails to compile is a bench bug"
)]

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value as Json;

/// A JSON value as the cel value the interpreter reads.
fn json_to_cel(json: &Json) -> cel::Value {
    match json {
        Json::Null => cel::Value::Null,
        Json::Bool(b) => cel::Value::Bool(*b),
        Json::Number(n) => n.as_i64().map_or_else(
            || {
                n.as_u64().map_or_else(
                    || cel::Value::Float(n.as_f64().unwrap_or(0.0)),
                    cel::Value::UInt,
                )
            },
            cel::Value::Int,
        ),
        Json::String(s) => cel::Value::String(s.clone().into()),
        Json::Array(a) => cel::Value::List(a.iter().map(json_to_cel).collect::<Vec<_>>().into()),
        Json::Object(o) => {
            let map: HashMap<cel::objects::Key, cel::Value> = o
                .iter()
                .map(|(k, v)| (k.clone().into(), json_to_cel(v)))
                .collect();
            cel::Value::Map(map.into())
        }
    }
}

/// JSON text read straight to a cel value, with no `serde_json` tree between.
struct Direct(cel::Value);

impl<'de> serde::Deserialize<'de> for Direct {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> serde::de::Visitor<'de> for Read {
            type Value = Direct;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_unit<E>(self) -> Result<Direct, E> {
                Ok(Direct(cel::Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Direct, E> {
                Ok(Direct(cel::Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Direct, E> {
                Ok(Direct(cel::Value::Int(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Direct, E> {
                let int = i64::try_from(v).map(cel::Value::Int);
                Ok(Direct(int.unwrap_or(cel::Value::UInt(v))))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Direct, E> {
                Ok(Direct(cel::Value::Float(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Direct, E> {
                Ok(Direct(v.into()))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Direct, A::Error> {
                let mut list = Vec::new();
                while let Some(Direct(v)) = seq.next_element()? {
                    list.push(v);
                }
                Ok(Direct(cel::Value::List(list.into())))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Direct, A::Error> {
                let mut out: HashMap<cel::objects::Key, cel::Value> = HashMap::new();
                while let Some((key, Direct(v))) = map.next_entry::<String, Direct>()? {
                    out.insert(key.into(), v);
                }
                Ok(Direct(cel::Value::Map(out.into())))
            }
        }
        de.deserialize_any(Read)
    }
}

/// A compiled filter and the top-level members of a record it reads.
pub struct Interp {
    env: Arc<cel::Env>,
    program: cel::Program,
    roots: Vec<String>,
}

impl Interp {
    /// Compile `text`, taking the members it names from the program itself.
    pub fn new(text: &str) -> Self {
        let env = Arc::new(cel::Env::stdlib());
        let program = env.compile(text).expect("cel parses the filter");
        let roots = program
            .references()
            .variables()
            .into_iter()
            .map(str::to_owned)
            .collect();
        Self {
            env,
            program,
            roots,
        }
    }

    /// Whether the filter holds on `json`. A member the record lacks is left unbound, so the
    /// filter errors and doesn't hold.
    pub fn matches(&self, json: &[u8]) -> bool {
        let mut context = cel::Context::with_env(Arc::clone(&self.env));
        for root in &self.roots {
            if let Ok(lazy) = sonic_rs::get_from_slice(json, [root.as_str()])
                && let Ok(value) = serde_json::from_str::<Json>(lazy.as_raw_str())
            {
                context.add_variable_from_value(root.as_str(), json_to_cel(&value));
            }
        }
        matches!(self.program.execute(&context), Ok(cel::Value::Bool(true)))
    }

    /// [`Self::matches`] with each member read by sonic-rs straight to its cel value.
    pub fn matches_direct(&self, json: &[u8]) -> bool {
        let mut context = cel::Context::with_env(Arc::clone(&self.env));
        for root in &self.roots {
            if let Ok(lazy) = sonic_rs::get_from_slice(json, [root.as_str()])
                && let Ok(Direct(value)) = sonic_rs::from_str(lazy.as_raw_str())
            {
                context.add_variable_from_value(root.as_str(), value);
            }
        }
        matches!(self.program.execute(&context), Ok(cel::Value::Bool(true)))
    }
}
