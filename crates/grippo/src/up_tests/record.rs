// Project:   grippo
// File:      crates/grippo/src/up_tests/record.rs
// Purpose:   Records read from fields the ndjson parser wrote
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::record::{Miss, Record};

/// The fields NDJSON writes for `record`.
fn ndjson(record: &[u8]) -> crate::parse::Fields<'_> {
    use crate::format::ndjson::Ndjson;
    use crate::parse::{Fields, Parsed, Parser};

    let mut fields = Fields::new();
    assert!(matches!(
        Ndjson::new().parse(record, &mut fields),
        Ok(Parsed::Done)
    ));
    fields
}

#[cfg(feature = "format-ndjson")]
#[test]
fn a_dotted_key_and_a_nested_key_read_back_apart() {
    let record = br#"{"a.b":1,"a":{"b":2},"labels":{"app.kind":"web","x[0]":"i"},"q\"t":3}"#;
    let fields = ndjson(record);
    let names: Vec<&str> = fields.iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        [
            r#"["a.b"]"#,
            "a.b",
            r#"labels["app.kind"]"#,
            r#"labels["x[0]"]"#,
            r#"["q\"t"]"#,
        ]
    );
    let fields = &fields;
    let cases: &[(&[&str], &str)] = &[
        (&["a.b"], "1"),
        (&["a", "b"], "2"),
        (&["labels", "app.kind"], "web"),
        (&["labels", "x[0]"], "i"),
        (&["q\"t"], "3"),
    ];
    for &(path, want) in cases {
        let at = fields.find(path);
        assert_eq!(
            at.and_then(|at| fields.text(at)).as_deref(),
            Ok(want),
            "{path:?}"
        );
    }
    assert_eq!(fields.find(&["a", "b.c"]), Err(Miss::MissingField));

    #[cfg(feature = "expr")]
    {
        use crate::expr::{Outcome, Program};

        let rules = [
            ("has(a.b) && a.b == 2", Outcome::True),
            (r#"a["b"] == 2"#, Outcome::True),
            (r#"labels["app.kind"] == "web""#, Outcome::True),
            (r"has(labels.app)", Outcome::False),
        ];
        for (rule, want) in rules {
            let program = Program::compile(rule).expect(rule);
            assert_eq!(program.eval_record(fields), want, "{rule}");
            assert_eq!(program.eval(record), want, "{rule} on the JSON");
        }
    }
}

#[cfg(feature = "format-ndjson")]
mod ndjson_round_trip {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use serde_json::Value;

    use super::{Record, ndjson};
    use crate::path::Path;

    /// A key drawn to hold the bytes a path reads, and plain letters.
    fn key() -> impl Strategy<Value = String> {
        "[ab.\\[\\]\"]{1,4}"
    }

    fn object() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<i32>().prop_map(Value::from),
            "[a-z]{0,3}".prop_map(Value::from),
            any::<bool>().prop_map(Value::from),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop::collection::btree_map(key(), inner, 1..4)
                .prop_map(|map: BTreeMap<String, Value>| Value::Object(map.into_iter().collect()))
        })
        .prop_filter("an object at the root", Value::is_object)
    }

    /// Every scalar with the keys down to it.
    fn leaves(value: &Value, keys: &mut Vec<String>, out: &mut Vec<(Vec<String>, String)>) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    keys.push(k.clone());
                    leaves(v, keys, out);
                    keys.pop();
                }
            }
            Value::String(s) => out.push((keys.clone(), s.clone())),
            other => out.push((keys.clone(), other.to_string())),
        }
    }

    proptest! {
        #[test]
        fn every_value_reads_back_by_its_keys(value in object()) {
            let record = serde_json::to_vec(&value).expect("a value writes");
            let fields = ndjson(&record);
            let mut want = Vec::new();
            leaves(&value, &mut Vec::new(), &mut want);
            prop_assert_eq!(fields.len(), want.len());
            for ((name, _), (keys, _)) in fields.iter().zip(&want) {
                prop_assert_eq!(Path::parse(name), Path::from_keys(keys.clone()), "{}", name);
            }
            let fields = &fields;
            for (keys, text) in &want {
                let got = fields.find(keys).and_then(|at| fields.text(at));
                prop_assert_eq!(got.as_deref(), Ok(text.as_str()), "{:?}", keys);
            }
        }
    }
}
