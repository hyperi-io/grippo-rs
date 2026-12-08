// Project:   grippo
// File:      crates/grippo/src/up_tests/native_numbers.rs
// Purpose:   A number a parser holds as a number crosses the driver's sinks as one
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A native number written under a `field` hop goes through a capture, and
//! one written from a rewritten value goes through a promote. Both must hand
//! the caller's sink the number, with the text a plain sink would hold.

use std::sync::Arc;

use crate::format::{ndjson::Ndjson, yaml::Yaml};
use crate::number::{Number, NumberText, number_from_hint};
use crate::parse::{FieldSink, FieldValue, Hint, ParsePlan, Parsers, PrefixStack, SinkMark};

/// A sink that keeps each field's name and text, and which of them arrived as
/// a number.
#[derive(Default)]
struct Recorder {
    names: PrefixStack,
    fields: Vec<(String, Vec<u8>, Hint)>,
    numbers: Vec<(String, Number)>,
}

impl<'a> FieldSink<'a> for Recorder {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        let full = self.names.with_full(name, str::to_owned);
        self.fields
            .push((full, value.bytes.into_owned(), value.hint));
    }

    fn number(&mut self, name: &str, number: Number) {
        let full = self.names.with_full(name, str::to_owned);
        self.numbers.push((full, number));
        let mut text = NumberText::new();
        let bytes = text.write(number).to_vec();
        self.field(name, FieldValue::owned(bytes, number.hint()));
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.names.push(prefix);
    }

    fn pop_prefix(&mut self) {
        self.names.pop();
    }

    fn mark(&self) -> SinkMark {
        SinkMark(self.fields.len())
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.fields.truncate(mark.0);
        let kept: Vec<&str> = self.fields.iter().map(|(n, ..)| n.as_str()).collect();
        self.numbers
            .retain(|(name, _)| kept.contains(&name.as_str()));
    }
}

/// What `input` writes under `chain`.
fn run(chain: &str, input: &str) -> Recorder {
    let mut parsers = Parsers::new();
    parsers.register(Arc::new(Ndjson::new())).unwrap();
    parsers.register(Arc::new(Yaml::new())).unwrap();
    let plan = ParsePlan::from_chain(chain, &parsers).unwrap();
    let mut sink = Recorder::default();
    plan.parse(input.as_bytes(), &mut sink);
    sink
}

/// The numbers a sink got as numbers, in write order.
fn numbers(sink: &Recorder) -> Vec<Number> {
    sink.numbers.iter().map(|(_, n)| *n).collect()
}

#[test]
fn a_native_number_reaches_the_sink_under_a_field_hop_and_an_each_hop() {
    // A string with an escape is a rewritten value, so a promote carries it.
    // One with none is the input's own bytes.
    let cases = [
        (
            r#"ndjson > field("doc") : yaml"#,
            r#"{"doc":"n: 5\nf: 1.5\ns: text\n"}"#,
            vec![Number::Int(5), Number::Float(1.5)],
        ),
        (
            r#"ndjson > field("doc") : yaml"#,
            r#"{"doc":"n: 5"}"#,
            vec![Number::Int(5)],
        ),
        (
            "ndjson > each:yaml",
            r#"{"a":"x: 1","b":"y: 2.5"}"#,
            vec![Number::Int(1), Number::Float(2.5)],
        ),
    ];
    for (chain, input, want) in cases {
        let sink = run(chain, input);
        assert_eq!(numbers(&sink), want, "{chain} {input}");
        // Each number's text is the one a plain sink holds.
        for (name, number) in &sink.numbers {
            let (_, bytes, hint) = sink.fields.iter().find(|(n, ..)| n == name).unwrap();
            assert_eq!(number_from_hint(bytes, *hint), Some(*number), "{name}");
        }
    }
}

#[test]
fn a_hop_that_fails_leaves_none_of_its_numbers() {
    // The inner document nests past the tree's depth cap after `a` is written.
    let deep = format!("a: 1\\nb: {}1{}\\n", "[".repeat(70), "]".repeat(70));
    let input = format!(r#"{{"doc":"{deep}"}}"#);
    let sink = run(r#"ndjson > field("doc") : yaml"#, &input);
    assert!(sink.numbers.is_empty(), "{:?}", sink.numbers);
}
