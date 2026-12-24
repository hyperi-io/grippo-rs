// Project:   grippo
// File:      crates/grippo/src/sub/record/record/fields/json_tests.rs
// Purpose:   Tests for Fields::write_json
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `Fields::write_json` over names and values it writes, names and values it
//! can't, and every record a stock chain parses out of the corpus.

use std::borrow::Cow;

use proptest::prelude::*;

use super::FieldsJsonError;
use crate::Value;
use crate::sub::record::number::{Number, NumberReading};
use crate::sub::record::parse::{FieldSink, FieldValue, Fields, Hint};
use crate::sub::record::path::{keys, push_key};
use crate::sub::record::record::Record;

pub(super) fn put(fields: &mut Fields<'static>, name: &str, bytes: impl Into<Vec<u8>>, hint: Hint) {
    fields.field(name, FieldValue::owned(bytes.into(), hint));
}

/// Marks another element of `name` before the next field, as the XML parser does.
pub(super) fn again(fields: &mut Fields<'_>, name: &str) {
    fields.push_prefix(name);
    fields.repeat();
    fields.pop_prefix();
}

enum Want {
    /// This text exactly.
    Json(&'static str),
    Error(FieldsJsonError),
    /// An object, whatever it holds.
    Object,
}

type Build = fn(&mut Fields<'static>);

struct Case {
    name: &'static str,
    reading: NumberReading,
    build: Build,
    want: Want,
}

const EXACT: NumberReading = NumberReading::Exact;
const CEL: NumberReading = NumberReading::Cel;

fn case(name: &'static str, reading: NumberReading, build: Build, want: Want) -> Case {
    Case {
        name,
        reading,
        build,
        want,
    }
}

/// Names whose keys come back apart, or are empty, or are spelled two ways.
fn regrouped() -> Vec<Case> {
    use Hint::{Int, Text};
    let clash = |field| Want::Error(FieldsJsonError::Clash { field });
    vec![
        case(
            "a first key that comes back after another",
            EXACT,
            |f| {
                put(f, "a.x", "1", Text);
                put(f, "b", "2", Text);
                put(f, "a.y", "3", Text);
            },
            Want::Json(r#"{"a":{"x":"1","y":"3"},"b":"2"}"#),
        ),
        case(
            "a deeper name, then a shallower one",
            EXACT,
            |f| {
                put(f, "a.b.c", "1", Text);
                put(f, "a.d", "2", Text);
            },
            Want::Json(r#"{"a":{"b":{"c":"1"},"d":"2"}}"#),
        ),
        case(
            "names that share bytes and not a key",
            EXACT,
            |f| {
                put(f, "ab.c", "1", Text);
                put(f, "a.c", "2", Text);
                put(f, "a.bc", "3", Text);
                put(f, "a.b", "4", Text);
            },
            Want::Json(r#"{"ab":{"c":"1"},"a":{"c":"2","bc":"3","b":"4"}}"#),
        ),
        case(
            "a flattened list of objects",
            EXACT,
            |f| {
                put(f, "items.id", "1", Int);
                put(f, "items.name", "x", Text);
                put(f, "items.id", "2", Int);
                put(f, "items.name", "y", Text);
            },
            Want::Json(r#"{"items":{"id":[1,2],"name":["x","y"]}}"#),
        ),
        case(
            "a quoted key between plain ones under one parent",
            EXACT,
            |f| {
                put(f, r#"a["b.c"].d"#, "1", Text);
                put(f, r#"a["b.c"].e"#, "2", Text);
                put(f, "a.f", "3", Text);
            },
            Want::Json(r#"{"a":{"b.c":{"d":"1","e":"2"},"f":"3"}}"#),
        ),
        case(
            "a trailing dot is an empty key",
            EXACT,
            |f| put(f, "a.", "1", Text),
            Want::Json(r#"{"a":{"":"1"}}"#),
        ),
        case(
            "a doubled dot is an empty key between",
            EXACT,
            |f| put(f, "a..b", "1", Text),
            Want::Json(r#"{"a":{"":{"b":"1"}}}"#),
        ),
        case(
            "a leading dot is an empty first key",
            EXACT,
            |f| put(f, ".a", "1", Text),
            Want::Json(r#"{"":{"a":"1"}}"#),
        ),
        case(
            "a lone dot is two empty keys",
            EXACT,
            |f| put(f, ".", "1", Text),
            Want::Json(r#"{"":{"":"1"}}"#),
        ),
        case(
            "two empty keys spelled plain and quoted are one name",
            EXACT,
            |f| {
                put(f, ".", "1", Text);
                put(f, r#"[""]."#, "2", Text);
            },
            Want::Json(r#"{"":{"":["1","2"]}}"#),
        ),
        case(
            "a quoted key after a name through an empty key",
            EXACT,
            |f| {
                put(f, "a..x", "1", Text);
                put(f, r#"a.["x"]"#, "2", Text);
            },
            Want::Json(r#"{"a":{"":{"x":"1"},"x":"2"}}"#),
        ),
        case(
            "a repeat of two empty keys after another name",
            EXACT,
            |f| {
                put(f, ".", "1", Text);
                put(f, "z", "0", Text);
                again(f, ".");
                put(f, ".", "2", Text);
            },
            Want::Json(r#"{"":{"":["1","2"]},"z":"0"}"#),
        ),
        case(
            "a bare bracket after a quoted key is the next key",
            EXACT,
            |f| put(f, r#"[""]["#, "1", Text),
            Want::Json(r#"{"":{"[":"1"}}"#),
        ),
        case(
            "a value between children made before and after it",
            EXACT,
            |f| {
                put(f, "x.@a", "1", Text);
                put(f, "y", "2", Text);
                put(f, "x", "3", Text);
                put(f, "x.@b", "4", Text);
            },
            Want::Json(r##"{"x":{"@a":"1","#text":"3","@b":"4"},"y":"2"}"##),
        ),
        case(
            "an empty first key spelled plain beside a name below it",
            EXACT,
            |f| {
                put(f, "", "1", Text);
                put(f, r#"[""]."#, "2", Text);
            },
            Want::Json(r##"{"":{"#text":"1","":"2"}}"##),
        ),
        case(
            "a name written in two spellings with a name below it",
            EXACT,
            |f| {
                put(f, "a", "1", Text);
                put(f, r#"["a"]"#, "2", Text);
                put(f, "a.b", "3", Text);
            },
            clash(0),
        ),
    ]
}

/// Names a parser marked as repeated elements, and marks that change nothing.
fn repeated() -> Vec<Case> {
    use Hint::Text;
    let clash = |field| Want::Error(FieldsJsonError::Clash { field });
    vec![
        case(
            "each element of a repeated name is one object",
            EXACT,
            |f| {
                put(f, "D.@Name", "a", Text);
                put(f, "D", "1", Text);
                again(f, "D");
                put(f, "D.@Name", "b", Text);
                put(f, "D", "2", Text);
            },
            Want::Json(r##"{"D":[{"@Name":"a","#text":"1"},{"@Name":"b","#text":"2"}]}"##),
        ),
        case(
            "the same names with no mark",
            EXACT,
            |f| {
                put(f, "D.@Name", "a", Text);
                put(f, "D", "1", Text);
                put(f, "D.@Name", "b", Text);
                put(f, "D", "2", Text);
            },
            clash(1),
        ),
        case(
            "an element with no names below it is its value",
            EXACT,
            |f| {
                put(f, "D.@Name", "a", Text);
                put(f, "D", "1", Text);
                again(f, "D");
                put(f, "D", "2", Text);
            },
            Want::Json(r##"{"D":[{"@Name":"a","#text":"1"},"2"]}"##),
        ),
        case(
            "a repeat and a quoted key below a parent past the scanned children",
            EXACT,
            |f| {
                for i in 0..20 {
                    put(f, &format!("r.k{i}"), i.to_string(), Text);
                }
                again(f, "r.k3");
                put(f, "r.k3", "x", Text);
                put(f, r#"r["a.b"]"#, "q", Text);
            },
            Want::Json(
                r#"{"r":{"k0":"0","k1":"1","k2":"2","k3":["3","x"],"k4":"4","k5":"5","k6":"6","k7":"7","k8":"8","k9":"9","k10":"10","k11":"11","k12":"12","k13":"13","k14":"14","k15":"15","k16":"16","k17":"17","k18":"18","k19":"19","a.b":"q"}}"#,
            ),
        ),
        case(
            "a repeated parent keeps its children apart",
            EXACT,
            |f| {
                put(f, "r.a.b", "1", Text);
                again(f, "r.a");
                put(f, "r.a.b", "2", Text);
                again(f, "r.a");
                put(f, "r.a.c", "3", Text);
            },
            Want::Json(r#"{"r":{"a":[{"b":"1"},{"b":"2"},{"c":"3"}]}}"#),
        ),
        case(
            "a repeat after another name joins the first element's key",
            EXACT,
            |f| {
                put(f, "r.a.x", "1", Text);
                put(f, "r.b", "2", Text);
                again(f, "r.a");
                put(f, "r.a.x", "3", Text);
            },
            Want::Json(r#"{"r":{"a":[{"x":"1"},{"x":"3"}],"b":"2"}}"#),
        ),
        case(
            "a repeat inside a repeated element",
            EXACT,
            |f| {
                put(f, "r.a.b", "1", Text);
                again(f, "r.a.b");
                put(f, "r.a.b", "2", Text);
                again(f, "r.a");
                put(f, "r.a.b", "3", Text);
            },
            Want::Json(r#"{"r":{"a":[{"b":["1","2"]},{"b":"3"}]}}"#),
        ),
        case(
            "a repeated root key and a quoted one",
            EXACT,
            |f| {
                put(f, r#"a["b.c"].@k"#, "1", Text);
                again(f, r#"a["b.c"]"#);
                put(f, r#"a["b.c"].@k"#, "2", Text);
                again(f, "a");
                put(f, "a.d", "3", Text);
            },
            Want::Json(r#"{"a":[{"b.c":[{"@k":"1"},{"@k":"2"}]},{"d":"3"}]}"#),
        ),
        case(
            "a mark before the first element of its name",
            EXACT,
            |f| {
                again(f, "a");
                put(f, "a.x", "1", Text);
            },
            Want::Json(r#"{"a":{"x":"1"}}"#),
        ),
        case(
            "a mark that ends inside a key",
            EXACT,
            |f| {
                put(f, "D.@Name", "a", Text);
                put(f, "D", "1", Text);
                again(f, "D.@Na");
                put(f, "D.@Name", "b", Text);
                put(f, "D", "2", Text);
            },
            clash(1),
        ),
    ]
}

fn nested(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

fn cases() -> Vec<Case> {
    [
        names(),
        regrouped(),
        repeated(),
        values(),
        shared_keys(),
        deep_keys(),
        bad_values(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn names() -> Vec<Case> {
    use Hint::{Bool, Int, Text};
    vec![
        case("an empty record", EXACT, |_| {}, Want::Json("{}")),
        case(
            "a flat field",
            EXACT,
            |f| put(f, "host", "web-1", Text),
            Want::Json(r#"{"host":"web-1"}"#),
        ),
        case(
            "dotted names nest, in first-written order",
            EXACT,
            |f| {
                put(f, "z", "1", Text);
                put(f, "a.b", "1", Int);
                put(f, "a.c", "x", Text);
                put(f, "d", "true", Bool);
            },
            Want::Json(r#"{"z":"1","a":{"b":1,"c":"x"},"d":true}"#),
        ),
        case(
            "a name written twice is a list",
            EXACT,
            |f| {
                put(f, "tag", "a", Text);
                put(f, "tag", "b", Text);
            },
            Want::Json(r#"{"tag":["a","b"]}"#),
        ),
        case(
            "a list inside an object, its values apart",
            EXACT,
            |f| {
                put(f, "x.tag", "a", Text);
                put(f, "y", "1", Text);
                put(f, "x.tag", "b", Text);
            },
            Want::Json(r#"{"x":{"tag":["a","b"]},"y":"1"}"#),
        ),
        case(
            "a quoted key holds a dot",
            EXACT,
            |f| put(f, r#"labels["app.kind"]"#, "v", Text),
            Want::Json(r#"{"labels":{"app.kind":"v"}}"#),
        ),
        case(
            "two spellings of a key are one object",
            EXACT,
            |f| {
                put(f, "a.b", "1", Text);
                put(f, r#"["a"].c"#, "2", Text);
            },
            Want::Json(r#"{"a":{"b":"1","c":"2"}}"#),
        ),
        case(
            "a key with a quote and a control byte is escaped",
            EXACT,
            |f| {
                let mut name = String::new();
                push_key(&mut name, "say \"hi\"\n");
                put(f, &name, "v", Text);
            },
            Want::Json(r#"{"say \"hi\"\n":"v"}"#),
        ),
        case(
            "a bracket that quotes nothing is part of its key",
            EXACT,
            |f| {
                put(f, "a[0]", "x", Text);
                put(f, "b[0].c", "y", Text);
            },
            Want::Json(r#"{"a[0]":"x","b[0]":{"c":"y"}}"#),
        ),
    ]
}

fn values() -> Vec<Case> {
    use Hint::{Bool, Float, Int, Ip, Json, Timestamp};
    vec![
        case(
            "a Json field is its JSON",
            EXACT,
            |f| put(f, "j", r#"{"x":[1,2]}"#, Json),
            Want::Json(r#"{"j":{"x":[1,2]}}"#),
        ),
        case(
            "white space around a Json value is dropped",
            EXACT,
            |f| put(f, "j", " [1] \n", Json),
            Want::Json(r#"{"j":[1]}"#),
        ),
        case(
            "Json fields written twice are a list",
            EXACT,
            |f| {
                put(f, "j", "1", Json);
                put(f, "j", r#"{"a":2}"#, Json);
            },
            Want::Json(r#"{"j":[1,{"a":2}]}"#),
        ),
        case(
            "an Int past u64 keeps its digits",
            EXACT,
            |f| put(f, "n", "123456789012345678901234567890", Int),
            Want::Json(r#"{"n":123456789012345678901234567890}"#),
        ),
        case(
            "an Int with a sign and leading zeros",
            EXACT,
            |f| put(f, "n", "-007", Int),
            Want::Json(r#"{"n":-7}"#),
        ),
        case(
            "an Int that isn't a number is a string",
            EXACT,
            |f| put(f, "n", "x", Int),
            Want::Json(r#"{"n":"x"}"#),
        ),
        case(
            "a Float as spelled under Exact",
            EXACT,
            |f| put(f, "f", "1e2", Float),
            Want::Json(r#"{"f":1e2}"#),
        ),
        case(
            "a Float as the double under Cel",
            CEL,
            |f| put(f, "f", "1e2", Float),
            Want::Json(r#"{"f":100.0}"#),
        ),
        case(
            "negative zero as spelled under Exact",
            EXACT,
            |f| put(f, "f", "-0", Float),
            Want::Json(r#"{"f":-0}"#),
        ),
        case(
            "negative zero as the double under Cel",
            CEL,
            |f| put(f, "f", "-0", Float),
            Want::Json(r#"{"f":-0.0}"#),
        ),
        case(
            "a Float that isn't a JSON number is written as its value",
            EXACT,
            |f| put(f, "f", ".5", Float),
            Want::Json(r#"{"f":0.5}"#),
        ),
        case(
            "a Float that isn't a number is a string",
            EXACT,
            |f| put(f, "f", "x", Float),
            Want::Json(r#"{"f":"x"}"#),
        ),
        case(
            "Bool, and a Bool that isn't",
            EXACT,
            |f| {
                put(f, "b", "false", Bool);
                put(f, "c", "yes", Bool);
            },
            Want::Json(r#"{"b":false,"c":"yes"}"#),
        ),
        case(
            "Ip and Timestamp are strings",
            EXACT,
            |f| {
                put(f, "ip", "10.0.0.1", Ip);
                put(f, "t", "2026-12-11T00:00:00Z", Timestamp);
            },
            Want::Json(r#"{"ip":"10.0.0.1","t":"2026-12-11T00:00:00Z"}"#),
        ),
        case(
            "numbers a parser wrote as numbers",
            EXACT,
            |f| {
                f.number("n", Number::Int(-5));
                f.number("u", Number::UInt(u64::MAX));
                f.number("f", Number::Float(1.5));
            },
            Want::Json(r#"{"n":-5,"u":18446744073709551615,"f":1.5}"#),
        ),
        case(
            "a native NaN and infinities are strings under Exact",
            EXACT,
            non_finite_native,
            Want::Json(NON_FINITE_NATIVE),
        ),
        case(
            "a native NaN and infinities are strings under Cel",
            CEL,
            non_finite_native,
            Want::Json(NON_FINITE_NATIVE),
        ),
        case(
            "native non-finite floats in a list",
            EXACT,
            |f| {
                f.number("f", Number::Float(f64::NAN));
                f.number("f", Number::Float(f64::NEG_INFINITY));
                f.number("f", Number::Float(2.5));
            },
            Want::Json(r#"{"f":["NaN","-Infinity",2.5]}"#),
        ),
        case(
            "Float text that is no finite number is that text under Exact",
            EXACT,
            non_finite_text,
            Want::Json(NON_FINITE_TEXT),
        ),
        case(
            "Float text that is no finite number is that text under Cel",
            CEL,
            non_finite_text,
            Want::Json(NON_FINITE_TEXT),
        ),
    ]
}

fn non_finite_native(f: &mut Fields<'static>) {
    f.number("nan", Number::Float(f64::NAN));
    f.number("inf", Number::Float(f64::INFINITY));
    f.number("neg", Number::Float(f64::NEG_INFINITY));
}

const NON_FINITE_NATIVE: &str = r#"{"nan":"NaN","inf":"Infinity","neg":"-Infinity"}"#;

fn non_finite_text(f: &mut Fields<'static>) {
    for (name, text) in [
        ("nan", "NaN"),
        ("inf", "inf"),
        ("neg", "-inf"),
        ("word", "Infinity"),
        ("big", "1e999"),
        ("small", "-1e999"),
    ] {
        put(f, name, text, Hint::Float);
    }
}

const NON_FINITE_TEXT: &str =
    r#"{"nan":"NaN","inf":"inf","neg":"-inf","word":"Infinity","big":"1e999","small":"-1e999"}"#;

fn shared_keys() -> Vec<Case> {
    use Hint::{Int, Json, Text};
    let clash = |field| Want::Error(FieldsJsonError::Clash { field });
    vec![
        case(
            "a name below a value that precedes it is written beside it",
            EXACT,
            |f| {
                put(f, "x", "v", Text);
                put(f, "x.@a", "1", Text);
            },
            Want::Json(r##"{"x":{"#text":"v","@a":"1"}}"##),
        ),
        case(
            "a name below a value that follows it is written beside it",
            EXACT,
            |f| {
                put(f, "x.@a", "1", Text);
                put(f, "x", "v", Text);
            },
            Want::Json(r##"{"x":{"@a":"1","#text":"v"}}"##),
        ),
        case(
            "the value goes between the keys written before and after it",
            EXACT,
            |f| {
                put(f, "x.@a", "1", Text);
                put(f, "x", "v", Text);
                put(f, "x.@b", "2", Text);
            },
            Want::Json(r##"{"x":{"@a":"1","#text":"v","@b":"2"}}"##),
        ),
        case(
            "a value and names below it inside an object",
            EXACT,
            |f| {
                put(f, "a.x", "v", Text);
                put(f, "a.x.@id", "1", Text);
                put(f, "a.y", "2", Text);
            },
            Want::Json(r##"{"a":{"x":{"#text":"v","@id":"1"},"y":"2"}}"##),
        ),
        case(
            "a Json value beside names below it",
            EXACT,
            |f| {
                put(f, "x", r#"{"k":1}"#, Json);
                put(f, "x.@a", "1", Text);
            },
            Want::Json(r##"{"x":{"#text":{"k":1},"@a":"1"}}"##),
        ),
        case(
            "an Int beside names below it",
            EXACT,
            |f| {
                put(f, "x", "5", Int);
                put(f, "x.@a", "1", Text);
            },
            Want::Json(r##"{"x":{"#text":5,"@a":"1"}}"##),
        ),
        case(
            "a value beside names below it, two levels down",
            EXACT,
            |f| {
                put(f, "x", "v", Text);
                put(f, "x.@a", "1", Text);
                put(f, "x.@a.b", "2", Text);
            },
            Want::Json(r##"{"x":{"#text":"v","@a":{"#text":"1","b":"2"}}}"##),
        ),
        case(
            "a value and names below it spelled two ways",
            EXACT,
            |f| {
                put(f, r#"["x"]"#, "v", Text);
                put(f, "x.@a", "1", Text);
            },
            Want::Json(r##"{"x":{"#text":"v","@a":"1"}}"##),
        ),
        case(
            "a name written twice with names below it",
            EXACT,
            |f| {
                put(f, "a", "1", Text);
                put(f, "a", "2", Text);
                put(f, "a.b", "3", Text);
            },
            clash(0),
        ),
        case(
            "a name below a value that is itself #text",
            EXACT,
            |f| {
                put(f, "x", "v", Text);
                put(f, "x.#text", "w", Text);
            },
            clash(0),
        ),
        case(
            "a value and #text below it, the value second",
            EXACT,
            |f| {
                put(f, "x.#text", "w", Text);
                put(f, "x", "v", Text);
            },
            clash(1),
        ),
        case(
            "a name 63 keys deep with a name below it",
            EXACT,
            |f| {
                put(f, &["k"; 63].join("."), "v", Text);
                put(f, &format!("{}.@a", ["k"; 63].join(".")), "1", Text);
            },
            Want::Object,
        ),
        case(
            "a name 64 keys deep with a name below it",
            EXACT,
            |f| {
                put(f, &["k"; 64].join("."), "v", Text);
                put(f, &format!("{}.@a", ["k"; 64].join(".")), "1", Text);
            },
            Want::Error(FieldsJsonError::TooDeep),
        ),
    ]
}

fn deep_keys() -> Vec<Case> {
    use Hint::Text;
    vec![
        case(
            "a name 64 keys deep",
            EXACT,
            |f| put(f, &["k"; 64].join("."), "v", Text),
            Want::Object,
        ),
        case(
            "a list in a name 63 keys deep",
            EXACT,
            |f| (0..2).for_each(|_| put(f, &["k"; 63].join("."), "v", Text)),
            Want::Object,
        ),
        case(
            "a list in a name 64 keys deep",
            EXACT,
            |f| (0..2).for_each(|_| put(f, &["k"; 64].join("."), "v", Text)),
            Want::Error(FieldsJsonError::TooDeep),
        ),
        case(
            "a name 65 keys deep",
            EXACT,
            |f| put(f, &["k"; 65].join("."), "v", Text),
            Want::Error(FieldsJsonError::TooDeep),
        ),
        case(
            "a name 200 keys deep with a name below it",
            EXACT,
            |f| {
                put(f, &["k"; 200].join("."), "v", Text);
                put(f, &format!("{}.@a", ["k"; 200].join(".")), "1", Text);
            },
            Want::Error(FieldsJsonError::TooDeep),
        ),
    ]
}

fn bad_values() -> Vec<Case> {
    use Hint::{Bool, Float, Int, Json, Text};
    let raw = |field| Want::Error(FieldsJsonError::RawJson { field });
    let not_utf8 = |field| Want::Error(FieldsJsonError::NotUtf8 { field });
    vec![
        case(
            "Json that is cut short",
            EXACT,
            |f| put(f, "j", r#"{"x":"#, Json),
            raw(0),
        ),
        case(
            "Json that is text",
            EXACT,
            |f| {
                put(f, "a", "1", Text);
                put(f, "j", "nope", Json);
            },
            raw(1),
        ),
        case(
            "Json with a trailing comma",
            EXACT,
            |f| put(f, "j", "[1,]", Json),
            raw(0),
        ),
        case(
            "Json that holds no value",
            EXACT,
            |f| put(f, "j", "", Json),
            raw(0),
        ),
        case(
            "Json with a number serde_json can't read",
            EXACT,
            |f| put(f, "j", "[1e999]", Json),
            raw(0),
        ),
        case(
            "Json that isn't UTF-8",
            EXACT,
            |f| put(f, "j", vec![b'"', 0xff, b'"'], Json),
            raw(0),
        ),
        case(
            "Json 126 deep at the first level",
            EXACT,
            |f| put(f, "j", nested(126), Json),
            Want::Object,
        ),
        case(
            "Json 127 deep at the first level",
            EXACT,
            |f| put(f, "j", nested(127), Json),
            raw(0),
        ),
        case(
            "Text that isn't UTF-8",
            EXACT,
            |f| {
                put(f, "a", "fine", Text);
                put(f, "b", vec![b'x', 0xff], Text);
            },
            not_utf8(1),
        ),
        case(
            "an Int that isn't UTF-8",
            EXACT,
            |f| put(f, "n", vec![0xff], Int),
            not_utf8(0),
        ),
        case(
            "a Float that isn't UTF-8",
            EXACT,
            |f| put(f, "f", vec![b'1', 0xff], Float),
            not_utf8(0),
        ),
        case(
            "a Bool that isn't UTF-8",
            CEL,
            |f| put(f, "b", vec![0xff], Bool),
            not_utf8(0),
        ),
    ]
}

#[test]
fn a_record_is_written_as_one_json_object_or_named_why_not() {
    for Case {
        name,
        reading,
        build,
        want,
    } in cases()
    {
        let mut fields = Fields::new();
        build(&mut fields);
        let mut out = String::from("kept:");
        let got = fields.write_json(reading, &mut out);
        match (want, got) {
            (Want::Json(want), Ok(())) => {
                assert_eq!(out, format!("kept:{want}"), "{name}");
                serde_json::from_str::<serde_json::Value>(want).expect("a case's own JSON");
            }
            (Want::Object, Ok(())) => {
                let doc: serde_json::Value = serde_json::from_str(&out["kept:".len()..])
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(doc.is_object(), "{name}: {out}");
            }
            (Want::Error(want), Err(got)) => {
                assert_eq!(got, want, "{name}");
                assert_eq!(out, "kept:", "{name}: an error leaves what was there");
            }
            (_, got) => panic!("{name}: {got:?} with {out:?}"),
        }
    }
}

/// A copy and a retain keep a repeat with its element, and a rollback drops
/// one, a mark left with no field after it too.
#[test]
fn a_repeat_goes_where_its_element_goes() {
    let mut fields = Fields::new();
    put(&mut fields, "D.@Name", "a", Hint::Text);
    put(&mut fields, "D", "1", Hint::Text);
    again(&mut fields, "D");
    put(&mut fields, "D.@Name", "b", Hint::Text);
    put(&mut fields, "D", "2", Hint::Text);
    put(&mut fields, "E", "3", Hint::Text);
    let json = |f: &Fields<'_>| {
        let mut out = String::new();
        f.write_json(EXACT, &mut out).map(|()| out)
    };
    let whole = r##"{"D":[{"@Name":"a","#text":"1"},{"@Name":"b","#text":"2"}],"E":"3"}"##;
    assert_eq!(json(&fields).as_deref(), Ok(whole));
    let mut copy = Fields::new();
    copy.push_prefix("x.");
    fields.write_to(&mut copy);
    copy.pop_prefix();
    assert_eq!(json(&copy), Ok(format!(r#"{{"x":{whole}}}"#)));
    let mut kept = fields.clone();
    kept.retain(|name, value| !(name == "D.@Name" && *value.bytes == *b"b"));
    let first_lost = r##"{"D":[{"@Name":"a","#text":"1"},"2"],"E":"3"}"##;
    assert_eq!(json(&kept).as_deref(), Ok(first_lost));
    let mut gone = fields.clone();
    gone.retain(|_, value| !matches!(&*value.bytes, b"b" | b"2"));
    assert_eq!(
        json(&gone).as_deref(),
        Ok(r##"{"D":{"@Name":"a","#text":"1"},"E":"3"}"##)
    );
    let mut three = Fields::new();
    for (k, v) in [("a", "1"), ("b", "2"), ("c", "3")] {
        if k != "a" {
            again(&mut three, "D");
        }
        put(&mut three, "D.@Name", k, Hint::Text);
        put(&mut three, "D", v, Hint::Text);
    }
    three.retain(|_, value| !matches!(&*value.bytes, b"b" | b"2"));
    let ends = r##"{"D":[{"@Name":"a","#text":"1"},{"@Name":"c","#text":"3"}]}"##;
    assert_eq!(json(&three).as_deref(), Ok(ends));
    // An element that holds no field, and a mark before a field outside its name, start nothing.
    let mut empty = Fields::new();
    put(&mut empty, "D", "1", Hint::Text);
    put(&mut empty, "F.x", "0", Hint::Text);
    again(&mut empty, "D");
    again(&mut empty, "D");
    put(&mut empty, "D.@Name", "c", Hint::Text);
    put(&mut empty, "D", "3", Hint::Text);
    again(&mut empty, "D");
    put(&mut empty, "F.x", "2", Hint::Text);
    let held = r##"{"D":["1",{"@Name":"c","#text":"3"}],"F":{"x":["0","2"]}}"##;
    assert_eq!(json(&empty).as_deref(), Ok(held));
    for rolled in [true, false] {
        let mut back = Fields::new();
        put(&mut back, "D.@Name", "a", Hint::Text);
        put(&mut back, "D", "1", Hint::Text);
        let mark = back.mark();
        again(&mut back, "D");
        if rolled {
            put(&mut back, "D.@Name", "z", Hint::Text);
        }
        back.rollback(mark);
        put(&mut back, "D.@Name", "b", Hint::Text);
        put(&mut back, "D", "2", Hint::Text);
        assert_eq!(json(&back), Err(FieldsJsonError::Clash { field: 1 }));
    }
}

/// Text that spells JSON in part and that `serde_json` refuses.
const REFUSED_JSON: [&str; 13] = [
    "\"\\ud800\"",
    "\"a\nb\"",
    "\"\\x\"",
    "01",
    "-",
    "1.",
    "0x1",
    "tru",
    "[1 2]",
    "{\"a\":}",
    "{\"a\":1}x",
    "\u{feff}1",
    "[1,2",
];

#[test]
fn json_that_serde_json_refuses_is_never_written() {
    for text in REFUSED_JSON {
        assert!(
            serde_json::from_str::<serde_json::Value>(text).is_err(),
            "{text:?}"
        );
        let mut fields = Fields::new();
        put(&mut fields, "j", text, Hint::Json);
        let mut out = String::new();
        let got = fields.write_json(EXACT, &mut out);
        assert_eq!(got, Err(FieldsJsonError::RawJson { field: 0 }), "{text:?}");
        assert!(out.is_empty(), "{text:?} left {out}");
    }
}

#[test]
fn an_int_past_f64_is_a_string_of_its_digits() {
    let digits = "9".repeat(400);
    let mut fields = Fields::new();
    put(&mut fields, "n", digits.clone(), Hint::Int);
    for reading in [EXACT, CEL] {
        let mut out = String::new();
        fields.write_json(reading, &mut out).unwrap();
        assert_eq!(out, format!(r#"{{"n":"{digits}"}}"#), "{reading:?}");
    }
}

#[test]
fn three_hundred_root_keys_come_in_written_order() {
    let mut fields = Fields::new();
    let mut want = Vec::new();
    for i in 0..300 {
        put(&mut fields, &format!("k{i}"), i.to_string(), Hint::Int);
        want.push(format!(r#""k{i}":{i}"#));
    }
    let mut out = String::new();
    fields.write_json(EXACT, &mut out).unwrap();
    assert_eq!(out, format!("{{{}}}", want.join(",")));
}

/// Writes of 4,096 names keep the thread's room from one to the next, and an
/// ordinary write after a large one gives it back.
#[test]
fn a_large_write_keeps_its_room_until_an_ordinary_one() {
    let wide = |n: usize| {
        let mut fields = Fields::new();
        for i in 0..n {
            put(&mut fields, &format!("r.k{i}"), "v", Hint::Text);
            put(&mut fields, &format!("r.k{i}"), "w", Hint::Text);
        }
        fields.write_tree(EXACT, &mut String::new()).unwrap();
        super::tree::spare_room()
    };
    let first = wide(4096);
    assert!(first >= 4096, "{first} entries kept");
    assert_eq!(wide(4096), first);
    assert!(wide(20_000) >= 20_000);
    let room = wide(3);
    assert!(room < 4096, "{room} entries kept");
}

/// Table lookups a write of `fields` makes.
fn lookups(fields: &Fields<'_>) -> (usize, Result<(), FieldsJsonError>) {
    let before = super::tree::LOOKUPS.with(std::cell::Cell::get);
    let written = fields.write_json(EXACT, &mut String::new());
    (
        super::tree::LOOKUPS.with(std::cell::Cell::get) - before,
        written,
    )
}

/// A name past the depth a write reaches adds no node past it, however long.
#[test]
fn a_name_of_a_hundred_thousand_keys_is_too_deep_and_builds_65_nodes() {
    let mut fields = Fields::new();
    put(&mut fields, &vec!["k"; 100_000].join("."), "v", Hint::Text);
    let (looked, written) = lookups(&fields);
    assert_eq!(written, Err(FieldsJsonError::TooDeep));
    assert!(looked <= super::MAX_NESTING + 1, "{looked} lookups");
}

/// One lookup a key of a new name, and none for the keys a name shares with
/// the one before it, so the work grows with the names and not their square.
#[test]
fn a_write_looks_up_each_key_once() {
    let layouts: [(&str, fn(usize) -> String, usize); 4] = [
        ("flat", |i| format!("f{i}"), 1),
        ("one object", |i| format!("a.f{i}"), 1),
        ("a quoted key a name", |i| format!(r#"a["k.{i}"]"#), 2),
        ("one name repeated", |_| "tag".to_owned(), 1),
    ];
    for (layout, name, per) in layouts {
        let mut counts = Vec::new();
        for n in [1_000, 10_000] {
            let mut fields = Fields::new();
            for i in 0..n {
                put(&mut fields, &name(i), "v", Hint::Text);
            }
            let (looked, written) = lookups(&fields);
            assert!(written.is_ok(), "{layout}");
            assert!(
                looked <= per * n + 1,
                "{layout}: {looked} lookups for {n} names"
            );
            counts.push(looked);
        }
        assert!(counts[1] <= 10 * counts[0] + 10, "{layout}: {counts:?}");
    }
}

/// A leaf as its own read gives it, held as `serde_json` holds a value.
fn as_serde(value: Value<'_>) -> Result<serde_json::Value, String> {
    Ok(match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => b.into(),
        Value::Int(n) => n.into(),
        Value::UInt(n) => n.into(),
        Value::Float(n) => {
            serde_json::Number::from_f64(n).map_or(serde_json::Value::Null, Into::into)
        }
        Value::Str(s) => s.into_owned().into(),
        Value::List(text) | Value::Map(text) => {
            serde_json::from_str(&text).map_err(|e| format!("{e}: {text}"))?
        }
    })
}

/// Whether `read`, a field read alone, is `written`, the same field in the
/// record. A whole number past `u64` reads alone as its text, and in the record
/// it is a JSON number that `serde_json` rounds to a double. A `Float` field
/// spelled `0` reads as the double and is written as spelled.
fn same(read: &serde_json::Value, written: &serde_json::Value) -> bool {
    match (read, written) {
        (serde_json::Value::String(text), serde_json::Value::Number(n)) => text
            .parse::<f64>()
            .is_ok_and(|d| d.is_finite() && Some(d) == n.as_f64()),
        (serde_json::Value::Number(a), serde_json::Value::Number(b)) => {
            a == b || (a.as_f64().is_some() && a.as_f64() == b.as_f64())
        }
        _ => read == written,
    }
}

/// The values `path` names in `doc`, one key a step. A list a repeated
/// element was written as is walked into, each element in turn, and `#text`
/// of an element written as its value alone is that value.
fn descend<'d>(doc: &'d serde_json::Value, path: &[String], out: &mut Vec<&'d serde_json::Value>) {
    let Some((key, rest)) = path.split_first() else {
        out.push(doc);
        return;
    };
    match doc {
        serde_json::Value::Object(object) => {
            if let Some(at) = object.get(key) {
                descend(at, rest, out);
            }
        }
        serde_json::Value::Array(elements) => {
            for element in elements {
                descend(element, path, out);
            }
        }
        value if key == "#text" && rest.is_empty() => out.push(value),
        _ => {}
    }
}

/// What `path` names in `doc`: its one value, or the values of each element
/// it was written in, in order.
fn written_at(doc: &serde_json::Value, path: &[String]) -> Option<serde_json::Value> {
    let mut found = Vec::new();
    descend(doc, path, &mut found);
    match found.as_slice() {
        [] => None,
        [one] => Some((*one).clone()),
        many => Some(serde_json::Value::Array(
            many.iter()
                .flat_map(|value| match value {
                    serde_json::Value::Array(values) => values.clone(),
                    value => vec![(*value).clone()],
                })
                .collect(),
        )),
    }
}

/// `fields` written under `reading` is one object with a value for each name,
/// each the value the record's own read gives it, and a key for each first key.
fn reads_back(fields: &Fields<'_>, reading: NumberReading) -> Result<(), String> {
    let mut json = String::new();
    fields
        .write_json(reading, &mut json)
        .map_err(|e| e.to_string())?;
    let doc: serde_json::Value =
        serde_json::from_str(&json).map_err(|e| format!("{e} in {json}"))?;
    let root = doc
        .as_object()
        .ok_or_else(|| format!("not an object: {json}"))?;
    let paths: Vec<Vec<String>> = (0..fields.len()).map(|i| path_of(fields, i)).collect();
    let mut firsts = Vec::new();
    for (i, path) in paths.iter().enumerate() {
        let name = fields.name_at(i).unwrap_or_default();
        firsts.extend(path.first().cloned());
        let at = fields.find(path).map_err(|e| format!("find {name}: {e}"))?;
        let read = match reading {
            NumberReading::Cel => fields.value(at),
            _ => fields.value_exact(at),
        };
        let read = as_serde(read.map_err(|e| format!("read {name}: {e}"))?)?;
        let mut at = path.clone();
        if paths.iter().any(|other| below(other, path)) {
            at.push("#text".to_owned());
        }
        let written = written_at(&doc, &at).ok_or_else(|| format!("{name} is not in {json}"))?;
        if !same(&read, &written) {
            return Err(format!("{name} reads {read} and is written {written}"));
        }
    }
    firsts.sort_unstable();
    firsts.dedup();
    if firsts.len() != root.len() {
        return Err(format!(
            "{} root keys for {} first keys: {json}",
            root.len(),
            firsts.len()
        ));
    }
    Ok(())
}

/// The keys of field `i`'s name.
fn path_of(fields: &Fields<'_>, i: usize) -> Vec<String> {
    keys(fields.name_at(i).unwrap_or_default())
        .map(Cow::into_owned)
        .collect()
}

/// Whether `name` is below `own`: it starts with its keys and has more.
fn below(name: &[String], own: &[String]) -> bool {
    name.len() > own.len() && name.starts_with(own)
}

/// Whether `error` holds of `fields`, found without the writer.
fn explained(fields: &Fields<'_>, error: FieldsJsonError) -> bool {
    let path = |i: usize| path_of(fields, i);
    match error {
        FieldsJsonError::Clash { field } => {
            let own = path(field);
            let below_own = |i: usize| below(&path(i), &own);
            let twice = (0..fields.len()).any(|i| i != field && path(i) == own);
            let text = (0..fields.len()).any(|i| below_own(i) && path(i)[own.len()] == "#text");
            (0..fields.len()).any(below_own) && (twice || text)
        }
        FieldsJsonError::RawJson { field } => {
            fields.hint_at(field) == Some(Hint::Json)
                && fields.bytes_at(field).is_some_and(|bytes| {
                    serde_json::from_slice::<serde_json::Value>(bytes).is_err()
                })
        }
        FieldsJsonError::NotUtf8 { field } => fields
            .bytes_at(field)
            .is_some_and(|bytes| std::str::from_utf8(bytes).is_err()),
        FieldsJsonError::TooDeep => (0..fields.len()).any(|i| path(i).len() > super::MAX_NESTING),
        _ => false,
    }
}

/// Each corpus record a stock chain parses, whole and cut in half, written
/// under both readings and read back against the record's own reads.
#[cfg(all(
    feature = "format-kv",
    feature = "format-ndjson",
    feature = "format-xml"
))]
#[test]
fn every_corpus_record_a_stock_chain_parses_writes_and_reads_back() {
    use crate::sub::formats::format::register_stock;
    use crate::sub::plan::plan::ParsePlan;
    use crate::sub::record::parse::{FieldBuffers, Parsers};
    use grippo_testkit::corpus;

    let mut registry = Parsers::new();
    register_stock(&mut registry).unwrap();
    let mut spare = FieldBuffers::new();
    let runs: [(&[&str], &str); 4] = [
        (
            &[
                "syslog",
                "cef",
                "leef",
                "kv",
                "mixed",
                "access",
                "text",
                "cri",
                "ndjson",
                "csv",
                "tsv",
                "prometheus",
                "naughty",
                "cloud-alb",
                "cloud-s3",
                "cloud-vpc",
                "w3c",
            ],
            "auto*",
        ),
        (&["kv", "syslog", "mixed"], "kv"),
        (&["json", "ndjson"], "ndjson"),
        (&["xml"], "xml"),
    ];
    let mut written = 0_usize;
    let mut refused = std::collections::BTreeMap::new();
    let mut faults = Vec::new();
    for (tags, chain) in runs {
        let plan = ParsePlan::from_chain(chain, &registry).unwrap();
        corpus::for_each_record_of(tags, |r| {
            for input in [r.bytes, &r.bytes[..r.bytes.len() / 2]] {
                let mut fields = std::mem::take(&mut spare).open(input);
                plan.parse(input, &mut fields);
                for reading in [EXACT, CEL] {
                    if fields.is_empty() {
                        break;
                    }
                    let mut json = String::new();
                    match fields.write_json(reading, &mut json) {
                        Ok(()) => {
                            let whole_xml = chain == "xml" && input.len() == r.bytes.len();
                            let agrees = || {
                                crate::sub::formats::format::xml::agrees_with_to_json(input, &json)
                            };
                            match reads_back(&fields, reading)
                                .and_then(|()| if whole_xml { agrees() } else { Ok(()) })
                            {
                                Ok(()) => written += 1,
                                Err(e) => {
                                    faults.push(format!("{chain} {reading:?} on {}: {e}", r.at()));
                                }
                            }
                        }
                        Err(e) if explained(&fields, e) => {
                            let at = match e {
                                FieldsJsonError::Clash { field }
                                | FieldsJsonError::RawJson { field }
                                | FieldsJsonError::NotUtf8 { field } => fields.name_at(field),
                                _ => None,
                            };
                            let why = format!("{chain} {e} {at:?}");
                            *refused.entry(why).or_insert(0_usize) += 1;
                        }
                        Err(e) => faults.push(format!("{chain} on {}: {e:?} is not so", r.at())),
                    }
                }
                spare = fields.close();
            }
        });
    }
    faults.truncate(8);
    assert!(faults.is_empty(), "{faults:#?}");
    eprintln!("written and read back {written}, refused {refused:#?}");
    // The checked-in corpus alone writes 14,542, so the floor holds in CI.
    assert!(written > 14_000, "{written} records written");
    assert!(refused.is_empty(), "{refused:#?}");
}

/// A string as `serde_json` writes it.
fn printed(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

fn written(text: &str) -> String {
    let mut out = String::new();
    super::write_string(text, &mut out);
    out
}

/// An escape in each position of strings that are shorter than, as long as and
/// longer than the 32 bytes a scan reads at once.
#[test]
fn a_string_is_written_as_serde_json_writes_it_at_every_length_and_position() {
    for len in 0..=70 {
        assert_eq!(
            written(&"a".repeat(len)),
            printed(&"a".repeat(len)),
            "{len}"
        );
        for at in 0..len {
            for special in ['"', '\\', '\n', '\u{0}', '\u{1f}', '\u{20}', '\u{7f}', 'é'] {
                let mut text = "a".repeat(len);
                text.replace_range(at..=at, &special.to_string());
                assert_eq!(written(&text), printed(&text), "{len} {at} {special:?}");
            }
        }
    }
}

proptest! {
    #[test]
    fn a_string_is_written_as_serde_json_writes_any_text(text in "[\\x00-\\x7fé€😀]{0,100}") {
        prop_assert_eq!(written(&text), printed(&text));
    }
}

proptest! {
    /// Whatever names and values a record holds, `write_json` writes one
    /// object `serde_json` reads, with a key for each first key of a name, or
    /// names a reason that holds and writes nothing.
    #[test]
    fn whatever_the_names_it_writes_an_object_or_names_why_not(
        rows in prop::collection::vec(
            (
                prop_oneof![
                    "[a-c.\\[\\]\"]{1,6}",
                    "[ab](\\.[ab@]|\\.#text|\\[\"[ab.]\"\\]){0,3}",
                    "[ab]\\[[01]\\](\\.[ab]){0,2}",
                    prop::sample::select(vec!["a.#text", "a.b.#text", "#text"])
                        .prop_map(str::to_owned),
                ],
                prop_oneof![
                    (".{0,6}", Just(Hint::Text)),
                    ("[-+]?[0-9]{1,30}", Just(Hint::Int)),
                    ("[-+.0-9eE]{1,8}", Just(Hint::Float)),
                    ("true|false|x", Just(Hint::Bool)),
                    (
                        prop::sample::select(
                            ["1", "\"s\"", "{\"a\":[1]}", "x", ""]
                                .into_iter()
                                .chain(REFUSED_JSON)
                                .collect::<Vec<_>>(),
                        )
                        .prop_map(str::to_owned),
                        Just(Hint::Json),
                    ),
                ],
            ),
            0..9,
        ),
        exact in any::<bool>(),
    ) {
        let mut fields = Fields::new();
        for (name, (value, hint)) in &rows {
            put(&mut fields, name, value.as_bytes(), *hint);
        }
        let reading = if exact { EXACT } else { CEL };
        let mut out = String::new();
        match fields.write_json(reading, &mut out) {
            Ok(()) => {
                let doc: serde_json::Value = serde_json::from_str(&out).expect("JSON");
                let root = doc.as_object().expect("an object");
                let mut firsts: Vec<String> = (0..fields.len())
                    .filter_map(|i| keys(fields.name_at(i)?).next().map(Cow::into_owned))
                    .collect();
                firsts.sort_unstable();
                firsts.dedup();
                prop_assert_eq!(root.len(), firsts.len(), "{:?} {}", rows, out);
                let read = reads_back(&fields, reading);
                prop_assert!(read.is_ok(), "{:?}: {:?}", rows, read);
            }
            Err(e) => {
                prop_assert!(out.is_empty(), "{:?} left {}", rows, out);
                prop_assert!(explained(&fields, e), "{:?}: {} is not so", rows, e);
            }
        }
    }
}
