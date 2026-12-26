// Project:   grippo
// File:      crates/grippo/src/sub/formats/format/xml/tests.rs
// Purpose:   The XML parser against a table of documents and the fields each writes
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use proptest::prelude::*;

use super::*;
use crate::sub::parser::parse::fields::tests::FieldByField;
use crate::sub::parser::parse::{FieldBuffers, Fields, SinkMark};

type Rows = Vec<(String, String)>;

fn rows(out: &Fields<'_>) -> Rows {
    out.iter()
        .map(|(n, v)| (n.to_owned(), String::from_utf8_lossy(&v.bytes).into_owned()))
        .collect()
}

fn parsed(xml: &Xml, doc: &str) -> Rows {
    let mut out = Fields::new();
    let result = xml.parse(doc.as_bytes(), &mut out);
    assert_eq!(
        result.as_ref().ok(),
        Some(&Parsed::Done),
        "{doc}: {result:?}"
    );
    rows(&out)
}

fn want(pairs: &[(&str, &str)]) -> Rows {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

const EVENT: &str = concat!(
    r#"<Event xmlns="http://schemas.example.com/event"><System>"#,
    r#"<EventID Qualifiers="0">4624</EventID><Computer>dc01</Computer></System>"#,
    r#"<EventData><Data Name="TargetUserName">alice</Data><Data Name="LogonType" x="1">3</Data>"#,
    r#"<Data>bare</Data><Data Name=" ">blank</Data></EventData></Event>"#,
);

#[test]
fn a_document_writes_the_fields_its_table_says() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        ("<a/>", &[("a", "")]),
        ("<a></a>", &[("a", "")]),
        ("<a><!--c--></a>", &[("a", "")]),
        (r#"<a x="1"></a>"#, &[("a.@x", "1"), ("a", "")]),
        ("<a>t</a>", &[("a", "t")]),
        ("<a> t </a>", &[("a", " t ")]),
        ("<a><b/></a>", &[("a.b", "")]),
        ("<a> <b/> </a>", &[("a.b", "")]),
        ("<a> x <b/> y </a>", &[("a.b", ""), ("a", " x  y ")]),
        ("<a><![CDATA[ ]]></a>", &[("a", " ")]),
        ("<a><![CDATA[ ]]><b/></a>", &[("a.b", ""), ("a", " ")]),
        ("<a>1 &lt; 2 &#65;&#x42;</a>", &[("a", "1 < 2 AB")]),
        ("<a>x<![CDATA[<y>]]>z</a>", &[("a", "x<y>z")]),
        ("<a>x<!--c-->y</a>", &[("a", "xy")]),
        (
            "<a>x&amp;<b>y&lt;<c>&#65;</c>z</b>w&gt;</a>",
            &[("a.b.c", "A"), ("a.b", "y<z"), ("a", "x&w>")],
        ),
        (
            "<a><b>1&amp;2</b><c>3&amp;4</c></a>",
            &[("a.b", "1&2"), ("a.c", "3&4")],
        ),
        (
            r#"<a x="&lt;1&gt;" n:y="&amp;" xmlns:n="urn:n"/>"#,
            &[("a.@x", "<1>"), ("a.@y", "&"), ("a", "")],
        ),
        (
            r#"<a x="1 &amp; 2" y='q"'><b>1</b><b>2</b><c><d>3</d></c></a>"#,
            &[
                ("a.@x", "1 & 2"),
                ("a.@y", "q\""),
                ("a.b", "1"),
                ("a.b", "2"),
                ("a.c.d", "3"),
            ],
        ),
        (
            r#"<n:a xmlns:n="urn:x" n:k="v" xmlns="urn:y"><n:b>1</n:b></n:a>"#,
            &[("a.@k", "v"), ("a.b", "1")],
        ),
        (
            r#"<a u="http://x/y" t='12:00'/>"#,
            &[("a.@u", "http://x/y"), ("a.@t", "12:00"), ("a", "")],
        ),
        (
            "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- c -->\n<a>1</a>\n<?pi x?>\n",
            &[("a", "1")],
        ),
        (
            r#"<a.b x.y="1" z="2"><c.d>3</c.d><e/></a.b>"#,
            &[
                (r#"["a.b"]["@x.y"]"#, "1"),
                (r#"["a.b"].@z"#, "2"),
                (r#"["a.b"]["c.d"]"#, "3"),
                (r#"["a.b"].e"#, ""),
            ],
        ),
        (
            "<caf\u{e9} na\u{ef}ve=\"\u{fc}\">\u{e9}</caf\u{e9}>",
            &[("caf\u{e9}.@na\u{ef}ve", "\u{fc}"), ("caf\u{e9}", "\u{e9}")],
        ),
        (
            EVENT,
            &[
                ("Event.System.EventID.@Qualifiers", "0"),
                ("Event.System.EventID", "4624"),
                ("Event.System.Computer", "dc01"),
                ("Event.EventData.Data.@Name", "TargetUserName"),
                ("Event.EventData.Data", "alice"),
                ("Event.EventData.Data.@Name", "LogonType"),
                ("Event.EventData.Data.@x", "1"),
                ("Event.EventData.Data", "3"),
                ("Event.EventData.Data", "bare"),
                ("Event.EventData.Data.@Name", " "),
                ("Event.EventData.Data", "blank"),
            ],
        ),
    ];
    let xml = Xml::new();
    for (doc, fields) in cases {
        assert_eq!(parsed(&xml, doc), want(fields), "{doc}");
    }
}

#[test]
fn a_keyed_element_is_named_by_its_attribute() {
    let config = XmlParserConfig {
        keyed: vec![Keyed::new(
            "Event.EventData.Data".to_owned(),
            "Name".to_owned(),
        )],
    };
    let xml = Xml::from_config("xml:events", &config).unwrap();
    assert_eq!(xml.name(), "xml:events");
    assert_eq!(
        parsed(&xml, EVENT)[3..],
        want(&[
            ("Event.EventData.TargetUserName", "alice"),
            ("Event.EventData.LogonType.@x", "1"),
            ("Event.EventData.LogonType", "3"),
            ("Event.EventData.Data", "bare"),
            ("Event.EventData.Data.@Name", " "),
            ("Event.EventData.Data", "blank"),
        ])
    );
    // The key names the whole subtree, and a reference in it is resolved.
    let nested = r#"<Event><EventData><Data Name="a&amp;b"><v>1</v></Data></EventData></Event>"#;
    assert_eq!(
        parsed(&xml, nested),
        want(&[("Event.EventData.a&b.v", "1")])
    );
    // A key holding a dot is one key.
    let dotted = r#"<Event><EventData><Data Name="a.b"><v>1</v></Data></EventData></Event>"#;
    assert_eq!(
        parsed(&xml, dotted),
        want(&[(r#"Event.EventData["a.b"].v"#, "1")])
    );
    // A rule names an element holding a dot by its quoted name, in either spelling.
    for path in [r#"r["a.b"]"#, r#"["r"]["a.b"]"#] {
        let config = XmlParserConfig {
            keyed: vec![Keyed::new(path.to_owned(), "k".to_owned())],
        };
        let xml = Xml::from_config("xml", &config).unwrap();
        assert_eq!(
            parsed(&xml, r#"<r><a.b k="x">1</a.b><a><b k="y"/></a></r>"#),
            want(&[("r.x", "1"), ("r.a.b.@k", "y"), ("r.a.b", "")]),
            "{path}"
        );
    }

    // Only the attribute that named the element is left out, a namespace
    // declaration never names one, and a rule's path holds after a sibling
    // and inside a keyed element.
    let config = XmlParserConfig {
        keyed: vec![
            Keyed::new("r.a".to_owned(), "k".to_owned()),
            Keyed::new("r.a.a".to_owned(), "p".to_owned()),
        ],
    };
    let xml = Xml::from_config("xml", &config).unwrap();
    let doc = concat!(
        r#"<r><a k="one" n:k="two" xmlns:n="urn:n"><a xmlns:p="urn:p" p="in"/></a>"#,
        r#"<b><a k="no"/></b><a k="three"/></r>"#,
    );
    assert_eq!(
        parsed(&xml, doc),
        want(&[
            ("r.one.@k", "two"),
            ("r.one.in", ""),
            ("r.b.a.@k", "no"),
            ("r.b.a", ""),
            ("r.three", ""),
        ])
    );

    let rule = |path: &str, attribute: &str| Keyed::new(path.to_owned(), attribute.to_owned());
    let build = |name: &str, keyed: Vec<Keyed>| Xml::from_config(name, &XmlParserConfig { keyed });
    for (name, keyed, error) in [
        ("xml", vec![rule("a..b", "k")], "is empty"),
        ("xml", vec![rule(r#"a[""]"#, "k")], "is empty"),
        (
            "xml",
            vec![rule(r#"a["b"]"#, "k"), rule("a.b", "j")],
            "two keyed rules",
        ),
        ("xml", vec![rule("", "k")], "is empty"),
        ("xml", vec![rule("a", "")], "is empty"),
        (
            "xml",
            vec![rule("a", "k"), rule("a", "j")],
            "two keyed rules",
        ),
        ("json:x", vec![], "is not `xml`"),
        ("xml:Bad", vec![], "is not `xml`"),
    ] {
        let message = build(name, keyed).unwrap_err().to_string();
        assert!(message.contains(error), "{name}: {message}");
    }
}

#[test]
fn a_value_is_borrowed_unless_it_was_put_together() {
    let doc = r#"<a x="1" y="&amp;">t<b>1 &lt; 2</b><c><![CDATA[z]]></c><d> p <e/> q </d></a>"#;
    let mut out = FieldBuffers::new().open(doc.as_bytes());
    Xml::new().parse(doc.as_bytes(), &mut out).unwrap();
    let input = doc.as_bytes().as_ptr_range();
    let mut borrowed = Vec::new();
    for (i, (name, value)) in out.iter().enumerate() {
        if out.lent_at(i) {
            let span = value.bytes.as_ptr_range();
            assert!(
                value.bytes.is_empty() || (input.start <= span.start && span.end <= input.end),
                "{name}"
            );
            borrowed.push(name);
        }
    }
    assert_eq!(borrowed, ["a.@x", "a.c", "a.d.e", "a"]);
}

/// A sink on the required methods alone, so the input's text never reaches
/// the fields inside.
#[cfg(feature = "record")]
struct Unforwarded<'a>(Fields<'a>);

#[cfg(feature = "record")]
impl<'a> FieldSink<'a> for Unforwarded<'a> {
    fn field(&mut self, name: &str, value: FieldValue<'a>) {
        self.0.field(name, value);
    }

    fn push_prefix(&mut self, prefix: &str) {
        self.0.push_prefix(prefix);
    }

    fn pop_prefix(&mut self) {
        self.0.pop_prefix();
    }

    fn repeat_filled(&mut self) {
        self.0.repeat_filled();
    }

    fn mark(&self) -> SinkMark {
        self.0.mark()
    }

    fn rollback(&mut self, mark: SinkMark) {
        self.0.rollback(mark);
    }
}

#[cfg(feature = "record")]
#[test]
fn a_sink_that_drops_the_input_text_reads_the_same_fields() {
    use crate::number::NumberReading;
    for doc in [
        r#"<a x="1" y="&amp;">t<b>1 &lt; 2</b><c><![CDATA[z]]></c><d> p <e/> q </d></a>"#,
        "<r><n>naïve</n><n>über</n><m k=\"ß\">€</m></r>",
        "\u{feff}<r>ok</r>",
    ] {
        let mut told = FieldBuffers::new().open(doc.as_bytes());
        Xml::new().parse(doc.as_bytes(), &mut told).unwrap();
        let mut untold = Unforwarded(FieldBuffers::new().open(doc.as_bytes()));
        Xml::new().parse(doc.as_bytes(), &mut untold).unwrap();
        let untold = untold.0;
        assert_eq!(rows(&told), rows(&untold), "{doc}");
        for i in 0..told.len() {
            assert_eq!(told.text_at(i), untold.text_at(i), "{doc} field {i}");
        }
        let (mut one, mut other) = (String::new(), String::new());
        told.write_json(NumberReading::Exact, &mut one).unwrap();
        untold.write_json(NumberReading::Exact, &mut other).unwrap();
        assert_eq!(one, other, "{doc}");
    }
}

/// What a refused input comes to, and what stays true of the sink after it.
fn refused(xml: &Xml, input: &[u8]) -> Result<Parsed, ParseError> {
    let mut out = Fields::new();
    out.field("before", FieldValue::borrowed(b"kept", Hint::Text));
    let result = xml.parse(input, &mut out);
    out.field("probe", FieldValue::borrowed(b"", Hint::Text));
    let names: Vec<&str> = out.iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        ["before", "probe"],
        "{:?}",
        String::from_utf8_lossy(input)
    );
    result
}

#[test]
fn what_is_not_a_document_is_no_match_and_a_broken_one_says_why() {
    let xml = Xml::new();
    for input in [
        &b""[..],
        b"plain",
        b"<",
        b"<1",
        b"<134>Oct 30 fw01 x",
        b" <a/>",
        b"\xEF\xBB\xBF",
        b"< a/>",
        b"{\"a\":1}",
    ] {
        assert_eq!(
            refused(&xml, input).ok(),
            Some(Parsed::NoMatch),
            "{input:?}"
        );
        assert!(!xml.signature().may_match(input), "{input:?}");
    }
    let cases: &[(&[u8], &str)] = &[
        (b"<a>", "never closed"),
        (b"<a></b>", "isn't well formed"),
        (b"<a/><b/>", "a second root"),
        (b"<a/>x", "text outside"),
        (b"<a/><![CDATA[y]]>", "text outside"),
        (b"<a/>&amp;", "text outside"),
        (b"<!DOCTYPE a><a/>", "DOCTYPE"),
        (b"<a>&nbsp;</a>", "reference"),
        (b"<a>&#0;</a>", "reference"),
        (b"<a>&#+65;</a>", "reference"),
        (b"<a>&#x+41;</a>", "reference"),
        (b"<a>&#x;</a>", "reference"),
        (b"<a x=\"&#-1;\"/>", "reference"),
        (b"<a x=\"&amp\"/>", "reference"),
        (b"<a x=\"&bogus;\"/>", "reference"),
        (b"<a xmlns:x=\"&bogus;\"/>", "reference"),
        (b"<a><b y=\"1\" x=\"&bogus;\"/></a>", "reference"),
        (b"<a x=\"1\" x=\"2\"/>", "attribute"),
        (b"<a x=1/>", "attribute"),
        (b"<?xml version=\"1.1\"?><a/>", "declaration"),
        (
            b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>",
            "declaration",
        ),
        (b"<a/><?xml version=\"1.0\"?>", "declaration"),
        (b"<!-- a -- b --><a/>", "isn't well formed"),
        (b"<!-- only a comment -->", "no root"),
        (b"<a>\xff</a>", "isn't UTF-8"),
        (b"<a><b>1</b>", "never closed"),
    ];
    for (input, reason) in cases {
        match refused(&xml, input) {
            Err(ParseError::Malformed {
                reason: got,
                offset,
            }) => {
                assert!(got.contains(reason), "{input:?}: {got}");
                assert!(offset <= input.len(), "{input:?}: {offset}");
            }
            other => panic!("{:?}: {other:?}", String::from_utf8_lossy(input)),
        }
        assert!(xml.signature().may_match(input), "{input:?}");
    }
}

#[test]
fn an_error_says_where_in_the_input_given() {
    let xml = Xml::new();
    for (input, offset) in [
        (&b"<a>&nbsp;</a>"[..], 3),
        (b"\xEF\xBB\xBF<a>&nbsp;</a>", 6),
        (b"<a><b x=\"&bogus;\"/></a>", 3),
        (b"<a>1</a><b/>", 8),
        (b"<a>\xff</a>", 3),
    ] {
        match refused(&xml, input) {
            Err(ParseError::Malformed { offset: got, .. }) => assert_eq!(got, offset, "{input:?}"),
            other => panic!("{input:?}: {other:?}"),
        }
    }
}

#[test]
fn depth_attributes_and_names_are_bounded() {
    let xml = Xml::new();
    let nest = |depth: usize| format!("{}x{}", "<a>".repeat(depth), "</a>".repeat(depth));
    assert_eq!(parsed(&xml, &nest(MAX_DEPTH)).len(), 1);
    let attributes = |count: usize| {
        let all = (0..count).fold(String::new(), |all, i| all + &format!(" k{i}=\"\""));
        format!("<a{all}/>")
    };
    assert_eq!(
        parsed(&xml, &attributes(MAX_ATTRIBUTES)).len(),
        MAX_ATTRIBUTES + 1
    );
    // A long path written two thousand times is far more name than document.
    let name = "n".repeat(20);
    let deep = format!(
        "{}{}{}",
        format!("<{name}>").repeat(60),
        "<x/>".repeat(2000),
        format!("</{name}>").repeat(60)
    );
    for (doc, what) in [
        (nest(MAX_DEPTH + 1), "depth"),
        (attributes(MAX_ATTRIBUTES + 1), "attributes"),
        (deep, "name bytes"),
    ] {
        match refused(&xml, doc.as_bytes()) {
            Err(ParseError::Limit { what: got }) => assert!(got.contains(what), "{got}"),
            other => panic!("{what}: {other:?}"),
        }
    }
}

/// A repeated element starts a new element of its name in the record, and a
/// document with no repeat marks nothing.
#[cfg(feature = "record")]
#[test]
fn a_repeated_element_is_written_as_one_object_each() {
    use crate::number::NumberReading;
    let xml = Xml::new();
    let cases = [
        (
            EVENT,
            3,
            concat!(
                r##"{"Event":{"System":{"EventID":{"@Qualifiers":"0","#text":"4624"},"Computer":"dc01"},"##,
                r##""EventData":{"Data":[{"@Name":"TargetUserName","#text":"alice"},"##,
                r##"{"@Name":"LogonType","@x":"1","#text":"3"},"bare",{"@Name":" ","#text":"blank"}]}}}"##,
            ),
        ),
        (
            "<r><a/><b><a>1</a></b><a x=\"1\"/></r>",
            1,
            r##"{"r":{"a":["",{"@x":"1","#text":""}],"b":{"a":"1"}}}"##,
        ),
        (
            "<r><a><b>1</b></a><c/></r>",
            0,
            r#"{"r":{"a":{"b":"1"},"c":""}}"#,
        ),
    ];
    for (doc, repeats, want) in cases {
        let mut fields = Fields::new();
        assert!(
            matches!(xml.parse(doc.as_bytes(), &mut fields), Ok(Parsed::Done)),
            "{doc}"
        );
        assert_eq!(fields.repeat_count(), repeats, "{doc}");
        let mut json = String::new();
        fields.write_json(NumberReading::Exact, &mut json).unwrap();
        assert_eq!(json, want, "{doc}");
        assert_eq!(
            super::agrees_with_to_json(doc.as_bytes(), &json),
            Ok(()),
            "{doc}"
        );
    }
}

/// A repeat goes through an `EditSink`, and one whose element the edits
/// leave with no field starts nothing.
#[cfg(feature = "record")]
#[test]
fn a_repeat_goes_through_an_edit_sink() {
    use crate::number::NumberReading;
    use crate::sub::parser::parse::{EditSink, FieldEdits};
    let doc = r#"<r><a k="1">x</a><a j="2"/><a k="3">z</a></r>"#;
    let mut only_k = FieldEdits::new();
    only_k.include.insert("k".into());
    let mut prefixed = FieldEdits::new();
    prefixed.prefix = "kv_".into();
    let rows = [
        (
            FieldEdits::new(),
            r##"{"r":{"a":[{"@k":"1","#text":"x"},{"@j":"2","#text":""},{"@k":"3","#text":"z"}]}}"##,
        ),
        (only_k, r#"{"r":{"a":[{"@k":"1"},{"@k":"3"}]}}"#),
        (
            prefixed,
            r#"{"r":{"a":[{"@kv_k":"1"},{"@kv_j":"2"},{"@kv_k":"3"}],"kv_a":["x","","z"]}}"#,
        ),
    ];
    for (edits, want) in rows {
        let mut fields = Fields::new();
        let parsed = Xml::new().parse(doc.as_bytes(), &mut EditSink::new(&edits, &mut fields));
        assert!(matches!(parsed, Ok(Parsed::Done)), "{edits:?}");
        let mut json = String::new();
        fields.write_json(NumberReading::Exact, &mut json).unwrap();
        assert_eq!(json, want, "{edits:?}");
    }
}

/// A repeat from the parser reads its name from its element's first field. It
/// keeps that name when the field is renamed, moving to the element's next
/// field, and moves with the element through a retain.
#[cfg(feature = "record")]
#[test]
fn a_repeat_read_from_its_field_survives_rename_and_retain() {
    use crate::number::NumberReading;
    let doc = r#"<r><a k="1">x</a><a j="2"/><a k="3">z</a></r>"#;
    let parsed = || {
        let mut fields = Fields::new();
        let read = Xml::new().parse(doc.as_bytes(), &mut fields);
        assert!(matches!(read, Ok(Parsed::Done)));
        fields
    };
    let mut renamed = parsed();
    assert_eq!(renamed.repeat_starts().first(), Some(&(2, "r.a", true)));
    renamed.rename(2, "q.z.@j");
    assert_eq!(renamed.repeat_starts().first(), Some(&(3, "r.a", true)));
    let rows: [(&[&str], &str); 2] = [
        (
            &["r.a.@j"],
            r##"{"r":{"a":[{"@k":"1","#text":"x"},"",{"@k":"3","#text":"z"}]}}"##,
        ),
        (&["r.a.@j", "r.a"], r#"{"r":{"a":[{"@k":"1"},{"@k":"3"}]}}"#),
    ];
    for (dropped, want) in rows {
        let mut fields = parsed();
        fields.retain(|name, _| !dropped.contains(&name));
        let mut json = String::new();
        fields.write_json(NumberReading::Exact, &mut json).unwrap();
        assert_eq!(json, want, "{dropped:?}");
    }
}

/// A repeat whose first fields are renamed out of the element still starts it
/// at its next field, written directly, after a filter, or after a copy
/// through `write_to`. A child's repeat renamed out with them doesn't end it.
#[test]
#[cfg(feature = "record")]
fn a_repeat_survives_its_first_fields_renamed_out() {
    use crate::number::NumberReading;
    type Rename = (&'static str, usize, &'static str);
    /// Drops the empty `#text` an element writes unless a filter removed it.
    fn drop_empty_text(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                map.retain(|k, v| !(k == "#text" && v == ""));
                map.values_mut().for_each(drop_empty_text);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(drop_empty_text),
            _ => {}
        }
    }
    let rows: [(&str, &[Rename], serde_json::Value); 4] = [
        (
            r#"<r><a x="1" y="2"/><a x="3" y="4"/></r>"#,
            &[("r.a.@x", 1, "q.x")],
            serde_json::json!({"r": {"a": [{"@x": "1", "@y": "2"}, {"@y": "4"}]}, "q": {"x": "3"}}),
        ),
        (
            r#"<r><a x="1"><b>1</b><b>2</b><c>3</c></a><a x="2"><b>4</b><b>5</b><c>6</c></a></r>"#,
            &[
                ("r.a.@x", 1, "q.x"),
                ("r.a.b", 2, "q.b1"),
                ("r.a.b", 3, "q.b2"),
            ],
            serde_json::json!({
                "r": {"a": [{"@x": "1", "b": ["1", "2"], "c": "3"}, {"c": "6"}]},
                "q": {"x": "2", "b1": "4", "b2": "5"},
            }),
        ),
        (
            r#"<r><a x="1"><b>1</b><b>2</b></a><a x="2"><b>4</b><b>5</b><b>6</b><c>7</c></a></r>"#,
            &[
                ("r.a.@x", 1, "q.x"),
                ("r.a.b", 2, "q.b1"),
                ("r.a.b", 3, "q.b2"),
            ],
            serde_json::json!({
                "r": {"a": [{"@x": "1", "b": ["1", "2"]}, {"b": "6", "c": "7"}]},
                "q": {"x": "2", "b1": "4", "b2": "5"},
            }),
        ),
        (
            "<r><m>1</m><n>2</n><o>3</o><m>4</m><n>5</n><o>6</o><p>7</p></r>",
            &[("r.m", 1, "q.m"), ("r.n", 1, "q.n"), ("r.o", 1, "q.o")],
            serde_json::json!({
                "r": {"m": "1", "n": "2", "o": "3", "p": "7"},
                "q": {"m": "4", "n": "5", "o": "6"},
            }),
        ),
    ];
    let mut wrong = Vec::new();
    for (doc, renames, want) in rows {
        for how in ["direct", "retain", "write_to"] {
            let mut fields = Fields::new();
            let read = Xml::new().parse(doc.as_bytes(), &mut fields);
            assert!(matches!(read, Ok(Parsed::Done)));
            let at: Vec<usize> = renames
                .iter()
                .map(|&(name, nth, _)| {
                    fields
                        .names()
                        .enumerate()
                        .filter(|&(_, n)| n == name)
                        .nth(nth)
                        .unwrap()
                        .0
                })
                .collect();
            for (&i, &(_, _, to)) in at.iter().zip(renames) {
                fields.rename(i, to);
            }
            let mut copy = Fields::new();
            let fields = match how {
                "retain" => {
                    fields.retain(|name, _| name != "r.a");
                    &fields
                }
                "write_to" => {
                    fields.write_to(&mut copy);
                    &copy
                }
                _ => &fields,
            };
            let mut json = String::new();
            let wrote = fields.write_json(NumberReading::Exact, &mut json);
            let mut value: serde_json::Value = match wrote {
                Ok(()) => serde_json::from_str(&json).unwrap(),
                Err(e) => serde_json::json!(format!("{e:?}")),
            };
            drop_empty_text(&mut value);
            if value != want {
                wrong.push(format!("{how} {doc}: {value}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Thousands of sibling names of one length and the same end bytes, each
/// written twice, cost a linear count of name reads: one a repeat, and each
/// name read again as the sibling table grows.
#[test]
fn many_sibling_names_cost_linear_work() {
    use std::fmt::Write as _;
    let n = 3_000;
    let mut doc = String::from("<r>");
    for i in (0..n).chain(0..n) {
        write!(doc, "<n{i:04}x/>").unwrap();
    }
    doc.push_str("</r>");
    super::NAME_COMPARES.with(|c| c.set(0));
    let mut fields = Fields::new();
    assert!(matches!(
        Xml::new().parse(doc.as_bytes(), &mut fields),
        Ok(Parsed::Done)
    ));
    assert_eq!(fields.repeat_count(), n);
    let compares = super::NAME_COMPARES.with(std::cell::Cell::get);
    assert!(compares < 3 * n, "{compares} name reads for {n} names");
}

/// Repeats renamed out of their elements cost work linear in the siblings, and
/// a name of thousands of keys after a repeat that waits costs no more than one
/// of hundreds.
#[test]
#[cfg(feature = "record")]
fn many_repeats_renamed_out_cost_linear_work() {
    use std::fmt::Write as _;

    use crate::sub::parser::parse::fields::REPEAT_WORK;
    type Case = fn(usize) -> (String, Vec<(usize, String)>);
    let siblings: Case = |n| {
        let mut doc = String::from("<r>");
        for i in (0..n).chain(0..n) {
            write!(doc, "<n{i:05}>v</n{i:05}>").unwrap();
        }
        doc.push_str("</r>");
        let renames = (0..n).map(|i| (n + i, format!("q.n{i:05}"))).collect();
        (doc, renames)
    };
    let deep_name: Case = |n| {
        let doc = "<r><a>1</a><a>2</a><c>3</c></r>".to_owned();
        (
            doc,
            vec![(1, "q.a".to_owned()), (2, format!("q{}", ".d".repeat(n)))],
        )
    };
    // One element name of many dots waits below each, then short repeats follow it.
    let long_name: Case = |n| {
        let mut doc = String::from("<r>");
        let long = format!("a{}", ".".repeat(n));
        for name in [&*long, &*long].into_iter().chain(vec!["b"; n]) {
            write!(doc, "<{name}><x>1</x><y>2</y></{name}>").unwrap();
        }
        doc.push_str("</r>");
        (doc, (0..n + 2).map(|i| (2 * i, "q".to_owned())).collect())
    };
    for (what, case, most, holds) in [
        ("siblings", siblings, 10, false),
        ("keys", deep_name, 1, false),
        ("dots", long_name, 10, true),
    ] {
        let work = |n: usize| {
            let (doc, renames) = case(n);
            let mut fields = Fields::new();
            let read = Xml::new().parse(doc.as_bytes(), &mut fields);
            assert!(matches!(read, Ok(Parsed::Done)));
            for (i, to) in &renames {
                fields.rename(*i, to);
            }
            REPEAT_WORK.with(|work| work.set(0));
            assert!(
                fields
                    .repeat_starts()
                    .iter()
                    .all(|&(.., held)| held == holds)
            );
            let mut copy = Fields::new();
            fields.write_to(&mut copy);
            REPEAT_WORK.with(std::cell::Cell::get)
        };
        let (small, large) = (work(500), work(4_000));
        assert!(
            small > 0 && large <= most * small,
            "{small} bytes at 500 {what}, {large} at 4000"
        );
    }
}

/// An element `depth` deep at most. `grouped` puts the repeats of a name
/// next to each other.
fn element(depth: u32, grouped: bool) -> BoxedStrategy<String> {
    let name = prop::sample::select(vec!["a", "b", "c", "item"]);
    let text = prop::sample::select(vec!["x", "two words", "1 &lt; 2", "\u{e9}t\u{e9}", "42"]);
    let attributes =
        prop::sample::subsequence(vec![" x=\"1\"", " y=\"a b\"", " z=\"&amp;\""], 0..=3)
            .prop_map(|chosen| chosen.concat());
    let leaf =
        (name.clone(), attributes.clone(), text).prop_map(|(n, a, t)| format!("<{n}{a}>{t}</{n}>"));
    if depth == 0 {
        return leaf.boxed();
    }
    let named = |kid: &str| kid[1..].split([' ', '>']).next().map(str::to_owned);
    let children =
        prop::collection::vec(element(depth - 1, grouped), 1..4).prop_map(move |mut kids| {
            if grouped {
                kids.sort_by_key(|kid| named(kid));
            }
            kids.join("\n  ")
        });
    let container =
        (name, attributes, children).prop_map(|(n, a, kids)| format!("<{n}{a}>\n  {kids}\n</{n}>"));
    prop_oneof![leaf, container].boxed()
}

/// A JSON object from `xml::to_json` as this parser's rows, by the one
/// mapping between the two: `@k` is `<path>.@k`, `#text` is `<path>`, a
/// child's array is its name written once a value.
fn from_json(path: &str, value: &serde_json::Value, out: &mut Rows) {
    let serde_json::Value::Object(object) = value else {
        out.push((path.to_owned(), value.as_str().unwrap().to_owned()));
        return;
    };
    for (key, value) in object {
        match (key.as_str(), value) {
            ("_xml", _) => {}
            ("#text", text) => out.push((path.to_owned(), text.as_str().unwrap().to_owned())),
            (attribute, text) if attribute.starts_with('@') => {
                out.push((
                    format!("{path}.{attribute}"),
                    text.as_str().unwrap().to_owned(),
                ));
            }
            (child, serde_json::Value::Array(values)) => {
                for value in values {
                    from_json(&format!("{path}.{child}"), value, out);
                }
            }
            (other, value) => panic!("{other}: {value}"),
        }
    }
}

proptest! {
    /// Where `to_json` loses nothing this parser keeps, the two agree.
    #[test]
    fn the_parser_agrees_with_to_json_where_it_loses_nothing(doc in element(3, true)) {
        let json = crate::sub::xml::xml::to_json(doc.as_bytes(), &crate::sub::xml::xml::XmlConfig::default()).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let root = json["_xml"]["element"].as_str().unwrap().to_owned();
        let mut theirs = Rows::new();
        from_json(&root, &json, &mut theirs);
        let mut ours = parsed(&Xml::new(), &doc);
        theirs.sort();
        ours.sort();
        prop_assert_eq!(ours, theirs, "{}", doc);
    }

    /// `Fields::write_json` of what the parser reads, repeats anywhere, is
    /// what `to_json` writes with arrays only for a repeat.
    #[cfg(feature = "record")]
    #[test]
    fn a_record_writes_the_json_to_json_writes(doc in element(3, false)) {
        let mut fields = Fields::new();
        prop_assert!(matches!(Xml::new().parse(doc.as_bytes(), &mut fields), Ok(Parsed::Done)));
        let mut json = String::new();
        fields.write_json(crate::number::NumberReading::Exact, &mut json).unwrap();
        prop_assert_eq!(super::agrees_with_to_json(doc.as_bytes(), &json), Ok(()), "{}", doc);
    }

    /// A record copied in one step is the record copied by field, with the
    /// repeats of its first fields renamed out of their elements.
    #[test]
    fn a_copy_in_one_step_is_the_copy_by_field(
        doc in element(3, false),
        renames in prop::collection::vec(
            (any::<prop::sample::Index>(), prop::sample::select(vec!["q", "q.a", "x.y"])),
            0..5,
        ),
    ) {
        let mut src = Fields::new();
        prop_assert!(matches!(Xml::new().parse(doc.as_bytes(), &mut src), Ok(Parsed::Done)));
        for (at, name) in &renames {
            src.rename(at.index(src.len()), name);
        }
        let (mut whole, mut by_field) = (Fields::new(), FieldByField::default());
        src.write_to(&mut whole);
        src.write_to(&mut by_field);
        prop_assert_eq!(rows(&whole), rows(&by_field.0), "{}", doc);
        let held = |f: &Fields<'_>| -> Vec<(usize, String)> {
            f.repeat_starts()
                .into_iter()
                .filter(|&(.., held)| held)
                .map(|(at, name, _)| (at, name.to_owned()))
                .collect()
        };
        prop_assert_eq!(held(&whole), held(&by_field.0), "{}", doc);
    }

    /// A document with one byte changed never panics, and one that is
    /// refused leaves the sink and its prefixes as they were.
    #[test]
    fn a_damaged_document_is_refused_whole(
        doc in element(3, true),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = doc.into_bytes();
        let at = at.index(bytes.len());
        bytes[at] = byte;
        let xml = Xml::new();
        let mut out = Fields::new();
        let result = xml.parse(&bytes, &mut out);
        if !matches!(result, Ok(Parsed::Done)) {
            prop_assert!(out.is_empty());
        }
        out.field("probe", FieldValue::borrowed(b"", Hint::Text));
        prop_assert_eq!(out.name_at(out.len() - 1), Some("probe"));
        let fired = xml.signature().may_match(&bytes);
        prop_assert!(fired || matches!(result, Ok(Parsed::NoMatch)));
    }
}

/// A Windows event with a control character in a command line, as a reference
/// or as the byte, reads: the audit event isn't one its subject can make
/// unreadable.
#[test]
fn a_control_character_in_an_event_is_read() {
    let keyed = Xml::from_config(
        "xml",
        &XmlParserConfig {
            keyed: vec![Keyed::new("Event.EventData.Data", "Name")],
        },
    )
    .unwrap();
    for (doc, value) in [
        (
            "<Event><EventData><Data Name=\"CommandLine\">cmd &#x1; /c x</Data></EventData></Event>",
            "cmd \u{1} /c x",
        ),
        (
            "<Event><EventData><Data Name=\"CommandLine\">cmd \u{1} /c x</Data></EventData></Event>",
            "cmd \u{1} /c x",
        ),
        (
            "<Event><EventData><Data Name=\"CommandLine\">a&#8;b&#x1F;c</Data></EventData></Event>",
            "a\u{8}b\u{1f}c",
        ),
    ] {
        let got = parsed(&keyed, doc);
        assert_eq!(
            got,
            want(&[("Event.EventData.CommandLine", value)]),
            "{doc:?}"
        );
    }
    let xml = Xml::new();
    for refused in ["<a>&#0;</a>", "<a>&#xD800;</a>", "<a>&#xFFFE;</a>"] {
        assert!(
            matches!(
                xml.parse(refused.as_bytes(), &mut Fields::new()),
                Err(ParseError::Malformed { .. })
            ),
            "{refused}"
        );
    }
}

/// A colon in a quoted value says nothing about the names, and one outside the values is a prefix.
#[test]
fn only_a_colon_outside_the_values_reads_the_names_again() {
    for (raw, want) in [
        (r#" u="http://x" t='12:00'"#, false),
        (r#" k='x:"' n:k="2""#, true),
        (r#" k="a'b:c" j='d"e:f'"#, false),
        (r#" n:k="v""#, true),
        (r#" k="open:"#, false),
        ("", false),
    ] {
        assert_eq!(colon_outside_values(raw.as_bytes()), want, "{raw}");
    }
}

/// Attributes of one local name under different prefixes keep their prefixes, so
/// neither is lost, and `xml::to_json` writes the same keys.
#[cfg(feature = "record")]
#[test]
fn attributes_of_one_local_name_keep_their_prefixes() {
    use crate::number::NumberReading;
    let xml = Xml::new();
    let cases = [
        (
            r#"<e xmlns:p="urn:p" xmlns:q="urn:q" p:name="a" q:name="b"/>"#,
            r##"{"e":{"@p:name":"a","@q:name":"b","#text":""}}"##,
        ),
        (
            r#"<e xmlns:p="urn:p" p:name="a" name="b"/>"#,
            r##"{"e":{"@p:name":"a","@name":"b","#text":""}}"##,
        ),
        (
            r#"<e xmlns:p="urn:p" p:id="1" id="2" p:x="3"/>"#,
            r##"{"e":{"@p:id":"1","@id":"2","@x":"3","#text":""}}"##,
        ),
    ];
    for (doc, want) in cases {
        let mut fields = Fields::new();
        assert!(
            matches!(xml.parse(doc.as_bytes(), &mut fields), Ok(Parsed::Done)),
            "{doc}"
        );
        let mut json = String::new();
        fields.write_json(NumberReading::Exact, &mut json).unwrap();
        assert_eq!(json, want, "{doc}");
        assert_eq!(
            super::agrees_with_to_json(doc.as_bytes(), &json),
            Ok(()),
            "{doc}"
        );
    }
}
