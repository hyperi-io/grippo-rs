// Project:   grippo
// File:      crates/grippo/src/sub/record/record/xml/tests.rs
// Purpose:   Tests for reading raw XML as a record
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! XML read as a record, walked and written back, against roxmltree reading
//! the same document into a tree.

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::ControlFlow;

use proptest::prelude::*;
use roxmltree::Document;

use grippo_testkit::xml_docs::{document, write_element};

use crate::sub::core::Value;

use super::{Path, Place, Xml, XmlAt};
use crate::sub::record::record::{Kind, Miss, Reads, Record, Walk};

/// What a read gives, with a container's text read as JSON.
#[derive(Debug, Clone, PartialEq)]
enum Want {
    Str(String),
    Map(serde_json::Value),
}

/// A path read in full: its kind, its value and its text, or the miss.
fn read(record: Xml<'_>, path: &[&str]) -> Result<Want, Miss> {
    let at = record.find(path)?;
    let text = record.text(at)?;
    // `Record::value`, as `value` names `Xml`'s own read in this module.
    match (record.kind(at)?, Record::value(record, at)?) {
        (Kind::Str, Value::Str(s)) => {
            assert_eq!(s, text, "{path:?}");
            Ok(Want::Str(s.into_owned()))
        }
        (Kind::Map, Value::Map(json)) => {
            assert_eq!(json, text, "{path:?}");
            Ok(Want::Map(serde_json::from_str(&json).unwrap()))
        }
        other => panic!("{path:?}: {other:?}"),
    }
}

#[allow(clippy::unnecessary_wraps, reason = "a table row's want is a result")]
fn s(text: &str) -> Result<Want, Miss> {
    Ok(Want::Str(text.to_owned()))
}

#[allow(clippy::unnecessary_wraps, reason = "a table row's want is a result")]
const fn map(value: serde_json::Value) -> Result<Want, Miss> {
    Ok(Want::Map(value))
}

const EVENT: &str = "<?xml version=\"1.0\"?>\n<!-- lead -->\n\
<e:Event xmlns:e=\"urn:e\" xmlns=\"urn:d\">\n  <System>\n\
    <Provider Name=\"Security\" Guid='{x}'/>\n\
    <EventID>4624</EventID>\n\
    <Level></Level>\n\
    <Note>a &amp; b &#x41;<!-- c --><![CDATA[<raw> &amp;]]>&lt;</Note>\n\
    <Lines>a\r\nb\rc</Lines>\n\
  </System>\n  <EventData>\n\
    <Data Name=\"SubjectUserName\">svc</Data>\n\
    <Data Name=\"TargetUserName\">bob</Data>\n\
    <e:Data Name='Quote' e:Kind=\"q &quot;x&quot;&#9;t\">it's</e:Data>\n\
  </EventData>\n</e:Event>\n<!-- tail -->\n";

#[test]
fn an_xml_record_reads_elements_and_attributes_and_names_each_miss() {
    let xml = Xml::new(EVENT.as_bytes());
    let system = serde_json::json!({
        "Provider": {"@Name": "Security", "@Guid": "{x}"},
        "EventID": "4624",
        "Level": "",
        "Note": "a & b A<raw> &amp;<",
        "Lines": "a\nb\nc",
    });
    let cases: &[(&[&str], Result<Want, Miss>)] = &[
        (&["Event", "System", "EventID"], s("4624")),
        (&["Event", "System", "Provider", "@Name"], s("Security")),
        (&["Event", "System", "Provider", "@Guid"], s("{x}")),
        (&["Event", "System", "Provider"], s("")),
        (&["Event", "System", "Level"], s("")),
        (&["Event", "System", "Note"], s("a & b A<raw> &amp;<")),
        (&["Event", "System", "Lines"], s("a\nb\nc")),
        (&["Event", "System"], map(system.clone())),
        (&["Event[0]", "System"], map(system)),
        (&["Event", "EventData", "Data"], s("svc")),
        (&["Event", "EventData", "Data[0]"], s("svc")),
        (&["Event", "EventData", "Data[1]"], s("bob")),
        (&["Event", "EventData", "Data[2]"], s("it's")),
        (
            &["Event", "EventData", "Data/@Name"],
            Err(Miss::MissingField),
        ),
        (
            &["Event", "EventData", "Data", "@Name"],
            s("SubjectUserName"),
        ),
        (
            &["Event", "EventData", r#"Data[@Name="TargetUserName"]"#],
            s("bob"),
        ),
        (
            &["Event", "EventData", "Data[@Name='Quote']", "@Kind"],
            s("q \"x\"\tt"),
        ),
        (
            &["Event", "EventData"],
            map(serde_json::json!({"Data": [
                {"@Name": "SubjectUserName", "#text": "svc"},
                {"@Name": "TargetUserName", "#text": "bob"},
                {"@Name": "Quote", "@Kind": "q \"x\"\tt", "#text": "it's"},
            ]})),
        ),
        (&["Event", "EventData", "Data[3]"], Err(Miss::MissingField)),
        (&["Event", "EventData", "Data[01]"], Err(Miss::MissingField)),
        (&["Event", "EventData", "Data[x]"], Err(Miss::MissingField)),
        (
            &["Event", "EventData", "Data[@Name=bob]"],
            Err(Miss::MissingField),
        ),
        (
            &["Event", "EventData", r#"Data[@Name="nobody"]"#],
            Err(Miss::MissingField),
        ),
        (&["Event", "Nope"], Err(Miss::MissingField)),
        (&["Event", "@xmlns"], Err(Miss::MissingField)),
        (&["Event", "@e"], Err(Miss::MissingField)),
        (
            &["Event", "System", "Provider", "@Nope"],
            Err(Miss::MissingField),
        ),
        (
            &["Event", "System", "EventID", "x"],
            Err(Miss::WrongParentType),
        ),
        (
            &["Event", "System", "Level", "x"],
            Err(Miss::WrongParentType),
        ),
        (
            &["Event", "System", "Provider", "x"],
            Err(Miss::WrongParentType),
        ),
        (
            &["Event", "System", "Provider", "@Name", "x"],
            Err(Miss::WrongParentType),
        ),
        (&["Event[1]"], Err(Miss::MissingRoot)),
        (&["Nope"], Err(Miss::MissingRoot)),
        (&["@xmlns"], Err(Miss::MissingRoot)),
        (&[], Err(Miss::MissingRoot)),
    ];
    for (path, want) in cases {
        assert_eq!(read(xml, path), *want, "{path:?}");
    }
    let system = xml.find(&["Event", "System"]).unwrap();
    let id = xml.find_below(system, &["EventID"]).unwrap();
    assert_eq!(
        Record::value(xml, id),
        Ok(Value::Str(Cow::Borrowed("4624")))
    );
    assert_eq!(xml.find_below(system, &[] as &[&str]), Ok(system));
    let name = xml.find(&["Event", "System", "Provider", "@Name"]).unwrap();
    assert!(matches!(
        Record::value(xml, name),
        Ok(Value::Str(Cow::Borrowed(_)))
    ));
}

#[test]
fn a_malformed_document_is_malformed_where_it_is_read() {
    // A path, then whether a lazy read meets the fault on it.
    let cases: &[(&[u8], &[&str], bool)] = &[
        (b"<a><b>1</c></a>", &["a", "b"], true),
        (b"<a>&bogus;</a>", &["a"], true),
        (b"<a>&#0;</a>", &["a"], true),
        (b"<a b=\"&bogus;\"/>", &["a", "@b"], true),
        (b"<a b=1/>", &["a", "@b"], true),
        (b"<a><b>", &["a", "b"], true),
        (b"<a><b>", &["a", "c"], true),
        (b"<a>\xff</a>", &["a"], true),
        (b"<!DOCTYPE a><a/>", &["a"], true),
        (b"", &["a"], true),
        (b"text", &["a"], true),
        (b"</a>", &["a"], true),
        (b"<a><!DOCTYPE b></a>", &["a", "b"], true),
        // Past what a read needs, so only a walk finds it.
        (b"<a x=\"1\" x=\"2\"/>", &["a", "@x"], false),
        (b"<a/><b/>", &["a"], false),
        (b"<a/>x", &["a"], false),
        (b"<a><b>1</b><c>&bad;</c></a>", &["a", "b"], false),
        (b"<a><b>1</b></c>", &["a", "b"], false),
        (b"<a><b>1</b></a", &["a", "b"], false),
    ];
    for (doc, path, lazy) in cases {
        let xml = Xml::new(doc);
        let got = xml.find(path).and_then(|at| xml.scalar(at));
        assert_eq!(
            got == Err(Miss::Malformed),
            *lazy,
            "{doc:?} {path:?}: {got:?}"
        );
        let mut nodes = 0;
        assert_eq!(xml.walk(|_| nodes += 1), Err(Miss::Malformed), "{doc:?}");
        assert_eq!(nodes, 0, "{doc:?}");
    }
    // Deep nesting walks, and a container's JSON text stops at 128 below it.
    let deep = format!("{}x{}", "<a>".repeat(130), "</a>".repeat(130));
    let xml = Xml::new(deep.as_bytes());
    let mut nodes = 0;
    assert_eq!(xml.walk(|_| nodes += 1), Ok(()));
    assert_eq!(nodes, 130);
    let root = xml.find(&["a"]).unwrap();
    assert_eq!(xml.kind(root), Ok(Kind::Map));
    assert_eq!(xml.scalar(root), Ok(None));
    assert_eq!(xml.text(root), Err(Miss::Malformed));
    assert_eq!(Record::value(xml, root), Err(Miss::Malformed));
    let third = xml.find(&["a", "a", "a"]).unwrap();
    assert!(xml.text(third).is_ok());
}

#[test]
fn a_repeated_attribute_is_found_past_the_list_scan() {
    let tag = |names: &[usize]| {
        let mut tag = String::from("<r");
        for n in names {
            tag.push_str(" a");
            tag.push_str(&n.to_string());
            tag.push_str("=\"1\"");
        }
        tag.push_str("/>");
        tag
    };
    let distinct: Vec<usize> = (0..300).collect();
    assert_eq!(Xml::new(tag(&distinct).as_bytes()).walk(|_| {}), Ok(()));
    for repeat in [3, 15, 16, 17, 200, 299] {
        let mut names = distinct.clone();
        names.push(repeat);
        let doc = tag(&names);
        let mut nodes = 0;
        assert_eq!(
            Xml::new(doc.as_bytes()).walk(|_| nodes += 1),
            Err(Miss::Malformed),
            "a{repeat}"
        );
        assert_eq!(nodes, 0, "a{repeat}");
    }
    assert_eq!(
        Xml::new(tag(&[1, 2, 1]).as_bytes()).walk(|_| {}),
        Err(Miss::Malformed)
    );
    // A tag's names don't carry to the next tag.
    let two = format!("<r>{}{}</r>", tag(&[1, 2]), tag(&[1, 2]));
    assert_eq!(Xml::new(two.as_bytes()).walk(|_| {}), Ok(()));
    // A tag past the list after a wider one reads with a set of its own.
    let narrow: Vec<usize> = (0..20).collect();
    let mut repeated = narrow.clone();
    repeated.push(5);
    let after = |second: &[usize]| format!("<r>{}{}</r>", tag(&distinct), tag(second));
    assert_eq!(Xml::new(after(&narrow).as_bytes()).walk(|_| {}), Ok(()));
    assert_eq!(
        Xml::new(after(&repeated).as_bytes()).walk(|_| {}),
        Err(Miss::Malformed)
    );
}

/// Every node a walk gives: depth, key, kind and text.
fn walked(xml: Xml<'_>) -> Result<Vec<(usize, String, Kind, String)>, Miss> {
    let mut nodes = Vec::new();
    xml.walk(|n| nodes.push(n))?;
    nodes
        .into_iter()
        .map(|n| {
            let key = n.key.map_or_default(Cow::into_owned);
            Ok((n.depth, key, n.kind, xml.text(n.at)?.into_owned()))
        })
        .collect()
}

#[test]
fn an_xml_walk_gives_each_element_then_its_attributes() {
    let doc = "\u{FEFF}<?xml version=\"1.0\"?><r xmlns:p=\"u\" id=\"1\">text<p:a k='v' p:j=\"&lt;\">x</p:a>\
               <b><!-- c --><c/></b><a>y<![CDATA[z]]></a></r>";
    let row = |depth, key: &str, kind, text: &str| (depth, key.to_owned(), kind, text.to_owned());
    let want = vec![
        row(
            0,
            "r",
            Kind::Map,
            r##"{"@id":"1","a":[{"@k":"v","@j":"<","#text":"x"},"yz"],"b":{"c":""}}"##,
        ),
        row(1, "@id", Kind::Str, "1"),
        row(1, "#text", Kind::Str, "text"),
        row(1, "a", Kind::Str, "x"),
        row(2, "@k", Kind::Str, "v"),
        row(2, "@j", Kind::Str, "<"),
        row(1, "b", Kind::Map, r#"{"c":""}"#),
        row(2, "#comment", Kind::Str, " c "),
        row(2, "c", Kind::Str, ""),
        row(1, "a", Kind::Str, "yz"),
    ];
    let got = walked(Xml::new(doc.as_bytes())).unwrap();
    assert_eq!(got.len(), want.len());
    for (got, want) in got.iter().zip(&want) {
        if want.2 == Kind::Map {
            let parse = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap();
            assert_eq!((got.0, &got.1, got.2), (want.0, &want.1, want.2));
            assert_eq!(parse(&got.3), parse(&want.3), "{}", want.1);
        } else {
            assert_eq!(got, want);
        }
    }
    // XML has no form feed, so one is shown and not passed over as space.
    let nodes = walked(Xml::new(b"<r>\x0c<a/><!--\x0c--></r>")).unwrap();
    let keys: Vec<&str> = nodes.iter().map(|n| n.1.as_str()).collect();
    assert_eq!(keys, ["r", "#text", "a", "#comment"]);
}

const KEYED: &str = "<Event><EventData><Data Name=\"Password\" Kind=\"k\">x</Data>\
                     <Data Name=\" \">blank</Data><Data>bare</Data>\
                     <e:Data xmlns:e=\"urn:e\" e:Name=\"a&amp;b\">amp</e:Data></EventData>\
                     <Data Name=\"Top\">t</Data></Event>";

#[test]
fn a_keyed_element_walks_and_reads_by_its_attribute_value() {
    let rules = [crate::sub::record::xml::Keyed::new(
        "Event.EventData.Data",
        "Name",
    )];
    let xml = Xml::new(KEYED.as_bytes()).with_keyed(&rules);
    let row = |depth, key: &str, kind, text: &str| (depth, key.to_owned(), kind, text.to_owned());
    let data = r##"{"Password":{"@Kind":"k","#text":"x"},"Data":[{"@Name":" ","#text":"blank"},"bare"],"a&b":"amp"}"##;
    let event = format!(r##"{{"EventData":{data},"Data":{{"@Name":"Top","#text":"t"}}}}"##);
    let want = vec![
        row(0, "Event", Kind::Map, &event),
        row(1, "EventData", Kind::Map, data),
        row(2, "Password", Kind::Str, "x"),
        row(3, "@Kind", Kind::Str, "k"),
        row(2, "Data", Kind::Str, "blank"),
        row(3, "@Name", Kind::Str, " "),
        row(2, "Data", Kind::Str, "bare"),
        row(2, "a&b", Kind::Str, "amp"),
        row(1, "Data", Kind::Str, "t"),
        row(2, "@Name", Kind::Str, "Top"),
    ];
    let got = walked(xml).unwrap();
    assert_eq!(got.len(), want.len(), "{got:?}");
    let parse = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap();
    for (got, want) in got.iter().zip(&want) {
        if want.2 == Kind::Map {
            assert_eq!((got.0, &got.1, got.2), (want.0, &want.1, want.2));
            assert_eq!(parse(&got.3), parse(&want.3), "{}", want.1);
        } else {
            assert_eq!(got, want);
        }
    }
    let rows: &[(&[&str], Result<Want, Miss>)] = &[
        (&["Event", "EventData", "Password"], s("x")),
        (&["Event", "EventData", "a&b"], s("amp")),
        (&["Event", "EventData", r#"Data[@Name="Password"]"#], s("x")),
        (&["Event", "EventData", "Data"], s("x")),
        (&["Event", "EventData", "Data[1]"], s("blank")),
        (&["Event", "EventData", "Password", "@Name"], s("Password")),
        (&["Event", "EventData", " "], Err(Miss::MissingField)),
        (&["Event", "Top"], Err(Miss::MissingField)),
        (
            &["Event", "EventData", "Password", "x"],
            Err(Miss::WrongParentType),
        ),
        (&["Event", "EventData"], map(parse(data))),
    ];
    for (path, want) in rows {
        assert_eq!(read(xml, path), *want, "{path:?}");
    }
    let below = xml.find(&["Event", "EventData"]).unwrap();
    let at = xml.find_below(below, &["Password"]).unwrap();
    assert_eq!(xml.text(at).unwrap(), "x");
    // The element sits in another document, where this one holds no such tag.
    let other = Xml::new(b"<Events/><Data>x</Data>");
    let event = xml.find(&["Event"]).unwrap();
    assert_eq!(other.find_below(event, &["Data"]), Err(Miss::Malformed));
    let plain = Xml::new(KEYED.as_bytes());
    assert_eq!(
        plain.find(&["Event", "EventData", "Password"]),
        Err(Miss::MissingField)
    );
}

const SPLICE: &str = "<r a=\"1\" b='2'><t>old</t><s x='1'/><m x=\"1\" xmlns:p=\"u\">\
                      <n>1</n>mixed</m><u>&amp;</u></r>";

/// Where each value in [`SPLICE`] sits.
fn spliced_at(xml: Xml<'_>, path: &[&str]) -> XmlAt {
    let mut keys = vec!["r"];
    keys.extend_from_slice(path);
    xml.find(&keys).unwrap()
}

#[test]
fn spliced_text_is_escaped_for_where_it_lands() {
    let xml = Xml::new(SPLICE.as_bytes());
    let at = |path: &[&str]| spliced_at(xml, path);
    // Given back to front: a write-back takes them in any order.
    let edits: Vec<(XmlAt, &[u8])> = vec![
        (at(&["u"]), b"a\xffb\x01"),
        (at(&["m"]), b"[R]"),
        (at(&["s"]), b"v"),
        (at(&["t"]), b"a<b>&\r\n]]>"),
        (at(&["@b"]), b"it's\t\n\""),
        (at(&["@a"]), b"x\"y&<'"),
    ];
    let mut out = b"keep:".to_vec();
    xml.splice_text(&edits, &mut out).unwrap();
    let want = "keep:<r a=\"x&quot;y&amp;&lt;'\" b='it&apos;s&#9;&#10;\"'>\
                <t>a&lt;b&gt;&amp;&#13;\n]]&gt;</t><s x='1'>v</s><m xmlns:p=\"u\">[R]</m>\
                <u>a\u{FFFD}b\u{FFFD}</u></r>";
    assert_eq!(String::from_utf8_lossy(&out), want);
    let doc = std::str::from_utf8(&out[5..]).unwrap();
    let tree = Document::parse(doc).unwrap();
    let root = tree.root_element();
    assert_eq!(root.attribute("a"), Some("x\"y&<'"));
    assert_eq!(root.attribute("b"), Some("it's\t\n\""));
    let back = Xml::new(doc.as_bytes());
    let cases: &[(&[&str], &str)] = &[
        (&["r", "t"], "a<b>&\r\n]]>"),
        (&["r", "@a"], "x\"y&<'"),
        (&["r", "@b"], "it's\t\n\""),
        (&["r", "s"], "v"),
        (&["r", "s", "@x"], "1"),
        (&["r", "m"], "[R]"),
        (&["r", "u"], "a\u{FFFD}b\u{FFFD}"),
    ];
    for (path, want) in cases {
        assert_eq!(read(back, path), s(want), "{path:?}");
    }
}

/// Text no element holds is written back where it sits: text and CDATA
/// beside a child as escaped text, a comment or instruction with a space
/// breaking what would end it, and a comment in a text element with that
/// element's text.
#[test]
fn text_no_element_holds_is_written_back_in_place() {
    let doc = "<?xml version=\"1.0\"?><?a x?><!--p--><r>t<![CDATA[c]]><b>v<!--in--></b>\
               <!--q--><?p d?></r><!--e-->";
    let xml = Xml::new(doc.as_bytes());
    let mut nodes = Vec::new();
    xml.walk(|n| nodes.push((n.key.map_or_default(Cow::into_owned), n.at)))
        .unwrap();
    let edits: Vec<(XmlAt, &[u8])> = nodes
        .iter()
        .filter_map(|(key, at)| {
            let value: &[u8] = match key.as_str() {
                "#text" => b"a<b",
                "#comment" => b"x--y-",
                "#pi" => b"z?>w",
                "b" => b"B",
                _ => return None,
            };
            Some((*at, value))
        })
        .collect();
    assert_eq!(edits.len(), 8, "{nodes:?}");
    let mut out = Vec::new();
    xml.splice_text(&edits, &mut out).unwrap();
    let want = "<?xml version=\"1.0\"?><?a z? >w?><!--x- -y- --><r>a&lt;b<b>B</b>\
                <!--x- -y- --><?p z? >w?></r><!--x- -y- -->";
    assert_eq!(String::from_utf8_lossy(&out), want);
    assert!(Document::parse(std::str::from_utf8(&out).unwrap()).is_ok());
}

#[test]
fn a_bad_edit_leaves_the_output_as_it_was() {
    let xml = Xml::new(SPLICE.as_bytes());
    let other = Xml::new(b"<q><r>1</r></q>");
    let inside = |outer: &[&str], inner: &[&str]| {
        vec![
            (spliced_at(xml, outer), b"x".to_vec()),
            (spliced_at(xml, inner), b"y".to_vec()),
        ]
    };
    let foreign = |at: XmlAt| vec![(at, b"x".to_vec())];
    // An element written as its text alone drops its attributes, an edit to
    // one with them, and keeps its namespace declarations as they were.
    let mut alone = Vec::new();
    xml.splice_text(&[(spliced_at(xml, &["m"]), b"x")], &mut alone)
        .unwrap();
    let mut both = Vec::new();
    xml.splice_text(&inside(&["m"], &["m", "@x"]), &mut both)
        .unwrap();
    assert_eq!(both, alone);
    assert!(String::from_utf8_lossy(&both).contains("<m xmlns:p=\"u\">x</m>"));
    let cases = [
        inside(&["m"], &["m", "n"]),
        inside(&["t"], &["t"]),
        foreign(other.find(&["q", "r"]).unwrap()),
        foreign(XmlAt(Place::Attribute { start: 3, end: 5 })),
        foreign(XmlAt(Place::Attribute { start: 0, end: 1 })),
        foreign(XmlAt(Place::Attribute {
            start: 900,
            end: 901,
        })),
        foreign(XmlAt(Place::Element {
            lt: 900,
            content: 901,
            above: None,
        })),
        foreign(XmlAt(Place::Element {
            lt: 0,
            content: 4,
            above: None,
        })),
        foreign(XmlAt(Place::Text {
            start: 900,
            end: 901,
        })),
        foreign(XmlAt(Place::Text { start: 5, end: 900 })),
        foreign(XmlAt(Place::Text { start: 20, end: 10 })),
        foreign(XmlAt(Place::Comment {
            start: 10,
            end: 900,
        })),
        foreign(XmlAt(Place::Instruction {
            start: 900,
            end: 905,
        })),
        // Inside the document, where it holds no such text.
        foreign(XmlAt(Place::Comment { start: 5, end: 6 })),
        foreign(XmlAt(Place::Instruction { start: 5, end: 6 })),
        foreign(XmlAt(Place::Text { start: 5, end: 6 })),
    ];
    for edits in cases {
        let mut out = b"keep".to_vec();
        assert_eq!(
            xml.splice_text(&edits, &mut out),
            Err(Miss::Malformed),
            "{edits:?}"
        );
        assert_eq!(out, b"keep");
    }
    let mut out = Vec::new();
    xml.splice_text::<&[u8]>(&[], &mut out).unwrap();
    assert_eq!(out, SPLICE.as_bytes());
}

/// A document that declares an ASCII encoding holds a character past ASCII as
/// its reference, so it reads back, and none in a comment or an instruction.
#[test]
fn a_document_declared_ascii_stays_ascii() {
    let body = "<r a='x'>x<b/><!--x--><?p x?></r>";
    let mut at = Vec::new();
    for label in ["US-ASCII", "UTF-8"] {
        let doc = format!("<?xml version='1.0' encoding='{label}'?>{body}");
        let xml = Xml::new(doc.as_bytes());
        at.clear();
        xml.walk(|n| at.push((n.key.map_or_default(Cow::into_owned), n.at)))
            .unwrap();
        for (key, at) in &at {
            let mut out = Vec::new();
            let wrote = xml.splice_text(&[(*at, "\u{e9}\u{1}")], &mut out);
            let refused = label == "US-ASCII" && matches!(key.as_str(), "#comment" | "#pi");
            assert_eq!(wrote.is_err(), refused, "{label} {key}");
            let back = walked(Xml::new(&out));
            let held = back.is_ok_and(|b| b.iter().any(|n| n.3.contains("\u{e9}\u{FFFD}")));
            assert_eq!(held, !refused, "{label} {key}");
        }
    }
}

/// Places from a longer document read nothing, and don't panic, in a shorter one.
#[test]
fn text_between_places_the_document_doesnt_reach_is_nothing() {
    let xml = Xml::new(b"<r>a<b/>c</r>");
    let text = |start, end| XmlAt(Place::Text { start, end });
    let cases = [
        (text(0, 2), text(900, 905)),
        (text(900, 905), text(0, 2)),
        (text(4, 5), text(5, 4)),
        (text(0, 900), text(1000, 1001)),
    ];
    for (before, at) in cases {
        let mut out = b"keep".to_vec();
        xml.character_data_between(before, at, &mut out);
        assert_eq!(out, b"keep", "{before:?} {at:?}");
    }
    // The text between the self-closed `<b/>` and the end tag, as ever.
    let element = |lt, content| {
        XmlAt(Place::Element {
            lt,
            content,
            above: None,
        })
    };
    let mut out = Vec::new();
    xml.character_data_between(element(4, 8), element(9, 13), &mut out);
    assert_eq!(out, b"c");
}

/// What roxmltree reads for one node a walk gives.
struct Modelled {
    depth: usize,
    key: String,
    kind: Kind,
    /// The node's own value, `None` for a container.
    value: Option<String>,
    /// The path a find takes to it, and what that finds: an attribute path
    /// finds the first attribute with its local name. Text no element holds
    /// has no path.
    path: Vec<String>,
    found: Option<String>,
}

/// What roxmltree reads for each node a walk gives, in walk order.
fn model(tree: &Document<'_>) -> Vec<Modelled> {
    let mut rows = Vec::new();
    model_element(tree.root_element(), &mut rows);
    rows
}

/// The rows for `node`, its attributes and its content, in walk order.
fn model_element(node: roxmltree::Node<'_, '_>, rows: &mut Vec<Modelled>) {
    let ancestors: Vec<roxmltree::Node<'_, '_>> = node
        .ancestors()
        .filter(roxmltree::Node::is_element)
        .collect();
    let depth = ancestors.len() - 1;
    let mut path: Vec<String> = ancestors
        .iter()
        .rev()
        .map(|n| {
            let nth = n
                .prev_siblings()
                .skip(1)
                .filter(|s| s.is_element() && s.tag_name().name() == n.tag_name().name())
                .count();
            format!("{}[{nth}]", n.tag_name().name())
        })
        .collect();
    let local = node.tag_name().name().to_owned();
    let children = node.children().any(|c| c.is_element());
    let (kind, value) = if children {
        (Kind::Map, None)
    } else {
        let text: String = node
            .children()
            .filter(roxmltree::Node::is_text)
            .filter_map(|c| c.text())
            .collect();
        (Kind::Str, Some(text))
    };
    rows.push(Modelled {
        depth,
        key: local,
        kind,
        found: value.clone(),
        value,
        path: path.clone(),
    });
    for attribute in node.attributes() {
        let key = format!("@{}", attribute.name());
        let first = node.attributes().find(|a| a.name() == attribute.name());
        path.push(key.clone());
        rows.push(Modelled {
            depth: depth + 1,
            key,
            kind: Kind::Str,
            value: Some(attribute.value().to_owned()),
            path: path.clone(),
            found: first.map(|a| a.value().to_owned()),
        });
        path.pop();
    }
    // Text beside a child element joins across comments up to the next tag.
    let mut run = String::new();
    let push = |rows: &mut Vec<Modelled>, key: &str, text: &str| {
        if !text.trim_ascii().is_empty() {
            rows.push(Modelled {
                depth: depth + 1,
                key: key.to_owned(),
                kind: Kind::Str,
                value: Some(text.to_owned()),
                path: Vec::new(),
                found: None,
            });
        }
    };
    for child in node.children() {
        if child.is_element() {
            push(rows, "#text", &std::mem::take(&mut run));
            model_element(child, rows);
        } else if child.is_comment() {
            push(rows, "#comment", child.text().unwrap_or_default());
        } else if child.is_text() && children {
            run.push_str(child.text().unwrap_or_default());
        }
    }
    push(rows, "#text", &run);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn an_xml_record_agrees_with_roxmltree(root in document()) {
        let mut source = String::new();
        write_element(&root, true, &mut source);
        let Ok(tree) = Document::parse(&source) else { return Ok(()) };
        let xml = Xml::new(source.as_bytes());
        let walked = walked(xml).unwrap();
        let model = model(&tree);
        prop_assert_eq!(walked.len(), model.len(), "{}", source);
        for ((depth, key, kind, text), want) in walked.iter().zip(&model) {
            prop_assert_eq!((*depth, key, *kind), (want.depth, &want.key, want.kind), "{}", source);
            if let Some(value) = &want.value {
                prop_assert_eq!(text, value, "{}", source);
            }
            if want.path.is_empty() {
                continue;
            }
            let keys: Vec<&str> = want.path.iter().map(String::as_str).collect();
            let read = read(xml, &keys).unwrap();
            match &want.found {
                Some(found) => prop_assert_eq!(read, Want::Str(found.clone()), "{:?} {}", keys, source),
                None => prop_assert!(matches!(read, Want::Map(_)), "{:?} {}", keys, source),
            }
        }
    }
}

/// Holds `find_all` over `paths` to what `find` gives for each.
fn batch_agrees(xml: Xml<'_>, paths: &[Vec<&str>]) {
    let mut builder = Reads::builder();
    let slots: Vec<_> = paths.iter().map(|path| builder.path(path)).collect();
    let reads = builder.build();
    let mut got = vec![None; paths.len()];
    xml.find_all(&reads, |i, found| got[i] = Some(found));
    for (path, slot) in paths.iter().zip(&slots) {
        let shown = &path[path.len().saturating_sub(3)..];
        let want = xml.find(path);
        assert_eq!(
            got[slot.index()],
            Some(want),
            "{} keys ending {shown:?}",
            path.len()
        );
    }
}

/// A document nested far deeper than a call stack follows: `find` walks it a
/// level at a time, and so does the batched read.
#[test]
fn find_all_reads_past_the_depth_a_call_stack_holds_as_find_does() {
    const DEPTH: usize = 100_000;
    let doc = format!("{}{}", "<a>".repeat(DEPTH), "</a>".repeat(DEPTH));
    let deep = vec!["a"; DEPTH];
    let mut missing = vec!["a"; DEPTH - 1];
    missing.push("z");
    let mut shallow = vec!["a"; 3];
    shallow.push("z");
    batch_agrees(Xml::new(doc.as_bytes()), &[deep, missing, shallow]);
}

thread_local! {
    /// The bytes the batched read has passed over to reach a child's end.
    pub(super) static PASSED: Cell<usize> = const { Cell::new(0) };
}

/// Elements nested a level at a time, each with a path still open past the
/// child the deeper paths walk into, and some with a branch beside it. Each
/// byte is passed once, where passing each child again from its start would
/// pass the nesting once a level.
#[test]
fn find_all_passes_nested_content_once() {
    const DEPTH: usize = 400;
    let mut doc = String::from("<a/>");
    for _ in 0..DEPTH {
        doc = format!("<a>{doc}<z/><b><z/></b></a>");
    }
    let mut paths = Vec::new();
    for k in 1..=DEPTH {
        let mut open = vec!["a"; k];
        open.push("z");
        paths.push(open);
        if k % 3 == 0 {
            let mut branch = vec!["a"; k];
            branch.extend(["b", "z"]);
            paths.push(branch);
        }
    }
    PASSED.with(|n| n.set(0));
    batch_agrees(Xml::new(doc.as_bytes()), &paths);
    let passed = PASSED.with(Cell::get);
    assert!(
        passed <= doc.len(),
        "{passed} bytes passed in {} bytes",
        doc.len()
    );
}

#[test]
fn two_edits_to_one_empty_element_are_refused() {
    let xml = Xml::new(b"<r><e></e></r>");
    let e = xml.find(&["r", "e"]).unwrap();
    let mut out = Vec::new();
    let got = xml.splice_text(&[(e, &b"x"[..]), (e, &b"y"[..])], &mut out);
    assert_eq!(
        got,
        Err(Miss::Malformed),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

#[test]
fn two_edits_to_one_attribute_are_refused() {
    let xml = Xml::new(b"<r><a x=\"1\"/></r>");
    let x = xml.find(&["r", "a", "@x"]).unwrap();
    let mut out = Vec::new();
    let got = xml.splice_text(&[(x, &b"p"[..]), (x, &b"q"[..])], &mut out);
    assert_eq!(
        got,
        Err(Miss::Malformed),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

/// What each keyed rule names, by the paths that read it.
#[test]
fn a_keyed_rule_names_the_elements_at_its_path() {
    use crate::sub::record::xml::Keyed;

    type Row<'r> = (
        &'r [(&'r str, &'r str)],
        &'r str,
        &'r [&'r str],
        Result<Want, Miss>,
    );
    const SHARED: &[(&str, &str)] = &[("r.a.x", "n"), ("r.b.x", "m"), ("r.b", "k"), ("r.b.x", "n")];

    let at_signs = r#"<r id="o"><x n="@id">1</x><x n="@k">2</x><x n="x[9]">3</x></r>"#;
    let shared = r#"<r><a><x n="A">1</x></a><b k="B"><x m="M" n="N">2</x><x n="P">3</x></b></r>"#;
    let rows: &[Row<'_>] = &[
        // A quoted step holds a dot.
        (
            &[(r#"Event["a.b"]"#, "Name")],
            r#"<Event><a.b Name="k">v</a.b></Event>"#,
            &["Event", "k"],
            s("v"),
        ),
        // A name spelled as an attribute or an index gives way to one.
        (&[("r.x", "n")], at_signs, &["r", "@id"], s("o")),
        (&[("r.x", "n")], at_signs, &["r", "@k"], s("2")),
        (&[("r.x", "n")], at_signs, &["r", "x[9]"], s("3")),
        (
            &[("r.x", "n")],
            at_signs,
            &["r", "@no"],
            Err(Miss::MissingField),
        ),
        (
            &[("r.x", "n")],
            at_signs,
            &["r", "x", "@no"],
            Err(Miss::MissingField),
        ),
        (
            &[("r.x", "n")],
            "<r a='1'><x",
            &["r", "@no"],
            Err(Miss::Malformed),
        ),
        (&[("r", "n")], r#"<r n="@a">v</r>"#, &["@a"], s("v")),
        (
            &[("r", "n")],
            r#"<r n="@a">v</r>"#,
            &["@b"],
            Err(Miss::MissingRoot),
        ),
        // A name may hold a `[`, and with no rules a path reads it as an index alone.
        (&[], "<r[1]>v</r[1]>", &["r[1]"], Err(Miss::MissingRoot)),
        // Rules that share the start of a path, the first for a path alone.
        (SHARED, shared, &["r", "a", "A"], s("1")),
        (SHARED, shared, &["r", "B", "M"], s("2")),
        (SHARED, shared, &["r", "B", "N"], Err(Miss::MissingField)),
        (SHARED, shared, &["r", "B", "P"], Err(Miss::MissingField)),
        (SHARED, shared, &["r", "B", "x[1]"], s("3")),
    ];
    for (rules, doc, path, want) in rows {
        let rules: Vec<Keyed> = rules.iter().map(|(p, a)| Keyed::new(*p, *a)).collect();
        let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
        assert_eq!(read(xml, path), *want, "{doc} {path:?}");
    }
}

/// A name's path reads the same inside a visit of itself.
#[test]
fn a_name_path_can_be_read_inside_its_own_visit() {
    let read = Cell::new(0);
    let names = |_: crate::sub::record::record::Name<'_>, path: Option<Path<'_>>| {
        let Some(path) = path else { return };
        let _ = path(&mut |_| {
            path(&mut |_| {
                read.set(read.get() + 1);
                ControlFlow::Continue(())
            })
        });
    };
    let xml = Xml::new(b"<r><a/></r>");
    xml.walk_named(|_| {}, &names).unwrap();
    // One key read once for `r`, and two read twice for `a`.
    assert_eq!(read.get(), 1 + 4);
}
