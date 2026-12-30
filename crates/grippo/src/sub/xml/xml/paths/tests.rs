// Project:   grippo
// File:      crates/grippo/src/sub/xml/xml/paths/tests.rs
// Purpose:   Tests for reading many XML paths in one pass
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! XML paths read from raw documents, against roxmltree reading the same
//! document into a tree.

use std::fmt::Write as _;

use proptest::prelude::*;
use roxmltree::Document;

use super::*;

/// The prefixes every table path is read with.
const PREFIXES: &[(&str, &str)] = &[("e", "urn:e"), ("f", "urn:f"), ("g", "urn:g")];

const MANY_PREFIXES: &[u8] = br#"<r xmlns:p="urn:f" xmlns:a="1" xmlns:b="1" xmlns:c="1" xmlns:d="1" xmlns:g="1" xmlns:h="1" xmlns:i="1" xmlns:j="1" xmlns:k="1" xmlns:l="1" xmlns:m="1" xmlns:n="1" xmlns:o="1" xmlns:q="1" xmlns:s="1" xmlns:t="1"><s xmlns:p="urn:e"><p:a>1</p:a></s><p:b>2</p:b></r>"#;

/// A slot as a comparable answer, its offsets aside.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Want {
    Text(String),
    Empty(String),
    Element,
    Attribute(String),
    Root,
    Field(usize),
    Wrong(usize),
    Bad,
}

fn text(s: &str) -> Want {
    Want::Text(s.to_owned())
}

fn empty(s: &str) -> Want {
    Want::Empty(s.to_owned())
}

fn attr(s: &str) -> Want {
    Want::Attribute(s.to_owned())
}

const ELEMENT: Want = Want::Element;
const ROOT: Want = Want::Root;
const BAD: Want = Want::Bad;

const fn field(i: usize) -> Want {
    Want::Field(i)
}

const fn wrong(i: usize) -> Want {
    Want::Wrong(i)
}

fn want(slot: Slot<'_>) -> Want {
    match slot {
        Slot::Found(raw) => {
            let decoded = || raw.to_str().unwrap().into_owned();
            match raw.kind() {
                _ if raw.is_attribute() => Want::Attribute(decoded()),
                XmlKind::Element => {
                    assert!(raw.to_str().is_none());
                    Want::Element
                }
                XmlKind::Text => Want::Text(decoded()),
                XmlKind::Empty => Want::Empty(decoded()),
            }
        }
        Slot::MissingRoot => Want::Root,
        Slot::MissingField(i) => Want::Field(i),
        Slot::WrongParentType(i) => Want::Wrong(i),
        Slot::Malformed => Want::Bad,
    }
}

/// Whether a roxmltree name matches a path name.
fn named(name: &Name, local: &str, namespace: Option<&str>) -> bool {
    *name.local == *local
        && name
            .namespace
            .as_deref()
            .is_none_or(|uri| namespace == Some(uri))
}

/// The value of the first attribute of `node` that `name` matches.
fn model_attribute(node: roxmltree::Node<'_, '_>, name: &Name) -> Option<String> {
    node.attributes()
        .find(|a| named(name, a.name(), a.namespace()))
        .map(|a| a.value().to_owned())
}

fn model_text(node: roxmltree::Node<'_, '_>) -> String {
    node.children()
        .filter(roxmltree::Node::is_text)
        .filter_map(|t| t.text())
        .collect()
}

fn model_kind(node: roxmltree::Node<'_, '_>) -> XmlKind {
    if node.children().any(|c| c.is_element()) {
        XmlKind::Element
    } else if model_text(node)
        .chars()
        .all(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
    {
        XmlKind::Empty
    } else {
        XmlKind::Text
    }
}

/// The answer roxmltree's tree gives for `path`.
fn model(doc: &Document<'_>, path: &XmlPath) -> Want {
    let mut at: Option<roxmltree::Node<'_, '_>> = None;
    for (i, step) in path.steps.iter().enumerate() {
        let candidates: Vec<roxmltree::Node<'_, '_>> = at.map_or_else(
            || vec![doc.root_element()],
            |parent| {
                parent
                    .children()
                    .filter(roxmltree::Node::is_element)
                    .collect()
            },
        );
        let mut matching = candidates
            .into_iter()
            .filter(|c| named(&step.name, c.tag_name().name(), c.tag_name().namespace()));
        let pick = match &step.select {
            Select::Nth(k) => matching.nth(*k),
            Select::Attribute(name, value) => {
                matching.find(|c| model_attribute(*c, name).as_deref() == Some(&**value))
            }
        };
        match (pick, at) {
            (Some(node), _) => at = Some(node),
            (None, None) => return Want::Root,
            (None, Some(parent)) if model_kind(parent) == XmlKind::Text => return Want::Wrong(i),
            (None, Some(_)) => return Want::Field(i),
        }
    }
    let node = at.unwrap();
    if let Some(name) = &path.attribute {
        return model_attribute(node, name).map_or(Want::Field(path.steps.len()), Want::Attribute);
    }
    match model_kind(node) {
        XmlKind::Element => Want::Element,
        XmlKind::Text => Want::Text(model_text(node)),
        XmlKind::Empty => Want::Empty(model_text(node)),
    }
}

/// Every found value's text is the document's bytes at its span.
fn spans_hold(values: &Values<'_, '_>, doc: &[u8]) -> bool {
    values
        .iter()
        .filter_map(Slot::found)
        .all(|raw| &doc[raw.span()] == raw.text().as_bytes())
}

const EVENT: &[u8] = br#"<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="urn:e">
  <System>
    <Provider Name="Security" Guid="{5484}"/>
    <EventID>4624</EventID>
    <TimeCreated SystemTime="2026-11-28T01:02:03Z"/>
    <Computer>host01</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">svc</Data>
    <Data Name="TargetUserName">a &amp; b</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="Empty"/>
  </EventData>
</Event>"#;

/// Documents roxmltree reads where XML says they're malformed: it reads a
/// character reference to a surrogate or past U+10FFFF as U+FFFD.
const LENIENT_MODEL: &[&[u8]] = &[b"<r><a>&#xD800;</a></r>", b"<r><a>&#x110000;</a></r>"];

/// Document, path, the answer it reads.
#[allow(clippy::too_many_lines, reason = "one table, a case a line")]
fn cases() -> Vec<(&'static [u8], &'static str, Want)> {
    vec![
        // An event document: text, attributes, predicates and repeats.
        (EVENT, "Event.System.EventID", text("4624")),
        (EVENT, "Event.System.Computer", text("host01")),
        (EVENT, "Event.System.Provider@Name", attr("Security")),
        (EVENT, "Event.System.Provider@Missing", field(3)),
        (EVENT, "Event.System.Provider", empty("")),
        (EVENT, "Event.System", ELEMENT),
        (EVENT, "Event", ELEMENT),
        (
            EVENT,
            r#"Event.EventData.Data[@Name="TargetUserName"]"#,
            text("a & b"),
        ),
        (EVENT, "Event.EventData.Data[@Name='LogonType']", text("3")),
        (EVENT, r#"Event.EventData.Data[@Name="Nope"]"#, field(2)),
        (EVENT, "Event.EventData.Data", text("svc")),
        (EVENT, "Event.EventData.Data[0]", text("svc")),
        (EVENT, "Event.EventData.Data[2]", text("3")),
        (EVENT, "Event.EventData.Data[3]", empty("")),
        (EVENT, "Event.EventData.Data[4]", field(2)),
        (EVENT, "Event.EventData.Data[3]@Name", attr("Empty")),
        (EVENT, "Event.System.EventID.Value", wrong(3)),
        (EVENT, "Event.System.EventID@x", field(3)),
        (EVENT, "Event.System.Nope.X", field(2)),
        (EVENT, "Event.System.Provider.X", field(3)),
        (EVENT, "Event@xmlns", field(1)),
        (EVENT, "Other.System", ROOT),
        (EVENT, "Event[1]", ROOT),
        (EVENT, r#"Event[@x="1"]"#, ROOT),
        (EVENT, "Event[0].System.EventID", text("4624")),
        // The default namespace costs nothing, and a prefix reads its URI.
        (EVENT, "e:Event.e:System.e:EventID", text("4624")),
        (EVENT, "f:Event.System", ROOT),
        (EVENT, "Event.f:System", field(1)),
        (
            br#"<r xmlns:p="urn:e" xmlns:q="urn:f"><p:a>1</p:a><q:a>2</q:a><a>3</a></r>"#,
            "r.a",
            text("1"),
        ),
        (
            br#"<r xmlns:p="urn:e" xmlns:q="urn:f"><p:a>1</p:a><q:a>2</q:a><a>3</a></r>"#,
            "r.f:a",
            text("2"),
        ),
        (
            br#"<r xmlns:p="urn:e" xmlns:q="urn:f"><p:a>1</p:a><q:a>2</q:a><a>3</a></r>"#,
            "r.a[2]",
            text("3"),
        ),
        (
            br#"<r xmlns:p="urn:e" xmlns:q="urn:f"><p:a>1</p:a><q:a>2</q:a><a>3</a></r>"#,
            "r.e:a[1]",
            field(1),
        ),
        (
            br#"<r xmlns:p="urn:f"><x xmlns:p="urn:e"><p:a>1</p:a></x><p:a>2</p:a></r>"#,
            "r.x.e:a",
            text("1"),
        ),
        (
            br#"<r xmlns:p="urn:f"><x xmlns:p="urn:e"><p:a>1</p:a></x><p:a>2</p:a></r>"#,
            "r.e:a",
            field(1),
        ),
        (
            br#"<r xmlns:p="urn:f"><x xmlns:p="urn:e"><p:a>1</p:a></x><p:a>2</p:a></r>"#,
            "r.f:a",
            text("2"),
        ),
        (
            br#"<r xmlns="urn:e"><a xmlns=""><b>1</b></a></r>"#,
            "r.a.e:b",
            field(2),
        ),
        (
            br#"<r xmlns="urn:e"><a xmlns=""><b>1</b></a></r>"#,
            "e:r.a.b",
            text("1"),
        ),
        (
            br#"<r xmlns="urn:e"><a xmlns=""><b>1</b></a></r>"#,
            "r.e:a",
            field(1),
        ),
        (br#"<r xmlns="urn:&#101;"><a>1</a></r>"#, "r.e:a", text("1")),
        (
            br#"<r xmlns:p="urn:e"><a p:id="1" id="2"/></r>"#,
            "r.a@id",
            attr("1"),
        ),
        (
            br#"<r xmlns:p="urn:e"><a id="2" p:id="1"/></r>"#,
            "r.a@id",
            attr("2"),
        ),
        (
            br#"<r xmlns:p="urn:e"><a id="2" p:id="1"/></r>"#,
            "r.a@e:id",
            attr("1"),
        ),
        (
            br#"<r xmlns:p="urn:e"><a id="2" p:id="1"/></r>"#,
            "r.a@f:id",
            field(2),
        ),
        (br#"<r xmlns="urn:e"><a id="2"/></r>"#, "r.a@e:id", field(2)),
        (
            br#"<r xmlns:p="urn:e"><a id="2"/><a p:id="1">x</a></r>"#,
            r#"r.a[@e:id="1"]"#,
            text("x"),
        ),
        (
            br#"<r><a xml:lang="en">x</a></r>"#,
            "r.a@xml:lang",
            attr("en"),
        ),
        (br#"<r><a xml:lang="en">x</a></r>"#, "r.a@lang", attr("en")),
        // A prefix bound nowhere is malformed once a namespace is read, and
        // read by its local name otherwise.
        (br"<r><p:a>1</p:a></r>", "r.e:a", BAD),
        (br"<r><p:a>1</p:a></r>", "r.a", text("1")),
        // CDATA, comments and processing instructions.
        (
            br"<r><a><![CDATA[x <b> & y]]></a></r>",
            "r.a",
            text("x <b> & y"),
        ),
        (
            br"<r><a>x<!-- <b> -->y<?pi <c>?>z</a></r>",
            "r.a",
            text("xyz"),
        ),
        (br"<r><!-- <a>1</a> --><a>2</a></r>", "r.a", text("2")),
        (
            br"<r><x><![CDATA[</x><a>]]></x><a>3</a></r>",
            "r.a",
            text("3"),
        ),
        (br"<r><x><!-- </x> --></x><a>3</a></r>", "r.a", text("3")),
        (br"<r><x><?pi </x>?></x><a>3</a></r>", "r.a", text("3")),
        (
            br"<r><x><y><![CDATA[<y>]]></y></x><a>3</a></r>",
            "r.a",
            text("3"),
        ),
        (br"<r><a> <![CDATA[ ]]> </a></r>", "r.a", empty("   ")),
        (br"<r><a><!--c--></a></r>", "r.a", empty("")),
        (br"<r><a><![CDATA[]]></a></r>", "r.a", empty("")),
        (br"<r><a>&#32;&#x9;</a></r>", "r.a", empty(" \t")),
        (br"<r><a>&#32;x</a></r>", "r.a", text(" x")),
        // Past 16 declarations, an inner one still hides an outer one, and only
        // inside its element.
        (MANY_PREFIXES, "r.s.e:a", text("1")),
        (MANY_PREFIXES, "r.f:b", text("2")),
        (MANY_PREFIXES, "r.s.f:a", field(2)),
        // A reference in CDATA is the characters it's written in.
        (br"<r><a><![CDATA[&#32;]]></a></r>", "r.a", text("&#32;")),
        (br"<r><a><![CDATA[&#32;]]></a></r>", "r.a.b", wrong(2)),
        (
            b"<r><a>&#00000000000000000000000000000000000065;</a></r>",
            "r.a",
            text("A"),
        ),
        // Entities and line ends.
        (
            br"<r><a>&#65;&#x42;&#x0043;&lt;&gt;&apos;&quot;&amp;</a></r>",
            "r.a",
            text("ABC<>'\"&"),
        ),
        (b"<r><a>x\r\ny\rz</a></r>", "r.a", text("x\ny\nz")),
        (b"<r><a><![CDATA[x\r\ny]]></a></r>", "r.a", text("x\ny")),
        (b"<r><a>&#13;</a></r>", "r.a", empty("\r")),
        (
            b"<r><a v=\"x&#10;y\tz\r\nw&#9;\"/></r>",
            "r.a@v",
            attr("x\ny z w\t"),
        ),
        (b"<r><a v='\xc3\xa9'/></r>", "r.a@v", attr("\u{e9}")),
        (b"<r><a>\xc3\xa9</a></r>", "r.a", text("\u{e9}")),
        // Self-closing, repeats and predicates.
        (br"<r><a/><a>2</a></r>", "r.a", empty("")),
        (br"<r><a/><a>2</a></r>", "r.a[1]", text("2")),
        (br"<r><a></a></r>", "r.a", empty("")),
        (br"<r/>", "r", empty("")),
        (br"<r/>", "r.a", field(1)),
        (br"<r></r>", "r", empty("")),
        (
            br"<r><a><b>1</b></a><a><b>2</b><c>3</c></a></r>",
            "r.a.c",
            field(2),
        ),
        (
            br"<r><a><b>1</b></a><a><b>2</b><c>3</c></a></r>",
            "r.a[1].c",
            text("3"),
        ),
        (
            br"<r><a><b>1</b></a><a><b>2</b><c>3</c></a></r>",
            "r.a[1]",
            ELEMENT,
        ),
        (
            br#"<r><d n="x">1</d><d n="y">2</d><d n="y">3</d></r>"#,
            r#"r.d[@n="y"]"#,
            text("2"),
        ),
        (
            br#"<r><d n="x">1</d><d n="y">2</d><d n="y">3</d></r>"#,
            r#"r.d[@n=""]"#,
            field(1),
        ),
        (br#"<r><d n="">1</d></r>"#, r#"r.d[@n=""]"#, text("1")),
        (
            br#"<r><d n="a&amp;b">1</d></r>"#,
            r#"r.d[@n="a&b"]"#,
            text("1"),
        ),
        (
            br#"<r><d n="a&amp;b">1</d></r>"#,
            r#"r.d[@n="a&amp;b"]"#,
            field(1),
        ),
        (
            br#"<r><d m="y">1</d><d n="y">2</d></r>"#,
            r#"r.d[@n="y"]"#,
            text("2"),
        ),
        // Attributes holding `>` and quotes, and space inside tags.
        (
            br#"<r><a v="x > 'y'" w='say "hi"'>1</a></r>"#,
            "r.a@v",
            attr("x > 'y'"),
        ),
        (
            br#"<r><a v="x > 'y'" w='say "hi"'>1</a></r>"#,
            "r.a@w",
            attr("say \"hi\""),
        ),
        (
            br#"<r><a v="x > 'y'" w='say "hi"'>1</a></r>"#,
            "r.a",
            text("1"),
        ),
        (br#"<r><x v="/>">t</x><a>2</a></r>"#, "r.a", text("2")),
        (br#"<r><x v='a>b' w="c'd"/><a>2</a></r>"#, "r.a", text("2")),
        (b"<r ><a\n v = \"1\"\t>x</a ></r >", "r.a@v", attr("1")),
        (b"<r ><a\n v = \"1\"\t>x</a ></r >", "r.a", text("x")),
        // Mixed content, and the parent types a step reads into.
        (br"<r>t<a>1</a></r>", "r", ELEMENT),
        (br"<r>t<a>1</a></r>", "r.b", field(1)),
        (br"<r><a>text</a></r>", "r.a.b", wrong(2)),
        (br"<r><a>text</a></r>", "r.a.b.c", wrong(2)),
        (br"<r><a>text</a></r>", "r.a[1].b", field(1)),
        (br"<r><a>text</a></r>", "r.a@b", field(2)),
        (br"<r><a> </a></r>", "r.a.b", field(2)),
        (br"<r><a/></r>", "r.a.b", field(2)),
        // The prolog: a byte order mark, a declaration, comments and space.
        (
            b"\xEF\xBB\xBF<?xml version=\"1.0\"?>\n<!-- c -->\n<?pi x?><r><a>1</a></r>",
            "r.a",
            text("1"),
        ),
        // The walk stops once every path has its answer.
        (br"<r><a>1</a><b>", "r.a", text("1")),
        (br#"<r><a v="1">"#, "r.a@v", attr("1")),
        (br"<r><a>1</a><b>", "r.b", BAD),
        (br"<x><a>1</a>", "r.a", ROOT),
        // A skipped element is read by its tags only.
        (br"<r><x>1</y><a>2</a></r>", "r.a", text("2")),
        (br"<r><x a=1 &>&bogus;</x><a>2</a></r>", "r.a", text("2")),
        // A wanted element's attributes are read only for a path that needs one.
        (br"<r><a v=1>x</a></r>", "r.a", text("x")),
        (br"<r><a v=1>x</a></r>", r#"r.a[@v="1"]"#, BAD),
        // Malformed where read.
        (b"", "r", BAD),
        (b"   ", "r", BAD),
        (b"text<r/>", "r", BAD),
        (b"<!DOCTYPE r><r><a>1</a></r>", "r.a", BAD),
        (b"<![CDATA[x]]><r/>", "r", BAD),
        (b"</r>", "r", BAD),
        (b"<>", "r", BAD),
        (b"<?xml version=\"1.0\"", "r", BAD),
        (b"<!-- c", "r", BAD),
        (br"<r><a>1</b></r>", "r.a", BAD),
        (br"<r><a>1</a></x>", "r.b", BAD),
        (br"<r><a>1", "r.a", BAD),
        (br#"<r><a v="1></a></r>"#, "r.a@v", BAD),
        (br"<r><a v=1>x</a></r>", "r.a@v", BAD),
        (br"<r><a v>x</a></r>", "r.a@v", BAD),
        (br#"<r><a v="<">x</a></r>"#, "r.a@v", BAD),
        (br#"<r><a v="1"w="2">x</a></r>"#, "r.a@v", BAD),
        (br#"<r><a v="1" / >x</a></r>"#, "r.a@v", BAD),
        (br"<r><!-- x <a>1</a></r>", "r.a", BAD),
        (br"<r><a><![CDATA[x</a></r>", "r.a", BAD),
        (br"<r><a><?pi x</a></r>", "r.a", BAD),
        (br"<r><a><!DOCTYPE x></a></r>", "r.a", BAD),
        (br"<r><a>&bogus;</a></r>", "r.a", BAD),
        (br"<r><a>a & b</a></r>", "r.a", BAD),
        (br"<r><a>&#0;</a></r>", "r.a", BAD),
        (br"<r><a>&#xD800;</a></r>", "r.a", BAD),
        (br"<r><a>&#x110000;</a></r>", "r.a", BAD),
        (br"<r><a>&#;</a></r>", "r.a", BAD),
        (br"<r><a>&amp</a></r>", "r.a", BAD),
        (br#"<r><a v="&bogus;"/></r>"#, "r.a@v", BAD),
        (br#"<r><d n="&bogus;">1</d></r>"#, r#"r.d[@n="x"]"#, BAD),
        (b"<r><a>\xff</a></r>", "r.a", BAD),
        (b"<r><a v=\"\xff\"/></r>", "r.a@v", BAD),
        (b"<r><a>\xff<b/></a></r>", "r.a", BAD),
    ]
}

#[test]
fn table_agrees_with_roxmltree() {
    let mut slots = Slots::new();
    for (doc, text, expected) in cases() {
        let path = XmlPath::parse_prefixed(text, PREFIXES).unwrap();
        let paths = Paths::new([path.clone()]);
        let values = paths.read_with(doc, &mut slots);
        let got = want(values.get(0).unwrap());
        let shown = String::from_utf8_lossy(doc);
        assert_eq!(got, expected, "{text} in {shown}");
        assert!(spans_hold(&values, doc), "{text} in {shown}");
        if let Ok(source) = std::str::from_utf8(doc)
            && let Ok(tree) = Document::parse(source)
            && !LENIENT_MODEL.contains(&doc)
        {
            assert_eq!(model(&tree, &path), expected, "model: {text} in {shown}");
        }
    }
}

/// Every path of one document read in one set gives what each gives alone.
#[test]
fn table_read_together() {
    let cases = cases();
    let mut docs: Vec<&[u8]> = cases.iter().map(|(doc, ..)| *doc).collect();
    docs.dedup();
    let mut slots = Slots::new();
    for doc in docs {
        let mine: Vec<&(&[u8], &str, Want)> = cases.iter().filter(|(d, ..)| *d == doc).collect();
        let paths = Paths::new(
            mine.iter()
                .map(|(_, text, _)| XmlPath::parse_prefixed(text, PREFIXES).unwrap()),
        );
        let values = paths.read_with(doc, &mut slots);
        assert_eq!(values.len(), mine.len());
        let whole = std::str::from_utf8(doc).is_ok_and(|d| Document::parse(d).is_ok());
        for ((_, text, expected), got) in mine.iter().zip(values.iter()) {
            // A fault later in the document can only turn an answer into Malformed.
            let got = want(got);
            assert!(
                got == *expected || (got == BAD && !whole),
                "{text}: {got:?}, alone {expected:?}"
            );
        }
    }
}

#[test]
fn many_paths_share_one_walk() {
    let paths = Paths::new(
        [
            "Event.System.EventID",
            "Event.System.EventID",
            "Event.System.Provider@Name",
            "Event.System.Provider@Guid",
            "Event.System.Provider",
            r#"Event.EventData.Data[@Name="LogonType"]"#,
            "Event.EventData.Data[2]",
            "Event.EventData.Data",
            "Event.EventData.Data[0]",
            r#"Event.EventData.Data[@Name="SubjectUserName"]"#,
            "Event.EventData.Data[3]@Name",
        ]
        .map(|t| XmlPath::parse(t).unwrap()),
    );
    let mut slots = Slots::new();
    let values = paths.read_with(EVENT, &mut slots);
    let got: Vec<Want> = values.iter().map(want).collect();
    assert_eq!(
        got,
        [
            text("4624"),
            text("4624"),
            attr("Security"),
            attr("{5484}"),
            empty(""),
            text("3"),
            text("3"),
            text("svc"),
            text("svc"),
            text("svc"),
            attr("Empty"),
        ]
    );
    let none = Paths::new([]);
    assert!(none.is_empty());
    assert!(none.read_with(EVENT, &mut slots).is_empty());
    assert_eq!(paths.len(), 11);
}

/// A set checking names refuses a skipped element's mismatched close tag and
/// a name holding a quote, and finds what an unchecked set finds otherwise.
#[test]
fn names_are_checked_when_asked() {
    let mut slots = Slots::new();
    for (doc, unchecked, checked) in [
        (&br"<r><x>1</y><a>2</a></r>"[..], text("2"), BAD),
        (br#"<r><x"y/><a>2</a></r>"#, text("2"), BAD),
        (br"<r><x'/><a>2</a></r>", text("2"), BAD),
        (br"<r><x><y>1</z></x><a>2</a></r>", text("2"), text("2")),
        (br"<r><x>1</x><a>2</a></r>", text("2"), text("2")),
        (br#"<r><x v="'"/><a>2</a></r>"#, text("2"), text("2")),
        // No path wants a child of `a`, so its children are passed over unchecked.
        (br"<r><a><c></d></a></r>", ELEMENT, ELEMENT),
    ] {
        let path = || XmlPath::parse("r.a").unwrap();
        let plain = Paths::new([path()]);
        let strict = Paths::new([path()]).checking_names();
        let shown = String::from_utf8_lossy(doc);
        assert_eq!(
            want(plain.read_with(doc, &mut slots).get(0).unwrap()),
            unchecked,
            "{shown}"
        );
        assert_eq!(
            want(strict.read_with(doc, &mut slots).get(0).unwrap()),
            checked,
            "{shown}"
        );
    }
}

#[test]
fn found_values_borrow_when_they_can() {
    let doc = br#"<r v="plain" w="a&amp;b"><a>plain</a><b>x &lt; y</b></r>"#;
    let paths = Paths::new(["r@v", "r@w", "r.a", "r.b"].map(|t| XmlPath::parse(t).unwrap()));
    let mut slots = Slots::new();
    let values = paths.read_with(doc, &mut slots);
    let strings: Vec<Cow<'_, str>> = values
        .iter()
        .map(|s| s.found().and_then(Raw::to_str).unwrap())
        .collect();
    let borrowed: Vec<bool> = strings
        .iter()
        .map(|s| matches!(s, Cow::Borrowed(_)))
        .collect();
    assert_eq!(borrowed, [true, false, true, false]);
    let a = values.get(2).and_then(Slot::found).unwrap();
    assert_eq!(
        (a.span(), a.text(), a.is_attribute(), a.element_start()),
        (28..33, "plain", false, Some(25))
    );
    let v = values.get(0).and_then(Slot::found).unwrap();
    assert!(v.is_attribute());
    assert_eq!(v.element_start(), None);
    assert_eq!(values.get(9), None);
}

#[test]
fn path_text_is_checked() {
    let syntax = |at| move |e: &XmlPathError| matches!(e, XmlPathError::Syntax { offset: a, .. } if *a == at);
    let deep = vec!["a"; MAX_STEPS + 1].join(".");
    let cases: &[(&str, &dyn Fn(&XmlPathError) -> bool)] = &[
        (&deep, &syntax(2 * MAX_STEPS)),
        ("", &|e| *e == XmlPathError::Empty),
        ("a..b", &syntax(2)),
        (".a", &syntax(0)),
        ("a.", &syntax(2)),
        ("a[", &syntax(2)),
        ("a[01]", &syntax(2)),
        ("a[x]", &syntax(2)),
        ("a[1", &syntax(3)),
        ("a[@n=x]", &syntax(5)),
        ("a[@n]", &syntax(4)),
        ("a[@n=\"x]", &syntax(5)),
        ("a[@=\"x\"]", &syntax(3)),
        ("a@b.c", &syntax(3)),
        ("a@", &syntax(2)),
        ("a[1]x", &syntax(4)),
        ("a:", &syntax(2)),
        ("a b", &syntax(1)),
        ("a[99999999999999999999999]", &syntax(2)),
        ("p:a", &|e| {
            *e == XmlPathError::UnboundPrefix {
                prefix: "p".to_owned(),
            }
        }),
        ("a@p:b", &|e| {
            matches!(e, XmlPathError::UnboundPrefix { .. })
        }),
        ("a[@p:b=\"1\"]", &|e| {
            matches!(e, XmlPathError::UnboundPrefix { .. })
        }),
    ];
    for (text, check) in cases {
        let error = XmlPath::parse(text).unwrap_err();
        assert!(check(&error), "{text}: {error:?}");
        assert_ne!(error.to_string(), "");
    }
    let parsed: XmlPath = "a.b[2]@c".parse().unwrap();
    assert_eq!(parsed, XmlPath::parse("a.b[2]@c").unwrap());
    assert_eq!(
        XmlPath::parse("a[0]").unwrap(),
        XmlPath::parse("a").unwrap()
    );
    let deepest = &deep[2..];
    let doc = ["<a>".repeat(MAX_STEPS), "</a>".repeat(MAX_STEPS)].concat();
    let paths = Paths::new([XmlPath::parse(deepest).unwrap()]);
    let mut slots = Slots::new();
    let values = paths.read_with(doc.as_bytes(), &mut slots);
    assert_eq!(values.get(0).map(want), Some(empty("")));
    assert!(XmlPath::parse("xml:a@xml:lang").is_ok());
    assert!(XmlPath::parse_prefixed("p:a.b", &[("p", "urn:p")]).is_ok());
}

/// An element generated for a document.
#[derive(Debug, Clone)]
struct El {
    prefix: Option<&'static str>,
    local: &'static str,
    /// A namespace declaration: a prefix, empty for the default, and its URI.
    declare: Option<(&'static str, &'static str)>,
    attributes: Vec<(Option<&'static str>, &'static str, &'static str)>,
    content: Vec<Item>,
    /// Written `<a></a>` rather than `<a/>` when empty.
    open_close: bool,
}

#[derive(Debug, Clone)]
enum Item {
    El(El),
    Text(&'static str),
    Cdata(&'static str),
    Comment,
    Pi,
}

const LOCALS: [&str; 3] = ["a", "b", "c"];
const ATTRIBUTE_VALUES: [&str; 7] = ["x", "y", "", "a &amp; b", "1 > 0", "&#65;", "t\tab"];
/// Each attribute value above as it decodes.
const DECODED_VALUES: [&str; 7] = ["x", "y", "", "a & b", "1 > 0", "A", "t ab"];

fn prefix() -> impl Strategy<Value = Option<&'static str>> {
    prop_oneof![
        3 => Just(None),
        1 => Just(Some("p")),
        1 => Just(Some("q")),
    ]
}

fn attributes() -> impl Strategy<Value = Vec<(Option<&'static str>, &'static str, &'static str)>> {
    prop::collection::vec(
        (
            prefix(),
            prop::sample::select(&["n", "m"][..]),
            prop::sample::select(&ATTRIBUTE_VALUES[..]),
        ),
        0..3,
    )
    .prop_map(|mut list| {
        let mut seen = Vec::new();
        list.retain(|(p, n, _)| {
            let key = (*p, *n);
            let fresh = !seen.contains(&key);
            seen.push(key);
            fresh
        });
        list
    })
}

fn declare() -> impl Strategy<Value = Option<(&'static str, &'static str)>> {
    prop_oneof![
        4 => Just(None),
        1 => Just(Some(("", "urn:e"))),
        1 => Just(Some(("", ""))),
        1 => Just(Some(("p", "urn:g"))),
    ]
}

fn item(element: impl Strategy<Value = El>) -> impl Strategy<Value = Item> {
    prop_oneof![
        3 => element.prop_map(Item::El),
        2 => prop::sample::select(&["x", " ", "\n  ", "a &amp; b", "&lt;t&gt;", "&#32;", "1"][..])
            .prop_map(Item::Text),
        1 => prop::sample::select(&["", " ", "c <d> &", "&#32;"][..]).prop_map(Item::Cdata),
        1 => Just(Item::Comment),
        1 => Just(Item::Pi),
    ]
}

fn element() -> impl Strategy<Value = El> {
    let leaf = (
        prefix(),
        prop::sample::select(&LOCALS[..]),
        attributes(),
        any::<bool>(),
    )
        .prop_map(|(prefix, local, attributes, open_close)| El {
            prefix,
            local,
            declare: None,
            attributes,
            content: Vec::new(),
            open_close,
        });
    leaf.prop_recursive(4, 40, 5, |inner| {
        (
            prefix(),
            prop::sample::select(&LOCALS[..]),
            declare(),
            attributes(),
            prop::collection::vec(item(inner), 0..5),
            any::<bool>(),
        )
            .prop_map(
                |(prefix, local, declare, attributes, content, open_close)| El {
                    prefix,
                    local,
                    declare,
                    attributes,
                    content,
                    open_close,
                },
            )
    })
}

/// A document: a root `r` binding `p` and `q`, around generated content.
fn document() -> impl Strategy<Value = El> {
    (
        prefix(),
        attributes(),
        prop::collection::vec(item(element()), 0..6),
    )
        .prop_map(|(prefix, attributes, content)| El {
            prefix,
            local: "r",
            declare: None,
            attributes,
            content,
            open_close: false,
        })
}

fn write_element(el: &El, root: bool, out: &mut String) {
    let qname = el
        .prefix
        .map_or_else(|| el.local.to_owned(), |p| format!("{p}:{}", el.local));
    write!(out, "<{qname}").unwrap();
    if root {
        out.push_str(r#" xmlns:p="urn:e" xmlns:q="urn:f""#);
    }
    if let Some((prefix, uri)) = el.declare {
        if prefix.is_empty() {
            write!(out, r#" xmlns="{uri}""#).unwrap();
        } else {
            write!(out, r#" xmlns:{prefix}="{uri}""#).unwrap();
        }
    }
    for (i, (prefix, name, value)) in el.attributes.iter().enumerate() {
        let name = prefix.map_or_else(|| (*name).to_owned(), |p| format!("{p}:{name}"));
        if i % 2 == 1 && !value.contains('\'') {
            write!(out, "\n {name} = '{value}'").unwrap();
        } else {
            write!(out, " {name}=\"{value}\"").unwrap();
        }
    }
    if el.content.is_empty() && !el.open_close {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for item in &el.content {
        match item {
            Item::El(child) => write_element(child, false, out),
            Item::Text(text) => out.push_str(text),
            Item::Cdata(text) => write!(out, "<![CDATA[{text}]]>").unwrap(),
            Item::Comment => out.push_str("<!-- <a>x</a> -->"),
            Item::Pi => out.push_str("<?pi </a>?>"),
        }
    }
    write!(out, "</{qname}>").unwrap();
}

/// A path that names something in the document, picked by `seed`: each step
/// a child element by local name and position, then maybe an attribute.
fn real_path(root: &El, mut seed: u64) -> String {
    let mut take = |n: usize| {
        let pick = usize::try_from(seed % u64::try_from(n.max(1)).unwrap()).unwrap();
        seed /= 7;
        pick
    };
    let mut text = "r".to_owned();
    let mut at = root;
    loop {
        let children: Vec<&El> = at
            .content
            .iter()
            .filter_map(|item| match item {
                Item::El(el) => Some(el),
                _ => None,
            })
            .collect();
        if children.is_empty() || take(4) == 0 {
            break;
        }
        let child = children[take(children.len())];
        let nth = children
            .iter()
            .take_while(|c| !std::ptr::eq(**c, child))
            .filter(|c| c.local == child.local)
            .count();
        match take(3) {
            0 if !child.attributes.is_empty() => {
                let (_, name, value) = child.attributes[take(child.attributes.len())];
                let i = ATTRIBUTE_VALUES.iter().position(|v| *v == value).unwrap();
                write!(text, ".{}[@{name}=\"{}\"]", child.local, DECODED_VALUES[i]).unwrap();
            }
            1 => write!(text, ".{}", child.local).unwrap(),
            _ => write!(text, ".{}[{nth}]", child.local).unwrap(),
        }
        at = child;
    }
    if take(3) == 0 {
        let name = ["n", "m", "e:n", "f:m"][take(4)];
        write!(text, "@{name}").unwrap();
    }
    text
}

/// A path from the generated names, which may or may not be in the document.
fn any_path() -> impl Strategy<Value = String> {
    let step = (
        prop::sample::select(&["", "e:", "f:"][..]),
        prop::sample::select(&LOCALS[..]),
        prop_oneof![
            2 => Just(String::new()),
            1 => (0_usize..3).prop_map(|i| format!("[{i}]")),
            1 => (
                prop::sample::select(&["n", "m", "e:n"][..]),
                prop::sample::select(&DECODED_VALUES[..]),
            )
                .prop_map(|(n, v)| format!("[@{n}=\"{v}\"]")),
        ],
    )
        .prop_map(|(p, l, s)| format!(".{p}{l}{s}"));
    (
        prop::sample::select(&["r", "e:r", "f:r", "a"][..]),
        prop::collection::vec(step, 0..4),
        prop::sample::select(&["", "@n", "@m", "@e:n"][..]),
    )
        .prop_map(|(root, steps, end)| format!("{root}{}{end}", steps.concat()))
}

const DOCUMENT_CASES: u32 = 512;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(DOCUMENT_CASES))]

    #[test]
    fn slots_agree_with_roxmltree(
        root in document(),
        seeds in prop::collection::vec(any::<u64>(), 0..12),
        extra in prop::collection::vec(any_path(), 0..12),
        cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..4),
    ) {
        let mut source = String::new();
        write_element(&root, true, &mut source);
        // A generated document the tree rejects, such as two attributes one
        // rebinding makes equal, has no model to compare with.
        let Ok(tree) = Document::parse(&source) else { return Ok(()) };
        let mut texts: Vec<String> = seeds.iter().map(|&s| real_path(&root, s)).collect();
        texts.extend(extra);
        let paths: Vec<XmlPath> = texts.iter().map(|t| XmlPath::parse_prefixed(t, PREFIXES).unwrap()).collect();
        let set = Paths::new(paths.iter().cloned());
        let mut slots = Slots::new();
        let doc = source.as_bytes();
        let values = set.read_with(doc, &mut slots);
        prop_assert!(spans_hold(&values, doc));
        let full: Vec<Want> = values.iter().map(want).collect();
        for ((text, path), got) in texts.iter().zip(&paths).zip(&full) {
            prop_assert_eq!(got, &model(&tree, path), "{} in {}", text, source);
        }
        // A document cut short keeps every answer it has the bytes for.
        for cut in cuts {
            let short = &doc[..cut.index(doc.len())];
            let values = set.read_with(short, &mut slots);
            for (got, whole) in values.iter().map(want).zip(&full) {
                prop_assert!(got == *whole || got == BAD, "{:?} against {:?} in {:?}", got, whole, short);
            }
        }
    }
}
