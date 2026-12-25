// Project:   grippo
// File:      crates/grippo/src/up_tests/record_xml.rs
// Purpose:   XML records through cel and scrub
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#[cfg(feature = "scrub")]
use proptest::prelude::*;
#[cfg(feature = "scrub")]
use roxmltree::Document;

#[cfg(feature = "scrub")]
use crate::Value;
#[cfg(feature = "scrub")]
use crate::record::{Kind, Miss, Record, Walk, Xml, XmlAt};
#[cfg(feature = "scrub")]
use grippo_testkit::xml_docs::{document, write_element};

/// What a read gives, with a container's text read as JSON.
#[cfg(feature = "scrub")]
#[derive(Debug, Clone, PartialEq)]
enum Want {
    Str(String),
    Map(serde_json::Value),
}

/// A path read in full: its kind, its value and its text, or the miss.
#[cfg(feature = "scrub")]
fn read(record: Xml<'_>, path: &[&str]) -> Result<Want, Miss> {
    let at = record.find(path)?;
    let text = record.text(at)?;
    match (record.kind(at)?, record.value(at)?) {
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

#[cfg(feature = "expr")]
mod cel {
    use crate::expr::{EvalError, Options, Outcome, Program, Value, ValueProgram};
    use crate::record::{Json, Xml};

    const EVENT_XML: &str = r#"<Event xmlns="urn:e"><System><Provider Name="Security"/><EventID>4624</EventID><Computer>dc1.example.com</Computer><Level>0</Level></System><EventData><Data Name="TargetUserName">bob</Data><Data Name="LogonType">3</Data></EventData></Event>"#;

    /// The same record as JSON, keyed by the steps an XML path takes.
    const EVENT_JSON: &str = r#"{"Event":{"System":{"Provider":{"@Name":"Security"},"EventID":"4624","Computer":"dc1.example.com","Level":"0"},"EventData":{"Data":"bob","Data[1]":"3","Data[@Name=\"TargetUserName\"]":"bob","Data[@Name='LogonType']":"3"}}}"#;

    const ERR_FIELD: Outcome = Outcome::Error(EvalError::MissingField);

    #[test]
    fn cel_reads_an_xml_record_as_it_reads_the_equal_json() {
        let rows: &[(&str, Outcome)] = &[
            (r#"Event.System.EventID == "4624""#, Outcome::True),
            ("Event.System.EventID == 4624", Outcome::False),
            (
                "Event.System.EventID > 4000",
                Outcome::Error(EvalError::TypeMismatch),
            ),
            (
                r#"Event.System.Provider["@Name"] == "Security""#,
                Outcome::True,
            ),
            (
                r#"Event.System.Computer.endsWith(".example.com")"#,
                Outcome::True,
            ),
            (r#"Event.System.Computer.contains("dc1")"#, Outcome::True),
            (
                r#"Event.System.Computer.matches("^dc[0-9]")"#,
                Outcome::True,
            ),
            (
                r#"Event.EventData['Data[@Name="TargetUserName"]'] == "bob""#,
                Outcome::True,
            ),
            (
                r#"Event.EventData["Data[@Name='LogonType']"] in ["3", "10"]"#,
                Outcome::True,
            ),
            (r#"Event.EventData["Data[1]"] == "3""#, Outcome::True),
            (r#"Event.EventData.Data == "bob""#, Outcome::True),
            ("has(Event.System.Level)", Outcome::True),
            ("has(Event.System.Nope)", Outcome::False),
            (
                "has(Event.System.EventID.x)",
                Outcome::Error(EvalError::TypeMismatch),
            ),
            (r#"Event.Nope == "x""#, ERR_FIELD),
            (r#"Event.System.EventID.x == "1""#, ERR_FIELD),
            (r#"Nope.x == "1""#, Outcome::Error(EvalError::MissingRoot)),
            ("has(Event)", Outcome::True),
            ("has(Other)", Outcome::False),
            (r#"Event.System == "x""#, Outcome::False),
            (
                r#"!(Event.System.Level == "0") || Event.System.EventID.startsWith("46")"#,
                Outcome::True,
            ),
            (
                r#"Event.System.Level == "1" && Event.Nope == "x""#,
                Outcome::False,
            ),
        ];
        let xml = Xml::new(EVENT_XML.as_bytes());
        let json = Json::new(EVENT_JSON.as_bytes());
        let options = Options::default()
            .with_allow_regex(true)
            .with_root_presence(true);
        for (text, want) in rows {
            let program = Program::compile_with(text, &options).unwrap();
            assert_eq!(program.eval_record(xml), *want, "xml: {text}");
            assert_eq!(program.eval_record(json), *want, "json: {text}");
        }
        let value = ValueProgram::compile("Event.System").unwrap();
        let parse = |v: Result<Value<'_>, EvalError>| match v {
            Ok(Value::Map(text)) => serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            parse(value.eval_record(xml)),
            parse(value.eval_record(json))
        );
    }
}

#[cfg(feature = "scrub")]
mod scrub {
    use super::{Want, read};
    use crate::record::{Json, Miss, Record, Xml};
    use crate::scrub::{RuleConfig, Scrubber};

    const DOC: &str = r#"<r xmlns:p="urn:p"><user name="bob" p:secret="s3cr3t-value-0123456789"/><password>hunter2</password><creds><token>token-placeholder</token></creds><note>mail bob@example.com today</note><vault><password kind="x"><hash alg="sha">abc</hash></password></vault><keep>plain</keep><Data Name="Password">kept-value</Data></r>"#;

    const EQUAL_JSON: &str = r##"{"r":{"user":{"@name":"bob","@secret":"s3cr3t-value-0123456789"},"password":"hunter2","creds":{"token":"token-placeholder"},"note":"mail bob@example.com today","vault":{"password":{"@kind":"x","hash":{"@alg":"sha","#text":"abc"}}},"keep":"plain","Data":{"@Name":"Password","#text":"kept-value"}}}"##;

    /// An `@name` names the text of its own element or object, so one in JSON a
    /// string holds masks what it does in the same JSON outside one.
    #[test]
    fn a_name_beside_text_reads_no_further_than_its_own_object() {
        const FIELD: &str = "[CREDENTIAL_FIELD_REDACTED]";
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        for (value, want) in [
            (r#"{"@name":"password","id":7}"#, None),
            (
                r##"{"@name":"password","#text":"hunter2","user":"bob"}"##,
                Some(r##"{"@name":"password","#text":"[M]","user":"bob"}"##),
            ),
        ] {
            let want = want.map(|w| w.replace("[M]", FIELD));
            let held = |v: &str| serde_json::json!({ "m": v }).to_string();
            for (text, want) in [
                (value.to_owned(), want.clone()),
                (held(value), want.as_deref().map(held)),
            ] {
                let out = s.scrub_json_with(text.as_bytes(), &mut scratch, &mut report);
                let out = out.map(|out| String::from_utf8(out).unwrap());
                assert_eq!(out, want, "{text}");
            }
        }
        // An attribute names its element's text, which may be JSON.
        let xml = |v: &str| format!(r#"<p name="password">{v}</p>"#);
        for value in ["hunter2", r#"{"a":"hunter2"}"#, "[1,2]"] {
            let out = s.scrub_xml_with(xml(value).as_bytes(), &mut scratch, &mut report);
            assert_eq!(out, Some(xml(FIELD).into_bytes()), "{value}");
        }
    }

    #[test]
    fn scrub_masks_an_xml_record_as_it_masks_the_equal_json() {
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let xml_out = s
            .scrub_xml_with(DOC.as_bytes(), &mut scratch, &mut report)
            .unwrap();
        let xml_counts = super::counts(&report);
        report.clear();
        let json_out = s
            .scrub_json_with(EQUAL_JSON.as_bytes(), &mut scratch, &mut report)
            .unwrap();
        assert_eq!(xml_counts, super::counts(&report));
        let text = std::str::from_utf8(&xml_out).unwrap();
        roxmltree::Document::parse(text).unwrap();
        for kept in [
            "hunter2",
            "s3cr3t",
            "token-placeholder",
            "bob@example.com",
            "abc<",
        ] {
            assert!(!text.contains(kept), "{kept} left in the output");
        }
        let xml = Xml::new(&xml_out);
        let json = Json::new(&json_out);
        let paths: &[&[&str]] = &[
            &["r", "user", "@secret"],
            &["r", "user", "@name"],
            &["r", "password"],
            &["r", "creds", "token"],
            &["r", "note"],
            &["r", "vault", "password"],
            &["r", "keep"],
        ];
        // `Name` names the element's text, `#text` in the JSON.
        assert!(!text.contains("kept-value"), "{text}");
        assert_eq!(
            read(xml, &["r", "Data"]).ok(),
            json.find(&["r", "Data", "#text"])
                .and_then(|at| json.text(at))
                .ok()
                .map(|t| Want::Str(t.into_owned()))
        );
        for path in paths {
            let want = json.find(path).and_then(|at| json.text(at));
            let want = want.map(|t| Want::Str(t.into_owned()));
            assert_eq!(read(xml, path), want, "{path:?}");
        }
        assert_eq!(
            xml.find(&["r", "vault", "password", "@kind"]),
            Err(Miss::MissingField)
        );
        report.clear();
        let clean = b"<r><keep>plain</keep></r>";
        assert_eq!(s.scrub_xml_with(clean, &mut scratch, &mut report), None);
        assert!(report.is_empty());
        let m = "[CREDENTIAL_FIELD_REDACTED]";
        assert_eq!(
            s.scrub_xml_with(b"<r><a></r>", &mut scratch, &mut report),
            Some(format!("<redacted>{m}</redacted>").into_bytes())
        );
    }

    /// An element's text is read under its name attribute, beside its own name and any a sibling
    /// gives it, and its attributes as an object's members are.
    #[test]
    fn a_name_attribute_names_an_elements_text() {
        const M: &str = "[CREDENTIAL_FIELD_REDACTED]";
        const CARD: &str = "[CREDIT_CARD_REDACTED]";
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let (mut scratch, mut report) = (s.scratch(), s.report());
        // The document around `%`, what stands there, and what the scrub writes.
        for (doc, value, mask) in [
            (r#"<p name="password">%</p>"#, "hunter2", M),
            (r#"<a><p Name="DB_PASSWORD" id="1">%</p></a>"#, "hunter2", M),
            (r#"<a><entry key="db.password">%</entry></a>"#, "hunter2", M),
            (
                r#"<a><p id="x" name="host" key="password">%</p></a>"#,
                "hunter2",
                M,
            ),
            (r#"<a><p name="password">%<b/></p></a>"#, "hunter2", M),
            (
                r#"<a><p name="password">%</p></a>"#,
                r#"{"a":"hunter2"}"#,
                M,
            ),
            (r#"<a><p name="card">%</p></a>"#, "4111111111111111", CARD),
            (
                r#"<a><card name="visa">%</card></a>"#,
                "4111111111111111",
                CARD,
            ),
            (
                r#"<a><password name="primary">%</password></a>"#,
                "hunter2",
                M,
            ),
            (r#"<a><password name="">%</password></a>"#, "hunter2", M),
            (
                r#"<a><name>password</name><value name="x">%</value></a>"#,
                "hunter2",
                M,
            ),
            (r#"<a><add key="password" value="%"/></a>"#, "hunter2", M),
            (r#"<a><p name="host">%</p></a>"#, "hunter2", "hunter2"),
            (r#"<a><p name="%">hunter2</p></a>"#, "host", "host"),
            // The name in JSON the text holds names that JSON's value, not the text.
            (
                r#"<a><p id="1">%</p></a>"#,
                r#"{"name":"password","n":1}"#,
                r#"{"name":"password","n":1}"#,
            ),
        ] {
            let out = s.scrub_xml_with(
                doc.replace('%', value).as_bytes(),
                &mut scratch,
                &mut report,
            );
            let want = (value != mask).then(|| doc.replace('%', mask));
            let out = out.map(|out| String::from_utf8(out).unwrap());
            assert_eq!(out, want, "{doc} with {value}");
        }
        // An exception takes the name, or the element's own path.
        let doc = br#"<a><p name="password">hunter2</p></a>"#;
        for (path, left) in [("a.p.password", true), ("a.p", true), ("a.password", false)] {
            let rules = crate::scrub::ScrubRules::new(&RuleConfig::default()).unwrap();
            let s = rules.policy().except_fields([path]).build().unwrap();
            let out = s.scrub_xml_with(doc, &mut s.scratch(), &mut s.report());
            assert_eq!(out.is_none(), left, "{path}");
        }
    }

    /// Each value a scrub masks, with its new bytes, in document order.
    fn masked<'a, R: crate::record::Walk<'a>>(
        s: &Scrubber,
        record: R,
        report: &mut crate::scrub::Report,
    ) -> Vec<(R::At, Vec<u8>)> {
        let mut scratch = s.scratch();
        let mut out = Vec::new();
        s.scrub_record_with(record, &mut scratch, report, |at, b| out.push((at, b)))
            .unwrap();
        out
    }

    #[test]
    fn a_keyed_element_scrubs_as_the_equal_json_member() {
        let s = Scrubber::new(&RuleConfig::default()).unwrap();
        let rules = [crate::xml::Keyed::new("Event.EventData.Data", "Name")];
        // Name, text, and whether the keyed walk masks it.
        let rows: &[(&str, &str, bool)] = &[
            ("Password", "kept-value", true),
            ("TargetUserName", "bob", false),
            ("LogonType", "3", false),
            ("client_secret", "kept-value", true),
            ("Note", "mail bob@example.com today", true),
        ];
        for &(name, value, hit) in rows {
            let doc = format!(
                r#"<Event><EventData><Data Name="{name}">{value}</Data></EventData></Event>"#
            );
            let json = format!(r#"{{"Event":{{"EventData":{{"{name}":"{value}"}}}}}}"#);
            let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
            let json_record = Json::new(json.as_bytes());
            let mut report = s.report();
            let from_xml = masked(&s, xml, &mut report);
            let xml_counts = super::counts(&report);
            report.clear();
            let from_json = masked(&s, json_record, &mut report);
            assert_eq!(xml_counts, super::counts(&report), "{name}");
            let xml_bytes: Vec<&[u8]> = from_xml.iter().map(|(_, b)| b.as_slice()).collect();
            let json_bytes: Vec<&[u8]> = from_json.iter().map(|(_, b)| b.as_slice()).collect();
            assert_eq!(xml_bytes, json_bytes, "{name}");
            assert_eq!(!from_xml.is_empty(), hit, "{name}");
            let mut out = Vec::new();
            xml.splice_text(&from_xml, &mut out).unwrap();
            let mut json_out = Vec::new();
            json_record
                .splice_strings(&from_json, &mut json_out)
                .unwrap();
            let path = ["Event", "EventData", name];
            let scrubbed = Xml::new(&out).with_keyed(&rules);
            let want = Json::new(&json_out)
                .find(&path)
                .and_then(|at| Json::new(&json_out).text(at));
            let want = want.map(|t| Want::Str(t.into_owned()));
            assert_eq!(read(scrubbed, &path), want, "{name}");
        }
        // Unkeyed, the attribute names the text.
        let doc =
            br#"<Event><EventData><Data Name="Password">kept-value</Data></EventData></Event>"#;
        let mut report = s.report();
        assert_eq!(masked(&s, Xml::new(doc), &mut report).len(), 1);
        // `scrub_xml_with` keys a Windows event's `Data` by its `Name`.
        let m = "[CREDENTIAL_FIELD_REDACTED]";
        let mut scratch = s.scratch();
        for (doc, want) in [
            (
                &doc[..],
                format!(r#"<Event><EventData><Data Name="Password">{m}</Data></EventData></Event>"#),
            ),
            (
                br#"<EventData><Data Name="Password">hunter2xyz</Data><Data Name="LogonType">3</Data></EventData>"#,
                format!(r#"<EventData><Data Name="Password">{m}</Data><Data Name="LogonType">3</Data></EventData>"#),
            ),
            (
                br#"<Data Name="Password">hunter2xyz</Data>"#,
                format!(r#"<Data Name="Password">{m}</Data>"#),
            ),
        ] {
            let out = s.scrub_xml_with(doc, &mut scratch, &mut report);
            assert_eq!(out.as_deref(), Some(want.as_bytes()), "{want}");
        }
    }

    /// The parser and the record reader key an element by the same names: one
    /// that is all white space isn't a key, and a form feed isn't white space.
    #[cfg(feature = "format-xml")]
    #[test]
    fn a_blank_keyed_name_is_blank_to_both_xml_readers() {
        let rules = [crate::xml::Keyed::new("Event.EventData.Data", "Name")];
        let config = crate::sub::formats::format::xml::XmlParserConfig {
            keyed: rules.to_vec(),
        };
        let parser =
            crate::sub::formats::format::xml::Xml::from_config("xml:events", &config).unwrap();
        for (name, decoded, keyed) in [
            ("a", "a", true),
            (" ", " ", false),
            ("&#9;", "\t", false),
            ("&#12;", "\x0c", true),
        ] {
            let doc =
                format!(r#"<Event><EventData><Data Name="{name}">v</Data></EventData></Event>"#);
            let mut fields = crate::parse::Fields::new();
            crate::parse::Parser::parse(&parser, doc.as_bytes(), &mut fields).unwrap();
            let path = format!("Event.EventData.{}", if keyed { decoded } else { "Data" });
            let value = fields.iter().find(|(n, _)| *n == path);
            let value = value.map(|(_, v)| v.bytes.to_vec());
            assert_eq!(value.as_deref(), Some(&b"v"[..]), "parser {name:?}");
            let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
            let at = xml.find(&["Event", "EventData", decoded]);
            assert_eq!(at.is_ok(), keyed, "record {name:?}");
        }
    }

    /// Under a scope, a keyed element is read by its keyed name: its text is
    /// masked where the scope names that key, and a secret as the key fails
    /// the record closed where the scope covers it.
    #[test]
    fn a_keyed_element_is_scoped_by_its_keyed_name() {
        // Made at run time, so the source holds nothing a scanner would flag.
        let run: String = (0..36_u8).map(|i| char::from(b'a' + i * 7 % 26)).collect();
        let tok = format!("ghp_{run}");
        let rules = [crate::xml::Keyed::new("Event.EventData.Data", "Name")];
        let gitleaks = crate::scrub::ScrubRules::bundled().unwrap();
        let s = gitleaks.policy().only_fields(["Event.EventData.User"]);
        let s = s.build().unwrap();
        let doc = format!(
            r#"<Event><EventData><Data Name="User">ok {tok}</Data><Data Name="Other">ok {tok}</Data></EventData></Event>"#
        );
        let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
        let mut report = s.report();
        let from_xml = masked(&s, xml, &mut report);
        let mut out = Vec::new();
        xml.splice_text(&from_xml, &mut out).unwrap();
        let scrubbed = Xml::new(&out).with_keyed(&rules);
        assert_eq!(
            read(scrubbed, &["Event", "EventData", "User"]),
            Ok(Want::Str("ok [GITHUB_PAT_REDACTED]".to_owned()))
        );
        assert_eq!(
            read(scrubbed, &["Event", "EventData", "Other"]),
            Ok(Want::Str(format!("ok {tok}")))
        );
        let doc = format!(r#"<Event><EventData><Data Name="{tok}">1</Data></EventData></Event>"#);
        let xml = Xml::new(doc.as_bytes()).with_keyed(&rules);
        for (only, closed) in [("Event.EventData", true), ("Event.System", false)] {
            let s = gitleaks.policy().only_fields([only]).build().unwrap();
            let (mut scratch, mut report) = (s.scratch(), s.report());
            let got = s.scrub_record_with(xml, &mut scratch, &mut report, |_, _| {});
            assert_eq!(got.is_err(), closed, "{only}");
        }
    }
}

/// A report's counts, in an order that doesn't depend on the walk's.
#[cfg(feature = "scrub")]
fn counts(report: &crate::scrub::Report) -> Vec<String> {
    let mut rows: Vec<String> = report
        .entries()
        .map(|e| format!("{} {:?} {:?} {}", e.rule, e.layer, e.kind, e.count))
        .collect();
    rows.sort_unstable();
    rows
}

/// One scrubber for every generated document: building one compiles every rule.
#[cfg(feature = "scrub")]
static SCRUBBER: std::sync::LazyLock<crate::scrub::Scrubber> = std::sync::LazyLock::new(|| {
    crate::scrub::Scrubber::new(&crate::scrub::RuleConfig::default()).unwrap()
});

#[cfg(feature = "scrub")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn scrubbed_xml_reparses_with_unmasked_bytes_as_they_were(root in document()) {
        let mut source = String::new();
        write_element(&root, true, &mut source);
        prop_assume!(Document::parse(&source).is_ok());
        let doc = source.as_bytes();
        let s = &*SCRUBBER;
        let (mut scratch, mut report) = (s.scratch(), s.report());
        let xml = Xml::new(doc);
        let mut edits: Vec<(XmlAt, Vec<u8>)> = Vec::new();
        s.scrub_record_with(xml, &mut scratch, &mut report, |at, out| edits.push((at, out))).unwrap();
        let mut out = Vec::new();
        xml.splice_text(&edits, &mut out).unwrap();
        let text = std::str::from_utf8(&out).unwrap();
        prop_assert!(Document::parse(text).is_ok(), "{}", text);
        prop_assert!(Xml::new(&out).walk(|_| {}).is_ok(), "{}", text);
        // The whole output is each edit's own write-back between the bytes
        // no edit touched, as they were.
        let mut spans: Vec<_> = edits
            .iter()
            .map(|(at, value)| {
                let span = xml.plan_span(*at).unwrap();
                let mut alone = Vec::new();
                xml.splice_text(&[(*at, value)], &mut alone).unwrap();
                let written = alone[span.start..alone.len() - (doc.len() - span.end)].to_vec();
                (span, written)
            })
            .collect();
        spans.sort_by_key(|(span, _)| span.start);
        let mut want = Vec::new();
        let mut copied = 0;
        for (span, written) in spans {
            want.extend_from_slice(&doc[copied..span.start]);
            want.extend_from_slice(&written);
            copied = span.end;
        }
        want.extend_from_slice(&doc[copied..]);
        prop_assert_eq!(out, want);
    }
}
