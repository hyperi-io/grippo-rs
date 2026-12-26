// Project:   grippo
// File:      crates/grippo/tests/scrub_labels/held_json.rs
// Purpose:   JSON held in a record's strings scrubs as the record around it does
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! A string that is one JSON object or array is read as that object or array,
//! through two such strings, and every byte the scrub doesn't mask comes back.

use std::collections::BTreeMap;

use grippo::parse::{FieldSink, FieldValue, Fields, Hint};
use grippo::scrub::{FindKind, HashKey, Redaction, RuleConfig, ScrubRules, Scrubber};
use grippo_testkit::instructions::{not_counted, user_instructions};
use proptest::prelude::*;
use serde_json::{Value, json};

use super::{labels, scrubber};

/// The mask as a JSON string.
const MASK: &str = r#""[CREDENTIAL_FIELD_REDACTED]""#;

fn bundled() -> Scrubber {
    Scrubber::bundled().unwrap()
}

/// A scrubber of the paths `only`, every path when empty, less `except`.
fn scoped(only: &[&str], except: &[&str]) -> Scrubber {
    let rules = ScrubRules::bundled().unwrap();
    let mut policy = rules.policy().except_fields(except);
    if !only.is_empty() {
        policy = policy.only_fields(only);
    }
    policy.build().unwrap()
}

/// `value` written into a string `strings` times, each under `msg`.
fn held(value: &Value, strings: usize) -> Value {
    (0..strings).fold(value.clone(), |v, _| json!({ "msg": v.to_string() }))
}

/// What `s` makes of `record`, as bytes and as a `Value`, which must agree.
fn scrubbed(s: &Scrubber, record: &Value) -> Value {
    let bytes = record.to_string();
    let out = s.scrub_json(bytes.as_bytes());
    let out = out.unwrap_or_else(|| bytes.into_bytes());
    let mut value = record.clone();
    s.scrub_value(&mut value);
    let out: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(out, value, "raw JSON and a Value differ");
    out
}

/// Every structure rule of a record holds in JSON one and two strings deep.
#[test]
fn a_record_rule_holds_inside_a_string() {
    let mask = "[CREDENTIAL_FIELD_REDACTED]";
    let s = bundled();
    for (record, want) in [
        (
            json!({"password": "hunter2", "user": "bob"}),
            json!({"password": mask, "user": "bob"}),
        ),
        (
            json!({"tls": {"key": "hunter2"}}),
            json!({"tls": {"key": mask}}),
        ),
        (json!({"pin": 4071, "n": 1}), json!({"pin": mask, "n": 1})),
        (
            json!({"credentials": ["a", {"b": 1}]}),
            json!({"credentials": mask}),
        ),
        (
            json!([{"name": "DB_PASSWORD", "value": "hunter2"}, {"name": "HOST", "value": "db1"}]),
            json!([{"name": "DB_PASSWORD", "value": mask}, {"name": "HOST", "value": "db1"}]),
        ),
        (
            json!({"opts": [["api_key", "hunter2"], ["Accept", "*/*"]]}),
            json!({"opts": [["api_key", mask], ["Accept", "*/*"]]}),
        ),
        (
            json!({"argv": ["mysql", "--password", "hunter2", "-h", "db1"]}),
            json!({"argv": ["mysql", "--password", mask, "-h", "db1"]}),
        ),
        (
            json!({"kind": "Secret", "data": {"tls.crt": "aHVudGVyMg=="}}),
            json!({"kind": "Secret", "data": {"tls.crt": mask}}),
        ),
        (
            json!({"msg": "Enter password:", "token": "&Zq9xabc", "n": "keep it"}),
            json!({"msg": "Enter password:", "token": mask, "n": "keep it"}),
        ),
        (
            json!({"password": "s3cret\\", "keep": "visible"}),
            json!({"password": mask, "keep": "visible"}),
        ),
        (
            json!({"msg": "Enter password:", "user": "bob smith"}),
            json!({"msg": "Enter password:", "user": "bob smith"}),
        ),
        (
            json!({"name": "[\"password\"]", "value": "hunter2"}),
            json!({"name": "[\"password\"]", "value": mask}),
        ),
        (
            json!([["{\"password\": \"x\"}", "hunter2"]]),
            json!([[format!("{{\"password\": \"{mask}\"}}"), mask]]),
        ),
        (
            json!(["curl", "-u", "{\"user\":\"hunter2\"}"]),
            json!(["curl", "-u", format!("{{\"user\":{mask}")]),
        ),
        (json!({}), json!({})),
        (json!([1, "[INFO] up", null]), json!([1, "[INFO] up", null])),
    ] {
        for strings in 0..=2 {
            let got = scrubbed(&s, &held(&record, strings));
            assert_eq!(got, held(&want, strings), "{record} in {strings} strings");
        }
    }
}

/// Each labelled record gives one answer as the record, and in JSON one and two strings deep.
#[test]
fn a_labelled_record_reads_the_same_in_a_string() {
    let digest = ["0123456789ABCDEF", "0123456789ABCDEF", "01234567"].concat();
    let own = [
        json!({"key_fingerprint": digest}),
        json!({"a": 1, "key_fingerprint": digest, "x_key": digest}),
        json!({"i_object_key_lone_2nd_surrogate.json": "eyJcdURGQUEiOjB9"}),
        json!({"api": {"id": digest}, "id": digest}),
    ];
    let own = own.map(|record| (Vec::new(), record.to_string().into_bytes()));
    let rows = labels().into_iter().filter_map(|row| {
        let bytes = row.record().ok()?;
        Some((row.on, bytes))
    });
    let mut scrubbers: BTreeMap<Vec<String>, Scrubber> = BTreeMap::new();
    for (on, bytes) in own.into_iter().chain(rows) {
        let text = String::from_utf8_lossy(&bytes);
        let record: Value = serde_json::from_str(&text)
            .ok()
            .filter(|v: &Value| v.is_object() || v.is_array())
            .unwrap_or_else(|| json!({ "event": text }));
        let s = scrubbers.entry(on).or_insert_with_key(|on| scrubber(on));
        let own = scrubbed(s, &record);
        // JSON a string of the record holds takes one of the two.
        let deepest = if text.contains("\\\"") { 1 } else { 2 };
        for strings in 1..=deepest {
            let got = scrubbed(s, &held(&record, strings));
            assert_eq!(got, held(&own, strings), "{record} in {strings} strings");
        }
    }
    let record = json!({"key_fingerprint": digest});
    assert_eq!(scrubbed(&bundled(), &record), record);
    assert_eq!(bundled().scrub_text(record.to_string().as_bytes()), None);
}

/// A rule reads a name from the held record's root, a scope and an exception
/// from the record's.
#[test]
fn a_rule_reads_the_name_and_a_policy_the_path() {
    let digest = ["0123456789abcdef", "0123456789abcdef", "01234567"].concat();
    let record = held(&json!({"x_key": digest}), 1);
    for (only, except, kept) in [
        (&[][..], &[][..], false),
        (&["msg.x_key"], &[], false),
        (&["x_key"], &[], true),
        (&[], &["msg.x_key"], true),
        (&[], &["x_key"], false),
    ] {
        let got = scrubbed(&scoped(only, except), &record);
        assert_eq!(got == record, kept, "only {only:?} except {except:?}");
    }
}

/// A shell line in held JSON masks as it does in a record's own string.
#[test]
fn text_in_a_held_value_is_read_as_text() {
    let s = bundled();
    for text in [
        "PASSWORD=\"part1\"'$ecret2'",
        "password: \"a\";SECRET123",
        "password=\"a\"\\root9x",
        "password=\"abc\",hunter2",
        "login --password=hunter2 ok",
        "ConvertTo-SecureString @\"\r\na\"b\np4ss\r\n\"@ -Force",
        "ConvertTo-SecureString @'\na'b\np4ss\n'@ -Force",
    ] {
        let own = scrubbed(&s, &json!({ "cmd": text }));
        assert_ne!(own, json!({ "cmd": text }), "{text}");
        assert!(!own.to_string().contains("p4ss"), "{own}");
        for strings in 1..=2 {
            let got = scrubbed(&s, &held(&json!({ "cmd": text }), strings));
            assert_eq!(got, held(&own, strings), "{text} in {strings} strings");
        }
    }
}

/// Bytes that aren't masked stay, whatever escapes, white space or number spelling wrote them.
#[test]
fn a_masked_string_keeps_every_other_byte() {
    let s = bundled();
    for (record, want) in [
        (
            r#"{"m":"{\u0022password\u0022:\u0022hunter2\u0022,\u0022n\u0022: 1.50e3 }"}"#,
            r#"{"m":"{\u0022password\u0022:\"M\",\u0022n\u0022: 1.50e3 }"}"#,
        ),
        (
            r#"{"m":" \n{\t\"a\":\"\u00e9\ud83d\ude00\/\\u00e9\",\"token\":\"hunter2\"\r\n}","z":[ 1 ]}"#,
            r#"{"m":" \n{\t\"a\":\"\u00e9\ud83d\ude00\/\\u00e9\",\"token\":\"M\"\r\n}","z":[ 1 ]}"#,
        ),
        (
            r#"{"m":"{\"b\":\"{\\\"pin\\\": 40\\u0037, \\\"token\\\":\\\"x\\\"}\"}"}"#,
            r#"{"m":"{\"b\":\"{\\\"pin\\\": \\\"M\\\", \\\"token\\\":\\\"M\\\"}\"}"}"#,
        ),
        (
            "{\"m\":\"[{\\\"\u{e9}\u{4e2d}\\\":0,\\\"token\\\":\\\"\u{e9}\\\"}]\"}",
            "{\"m\":\"[{\\\"\u{e9}\u{4e2d}\\\":0,\\\"token\\\":\\\"M\\\"}]\"}",
        ),
    ] {
        let want = want.replace('M', "[CREDENTIAL_FIELD_REDACTED]");
        let got = s.scrub_json(record.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), want);
        assert_eq!(s.scrub_json(want.as_bytes()), None);
    }
}

/// JSON a third string deep is text, and so is a string that isn't valid JSON.
#[test]
fn anything_else_stays_text() {
    let s = bundled();
    let pair = json!([{"ParameterKey": "DB_PASSWORD", "ParameterValue": "hunter2"}]);
    assert_eq!(scrubbed(&s, &held(&pair, 3)), held(&pair, 3));
    for text in [
        r#"{"ParameterKey":"DB_PASSWORD","ParameterValue":"keep"} "#
            .trim_end()
            .trim_end_matches('}'),
        r#"[{"ParameterKey":"DB_PASSWORD","ParameterValue":"keep"}] ok"#,
        r#"{"ParameterKey":"DB_PASSWORD","ParameterValue":"keep",}"#,
        r#"{"ParameterKey":"DB_PASSWORD","ParameterValue":"keep","n":"\ud800"}"#,
        "\u{feff}[{\"ParameterKey\":\"DB_PASSWORD\",\"ParameterValue\":\"keep\"}]",
    ] {
        let record = json!({ "msg": text });
        assert_eq!(scrubbed(&s, &record), record);
    }
    // A lone surrogate is no text, so the string is read as text and its password goes.
    let out = scrubbed(
        &s,
        &json!({"msg": r#"{"password":"hunter2","n":"\ud800"}"#}),
    );
    assert!(!out.to_string().contains("hunter2"), "{out}");
}

/// A path inside the string follows the string's own.
#[test]
fn scope_and_exceptions_reach_inside() {
    let mask = "[CREDENTIAL_FIELD_REDACTED]";
    let inner = json!({"token": "hunter2", "pin": "4071"});
    let record = json!({"fields": {"message": inner.to_string()}, "token": "outer"});
    let with = |message: Value, token: &str| json!({"fields": {"message": message.to_string()}, "token": token});
    for (only, except, want) in [
        (
            &[][..],
            &[][..],
            with(json!({"token": mask, "pin": mask}), mask),
        ),
        (
            &[],
            &["token"],
            with(json!({"token": mask, "pin": mask}), "outer"),
        ),
        (
            &[],
            &["fields.message.token"],
            with(json!({"token": "hunter2", "pin": mask}), mask),
        ),
        (&[], &["fields.message.*"], with(inner.clone(), mask)),
        (&[], &["fields.message"], with(inner.clone(), mask)),
        (
            &["fields.message.pin"],
            &[],
            with(json!({"token": "hunter2", "pin": mask}), "outer"),
        ),
        (
            &["fields"],
            &["fields.message.pin"],
            with(json!({"token": mask, "pin": "4071"}), "outer"),
        ),
        (&["token"], &[], with(inner.clone(), mask)),
        (
            &["fields.message.pin"],
            &["fields.message"],
            with(inner.clone(), "outer"),
        ),
        (
            &["fields.message"],
            &["fields.message"],
            with(inner.clone(), "outer"),
        ),
    ] {
        let got = scrubbed(&scoped(only, except), &record);
        assert_eq!(got, want, "only {only:?} except {except:?}");
    }
    // Under a credential name the string goes whole, unless an exception opens it.
    let record = json!({"credentials": inner.to_string()});
    assert_eq!(scrubbed(&bundled(), &record), json!({"credentials": mask}));
    let want = json!({"credentials": json!({"token": mask, "pin": "4071"}).to_string()});
    assert_eq!(scrubbed(&scoped(&[], &["credentials.pin"]), &record), want);
}

/// A string an exception keeps is left whole, the names in it too.
#[test]
fn an_excepted_string_keeps_its_names() {
    let text = json!({"alice@example.com": {"password": "hunter2"}}).to_string();
    for record in [json!({"msg": text}), json!({"name": "cfg", "value": text})] {
        let path = if record.get("msg").is_some() {
            "msg"
        } else {
            "cfg"
        };
        assert_eq!(scrubbed(&scoped(&[], &[path]), &record), record);
        assert_ne!(scrubbed(&bundled(), &record), record);
    }
}

/// A name in held JSON is masked in place, a secret in it too, and the record around it stays.
#[test]
fn a_name_in_a_string_is_masked_in_place() {
    let s = bundled();
    let key = format!("ghp_{}", "x7Kq2mZp9".repeat(4));
    let inner = json!({&key: 1, "alice@example.com": 2, "bob@example.org": 3});
    let record = json!({"msg": inner.to_string(), "user": "bob"});
    let out = s.scrub_json(record.to_string().as_bytes()).unwrap();
    let out: Value = serde_json::from_slice(&out).unwrap();
    let msg = out["msg"].as_str().unwrap();
    assert!(!msg.contains(&key) && !msg.contains("example"), "{msg}");
    assert!(
        msg.contains(":1") && msg.contains(":2") && msg.contains(":3"),
        "{msg}"
    );
    assert_eq!(out["user"], "bob");
}

/// A token in a name is no part of the name, so a value reads the same under
/// a name that held a secret once the secret is masked.
#[test]
fn a_masked_name_names_what_it_did() {
    let s = bundled();
    let aws = ["AKIA", "Q7RZT2WXK5MNP3VB"].concat();
    for (key, value, kept) in [
        ("mysql -phunter2", json!(true), true),
        ("mysql -phunter2", json!("keep"), false),
        ("sqlcmd -P hunter2", json!([1, 2]), true),
        ("alice@example.com", json!("keep"), true),
        ("token alice@example.com", json!("keep"), true),
        (
            "4111 1111 1111 1111",
            json!(4_111_111_111_111_111_u64),
            true,
        ),
        ("password of alice@example.com", json!("hunter2"), false),
        ("api key of alice@example.com", json!(41), true),
        (
            aws.as_str(),
            json!(["wJalr8UtnFEMI", "K7MDENGbPxRfi"].concat()),
            true,
        ),
    ] {
        // A secret in a name of the record's own fails the record closed.
        for strings in usize::from(key == aws || key.contains("hunter2"))..2 {
            let record = held(&json!({ key: value }), strings);
            let once = scrubbed(&s, &record);
            assert_eq!(scrubbed(&s, &once), once, "{record}");
            let shown = once.to_string();
            assert!(!shown.contains("hunter2"), "{shown}");
            let same = shown.contains(&value.to_string().replace('"', ""));
            assert_eq!(same, kept, "{record}: {shown}");
        }
    }
}

/// A name in the path of an exception stays, or a second scrub would not
/// find the exception's value.
#[test]
fn a_name_an_exception_goes_through_stays() {
    let s = scoped(
        &[],
        &[r#"["A@example.com"].pin"#, r#"msg["A@example.com"].pin"#],
    );
    let record = json!({"A@example.com": {"pin": "4071 x", "token": "x"}, "b@example.com": 1});
    let mask = "[CREDENTIAL_FIELD_REDACTED]";
    let want = json!({"A@example.com": {"pin": "4071 x", "token": mask}, "[EMAIL_REDACTED]": 1});
    for strings in 0..2 {
        let (record, want) = (held(&record, strings), held(&want, strings));
        assert_eq!(scrubbed(&s, &record), want);
        assert_eq!(scrubbed(&s, &want), want, "again");
    }
}

/// A secret an observed rule finds in a name of held JSON counts once, where
/// another name's secret is masked and where none is.
#[test]
fn an_observed_secret_in_a_held_name_counts_once() {
    let rules = ScrubRules::bundled().unwrap();
    let policy = rules.policy().observe_rules(["aws-access-token"]);
    let s = policy.build().unwrap();
    let aws = ["AKIA", "Q7RZT2WXK5MNP3VB"].concat();
    let github = format!("ghp_{}", "x7Kq2mZp9".repeat(4));
    for keys in [
        json!({&aws: 1}),
        json!({&aws: 1, &github: 2}),
        json!({format!("{github} {aws}"): 1}),
    ] {
        let mut report = s.report();
        let record = held(&keys, 1).to_string();
        s.scrub_json_with(record.as_bytes(), &mut s.scratch(), &mut report);
        let count = report.count("aws-access-token", FindKind::Observed);
        assert_eq!(count, 1, "{record}");
    }
}

/// A string under a credential name hashes as the text it is, JSON or not.
#[test]
fn a_masked_string_hashes_as_its_text() {
    let key = HashKey::new(*b"held-json-hash-key").unwrap();
    let rules = ScrubRules::new(&RuleConfig::default()).unwrap();
    let s = rules
        .policy()
        .redaction(Redaction::Hash(key))
        .build()
        .unwrap();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let text = r#"{ "b": 1, "a": 2 }"#;
    let field = s.scrub_field_with(&["password"], text.as_bytes(), &mut scratch, &mut report);
    let field = String::from_utf8(field.unwrap()).unwrap();
    let got = scrubbed(&s, &json!({ "password": text }));
    assert_eq!(got, json!({ "password": field }));
    // A list masked whole hashes the string in it as a string.
    let list = scrubbed(&s, &json!({"password": [text]}));
    assert_ne!(list, scrubbed(&s, &json!({"password": [{"b": 1, "a": 2}]})));
}

/// Fields, a `Hint::Json` one among them, and XML read held JSON as raw JSON does.
#[test]
fn every_record_call_reads_held_json() {
    let s = bundled();
    let (mut scratch, mut report) = (s.scratch(), s.report());
    let inner = r#"{"env":[{"name":"DB_PASSWORD","value":"hunter2"}]}"#;
    let want = inner.replace(r#""hunter2""#, MASK);
    let nested = json!({ "log": inner }).to_string();
    let mut fields = Fields::new();
    fields.field("msg", FieldValue::borrowed(inner.as_bytes(), Hint::Text));
    fields.field("doc", FieldValue::borrowed(nested.as_bytes(), Hint::Json));
    assert!(s.scrub_fields_with(&mut fields, &mut scratch, &mut report));
    let got: Vec<String> = fields
        .iter()
        .map(|(_, v)| String::from_utf8(v.bytes.to_vec()).unwrap())
        .collect();
    assert_eq!(got, [want.clone(), json!({ "log": want }).to_string()]);
    assert_eq!(report.count("credential-field", FindKind::Redacted), 2);
    // Each place XML writes text, and each way it writes the first byte. A reference, a CDATA
    // section and a comment beside the text go with the text the mask is written in.
    for (log, masked) in [
        (format!("<log>{inner}</log>"), format!("<log>{want}</log>")),
        (
            format!("<log>\n  {inner}</log>"),
            format!("<log>\n  {want}</log>"),
        ),
        (
            format!("<log>&#x20;{inner}</log>"),
            format!("<log> {want}</log>"),
        ),
        (
            format!("<log>&#123;{}</log>", &inner[1..]),
            format!("<log>{want}</log>"),
        ),
        (
            format!("<log><![CDATA[{inner}]]></log>"),
            format!("<log>{want}</log>"),
        ),
        (
            format!("<log><!-- c -->{inner}</log>"),
            format!("<log>{want}</log>"),
        ),
        (format!("<log a='{inner}'/>"), format!("<log a='{want}'/>")),
        (format!("{inner}<b/>"), format!("{want}<b/>")),
        (format!("<!--{inner}-->"), format!("<!--{want}-->")),
        (format!("<?app {inner}?>"), format!("<?app {want}?>")),
    ] {
        let xml = |log: &str| format!("<r>{log}<user>bob</user></r>");
        let out = s.scrub_xml_with(xml(&log).as_bytes(), &mut scratch, &mut report);
        assert_eq!(String::from_utf8(out.expect(&log)).unwrap(), xml(&masked));
    }
}

/// Text beside what the scrub makes of it.
#[derive(Debug, Clone)]
enum Seg {
    Text(String),
    /// A secret as it is written, and the mask as it is written.
    Secret(String, String),
}

/// A JSON value with secrets and keepers at known places.
#[derive(Debug, Clone)]
enum Node {
    /// A value to keep, written as it is.
    Keep(&'static str),
    Text(&'static str),
    List(Vec<Self>),
    Map(Vec<Member>),
    /// A `[name, value]` list of its own.
    Pair(&'static str),
    /// The value written into a string.
    Held(Box<Self>),
}

#[derive(Debug, Clone)]
enum Member {
    Plain(&'static str, Node),
    /// A credential name and the secret under it, as JSON.
    Secret(&'static str, &'static str),
    /// A generic name under a credential one.
    Under(&'static str),
    /// A value beside its `name`.
    Named(&'static str),
    /// A value beside its `name`, a string holding JSON.
    NamedInJson(&'static str),
    /// A key that may hold a secret, and what is under it.
    Keyed(&'static str, Node),
    /// The second item of a `[name, value]` pair.
    Pair(&'static str),
    /// Two names that mask alike, each over a value.
    Alike(Node),
}

/// The styles a writer picks from: how to escape, and the white space it leaves.
struct Style<'s> {
    picks: &'s [u8],
    at: usize,
}

impl Style<'_> {
    fn pick(&mut self, n: usize) -> usize {
        self.at += 1;
        usize::from(self.picks[self.at % self.picks.len()]) % n
    }

    fn space(&mut self) -> Seg {
        Seg::Text(["", "", " ", "\n\t"][self.pick(4)].to_owned())
    }

    /// `text` as the inside of a JSON string.
    fn escaped(&mut self, text: &str) -> String {
        let mut out = String::new();
        for c in text.chars() {
            let ways: &[&str] = match c {
                '"' => &["\\\"", "\\u0022"],
                '\\' => &["\\\\", "\\u005C"],
                '/' => &["/", "\\/"],
                '<' => &["<", "\\u003c"],
                '\n' => &["\\n", "\\u000a"],
                '\t' => &["\\t", "\\u0009"],
                '\u{e9}' => &["\u{e9}", "\\u00e9"],
                '\u{1f600}' => &["\u{1f600}", "\\ud83d\\ude00"],
                _ => {
                    out.push(c);
                    continue;
                }
            };
            out.push_str(ways[self.pick(ways.len())]);
        }
        out
    }

    fn string(&mut self, text: &str) -> Seg {
        Seg::Text(format!("\"{}\"", self.escaped(text)))
    }

    /// `segs` written into a string, a mask as the scrub escapes it.
    fn held(&mut self, segs: Vec<Seg>) -> Vec<Seg> {
        let quote = || Seg::Text("\"".to_owned());
        let inner = segs.into_iter().map(|seg| match seg {
            Seg::Text(text) => Seg::Text(self.escaped(&text)),
            Seg::Secret(text, mask) => {
                let mask = serde_json::to_string(&mask).unwrap();
                Seg::Secret(self.escaped(&text), mask[1..mask.len() - 1].to_owned())
            }
        });
        let mut out = vec![quote()];
        out.extend(inner);
        out.push(quote());
        out
    }

    /// `node` as JSON, values held in at most `strings` strings.
    fn node(&mut self, node: &Node, strings: usize, out: &mut Vec<Seg>) {
        let text = |t: &str| Seg::Text(t.to_owned());
        match node {
            Node::Keep(raw) => out.push(text(raw)),
            Node::Text(value) => out.push(self.string(value)),
            Node::List(items) => {
                out.push(text("["));
                for (i, item) in items.iter().enumerate() {
                    out.extend((i > 0).then(|| text(",")));
                    out.push(self.space());
                    self.node(item, strings, out);
                }
                out.push(self.space());
                out.push(text("]"));
            }
            Node::Map(members) => {
                out.push(text("{"));
                for (i, member) in members.iter().enumerate() {
                    out.extend((i > 0).then(|| text(",")));
                    out.push(self.space());
                    self.member(i, member, strings, out);
                }
                out.push(text("}"));
            }
            Node::Held(inner) if strings > 0 => {
                let mut segs = vec![self.space()];
                self.node(inner, strings - 1, &mut segs);
                segs.push(self.space());
                out.extend(self.held(segs));
            }
            Node::Pair(raw) => {
                out.push(text("[\"api_key\","));
                out.push(Seg::Secret((*raw).to_owned(), MASK.to_owned()));
                out.push(text("]"));
            }
            // A list under a name of its own is no pair.
            Node::Held(inner) if matches!(**inner, Node::Pair(_)) => {
                self.node(&Node::List(vec![(**inner).clone()]), 0, out);
            }
            Node::Held(inner) => self.node(inner, 0, out),
        }
    }

    fn member(&mut self, i: usize, member: &Member, strings: usize, out: &mut Vec<Seg>) {
        let text = |t: String| Seg::Text(t);
        let secret = |raw: &str| Seg::Secret(raw.to_owned(), MASK.to_owned());
        match member {
            Member::Plain(key, node) => {
                out.push(text(format!("\"{key}_{i}\":")));
                out.push(self.space());
                self.node(node, strings, out);
            }
            Member::Secret(key, raw) => {
                out.push(text(format!("\"{key}_{i}\":")));
                out.push(self.space());
                out.push(secret(raw));
            }
            Member::Under(raw) => {
                out.push(text(format!("\"svc_{i}\":{{\"tls\":{{\"key\":")));
                out.push(secret(raw));
                out.push(text("},\"port\":443}".to_owned()));
            }
            Member::Named(raw) => {
                out.push(text(format!(
                    "\"env_{i}\":{{\"name\":\"DB_PASSWORD\",\"value\":"
                )));
                out.push(secret(raw));
                out.push(text("}".to_owned()));
            }
            Member::NamedInJson(raw) => {
                out.push(text(format!(
                    "\"env_{i}\":{{\"name\":\"[\\\"password\\\"]\",\"value\":"
                )));
                out.push(secret(raw));
                out.push(text("}".to_owned()));
            }
            Member::Keyed(key, node) => {
                out.push(text(format!("{}:", json!(format!("{key} {i}")))));
                self.node(node, strings, out);
            }
            Member::Alike(node) => {
                for (comma, name) in [("", "alice@example.com"), (",", "bob@example.org")] {
                    out.push(text(format!("{comma}\"{name}\":")));
                    self.node(node, strings, out);
                }
            }
            Member::Pair(raw) => {
                out.push(text(format!(
                    "\"opts_{i}\":[[\"Accept\",\"*/*\"],[\"api_key\","
                )));
                out.push(secret(raw));
                out.push(text("]]".to_owned()));
            }
        }
    }
}

/// `segs` as written, and as the scrub should leave them.
fn joined(segs: &[Seg]) -> (String, String) {
    let (mut record, mut want) = (String::new(), String::new());
    for seg in segs {
        let (text, mask) = match seg {
            Seg::Text(text) => (text, text),
            Seg::Secret(text, mask) => (text, mask),
        };
        record.push_str(text);
        want.push_str(mask);
    }
    (record, want)
}

/// A record's value. With `odd`, some names and texts hold secrets of their
/// own, so what the scrub should leave isn't known.
fn node(odd: bool) -> impl Strategy<Value = Node> {
    let secret = proptest::sample::select(vec![
        r#""hunter2""#,
        r#""&Zq9xabc""#,
        r#""s3cret\\""#,
        r#""a\"b,c""#,
        r#""part1'$ecret2""#,
        r#""}],{[""#,
        r#""{\"note\":\"in\"}""#,
        r#""[1]""#,
        "4071",
        "-1.50e3",
        "true",
        r#"["q1", {"q2": null}]"#,
        r#"{ "q3" : "q4" }"#,
    ]);
    let leaf = prop_oneof![
        proptest::sample::select(vec![
            "1.50e3",
            "-0.0",
            "12345678901234567890",
            "null",
            "true",
            "[]",
            "{ }"
        ])
        .prop_map(Node::Keep),
        proptest::sample::select(vec![
            "",
            "keep me",
            "C:\\temp\\new",
            "a \"quoted\" word",
            "caf\u{e9} \u{1f600} <b>/</b>",
            "line one\nline two\t",
            "Enter password:",
            "Enter password: ",
            "{not json",
            "[INFO] started",
            "}",
            "trailing\\",
            "it's",
        ])
        .prop_map(Node::Text),
    ];
    let texts = proptest::sample::select(vec![
        "x='msg=\"password: \" a=b'z",
        "msg=\"password: \" a=\"b\" c",
        "say \"hi password=\" a='b'",
        "\"password: \" user='bob' it's",
        "mysql -phunter2 db",
        "sqlcmd -S h -P \"a b\" -d db",
        "mail alice@example.com, password=x",
        "PASSWORD=\"part1\"'$ecret2'",
        "{\"token\":\"x\"} tail",
        "[\"password\"]",
    ]);
    let leaf = prop_oneof![
        3 => leaf,
        u32::from(odd) => texts.prop_map(Node::Text),
    ];
    leaf.prop_recursive(5, 32, 5, move |inner| {
        let plain = proptest::sample::select(vec!["user", "note", "host", "count", "body"]);
        let credential =
            proptest::sample::select(vec!["password", "db_password", "client_secret", "pin"]);
        let keys = proptest::sample::select(vec![
            "mysql -phunter2",
            "sqlcmd -P hunter2",
            "alice@example.com",
            "token bob@example.org",
            "4111 1111 1111 1111",
            "https://bob:hunter2@h/x",
        ]);
        let member = prop_oneof![
            4 => (plain, inner.clone()).prop_map(|(k, n)| Member::Plain(k, n)),
            3 => (credential, secret.clone()).prop_map(|(k, s)| Member::Secret(k, s)),
            1 => secret.clone().prop_map(Member::Under),
            1 => secret.clone().prop_map(Member::Named),
            1 => secret.clone().prop_map(Member::NamedInJson),
            1 => secret.clone().prop_map(Member::Pair),
            // Last, as a failure shrinks to an earlier arm whatever its weight.
            u32::from(odd) => inner.clone().prop_map(Member::Alike),
            2 * u32::from(odd) => (keys, inner.clone()).prop_map(|(k, n)| Member::Keyed(k, n)),
        ];
        let map = proptest::collection::vec(member, 0..5).prop_map(Node::Map);
        prop_oneof![
            3 => map.clone(),
            1 => proptest::collection::vec(inner, 0..4).prop_map(|items| {
                // A list of two items opening with a text is a name and its value.
                Node::List(std::iter::once(Node::Keep("0")).chain(items).collect())
            }),
            4 => map.prop_map(|m| Node::Held(Box::new(m))),
            1 => secret.clone().prop_map(|raw| Node::Held(Box::new(Node::Pair(raw)))),
            1 => secret.clone().prop_map(|raw| Node::List(vec![Node::Pair(raw)])),
        ]
    })
}

/// `node` written `wraps` strings deep under `msg`, no value more than `strings` deep.
fn record(node: &Node, picks: &[u8], wraps: usize, strings: usize) -> (String, String) {
    let nest = |n: Node, _| Node::Map(vec![Member::Plain("msg", Node::Held(Box::new(n)))]);
    let root = (0..wraps).fold(Node::Map(vec![Member::Plain("data", node.clone())]), nest);
    let mut segs = Vec::new();
    Style { picks, at: 0 }.node(&root, strings, &mut segs);
    joined(&segs)
}

/// How many scrubbers [`policies`] gives, the first `EXCEPTED` and one more
/// with an exception on the whole record.
const POLICIES: usize = 13;
const EXCEPTED: usize = 1;

/// The policies the second scrub is read under.
fn policies() -> Vec<Scrubber> {
    let rules = ScrubRules::bundled().unwrap();
    let hash = Redaction::Hash(HashKey::new(*b"held-json-hash-key").unwrap());
    let whole = ["msg_0", "data_0"];
    let below = [
        "msg_0.data_0.user_0",
        "msg_0.data_0.env_1",
        "msg_0.data_0.pin_0",
    ];
    let policy = || rules.policy();
    let all = [
        policy().except_fields(whole),
        policy().only_fields(below).except_fields(whole),
        policy(),
        policy().redaction(hash.clone()),
        policy().only_fields(["msg_0.data_0"]),
        policy().only_fields(below),
        policy().except_fields(below),
        policy().except_fields(["data_0.pin_0", "data_0.user_0", "data_0.password_1"]),
        policy().except_fields(["db_password_0.*", "msg_0.data_0.*"]),
        policy().except_fields([r#"msg_0.data_0["alice@example.com 0"].pin_0"#]),
        policy().observe_rules(["credential-field"]),
        policy().observe_rules(["grippo-mysql-password-flag", "email"]),
        policy().only_fields(below).redaction(hash),
    ];
    let all: Vec<Scrubber> = all.into_iter().map(|p| p.build().unwrap()).collect();
    assert_eq!(all.len(), POLICIES);
    all
}

/// The policies with an exception below the record's root, each with a path it leaves as it was,
/// or with `true` leaves everything below.
const LEFT: [(usize, &[&str], bool); 6] = [
    (6, &["msg_0", "data_0", "user_0"], false),
    (6, &["msg_0", "data_0", "pin_0"], false),
    (7, &["data_0", "pin_0"], false),
    (7, &["data_0", "password_1"], false),
    (8, &["msg_0", "data_0"], true),
    (
        9,
        &["msg_0", "data_0", "alice@example.com 0", "pin_0"],
        false,
    ),
];

/// The value at `path` in `record`, through each string holding JSON, that an exception leaves
/// whole: a string or a number, or with `below` what an object holds.
fn left_whole(record: &Value, path: &[&str], below: bool) -> Option<Value> {
    let read = |v: Value| match &v {
        Value::String(s) => super::held(s).unwrap_or(v),
        _ => v,
    };
    let at = path
        .iter()
        .try_fold(record.clone(), |v, key| read(v).get(key).cloned())?;
    let inner = if below { read(at) } else { at };
    // A list's items sit at the list's path, so an exception below it names none.
    (inner.is_object() == below && !inner.is_array()).then_some(inner)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    /// Through two strings, the output is the record with its secrets masked and no other byte
    /// changed, from raw bytes and from a `Value`, and a second scrub leaves it.
    #[test]
    fn only_the_secrets_change(
        node in node(false),
        picks in proptest::collection::vec(any::<u8>(), 1..64),
        wraps in 0..=2_usize,
    ) {
        let (record, want) = record(&node, &picks, wraps, 2);
        thread_local! { static BUNDLED: Scrubber = bundled(); }
        BUNDLED.with(|s| {
            let got = s.scrub_json(record.as_bytes());
            let got = got.map_or_else(|| record.clone(), |b| String::from_utf8(b).unwrap());
            prop_assert_eq!(&got, &want, "from {}", record);
            let again = s.scrub_json(got.as_bytes());
            prop_assert!(again.is_none_or(|b| b == got.as_bytes()), "scrubs again: {}", got);
            let mut value: Value = serde_json::from_str(&record).unwrap();
            s.scrub_value(&mut value);
            prop_assert_eq!(value, serde_json::from_str::<Value>(&want).unwrap());
            Ok(())
        })?;
    }

    /// Under any scope, exceptions, observed rules or masking, what a scrub leaves it leaves
    /// again, and a member an exception names is as it was.
    #[test]
    fn a_second_scrub_changes_nothing(
        node in node(true),
        picks in proptest::collection::vec(any::<u8>(), 1..64),
        wraps in 0..=2_usize,
        policy in 0..POLICIES,
    ) {
        let (record, _) = record(&node, &picks, wraps, 2);
        thread_local! { static SCRUBBERS: Vec<Scrubber> = policies(); }
        SCRUBBERS.with(|all| {
            let s = &all[policy];
            let first = s.scrub_json(record.as_bytes());
            let first = first.unwrap_or_else(|| record.clone().into_bytes());
            let shown = String::from_utf8_lossy(&first);
            let again = s.scrub_json(&first);
            prop_assert!(again.is_none_or(|b| b == first), "{} scrubs again: {}", record, shown);
            let before: Value = serde_json::from_str(&record).unwrap();
            let mut value = before.clone();
            s.scrub_value(&mut value);
            let once = value.clone();
            s.scrub_value(&mut value);
            prop_assert_eq!(&value, &once, "a Value scrubs again, from {}", record);
            if policy <= EXCEPTED {
                // An exception on a string keeps all it holds, one on an object none of it.
                for name in ["msg_0", "data_0"].into_iter().filter(|name| before[name].is_string()) {
                    prop_assert_eq!(&once[name], &before[name], "from {}", record);
                }
            }
            // Two names of one object that mask alike fail the record closed, its root's name too.
            let root = |v: &Value| v.as_object().map(|v| v.keys().cloned().collect::<Vec<_>>());
            for (_, path, below) in LEFT.into_iter().filter(|(p, ..)| *p == policy && root(&once) == root(&before)) {
                let was = left_whole(&before, path, below);
                let is = left_whole(&once, path, below);
                prop_assert!(was.is_none() || is == was, "{:?} moved from {} to {}", path, record, once);
            }
            Ok(())
        })?;
    }

    /// Three strings deep, the record around the string stays JSON.
    #[test]
    fn a_deeper_string_leaves_the_record_whole(
        node in node(false),
        picks in proptest::collection::vec(any::<u8>(), 1..64),
    ) {
        let (record, _) = record(&node, &picks, 3, 4);
        thread_local! { static BUNDLED: Scrubber = bundled(); }
        BUNDLED.with(|s| {
            let got = s.scrub_json(record.as_bytes()).unwrap_or_else(|| record.clone().into_bytes());
            prop_assert!(serde_json::from_slice::<Value>(&got).is_ok(), "{}", record);
            Ok(())
        })?;
    }
}

/// Held strings, backslashes and quotes cost in proportion to their length.
#[test]
fn held_json_scrubs_in_linear_time() {
    let s = bundled();
    let filler = |unit: &str, n: usize| unit.repeat(n / unit.len());
    let secrets = |n| held(&json!(vec![json!({"token": "hunter2", "n": 1}); n / 40]), 2);
    let strings = |n| {
        json!(vec![
            held(&json!({"token": "hunter2"}), 1).to_string();
            n / 60
        ])
    };
    let whole = |n| {
        let mut items = vec![json!({"token": {"n": 1}}); n / 20];
        items[0] = json!("{}");
        json!(items)
    };
    let long = move |n: usize| filler("card name ", n / 2);
    let members =
        |n: usize| -> Value { (0..n / 32).map(|i| (format!("k{i}"), json!(1))).collect() };
    let shapes: [(&str, Box<dyn Fn(usize) -> Value>); 11] = [
        (
            "a long name over a list",
            Box::new(move |n| json!({ long(n): vec![1; n / 32] })),
        ),
        (
            "a long name over an object",
            Box::new(move |n| held(&json!({ long(n): members(n) }), 1)),
        ),
        (
            "a long name beside an object",
            Box::new(move |n| json!({ "name": long(n), "value": members(n) })),
        ),
        ("objects masked whole", Box::new(whole)),
        (
            "a held list with no escape",
            Box::new(|n| json!({"password": json!(vec![1; n / 2]).to_string()})),
        ),
        ("one held list", Box::new(secrets)),
        ("many held strings", Box::new(strings)),
        (
            "backslashes",
            Box::new(|n| held(&json!({"token": 1, "a": filler("\\", n / 4)}), 2)),
        ),
        (
            "quotes",
            Box::new(|n| held(&json!({"token": 1, "a": filler("\"", n / 4)}), 2)),
        ),
        (
            "broken held JSON",
            Box::new(|n| json!({"a": filler("{\"password name=\\\"a value=x ", n)})),
        ),
        ("open brackets", Box::new(|n| json!({"a": filler("[", n)}))),
    ];
    // An exception below a credential name opens the list or object under it.
    let excepted = scoped(&[], &["password.keep"]);
    let both = [
        (&s, false, "bytes"),
        (&excepted, false, "bytes, excepted"),
        (&excepted, true, "Value, excepted"),
    ];
    for ((name, shape), (s, value, how)) in shapes.iter().flat_map(|s| both.map(|b| (s, b))) {
        let name = format!("{name} as {how}");
        let cost = |kib: usize| {
            let record = shape(kib * 1024);
            let bytes = record.to_string();
            let mut values = [record.clone(), record];
            let mut scrub = |i: usize| {
                if value {
                    std::hint::black_box(s.scrub_value(&mut values[i]));
                } else {
                    std::hint::black_box(s.scrub_json(bytes.as_bytes()));
                }
            };
            // The first run fills what later ones reuse.
            scrub(0);
            user_instructions(|| scrub(1))
        };
        let [small, middle, large] = match [64, 256, 1024].map(cost) {
            [Ok(small), Ok(middle), Ok(large)] => [small, middle, large],
            [Err(why), ..] | [_, Err(why), _] | [.., Err(why)] => {
                not_counted(&name, &why);
                continue;
            }
        };
        // Four times the bytes take four times the work, or sixteen where each is read again.
        assert!(middle < small * 6 && large < middle * 6, "{name}");
    }
}
