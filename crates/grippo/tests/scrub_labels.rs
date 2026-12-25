// Project:   grippo
// File:      crates/grippo/tests/scrub_labels.rs
// Purpose:   Real records with each secret and each value to keep labelled
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `tests/fixtures/scrub/labels.toml` names records of the real-world corpus,
//! the secrets a scrub must take out of each and the values it must leave.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test fails by panicking"
)]

use std::collections::BTreeMap;
use std::mem::discriminant;
use std::path::Path;
use std::sync::Arc;

use grippo::format::Formats;
use grippo::format::yaml::Yaml;
use grippo::parse::{Fields, ParsePlan};
use grippo::scrub::{RuleConfig, RuleSpec, ScrubRules, Scrubber};
use grippo_testkit::corpus;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[path = "scrub_labels/held_json.rs"]
mod held_json;
#[path = "scrub_labels/kept_scratch.rs"]
mod kept_scratch;

/// The regions `on` may name, beside the opt-in rules.
const REGIONS: [&str; 1] = ["au"];
/// The fewest rows with a secret each of the five promises needs, and the
/// fewest rows without one.
const LEAST_WITH_SECRET: usize = 15;
const LEAST_CLEAN: usize = 40;

#[derive(Deserialize)]
struct Labels {
    row: Vec<Row>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    promise: u8,
    call: Call,
    chain: Option<String>,
    source: String,
    file: String,
    line: usize,
    sha256: String,
    #[serde(default)]
    on: Vec<String>,
    #[serde(default)]
    made_up: bool,
    #[serde(default)]
    swap: Vec<Swap>,
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(default)]
    keep: Vec<String>,
    /// The secret the scrub leaves today.
    known_gap: Option<String>,
    why: Option<String>,
}

#[derive(Deserialize)]
struct Swap {
    from: String,
    to: String,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Call {
    ScrubText,
    ScrubJson,
    ScrubXml,
    Fields,
}

/// What a scrub made of one record.
struct Scrubbed {
    before: Vec<u8>,
    /// `None` when nothing changed.
    after: Option<Vec<u8>>,
    /// What a second scrub made of the output.
    again: Option<Vec<u8>>,
}

/// `{+}` splits a made-up key, so the file holds no text a push scanner reads
/// as one.
fn joined(text: &str) -> String {
    text.replace("{+}", "")
}

/// The first 16 hex digits of a record's SHA-256.
fn digest(record: &[u8]) -> String {
    let hash = Sha256::digest(record);
    let head = hash.iter().take(8).fold(0, |n, &b| (n << 8) | u64::from(b));
    format!("{head:016x}")
}

impl Row {
    /// The record with its made-up parts put in, or why the row no longer
    /// names one.
    fn record(&self) -> Result<Vec<u8>, String> {
        let body = corpus::file_bytes(&self.source, &self.file);
        let lines: Vec<&[u8]> = body
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .collect();
        let found = match self.line {
            0 => &body[..],
            n => lines
                .get(n - 1)
                .copied()
                .ok_or_else(|| "the file ends before it".to_owned())?,
        };
        if digest(found) != self.sha256 {
            return Err(lines
                .iter()
                .position(|l| digest(l) == self.sha256)
                .map_or_else(
                    || format!("the source line changed, sha256 {}", digest(found)),
                    |i| format!("the source line moved to {}", i + 1),
                ));
        }
        let mut record = String::from_utf8_lossy(found).into_owned();
        for swap in &self.swap {
            if record.matches(&swap.from).count() != 1 {
                return Err(format!("{:?} is not in the line once", swap.from));
            }
            record = record.replace(&swap.from, &joined(&swap.to));
        }
        Ok(record.into_bytes())
    }

    fn scrubbed(&self, s: &Scrubber, record: Vec<u8>) -> Scrubbed {
        let (mut scratch, mut report) = (s.scratch(), s.report());
        if self.call == Call::Fields {
            let chain = self.chain.as_deref().expect("a fields row names its chain");
            let mut formats = Formats::stock();
            formats.register(Arc::new(Yaml::new())).unwrap();
            let plan = ParsePlan::from_chain(chain, &formats).unwrap();
            let mut fields = Fields::new();
            plan.parse(&record, &mut fields);
            let before = written(&fields);
            let changed = s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
            let after = changed.then(|| written(&fields));
            let changed = s.scrub_fields_with(&mut fields, &mut scratch, &mut report);
            let again = changed.then(|| written(&fields));
            return Scrubbed {
                before,
                after,
                again,
            };
        }
        let mut run = |bytes: &[u8]| match self.call {
            Call::ScrubJson => s.scrub_json_with(bytes, &mut scratch, &mut report),
            Call::ScrubXml => s.scrub_xml_with(bytes, &mut scratch, &mut report),
            Call::ScrubText | Call::Fields => s.scrub_text_with(bytes, &mut scratch, &mut report),
        };
        let after = run(&record);
        let again = after.as_deref().and_then(run);
        Scrubbed {
            before: record,
            after,
            again,
        }
    }

    /// Each label whose text the record doesn't hold.
    fn misnamed(&self, before: &[u8]) -> Vec<String> {
        let input = views(before);
        self.secrets
            .iter()
            .chain(&self.keep)
            .map(|text| joined(text))
            .filter(|text| !input.iter().any(|view| view.contains(text)))
            .map(|text| format!("{text:?} is not in the record"))
            .collect()
    }

    /// Each label the scrub broke.
    fn broken(&self, got: &Scrubbed) -> Vec<String> {
        let mut wrong = Vec::new();
        if self.secrets.is_empty() {
            if let Some(after) = &got.after {
                let after = String::from_utf8_lossy(after);
                wrong.push(format!("nothing to mask, and it wrote {after}"));
            }
            return wrong;
        }
        let secrets: Vec<String> = self.secrets.iter().map(|s| joined(s)).collect();
        let after = got.after.as_deref().unwrap_or(&got.before);
        let input = views(&got.before);
        let output = views(after);
        for secret in &secrets {
            let lost = input.iter().zip(&output).any(|(input, output)| {
                let clean = secrets
                    .iter()
                    .fold(input.clone(), |view, s| view.replace(s, "\0"));
                leaks(secret, input, &clean, output)
            });
            if lost {
                wrong.push(format!("lost the secret {secret:?}"));
            }
        }
        for keep in self.keep.iter().map(|keep| joined(keep)) {
            if !output.iter().any(|view| view.contains(&keep)) {
                wrong.push(format!("masked {keep:?}"));
            }
        }
        if let Some(again) = got.again.as_deref().filter(|&again| again != after) {
            let again = String::from_utf8_lossy(again);
            wrong.push(format!("a second scrub changed it to {again}"));
        }
        let json = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).ok();
        if self.call == Call::ScrubJson
            && let Some(before) = json(&got.before)
            && !json(after).is_some_and(|after| {
                discriminant(&before) == discriminant(&after) && kept_kind(&before, &after)
            })
        {
            wrong.push("the output is no longer JSON of the same kind".to_owned());
        }
        if !wrong.is_empty() {
            wrong.push(format!("it wrote {}", String::from_utf8_lossy(after)));
        }
        wrong
    }
}

/// Whether each value of `after` is of `before`'s kind or a mask, through
/// each string that holds an object or a list.
fn kept_kind(before: &serde_json::Value, after: &serde_json::Value) -> bool {
    use serde_json::Value;
    let held = |text: &str| {
        let value = serde_json::from_str::<Value>(text).ok();
        value.filter(|v| v.is_object() || v.is_array())
    };
    let mask = |v: &Value| v.as_str().is_some_and(|s| s.ends_with("_REDACTED]"));
    match (before, after) {
        _ if mask(after) => true,
        (Value::String(before), Value::String(after)) => {
            held(before).is_none_or(|b| held(after).is_some_and(|a| kept_kind(&b, &a)))
        }
        (Value::Object(before), Value::Object(after)) => before
            .iter()
            .all(|(k, b)| after.get(k).is_none_or(|a| kept_kind(b, a))),
        (Value::Array(before), Value::Array(after)) => {
            before.len() == after.len() && before.iter().zip(after).all(|(b, a)| kept_kind(b, a))
        }
        _ => discriminant(before) == discriminant(after),
    }
}

/// Each field as a `name=value` line.
fn written(fields: &Fields<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields.iter() {
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(&value.bytes);
        out.push(b'\n');
    }
    out
}

/// `bytes` as written, with one to three levels of backslash escapes read,
/// and with XML's entities read, so a label holds the text a person reads.
fn views(bytes: &[u8]) -> [String; 5] {
    let raw = String::from_utf8_lossy(bytes).into_owned();
    let once = unescaped(&raw);
    let twice = unescaped(&once);
    let thrice = unescaped(&twice);
    let xml = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    [raw, once, twice, thrice, xml]
}

fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let escaped = chars.next_if(|&next| c == '\\' && matches!(next, '"' | '\\'));
        out.push(escaped.unwrap_or(c));
    }
    out
}

/// Whether any 3 characters in a row of `secret` are in `output` and not in
/// `clean`, the input with each secret taken out. A secret with no such run
/// leaks when `output` holds it at all.
fn leaks(secret: &str, input: &str, clean: &str, output: &str) -> bool {
    if !input.contains(secret) {
        return false;
    }
    let output = without_masks(output);
    let chars: Vec<char> = secret.chars().collect();
    let mut own = chars
        .windows(chars.len().min(3))
        .map(|run| run.iter().collect::<String>())
        .filter(|run| !clean.contains(run.as_str()))
        .peekable();
    if own.peek().is_none() {
        return output.contains(secret);
    }
    own.any(|run| output.contains(&run))
}

/// `text` with each `[<RULE>_REDACTED]` taken out.
fn without_masks(text: &str) -> String {
    const END: &str = "_REDACTED]";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(end) = rest.find(END) {
        out.push_str(&rest[..rest[..end].rfind('[').unwrap_or(end)]);
        out.push('\0');
        rest = &rest[end + END.len()..];
    }
    out + rest
}

/// The bundled rules, with the opt-in rules and regions `on` names.
fn scrubber(on: &[String]) -> Scrubber {
    let mut config = RuleConfig::bundled().unwrap();
    let (regions, rules): (Vec<&str>, Vec<&str>) = on
        .iter()
        .map(String::as_str)
        .partition(|name| REGIONS.contains(name));
    for id in rules {
        let rule = RuleSpec::opt_in(id).unwrap_or_else(|| panic!("no opt-in rule {id}"));
        config.rules.push(rule);
    }
    let rules = ScrubRules::builder().regions(regions).build(&config);
    rules.unwrap().policy().build().unwrap()
}

/// What is wrong with one row, empty when its labels hold.
fn check(row: &Row, s: &Scrubber) -> Vec<String> {
    if row.made_up == row.swap.is_empty() {
        return vec!["made_up and swap go together".to_owned()];
    }
    if row.known_gap.is_some() != row.why.is_some() {
        return vec!["known_gap and why go together".to_owned()];
    }
    let got = match row.record() {
        Ok(record) => row.scrubbed(s, record),
        Err(why) => return vec![why],
    };
    let misnamed = row.misnamed(&got.before);
    if !misnamed.is_empty() {
        return misnamed;
    }
    let mut broken = row.broken(&got);
    if let Some(gap) = &row.known_gap {
        let gap = format!("lost the secret {:?}", joined(gap));
        let Some(at) = broken.iter().position(|what| *what == gap) else {
            broken.push("it holds now, so take known_gap and why off".to_owned());
            return broken;
        };
        broken.remove(at);
        // What the scrub wrote is told beside a failure, never as one.
        if broken.iter().all(|what| what.starts_with("it wrote")) {
            broken.clear();
        }
    }
    broken
}

fn labels() -> Vec<Row> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/scrub/labels.toml");
    let labels: Labels = toml::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    labels.row
}

#[test]
fn every_label_holds() {
    let rows = labels();
    let mut scrubbers: BTreeMap<&[String], Scrubber> = BTreeMap::new();
    let mut problems = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let s = scrubbers
            .entry(&row.on)
            .or_insert_with(|| scrubber(&row.on));
        for what in check(row, s) {
            let (source, file, line) = (&row.source, &row.file, row.line);
            problems.push(format!("row {} {source}/{file}:{line}: {what}", i + 1));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn each_promise_has_enough_rows() {
    let rows = labels();
    for promise in 1..=5 {
        let count = rows
            .iter()
            .filter(|r| r.promise == promise && !r.secrets.is_empty())
            .count();
        assert!(
            count >= LEAST_WITH_SECRET,
            "promise {promise} has {count} rows with a secret"
        );
    }
    let clean = rows.iter().filter(|r| r.secrets.is_empty()).count();
    assert!(clean >= LEAST_CLEAN, "{clean} rows have no secret");
}

/// A broken label of each kind fails the check.
#[test]
fn a_broken_label_fails() {
    let s = scrubber(&[]);
    let row = |change: &str| -> Row {
        let base = r#"
            promise = 3
            call = "scrub_text"
            source = "docker-docs"
            file = "mysql/content.md"
            line = 6
            sha256 = "SHA"
            secrets = ["my-secret-pw"]
            keep = ["docker run"]
        "#;
        let body = corpus::file_bytes("docker-docs", "mysql/content.md");
        let line = body.split(|&b| b == b'\n').nth(5).unwrap();
        let text = base.replace("SHA", &digest(line));
        let (from, to) = change.split_once(" => ").unwrap_or(("", ""));
        assert!(text.contains(from), "{from}");
        toml::from_str(&text.replacen(from, to, 1)).unwrap()
    };
    assert_eq!(check(&row(""), &s), Vec::<String>::new());
    for (change, want) in [
        ("line = 6 => line = 7", "the source line moved to 6"),
        ("my-secret-pw => some-", "lost the secret \"some-\""),
        ("docker run => my-secret-pw", "masked \"my-secret-pw\""),
        ("my-secret-pw => absent", "\"absent\" is not in the record"),
        (
            "keep = => known_gap = \"my-secret-pw\"\nwhy = \"a gap\"\nkeep =",
            "it holds now, so take known_gap and why off",
        ),
        ("secrets => #", "nothing to mask, and it wrote"),
        (
            "secrets = [\"my-secret-pw\"] => secrets = [\"some-\", \"mysql\"]\nknown_gap = \"mysql\"\nwhy = \"a gap\"",
            "lost the secret \"some-\"",
        ),
        (
            "secrets = [\"my-secret-pw\"]\n            keep = [\"docker run\"] => secrets = [\"some-\"]\nknown_gap = \"some-\"\nwhy = \"a gap\"\nkeep = [\"my-secret-pw\"]",
            "masked \"my-secret-pw\"",
        ),
    ] {
        let got = check(&row(change), &s);
        assert!(got.iter().any(|g| g.starts_with(want)), "{change}: {got:?}");
    }
}

/// An output a second scrub changes, and one that is JSON no longer, each fail.
#[test]
fn a_broken_output_fails() {
    let row: Row = toml::from_str(
        r#"
            promise = 1
            call = "scrub_json"
            source = "made up"
            file = "none"
            line = 1
            sha256 = "none"
            secrets = ["hunter2"]
        "#,
    )
    .unwrap();
    let before = r#"{"password":"hunter2"}"#;
    let masked = r#"{"password":"[CREDENTIAL_FIELD_REDACTED]"}"#;
    let cut = r#"{"password":"[CREDENTIAL_FIELD_REDACTED]}"#;
    let list = r#"["[CREDENTIAL_FIELD_REDACTED]"]"#;
    for (after, again, want) in [
        (masked, None, None),
        (masked, Some(list), Some("a second scrub changed it")),
        (cut, None, Some("the output is no longer JSON")),
        (list, None, Some("the output is no longer JSON")),
    ] {
        let got = Scrubbed {
            before: before.into(),
            after: Some(after.into()),
            again: again.map(Into::into),
        };
        let broken = row.broken(&got);
        let first = broken.first().map(String::as_str);
        assert_eq!(first.is_some(), want.is_some(), "{after}: {broken:?}");
        assert!(
            want.is_none_or(|w| first.is_some_and(|b| b.starts_with(w))),
            "{broken:?}"
        );
    }
}
