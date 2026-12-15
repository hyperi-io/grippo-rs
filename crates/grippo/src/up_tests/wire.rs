// Project:   grippo
// File:      crates/grippo/src/up_tests/wire.rs
// Purpose:   The strings consumers publish as metric labels and fields stay as they are
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Consumers write these strings into metric labels, report rows and stored
//! records, so a rename breaks their dashboards and joins. A moved type keeps
//! its strings, and this file fails on any change.

use crate::Tier;
use crate::scrub::{
    FindKind, HashKey, Layer, Redaction, RuleConfig, RuleList, ScrubRules, SkipReason, SkipTarget,
    known_rules,
};

#[test]
fn error_class_words_stay() {
    let words: Vec<&str> = crate::ErrorClass::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        words,
        [
            "malformed",
            "missing",
            "limit",
            "type",
            "range",
            "refused",
            "state",
            "external"
        ]
    );
}

#[test]
fn tier_names_stay() {
    let names: Vec<String> = Tier::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(
        names,
        [
            "Fixed",
            "Byte",
            "Literal",
            "LiteralSet",
            "Field",
            "Regex",
            "Backtracking"
        ]
    );
}

#[test]
fn scrub_report_labels_stay() {
    assert_eq!(
        FindKind::ALL
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>(),
        [
            "redacted",
            "observed",
            "allowlisted_value",
            "low_entropy",
            "excepted_field",
            "malformed",
            "log_fp",
        ]
    );
    assert_eq!(
        [Layer::Secret, Layer::Field, Layer::Pii, Layer::Text].map(Layer::as_str),
        ["secret", "field", "pii", "text"]
    );
    assert_eq!(
        [
            RuleList::Only,
            RuleList::Without,
            RuleList::Allow,
            RuleList::Observe
        ]
        .map(RuleList::as_str),
        [
            "only_rules",
            "without_rules",
            "allow_rules",
            "observe_rules"
        ]
    );
}

#[test]
fn skip_reasons_stay() {
    let reasons = [
        (SkipReason::PathGated, "it matches on a file path"),
        (SkipReason::NoRegex, "it has no regex"),
        (
            SkipReason::BadRegex("x".to_owned()),
            "a regex doesn't compile: x",
        ),
        (
            SkipReason::TooLarge("x".to_owned()),
            "a regex is too large to compile: x",
        ),
        (
            SkipReason::BadCommand("x".to_owned()),
            "the command rule is malformed: x",
        ),
        (SkipReason::BadFieldPath, "the field path is malformed"),
    ];
    for (reason, text) in reasons {
        assert_eq!(reason.to_string(), text);
    }
    assert_eq!(SkipTarget::Rule("r".to_owned()).as_str(), "rule");
    assert_eq!(SkipTarget::FieldPath("p".to_owned()).as_str(), "field_path");
}

/// Every rule id a stock build accepts, with its layer, as
/// `tests/fixtures/wire/rule_ids.txt` lists them. `phone` is left out, since
/// it is there only with `scrub-phone`.
#[test]
fn rule_ids_stay() {
    let config = RuleConfig::bundled().unwrap();
    let got: Vec<String> = known_rules(&config)
        .filter(|r| r.id != "phone")
        .map(|r| format!("{} {}", r.id, r.layer.as_str()))
        .collect();
    let want: Vec<String> = include_str!("../../../../tests/fixtures/wire/rule_ids.txt")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(got, want);
}

#[test]
fn a_hash_token_is_the_rule_stem_and_32_hex() {
    let config = RuleConfig::from_toml(
        r#"
        [[rules]]
        id = "password"
        regex = '''hunter2'''
        "#,
    )
    .unwrap();
    let scrubber = ScrubRules::new(&config)
        .unwrap()
        .policy()
        .redaction(Redaction::Hash(
            HashKey::new(b"wire-hash-key-16".to_vec()).unwrap(),
        ))
        .build()
        .unwrap();
    let (mut scratch, mut report) = (scrubber.scratch(), scrubber.report());
    let out = scrubber
        .scrub_text_with(b"hunter2", &mut scratch, &mut report)
        .unwrap();
    let token = std::str::from_utf8(&out).unwrap();
    let hex = token
        .strip_prefix("[PASSWORD_")
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or_else(|| panic!("{token}"));
    assert_eq!(hex.len(), 32, "{token}");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{token}"
    );
}
