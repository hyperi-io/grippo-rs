// Project:   grippo
// File:      crates/grippo/src/sub/plan/plan/tests.rs
// Purpose:   Tests for the chain grammar, the config and the parse contract
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The driver's own tests run on the stock parsers, in
//! `src/sub/formats/format/chain_tests.rs`.

use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::sub::core::tier::Tier;
use crate::sub::parser::parse::{
    FieldSink, Fields, ParseError, Parsed, Parser, Parsers, PrefixStack, ResolveError,
    valid_parser_name,
};
use crate::sub::signature::signature::{Signature, Specificity};

fn hops(text: &str) -> serde_json::Value {
    let chain: Chain = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
    serde_json::to_value(chain).unwrap()
}

#[test]
fn a_format_is_held_for_the_first_names_only() {
    let mut held = Vec::new();
    let mut family = |name: &str| *driver::hold_family(&mut held, 3, name);
    assert_eq!(family("a:one"), "a");
    assert_eq!(family("b"), "b");
    assert_eq!(family("a:two"), "a", "a held format serves every instance");
    assert_eq!(family("c:one"), "c");
    assert_eq!(family("d"), "other", "a name past the cap");
    assert_eq!(family("a"), "a", "a held format still reads past the cap");
}

#[test]
fn a_plan_label_is_kept_for_the_first_names_only() {
    let mut seen = std::collections::BTreeSet::new();
    let mut label = |name: &str| driver::admit(&mut seen, 3, name);
    assert_eq!(label("a"), "a");
    assert_eq!(label("b"), "b");
    assert_eq!(label("a"), "a", "a name seen keeps its label");
    assert_eq!(label("c"), "c");
    assert_eq!(label("d"), "other", "a fourth distinct name");
    assert_eq!(label("a"), "a", "a kept name still counts as itself");
    assert_eq!(label("e"), "other");
}

#[test]
fn a_chain_string_reads_into_the_list_it_is_short_for() {
    let cases = [
        ("syslog", json!([{"format": "syslog"}])),
        (
            "syslog > cef",
            json!([{"format": "syslog"}, {"format": "cef"}]),
        ),
        (
            "syslog->cef",
            json!([{"format": "syslog"}, {"format": "cef"}]),
        ),
        ("  auto  ", json!([{"format": "auto"}])),
        ("auto*", json!([{"format": "auto*"}])),
        (
            "syslog > auto*",
            json!([{"format": "syslog"}, {"format": "auto*"}]),
        ),
        (
            "syslog > ( cef , leef,ndjson )",
            json!([{"format": "syslog"}, {"format": ["cef", "leef", "ndjson"]}]),
        ),
        (
            r#"syslog > cef > field("msg"):xml"#,
            json!([{"format": "syslog"}, {"format": "cef"}, {"format": "xml", "field": "msg"}]),
        ),
        (
            r#"cef > field ( "a \"b\" > c:d" ) : (xml, kv)"#,
            json!([{"format": "cef"}, {"format": ["xml", "kv"], "field": "a \"b\" > c:d"}]),
        ),
        (
            "cef > each:auto*",
            json!([{"format": "cef"}, {"format": "auto*", "each": true}]),
        ),
        (
            r#"cef > field("*.payload"):xml"#,
            json!([{"format": "cef"}, {"format": "xml", "field": "*.payload"}]),
        ),
        (
            r#"cef > field("a", "b.*" ,"c?"):(xml, kv)"#,
            json!([{"format": "cef"}, {"format": ["xml", "kv"], "fields": ["a", "b.*", "c?"]}]),
        ),
        (
            "grok:firewall->cef",
            json!([{"format": "grok:firewall"}, {"format": "cef"}]),
        ),
        (
            "grok:firewall- > grok:asa-6.x",
            json!([{"format": "grok:firewall-"}, {"format": "grok:asa-6.x"}]),
        ),
        ("grok:auto", json!([{"format": "grok:auto"}])),
    ];
    for (text, want) in cases {
        assert_eq!(hops(text), want, "{text}");
    }
}

#[test]
fn a_chain_gives_its_hops_by_value_by_reference_or_to_edit() {
    let mut chain: Chain = "syslog > cef".parse().unwrap();
    let syslog = chain[0].clone();
    for hop in &mut chain {
        *hop = syslog.clone();
    }
    let want = vec![syslog.clone(), syslog];
    assert_eq!(chain, Chain::from(want.clone()));
    assert_eq!(chain.into_iter().collect::<Vec<_>>(), want);
}

#[test]
fn a_string_that_is_no_chain_says_where() {
    let cases = [
        ("", 0, "expected a parser name"),
        ("syslog >", 8, "expected a parser name"),
        ("syslog cef", 7, "expected `>`"),
        ("Syslog", 0, "expected a parser name"),
        ("syslog > ()", 10, "expected a parser name"),
        ("syslog > (cef leef)", 14, "expected `,` or `)`"),
        ("syslog > (cef, auto)", 15, "auto can't sit in a list"),
        ("auto:x", 4, "auto takes no instance name"),
        ("grok:", 5, "expected an instance name"),
        ("grok :fw", 5, "expected `>`"),
        ("syslog > each", 13, "expected `:` after the selector"),
        ("syslog > each:", 14, "expected a parser name"),
        ("syslog > field:cef", 14, "expected `(` after field"),
        (
            "syslog > field(msg):cef",
            15,
            "expected a quoted field name",
        ),
        (r#"syslog > field("msg):cef"#, 24, "no closing quote"),
        (r#"syslog > field("ab\"#, 19, "no closing quote"),
        (r#"syslog > field("\q"):cef"#, 15, "isn't a JSON string"),
        (
            r#"syslog > field("msg") cef"#,
            22,
            "expected `:` after the selector",
        ),
        (
            r#"syslog > field("a", ):cef"#,
            20,
            "expected a quoted field name",
        ),
        (r#"syslog > field("a" "b"):cef"#, 19, "expected `,` or `)`"),
        ("syslog > raw", 9, "a reserved word"),
        ("syslog - > cef", 7, "expected `>`"),
    ];
    for (text, offset, reason) in cases {
        let err = text.parse::<Chain>().unwrap_err();
        assert_eq!(err.offset, offset, "{text}: {err}");
        assert!(err.reason.contains(reason), "{text}: {err}");
    }
}

#[test]
fn config_reads_a_string_a_list_and_a_mix_of_both() {
    let text: ParseConfig = serde_json::from_value(json!({"chain": "syslog > auto"})).unwrap();
    assert_eq!(text, ParseConfig::from_chain("syslog > auto").unwrap());
    assert_eq!(
        (text.fallback.clone(), text.max_depth, text.max_invocations),
        (FallbackConfig::Raw, 4, 256)
    );

    let list: ParseConfig = serde_json::from_value(json!({
        "chain": [
            "syslog",
            {"format": ["cef", "leef"], "prefix": "event."},
            r#"field("msg"):grok:fw"#,
            {"format": "auto*", "each": true, "fallback": "reject"},
        ],
        "fallback": "kv",
        "settings": {"grok:fw": {"patterns": ["x"]}},
    }))
    .unwrap();
    let hops = &list.chain;
    assert_eq!(
        hops[0],
        HopConfig::new(FormatChoice::Named(vec!["syslog".into()]))
    );
    assert_eq!(hops[1].prefix.as_deref(), Some("event."));
    assert_eq!(hops[2].field.as_deref(), Some("msg"));
    assert_eq!(hops[2].format, FormatChoice::Named(vec!["grok:fw".into()]));
    assert_eq!(
        (
            hops[3].format.clone(),
            hops[3].each,
            hops[3].fallback.clone()
        ),
        (FormatChoice::AutoStar, true, Some(FallbackConfig::Reject))
    );
    assert_eq!(list.fallback, FallbackConfig::Format("kv".into()));

    let back = serde_json::to_value(&list).unwrap();
    assert_eq!(
        back["chain"],
        json!([
            {"format": "syslog"},
            {"format": ["cef", "leef"], "prefix": "event."},
            {"format": "grok:fw", "field": "msg"},
            {"format": "auto*", "each": true, "fallback": "reject"},
        ])
    );
    assert_eq!(serde_json::from_value::<ParseConfig>(back).unwrap(), list);
}

#[test]
fn a_config_that_names_nothing_or_uses_a_key_that_is_gone_does_not_load() {
    let err = |config: serde_json::Value| {
        serde_json::from_value::<ParseConfig>(config)
            .unwrap_err()
            .to_string()
    };
    assert!(err(json!({})).contains("missing field `chain`"));
    for gone in ["format", "layers", "fields", "identify"] {
        let message = err(json!({"chain": "syslog", gone: "auto"}));
        assert!(
            message.contains(gone) && message.contains("`chain`"),
            "{message}"
        );
    }
    assert!(
        err(json!({"chain": [{"format": "cef", "grok": {}}]})).contains("unknown field `grok`")
    );
    assert!(err(json!({"chain": [{"field": "msg"}]})).contains("missing field `format`"));
    assert!(err(json!({"chain": "syslog >"})).contains("expected a parser name at byte 8"));
    assert!(err(json!({"chain": ["syslog > cef"]})).contains("expected `>` or the end"));
    assert!(err(json!({"chain": 4})).contains("a chain such as"));
    assert!(err(json!({"chain": "syslog", "framing": {"kind": "nope"}})).contains("nope"));
}

#[test]
fn prefix_stack_builds_full_names_in_one_buffer() {
    let mut p = PrefixStack::new();
    p.push("syslog.");
    p.push("cef.");
    assert_eq!(p.with_full("host", str::to_owned), "syslog.cef.host");
    p.pop();
    assert_eq!(p.current(), "syslog.");
    // A quoted key takes the place of the `.` before it, and gives it back.
    assert_eq!(p.with_full(r#"["a.b"]"#, str::to_owned), r#"syslog["a.b"]"#);
    p.push(r#"["k.v"]"#);
    p.push(".");
    assert_eq!(p.with_full("x", str::to_owned), r#"syslog["k.v"].x"#);
    assert_eq!(
        p.with_full(r#"["y"]"#, str::to_owned),
        r#"syslog["k.v"]["y"]"#
    );
    p.pop();
    p.pop();
    assert_eq!(p.current(), "syslog.");
    // Text that opens no quoted key keeps its `.`.
    assert_eq!(p.with_full(r#"["x"#, str::to_owned), r#"syslog.["x"#);
    assert_eq!(p.with_full("[0]", str::to_owned), "syslog.[0]");
    p.pop();
    p.pop();
    assert_eq!(p.current(), "");
    assert_eq!(p.with_full(r#"["a.b"]"#, str::to_owned), r#"["a.b"]"#);
}

/// A parser with a name no registry takes. No stock parser has one.
struct Named(&'static str, Signature);

impl Parser for Named {
    fn name(&self) -> &str {
        self.0
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.1
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        Ok(Parsed::NoMatch)
    }
}

/// A parser that never matches, with a price the test sets.
struct Priced(String, Signature, Option<crate::sub::core::cost::Cost>);

impl Parser for Priced {
    fn name(&self) -> &str {
        &self.0
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.1
    }
    fn cost(&self) -> Option<crate::sub::core::cost::Cost> {
        self.2
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        Ok(Parsed::NoMatch)
    }
}

/// Whether a gate runs follows the cost table, so the byte budget must run out
/// at the same place with each gate on and off: a skipped parser is charged the
/// bytes its miss would be.
#[test]
fn the_byte_budget_runs_out_the_same_with_a_gate_on_or_off() {
    use crate::sub::core::cost::{Cost, Linear};
    let free = Linear::new(0.0, 0.0);
    // Unpriced, the gate runs. Priced under its signature's miss, it is left off
    // wherever the table has the signature's price.
    let prices = [None, Some(Cost::new(free, free))];
    // Parsers over a record of so many bytes, and how the record ends: a chain
    // inside the budget, and one past its 64 KiB floor.
    let cases = [
        (20, 1024, ParseStatus::Fallback),
        (200, 1024, ParseStatus::Truncated),
    ];
    for (count, len, want) in cases {
        let record = vec![b'x'; len];
        let names: Vec<String> = (0..count).map(|i| format!("p{i}")).collect();
        for price in prices {
            let mut parsers = Parsers::new();
            for name in &names {
                let signature = Signature::builder().anchored(["zz"]).build().unwrap();
                let parser = Priced(name.clone(), signature, price);
                parsers.register(Arc::new(parser)).unwrap();
            }
            let plan = ParsePlan::from_chain(&format!("({})", names.join(", ")), &parsers).unwrap();
            let mut out = Fields::new();
            let outcome = plan.parse(&record, &mut out);
            assert_eq!(
                (outcome.status(), outcome.layers()),
                (want, 0),
                "{count} parsers over {len} bytes, priced {price:?}"
            );
        }
    }
}

#[test]
fn parser_names_are_format_or_format_and_instance() {
    for good in [
        "syslog",
        "cef",
        "grok:firewall",
        "grok:asa-6",
        "x9_y:a-b",
        "grok:auto",
        "automatic",
    ] {
        assert!(valid_parser_name(good), "{good}");
    }
    for bad in [
        "",
        "Syslog",
        "9x",
        "grok:",
        ":x",
        "grok:Fw",
        "a:b:c",
        "has space",
        "auto",
        "auto:x",
        "each",
        "field",
        "raw",
        "reject:x",
        "grok:fw.prod",
        "x:.",
    ] {
        assert!(!valid_parser_name(bad), "{bad}");
    }
    for name in ["Bad Name", "auto"] {
        let err = Parsers::new()
            .register(Arc::new(Named(name, Signature::builder().build().unwrap())))
            .unwrap_err();
        assert!(matches!(err, ResolveError::BadName(_)), "{name}");
    }
    let err = Parsers::new()
        .register(Arc::new(Named(
            "grok:fw.prod",
            Signature::builder().build().unwrap(),
        )))
        .unwrap_err();
    assert!(
        matches!(&err, ResolveError::DottedInstance(n) if n == "grok:fw.prod"),
        "{err:?}"
    );
    assert!(err.to_string().contains("grok:fw.prod"), "{err}");
    assert_eq!(Specificity::default(), Specificity::Specific);
}

/// A name no registry holds is unknown to the plain registry.
#[test]
fn a_name_no_registry_holds_is_unknown() {
    let err = ParsePlan::from_chain("yaml", &Parsers::new()).unwrap_err();
    let named = |e: &PlanError| match e {
        PlanError::Resolve(r) => r.to_string(),
        other => panic!("{other:?}"),
    };
    assert_eq!(named(&err), r#"no parser named "yaml""#);
    assert!(matches!(
        ResolveError::unknown("nope"),
        ResolveError::Unknown(_)
    ));
}

/// A parser whose signature fires on every `a`, so a scan of a long record
/// reports a hit for each, and whose parse panics when asked.
struct EveryA(Signature, bool);

impl EveryA {
    fn new(panics: bool) -> Self {
        let signature = Signature::builder()
            .any_of(["a"])
            .every_hit(true)
            .build()
            .unwrap();
        Self(signature, panics)
    }
}

impl Parser for EveryA {
    fn name(&self) -> &'static str {
        "everya"
    }
    fn tier(&self) -> Tier {
        Tier::Byte
    }
    fn signature(&self) -> &Signature {
        &self.0
    }
    fn parse<'a>(&self, _: &'a [u8], _: &mut dyn FieldSink<'a>) -> Result<Parsed, ParseError> {
        assert!(!self.1, "a parser that panics");
        Ok(Parsed::NoMatch)
    }
}

/// The pooled scan buffers keep a bounded amount: a long record that reports
/// a hit at every byte grows them with the input, and they go back trimmed,
/// on a panic as on a return.
#[test]
fn a_long_record_leaves_the_pooled_scan_buffers_trimmed() {
    for panics in [false, true] {
        let mut parsers = Parsers::new();
        parsers.register(Arc::new(EveryA::new(panics))).unwrap();
        let plan = ParsePlan::from_chain("auto", &parsers).unwrap();
        let mut out = Fields::new();
        let long = vec![b'a'; 200_000];
        let big = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            plan.parse(&long, &mut out);
        }));
        assert_eq!(big.is_err(), panics);
        for _ in 0..10 {
            out.clear();
            let small = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                plan.parse(b"a small record", &mut out);
            }));
            assert_eq!(small.is_err(), panics);
        }
        assert!(
            plan.retained() <= 2 * super::driver::RETAINED_ENTRIES,
            "panics {panics}: {} entries kept",
            plan.retained()
        );
    }
}
