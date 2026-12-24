// Project:   grippo
// File:      crates/grippo/src/up_tests/cost.rs
// Purpose:   The cost table holds a row for every field, stock parser and engine
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use crate::cost::of;

/// The engines `benches/costs.rs` measures beside the fields and parsers.
#[cfg(target_arch = "x86_64")]
const ENGINES: [&str; 8] = [
    "memchr",
    "memmem",
    "aho_corasick",
    "lazy_dfa_find",
    "onepass_captures",
    "pikevm_captures",
    "meta_captures",
    "grok_native",
];

#[cfg(target_arch = "x86_64")]
#[test]
#[cfg_attr(
    not(feature = "field"),
    allow(unused_mut, reason = "the names it adds come with the field feature")
)]
fn every_primitive_has_a_measured_cost() {
    let mut names: Vec<String> = ENGINES.iter().map(|e| (*e).to_owned()).collect();
    #[cfg(feature = "field")]
    names.extend(
        crate::field::FIELDS
            .iter()
            .map(|f| format!("field.{}", f.name)),
    );
    #[cfg(feature = "parse")]
    names.extend(
        crate::parse::Resolve::candidates(&crate::format::Formats::stock())
            .iter()
            .filter(|p| !p.decodes())
            .map(|p| format!("parser.{}", p.name())),
    );
    for name in &names {
        let cost = of(name).unwrap_or_else(|| {
            panic!("no cost row for {name}: run benches/costs.rs with GRIPPO_COSTS_OUT")
        });
        for line in [cost.hit, cost.miss] {
            assert!(line.fixed_ns >= 0.0 && line.ns_per_byte >= 0.0, "{name}");
        }
    }
}

#[cfg(all(feature = "strmatch", target_arch = "x86_64"))]
#[test]
fn stock_parsers_and_matchers_report_their_measured_cost() {
    #[cfg(feature = "parse")]
    // A decoder's work follows what it decodes to, which a line cost can't
    // price, so it has no row and its signature always runs first.
    for p in crate::parse::Resolve::candidates(&crate::format::Formats::stock())
        .iter()
        .filter(|p| !p.decodes())
    {
        assert!(p.cost().is_some(), "{} has no cost", p.name());
    }
    // The row is the engine the plan runs: a one-byte search, a compare at
    // a fixed place, a substring search, a literal set or the lazy DFA.
    for (pattern, row) in [
        ("x", Some("memchr")),
        ("[x,]", Some("memchr")),
        ("^/", Some("literal")),
        ("^/api", Some("literal")),
        (r"\.log$", Some("literal")),
        ("^foo$", Some("literal")),
        ("^[0-7]", Some("literal")),
        ("needle", Some("memmem")),
        ("foo|bar", Some("aho_corasick")),
        (r"a\d+|b\d", Some("lazy_dfa_find")),
        (r"a\d+b", Some("lazy_dfa_find")),
        ("^a[0-9]+b", None),
        (r"\S+$", None),
    ] {
        let m = crate::strmatch::StrMatcher::new(pattern).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.cost(), row.and_then(of), "{pattern:?}");
    }
}
