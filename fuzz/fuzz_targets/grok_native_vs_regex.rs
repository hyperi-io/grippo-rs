// Project:   grippo
// File:      fuzz/fuzz_targets/grok_native_vs_regex.rs
// Purpose:   Fuzz a grok parser against the regex its pattern expands to
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The first byte picks a pattern and the rest is the line. The parser's
//! fields must be the captures of the regex the pattern expands to, its
//! lookarounds as written, on fancy-regex. A line either side gives up on
//! for its backtrack limit proves nothing. Run with
//! `cargo +nightly fuzz run grok_native_vs_regex`.

#![no_main]

use std::sync::LazyLock;

use fancy_regex::Regex;
use grippo::grok::{Dialect, Grok, Library, expand};
use grippo::parse::{Fields, ParseError, Parsed, Parser};
use libfuzzer_sys::fuzz_target;

const PATTERNS: &[&str] = &[
    "%{IPV4:ip}:%{POSINT:port}",
    "^%{WORD:verb} %{NOTSPACE:path} HTTP/%{NUMBER:v}$",
    "%{IPORHOST:host} %{DATA:prog}: %{GREEDYDATA:msg}",
    "^%{TIMESTAMP_ISO8601:ts} %{LOGLEVEL:level} %{GREEDYDATA:msg}",
    "%{IP:src}:%{INT:sport} -> %{IP:dst}:%{INT:dport} %{WORD:proto}",
    "%{BACULA_CAPACITY:cap}",
    "%{COMBINEDAPACHELOG}",
    "%{SYSLOGBASE} %{GREEDYDATA:msg}",
    "%{CISCOFW106023}",
    "(?i)user=%{USERNAME:user} from %{IPORHOST:host}",
    "\\[%{:ts:date(%d/%b/%Y:%H:%M:%S %z)}\\] %{WORD:verb}",
    "^%{:ts:date(%b %e %H:%M:%S)} %{GREEDYDATA:msg}",
    // Stock formats, which run their generated code first.
    "^%{COMBINEDAPACHELOG}$",
    "^%{SYSLOGLINE}$",
    "^%{HAPROXYTCP}$",
    "^%{CISCOFW106001}$",
];

struct Case {
    grok: Grok,
    regex: Regex,
    /// Per regex group, the field it writes.
    fields: Vec<Option<String>>,
}

static CASES: LazyLock<Vec<Case>> = LazyLock::new(|| {
    let library = Library::default();
    PATTERNS
        .iter()
        .map(|p| {
            let grok = Grok::builder("fuzz")
                .pattern(*p)
                .build()
                .expect("the pattern builds");
            let expanded = expand(p, &library, Dialect::Rust).expect("the pattern expands");
            let regex = Regex::new(&expanded.regex).expect("the expansion compiles");
            let fields = regex
                .capture_names()
                .map(|name| {
                    let i: usize = name?.strip_prefix('g')?.parse().ok()?;
                    Some(expanded.captures.get(i)?.field.clone())
                })
                .collect();
            Case {
                grok,
                regex,
                fields,
            }
        })
        .collect()
});

/// The regex's fields, `Err` past its backtrack limit.
fn by_regex(
    case: &Case,
    line: &[u8],
) -> Result<Option<Vec<(String, Vec<u8>)>>, fancy_regex::Error> {
    Ok(case.regex.captures(line)?.map(|caps| {
        case.fields
            .iter()
            .enumerate()
            .filter_map(|(i, f)| Some((f.clone()?, line[caps.get(i)?.range()].to_vec())))
            .collect()
    }))
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, line)) = data.split_first() else {
        return;
    };
    let case = &CASES[usize::from(pick) % CASES.len()];
    let mut out = Fields::new();
    let parsed = match case.grok.parse(line, &mut out) {
        Ok(parsed) => parsed,
        Err(ParseError::Limit { .. }) => return,
        Err(e) => panic!("{e}"),
    };
    let native = (parsed != Parsed::NoMatch).then(|| {
        out.as_slice()
            .iter()
            .map(|(n, v)| (n.clone(), v.bytes.to_vec()))
            .collect::<Vec<_>>()
    });
    let Ok(regex) = by_regex(case, line) else {
        return;
    };
    assert_eq!(
        native,
        regex,
        "{} on {:?}",
        PATTERNS[usize::from(pick) % CASES.len()],
        line
    );
});
