// Project:   grippo
// File:      crates/grippo/tests/semver.rs
// Purpose:   The SEMVER field and the CEL functions for versions, held to the semver crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `SEMVER` is held to its regex and to the semver crate, over the versions of
//! two published test suites and real log lines. The CEL functions are held to
//! what Kubernetes' own tests expect.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok patterns, not format strings"
)]

use std::cmp::Ordering;

use grippo::expr::{EvalError, Fallback, FunctionError, Options, Outcome, Program, ValueProgram};
use grippo::field::{Field, SEMVER, Scan, field};
use grippo::grok::{Grok, Library};
use grippo::parse::Fields;
use grippo::{Value, check};
use grippo_testkit::corpus;
use grippo_testkit::instructions::user_instructions;
use proptest::prelude::*;
use semver::Version;

/// Each text the two published suites test, with and without its `v`, once.
fn published() -> Vec<String> {
    let mut texts = Vec::new();
    corpus::for_each_record("versions", |r| {
        let line = String::from_utf8_lossy(r.bytes);
        for quoted in line.split('"').skip(1).step_by(2) {
            // The one escape the suites write.
            let text = quoted.replace("\\0", "\0");
            texts.push(text.trim_start_matches('v').to_owned());
            texts.push(text);
        }
    });
    texts.sort_unstable();
    texts.dedup();
    texts
}

/// Whether the crate reads `text` and each of its numbers is one the field
/// takes: a number past 19 digits is the one text only the crate takes.
fn read_by_both(text: &str) -> bool {
    let long = text.split(['.', '-', '+']).take(3).any(|n| n.len() > 19);
    Version::parse(text).is_ok() && !long
}

/// The committed log lines that hold three numbers with dots between them.
fn logged() -> Vec<String> {
    let three = regex::Regex::new(r"[0-9]\.[0-9]+\.[0-9]").unwrap();
    let mut lines = Vec::new();
    let tags = ["text", "syslog", "json", "kv", "access", "yaml", "ua"];
    corpus::for_each_record_of(&tags, |r| {
        let line = String::from_utf8_lossy(r.bytes);
        if line.len() < 2_000 && three.is_match(&line) {
            lines.push(line.into_owned());
        }
    });
    lines
}

/// The first text of `line` that the field takes.
fn found(line: &str) -> Option<&str> {
    let mut starts = line.char_indices().map(|(at, _)| at);
    starts.find_map(|at| match (SEMVER.scan)(line.as_bytes(), at) {
        Scan::Match(end) => line.get(at..end),
        _ => None,
    })
}

/// Whether the field takes `text` whole.
fn takes(text: &str) -> bool {
    (SEMVER.scan)(text.as_bytes(), 0) == Scan::Match(text.len())
}

#[test]
fn a_published_version_is_taken_where_the_crate_reads_it() {
    let texts = published();
    let mut read = 0;
    for text in &texts {
        let want = read_by_both(text);
        assert_eq!(takes(text), want, "{text:?}");
        read += usize::from(want);
    }
    assert!(read > 30, "{read} versions of {} texts", texts.len());
    // One text only each suite holds, so neither goes unread.
    for held in ["8\0", "v1-alpha.beta.gamma"] {
        assert!(texts.iter().any(|t| t == held), "{held:?} isn't read");
    }
}

#[test]
fn the_scan_gives_its_regex_s_end() {
    let (mut lines, logged) = (published(), logged());
    let step = logged.len().div_ceil(400);
    lines.extend(logged.into_iter().step_by(step));
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    check::field(&SEMVER, &lines).require();
}

#[test]
fn a_version_in_a_real_log_line_is_one_the_crate_reads() {
    let lines = logged();
    let mut held = 0;
    for line in &lines {
        if let Some(version) = found(line) {
            assert!(Version::parse(version).is_ok(), "{version:?} in {line:?}");
            held += 1;
        }
    }
    println!("{held} of {} lines hold a version", lines.len());
    assert!(held > 100, "{held} of {} lines", lines.len());
    assert!(held < lines.len(), "an address was read as a version");
}

#[test]
fn what_stands_beside_a_version() {
    for (text, want) in [
        ("1.2.3-rc.1+build", "1.2.3-rc.1+build"),
        ("v1.2.3", "1.2.3"),
        ("curl/7.68.0 up", "7.68.0"),
        ("Upgrade to 1.2.3-rc.1.", "1.2.3-rc.1"),
        ("app-1.2.3-rc.1", "1.2.3-rc.1"),
        ("app_1.2.3_amd64.deb", "1.2.3"),
        ("\"lodash\": \"~4.17.21\"", "4.17.21"),
        ("+1.2.3", "1.2.3"),
        ("1.2.3-alpha..beta", "1.2.3-alpha"),
        ("libssl.so.1.1.1", "1.1.1"),
        ("log4j2-1.2.3", "1.2.3"),
        ("10.0.0.1-4.5.6", "4.5.6"),
        (
            "1.2.3-a.b.c.d.e.f.g.h+1.2.3.4.5.6.7.8",
            "1.2.3-a.b.c.d.e.f.g.h+1.2.3.4.5.6.7.8",
        ),
        ("1.2.3..2.0.0", "1.2.3"),
        ("1.2.3-rc.+b", "1.2.3-rc"),
        ("(1.2.3)", "1.2.3"),
        ("1.2.3\u{e9}", "1.2.3"),
        ("9999999999999999999.0.0", "9999999999999999999.0.0"),
        ("1.2.3.4", ""),
        ("10.0.0.1", ""),
        ("10.0.0.1-10.0.0.9", ""),
        ("1.2.3.RELEASE", ""),
        ("app-1.2.3.tar.gz", ""),
        ("ubuntu~1.2.3", ""),
        ("build+1.2.3", ""),
        ("1.2.3_4", ""),
        ("1.2.3-01+4.5.6", ""),
        ("1.6.8-0ubuntu1~22.10.1", ""),
        ("1.2.3~4.5.6", ""),
        ("1.2.3_4.5.6", ""),
        ("1.2.3-a.b.c.d.e.f.g.h.i", ""),
        ("1.2.3+1.2.3.4.5.6.7.8.9", ""),
        ("1.8.0_292", ""),
        ("1.2.3~rc1", ""),
        ("3.15.0rc1", ""),
        ("1.2.3-", ""),
        ("1.2.3+a+b", ""),
        ("1.2.3-01", ""),
        ("1.2.3-rc.01", ""),
        ("1.2.3-1.alpha.09", ""),
        ("01.2.3", ""),
        ("1.2", ""),
        ("8.15", ""),
        ("1.0rc1", ""),
        ("10000000000000000000.0.0", ""),
        ("", ""),
    ] {
        assert_eq!(found(text).unwrap_or_default(), want, "{text:?}");
    }
}

fn grok(pattern: &str) -> Grok {
    let start = Grok::builder("grok:version").pattern(pattern);
    start.build().unwrap()
}

#[test]
fn a_grok_pattern_takes_a_version_and_leaves_its_v() {
    let read = |pattern: &str, line: &str| {
        let grok = grok(pattern);
        assert_eq!(grok.custom_parts(), [], "{pattern:?}");
        assert_eq!(grok.blocked(), [None], "{pattern:?}");
        let mut out = Fields::new();
        grok.parse_indexed(line.as_bytes(), &mut out).unwrap()?;
        let value = out.iter().find(|(name, _)| *name == "version")?.1;
        Some(String::from_utf8_lossy(&value.bytes).into_owned())
    };
    let whole = "^v?%{SEMVER:version}$";
    assert_eq!(read(whole, "v1.2.3").as_deref(), Some("1.2.3"));
    assert_eq!(read(whole, "1.2.3-rc.1").as_deref(), Some("1.2.3-rc.1"));
    assert_eq!(read(whole, "10.0.0.1"), None);
    assert_eq!(read("^%{SEMVER:version}$", "v1.2.3"), None);
    let agent = "^%{WORD:app}/%{SEMVER:version} %{GREEDYDATA:rest}$";
    assert_eq!(read(agent, "agent/8.15.0 up").as_deref(), Some("8.15.0"));
    assert_eq!(read(agent, "agent/10.0.0.1 up"), None);
    let line = "10.0.0.1 runs go1.23.4, was 1.22";
    let anywhere = read("%{SEMVER:version}", line);
    assert_eq!(anywhere.as_deref(), Some("1.23.4"));
}

#[test]
fn a_definition_of_your_own_takes_the_field_s_place() {
    static WORD: Field = Field::new("SEMVER", "[a-z]+", |line, at| {
        let rest = line.get(at..).unwrap_or_default();
        let run = rest.iter().take_while(|b| b.is_ascii_lowercase()).count();
        if run > 0 {
            Scan::Match(at + run)
        } else {
            Scan::NoMatch
        }
    });

    assert_eq!(field("SEMVER").map(|f| f.name), Some("SEMVER"));
    assert_eq!(Library::empty().get("SEMVER"), None);
    let mut own = Library::default();
    own.replace_field(&WORD).unwrap();
    let start = Grok::builder("grok:own").library(own);
    let grok = start.pattern("^%{SEMVER:word}$").build().unwrap();
    let won = |line: &[u8]| grok.parse_indexed(line, &mut Fields::new()).unwrap();
    assert_eq!((won(b"abc"), won(b"1.2.3")), (Some(0), None));
    let [part] = grok.custom_parts() else {
        panic!("{:?}", grok.custom_parts());
    };
    assert_eq!((part.name.as_str(), part.replaced), ("SEMVER", true));
}

/// A search tries the field at every byte, so a try that read to the end of a
/// long token would cost four times as much on twice the text.
#[test]
fn a_search_costs_twice_as_much_on_twice_the_text() {
    let grok = grok("%{SEMVER:version}");
    let whole = |line: &str| {
        assert_eq!(found(line), Some("8.15.0"), "{line:?}");
    };
    let parsed = |line: &str| {
        let won = grok.parse_indexed(line.as_bytes(), &mut Fields::new());
        assert_eq!(won.unwrap(), Some(0), "{line:?}");
    };
    let searches: [(&str, &dyn Fn(&str)); 2] = [("scan", &whole), ("grok", &parsed)];
    for seed in [
        "1",
        "1.",
        "1.1.",
        "1.1.1.",
        "1.1.1-",
        "1.1.1-01.",
        "1.1.1a",
        "1.1.1-a.",
        "1.1.1-a.1~",
        "1.1.1-1.1.1+",
        "1.1.1-01.a-",
        "1.1.1-a+",
        "1.1.1-a_",
    ] {
        let line = |bytes: usize| format!("{}1.1.1~ then 8.15.0", seed.repeat(bytes / seed.len()));
        let (short, long) = (line(8_000), line(16_000));
        for (name, search) in searches {
            search(&short);
            let count = |line: &str| user_instructions(|| search(line));
            match (count(&short), count(&long)) {
                (Ok(once), Ok(twice)) => {
                    assert!(twice < 3 * once, "{name} on {seed:?}: {once}, then {twice}");
                }
                (Err(why), _) | (_, Err(why)) => {
                    let required = std::env::var_os("GRIPPO_REQUIRE_PMU").is_some();
                    assert!(!required, "{name} on {seed:?}: {why}");
                    eprintln!("{name} on {seed:?}: not counted, {why}");
                }
            }
        }
    }
}

/// A folded pattern and a strict one take a version on native steps.
#[test]
fn a_folded_pattern_and_a_strict_one_take_a_version() {
    let start = || Grok::builder("grok:version");
    let strict = start().strict(true);
    let folded = start().pattern("(?i)^v%{SEMVER:version}$");
    for (builder, line) in [
        (strict.pattern("^v?%{SEMVER:version}$"), "v1.2.3-RC.1"),
        (
            start().strict(true).pattern("%{SEMVER:version}"),
            "to 1.2.3-RC.1 up",
        ),
        (folded, "V1.2.3-RC.1"),
    ] {
        let grok = builder.build().unwrap();
        let plan = grok.explain();
        assert!(plan.contains("native steps"), "{line:?}: {plan}");
        let mut out = Fields::new();
        let won = grok.parse_indexed(line.as_bytes(), &mut out);
        assert_eq!(won.unwrap(), Some(0), "{line:?}");
        let value = out.iter().next().map(|(_, value)| value.bytes.to_vec());
        assert_eq!(value.as_deref(), Some(&b"1.2.3-RC.1"[..]), "{line:?}");
    }
}

fn options() -> Options {
    Options::default().with_fallback(Fallback::Cel)
}

#[test]
fn a_function_that_takes_a_version_cant_be_replaced() {
    let mut options = options();
    let mut replace = |name: &str| options.replace_function(name, |_| Ok(Value::Int(42)));
    for name in ["major", "minor", "patch", "compareTo", "isLessThan"] {
        assert_eq!(replace(name), Err(FunctionError::Argument(name.to_owned())));
    }
    replace("semver").unwrap();
    let program = ValueProgram::compile_with("semver(1)", &options).unwrap();
    assert_eq!(program.eval(b"{}"), Ok(Value::Int(42)));
}

/// Kubernetes' own cases, then null, missing and wrongly typed arguments.
#[test]
fn cel_reads_and_compares_as_kubernetes_does() {
    let record = br#"{"none":null,"major":4,"agent":{"version":"8.15.0"}}"#;
    let is = |b| Ok(Value::Bool(b));
    let int = |n| Ok(Value::Int(n));
    for (text, want) in [
        (r#"semver("v1.0")"#, Err(EvalError::Function)),
        (r#"semver("200K")"#, Err(EvalError::Function)),
        (r#"isSemver("1.2.3-beta.1+build.1")"#, is(true)),
        (r#"isSemver("")"#, is(false)),
        (r#"isSemver("v1.0.0")"#, is(false)),
        (r#"isSemver(" 1.0.0")"#, is(false)),
        (r#"isSemver("1. 0.0")"#, is(false)),
        (r#"isSemver("1.0.0 ")"#, is(false)),
        (r#"isSemver("01.01.01")"#, is(false)),
        (r#"isSemver("1")"#, is(false)),
        (r#"isSemver("1.1")"#, is(false)),
        (r#"isSemver("", true)"#, is(false)),
        (r#"isSemver(" 1.0.0", true)"#, is(false)),
        (r#"isSemver("1. 0.0", true)"#, is(false)),
        (r#"isSemver("1.0.0 ", true)"#, is(false)),
        (r#"isSemver("1.0-rc.1", true)"#, is(false)),
        (r#"isSemver("vv1", true)"#, is(false)),
        (r#"isSemver("1.2.-alpha", true)"#, is(true)),
        (r#"isSemver("1.2.3-a.18446744073709551615")"#, is(true)),
        (r#"isSemver("1.2.3-a.18446744073709551616")"#, is(false)),
        (r#"isSemver("1.2.3-a18446744073709551616")"#, is(true)),
        (r#"isSemver("1.2.3+18446744073709551616")"#, is(true)),
        (
            r#"semver("1.2.3-18446744073709551616")"#,
            Err(EvalError::Function),
        ),
        (r#"isSemver("v1.0.0", true)"#, is(true)),
        (r#"isSemver("01.01.01", true)"#, is(true)),
        (r#"isSemver("00.00.00", true)"#, is(true)),
        (r#"isSemver("1", true)"#, is(true)),
        (r#"isSemver("1.1", true)"#, is(true)),
        (r#"isSemver("v1.0.0", false)"#, is(false)),
        (r#"semver("v01.01", true) == semver("1.1.0")"#, is(true)),
        (r#"semver("1.2.3") == semver("1.2.3+b")"#, is(true)),
        (r#"semver("1.2.3") == semver("1.0.0")"#, is(false)),
        (r#"semver("8.9.0").isLessThan(semver("8.15.0"))"#, is(true)),
        (r#"semver("1.0.0").isLessThan(semver("1.0.0"))"#, is(false)),
        (
            r#"semver("1.2.3").isGreaterThan(semver("1.0.0"))"#,
            is(true),
        ),
        (
            r#"semver("1.0.0").isGreaterThan(semver("1.0.0"))"#,
            is(false),
        ),
        (r#"semver("1.2.3").compareTo(semver("1.2.3"))"#, int(0)),
        (r#"semver("1.0.0").compareTo(semver("1.2.3"))"#, int(-1)),
        (r#"semver("1.2.3").compareTo(semver("1.0.0"))"#, int(1)),
        (r#"semver("1.2.3").major()"#, int(1)),
        (r#"semver("1.2.3").minor()"#, int(2)),
        (r#"semver("1.2.3").patch()"#, int(3)),
        (
            r#"semver("9999999999999999999.0.0").major()"#,
            Err(EvalError::Overflow),
        ),
        (
            r#"semver("1.0.0") < semver("1.2.3")"#,
            Err(EvalError::TypeMismatch),
        ),
        (r#"semver("1.0.0")"#, Err(EvalError::TypeMismatch)),
        ("isSemver([1, 2, 3])", Err(EvalError::TypeMismatch)),
        ("semver(none)", Err(EvalError::TypeMismatch)),
        ("isSemver(none)", Err(EvalError::TypeMismatch)),
        ("semver(gone)", Err(EvalError::MissingRoot)),
        ("isSemver(agent.gone)", Err(EvalError::MissingField)),
        ("semver(agent.version).major()", int(8)),
        ("major", int(4)),
    ] {
        let program = ValueProgram::compile_with(text, &options()).unwrap();
        assert_eq!(program.eval(record), want, "{text}");
    }
}

#[test]
fn a_filter_on_a_version_runs_on_a_record() {
    let text = r#"semver(agent.version).isLessThan(semver("8.15.0"))"#;
    let old = Program::compile_with(text, &options()).unwrap();
    for (version, want) in [
        ("8.9.2", Outcome::True),
        ("8.15.0-rc.1", Outcome::True),
        ("8.15.0", Outcome::False),
        ("8.15", Outcome::Error(EvalError::Function)),
    ] {
        let record = format!(r#"{{"agent":{{"version":"{version}"}}}}"#);
        assert_eq!(old.eval(record.as_bytes()), want, "{version}");
    }
    assert!(Program::compile(text).is_err(), "it needs Fallback::Cel");
}

#[test]
fn cel_orders_the_published_versions_as_the_crate_does() {
    let program = ValueProgram::compile_with("semver(a).compareTo(semver(b))", &options()).unwrap();
    let compared = |a: &str, b: &str| {
        let record = serde_json::json!({ "a": a, "b": b }).to_string();
        program.eval(record.as_bytes()).unwrap().into_owned()
    };
    let order = "1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-beta 1.0.0-beta.2 \
                 1.0.0-beta.11 1.0.0-rc.1 1.0.0 2.0.0 2.1.0 2.1.1";
    let order: Vec<&str> = order.split(' ').collect();
    for pair in order.windows(2) {
        assert_eq!(compared(pair[0], pair[1]), Value::Int(-1), "{pair:?}");
    }
    let texts = published();
    let versions: Vec<(&String, Version)> = texts
        .iter()
        .filter_map(|text| Some((text, Version::parse(text).ok()?)))
        .collect();
    for (a, x) in &versions {
        for (b, y) in &versions {
            let want = match x.cmp_precedence(y) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            assert_eq!(compared(a, b), Value::Int(want), "{a:?} {b:?}");
        }
    }
}

proptest! {
    #[test]
    fn any_text_is_taken_where_the_crate_reads_it(
        text in "([0-9]{1,3}|[.]|[-+~_]|[a-z]|0|\\PC){0,14}",
        version in "[0-2][.][0-2][.][0-2](-[0-9a-b]{1,3}([.][0-9ab-]{1,3}){0,2})?([+]a)?",
    ) {
        for text in [&text, &version] {
            prop_assert_eq!(takes(text), read_by_both(text), "{:?}", text);
        }
        let line = format!("{text}{version}{text}");
        if let Some(version) = found(&line) {
            prop_assert!(Version::parse(version).is_ok(), "{:?} in {:?}", version, line);
        }
    }

    #[test]
    fn any_text_gets_its_regex_s_end(line in "([0-2]{1,2}|[.]{1,2}|[-+~_]|[a-z]|\\PC){0,24}") {
        check::field(&SEMVER, &[&line, "1.2.3"]).require();
    }
}
