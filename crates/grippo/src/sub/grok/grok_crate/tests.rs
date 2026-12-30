// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok_crate/tests.rs
// Purpose:   What the stand-in's patterns run on the steps, against the grok crate
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use super::Grok;
use crate::sub::core::Tier;
use crate::sub::grok::shared_tests::corpus;

/// A repeated group that holds a capture runs on the steps, keeps the last pass's value, and
/// takes back a pass that the rest of the pattern can't follow.
#[test]
fn a_repeated_capture_on_the_steps_is_the_grok_crates() {
    let alphabet = ["a", "b", "1", "2", ".", " "];
    let mut texts = vec![String::new()];
    let mut layer = texts.clone();
    for _ in 0..5 {
        layer = layer
            .iter()
            .flat_map(|s| alphabet.iter().map(move |a| format!("{s}{a}")))
            .collect();
        texts.extend(layer.iter().cloned());
    }
    let (ours, theirs) = (Grok::default(), grok_crate::Grok::default());
    for text in [
        "^(?:%{USERNAME:u}[ ]?)+1",
        "^(?:(?<x>[ab]+)[12]?)+b",
        "^(?:(?<x>a)|(?<y>b)|1)+[.]",
        "^(?:%{WORD:w}(?: %{INT:n})?[.]?)+$",
        "^(?:(?:(?<x>[ab]+)[.]?)+(?<y>[12]+))+2",
        "%{IPORHOST:h}+ ",
        "^(?:(?<x>a|ab)(?<y>b?)){1,3}[.]",
        "^(?:(?<x>[ab])[12])+[.]",
    ] {
        let ours = ours.compile(text, false).unwrap();
        let theirs = theirs.compile(text, false).unwrap();
        assert_eq!(
            ours.tier(),
            Tier::Field,
            "{text}: {:?}",
            ours.grok.blocked()
        );
        let mut matched = 0;
        for line in &texts {
            let found = ours.match_against(line);
            let found: Option<Vec<_>> = found.as_ref().map(|m| m.iter().collect());
            let want = theirs.match_against(line);
            let want: Option<Vec<_>> = want.as_ref().map(|m| m.iter().collect());
            assert_eq!(found, want, "{text} on {line:?}");
            matched += usize::from(want.is_some());
        }
        assert!(matched > 0, "{text} matched nothing");
    }
}

/// The steps give the match of the commonest rules' lines, each one the grok crate matches, with
/// every name captured or only the aliases, and the regex gives none. [`Pattern::tier`] can't say that: it names the engine a
/// pattern starts on.
#[test]
fn the_steps_settle_real_syslog_and_access_lines() {
    let (ours, theirs) = (Grok::default(), grok_crate::Grok::default());
    for (rule, tags) in [
        ("SYSLOGLINE", ["syslog", "real-syslog"]),
        ("COMBINEDAPACHELOG", ["access", "real-access"]),
    ] {
        for (text, alias_only) in [
            (format!("%{{{rule}}}"), true),
            (format!("^%{{{rule}}}$"), true),
            (format!("%{{{rule}}}"), false),
            (format!("^%{{{rule}}}$"), false),
        ] {
            let pattern = ours.compile(&text, alias_only).unwrap();
            let want = theirs.compile(&text, alias_only).unwrap();
            let (mut hits, mut settled, mut left) = (0_usize, 0_usize, None);
            corpus::for_each_record_of(&tags, |r| {
                let Ok(line) = std::str::from_utf8(r.bytes) else {
                    return;
                };
                let matched = want.match_against(line).is_some();
                assert_eq!(pattern.match_against(line).is_some(), matched, "{line}");
                if matched {
                    hits += 1;
                    let done = pattern.grok.settles(r.bytes);
                    settled += usize::from(done);
                    if !done && left.is_none() {
                        left = Some(line.to_owned());
                    }
                }
            });
            println!("{text}: {settled} of {hits} settled, first left {left:?}");
            assert!(hits > 50, "{text} matched {hits} lines");
            assert!(
                settled * 100 >= hits * 99,
                "{text}: {settled} of {hits}, not {left:?}"
            );
        }
    }
}
