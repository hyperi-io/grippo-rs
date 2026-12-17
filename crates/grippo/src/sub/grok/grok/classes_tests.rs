// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/classes_tests.rs
// Purpose:   ascii_classes against Oniguruma's two readings of \d, \w and \s
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use super::tests::{crate_fields, fields, parse, parse_by_regex, text};
use super::*;
use crate::shared_tests::corpus::for_each_record_of;

/// Oniguruma's Ruby syntax reads `\w` ASCII, as joni does in Elasticsearch, and
/// its default syntax Unicode, as the `grok` crate does. Each row is the pattern,
/// the text, whether `ascii_classes(true)` matches it and whether
/// `ascii_classes(false)` does. The first column is what joni 2.2.6 gives with
/// `Option.DEFAULT`, and the second is C Oniguruma 6.9.10's.
#[test]
fn ascii_classes_choose_between_the_ruby_and_the_default_reading() {
    let rows: [(&str, &str, bool, bool); 15] = [
        (r"\w", "\u{e9}", false, true),
        (r"\w", "a", true, true),
        (r"\W", "\u{e9}", true, false),
        (r"\d", "\u{663}", false, true),
        (r"\D", "\u{663}", true, false),
        (r"\s", "\u{a0}", false, true),
        (r"\s", "\u{2003}", false, true),
        (r"\S", "\u{2003}", true, false),
        (r"[\w-]", "\u{e9}", false, true),
        (r"[^\w]", "\u{e9}", true, false),
        // Onig's `\w` has the superscript two and not the zero width joiner,
        // and in a class it has neither.
        (r"\w", "\u{b2}", false, true),
        (r"\w", "\u{200c}", false, false),
        (r"[\w]", "\u{b2}", false, false),
        (r"[\W]", "\u{200c}", true, true),
        // The POSIX brackets are Unicode in both.
        (r"[[:alpha:]]", "\u{e9}", true, true),
    ];
    for (pattern, line, ruby, default) in rows {
        for (ascii, want) in [(true, ruby), (false, default)] {
            let g = Grok::builder("grok:classes")
                .pattern(pattern)
                .dialect(Dialect::Oniguruma)
                .ascii_classes(ascii)
                .span(Span::Whole)
                .build()
                .unwrap();
            let at = format!("{pattern} on {line:?}, ascii {ascii}");
            assert_eq!(parse(&g, line).is_some(), want, "{at}");
            assert_eq!(
                parse_by_regex(&g, line).is_some(),
                want,
                "{at} by the regex"
            );
        }
    }
}

/// U+00E9 then ` 1` has no `\w` run before the space in the Ruby reading, where
/// Oniguruma's default syntax reads U+00E9 as a word. The later of `dialect` and `ascii_classes`
/// sets the reading, and no other dialect reads the setter.
#[test]
fn ascii_classes_follow_the_later_call_and_read_under_oniguruma_alone() {
    let read = text(&[("verb", "\u{e9}"), ("code", "1")]);
    let new = || Grok::builder("grok:order");
    for (name, b, want) in [
        ("default", new().dialect(Dialect::Oniguruma), None),
        (
            "false after the dialect",
            new().dialect(Dialect::Oniguruma).ascii_classes(false),
            read.clone(),
        ),
        (
            "false before the dialect",
            new().ascii_classes(false).dialect(Dialect::Oniguruma),
            None,
        ),
        (
            "true after false",
            new()
                .dialect(Dialect::Oniguruma)
                .ascii_classes(false)
                .ascii_classes(true),
            None,
        ),
        (
            "Rust, true",
            new().dialect(Dialect::Rust).ascii_classes(true),
            read.clone(),
        ),
        (
            "Rust, false",
            new().dialect(Dialect::Rust).ascii_classes(false),
            read.clone(),
        ),
        (
            "PCRE, true",
            new().dialect(Dialect::Pcre).ascii_classes(true),
            read,
        ),
    ] {
        let g = b.pattern("%{WORD:verb} %{INT:code}").build().unwrap();
        assert_eq!(parse(&g, "\u{e9} 1"), want, "{name}");
    }
}

/// `\w`, `\d`, `\s` and their negations, bare and in a class, agree with C
/// Oniguruma on every Unicode scalar value.
#[test]
fn ascii_classes_false_reads_every_scalar_value_as_c_oniguruma_does() {
    let patterns = [
        r"\w", r"\W", r"\d", r"\D", r"\s", r"\S", r"[\w]", r"[^\w]", r"[\W]", r"[a\w]", r"[\w-]",
        r"[\d\s]", r"[^\d]", r"(?i)\w", r"(?i)\W",
    ];
    for pattern in patterns {
        let g = Grok::builder("grok:scalar")
            .pattern(pattern)
            .dialect(Dialect::Oniguruma)
            .ascii_classes(false)
            .span(Span::Whole)
            .build()
            .unwrap();
        let reference = grok_crate::Grok::empty()
            .compile(&format!(r"\A{pattern}\z"), true)
            .unwrap();
        let mut differ = Vec::new();
        let mut buffer = [0_u8; 4];
        for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            let text = &*c.encode_utf8(&mut buffer);
            let ours = parse(&g, text).is_some();
            if ours != reference.match_against(text).is_some() {
                differ.push(format!("U+{:04X}: grippo {ours}", u32::from(c)));
            }
        }
        assert!(
            differ.is_empty(),
            "{pattern}: {} scalar values differ, first {:?}",
            differ.len(),
            &differ[..differ.len().min(5)]
        );
    }
}

/// `WORD`, `NOTSPACE`, `DATA` and a word then an integer over the lines of two
/// corpus sources that hold a character past ASCII, read as the `grok` crate does.
#[test]
fn ascii_classes_false_reads_the_non_ascii_corpus_lines_as_the_grok_crate_does() {
    let mut texts = Vec::new();
    for_each_record_of(&["naughty", "mixed", "cef"], |r| {
        if matches!(r.source, "naughty-strings" | "azure-sentinel")
            && let Ok(line) = std::str::from_utf8(r.bytes)
            && !line.is_ascii()
        {
            texts.push(line.to_owned());
        }
    });
    assert!(!texts.is_empty(), "no line past ASCII to read");
    // Rust's `\b` reads these as Oniguruma's `\w` doesn't, whichever class
    // reading is set, so a pattern with a `\b` can't agree on a line holding one.
    let boundary_gap = [
        '\u{b2}', '\u{b3}', '\u{b9}', '\u{bc}', '\u{bd}', '\u{be}', '\u{200c}', '\u{200d}',
    ];
    for pattern in [
        "%{WORD:w}",
        "%{NOTSPACE:n}",
        "%{DATA:d}",
        "%{WORD:verb} %{INT:code}",
    ] {
        let g = Grok::builder("grok:corpus")
            .pattern(pattern)
            .dialect(Dialect::Oniguruma)
            .ascii_classes(false)
            .build()
            .unwrap();
        let reference = grok_crate::Grok::with_default_patterns()
            .compile(pattern, true)
            .unwrap();
        for line in &texts {
            if pattern.contains("WORD") && line.contains(boundary_gap) {
                continue;
            }
            assert_eq!(
                fields(&parse(&g, line)),
                crate_fields(&reference, line),
                "{pattern} on {line:?}"
            );
        }
    }
}
