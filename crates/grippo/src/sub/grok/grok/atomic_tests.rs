// Project:   grippo
// File:      crates/grippo/src/sub/grok/grok/atomic_tests.rs
// Purpose:   atomic_number against the grok crate on C Oniguruma
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

#![allow(
    clippy::literal_string_with_formatting_args,
    reason = "grok's %{NAME:field} reads as a format argument"
)]

use super::tests::{crate_fields, fields, parse, parse_by_regex};
use super::*;
use crate::shared_tests::corpus::{file_bytes, lines};

/// Aliases for a framed audit line: a priority, a revision and a node name.
const ALIASES: [(&str, &str); 6] = [
    ("FRAME", "%{FRAMEPRI}%{FRAMEREV}"),
    ("FRAMEPRI", "<%{NONNEGINT:frame.priority}>"),
    ("FRAMEREV", r"\b[0-9]{1,3}\b"),
    ("NODE", "(?:%{WORD}|%{HOSTNAME})"),
    ("DENIEDARP", "Denied ARP Packet"),
    ("LINKEVENT", "(?:link went down|link came up)"),
];

/// Six patterns whose `NUMBER` is followed by more than a character that can't be
/// a digit: five by `%{SPACE}%{NODE}`, and one by an arrow and then by `.*`.
const NUMBER_PATTERNS: [&str; 6] = [
    ".*?%{FRAME}%{SPACE}%{NUMBER}%{SPACE}%{NODE}%{SPACE}audit%{SPACE}(?i)Session Closed:%{GREEDYDATA:session.raw}.*",
    ".*?^%{FRAME}%{SPACE}%{NUMBER}%{SPACE}%{NODE}%{SPACE}audit%{SPACE}(?<message>%{DENIEDARP:_temp.what} sent by %{MAC:source.mac} claiming %{IP:source.ip} via %{NOTSPACE} tag %{GREEDYDATA:vlan.id})$.*",
    ".*?^(?i)%{FRAME}%{SPACE}%{NUMBER}%{SPACE}%{NODE}%{SPACE}audit%{SPACE}(?<message>%{LINKEVENT:_temp.event} on %{NOTSPACE:link.name}(?: after %{NUMBER:link.secs}s|.*))$.*",
    ".*?^(?i)%{FRAME}%{SPACE}%{NUMBER}%{SPACE}%{NODE}%{SPACE}audit fan_speed unit%{SPACE}%{NOTSPACE:fan.unit} at %{NOTSPACE:_temp.rpm}.*$.*",
    ".*?%{FRAME}%{SPACE}%{NUMBER}%{SPACE}%{NODE}%{SPACE}audit%{SPACE}%{GREEDYDATA:_temp.rest}.*",
    ".*?^Rejected %{WORD} %{WORD} from %{NOTSPACE:iface.name} %{IP:source.ip}:%{NUMBER:source.port} ?-> ?%{IP:destination.ip}:%{NUMBER:destination.port}.*",
];

/// The two shapes a number meets in the Azure-Sentinel sample: the rest of the
/// line taken by `.*`, and a node, a word and the rest.
const SENTINEL: [&str; 2] = [
    "%{NUMBER:ts}.*",
    "%{NUMBER:ts}%{SPACE}%{NODE:host}%{SPACE}events%{SPACE}%{GREEDYDATA:rest}",
];

const SENTINEL_FILE: &str = "Tools/Syslog-cef-data-replicator/Sample Data/syslog_meraki_raw.log";

/// Lines for each of `NUMBER_PATTERNS` to hit, with a frame header where the
/// pattern starts with one, then numbers that run on into a fraction, a dot, a
/// letter or more dots.
const FRAME_LINES: [&str; 12] = [
    "<14>2 1700000123.456789 gw07 audit Session Closed: user=ops reason='idle'",
    "<14>2 1700000123.456789 gw07 audit session closed: id=77",
    "<14>2 1700000123.456789 gw07 audit Denied ARP Packet sent by 00:1a:2b:3c:4d:5e claiming 10.1.2.3 via eth2 tag 40",
    "<14>2 1700000123.456789 gw07 audit link went down on eth3",
    "<14>2 1700000123.456789 gw07 audit link came up on eth3 after 12s",
    "<14>2 1700000123.456789 gw07 audit fan_speed unit f2 at 5400rpm",
    "<14>2 1700000123.456789.5 gw07 audit x",
    "<14>2 1700000123. gw07 audit x",
    "Rejected tcp conn from LAN 10.0.0.1:1234 -> 10.0.0.2:80",
    "Rejected udp pkt from eth0 1.2.3.4:5->6.7.8.9:10.5x more",
    "Rejected udp pkt from eth0 1.2.3.4:5 -> 6.7.8.9:1.5.7",
    "1.5.7 gw07 audit x",
];

/// `pattern` as a pipeline runs it: whole lines, Oniguruma's default syntax
/// and the framed-line aliases.
fn builder(pattern: &str) -> GrokBuilder {
    let mut aliases = Library::empty();
    for (name, definition) in ALIASES {
        aliases.add(name, definition);
    }
    Grok::builder("grok:atomic")
        .pattern(pattern)
        .aliases(aliases)
        .dialect(Dialect::Oniguruma)
        .ascii_classes(false)
        .span(Span::Whole)
        .strict(true)
}

/// The same pattern on the `grok` crate, wrapped as vrl wraps it: `(?m)\A...\z`.
fn on_crate(pattern: &str) -> grok_crate::Pattern {
    let mut crate_grok = grok_crate::Grok::with_default_patterns();
    for (name, definition) in ALIASES {
        crate_grok.add_pattern(name, definition);
    }
    crate_grok
        .compile(&format!(r"(?m)\A{pattern}\z"), true)
        .unwrap_or_else(|e| panic!("{pattern}: {e}"))
}

/// Hold `pattern` read with `atomic_number` to the crate's atomic `NUMBER` and to
/// the greedy reading on every line. Returns how many lines it matched.
fn agrees_with_crate(pattern: &str, lines: &[String]) -> usize {
    let atomic = builder(pattern)
        .atomic_number(true)
        .build()
        .unwrap_or_else(|e| panic!("{pattern}: {e}"));
    let greedy = builder(pattern).build().unwrap();
    let reference = on_crate(pattern);
    let mut matched = 0;
    for line in lines {
        let want = crate_fields(&reference, line);
        let got = parse(&atomic, line);
        assert_eq!(fields(&got), want, "{pattern} on {line:?}");
        assert_eq!(parse(&greedy, line), got, "{pattern} greedy on {line:?}");
        assert_eq!(
            parse_by_regex(&atomic, line),
            got,
            "{pattern} by the regex on {line:?}"
        );
        matched += usize::from(want.is_some());
    }
    matched
}

/// Each of `NUMBER_PATTERNS` lowers to native steps with no option, so the number
/// is all `atomic_number` can refuse in it.
#[test]
fn the_number_patterns_lower_to_native_steps() {
    for pattern in NUMBER_PATTERNS {
        if let Err(e) = builder(pattern).build() {
            panic!("{pattern}: {e}");
        }
    }
}

/// The lines of the Azure-Sentinel sample, as they are and under the frame
/// header the patterns start with.
fn sentinel_lines() -> Vec<String> {
    let bytes = file_bytes("azure-sentinel", SENTINEL_FILE);
    let raw: Vec<String> = lines(&bytes)
        .map(|(_, l)| String::from_utf8(l.to_vec()).unwrap())
        .collect();
    let headed: Vec<String> = raw.iter().map(|l| format!("<134>1 {l}")).collect();
    raw.into_iter().chain(headed).collect()
}

/// The number patterns with an atomic number give the grok crate's fields and the
/// greedy reading's, over the Azure-Sentinel sample and a line for each pattern.
#[test]
fn atomic_number_reads_the_number_patterns_as_the_grok_crate_does() {
    let mut all = sentinel_lines();
    all.extend(FRAME_LINES.iter().map(|l| (*l).to_owned()));
    let hits: Vec<usize> = NUMBER_PATTERNS
        .iter()
        .chain(&SENTINEL)
        .map(|p| agrees_with_crate(p, &all))
        .collect();
    assert!(
        hits.iter().all(|&n| n > 0),
        "a pattern no line matched compares nothing: {hits:?}"
    );
}

/// Every string of up to 5 characters from an alphabet of what a number, a host
/// and a boundary are made of, read as the grok crate reads it. A shape the
/// follow sets let through can't differ from the atomic number, and the shapes
/// they refuse are in `tests.rs`.
#[test]
fn atomic_number_reads_every_short_string_as_the_grok_crate_does() {
    let alphabet = ["0", "1", ".", "+", "-", " ", "a", "_", "\u{e9}", "\n"];
    let mut all = vec![String::new()];
    let mut layer = vec![String::new()];
    for _ in 0..5 {
        layer = layer
            .iter()
            .flat_map(|s| alphabet.iter().map(move |a| format!("{s}{a}")))
            .collect();
        all.extend(layer.iter().cloned());
    }
    // A number then a boundary then a word can match nothing: the boundary
    // after a digit lets only a non-word character through.
    for (pattern, can_match) in [
        ("%{NUMBER:n}.*", true),
        ("%{NUMBER:n}.*?", true),
        ("%{NUMBER:n}[a-z0-9.]{0,3}", true),
        ("%{NUMBER:n}%{SPACE}%{NODE:h}", true),
        ("%{NUMBER:n}%{SPACE}%{NODE:h}%{SPACE}%{GREEDYDATA:r}", true),
        ("%{NUMBER:n}\\b\\w+", false),
    ] {
        let matched = agrees_with_crate(pattern, &all);
        assert_eq!(
            matched > 0,
            can_match,
            "{pattern} matched {matched} strings"
        );
    }
}
