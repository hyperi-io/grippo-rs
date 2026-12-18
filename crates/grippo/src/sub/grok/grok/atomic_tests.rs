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

/// The aliases filebeat's Meraki pipeline passes with its patterns.
const MERAKI_ALIASES: [(&str, &str); 6] = [
    ("SYSLOGHDR", "%{SYSLOGPRI}%{SYSLOGVER}"),
    ("SYSLOGPRI", "<%{NONNEGINT:log.syslog.priority}>"),
    ("SYSLOGVER", r"\b(?:\d{1,2})\b"),
    ("WORDORHOST", "(?:%{WORD}|%{HOSTNAME})"),
    ("BLOCKEDARP", "Blocked ARP Packet"),
    ("PORTACTION", "(?:changed stp role|status changed)"),
];

/// The six filebeat patterns whose `NUMBER` is followed by more than a character
/// that can't be a digit: five by `%{SPACE}%{WORDORHOST}`, and one by `.*`.
const FILEBEAT: [&str; 6] = [
    ".*?%{SYSLOGHDR}%{SPACE}%{NUMBER}%{SPACE}%{WORDORHOST}%{SPACE}events%{SPACE}(?i)Site-to-Site VPN:%{GREEDYDATA:cisco_meraki.site_to_site_vpn.raw}.*",
    ".*?^%{SYSLOGHDR}%{SPACE}%{NUMBER}%{SPACE}%{WORDORHOST}%{SPACE}events%{SPACE}(?<message>%{BLOCKEDARP:_temp.blocked_arp} from %{MAC:source.mac} with IP %{IP:source.ip} on %{NOTSPACE} %{GREEDYDATA:observer.ingress.vlan.id})$.*",
    ".*?^(?i)%{SYSLOGHDR}%{SPACE}%{NUMBER}%{SPACE}%{WORDORHOST}%{SPACE}events%{SPACE}(?<message>port %{NOTSPACE:cisco_meraki.port} %{PORTACTION:_temp.port_action}(?: from %{NOTSPACE:cisco_meraki.old_port_status} to %{NOTSPACE:cisco_meraki.new_port_status}|.*))$.*",
    ".*?^(?i)%{SYSLOGHDR}%{SPACE}%{NUMBER}%{SPACE}%{WORDORHOST}%{SPACE}events carrier_change device%{SPACE}%{NOTSPACE:cisco_meraki.mxport} up %{NOTSPACE:_temp.up}.*$.*",
    ".*?%{SYSLOGHDR}%{SPACE}%{NUMBER}%{SPACE}%{WORDORHOST}%{SPACE}events%{SPACE}%{GREEDYDATA:_temp.rest}.*",
    ".*?^Dropping %{WORD} %{WORD} from %{NOTSPACE:cisco.ios.interface.name} %{IP:source.ip}:%{NUMBER:source.port} ?=> ?%{IP:destination.ip}:%{NUMBER:destination.port}.*",
];

/// The two shapes a number meets in the Azure-Sentinel Meraki sample: the rest of
/// the line taken by `.*`, and a host, a word and the rest.
const SENTINEL: [&str; 2] = [
    "%{NUMBER:ts}.*",
    "%{NUMBER:ts}%{SPACE}%{WORDORHOST:host}%{SPACE}events%{SPACE}%{GREEDYDATA:rest}",
];

const SENTINEL_FILE: &str = "Tools/Syslog-cef-data-replicator/Sample Data/syslog_meraki_raw.log";

/// Lines for each filebeat pattern to hit, as its input reads, with a syslog
/// header where the pattern starts with one.
const MERAKI_LINES: [&str; 12] = [
    "<134>1 1380664994.337961231 MX84 events Site-to-Site VPN: type=vpn_connectivity_change",
    "<134>1 1380664994.337961231 MX84 events site-to-site vpn: connectivity='true'",
    "<134>1 1380664994.337961231 MX84 events Blocked ARP Packet from 00:11:22:33:44:55 with IP 192.168.1.5 on port3 vlan 7",
    "<134>1 1380664994.337961231 MX84 events port 3 status changed from 100fdx to down",
    "<134>1 1380664994.337961231 MX84 events port 5 changed stp role",
    "<134>1 1380664994.337961231 MX84 events carrier_change device wan1 up 12.5",
    "<134>1 1380664994.337961231.5 MX84 events x",
    "<134>1 1380664994. MX84 events x",
    "Dropping tcp packet from LAN 10.0.0.1:1234 => 10.0.0.2:80",
    "Dropping udp pkt from eth0 1.2.3.4:5=>6.7.8.9:10.5x more",
    "Dropping udp pkt from eth0 1.2.3.4:5 => 6.7.8.9:1.5.7",
    "1.5.7 MX84 events x",
];

/// `pattern` as the pipeline runs it: whole lines, Oniguruma's default syntax
/// and the Meraki aliases.
fn builder(pattern: &str) -> GrokBuilder {
    let mut aliases = Library::empty();
    for (name, definition) in MERAKI_ALIASES {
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
    for (name, definition) in MERAKI_ALIASES {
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

/// Each filebeat pattern lowers to native steps with no option, so the number is
/// all `atomic_number` can refuse in it.
#[test]
fn the_filebeat_meraki_patterns_lower_to_native_steps() {
    for pattern in FILEBEAT {
        if let Err(e) = builder(pattern).build() {
            panic!("{pattern}: {e}");
        }
    }
}

/// The lines of the Azure-Sentinel sample, as they are and under the syslog
/// header the pipeline's patterns start with.
fn sentinel_lines() -> Vec<String> {
    let bytes = file_bytes("azure-sentinel", SENTINEL_FILE);
    let raw: Vec<String> = lines(&bytes)
        .map(|(_, l)| String::from_utf8(l.to_vec()).unwrap())
        .collect();
    let headed: Vec<String> = raw.iter().map(|l| format!("<134>1 {l}")).collect();
    raw.into_iter().chain(headed).collect()
}

/// The pipeline's patterns with an atomic number give the grok crate's fields and
/// the greedy reading's, over the Meraki sample and a line for each pattern.
#[test]
fn atomic_number_reads_the_meraki_patterns_as_the_grok_crate_does() {
    let mut all = sentinel_lines();
    all.extend(MERAKI_LINES.iter().map(|l| (*l).to_owned()));
    let hits: Vec<usize> = FILEBEAT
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
        ("%{NUMBER:n}%{SPACE}%{WORDORHOST:h}", true),
        (
            "%{NUMBER:n}%{SPACE}%{WORDORHOST:h}%{SPACE}%{GREEDYDATA:r}",
            true,
        ),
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
