// Project:   grippo
// File:      crates/grippo/examples/instr_fields.rs
// Purpose:   Field scanners and value readers against what a developer writes today
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! An arm is `CASE-SIDE`, and one iteration reads one value of real corpus text.
//!
//! - A field name such as `IPV4`: the field's scan at the place its value starts in a line,
//!   against the regex crate on the same pattern, anchored there.
//! - `int`, `ip`: a value's text read by `grippo::convert`, against std's parse.
//! - `version`, with the `semver` feature: a whole version by the `SEMVER` field, against the
//!   semver crate on the text alone.
//! - `uri`: `grippo::uri::split`, against the split regex of RFC 3986.
//!
//! `scripts/scores.py bench` counts the arms for `docs/data/scores.tsv`.

#![allow(
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "common/instr.rs"]
mod instr;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::process::ExitCode;
use std::rc::Rc;

use grippo::field::{Edge, Field, Scan, field};
use grippo::{convert, uri};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use regex::Regex;

/// The fields timed, each the commonest of its job.
const FIELDS: [&str; 13] = [
    "NOTSPACE",
    "WORD",
    "NUMBER",
    "IPV4",
    "HOSTNAME",
    "MAC",
    "UUID",
    "QUOTEDSTRING",
    "LOGLEVEL",
    "TIMESTAMP_ISO8601",
    "URIPATH",
    "UNIXPATH",
    "EMAILADDRESS",
];
const TAGS: [&str; 10] = [
    "syslog",
    "access",
    "audit-json",
    "text",
    "yaml",
    "kv",
    "cef",
    "commands",
    "emails",
    "uri",
];
const VALUES: usize = 256;

/// A line and the place in it a value starts.
type Place = (String, usize);
type Read = Rc<dyn Fn(&Place) -> usize>;

/// Places in real lines where the field and `pattern` take the same value, no value twice.
fn places(field: &Field, pattern: &str) -> Vec<Place> {
    let find = Regex::new(pattern).expect("a pattern that builds");
    let (mut seen, mut out) = (BTreeSet::new(), Vec::new());
    corpus::for_each_record_of(&TAGS, |record| {
        let Ok(line) = std::str::from_utf8(record.bytes) else {
            return;
        };
        for line in line.lines().filter(|line| line.len() < 4_096) {
            let hit = find.find_iter(line).find(|m| {
                let same = (field.scan)(line.as_bytes(), m.start()) == Scan::Match(m.end());
                !m.is_empty() && same && !seen.contains(m.as_str())
            });
            if let Some(m) = hit.filter(|_| out.len() < VALUES) {
                seen.insert(m.as_str().to_owned());
                out.push((line.to_owned(), m.start()));
            }
        }
    });
    out
}

/// The values alone, as `field` takes them.
fn values(name: &str) -> Vec<Place> {
    let field = field(name).expect("a stock field");
    let value = |(line, at): Place| match (field.scan)(line.as_bytes(), at) {
        Scan::Match(end) => (line[at..end].to_owned(), 0),
        _ => (String::new(), 0),
    };
    let pattern = Edge::relaxed(field.regex);
    places(field, &pattern).into_iter().map(value).collect()
}

/// Web addresses found in the text sources.
fn addresses() -> Vec<Place> {
    let find = Regex::new(r#"https?://[^\s"'<>)]+"#).expect("a pattern that builds");
    let mut out = BTreeSet::new();
    corpus::for_each_record_of(&["text", "yaml", "access", "audit-json"], |record| {
        let text = String::from_utf8_lossy(record.bytes);
        out.extend(find.find_iter(&text).map(|m| m.as_str().to_owned()));
    });
    let step = out.len().div_ceil(VALUES);
    out.into_iter()
        .step_by(step)
        .map(|text| (text, 0))
        .collect()
}

/// One arm a side, the sides held to one answer on every value.
fn arms(case: &str, places: &[Place], sides: Vec<(&str, Read)>) -> Vec<Arm> {
    assert!(places.len() >= 16, "{case} has {} values", places.len());
    for place in places {
        for (side, read) in &sides {
            assert_eq!(read(place), sides[0].1(place), "{case}-{side} on {place:?}");
        }
    }
    let arm = |(side, read): (&str, Read)| {
        let places = places.to_vec();
        Arm::new(format!("{case}-{side}"), move || {
            let (places, read) = (places.clone(), Rc::clone(&read));
            let iteration: Iteration = Box::new(move |i| read(&places[i % places.len()]) as u64);
            iteration
        })
    };
    sides.into_iter().map(arm).collect()
}

fn field_arms(name: &str) -> Vec<Arm> {
    let field = field(name).expect("a stock field");
    let pattern = Edge::relaxed(field.regex);
    let places = places(field, &pattern);
    let anchored = Regex::new(&format!(r"\A(?:{pattern})")).expect("a pattern that builds");
    let grippo: Read = Rc::new(|(line, at)| match (field.scan)(line.as_bytes(), *at) {
        Scan::Match(end) => end,
        _ => 0,
    });
    let regex: Read =
        Rc::new(move |(line, at)| anchored.find(&line[*at..]).map_or(0, |m| at + m.end()));
    arms(name, &places, vec![("grippo", grippo), ("regex", regex)])
}

fn uri_arms() -> Vec<Arm> {
    let rfc = Regex::new(r"^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?")
        .expect("a pattern that builds");
    let grippo: Read = Rc::new(|(text, _)| {
        let parts = uri::split(text);
        parts.path.len() + parts.query.map_or(0, str::len)
    });
    let places = addresses();
    for (text, _) in &places {
        let (ours, theirs) = (uri::split(text), rfc.captures(text).expect("any text"));
        let theirs = |n| theirs.get(n).map(|m| m.as_str());
        assert_eq!(
            (Some(ours.path), ours.query),
            (theirs(3), theirs(4)),
            "{text}"
        );
    }
    let regex: Read = Rc::new(move |(text, _)| {
        let len = |c: &regex::Captures<'_>, n| c.get(n).map_or(0, |m| m.len());
        rfc.captures(text).map_or(0, |c| len(&c, 3) + len(&c, 4))
    });
    arms("uri", &places, vec![("grippo", grippo), ("regex", regex)])
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "both sides fold the same value into a sum"
)]
fn value_arms() -> Vec<Arm> {
    let number = |n: i64| n.cast_unsigned() as usize;
    let address = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => v4.to_bits() as usize,
        IpAddr::V6(v6) => v6.to_bits() as usize,
    };
    let ours: Read = Rc::new(move |(text, _)| convert::parse_int(text).map_or(0, number));
    let std: Read = Rc::new(move |(text, _)| text.parse().map_or(0, number));
    let mut out = arms("int", &values("INT"), vec![("grippo", ours), ("std", std)]);
    let ours: Read =
        Rc::new(move |(text, _)| convert::parse_ip(text).map_or(0, |ip| address(ip.addr)));
    let std: Read = Rc::new(move |(text, _)| text.parse().map_or(0, address));
    out.extend(arms(
        "ip",
        &values("IPV4"),
        vec![("grippo", ours), ("std", std)],
    ));
    out
}

#[cfg(feature = "semver")]
fn version_arms() -> Vec<Arm> {
    let field = field("SEMVER").expect("a stock field");
    let grippo: Read = Rc::new(|(text, _)| match (field.scan)(text.as_bytes(), 0) {
        Scan::Match(end) => end,
        _ => 0,
    });
    let parse = |text: &str| semver::Version::parse(text).is_ok();
    let semver: Read = Rc::new(move |(text, _)| if parse(text) { text.len() } else { 0 });
    let sides = vec![("grippo", grippo), ("semver", semver)];
    arms("version", &values("SEMVER"), sides)
}

fn main() -> ExitCode {
    instr::run_lazy("instr_fields", |mode| {
        let wants = |case: &str| mode.is_none_or(|m| m.split('-').next() == Some(case));
        let version = cfg!(feature = "semver").then_some("SEMVER");
        let fields = FIELDS.into_iter().chain(version);
        let fields = fields.filter(|name| wants(name));
        let mut out: Vec<Arm> = fields.flat_map(field_arms).collect();
        if wants("uri") {
            out.extend(uri_arms());
        }
        if wants("int") || wants("ip") {
            out.extend(value_arms());
        }
        #[cfg(feature = "semver")]
        if wants("version") {
            out.extend(version_arms());
        }
        out
    })
}
