// Project:   grippo
// File:      crates/grippo-bench/benches/instr/w4.rs
// Purpose:   W4, an agent: a Sysmon event, 12 `when` filters, a mask, scrub defaults
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The corpus's Sysmon events, each a Windows event as one line of XML, through
//! what an agent runs before it ships one:
//!
//! - `copy`: the event copied into a reused buffer, which every arm below pays.
//! - `filters`: twelve CEL `when` filters as one `ProgramSet` over the XML record.
//! - `mask`: a scrubber with one rule, masking the host name, in place.
//! - `scrub`: `Scrubber::bundled()`, every default rule and layer, in place.
//! - `scoped`: the defaults scoped to `Event.EventData`, in place.
//! - `all`: filters, then the mask, then the defaults.

use grippo::expr::{Options, ProgramSet};
use grippo::record::Xml;
use grippo::scrub::{RuleConfig, ScrubRules, Scrubber, XmlBytes};

use crate::sizes;
use bench_harness::Arm;

pub const FILTERS: [&str; 12] = [
    r#"Event.System.EventID == "1""#,
    r#"Event.System.EventID == "10""#,
    r#"Event.System.EventID == "3""#,
    r#"Event.System.EventID in ["11", "13", "22"]"#,
    r#"Event.EventData['Data[@Name="Image"]'].endsWith("powershell.exe")"#,
    r#"Event.EventData['Data[@Name="CommandLine"]'].contains("-enc")"#,
    r#"Event.EventData['Data[@Name="ParentImage"]'].endsWith("cmd.exe")"#,
    r#"Event.EventData['Data[@Name="TargetImage"]'].endsWith("lsass.exe")"#,
    r#"Event.EventData['Data[@Name="GrantedAccess"]'] == "0x1fffff""#,
    r#"Event.EventData['Data[@Name="User"]'].startsWith("NT AUTHORITY")"#,
    r#"Event.System.Computer.startsWith("win-dc")"#,
    r#"has(Event.EventData) && Event.System.Channel.contains("Sysmon")"#,
];

pub const MASK: &str = "[[rules]]\nid = \"host\"\nregex = '''(win-dc-[0-9]+)'''\n";

/// Each Sysmon event of the corpus.
pub fn events() -> &'static [Vec<u8>] {
    sizes::pick(&["xml-lines"], [4_022, 136], |record| {
        record.starts_with(b"<Event").then(|| record.to_vec())
    })
}

fn arm(name: &'static str) -> Arm {
    sizes::batch("W4", name, move || {
        let recs = events();
        // Each step's machinery is built for the arms that run it only, since
        // compiling it varies by a few instructions in a million.
        let rules = matches!(name, "filters" | "all").then(|| {
            let rules = ProgramSet::compile(&FILTERS, &Options::default()).unwrap();
            assert!(rules.refused().is_empty(), "{:?}", rules.refused());
            rules
        });
        let mask = matches!(name, "mask" | "all")
            .then(|| Scrubber::new(&RuleConfig::from_toml(MASK).unwrap()).unwrap());
        let defaults = match name {
            "scrub" | "all" => Some(Scrubber::bundled().unwrap()),
            "scoped" => {
                let rules = ScrubRules::bundled().unwrap();
                let policy = rules.policy().only_fields(["Event.EventData"]);
                Some(policy.build().unwrap())
            }
            _ => None,
        };
        if let Some(rules) = &defaults {
            // No event types a password outside its `EventData`, so this one shows the scope holds.
            let mut outside =
                XmlBytes(b"<Event><System>a --password P@ss1 b</System></Event>".to_vec());
            let masked =
                rules.scrub_in_place_with(&mut outside, &mut rules.scratch(), &mut rules.report());
            assert_eq!(
                masked,
                name != "scoped",
                "{name}: what the defaults mask outside EventData"
            );
        }
        let made = (
            XmlBytes(Vec::with_capacity(4096)),
            Vec::new(),
            mask.as_ref().map(|s| (s.scratch(), s.report())),
            defaults.as_ref().map(|s| (s.scratch(), s.report())),
        );
        sizes::pass(
            recs.len(),
            made,
            move |(buffer, matched, mask_kept, kept), i| {
                let event = &recs[i];
                buffer.0.clear();
                buffer.0.extend_from_slice(event);
                let mut sum = buffer.0.len() as u64;
                if let Some(rules) = &rules {
                    rules.matching_record(Xml::new(event), matched);
                    sum += matched.len() as u64;
                }
                if let (Some(mask), Some((scratch, report))) = (&mask, mask_kept) {
                    report.clear();
                    sum += u64::from(mask.scrub_in_place_with(buffer, scratch, report));
                }
                if let (Some(defaults), Some((scratch, report))) = (&defaults, kept) {
                    report.clear();
                    sum += u64::from(defaults.scrub_in_place_with(buffer, scratch, report));
                }
                sum
            },
            |(buffer, matched, ..), _, shown| {
                shown.text(&buffer.0);
                shown.text(format!("{matched:?}"));
            },
        )
    })
}

/// The copy every arm pays, each step on its own, and all of them.
#[must_use]
pub fn arms() -> Vec<Arm> {
    ["copy", "filters", "mask", "scrub", "scoped", "all"]
        .into_iter()
        .map(arm)
        .collect()
}
