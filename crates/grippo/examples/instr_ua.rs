// Project:   grippo
// File:      crates/grippo/examples/instr_ua.rs
// Purpose:   Instructions a user agent string, grippo's reader against ua-parser
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! One user agent string an iteration, on the committed uap-core rules and
//! string lists, for each domain: grippo's reader and ua-parser's. Run
//! `scripts/bench_optimised.py instr_ua --instructions --features ua`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/instr.rs"]
mod instr;

use std::process::ExitCode;

use grippo::ua::{Domain, Rules, UaParser};
use grippo_testkit::corpus;
use instr::{Arm, Iteration};

/// A stride coprime to every list length, so any run length samples the
/// whole list.
const fn pick(i: usize, len: usize) -> usize {
    i.wrapping_mul(7919) % len
}

/// The lines of one committed file.
fn lines(source: &str, path: &str) -> Vec<&'static str> {
    let bytes: &'static [u8] = Vec::leak(corpus::file_bytes(source, path));
    corpus::lines(bytes)
        .filter_map(|(_, line)| std::str::from_utf8(line).ok())
        .collect()
}

fn strings(domain: Domain) -> Vec<&'static str> {
    match domain {
        Domain::UserAgent => {
            let mut all = lines("uap-core", "tests/test_ua.yaml");
            all.extend(lines(
                "uap-core-full",
                "test_resources/firefox_user_agent_strings.txt",
            ));
            all.extend(lines(
                "uap-core-full",
                "test_resources/pgts_browser_list.txt",
            ));
            all
        }
        Domain::Os => lines("uap-core", "tests/test_os.yaml"),
        Domain::Device => lines("uap-core-full", "tests/test_device.yaml"),
    }
}

fn rules_yaml() -> &'static str {
    String::leak(String::from_utf8(corpus::file_bytes("uap-core", "regexes.yaml")).unwrap())
}

const fn domain_name(d: Domain) -> &'static str {
    match d {
        Domain::UserAgent => "user_agent",
        Domain::Os => "os",
        Domain::Device => "device",
    }
}

/// Panics unless both parsers read the same family and major version of every string of `d`,
/// in order, so two answers of one length don't pass for one.
fn same_answers(d: Domain) {
    let rules: Rules = serde_saphyr::from_str(rules_yaml()).unwrap();
    let parser = UaParser::new(&rules).unwrap();
    let mut scratch = parser.scratch();
    let theirs: ua_parser::Regexes<'static> = serde_saphyr::from_str(rules_yaml()).unwrap();
    let x = ua_parser::Extractor::try_from(theirs).unwrap();
    let text = |s: &str| s.to_owned();
    for ua in strings(d) {
        let ours = match d {
            Domain::UserAgent => parser
                .user_agent_with(ua, &mut scratch)
                .map(|v| (text(&v.family), v.major.map(text))),
            Domain::Os => parser
                .os_with(ua, &mut scratch)
                .map(|v| (text(&v.family), v.major.map(|m| text(&m)))),
            Domain::Device => parser
                .device_with(ua, &mut scratch)
                .map(|v| (text(&v.family), v.model.map(|m| text(&m)))),
        };
        let other = match d {
            Domain::UserAgent => {
                x.ua.extract(ua)
                    .map(|v| (text(&v.family), v.major.map(text)))
            }
            Domain::Os => {
                x.os.extract(ua)
                    .map(|v| (text(&v.os), v.major.map(|m| text(&m))))
            }
            Domain::Device => x
                .dev
                .extract(ua)
                .map(|v| (text(&v.device), v.model.map(|m| text(&m)))),
        };
        assert_eq!(ours, other, "{}: {ua}", domain_name(d));
    }
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    for &d in Domain::ALL {
        let name = domain_name(d);
        arms.push(Arm::new(format!("grippo/{name}"), move || -> Iteration {
            same_answers(d);
            let list = strings(d);
            eprintln!("grippo/{name}: {} lines", list.len());
            let rules: Rules = serde_saphyr::from_str(rules_yaml()).unwrap();
            let parser: &'static UaParser = Box::leak(Box::new(UaParser::new(&rules).unwrap()));
            let mut scratch = parser.scratch();
            Box::new(move |i| {
                let ua = std::hint::black_box(list[pick(i, list.len())]);
                (match d {
                    Domain::UserAgent => parser
                        .user_agent_with(ua, &mut scratch)
                        .map_or(0, |v| v.family.len() + v.major.map_or(0, str::len)),
                    Domain::Os => parser
                        .os_with(ua, &mut scratch)
                        .map_or(0, |v| v.family.len() + v.major.map_or(0, |m| m.len())),
                    Domain::Device => parser
                        .device_with(ua, &mut scratch)
                        .map_or(0, |v| v.family.len() + v.model.map_or(0, |m| m.len())),
                }) as u64
            })
        }));
        arms.push(Arm::new(
            format!("ua_parser/{name}"),
            move || -> Iteration {
                let list = strings(d);
                let theirs: ua_parser::Regexes<'static> =
                    serde_saphyr::from_str(rules_yaml()).unwrap();
                let x: &'static ua_parser::Extractor<'static> =
                    Box::leak(Box::new(ua_parser::Extractor::try_from(theirs).unwrap()));
                Box::new(move |i| {
                    let ua = std::hint::black_box(list[pick(i, list.len())]);
                    (match d {
                        Domain::UserAgent => {
                            x.ua.extract(ua)
                                .map_or(0, |v| v.family.len() + v.major.map_or(0, str::len))
                        }
                        Domain::Os => {
                            x.os.extract(ua)
                                .map_or(0, |v| v.os.len() + v.major.map_or(0, |m| m.len()))
                        }
                        Domain::Device => x
                            .dev
                            .extract(ua)
                            .map_or(0, |v| v.device.len() + v.model.map_or(0, |m| m.len())),
                    }) as u64
                })
            },
        ));
    }
    instr::run("instr_ua", &arms)
}
