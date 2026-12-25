// Project:   grippo
// File:      crates/grippo/examples/instr_one.rs
// Purpose:   One lowered `==` on records its path misses, against the hand-written read and cel's interpreter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! `data_stream.dataset == "x"` on records where the path isn't there: the
//! key below a root that is the first member (`below_first`) or the second
//! (`below_second`), a root that holds a string (`wrong`), no root at all
//! (`absent`), and the same misses on a 300-byte record (`wide_below`,
//! `wide_absent`). Each runs lowered, as a sonic-rs read and compare, and
//! through the cel crate's interpreter (`cel`).
//!
//! `many` is `hand` through `get_many`, which builds no error for a missing path, and
//! `cel-direct` reads each member straight to its cel value.
//!
//! `suricata@bots-v1/*` and `sessions@flypaper/*` run one over a network sensor's events and
//! a honeypot's sessions, which anyone can fetch (`scripts/corpus_fetch.py --tag real-json`).
//! `beats/*` and `endpoint/*` run a three-term filter over real records in turn: 547
//! Filebeat records of a server's log and 43 endpoint-agent ones. `many` reads the paths in one
//! `get_many`, and `hand` stops at the first term that fails. Setup holds each arm to
//! grippo's answer on every record and prints how many hit.
//!
//! Run `scripts/bench_optimised.py --instructions instr_one --features expr`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "../benches/common/cel_interp.rs"]
mod cel_interp;
#[path = "common/instr.rs"]
mod instr;

use std::hint::black_box;
use std::process::ExitCode;

use cel_interp::Interp;
use grippo::expr::Program;
use grippo_testkit::corpus;
use instr::{Arm, Iteration};
use sonic_rs::JsonValueTrait;

const FILTER: &str = r#"data_stream.dataset == "x""#;

/// A record `FILTER` holds on. Every record below misses, so an interpreter arm that
/// failed on every record would read the same as one that ran.
const HIT: &[u8] = br#"{"data_stream":{"dataset":"x"},"_source":"x"}"#;

const RECORDS: [(&str, &[u8]); 6] = [
    (
        "below_first",
        br#"{"data_stream":{"namespace":"default"},"_source":"x"}"#,
    ),
    (
        "below_second",
        br#"{"_source":"x","data_stream":{"namespace":"default"}}"#,
    ),
    ("wrong", br#"{"data_stream":"flat","_source":"x"}"#),
    ("absent", br#"{"_source":"x","event":{"kind":"event"}}"#),
    (
        "wide_below",
        br#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"}},"event":{"kind":"event","module":"nginx","dataset":"nginx.access"},"data_stream":{"type":"logs","namespace":"default"},"_source":"source_136"}"#,
    ),
    (
        "wide_absent",
        br#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"}},"event":{"kind":"event","module":"nginx","dataset":"nginx.access"},"stream":{"type":"logs","namespace":"default"},"_source":"source_136"}"#,
    ),
];

/// The one path of [`FILTER`] through `get_many`.
fn one_path(name: &str, json: &'static [u8]) -> Arm {
    Arm::new(format!("{name}/many"), move || -> Iteration {
        let mut tree = sonic_rs::PointerTree::new();
        tree.add_path(["data_stream", "dataset"]);
        Box::new(move |_| {
            let got = sonic_rs::get_many(black_box(json), &tree);
            u64::from(got.is_ok_and(|got| got[0].as_str() == Some("x")))
        })
    })
}

/// A filter over a stream of real records, and the two reads a developer writes for it.
#[derive(Clone, Copy)]
struct Stream {
    name: &'static str,
    source: &'static str,
    tag: &'static str,
    filter: &'static str,
    paths: [&'static [&'static str]; 3],
    /// The filter over the three values, read one at a time through the closure.
    holds: fn(&mut dyn FnMut(usize) -> Option<sonic_rs::LazyValue<'static>>) -> bool,
}

const STREAMS: [Stream; 4] = [
    Stream {
        name: "beats",
        source: "filebeat-run1",
        tag: "json",
        filter: r#"agent.type == "filebeat" && log.offset > 1000 && message.contains("ERROR")"#,
        paths: [&["agent", "type"], &["log", "offset"], &["message"]],
        holds: |read| {
            read(0).as_str() == Some("filebeat")
                && read(1).as_i64().is_some_and(|n| n > 1000)
                && read(2).as_str().is_some_and(|s| s.contains("ERROR"))
        },
    },
    Stream {
        name: "endpoint",
        source: "crowdstrike",
        tag: "ndjson",
        filter: concat!(
            r#"event_platform == "Win" && event_simpleName.startsWith("File")"#,
            r#" && TargetFileName.endsWith(".dmp")"#
        ),
        paths: [
            &["event_platform"],
            &["event_simpleName"],
            &["TargetFileName"],
        ],
        holds: |read| {
            read(0).as_str() == Some("Win")
                && read(1).as_str().is_some_and(|s| s.starts_with("File"))
                && read(2)
                    .as_str()
                    .is_some_and(|s| s.as_bytes().ends_with(b".dmp"))
        },
    },
    Stream {
        name: "suricata@bots-v1",
        source: "bots-v1",
        tag: "real-json",
        filter: r#"event_type == "flow" && dest_port == 443 && src_ip.startsWith("192.168.")"#,
        paths: [&["event_type"], &["dest_port"], &["src_ip"]],
        holds: |read| {
            read(0).as_str() == Some("flow")
                && read(1).as_i64() == Some(443)
                && read(2).as_str().is_some_and(|s| s.starts_with("192.168."))
        },
    },
    Stream {
        name: "sessions@flypaper",
        source: "flypaper",
        tag: "real-json",
        filter: r#"protocol == "ssh" && duration_s > 60.0 && client_version.contains("libssh")"#,
        paths: [&["protocol"], &["duration_s"], &["client_version"]],
        holds: |read| {
            read(0).as_str() == Some("ssh")
                && read(1).as_f64().is_some_and(|n| n > 60.0)
                && read(2).as_str().is_some_and(|s| s.contains("libssh"))
        },
    },
];

impl Stream {
    fn records(self) -> &'static [Vec<u8>] {
        let mut out = Vec::new();
        corpus::for_each_record(self.tag, |r| {
            if r.source.contains(self.source) || r.file.contains(self.source) {
                out.push(r.bytes.to_vec());
            }
        });
        assert!(!out.is_empty(), "no {} record to run", self.name);
        Vec::leak(out)
    }

    /// `test` over the records in turn, held to grippo's answer on each.
    fn over(self, arm: &str, mut test: impl FnMut(&'static [u8]) -> bool + 'static) -> Iteration {
        let program = Program::compile(self.filter).expect("lowers");
        let records = self.records();
        let mut hits = 0;
        for (i, json) in records.iter().enumerate() {
            let want = program.matches(json);
            assert_eq!(test(json), want, "{}/{arm}: record {i}", self.name);
            hits += usize::from(want);
        }
        eprintln!(
            "{}/{arm}: {hits} of {} records hit",
            self.name,
            records.len()
        );
        Box::new(move |i| u64::from(test(black_box(&records[i % records.len()]))))
    }

    fn arms(self) -> [Arm; 5] {
        let arm = |arm: &'static str, setup: fn(Self, &str) -> Iteration| {
            Arm::new(format!("{}/{arm}", self.name), move || setup(self, arm))
        };
        [
            arm("lowered", |s, arm| {
                let program = Program::compile(s.filter).expect("lowers");
                s.over(arm, move |json| program.matches(json))
            }),
            arm("hand", |s, arm| {
                s.over(arm, move |json| {
                    (s.holds)(&mut |at| sonic_rs::get_from_slice(json, s.paths[at]).ok())
                })
            }),
            arm("many", |s, arm| {
                let mut tree = sonic_rs::PointerTree::new();
                for path in s.paths {
                    tree.add_path(path);
                }
                s.over(arm, move |json| {
                    let got = sonic_rs::get_many(json, &tree);
                    got.is_ok_and(|mut got| (s.holds)(&mut |at| got[at].take()))
                })
            }),
            arm("cel", |s, arm| {
                let interp = Interp::new(s.filter);
                s.over(arm, move |json| interp.matches(json))
            }),
            arm("cel-direct", |s, arm| {
                let interp = Interp::new(s.filter);
                s.over(arm, move |json| interp.matches_direct(json))
            }),
        ]
    }
}

fn main() -> ExitCode {
    let mut arms: Vec<Arm> = STREAMS.into_iter().flat_map(Stream::arms).collect();
    for (name, json) in RECORDS {
        arms.push(Arm::new(format!("{name}/lowered"), move || -> Iteration {
            let program = Program::compile(FILTER).expect("lowers");
            Box::new(move |_| u64::from(program.matches(black_box(json))))
        }));
        arms.push(Arm::new(format!("{name}/cel"), move || -> Iteration {
            let interp = Interp::new(FILTER);
            assert!(interp.matches(HIT), "the interpreter reads the hit record");
            Box::new(move |_| u64::from(interp.matches(black_box(json))))
        }));
        arms.push(one_path(name, json));
        arms.push(Arm::new(
            format!("{name}/cel-direct"),
            move || -> Iteration {
                let interp = Interp::new(FILTER);
                assert!(
                    interp.matches_direct(HIT),
                    "the interpreter reads the hit record"
                );
                Box::new(move |_| u64::from(interp.matches_direct(black_box(json))))
            },
        ));
        arms.push(Arm::new(format!("{name}/hand"), move || -> Iteration {
            Box::new(move |_| {
                u64::from(
                    sonic_rs::get_from_slice(black_box(json), &["data_stream", "dataset"])
                        .is_ok_and(|v| v.as_str() == Some("x")),
                )
            })
        }));
    }
    instr::run("instr_one", &arms)
}
