// Project:   grippo
// File:      crates/grippo/examples/instr_set.rs
// Purpose:   A routing set's first match and one lowered filter, each against the hand-written loop and cel's interpreter
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The 986-row catalogue of `benches/expr.rs`, 849 `==` rows on one field and
//! 137 on another, on three records: row 0 hits, the last row hits, no row
//! hits, and on the same three with the two fields swapped. Three more hit
//! the last row: ECS records with 3 and 20 objects no row reads ahead of the
//! fields, and one with an escaped string first. Then the wide record with one
//! field first and one last, the ECS record with a control byte ahead of the
//! fields, and a record with neither field. Each record runs these arms:
//!
//! - `first`: `ProgramSet::first`.
//! - `set`: `ProgramSet::matching`, its first entry taken.
//! - `rows`: the 986 `Program`s in turn, stopping at the first true.
//! - `hand`: what a developer writes: two sonic-rs reads and a std `HashMap`
//!   lookup on each.
//! - `many`: `hand` with both fields read in one sonic-rs `get_many` pass.
//! - `short`: `hand` stopping at a dataset hit, as those rows come first.
//! - `turn`: one sonic-rs read and a compare a row, in turn.
//!
//! Then five `has()` rules until the third holds, as a set (`first5`, `set5`)
//! and in turn (`rows5`), and one `==` lowered (`eq/lowered`) against a
//! sonic-rs read and a compare (`eq/hand`) and the cel crate's interpreter
//! (`eq/cel`). The one-field filters (`eq1`, `ne`, `has`, `starts`, `in`,
//! `root`, `num`, `host`) each add the same `cel` arm, and `eq1` runs on
//! every record above. `eq1/many` is `eq1/hand` through `get_many`, which builds
//! no error for a missing path, and `cel-direct` reads each member straight to
//! its cel value.
//!
//! And the cold arms, each a build from the catalogue's text and one lookup on the
//! first record, as a short-lived job runs it: `cold-set-986` is `ProgramSet::compile`
//! then `first`, and `cold-set-986-hand` the two std `HashMap`s built from the
//! literals then the two reads and lookups of `hand`, and `cold-set-986-hand-text` the same
//! maps built from the catalogue's text. Setup holds each to the rows of the first record, the
//! last (a `_source` row) and a miss. `cold-*-first` is the first call of a fresh process:
//! read it at `N` of 1.
//!
//! Run `scripts/bench_optimised.py --instructions instr_set --features expr`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a workload that fails to build is a bench bug"
)]

#[path = "../benches/common/cel_interp.rs"]
mod cel_interp;
#[path = "common/cold.rs"]
mod cold;
#[path = "common/instr.rs"]
mod instr;

use std::collections::HashMap;
use std::hint::black_box;
use std::process::ExitCode;

use cel_interp::Interp;
use grippo::expr::{Options, Program, ProgramSet};
use instr::{Arm, Iteration};
use sonic_rs::JsonValueTrait;

fn literals() -> Vec<(&'static str, String)> {
    let dataset = (0..849).map(|i| ("data_stream.dataset", format!("integration_{i}.events")));
    let source = (0..137).map(|i| ("_source", format!("source_{i}")));
    dataset.chain(source).collect()
}

fn catalogue() -> Vec<String> {
    literals()
        .into_iter()
        .map(|(path, want)| format!(r#"{path} == "{want}""#))
        .collect()
}

/// An ECS record's members ahead of the two fields.
const ECS_HEAD: &str = r#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"},"ip":["10.0.0.1","fe80::1"]},"event":{"kind":"event","module":"nginx","category":["web"],"duration":1250},"ecs":{"version":"8.11.0"},"log":{"file":{"path":"/var/log/nginx/access.log"},"offset":81723},"input":{"type":"filestream"},"cloud":{"provider":"aws","region":"ap-southeast-2","instance":{"id":"i-0abc"}},"container":{"id":"c0ffee","image":{"name":"nginx"}},"service":{"type":"nginx","name":"edge"},"source":{"ip":"203.0.113.9","port":51544},"destination":{"ip":"10.0.0.1","port":443},"network":{"transport":"tcp","protocol":"http"},"http":{"request":{"method":"GET"},"response":{"status_code":200,"body":{"bytes":612}}},"url":{"path":"/index.html","scheme":"https"},"user_agent":{"original":"curl/8.9.0"},"tls":{"version":"1.3"},"process":{"pid":4242},"observer":{"type":"proxy"},"organization":{"name":"acme"},"labels":{"env":"prod"},"#;

/// The records the set runs on: [`RECORDS`], then a wide record with one
/// field first and one last, the ECS record with a control byte in a string
/// ahead of the fields, and the transport filter's record, which holds
/// neither field.
fn records() -> Vec<(&'static str, &'static [u8])> {
    let fault = format!(
        "{ECS_HEAD}\"tags\":[\"edge\",\"ng\u{1}inx\"],{}",
        r#""data_stream":{"dataset":"x","namespace":"default"},"_source":"source_136"}"#
    );
    let mut all = RECORDS.to_vec();
    all.extend([
        ("wide_split", WIDE_SPLIT),
        (
            "ecs_fault",
            &*Box::leak(fault.into_bytes().into_boxed_slice()),
        ),
        ("absent", TIER1_RECORD),
    ]);
    all
}

/// `wide_last` with `_source` first.
const WIDE_SPLIT: &[u8] = br#"{"_source":"source_136","@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"}},"event":{"kind":"event","module":"nginx","dataset":"nginx.access"},"data_stream":{"dataset":"x","namespace":"default"}}"#;

const RECORDS: [(&str, &[u8]); 9] = [
    (
        "hit_first",
        br#"{"data_stream":{"dataset":"integration_0.events"},"_source":"x"}"#,
    ),
    (
        "hit_last",
        br#"{"data_stream":{"dataset":"x"},"_source":"source_136"}"#,
    ),
    (
        "miss",
        br#"{"data_stream":{"dataset":"nothing"},"_source":"none"}"#,
    ),
    (
        "swapped_first",
        br#"{"_source":"x","data_stream":{"dataset":"integration_0.events"}}"#,
    ),
    (
        "swapped_last",
        br#"{"_source":"source_136","data_stream":{"dataset":"x"}}"#,
    ),
    (
        "swapped_miss",
        br#"{"_source":"none","data_stream":{"dataset":"nothing"}}"#,
    ),
    (
        "wide_last",
        br#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"}},"event":{"kind":"event","module":"nginx","dataset":"nginx.access"},"data_stream":{"dataset":"x","namespace":"default"},"_source":"source_136"}"#,
    ),
    (
        "ecs_last",
        br#"{"@timestamp":"2026-12-06T10:00:00Z","agent":{"name":"web01","type":"filebeat","version":"8.17.0"},"host":{"name":"web01","os":{"family":"linux","kernel":"7.0.0"},"ip":["10.0.0.1","fe80::1"]},"event":{"kind":"event","module":"nginx","category":["web"],"duration":1250},"ecs":{"version":"8.11.0"},"log":{"file":{"path":"/var/log/nginx/access.log"},"offset":81723},"input":{"type":"filestream"},"cloud":{"provider":"aws","region":"ap-southeast-2","instance":{"id":"i-0abc"}},"container":{"id":"c0ffee","image":{"name":"nginx"}},"service":{"type":"nginx","name":"edge"},"source":{"ip":"203.0.113.9","port":51544},"destination":{"ip":"10.0.0.1","port":443},"network":{"transport":"tcp","protocol":"http"},"http":{"request":{"method":"GET"},"response":{"status_code":200,"body":{"bytes":612}}},"url":{"path":"/index.html","scheme":"https"},"user_agent":{"original":"curl/8.9.0"},"tls":{"version":"1.3"},"process":{"pid":4242},"observer":{"type":"proxy"},"organization":{"name":"acme"},"labels":{"env":"prod"},"tags":["edge","nginx"],"data_stream":{"dataset":"x","namespace":"default"},"_source":"source_136"}"#,
    ),
    (
        "escaped_last",
        br#"{"message":"a \"quoted\" word","data_stream":{"dataset":"x"},"_source":"source_136"}"#,
    ),
];

/// A transport filter's 195-byte record, from `benches/expr.rs`.
const TIER1_RECORD: &[u8] = br#"{"_table":"events","host":"prod-web01","source_type":"syslog","severity":3,"id":12345,"timestamp":"2026-04-10T12:00:00Z","message":"Sample log event with some realistic padding for benchmarking"}"#;

const FIVE: [&str; 5] = [
    "has(no_match_1)",
    "has(no_match_2)",
    "has(_table)",
    "has(no_match_3)",
    "has(no_match_4)",
];

/// A position as the arm's sum, `u64::MAX` for none.
fn id(found: Option<usize>) -> u64 {
    found.map_or(u64::MAX, |i| i as u64)
}

/// The hand-written arm's two maps, each literal to its lowest row.
fn maps() -> (HashMap<String, usize>, HashMap<String, usize>) {
    let mut dataset: HashMap<String, usize> = HashMap::new();
    let mut source: HashMap<String, usize> = HashMap::new();
    for (i, (path, want)) in literals().into_iter().enumerate() {
        let map = if path == "_source" {
            &mut source
        } else {
            &mut dataset
        };
        map.entry(want).or_insert(i);
    }
    (dataset, source)
}

/// The lower of two rows, either if one is missing.
fn min_of(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn read<'a>(json: &'a [u8], path: &[&str]) -> Option<sonic_rs::LazyValue<'a>> {
    sonic_rs::get_from_slice(json, path).ok()
}

fn set_arms(arms: &mut Vec<Arm>) {
    for (name, json) in records() {
        arms.push(Arm::new(format!("first/{name}"), move || -> Iteration {
            let set = ProgramSet::compile(&catalogue(), &Options::default()).expect("lowers");
            Box::new(move |_| id(set.first(black_box(json))))
        }));
        arms.push(Arm::new(format!("set/{name}"), move || -> Iteration {
            let set = ProgramSet::compile(&catalogue(), &Options::default()).expect("lowers");
            let mut out = Vec::new();
            Box::new(move |_| {
                set.matching(black_box(json), &mut out);
                id(out.first().copied())
            })
        }));
        arms.push(Arm::new(format!("rows/{name}"), move || -> Iteration {
            let rows: Vec<Program> = catalogue()
                .iter()
                .map(|t| Program::compile(t).expect("lowers"))
                .collect();
            Box::new(move |_| id(rows.iter().position(|p| p.matches(black_box(json)))))
        }));
        arms.push(Arm::new(format!("hand/{name}"), move || -> Iteration {
            let (dataset, source) = maps();
            Box::new(move |_| {
                let json = black_box(json);
                let a = read(json, &["data_stream", "dataset"])
                    .and_then(|v| v.as_str().and_then(|s| dataset.get(s).copied()));
                let b = read(json, &["_source"])
                    .and_then(|v| v.as_str().and_then(|s| source.get(s).copied()));
                id(min_of(a, b))
            })
        }));
        arms.push(Arm::new(format!("many/{name}"), move || -> Iteration {
            let (dataset, source) = maps();
            let mut tree = sonic_rs::PointerTree::new();
            tree.add_path(["data_stream", "dataset"]);
            tree.add_path(["_source"]);
            Box::new(move |_| {
                let Ok(got) = sonic_rs::get_many(black_box(json), &tree) else {
                    return id(None);
                };
                let probe = |v: &Option<sonic_rs::LazyValue<'_>>, map: &HashMap<String, usize>| {
                    v.as_ref()
                        .and_then(|v| v.as_str().and_then(|s| map.get(s).copied()))
                };
                id(min_of(probe(&got[0], &dataset), probe(&got[1], &source)))
            })
        }));
        arms.push(Arm::new(format!("short/{name}"), move || -> Iteration {
            let (dataset, source) = maps();
            Box::new(move |_| {
                let json = black_box(json);
                let hit = |path: &[&str], map: &HashMap<String, usize>| {
                    read(json, path).and_then(|v| v.as_str().and_then(|s| map.get(s).copied()))
                };
                id(hit(&DATASET, &dataset).or_else(|| hit(&["_source"], &source)))
            })
        }));
        arms.push(Arm::new(format!("turn/{name}"), move || -> Iteration {
            let rows = literals();
            Box::new(move |_| {
                let json = black_box(json);
                id(rows.iter().position(|(path, want)| {
                    let got = if *path == "_source" {
                        read(json, &["_source"])
                    } else {
                        read(json, &["data_stream", "dataset"])
                    };
                    got.is_some_and(|v| v.as_str() == Some(want.as_str()))
                }))
            })
        }));
    }
}

fn presence() -> Options {
    Options::default().with_root_presence(true)
}

fn five_arms(arms: &mut Vec<Arm>) {
    arms.push(Arm::new("first5/third", || -> Iteration {
        let set = ProgramSet::compile(&FIVE, &presence()).expect("lowers");
        Box::new(move |_| id(set.first(black_box(TIER1_RECORD))))
    }));
    arms.push(Arm::new("set5/third", || -> Iteration {
        let set = ProgramSet::compile(&FIVE, &presence()).expect("lowers");
        let mut out = Vec::new();
        Box::new(move |_| {
            set.matching(black_box(TIER1_RECORD), &mut out);
            id(out.first().copied())
        })
    }));
    arms.push(Arm::new("rows5/third", || -> Iteration {
        let rows: Vec<Program> = FIVE
            .iter()
            .map(|t| Program::compile_with(t, &presence()).expect("lowers"))
            .collect();
        Box::new(move |_| id(rows.iter().position(|p| p.matches(black_box(TIER1_RECORD)))))
    }));
}

fn eq_arms(arms: &mut Vec<Arm>) {
    let json = RECORDS[0].1;
    arms.push(Arm::new("eq/lowered", move || -> Iteration {
        let program =
            Program::compile(r#"data_stream.dataset == "integration_0.events""#).expect("lowers");
        Box::new(move |_| u64::from(program.matches(black_box(json))))
    }));
    arms.push(Arm::new("eq/hand", move || -> Iteration {
        Box::new(move |_| {
            u64::from(
                read(black_box(json), &["data_stream", "dataset"])
                    .is_some_and(|v| v.as_str() == Some("integration_0.events")),
            )
        })
    }));
    interpreted(
        arms,
        "eq/cel".into(),
        r#"data_stream.dataset == "integration_0.events""#,
        json,
    );
}

const DATASET: [&str; 2] = ["data_stream", "dataset"];

/// A lowered program's `matches` as an arm.
fn lowered(arms: &mut Vec<Arm>, name: String, text: &'static str, json: &'static [u8]) {
    arms.push(Arm::new(name, move || -> Iteration {
        let program = Program::compile(text).expect("lowers");
        Box::new(move |_| u64::from(program.matches(black_box(json))))
    }));
}

/// A filter through the cel crate's interpreter as an arm.
fn interpreted(arms: &mut Vec<Arm>, name: String, text: &'static str, json: &'static [u8]) {
    let direct = name.replace("cel", "cel-direct");
    arms.push(Arm::new(direct, move || -> Iteration {
        let interp = Interp::new(text);
        assert_eq!(interp.matches_direct(json), interp.matches(json), "{text}");
        Box::new(move |_| u64::from(interp.matches_direct(black_box(json))))
    }));
    arms.push(Arm::new(name, move || -> Iteration {
        let interp = Interp::new(text);
        Box::new(move |_| u64::from(interp.matches(black_box(json))))
    }));
}

/// One-field programs, each against the sonic-rs read and test a developer
/// writes and the cel crate's interpreter: the `==` on every record, then
/// other tests on the first record.
fn one_arms(arms: &mut Vec<Arm>) {
    for (name, json) in records() {
        lowered(
            arms,
            format!("eq1/lowered/{name}"),
            r#"data_stream.dataset == "integration_0.events""#,
            json,
        );
        arms.push(Arm::new(
            format!("eq1/hand/{name}"),
            move || -> Iteration {
                Box::new(move |_| {
                    u64::from(
                        read(black_box(json), &DATASET)
                            .is_some_and(|v| v.as_str() == Some("integration_0.events")),
                    )
                })
            },
        ));
        arms.push(Arm::new(
            format!("eq1/many/{name}"),
            move || -> Iteration {
                let mut tree = sonic_rs::PointerTree::new();
                tree.add_path(DATASET);
                Box::new(move |_| {
                    let got = sonic_rs::get_many(black_box(json), &tree);
                    u64::from(got.is_ok_and(|got| got[0].as_str() == Some("integration_0.events")))
                })
            },
        ));
        interpreted(
            arms,
            format!("eq1/cel/{name}"),
            r#"data_stream.dataset == "integration_0.events""#,
            json,
        );
    }
    let json = RECORDS[0].1;
    lowered(
        arms,
        "ne/lowered".into(),
        r#"data_stream.dataset != "x""#,
        json,
    );
    arms.push(Arm::new("ne/hand", move || -> Iteration {
        Box::new(move |_| {
            u64::from(read(black_box(json), &DATASET).is_some_and(|v| v.as_str() != Some("x")))
        })
    }));
    interpreted(arms, "ne/cel".into(), r#"data_stream.dataset != "x""#, json);
    lowered(arms, "has/lowered".into(), "has(data_stream.dataset)", json);
    arms.push(Arm::new("has/hand", move || -> Iteration {
        Box::new(move |_| u64::from(read(black_box(json), &DATASET).is_some()))
    }));
    interpreted(arms, "has/cel".into(), "has(data_stream.dataset)", json);
    lowered(
        arms,
        "starts/lowered".into(),
        r#"data_stream.dataset.startsWith("integration_")"#,
        json,
    );
    arms.push(Arm::new("starts/hand", move || -> Iteration {
        Box::new(move |_| {
            u64::from(
                read(black_box(json), &DATASET)
                    .is_some_and(|v| v.as_str().is_some_and(|s| s.starts_with("integration_"))),
            )
        })
    }));
    interpreted(
        arms,
        "starts/cel".into(),
        r#"data_stream.dataset.startsWith("integration_")"#,
        json,
    );
    lowered(
        arms,
        "in/lowered".into(),
        r#"data_stream.dataset in ["a", "integration_0.events"]"#,
        json,
    );
    arms.push(Arm::new("in/hand", move || -> Iteration {
        Box::new(move |_| {
            u64::from(
                read(black_box(json), &DATASET)
                    .is_some_and(|v| matches!(v.as_str(), Some("a" | "integration_0.events"))),
            )
        })
    }));
    interpreted(
        arms,
        "in/cel".into(),
        r#"data_stream.dataset in ["a", "integration_0.events"]"#,
        json,
    );
    lowered(arms, "root/lowered".into(), r#"_source == "x""#, json);
    arms.push(Arm::new("root/hand", move || -> Iteration {
        Box::new(move |_| {
            u64::from(read(black_box(json), &["_source"]).is_some_and(|v| v.as_str() == Some("x")))
        })
    }));
    interpreted(arms, "root/cel".into(), r#"_source == "x""#, json);
    lowered(arms, "num/lowered".into(), "severity == 3", TIER1_RECORD);
    arms.push(Arm::new("num/hand", || -> Iteration {
        Box::new(move |_| {
            u64::from(
                read(black_box(TIER1_RECORD), &["severity"]).is_some_and(|v| v.as_i64() == Some(3)),
            )
        })
    }));
    interpreted(arms, "num/cel".into(), "severity == 3", TIER1_RECORD);
    lowered(
        arms,
        "host/lowered".into(),
        r#"host == "prod-web01""#,
        TIER1_RECORD,
    );
    arms.push(Arm::new("host/hand", || -> Iteration {
        Box::new(move |_| {
            u64::from(
                read(black_box(TIER1_RECORD), &["host"])
                    .is_some_and(|v| v.as_str() == Some("prod-web01")),
            )
        })
    }));
    interpreted(
        arms,
        "host/cel".into(),
        r#"host == "prod-web01""#,
        TIER1_RECORD,
    );
}

/// The lower row of the hand-written lookups on `json`: its dataset in `dataset`, its
/// `_source` in `source`.
fn hand_find(dataset: &HashMap<&str, usize>, source: &HashMap<&str, usize>, json: &[u8]) -> u64 {
    let json = black_box(json);
    let a = read(json, &["data_stream", "dataset"])
        .and_then(|v| v.as_str().and_then(|s| dataset.get(s).copied()));
    let b = read(json, &["_source"]).and_then(|v| v.as_str().and_then(|s| source.get(s).copied()));
    id(min_of(a, b))
}

/// The two maps of the hand-written lookups, each literal to its lowest row, from `rows` as
/// (path, literal) pairs.
fn hand_maps<'a>(
    rows: impl Iterator<Item = (&'a str, &'a str)>,
) -> (HashMap<&'a str, usize>, HashMap<&'a str, usize>) {
    let mut dataset: HashMap<&str, usize> = HashMap::new();
    let mut source: HashMap<&str, usize> = HashMap::new();
    for (i, (path, want)) in rows.enumerate() {
        let map = if path == "_source" {
            &mut source
        } else {
            &mut dataset
        };
        map.entry(want).or_insert(i);
    }
    (dataset, source)
}

/// The records a cold lookup is held to in setup, with the row each must give: the first row,
/// the last (a `_source`, the other map), and none.
const CHECKS: [(usize, u64); 3] = [(0, 0), (1, 985), (2, u64::MAX)];

/// The row the cold call gives, once setup has held the lookup `build` makes to [`CHECKS`].
fn checked(build: impl Fn() -> Box<dyn Fn(&[u8]) -> u64> + 'static) -> cold::Want {
    cold::want(move || {
        let lookup = build();
        for (at, row) in CHECKS {
            assert_eq!(lookup(RECORDS[at].1), row, "{}", RECORDS[at].0);
        }
        lookup(RECORDS[0].1)
    })
}

/// The `cold-set-*` arms: the catalogue built from its text and the first record asked once,
/// by the set and by the hand-written maps. Setup holds each lookup to the rows of [`CHECKS`].
fn cold_arms(arms: &mut Vec<Arm>) {
    let json = RECORDS[0].1;
    let want = checked(|| {
        let set = ProgramSet::compile(&catalogue(), &Options::default()).expect("lowers");
        Box::new(move |json: &[u8]| id(set.first(black_box(json))))
    });
    cold::push_with(arms, "cold-set-986", Some(want), move || {
        let rows = catalogue();
        Box::new(move || {
            let set = ProgramSet::compile(&rows, &Options::default()).expect("lowers");
            id(set.first(black_box(json)))
        })
    });
    let want = checked(|| {
        let rows: &'static [(&'static str, String)] = Vec::leak(literals());
        let (dataset, source) = hand_maps(rows.iter().map(|(p, w)| (*p, w.as_str())));
        Box::new(move |json: &[u8]| hand_find(&dataset, &source, json))
    });
    cold::push_with(arms, "cold-set-986-hand", Some(want), move || {
        let rows: &'static [(&'static str, String)] = Vec::leak(literals());
        Box::new(move || {
            let (dataset, source) = hand_maps(rows.iter().map(|(p, w)| (*p, w.as_str())));
            hand_find(&dataset, &source, json)
        })
    });
    // The hand maps built from the catalogue's text, as the set is.
    let from_text = |rows: &'static [String]| {
        hand_maps(rows.iter().filter_map(|row| {
            let (path, want) = row.split_once(" == ")?;
            Some((path, want.trim_matches('"')))
        }))
    };
    let want = checked(move || {
        let (dataset, source) = from_text(Vec::leak(catalogue()));
        Box::new(move |json: &[u8]| hand_find(&dataset, &source, json))
    });
    cold::push_with(arms, "cold-set-986-hand-text", Some(want), move || {
        let rows: &'static [String] = Vec::leak(catalogue());
        Box::new(move || {
            let (dataset, source) = from_text(rows);
            hand_find(&dataset, &source, json)
        })
    });
}

fn main() -> ExitCode {
    let mut arms = Vec::new();
    set_arms(&mut arms);
    five_arms(&mut arms);
    eq_arms(&mut arms);
    one_arms(&mut arms);
    cold_arms(&mut arms);
    instr::run("instr_set", &arms)
}
